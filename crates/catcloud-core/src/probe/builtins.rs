use crate::error::{CatError, CatResult};
use crate::models::{ProbeDefinition, ProbeResultRecord};
use crate::probe::registry::{
    DEFAULT_DOWNLOAD_PAYLOAD_BYTES, DEFAULT_UPLOAD_PAYLOAD_BYTES, MAX_PAYLOAD_BYTES,
};
use chrono::Utc;
use regex::Regex;
use reqwest::Method;
use reqwest::header::{
    ACCEPT_ENCODING, ACCEPT_LANGUAGE, CACHE_CONTROL, CONNECTION, CONTENT_TYPE, COOKIE, LOCATION,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::time::sleep;
use url::Url;

/// Default number of HTTP samples for L0 latency/jitter/loss probes.
pub const DEFAULT_LATENCY_SAMPLES: usize = 3;

/// Initial probe size (512 KiB) for L2 upload/download fast-fuse blackhole detection.
pub const FAST_FUSE_PROBE_BYTES: usize = 512 * 1024;

/// Minimum throughput threshold (0.2 Mbps) to pass the 512 KiB fast fuse before scaling up.
pub const FAST_FUSE_MIN_MBPS: f64 = 0.2;

/// Hard upper limit (8 MiB) on single upload/download throughput payload size.
pub const MAX_THROUGHPUT_PAYLOAD_BYTES: usize = MAX_PAYLOAD_BYTES as usize;

/// Maximum response body size read for unlock/Google text inspection (256 KiB).
pub const MAX_INSPECT_BODY_BYTES: usize = 256 * 1024;

/// Default silent intervals for L2 Keep-Alive blackhole detection (`[20s, 40s, 60s]`).
pub const DEFAULT_KEEPALIVE_INTERVALS_MS: &[u64] = &[20_000, 40_000, 60_000];

/// Default Google-side and advisory endpoints for L1 Google cleanliness probing.
pub const DEFAULT_GOOGLE_204_URL: &str = "https://www.google.com/generate_204";
pub const DEFAULT_GOOGLE_HOME_URL: &str = "https://www.google.com/";
pub const DEFAULT_YOUTUBE_REGION_URL: &str = "https://www.youtube.com/premium";
pub const DEFAULT_AI_STUDIO_URL: &str = "https://aistudio.google.com/";
pub const DEFAULT_CF_TRACE_URL: &str = "https://cp.cloudflare.com/cdn-cgi/trace";

/// Credential-free endpoints for built-in AI semantic unlock probes.
const CLAUDE_TRACE_URL: &str = "https://claude.ai/cdn-cgi/trace";
const CLAUDE_API_MESSAGES_URL: &str = "https://api.anthropic.com/v1/messages";
const CLAUDE_API_MODELS_URL: &str = "https://api.anthropic.com/v1/models";
const CHATGPT_TRACE_URL: &str = "https://chatgpt.com/cdn-cgi/trace";
const CHATGPT_API_MODELS_URL: &str = "https://api.openai.com/v1/models";
#[allow(dead_code)]
const CHATGPT_AB_URL: &str = "https://ab.chatgpt.com/v1/rgstr";
const CHATGPT_CODEX_USAGE_URL: &str = "https://chatgpt.com/backend-api/codex/usage";
const GEMINI_APP_URL: &str = "https://gemini.google.com/app";
const ANTIGRAVITY_CLOUDCODE_URL: &str =
    "https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist";
const WINDSURF_API_CHAT_URL: &str =
    "https://server.codeium.com/exa.api_server_pb.ApiServerService/GetChatMessage";
const DEVIN_APP_URL: &str = "https://app.devin.ai/";
const IPQUERY_JSON_URL: &str = "https://api.ipquery.io/?format=json";
const IPAPI_JSON_URL: &str =
    "http://ip-api.com/json/?fields=status,countryCode,isp,org,as,mobile,proxy,hosting";
const IPINFO_JSON_URL: &str = "https://ipinfo.io/json";

const PROBE_BROWSER_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/// Shared L1 per-node context collected once per funnel run so Google cleanliness and
/// multi-source IP purity signals are never redundantly fetched and remain consistent
/// across Gemini/Antigravity, ChatGPT/Codex, Claude Code, and Windsurf/Devin probes.
#[derive(Debug, Clone, Default)]
pub struct L1SharedProbeContext {
    pub google_clean: Option<bool>,
    pub yt_gl: Option<String>,
    pub cf_loc: Option<String>,
    pub ip_purity: Option<IpPuritySignals>,
}

/// Unsupported jurisdictions for Claude / ChatGPT Cloudflare trace pre-filtering.
const AI_TRACE_BLOCKED_COUNTRIES: &[&str] =
    &["CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU"];

/// Computed summary statistics for multi-sample L0 latency probes.
#[derive(Debug, Clone, PartialEq)]
pub struct LatencyStats {
    pub latency_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub loss_pct: f64,
    pub ok_count: usize,
    pub total_count: usize,
}

/// Pure calculation of mean latency, mean absolute adjacent jitter, and packet loss percentage.
pub fn compute_latency_stats(samples_ms: &[Option<f64>]) -> LatencyStats {
    if samples_ms.is_empty() {
        return LatencyStats {
            latency_ms: None,
            jitter_ms: None,
            loss_pct: 100.0,
            ok_count: 0,
            total_count: 0,
        };
    }

    let valid: Vec<f64> = samples_ms
        .iter()
        .filter_map(|opt| *opt)
        .filter(|v| v.is_finite() && *v >= 0.0)
        .collect();

    let total_count = samples_ms.len();
    let ok_count = valid.len();
    let loss_pct = ((total_count - ok_count) as f64 / total_count as f64) * 100.0;

    if valid.is_empty() {
        return LatencyStats {
            latency_ms: None,
            jitter_ms: None,
            loss_pct,
            ok_count: 0,
            total_count,
        };
    }

    let latency_ms = valid.iter().sum::<f64>() / (valid.len() as f64);
    let jitter_ms = if valid.len() >= 2 {
        let sum_diff: f64 = valid.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
        sum_diff / ((valid.len() - 1) as f64)
    } else {
        0.0
    };

    LatencyStats {
        latency_ms: Some(round2(latency_ms)),
        jitter_ms: Some(round2(jitter_ms)),
        loss_pct: round2(loss_pct),
        ok_count,
        total_count,
    }
}

/// Execute an L0 latency/jitter/loss probe with `samples` HTTP attempts (default 3).
///
/// For non-loopback targets with `samples >= 2`, performs one warmup request first to establish
/// the SOCKS5/TCP/TLS connection and drain the response body so subsequent samples measure true
/// hot keep-alive RTT without cold-handshake inflation.
pub async fn run_latency_probe(
    client: &reqwest::Client,
    node_id: &str,
    def: &ProbeDefinition,
    samples: usize,
) -> ProbeResultRecord {
    let target_url = def.target_url.trim();
    let sample_count = samples.max(1);
    let do_warmup = sample_count >= 2 && !is_loopback_url(target_url);
    run_latency_probe_with_warmup(client, node_id, def, sample_count, do_warmup).await
}

#[derive(Debug, Clone)]
struct LatencyAttemptFailure {
    /// True when the attempt failed due to timeout or hard transport/connection errors (TLS
    /// handshake timeout/error, connection reset/EOF, connection refused, DNS failure) rather
    /// than receiving an HTTP 4xx/5xx status response.
    is_transport_or_timeout: bool,
    /// Concise error description preserving transport category keywords for UI diagnostics.
    message: String,
}

fn classify_latency_reqwest_error(err: &reqwest::Error) -> LatencyAttemptFailure {
    let mut parts: Vec<String> = vec![err.to_string()];
    let mut source = std::error::Error::source(err);
    while let Some(src) = source {
        let text = src.to_string();
        if !text.is_empty() && !parts.iter().any(|p| p == &text) {
            parts.push(text);
        }
        source = std::error::Error::source(src);
    }
    let joined = parts.join(" | ");
    let lower = joined.to_ascii_lowercase();

    let is_timeout = err.is_timeout()
        || lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("deadline");
    let is_tls = lower.contains("tls")
        || lower.contains("ssl")
        || lower.contains("handshake")
        || lower.contains("certificate")
        || lower.contains("x509");
    let is_reset = lower.contains("connection reset")
        || lower.contains("econnreset")
        || lower.contains("broken pipe")
        || lower.contains("unexpected eof")
        || lower.contains("10054")
        || lower.contains("connection closed before")
        || lower.contains("forcibly closed");
    let is_refused = lower.contains("connection refused")
        || lower.contains("econnrefused")
        || lower.contains("10061");
    let is_dns = lower.contains("dns")
        || lower.contains("no such host")
        || lower.contains("failed to lookup")
        || lower.contains("name or service not known");
    let is_connect = err.is_connect()
        || is_tls
        || is_reset
        || is_refused
        || is_dns
        || lower.contains("socks")
        || lower.contains("proxy")
        || lower.contains("eof");

    let is_transport_or_timeout =
        !err.is_status() && !err.is_builder() && (is_timeout || is_connect || err.is_request());

    let root_reason = parts
        .last()
        .map(String::as_str)
        .unwrap_or_else(|| parts[0].as_str());
    let message = if is_timeout && is_tls {
        format!("TLS handshake timeout: {root_reason}")
    } else if is_timeout {
        format!("request timed out: {root_reason}")
    } else if is_tls {
        format!("TLS handshake failed: {root_reason}")
    } else if is_reset {
        format!("connection reset / unexpected EOF: {root_reason}")
    } else if is_refused {
        format!("connection refused: {root_reason}")
    } else if is_dns {
        format!("DNS lookup failed: {root_reason}")
    } else if err.is_connect() {
        format!("connect failed: {root_reason}")
    } else {
        joined
    };

    LatencyAttemptFailure {
        is_transport_or_timeout,
        message,
    }
}

async fn execute_single_latency_attempt(
    client: &reqwest::Client,
    method: Method,
    target_url: &str,
    expected_status: Option<u16>,
    timeout: Duration,
) -> Result<f64, LatencyAttemptFailure> {
    let started = Instant::now();
    match client
        .request(method, target_url)
        .timeout(timeout)
        .send()
        .await
    {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
            // Drain small response body so keep-alive connections can be reused cleanly.
            let _ = drain_capped_body(resp, 16 * 1024).await;

            let status_ok = match expected_status {
                Some(exp) => status == exp,
                None => status < 500,
            };
            if status_ok {
                Ok(elapsed_ms)
            } else {
                Err(LatencyAttemptFailure {
                    is_transport_or_timeout: false,
                    message: format!("unexpected HTTP status {status}"),
                })
            }
        }
        Err(err) => Err(classify_latency_reqwest_error(&err)),
    }
}

async fn run_latency_probe_with_warmup(
    client: &reqwest::Client,
    node_id: &str,
    def: &ProbeDefinition,
    samples: usize,
    do_warmup: bool,
) -> ProbeResultRecord {
    let sample_count = samples.max(1);
    let timeout = Duration::from_millis(def.timeout_ms.max(200));
    let method = match parse_http_method(&def.method) {
        Ok(m) => m,
        Err(err) => {
            return failed_record(node_id, &def.id, format!("invalid method: {err}"));
        }
    };
    let target_url = def.target_url.trim();

    let mut warmup_ok_ms: Option<f64> = None;
    let mut warmup_hard_fail = false;
    let mut last_error: Option<String> = None;

    if do_warmup {
        match execute_single_latency_attempt(
            client,
            method.clone(),
            target_url,
            def.expected_status,
            timeout,
        )
        .await
        {
            Ok(ms) => {
                warmup_ok_ms = Some(ms);
            }
            Err(err) => {
                // Never abort on warmup failure alone; proceed to sample #1 so transient cold-start
                // failures still recover while confirmed blackholes can early-stop right after sample #1.
                warmup_hard_fail = err.is_transport_or_timeout;
                last_error = Some(err.message);
            }
        }
    }

    // When warmup succeeded and `samples >= 3`, measuring `sample_count - 1` (minimum 2) hot
    // keep-alive requests keeps total HTTP round-trips identical to `samples` while yielding
    // accurate hot RTT and adjacent jitter.
    let measured_count = if warmup_ok_ms.is_some() && sample_count >= 3 {
        (sample_count - 1).max(2)
    } else {
        sample_count
    };

    let mut timings: Vec<Option<f64>> = Vec::with_capacity(measured_count);
    let mut consecutive_hard_failures: usize = usize::from(warmup_hard_fail);
    let mut early_stopped = false;
    for sample_idx in 0..measured_count {
        match execute_single_latency_attempt(
            client,
            method.clone(),
            target_url,
            def.expected_status,
            timeout,
        )
        .await
        {
            Ok(ms) => {
                timings.push(Some(ms));
                consecutive_hard_failures = 0;
            }
            Err(err) => {
                timings.push(None);
                let is_hard = err.is_transport_or_timeout;
                last_error = Some(err.message);
                if is_hard {
                    consecutive_hard_failures = consecutive_hard_failures.saturating_add(1);
                    let hit_blackhole_early_stop = if do_warmup {
                        warmup_hard_fail && sample_idx == 0 && sample_idx + 1 < measured_count
                    } else {
                        consecutive_hard_failures >= 2
                            && sample_idx == 1
                            && sample_idx + 1 < measured_count
                    };
                    if hit_blackhole_early_stop {
                        early_stopped = true;
                        break;
                    }
                } else {
                    consecutive_hard_failures = 0;
                }
            }
        }
    }

    let stats = compute_latency_stats(&timings);
    if stats.ok_count > 0 {
        let detail = if do_warmup {
            if let Some(w_ms) = warmup_ok_ms {
                format!(
                    "warmup_ms={:.2}, samples={}/{}, latency_ms={:.2}, jitter_ms={:.2}, loss_pct={:.1}",
                    round2(w_ms),
                    stats.ok_count,
                    stats.total_count,
                    stats.latency_ms.unwrap_or(0.0),
                    stats.jitter_ms.unwrap_or(0.0),
                    stats.loss_pct
                )
            } else {
                format!(
                    "warmup=failed, samples={}/{}, latency_ms={:.2}, jitter_ms={:.2}, loss_pct={:.1}",
                    stats.ok_count,
                    stats.total_count,
                    stats.latency_ms.unwrap_or(0.0),
                    stats.jitter_ms.unwrap_or(0.0),
                    stats.loss_pct
                )
            }
        } else {
            format!(
                "samples={}/{}, latency_ms={:.2}, jitter_ms={:.2}, loss_pct={:.1}",
                stats.ok_count,
                stats.total_count,
                stats.latency_ms.unwrap_or(0.0),
                stats.jitter_ms.unwrap_or(0.0),
                stats.loss_pct
            )
        };

        return ProbeResultRecord {
            node_id: node_id.to_string(),
            probe_id: def.id.clone(),
            tested_at: now_rfc3339(),
            ok: true,
            latency_ms: stats.latency_ms,
            jitter_ms: stats.jitter_ms,
            loss_pct: Some(stats.loss_pct),
            detail: Some(detail),
            ..Default::default()
        };
    }

    // All measured hot samples failed: fall back to the warmup timing if warmup succeeded.
    if let Some(w_ms) = warmup_ok_ms {
        let total_attempts = measured_count + 1;
        let loss_pct = round2((measured_count as f64 / total_attempts as f64) * 100.0);
        let fallback_ms = round2(w_ms);
        return ProbeResultRecord {
            node_id: node_id.to_string(),
            probe_id: def.id.clone(),
            tested_at: now_rfc3339(),
            ok: true,
            latency_ms: Some(fallback_ms),
            jitter_ms: Some(0.0),
            loss_pct: Some(loss_pct),
            detail: Some(format!(
                "warmup_fallback=true, samples=1/{total_attempts}, latency_ms={fallback_ms:.2}, jitter_ms=0.00, loss_pct={loss_pct:.1}"
            )),
            ..Default::default()
        };
    }

    let detail = if early_stopped {
        format!(
            "blackhole_early_stop({} of {} samples failed): {}",
            stats.total_count,
            measured_count,
            last_error.unwrap_or_else(|| "request timed out".to_string())
        )
    } else {
        format!(
            "all {} samples failed: {}",
            stats.total_count,
            last_error.unwrap_or_else(|| "request failed".to_string())
        )
    };

    ProbeResultRecord {
        node_id: node_id.to_string(),
        probe_id: def.id.clone(),
        tested_at: now_rfc3339(),
        ok: false,
        latency_ms: None,
        jitter_ms: None,
        loss_pct: Some(stats.loss_pct),
        detail: Some(detail),
        ..Default::default()
    }
}

// ============================================================================
// L1: Google Cleanliness Ground-Truth Evaluation & Probe
// ============================================================================

/// Injectable endpoints for Google region cleanliness checks.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GoogleCnEndpoints {
    pub google_url: String,
    #[serde(default)]
    pub google_home_url: Option<String>,
    pub youtube_url: Option<String>,
    pub ai_studio_url: Option<String>,
    pub cf_trace_url: Option<String>,
}

impl Default for GoogleCnEndpoints {
    fn default() -> Self {
        Self {
            google_url: DEFAULT_GOOGLE_204_URL.to_string(),
            google_home_url: Some(DEFAULT_GOOGLE_HOME_URL.to_string()),
            youtube_url: Some(DEFAULT_YOUTUBE_REGION_URL.to_string()),
            ai_studio_url: Some(DEFAULT_AI_STUDIO_URL.to_string()),
            cf_trace_url: Some(DEFAULT_CF_TRACE_URL.to_string()),
        }
    }
}

impl GoogleCnEndpoints {
    pub fn from_probe_definition(def: &ProbeDefinition) -> Self {
        let mut ep = Self::default();
        let trimmed = def.target_url.trim();
        if !trimmed.is_empty() {
            ep.google_url = trimmed.to_string();
            if is_loopback_url(trimmed) {
                ep.google_home_url = None;
            }
        }
        ep
    }
}

/// Raw signals collected from Google-side endpoints and optional Cloudflare trace.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct GoogleCleanSignals {
    /// HTTP status from the Google 204/landing endpoint.
    pub google_status: Option<u16>,
    /// `Location` header or final URL host when Google redirected (including `/sorry/` or `google.cn`).
    pub google_redirect_location: Option<String>,
    /// YouTube resolved country/region code (`GL`, e.g., `"US"`, `"JP"`, `"TW"`, `"HK"`, `"CN"`).
    pub yt_gl: Option<String>,
    /// Optional AI Studio / Gemini HTTP status code.
    pub ai_studio_status: Option<u16>,
    /// Optional AI Studio / Gemini `Location` redirect header or restricted final URL.
    #[serde(default)]
    pub ai_studio_redirect_location: Option<String>,
    /// Optional AI Studio / Gemini response body snippet for region-block detection.
    pub ai_studio_body_snippet: Option<String>,
    /// Optional Cloudflare trace `loc` country code (advisory risk mismatch signal ONLY).
    pub cf_loc: Option<String>,
}

/// Verdict produced by `evaluate_google_cleanliness`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GoogleCleanAssessment {
    /// Hard gate verdict determined strictly from Google-side ground truth.
    pub google_clean: bool,
    /// Advisory warning tag (`cf_loc != yt_gl`); never turns a clean node into `google_clean=false`.
    pub google_risk_mismatch: bool,
    pub cf_loc: Option<String>,
    pub yt_gl: Option<String>,
    pub ai_studio_restricted: bool,
    pub reasons: Vec<String>,
}

const AI_STUDIO_GEO_BLOCK_MARKERS: &[&str] = &[
    "not available in your country",
    "not available in your region",
    "gemini is not currently supported",
    "region is not supported",
    "location is not supported",
    "unsupported_country",
    "unsupported_region",
];

/// Evaluate Google cleanliness strictly from Google-side ground truth:
/// - Hard gate fails if Google redirects to `google.cn` or `/sorry/`, Google returns HTTP 403/429/451,
///   YouTube `yt_gl` falls into `{CN, HK}`, or AI Studio/Gemini redirects to/reports regional unavailability.
/// - `cf_loc != yt_gl` ONLY sets `google_risk_mismatch = true` as an advisory warning badge
///   and NEVER false-kills valid TW/JP/SG/US nodes.
pub fn evaluate_google_cleanliness(signals: &GoogleCleanSignals) -> GoogleCleanAssessment {
    let mut clean = true;
    let mut ai_studio_restricted = false;
    let mut reasons = Vec::new();

    let cf_loc = signals
        .cf_loc
        .as_deref()
        .and_then(normalize_country_code);
    let yt_gl = signals
        .yt_gl
        .as_deref()
        .and_then(normalize_country_code);

    let has_google_ground_truth = signals.google_status.is_some()
        || signals.google_redirect_location.is_some()
        || yt_gl.is_some()
        || signals.ai_studio_status.is_some()
        || signals.ai_studio_redirect_location.is_some()
        || signals.ai_studio_body_snippet.is_some();

    if !has_google_ground_truth {
        clean = false;
        reasons.push("no_google_ground_truth".to_string());
    }

    if let Some(ref loc) = signals.google_redirect_location {
        if is_google_cn_location(loc) {
            clean = false;
            reasons.push(format!("google_redirect_to_cn:{loc}"));
        } else if is_google_cn_or_hk_redirect_location(loc) {
            clean = false;
            reasons.push(format!("google_redirect_to_hk_or_cn:{loc}"));
        } else if is_google_sorry_or_cn_location(loc) {
            clean = false;
            reasons.push(format!("google_redirect_to_sorry:{loc}"));
        }
    }

    if let Some(status) = signals.google_status {
        if matches!(status, 403 | 429 | 451) {
            clean = false;
            reasons.push(format!("google_http_restricted:{status}"));
        } else if status >= 500 {
            clean = false;
            reasons.push(format!("google_http_server_error:{status}"));
        }
    }

    if let Some(ref gl) = yt_gl {
        if matches!(gl.as_str(), "CN" | "HK") {
            clean = false;
            reasons.push(format!("youtube_gl_restricted:{gl}"));
        }
    }

    if let Some(status) = signals.ai_studio_status {
        if matches!(status, 403 | 451) {
            clean = false;
            ai_studio_restricted = true;
            reasons.push(format!("ai_studio_http_restricted:{status}"));
        }
    }

    if let Some(ref loc) = signals.ai_studio_redirect_location {
        if is_ai_studio_restricted_location(loc) {
            clean = false;
            ai_studio_restricted = true;
            reasons.push(format!("ai_studio_redirect_restricted:{loc}"));
        }
    }

    if let Some(ref snippet) = signals.ai_studio_body_snippet {
        let lower = snippet.to_ascii_lowercase();
        if let Some(marker) = AI_STUDIO_GEO_BLOCK_MARKERS
            .iter()
            .find(|m| lower.contains(**m))
        {
            clean = false;
            ai_studio_restricted = true;
            reasons.push(format!("ai_studio_body_restricted:{marker}"));
        }
    }

    // Advisory mismatch tag only: NEVER alters `clean`.
    let google_risk_mismatch = match (&cf_loc, &yt_gl) {
        (Some(cf), Some(yt)) => !cf.eq_ignore_ascii_case(yt),
        _ => false,
    };
    if google_risk_mismatch {
        if let (Some(cf), Some(yt)) = (&cf_loc, &yt_gl) {
            reasons.push(format!("advisory_cf_yt_mismatch:cf={cf},yt={yt}"));
        }
    }

    GoogleCleanAssessment {
        google_clean: clean,
        google_risk_mismatch,
        cf_loc,
        yt_gl,
        ai_studio_restricted,
        reasons,
    }
}

/// Check whether a redirect `Location` or URL points to `google.cn` or any subdomain of `google.cn`.
pub fn is_google_cn_location(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }

    let candidate = if trimmed.starts_with("//") {
        format!("https:{trimmed}")
    } else if !trimmed.contains("://") && trimmed.contains('.') {
        format!("https://{trimmed}")
    } else {
        trimmed.to_string()
    };

    if let Ok(parsed) = Url::parse(&candidate) {
        if let Some(host) = parsed.host_str() {
            let h = host.trim_end_matches('.').to_ascii_lowercase();
            return h == "google.cn" || h.ends_with(".google.cn");
        }
    }

    let lower = trimmed.to_ascii_lowercase();
    lower.contains("://google.cn")
        || lower.contains(".google.cn/")
        || lower.ends_with(".google.cn")
        || lower == "google.cn"
}

/// Check whether a redirect `Location` or URL points to `google.com.hk` (including Google's
/// mainland-CN redirect signature `pref=hkredirect`) or `google.cn`, which indicates Google
/// classifies the exit IP as CN/HK (unsupported for Gemini / Antigravity / Claude / ChatGPT).
pub fn is_google_cn_or_hk_redirect_location(raw: &str) -> bool {
    if is_google_cn_location(raw) {
        return true;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }

    let candidate = if trimmed.starts_with("//") {
        format!("https:{trimmed}")
    } else if !trimmed.contains("://") && !trimmed.starts_with('/') && trimmed.contains('.') {
        format!("https://{trimmed}")
    } else {
        trimmed.to_string()
    };

    if let Ok(parsed) = Url::parse(&candidate) {
        if let Some(host) = parsed.host_str() {
            let h = host.trim_end_matches('.').to_ascii_lowercase();
            if h == "google.com.hk" || h.ends_with(".google.com.hk") {
                return true;
            }
        }
    }

    let lower = trimmed.to_ascii_lowercase();
    lower.contains("pref=hkredirect")
        || lower.contains("pref%3dhkredirect")
        || lower.contains("://google.com.hk")
        || lower.contains(".google.com.hk/")
        || lower.contains(".google.com.hk%2f")
        || lower.ends_with(".google.com.hk")
        || lower == "google.com.hk"
}

/// Check whether a redirect `Location` or URL points to Google's `/sorry/` captcha gate.
fn is_google_sorry_path(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    lower.contains("/sorry/") || lower.ends_with("/sorry") || lower.contains("/sorry?")
}

/// Check whether a redirect `Location` or URL points to `google.cn`, `google.com.hk`
/// (`pref=hkredirect`), or Google's `/sorry/` captcha gate.
pub fn is_google_sorry_or_cn_location(raw: &str) -> bool {
    is_google_cn_or_hk_redirect_location(raw) || is_google_sorry_path(raw)
}

/// Check whether an AI Studio redirect `Location` or final URL indicates regional restriction or `/sorry/`.
pub fn is_ai_studio_restricted_location(raw: &str) -> bool {
    if is_google_sorry_path(raw) {
        return true;
    }
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    lower.contains("available_regions")
        || lower.contains("available-regions")
        || lower.contains("unsupported")
}

/// Classify a restricted Gemini redirect `Location` or final URL into a safe static category tag
/// (never echoing raw URLs or query tokens).
///
/// Strict precedence prevents `/sorry/` captcha gates from being misclassified as regional
/// unsupport, and preserves 100% set equivalence with
/// `is_ai_studio_restricted_location(raw) || is_google_sorry_or_cn_location(raw) || raw.to_ascii_lowercase().contains("/faq")`.
pub(crate) fn classify_gemini_restricted_redirect_kind(raw: &str) -> Option<&'static str> {
    if is_google_cn_or_hk_redirect_location(raw) {
        return Some("cn_hk_redirect");
    }
    if is_google_sorry_path(raw) {
        return Some("sorry_captcha");
    }
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    if lower.contains("available_regions")
        || lower.contains("available-regions")
        || lower.contains("unsupported")
        || lower.contains("/faq")
    {
        return Some("region_unsupported");
    }
    None
}

/// Extract the two-letter `loc` country code from a Cloudflare `/cdn-cgi/trace` text response.
pub fn parse_cloudflare_trace_loc(body: &str) -> Option<String> {
    for line in body.lines() {
        if let Some(val) = line.trim().strip_prefix("loc=") {
            if let Some(code) = normalize_country_code(val) {
                return Some(code);
            }
        }
    }
    None
}

/// Extract YouTube's resolved region code (`GL`) from an explicit response header or HTML/JSON body.
pub fn parse_youtube_gl(header_gl: Option<&str>, body: &str) -> Option<String> {
    if let Some(raw) = header_gl {
        if let Some(code) = normalize_country_code(raw) {
            return Some(code);
        }
    }

    static YT_JSON_GL_RE: OnceLock<Regex> = OnceLock::new();
    let json_re = YT_JSON_GL_RE.get_or_init(|| {
        Regex::new(r#"(?i)"(?:gl|countryCode|innertubeContextClientCountry)"\s*:\s*"([A-Za-z]{2})""#)
            .expect("valid YouTube GL json regex")
    });
    if let Some(caps) = json_re.captures(body) {
        if let Some(m) = caps.get(1) {
            if let Some(code) = normalize_country_code(m.as_str()) {
                return Some(code);
            }
        }
    }

    static YT_QUERY_GL_RE: OnceLock<Regex> = OnceLock::new();
    let query_re = YT_QUERY_GL_RE
        .get_or_init(|| Regex::new(r"(?i)\bgl=([A-Za-z]{2})\b").expect("valid YouTube GL regex"));
    if let Some(caps) = query_re.captures(body) {
        if let Some(m) = caps.get(1) {
            if let Some(code) = normalize_country_code(m.as_str()) {
                return Some(code);
            }
        }
    }

    None
}

fn normalize_country_code(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() == 2 && trimmed.bytes().all(|b| b.is_ascii_alphabetic()) {
        Some(trimmed.to_ascii_uppercase())
    } else {
        None
    }
}

fn is_loopback_url(raw: &str) -> bool {
    let Ok(parsed) = Url::parse(raw.trim()) else {
        return false;
    };
    matches!(
        parsed.host_str().map(|h| h.to_ascii_lowercase()).as_deref(),
        Some("127.0.0.1" | "localhost" | "[::1]" | "::1")
    )
}

async fn fetch_youtube_gl(
    client: &reqwest::Client,
    initial_url: &str,
    timeout: Duration,
) -> Option<String> {
    let initial_is_loopback = is_loopback_url(initial_url);
    let mut current_url = initial_url.to_string();
    let started = Instant::now();

    // Initial request + up to 2 manual redirect hops via the SAME proxied client (never leak unproxied),
    // strictly sharing a single `timeout` budget across all hops.
    for hop in 0..=2 {
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining < Duration::from_millis(250) {
            return None;
        }
        let Ok(resp) = client
            .get(&current_url)
            .header(COOKIE, "SOCS=CAI")
            .header(ACCEPT_LANGUAGE, "en-US,en;q=0.9")
            .timeout(remaining)
            .send()
            .await
        else {
            return None;
        };

        let status = resp.status().as_u16();
        let header_gl = resp
            .headers()
            .get("x-youtube-gl")
            .or_else(|| resp.headers().get("x-goog-country"))
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        if let Some(ref raw_gl) = header_gl {
            if let Some(code) = normalize_country_code(raw_gl) {
                let _ = drain_capped_body(resp, 4 * 1024).await;
                return Some(code);
            }
        }

        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let loc = resp
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(ToString::to_string);
            let _ = drain_capped_body(resp, 4 * 1024).await;

            if let Some(loc_str) = loc {
                if let Some(code) = parse_youtube_gl(None, &loc_str) {
                    return Some(code);
                }
                if hop < 2 {
                    let joined = Url::parse(&current_url)
                        .ok()
                        .and_then(|base| base.join(loc_str.trim()).ok())
                        .map(|u| u.to_string());
                    let next_url = joined.unwrap_or(loc_str);
                    if (next_url.starts_with("http://") || next_url.starts_with("https://"))
                        && (!initial_is_loopback || is_loopback_url(&next_url))
                    {
                        current_url = next_url;
                        continue;
                    }
                }
            }
            return None;
        }

        let final_url = resp.url().to_string();
        if let Some(code) = parse_youtube_gl(None, &final_url) {
            let _ = drain_capped_body(resp, 4 * 1024).await;
            return Some(code);
        }

        let bytes = drain_capped_body_best_effort(resp, MAX_INSPECT_BODY_BYTES).await;
        let body = String::from_utf8_lossy(&bytes);
        return parse_youtube_gl(header_gl.as_deref(), &body);
    }

    None
}

/// Build an isolated HTTP/1.1 zero-pool, no-redirect `reqwest::Client` so each `www.google.com/`
/// probe pass establishes a fresh TCP+TLS short connection instead of reusing an HTTP/2 multiplexed
/// stream that can hide intermittent CN/HK redirects on shared exits.
pub fn build_google_home_http1_short_conn_client(
    proxy_url: Option<&str>,
    timeout: Duration,
) -> CatResult<reqwest::Client> {
    crate::init_crypto_provider();
    let effective_timeout = timeout.max(Duration::from_millis(500));
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .http1_only()
        .pool_max_idle_per_host(0)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(effective_timeout)
        .connect_timeout(effective_timeout.min(Duration::from_secs(10)));

    if let Some(raw_proxy) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        builder = builder.proxy(reqwest::Proxy::all(raw_proxy)?);
    }

    Ok(builder.build()?)
}

enum GoogleHomeProbeOutcome {
    Skipped,
    AllPassesClean {
        last_status: Option<u16>,
    },
    ConfirmedRestricted {
        status: Option<u16>,
        redirect_location: Option<String>,
    },
    ServerError {
        status: u16,
    },
    IncompletePasses,
}

#[cfg(test)]
async fn collect_google_clean_signals(
    client: &reqwest::Client,
    endpoints: &GoogleCnEndpoints,
    timeout: Duration,
) -> (GoogleCleanSignals, Option<f64>) {
    let default_passes = if endpoints
        .google_home_url
        .as_deref()
        .is_some_and(is_loopback_url)
    {
        1
    } else {
        2
    };
    let (signals, ms, _incomplete) = collect_google_clean_signals_with_home_passes(
        client,
        None,
        endpoints,
        timeout,
        default_passes,
    )
    .await;
    (signals, ms)
}

async fn collect_google_clean_signals_with_home_passes(
    client: &reqwest::Client,
    home_http1_client: Option<&reqwest::Client>,
    endpoints: &GoogleCnEndpoints,
    timeout: Duration,
    home_passes: usize,
) -> (GoogleCleanSignals, Option<f64>, bool) {
    let required_passes = home_passes.max(1);
    let google_fut = async {
        let started = Instant::now();
        match client.get(&endpoints.google_url).timeout(timeout).send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
                let loc_header = resp
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(ToString::to_string);
                let final_url = resp.url().to_string();
                let redirect_loc = loc_header.or_else(|| {
                    if is_google_sorry_or_cn_location(&final_url) {
                        Some(final_url)
                    } else {
                        None
                    }
                });
                let _ = drain_capped_body(resp, 16 * 1024).await;
                (Some(status), redirect_loc, Some(round2(elapsed_ms)))
            }
            Err(_) => (None, None, None),
        }
    };

    let google_home_fut = async {
        let Some(ref initial_url) = endpoints.google_home_url else {
            return GoogleHomeProbeOutcome::Skipped;
        };
        let initial_is_loopback = is_loopback_url(initial_url);

        // Strict mode (`required_passes >= 3`) expands total home probe budget to 10s with a 3.5s
        // per-pass budget. For loopback unit tests with smaller explicit timeout (< 5s), honor the
        // caller's short timeout so timeout tests complete quickly.
        let total_budget = if required_passes >= 3 {
            if initial_is_loopback && timeout < Duration::from_secs(5) {
                timeout
            } else {
                timeout.max(Duration::from_secs(10))
            }
        } else {
            timeout
        };
        let per_pass_budget = if required_passes >= 3 {
            Duration::from_millis(3500).min(total_budget)
        } else if required_passes == 2 {
            (total_budget / 2)
                .max(Duration::from_millis(1500))
                .min(total_budget)
        } else {
            total_budget
        };

        // For multi-pass checks, prefer a caller-provided proxied HTTP/1.1 zero-pool client; for
        // local loopback targets without an explicit client, build a no-proxy HTTP/1.1 zero-pool
        // client directly. Never bypass an external proxy with an unproxied client.
        let owned_loopback_h1 = if home_http1_client.is_none()
            && required_passes > 1
            && initial_is_loopback
        {
            build_google_home_http1_short_conn_client(None, per_pass_budget).ok()
        } else {
            None
        };
        let using_http1_short_conn = home_http1_client.is_some() || owned_loopback_h1.is_some();
        let active_client = home_http1_client
            .or(owned_loopback_h1.as_ref())
            .unwrap_or(client);

        let started = Instant::now();
        let mut last_status: Option<u16> = None;

        for _pass in 0..required_passes {
            let total_remaining = total_budget.saturating_sub(started.elapsed());
            if total_remaining < Duration::from_millis(250) {
                return GoogleHomeProbeOutcome::IncompletePasses;
            }
            let pass_started = Instant::now();
            let pass_budget = per_pass_budget.min(total_remaining);
            let mut current_url = initial_url.clone();
            let mut pass_completed = false;

            // Walk up to 3 manual hops under the pass budget so intermediate 302s cannot hide
            // a `google.com.hk` / `pref=hkredirect` / `/sorry/` redirect.
            for hop in 0..=3 {
                let remaining = pass_budget
                    .saturating_sub(pass_started.elapsed())
                    .min(total_budget.saturating_sub(started.elapsed()));
                if remaining < Duration::from_millis(200) {
                    return GoogleHomeProbeOutcome::IncompletePasses;
                }
                let mut req = active_client
                    .get(&current_url)
                    .header(reqwest::header::USER_AGENT, PROBE_BROWSER_UA)
                    .header(ACCEPT_LANGUAGE, "en-US,en;q=0.9")
                    .header(COOKIE, "SOCS=CAI")
                    .timeout(remaining);
                if using_http1_short_conn {
                    req = req.header(CONNECTION, "close");
                }
                let Ok(resp) = req.send().await else {
                    return GoogleHomeProbeOutcome::IncompletePasses;
                };

                let status = resp.status().as_u16();
                let loc_header = resp
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(ToString::to_string);
                let final_url = resp.url().to_string();

                if let Some(ref loc) = loc_header {
                    if is_google_sorry_or_cn_location(loc) {
                        return GoogleHomeProbeOutcome::ConfirmedRestricted {
                            status: Some(status),
                            redirect_location: Some(loc.clone()),
                        };
                    }
                }
                if is_google_sorry_or_cn_location(&final_url) {
                    return GoogleHomeProbeOutcome::ConfirmedRestricted {
                        status: Some(status),
                        redirect_location: Some(final_url),
                    };
                }
                if matches!(status, 403 | 429 | 451) {
                    return GoogleHomeProbeOutcome::ConfirmedRestricted {
                        status: Some(status),
                        redirect_location: loc_header,
                    };
                }
                if status >= 500 {
                    return GoogleHomeProbeOutcome::ServerError { status };
                }

                let drain_remaining = pass_budget
                    .saturating_sub(pass_started.elapsed())
                    .min(total_budget.saturating_sub(started.elapsed()));
                if drain_remaining > Duration::from_millis(50) {
                    let _ = tokio::time::timeout(
                        drain_remaining,
                        drain_capped_body(resp, 16 * 1024),
                    )
                    .await;
                }

                last_status = Some(status);

                if matches!(status, 301 | 302 | 303 | 307 | 308) && hop < 3 {
                    if let Some(ref loc) = loc_header {
                        let joined = Url::parse(&current_url)
                            .ok()
                            .and_then(|base| base.join(loc.trim()).ok())
                            .map(|u| u.to_string());
                        let next_url = joined.unwrap_or_else(|| loc.clone());
                        if (next_url.starts_with("http://") || next_url.starts_with("https://"))
                            && (!initial_is_loopback || is_loopback_url(&next_url))
                        {
                            current_url = next_url;
                            continue;
                        }
                    }
                }
                pass_completed = true;
                break;
            }

            if !pass_completed {
                return GoogleHomeProbeOutcome::IncompletePasses;
            }
        }

        GoogleHomeProbeOutcome::AllPassesClean { last_status }
    };

    let yt_fut = async {
        let Some(ref url) = endpoints.youtube_url else {
            return None;
        };
        fetch_youtube_gl(client, url, timeout).await
    };

    let ai_fut = async {
        let Some(ref url) = endpoints.ai_studio_url else {
            return (None, None, None);
        };
        let Ok(resp) = client.get(url).timeout(timeout).send().await else {
            return (None, None, None);
        };
        let status = resp.status().as_u16();
        let loc_header = resp
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let final_url = resp.url().to_string();
        let redirect_loc = loc_header.or_else(|| {
            if is_ai_studio_restricted_location(&final_url) {
                Some(final_url)
            } else {
                None
            }
        });
        let redirect_restricted = redirect_loc
            .as_deref()
            .is_some_and(is_ai_studio_restricted_location);
        if matches!(status, 403 | 451) || redirect_restricted {
            return (Some(status), redirect_loc, Some(String::new()));
        }
        match drain_capped_body(resp, 64 * 1024).await {
            Ok(bytes) => {
                let body = String::from_utf8_lossy(&bytes).into_owned();
                (Some(status), redirect_loc, Some(body))
            }
            Err(_) => (None, None, None),
        }
    };

    let cf_fut = async {
        let Some(ref url) = endpoints.cf_trace_url else {
            return None;
        };
        let Ok(resp) = client.get(url).timeout(timeout).send().await else {
            return None;
        };
        let bytes = drain_capped_body(resp, 16 * 1024)
            .await
            .unwrap_or_default();
        let body = String::from_utf8_lossy(&bytes);
        parse_cloudflare_trace_loc(&body)
    };

    let (
        (google_204_status, google_204_redirect, google_ms),
        google_home_outcome,
        yt_gl,
        (ai_status, ai_redirect, ai_body),
        cf_loc,
    ) = tokio::join!(google_fut, google_home_fut, yt_fut, ai_fut, cf_fut);

    let (google_home_status, google_home_redirect, home_incomplete) = match google_home_outcome {
        GoogleHomeProbeOutcome::Skipped => (None, None, false),
        GoogleHomeProbeOutcome::AllPassesClean { last_status } => (last_status, None, false),
        GoogleHomeProbeOutcome::ConfirmedRestricted {
            status,
            redirect_location,
        } => (status, redirect_location, false),
        GoogleHomeProbeOutcome::ServerError { status } => (Some(status), None, false),
        GoogleHomeProbeOutcome::IncompletePasses => (None, None, true),
    };

    let google_redirect_location = if google_204_redirect
        .as_deref()
        .is_some_and(is_google_sorry_or_cn_location)
    {
        google_204_redirect
    } else if google_home_redirect
        .as_deref()
        .is_some_and(is_google_sorry_or_cn_location)
    {
        google_home_redirect
    } else {
        google_204_redirect.or(google_home_redirect)
    };

    let google_status = match (google_204_status, google_home_status) {
        (_, Some(s)) if matches!(s, 403 | 429 | 451) || s >= 500 => Some(s),
        (Some(s), _) => Some(s),
        (None, home) => home,
    };

    let signals = GoogleCleanSignals {
        google_status,
        google_redirect_location,
        yt_gl,
        ai_studio_status: ai_status,
        ai_studio_redirect_location: ai_redirect,
        ai_studio_body_snippet: ai_body,
        cf_loc,
    };

    (signals, google_ms, home_incomplete)
}

/// Lightweight live Google cleanliness probe for exit-IP diagnostics.
/// Uses ONLY the caller-supplied proxied `client` and never creates an unproxied client.
pub async fn probe_live_google_cleanliness(
    client: &reqwest::Client,
    timeout: Duration,
) -> GoogleCleanAssessment {
    let effective_timeout = timeout.max(Duration::from_millis(500));
    let endpoints = GoogleCnEndpoints::default();
    let (signals, _, home_incomplete) = collect_google_clean_signals_with_home_passes(
        client,
        None,
        &endpoints,
        effective_timeout,
        2,
    )
    .await;
    let mut assessment = evaluate_google_cleanliness(&signals);
    if home_incomplete && assessment.google_clean {
        assessment.google_clean = false;
        assessment.reasons.push("no_google_ground_truth".to_string());
    }
    assessment
}

/// Execute an L1 Google region cleanliness probe across injectable Google, Google Home,
/// YouTube, AI Studio, and Cloudflare trace endpoints. The supplied `client` should disable
/// auto-redirects (`Policy::none()`) so 302 redirects to `google.cn`, `/sorry/`, or AI Studio
/// `available_regions` are captured directly; final URL host/path is also inspected as a fallback.
pub async fn run_google_cn_probe(
    client: &reqwest::Client,
    node_id: &str,
    def: &ProbeDefinition,
    endpoints: Option<&GoogleCnEndpoints>,
) -> ProbeResultRecord {
    let owned_ep = match endpoints {
        Some(ep) => ep.clone(),
        None => GoogleCnEndpoints::from_probe_definition(def),
    };
    let default_passes = if owned_ep
        .google_home_url
        .as_deref()
        .is_some_and(is_loopback_url)
    {
        1
    } else {
        2
    };
    run_google_cn_probe_with_home_passes(
        client,
        None,
        node_id,
        def,
        Some(&owned_ep),
        default_passes,
    )
    .await
}

/// Execute an L1 Google region cleanliness probe with explicit `home_passes` independent
/// short-connection passes against `www.google.com/` (and optional dedicated HTTP/1.1 zero-pool
/// `home_http1_client`).
///
/// Strict anti-false-green semantics:
/// - Any single pass catching a CN/HK redirect, `/sorry/` gate, or 403/429/451 restriction
///   immediately short-circuits to `google_clean = Some(false)`.
/// - All `home_passes` passes MUST complete without timeout/disconnect to emit `google_clean = Some(true)`.
/// - If any pass times out or disconnects before completing all `home_passes` and no other endpoint
///   confirmed a denial, the probe downgrades to `no_google_ground_truth` (`google_clean = Some(false)`
///   with `Inconclusive` classification) instead of emitting a false-green pass.
pub async fn run_google_cn_probe_with_home_passes(
    client: &reqwest::Client,
    home_http1_client: Option<&reqwest::Client>,
    node_id: &str,
    def: &ProbeDefinition,
    endpoints: Option<&GoogleCnEndpoints>,
    home_passes: usize,
) -> ProbeResultRecord {
    let owned_ep = match endpoints {
        Some(ep) => ep.clone(),
        None => GoogleCnEndpoints::from_probe_definition(def),
    };
    let timeout = Duration::from_millis(def.timeout_ms.max(500));

    let (signals, google_ms, home_incomplete) = collect_google_clean_signals_with_home_passes(
        client,
        home_http1_client,
        &owned_ep,
        timeout,
        home_passes,
    )
    .await;
    let mut assessment = evaluate_google_cleanliness(&signals);
    if home_incomplete && assessment.google_clean {
        assessment.google_clean = false;
        assessment
            .reasons
            .push("no_google_ground_truth".to_string());
    }

    let mut unlocked_map = HashMap::new();
    unlocked_map.insert("google_clean".to_string(), assessment.google_clean);
    if owned_ep.ai_studio_url.is_some()
        && (signals.ai_studio_status.is_some() || signals.ai_studio_redirect_location.is_some())
    {
        // A node that fails Google cleanliness (google.cn / /sorry/ / YouTube CN/HK)
        // must NEVER report Gemini / AI Studio as unlocked.
        let gemini_ok = assessment.google_clean && !assessment.ai_studio_restricted;
        unlocked_map.insert("gemini_aistudio".to_string(), gemini_ok);
        unlocked_map.insert("gemini".to_string(), gemini_ok);
    }

    let detail = if assessment.reasons.is_empty() {
        Some(format!(
            "google_clean={}, google_risk_mismatch={}, cf_loc={}, yt_gl={}",
            assessment.google_clean,
            assessment.google_risk_mismatch,
            assessment.cf_loc.as_deref().unwrap_or("NONE"),
            assessment.yt_gl.as_deref().unwrap_or("NONE"),
        ))
    } else {
        Some(format!(
            "google_clean={}, google_risk_mismatch={}, reasons=[{}]",
            assessment.google_clean,
            assessment.google_risk_mismatch,
            assessment.reasons.join("; ")
        ))
    };

    ProbeResultRecord {
        node_id: node_id.to_string(),
        probe_id: def.id.clone(),
        tested_at: now_rfc3339(),
        ok: assessment.google_clean,
        latency_ms: google_ms,
        cf_loc: assessment.cf_loc,
        yt_gl: assessment.yt_gl,
        google_clean: Some(assessment.google_clean),
        unlocked_map,
        detail,
        ..Default::default()
    }
}

// ============================================================================
// L1: Custom Site / AI Service Regex Unlock Probe
// ============================================================================

/// Infer a canonical unlocked-site map key for a probe definition (e.g. `"chatgpt"`, `"claude"`, `"windsurf"`).
pub fn infer_unlock_site_key(def: &ProbeDefinition) -> String {
    let lower_id = def.id.trim().to_ascii_lowercase();
    if let Some(rest) = lower_id.strip_prefix("builtin_unlock_") {
        if !rest.is_empty() {
            return rest.to_string();
        }
    }
    if let Some(rest) = lower_id.strip_prefix("unlock_") {
        if !rest.is_empty() {
            return rest.to_string();
        }
    }

    if let Ok(parsed) = Url::parse(def.target_url.trim()) {
        if let Some(host) = parsed.host_str() {
            let h = host.to_ascii_lowercase();
            if h.contains("chatgpt.com") || h.contains("openai.com") {
                return "chatgpt".to_string();
            }
            if h.contains("claude.ai") || h.contains("anthropic.com") {
                return "claude".to_string();
            }
            if h.contains("windsurf.com")
                || h.contains("codeium.com")
                || h.contains("codeiumdata.com")
                || h.contains("exafunction.com")
            {
                return "windsurf".to_string();
            }
            if h.contains("devin.ai") || h.contains("cognition.ai") {
                return "devin".to_string();
            }
            if h.contains("gemini.google.com")
                || h.contains("aistudio.google.com")
                || h.contains("generativelanguage.googleapis.com")
            {
                return "gemini".to_string();
            }
        }
    }

    if !lower_id.is_empty() {
        lower_id
    } else {
        "custom_unlock".to_string()
    }
}

fn is_ai_trace_country_blocked(loc: &str) -> bool {
    AI_TRACE_BLOCKED_COUNTRIES
        .iter()
        .any(|code| loc.eq_ignore_ascii_case(code))
}

const CLAUDE_GEO_BLOCK_MARKERS: &[&str] = &[
    "not available in your country",
    "not available in your region",
    "country is not supported",
    "region is not supported",
    "location is not supported",
    "user location is not supported",
    "unsupported_country",
    "unsupported_region",
    "unavailable in your country",
    "access denied",
    "challenge-platform",
    "enable javascript and cookies",
    "sorry, you have been blocked",
];

#[allow(dead_code)]
fn evaluate_claude_semantic_unlock(
    trace_loc: Option<&str>,
    api_status: Option<u16>,
    api_body: Option<&str>,
) -> (bool, String) {
    evaluate_claude_code_semantic_unlock(
        trace_loc,
        api_status,
        api_body,
        api_status,
        api_body,
        &IpPuritySignals::default(),
    )
}

/// Real-world Claude / Claude Code semantic evaluator:
/// 1. `claude.ai/cdn-cgi/trace` country (plus IP purity country fallback) must not be geo-blocked.
/// 2. `POST api.anthropic.com/v1/messages` AND `GET api.anthropic.com/v1/models` must return true
///    Anthropic 401/400 JSON auth error (rejecting 403/451/CF HTML challenge/geo-block).
/// 3. Multi-source IP purity blocks high-risk proxy/Tor/abuse IPs (`proxy_risk`) and marks
///    hosting/IDC IPs as `datacenter` advisory so users clearly see Claude Code ban risk.
pub fn evaluate_claude_code_semantic_unlock(
    trace_loc: Option<&str>,
    messages_status: Option<u16>,
    messages_body: Option<&str>,
    models_status: Option<u16>,
    models_body: Option<&str>,
    ip: &IpPuritySignals,
) -> (bool, String) {
    let normalized_trace = trace_loc.and_then(normalize_country_code);
    let ip_cc = ip.country_code.as_deref().and_then(normalize_country_code);
    let trace_blocked = normalized_trace
        .as_deref()
        .is_some_and(is_ai_trace_country_blocked);
    // If Cloudflare trace itself succeeded with a permitted region (e.g. DNS-routed unlock),
    // trust the Claude edge trace country; if trace failed/empty, fall back to IP country.
    let geo_blocked = trace_blocked
        || (normalized_trace.is_none()
            && ip_cc.as_deref().is_some_and(is_ai_trace_country_blocked));

    let check_anthropic_endpoint = |status_opt: Option<u16>, body_opt: Option<&str>| -> (bool, String) {
        match status_opt {
            Some(status) => {
                let body_lower = body_opt.unwrap_or("").to_ascii_lowercase();
                let cf_or_geo = CLAUDE_GEO_BLOCK_MARKERS
                    .iter()
                    .any(|m| body_lower.contains(m))
                    || body_lower.contains("just a moment")
                    || body_lower.contains("cf-challenge")
                    || body_lower.contains("attention required")
                    || body_lower.contains("request not allowed");
                let looks_anthropic_auth_json = body_lower.contains("authentication_error")
                    || body_lower.contains("x-api-key")
                    || body_lower.contains("invalid_request_error")
                    || body_lower.contains("\"type\":\"error\"")
                    || body_lower.contains("\"type\": \"error\"");
                if matches!(status, 403 | 429 | 451) || cf_or_geo {
                    (false, format!("blocked(status={status},geo={cf_or_geo})"))
                } else if matches!(status, 401 | 400)
                    && (looks_anthropic_auth_json || body_opt.unwrap_or("").trim().is_empty())
                {
                    (true, format!("ok(status={status})"))
                } else if matches!(status, 401 | 400) {
                    (false, format!("non_anthropic_body(status={status})"))
                } else {
                    (false, format!("unexpected_status({status})"))
                }
            }
            None => (false, "request_failed".to_string()),
        }
    };

    let (msg_ok, msg_reason) = check_anthropic_endpoint(messages_status, messages_body);
    let (models_ok, models_reason) = check_anthropic_endpoint(models_status, models_body);
    let api_ok = msg_ok && models_ok;

    let risk_level = if ip.ip_risk_level.trim().is_empty() {
        "unknown"
    } else {
        ip.ip_risk_level.as_str()
    };
    let is_proxy_risk = risk_level == "proxy_risk";
    let unlocked = !geo_blocked && api_ok && !is_proxy_risk;

    let reason = if geo_blocked {
        "geo_blocked"
    } else if !api_ok {
        "api_blocked_or_unreachable"
    } else if is_proxy_risk {
        "high_risk_proxy_ip"
    } else if risk_level == "datacenter" {
        "ok_datacenter_advisory"
    } else if risk_level == "clean" {
        "ok_clean"
    } else {
        "ok_ip_risk_unavailable"
    };

    let detail = format!(
        "semantic_claude: unlocked={unlocked}, reason={reason}, trace_loc={}, trace_blocked={trace_blocked}, api={msg_reason}, models={models_reason}, ip_risk={risk_level}, flags=[{}], asn={}",
        normalized_trace.as_deref().unwrap_or("NONE"),
        ip.ip_risk_flags.as_deref().unwrap_or(""),
        ip.ip_asn.as_deref().unwrap_or("NONE"),
    );
    (unlocked, detail)
}

const CHATGPT_AB_BLOCK_MARKERS: &[&str] = &[
    "unsupported_country_region_territory",
    "unsupported_country",
    "not available in your country",
    "not available in your region",
    "just a moment",
    "attention required",
    "cf-challenge",
    "challenge-platform",
    "enable javascript and cookies",
    "sorry, you have been blocked",
];

#[allow(dead_code)]
fn evaluate_chatgpt_semantic_unlock(
    trace_loc: Option<&str>,
    api_status: Option<u16>,
    api_body: Option<&str>,
) -> (bool, String) {
    evaluate_chatgpt_semantic_unlock_with_ab(trace_loc, api_status, api_body, Some(200), None)
}

fn evaluate_chatgpt_semantic_unlock_with_ab(
    trace_loc: Option<&str>,
    api_status: Option<u16>,
    api_body: Option<&str>,
    ab_status: Option<u16>,
    ab_body: Option<&str>,
) -> (bool, String) {
    let normalized_loc = trace_loc.and_then(normalize_country_code);
    let trace_blocked = normalized_loc
        .as_deref()
        .is_some_and(is_ai_trace_country_blocked);

    let (api_ok, api_reason) = match api_status {
        Some(status) => {
            let body_lower = api_body.unwrap_or("").to_ascii_lowercase();
            let geo_blocked = body_lower.contains("unsupported_country_region_territory")
                || body_lower.contains("unsupported_country");
            if matches!(status, 403 | 451) || geo_blocked {
                (
                    false,
                    format!("blocked(status={status},geo={geo_blocked})"),
                )
            } else if status == 401 {
                (true, "ok(status=401)".to_string())
            } else {
                (false, format!("unexpected_status({status})"))
            }
        }
        None => (false, "request_failed".to_string()),
    };

    let (ab_ok, ab_reason) = match ab_status {
        Some(status) => {
            let body_lower = ab_body.unwrap_or("").to_ascii_lowercase();
            let geo_blocked = CHATGPT_AB_BLOCK_MARKERS
                .iter()
                .any(|marker| body_lower.contains(marker));
            if status == 451 || geo_blocked {
                (
                    false,
                    format!("blocked(status={status},geo={geo_blocked})"),
                )
            } else if status == 429 {
                (false, "rate_limited(status=429)".to_string())
            } else if status >= 500 {
                (false, format!("server_error(status={status})"))
            } else if (200..500).contains(&status) {
                (true, format!("ok(status={status})"))
            } else {
                (false, format!("unexpected_status({status})"))
            }
        }
        None => (false, "request_failed".to_string()),
    };

    let unlocked = !trace_blocked && api_ok && ab_ok;
    let detail = format!(
        "semantic_chatgpt: unlocked={unlocked}, trace_loc={}, trace_blocked={trace_blocked}, api={api_reason}, ab={ab_reason}",
        normalized_loc.as_deref().unwrap_or("NONE"),
    );
    (unlocked, detail)
}

/// Real-world ChatGPT / Codex semantic evaluator:
/// 1. `chatgpt.com/cdn-cgi/trace` country must not be geo-blocked.
/// 2. `GET api.openai.com/v1/models` must return `401` (not 403/451/unsupported_country).
/// 3. `GET chatgpt.com/backend-api/codex/usage` (true Codex backend) must return `401`/`200`
///    without Cloudflare challenge or 403/429/451 regional blocking.
/// 4. Multi-source IP purity flags `proxy_risk` as blocked and `datacenter` as advisory.
pub fn evaluate_chatgpt_codex_semantic_unlock(
    trace_loc: Option<&str>,
    api_status: Option<u16>,
    api_body: Option<&str>,
    codex_status: Option<u16>,
    codex_body: Option<&str>,
    ip: &IpPuritySignals,
) -> (bool, String) {
    let normalized_loc = trace_loc.and_then(normalize_country_code);
    let ip_cc = ip.country_code.as_deref().and_then(normalize_country_code);
    let trace_blocked = normalized_loc
        .as_deref()
        .is_some_and(is_ai_trace_country_blocked);
    let geo_blocked = trace_blocked
        || (normalized_loc.is_none()
            && ip_cc.as_deref().is_some_and(is_ai_trace_country_blocked));

    let (api_ok, api_reason) = match api_status {
        Some(status) => {
            let body_lower = api_body.unwrap_or("").to_ascii_lowercase();
            let body_geo = body_lower.contains("unsupported_country_region_territory")
                || body_lower.contains("unsupported_country");
            if matches!(status, 403 | 451) || body_geo {
                (false, format!("blocked(status={status},geo={body_geo})"))
            } else if status == 401 {
                (true, "ok(status=401)".to_string())
            } else {
                (false, format!("unexpected_status({status})"))
            }
        }
        None => (false, "request_failed".to_string()),
    };

    let (codex_ok, codex_reason) = match codex_status {
        Some(status) => {
            let body_lower = codex_body.unwrap_or("").to_ascii_lowercase();
            let marker_blocked = CHATGPT_AB_BLOCK_MARKERS
                .iter()
                .any(|marker| body_lower.contains(marker));
            if matches!(status, 403 | 429 | 451) || marker_blocked {
                (
                    false,
                    format!("blocked(status={status},marker={marker_blocked})"),
                )
            } else if status >= 500 {
                (false, format!("server_error(status={status})"))
            } else if matches!(status, 200 | 401) {
                (true, format!("ok(status={status})"))
            } else {
                (false, format!("unexpected_status({status})"))
            }
        }
        None => (false, "request_failed".to_string()),
    };

    let risk_level = if ip.ip_risk_level.trim().is_empty() {
        "unknown"
    } else {
        ip.ip_risk_level.as_str()
    };
    let is_proxy_risk = risk_level == "proxy_risk";
    let unlocked = !geo_blocked && api_ok && codex_ok && !is_proxy_risk;

    let reason = if geo_blocked {
        "geo_blocked"
    } else if !api_ok || !codex_ok {
        "api_or_codex_blocked"
    } else if is_proxy_risk {
        "high_risk_proxy_ip"
    } else if risk_level == "datacenter" {
        "ok_datacenter_advisory"
    } else if risk_level == "clean" {
        "ok_clean"
    } else {
        "ok_ip_risk_unavailable"
    };

    let detail = format!(
        "semantic_chatgpt: unlocked={unlocked}, reason={reason}, trace_loc={}, trace_blocked={trace_blocked}, api={api_reason}, codex={codex_reason}, ip_risk={risk_level}, flags=[{}], asn={}",
        normalized_loc.as_deref().unwrap_or("NONE"),
        ip.ip_risk_flags.as_deref().unwrap_or(""),
        ip.ip_asn.as_deref().unwrap_or("NONE"),
    );
    (unlocked, detail)
}

#[allow(dead_code)]
fn evaluate_gemini_semantic_unlock(
    api_status: Option<u16>,
    api_body: Option<&str>,
    aistudio_status: Option<u16>,
    aistudio_location: Option<&str>,
    aistudio_body: Option<&str>,
) -> (bool, String) {
    evaluate_gemini_antigravity_semantic_unlock(
        aistudio_status,
        aistudio_location,
        aistudio_body,
        api_status,
        api_body,
        None,
        None,
        None,
        &IpPuritySignals::default(),
    )
}

/// Real-world Gemini / Antigravity semantic evaluator (no fake `API_KEY_INVALID` false greens):
/// 1. Hard-fails whenever Google cleanliness failed (`google_clean == Some(false)`), YouTube `yt_gl`
///    or CF/IP country falls into Google AI blocked jurisdictions (`CN/HK/MO/RU/BY/KP/IR/SY/CU`).
/// 2. `GET https://gemini.google.com/app` must return HTTP 200 without regional redirect/block
///    markers and contain live Gemini app eligibility markers (`45631641` or `WIZ_global_data` /
///    `SNlM0e` / `cfb2h`).
/// 3. `POST https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist` (Antigravity / Cloud
///    Code backend) must return `401 UNAUTHENTICATED` (rejecting 403/451/location-not-supported).
/// 4. Multi-source IP purity flags `proxy_risk` as blocked and `datacenter` as advisory.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_gemini_antigravity_semantic_unlock(
    gemini_app_status: Option<u16>,
    gemini_app_final_url: Option<&str>,
    gemini_app_body: Option<&str>,
    cloudcode_status: Option<u16>,
    cloudcode_body: Option<&str>,
    google_clean: Option<bool>,
    yt_gl: Option<&str>,
    cf_loc: Option<&str>,
    ip: &IpPuritySignals,
) -> (bool, String) {
    let norm_yt = yt_gl.and_then(normalize_country_code);
    let norm_cf = cf_loc.and_then(normalize_country_code);
    let norm_ip_cc = ip.country_code.as_deref().and_then(normalize_country_code);

    let google_dirty = google_clean == Some(false);
    let yt_blocked = norm_yt
        .as_deref()
        .is_some_and(is_ai_trace_country_blocked);
    // Conservative regional check: if Google/YouTube didn't confirm an allowed region, block
    // when Cloudflare or IP geolocation points to CN/HK/etc.
    let cf_or_ip_blocked = norm_cf
        .as_deref()
        .is_some_and(is_ai_trace_country_blocked)
        || norm_ip_cc
            .as_deref()
            .is_some_and(is_ai_trace_country_blocked);
    let geo_blocked = google_dirty || yt_blocked || (norm_yt.is_none() && cf_or_ip_blocked);

    let (app_ok, app_reason, app_redirect_kind) = match gemini_app_status {
        Some(status) => {
            let final_url = gemini_app_final_url.unwrap_or("");
            let body = gemini_app_body.unwrap_or("");
            let body_lower = body.to_ascii_lowercase();
            let final_lower = final_url.to_ascii_lowercase();
            let redirect_kind = classify_gemini_restricted_redirect_kind(final_url);
            let url_restricted = redirect_kind.is_some();
            let is_auth_or_consent_wall = !url_restricted
                && (final_lower.contains("://accounts.google.com")
                    || final_lower.contains("://consent.google.com")
                    || final_lower.contains("/servicelogin"));
            let body_restricted = AI_STUDIO_GEO_BLOCK_MARKERS
                .iter()
                .any(|m| body_lower.contains(m));
            // Real Gemini web app shell exposes eligibility flag `45631641` / `WIZ_global_data`
            // / `SNlM0e` / `cfb2h` in supported regions.
            let has_eligibility_marker = body.contains("45631641")
                || body.contains("SNlM0e")
                || body.contains("cfb2h")
                || (body.contains("WIZ_global_data") && body.contains("gemini.google.com"));

            if matches!(status, 403 | 429 | 451) || url_restricted || body_restricted {
                (
                    false,
                    format!("blocked(status={status},url={url_restricted},body={body_restricted})"),
                    redirect_kind,
                )
            } else if is_auth_or_consent_wall {
                (false, format!("auth_or_consent_wall(status={status})"), None)
            } else if status == 200 && has_eligibility_marker {
                (true, "ok(status=200,eligible)".to_string(), None)
            } else if status == 200 {
                (false, "missing_gemini_eligibility_marker".to_string(), None)
            } else {
                (false, format!("unexpected(status={status})"), None)
            }
        }
        None => {
            let err_tag = gemini_app_body
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match err_tag {
                Some(tag) => (false, format!("request_failed({tag})"), None),
                None => (false, "request_failed".to_string(), None),
            }
        }
    };

    let (cc_ok, cc_reason) = match cloudcode_status {
        Some(status) => {
            let body = cloudcode_body.unwrap_or("");
            let body_lower = body.to_ascii_lowercase();
            let loc_blocked = matches!(status, 403 | 451)
                || body_lower.contains("location is not supported")
                || body_lower.contains("user location is not supported")
                || body_lower.contains("failed_precondition")
                || body_lower.contains("permission_denied");
            let unauth_ok = status == 401
                && (body_lower.contains("unauthenticated")
                    || body_lower.contains("authentication credential")
                    || body.trim().is_empty());
            if loc_blocked {
                (false, format!("blocked(status={status})"))
            } else if unauth_ok {
                (true, "ok(status=401)".to_string())
            } else {
                (false, format!("unexpected(status={status})"))
            }
        }
        None => (false, "request_failed".to_string()),
    };

    let risk_level = if ip.ip_risk_level.trim().is_empty() {
        "unknown"
    } else {
        ip.ip_risk_level.as_str()
    };
    let is_proxy_risk = risk_level == "proxy_risk";
    let unlocked = !geo_blocked && app_ok && cc_ok && !is_proxy_risk;

    let reason = if geo_blocked {
        if google_dirty {
            "google_cn_restricted"
        } else {
            "geo_blocked"
        }
    } else if !app_ok || !cc_ok {
        "gemini_or_antigravity_blocked"
    } else if is_proxy_risk {
        "high_risk_proxy_ip"
    } else if risk_level == "datacenter" {
        "ok_datacenter_advisory"
    } else if risk_level == "clean" {
        "ok_clean"
    } else {
        "ok_ip_risk_unavailable"
    };

    let app_redirect_kind_segment = app_redirect_kind
        .map(|kind| format!(", app_redirect_kind={kind}"))
        .unwrap_or_default();
    let detail = format!(
        "semantic_gemini: unlocked={unlocked}, reason={reason}, app={app_reason}{app_redirect_kind_segment}, cloudcode={cc_reason}, google_clean={}, yt_gl={}, cf_loc={}, ip_risk={risk_level}, flags=[{}], asn={}",
        google_clean.map(|b| b.to_string()).unwrap_or_else(|| "NONE".to_string()),
        norm_yt.as_deref().unwrap_or("NONE"),
        norm_cf.as_deref().unwrap_or("NONE"),
        ip.ip_risk_flags.as_deref().unwrap_or(""),
        ip.ip_asn.as_deref().unwrap_or("NONE"),
    );
    (unlocked, detail)
}

/// Aggregated exit-IP purity / risk intelligence collected from dual credential-free sources
/// (`api.ipquery.io` + `ip-api.com`) strictly through the caller's proxied HTTP client.
/// Never stores plaintext exit IP addresses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpPuritySignals {
    pub country_code: Option<String>,
    pub ip_clean: Option<bool>,
    pub ip_risk_level: String, // "clean" | "datacenter" | "proxy_risk" | "unknown"
    pub ip_asn: Option<String>,
    pub ip_risk_flags: Option<String>,
    pub risk_score: Option<u32>,
    pub sources_used: Vec<&'static str>,
}

/// Captured response signals from `POST https://server.codeium.com/.../GetChatMessage`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WindsurfApiResponseSignals {
    pub status: Option<u16>,
    pub via_header: Option<String>,
    pub has_accept_post: bool,
    pub content_type: Option<String>,
    pub body: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct IpQuerySourceData {
    country_code: Option<String>,
    asn: Option<String>,
    is_proxy: Option<bool>,
    is_vpn: Option<bool>,
    is_tor: Option<bool>,
    is_datacenter: Option<bool>,
    risk_score: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct IpApiSourceData {
    country_code: Option<String>,
    asn: Option<String>,
    proxy: Option<bool>,
    hosting: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct IpInfoSourceData {
    country_code: Option<String>,
    asn: Option<String>,
    hostname: Option<String>,
}

const KNOWN_DATACENTER_ORG_KEYWORDS: &[&str] = &[
    "amazon",
    "aws",
    "google cloud",
    "microsoft azure",
    "digitalocean",
    "vultr",
    "choopa",
    "constant company",
    "linode",
    "akamai",
    "ovh",
    "hetzner",
    "contabo",
    "oracle cloud",
    "alibaba",
    "aliyun",
    "tencent cloud",
    "huawei cloud",
    "cloudflare",
    "dmit",
    "bage cloud",
    "akile",
    "akari networks",
    "hostinger",
    "datacamp",
    "m247",
    "zenlayer",
    "racknerd",
    "colocrossing",
    "cogent",
];

fn is_known_datacenter_asn_text(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    KNOWN_DATACENTER_ORG_KEYWORDS
        .iter()
        .any(|kw| lower.contains(kw))
}

fn is_residential_rdns_hostname(hostname: &str) -> bool {
    let lower = hostname.to_ascii_lowercase();
    [
        "dynamic",
        ".hinet.net",
        ".home.",
        ".dsl.",
        ".adsl.",
        ".fiber.",
        ".ftth.",
        ".cable.",
        ".res.",
        ".broadband.",
        ".comcast.net",
        ".verizon.net",
        ".spectrum.com",
        ".ocn.ne.jp",
        ".bbtec.net",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

const WINDSURF_BLOCK_MARKERS: &[&str] = &[
    "just a moment",
    "attention required",
    "cf-challenge",
    "challenge-platform",
    "enable javascript and cookies",
    "sorry, you have been blocked",
    "not available in your country",
    "not available in your region",
    "unsupported_country",
    "unsupported_region",
    "access denied",
];

fn sanitize_asn_text(raw: &str) -> Option<String> {
    let cleaned_tokens: Vec<String> = raw
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .split_whitespace()
        .filter_map(|tok| {
            let trimmed = tok.trim_matches(|c: char| matches!(c, '[' | ']' | '(' | ')' | ',' | ';' | ':'));
            if trimmed.parse::<std::net::IpAddr>().is_ok() {
                None
            } else {
                Some(tok.to_string())
            }
        })
        .collect();
    let cleaned = cleaned_tokens.join(" ");
    if cleaned.is_empty() {
        return None;
    }
    Some(cleaned)
}

fn starts_with_ascii_as(s: &str) -> bool {
    s.as_bytes()
        .get(..2)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"as"))
}

fn normalize_asn_prefix(raw: &str) -> String {
    let mut parts = raw.splitn(2, ' ');
    let first = parts.next().unwrap_or("");
    let rest = parts.next().map(str::trim).unwrap_or("");

    let mut stripped = first;
    while starts_with_ascii_as(stripped) {
        let tail = &stripped[2..];
        if !tail.is_empty()
            && (tail.bytes().all(|b| b.is_ascii_digit()) || starts_with_ascii_as(tail))
        {
            stripped = tail;
        } else {
            break;
        }
    }

    let norm_first = if !stripped.is_empty() && stripped.bytes().all(|b| b.is_ascii_digit()) {
        format!("AS{stripped}")
    } else {
        first.to_string()
    };

    if rest.is_empty() {
        norm_first
    } else {
        format!("{norm_first} {rest}")
    }
}

fn format_asn_label(asn_raw: Option<&str>, org_raw: Option<&str>) -> Option<String> {
    let asn_clean = asn_raw.and_then(sanitize_asn_text).map(|s| normalize_asn_prefix(&s));
    let org_clean = org_raw.and_then(sanitize_asn_text);

    match (asn_clean, org_clean) {
        (Some(asn), Some(org)) => {
            let asn_lower = asn.to_ascii_lowercase();
            let org_lower = org.to_ascii_lowercase();
            if asn_lower.contains(&org_lower) {
                Some(asn)
            } else if org_lower.starts_with(&asn_lower) {
                Some(normalize_asn_prefix(&org))
            } else {
                Some(format!("{asn} {org}"))
            }
        }
        (Some(asn), None) => Some(asn),
        (None, Some(org)) => Some(org),
        (None, None) => None,
    }
}

fn parse_ipquery_json(status: u16, body: &str) -> Option<IpQuerySourceData> {
    if status != 200 {
        return None;
    }
    let val: serde_json::Value = serde_json::from_str(body.trim()).ok()?;
    let risk = val.get("risk").and_then(serde_json::Value::as_object)?;

    let is_proxy = risk.get("is_proxy").and_then(serde_json::Value::as_bool);
    let is_vpn = risk.get("is_vpn").and_then(serde_json::Value::as_bool);
    let is_tor = risk.get("is_tor").and_then(serde_json::Value::as_bool);
    let is_datacenter = risk.get("is_datacenter").and_then(serde_json::Value::as_bool);
    let risk_score = risk.get("risk_score").and_then(|v| {
        v.as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .or_else(|| {
                v.as_f64()
                    .filter(|f| f.is_finite() && *f >= 0.0)
                    .map(|f| f.round() as u32)
            })
    });

    // Reject empty/degraded `risk: {}` objects so missing fields are NEVER mistaken for `false`.
    if is_proxy.is_none()
        && is_vpn.is_none()
        && is_tor.is_none()
        && is_datacenter.is_none()
        && risk_score.is_none()
    {
        return None;
    }

    let country_code = val
        .get("location")
        .and_then(|l| l.get("country_code"))
        .and_then(serde_json::Value::as_str)
        .and_then(normalize_country_code);
    let isp_obj = val.get("isp");
    let asn_raw = isp_obj
        .and_then(|i| i.get("asn"))
        .and_then(serde_json::Value::as_str);
    let org_raw = isp_obj
        .and_then(|i| {
            i.get("org")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .or_else(|| i.get("isp").and_then(serde_json::Value::as_str))
        });

    Some(IpQuerySourceData {
        country_code,
        asn: format_asn_label(asn_raw, org_raw),
        is_proxy,
        is_vpn,
        is_tor,
        is_datacenter,
        risk_score,
    })
}

fn parse_ipapi_json(status: u16, body: &str) -> Option<IpApiSourceData> {
    if status != 200 {
        return None;
    }
    let val: serde_json::Value = serde_json::from_str(body.trim()).ok()?;
    let status_ok = val
        .get("status")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("success"));
    if !status_ok {
        return None;
    }

    let proxy = val.get("proxy").and_then(serde_json::Value::as_bool);
    let hosting = val.get("hosting").and_then(serde_json::Value::as_bool);
    if proxy.is_none() && hosting.is_none() {
        return None;
    }

    let country_code = val
        .get("countryCode")
        .and_then(serde_json::Value::as_str)
        .and_then(normalize_country_code);
    let as_raw = val.get("as").and_then(serde_json::Value::as_str);
    let org_raw = val
        .get("org")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| val.get("isp").and_then(serde_json::Value::as_str));

    Some(IpApiSourceData {
        country_code,
        asn: format_asn_label(as_raw, org_raw),
        proxy,
        hosting,
    })
}

fn parse_ipinfo_json(status: u16, body: &str) -> Option<IpInfoSourceData> {
    if status != 200 {
        return None;
    }
    let val: serde_json::Value = serde_json::from_str(body.trim()).ok()?;
    let country_code = val
        .get("country")
        .and_then(serde_json::Value::as_str)
        .and_then(normalize_country_code);
    let org_raw = val.get("org").and_then(serde_json::Value::as_str);
    let hostname = val
        .get("hostname")
        .and_then(serde_json::Value::as_str)
        .and_then(sanitize_asn_text);
    let asn = format_asn_label(org_raw, None);
    if country_code.is_none() && asn.is_none() && hostname.is_none() {
        return None;
    }
    Some(IpInfoSourceData {
        country_code,
        asn,
        hostname,
    })
}

#[allow(dead_code)]
fn merge_ip_purity_signals(
    ipq: Option<&IpQuerySourceData>,
    ipapi: Option<&IpApiSourceData>,
) -> IpPuritySignals {
    merge_ip_purity_signals_v3(ipq, ipapi, None)
}

fn merge_ip_purity_signals_v3(
    ipq: Option<&IpQuerySourceData>,
    ipapi: Option<&IpApiSourceData>,
    ipinfo: Option<&IpInfoSourceData>,
) -> IpPuritySignals {
    let mut sources_used = Vec::new();
    if ipq.is_some() {
        sources_used.push("ipquery");
    }
    if ipapi.is_some() {
        sources_used.push("ip-api");
    }
    if ipinfo.is_some() {
        sources_used.push("ipinfo");
    }

    if sources_used.is_empty() {
        return IpPuritySignals {
            country_code: None,
            ip_clean: None,
            ip_risk_level: "unknown".to_string(),
            ip_asn: None,
            ip_risk_flags: None,
            risk_score: None,
            sources_used,
        };
    }

    let ipq_cc = ipq.and_then(|d| d.country_code.as_deref());
    let ipapi_cc = ipapi.and_then(|d| d.country_code.as_deref());
    let ipinfo_cc = ipinfo.and_then(|d| d.country_code.as_deref());
    // Conservative union for geo-blocking: if any source flags a blocked country (e.g. HK/CN
    // on broadcast IPs), keep the blocked country code so geo_blocked is never masked.
    let country_code = [ipq_cc, ipapi_cc, ipinfo_cc]
        .into_iter()
        .flatten()
        .find(|c| is_ai_trace_country_blocked(c))
        .or_else(|| ipq_cc.or(ipapi_cc).or(ipinfo_cc))
        .map(ToString::to_string);

    let ip_asn = ipq
        .and_then(|d| d.asn.clone())
        .or_else(|| ipapi.and_then(|d| d.asn.clone()))
        .or_else(|| ipinfo.and_then(|d| d.asn.clone()));
    let risk_score = ipq.and_then(|d| d.risk_score);

    let ipq_proxy_flag = ipq.and_then(|d| d.is_proxy) == Some(true);
    let ipapi_proxy_flag = ipapi.and_then(|d| d.proxy) == Some(true);
    let is_tor_flag = ipq.and_then(|d| d.is_tor) == Some(true);
    let is_vpn_flag = ipq.and_then(|d| d.is_vpn) == Some(true);
    let rdns_is_residential = ipinfo
        .and_then(|d| d.hostname.as_deref())
        .is_some_and(is_residential_rdns_hostname);
    let asn_looks_datacenter = ip_asn
        .as_deref()
        .is_some_and(is_known_datacenter_asn_text)
        && !rdns_is_residential;
    let is_hosting_flag = ipq.and_then(|d| d.is_datacenter) == Some(true)
        || ipapi.and_then(|d| d.hosting) == Some(true)
        || asn_looks_datacenter;

    // Reserve hard `proxy_risk` (red block across all 4 AI services) for authoritative high-risk
    // confirmation (ipquery is_proxy=true, Tor exit, or risk_score >= 80). ip-api.com routinely
    // tags ordinary commercial transit/airport ASNs (e.g. AS38136 Akari with ipquery risk_score=0)
    // as `proxy: true`; classify lone ip-api proxy flags as `datacenter` advisory (ip_clean=false)
    // so usable nodes display an amber IDC warning without false-killing Gemini/ChatGPT/failover.
    let is_proxy_risk = ipq_proxy_flag || is_tor_flag || risk_score.is_some_and(|s| s >= 80);
    let is_datacenter = is_hosting_flag || is_vpn_flag || ipapi_proxy_flag;

    let mut flags: Vec<String> = Vec::new();
    if ipq_proxy_flag {
        flags.push("proxy".to_string());
    } else if ipapi_proxy_flag {
        flags.push("proxy_hint".to_string());
    }
    if is_tor_flag {
        flags.push("tor".to_string());
    }
    if is_vpn_flag {
        flags.push("vpn".to_string());
    }
    if is_hosting_flag {
        flags.push("datacenter".to_string());
    }
    let is_medium_risk_score = risk_score.is_some_and(|s| (50..80).contains(&s));
    if let Some(score) = risk_score {
        if score >= 50 {
            flags.push(format!("risk={score}"));
        }
    }
    let ip_risk_flags = if flags.is_empty() {
        None
    } else {
        Some(flags.join(","))
    };

    let any_proxy_confirmed_false = ipq.is_some_and(|d| d.is_proxy == Some(false))
        || ipapi.is_some_and(|d| d.proxy == Some(false));
    let any_dc_confirmed_false = ipq.is_some_and(|d| d.is_datacenter == Some(false))
        || ipapi.is_some_and(|d| d.hosting == Some(false))
        || rdns_is_residential;

    let (ip_risk_level, ip_clean) = if is_proxy_risk {
        ("proxy_risk".to_string(), Some(false))
    } else if is_datacenter || is_medium_risk_score {
        ("datacenter".to_string(), Some(false))
    } else if any_proxy_confirmed_false && any_dc_confirmed_false {
        ("clean".to_string(), Some(true))
    } else {
        ("unknown".to_string(), None)
    };

    IpPuritySignals {
        country_code,
        ip_clean,
        ip_risk_level,
        ip_asn,
        ip_risk_flags,
        risk_score,
        sources_used,
    }
}

/// Query triple credential-free IP risk sources (`api.ipquery.io` + `ip-api.com` + `ipinfo.io`)
/// concurrently within a strict 4-second overall budget through the caller's proxied `client`.
pub async fn query_ip_purity_signals(client: &reqwest::Client) -> IpPuritySignals {
    let work = async {
        let ipq_fut = async {
            let resp = client
                .get(IPQUERY_JSON_URL)
                .timeout(Duration::from_millis(3500))
                .send()
                .await
                .ok()?;
            let status = resp.status().as_u16();
            let bytes = drain_capped_body(resp, 32 * 1024).await.ok()?;
            let body = String::from_utf8_lossy(&bytes);
            parse_ipquery_json(status, &body)
        };
        let ipapi_fut = async {
            let resp = client
                .get(IPAPI_JSON_URL)
                .timeout(Duration::from_millis(3000))
                .send()
                .await
                .ok()?;
            let status = resp.status().as_u16();
            let bytes = drain_capped_body(resp, 32 * 1024).await.ok()?;
            let body = String::from_utf8_lossy(&bytes);
            parse_ipapi_json(status, &body)
        };
        let ipinfo_fut = async {
            let resp = client
                .get(IPINFO_JSON_URL)
                .header(reqwest::header::USER_AGENT, PROBE_BROWSER_UA)
                .timeout(Duration::from_millis(3000))
                .send()
                .await
                .ok()?;
            let status = resp.status().as_u16();
            let bytes = drain_capped_body(resp, 16 * 1024).await.ok()?;
            let body = String::from_utf8_lossy(&bytes);
            parse_ipinfo_json(status, &body)
        };
        let (ipq, ipapi, ipinfo) = tokio::join!(ipq_fut, ipapi_fut, ipinfo_fut);
        merge_ip_purity_signals_v3(ipq.as_ref(), ipapi.as_ref(), ipinfo.as_ref())
    };

    match tokio::time::timeout(Duration::from_secs(4), work).await {
        Ok(signals) => signals,
        Err(_) => IpPuritySignals {
            ip_risk_level: "unknown".to_string(),
            ..Default::default()
        },
    }
}

/// Pure semantic evaluator for `builtin_unlock_windsurf` combining Codeium ConnectRPC gateway
/// reachability with dual-source IP purity signals.
pub fn evaluate_windsurf_semantic_unlock(
    api: &WindsurfApiResponseSignals,
    ip: &IpPuritySignals,
) -> (bool, String) {
    let country_code = ip.country_code.as_deref().and_then(normalize_country_code);
    let geo_blocked = country_code
        .as_deref()
        .is_some_and(is_ai_trace_country_blocked);

    let (api_ok, api_reason) = match api.status {
        Some(status) => {
            let body_lower = api.body.as_deref().unwrap_or("").to_ascii_lowercase();
            let marker_blocked = WINDSURF_BLOCK_MARKERS
                .iter()
                .any(|m| body_lower.contains(m));
            if matches!(status, 403 | 429 | 451) || marker_blocked {
                (
                    false,
                    format!("blocked(status={status},marker={marker_blocked})"),
                )
            } else if status >= 500 {
                (false, format!("server_error(status={status})"))
            } else if matches!(status, 415 | 400 | 401 | 404) {
                let has_google_via = api
                    .via_header
                    .as_deref()
                    .is_some_and(|v| v.to_ascii_lowercase().contains("google"));
                let has_structured_api_ct = api.content_type.as_deref().is_some_and(|ct| {
                    let lower = ct.to_ascii_lowercase();
                    lower.contains("json") || lower.contains("grpc") || lower.contains("connect")
                });
                let has_plain_ct = api
                    .content_type
                    .as_deref()
                    .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/plain"));
                let gateway_ok = has_google_via
                    || api.has_accept_post
                    || has_structured_api_ct
                    || (status == 415 && has_plain_ct);
                if gateway_ok {
                    (true, format!("ok(status={status})"))
                } else {
                    (false, format!("missing_gateway_signature(status={status})"))
                }
            } else {
                (false, format!("unexpected_status({status})"))
            }
        }
        None => (false, "request_failed".to_string()),
    };

    let risk_level = if ip.ip_risk_level.trim().is_empty() {
        "unknown"
    } else {
        ip.ip_risk_level.as_str()
    };
    let is_proxy_risk = risk_level == "proxy_risk";
    let unlocked = api_ok && !geo_blocked && !is_proxy_risk;

    let reason = if geo_blocked {
        "geo_blocked"
    } else if !api_ok {
        "api_unreachable_or_blocked"
    } else if is_proxy_risk {
        "high_risk_proxy_ip"
    } else if risk_level == "datacenter" {
        "ok_datacenter_advisory"
    } else if risk_level == "clean" {
        "ok_clean"
    } else {
        "ok_ip_risk_unavailable"
    };

    let flags_display = ip.ip_risk_flags.as_deref().unwrap_or("");
    let asn_display = ip.ip_asn.as_deref().unwrap_or("NONE");
    let cc_display = country_code.as_deref().unwrap_or("NONE");

    let detail = format!(
        "semantic_windsurf: unlocked={unlocked}, reason={reason}, api={api_reason}, ip_risk={risk_level}, flags=[{flags_display}], asn={asn_display}, cc={cc_display}"
    );
    (unlocked, detail)
}

async fn run_builtin_ai_semantic_unlock_probe(
    client: &reqwest::Client,
    node_id: &str,
    def: &ProbeDefinition,
    site_key: &str,
    shared_l1: Option<&L1SharedProbeContext>,
) -> ProbeResultRecord {
    let timeout = Duration::from_millis(def.timeout_ms.max(500));

    let shared_ip_purity = shared_l1.and_then(|ctx| ctx.ip_purity.clone());
    let resolve_ip_purity = |precomputed: Option<IpPuritySignals>| async move {
        if let Some(sig) = precomputed {
            sig
        } else {
            query_ip_purity_signals(client).await
        }
    };

    let (unlocked, latency_ms, detail, ip_purity): (
        bool,
        Option<f64>,
        String,
        Option<IpPuritySignals>,
    ) = match def.id.trim() {
        "builtin_unlock_claude" => {
            let trace_fut = async {
                let Ok(resp) = client.get(CLAUDE_TRACE_URL).timeout(timeout).send().await else {
                    return None;
                };
                let bytes = drain_capped_body(resp, 16 * 1024).await.unwrap_or_default();
                let body = String::from_utf8_lossy(&bytes);
                parse_cloudflare_trace_loc(&body)
            };
            let msg_fut = async {
                let started = Instant::now();
                match client
                    .post(CLAUDE_API_MESSAGES_URL)
                    .header("anthropic-version", "2023-06-01")
                    .header(CONTENT_TYPE, "application/json")
                    .body("{}")
                    .timeout(timeout)
                    .send()
                    .await
                {
                    Ok(resp) => {
                        let status = resp.status().as_u16();
                        let elapsed_ms = round2(started.elapsed().as_secs_f64() * 1000.0);
                        match drain_capped_body(resp, 32 * 1024).await {
                            Ok(bytes) => {
                                let body = String::from_utf8_lossy(&bytes).into_owned();
                                (Some(status), Some(body), Some(elapsed_ms))
                            }
                            Err(_) if matches!(status, 403 | 429 | 451) => {
                                (Some(status), Some(String::new()), Some(elapsed_ms))
                            }
                            Err(_) => (None, None, None),
                        }
                    }
                    Err(_) => (None, None, None),
                }
            };
            let models_fut = async {
                match client
                    .get(CLAUDE_API_MODELS_URL)
                    .header("anthropic-version", "2023-06-01")
                    .timeout(timeout)
                    .send()
                    .await
                {
                    Ok(resp) => {
                        let status = resp.status().as_u16();
                        match drain_capped_body(resp, 16 * 1024).await {
                            Ok(bytes) => {
                                let body = String::from_utf8_lossy(&bytes).into_owned();
                                (Some(status), Some(body))
                            }
                            Err(_) if matches!(status, 403 | 429 | 451) => {
                                (Some(status), Some(String::new()))
                            }
                            Err(_) => (None, None),
                        }
                    }
                    Err(_) => (None, None),
                }
            };
            let ip_fut = resolve_ip_purity(shared_ip_purity.clone());

            let (trace_loc, (msg_status, msg_body, api_ms), (models_status, models_body), ip_sig) =
                tokio::join!(trace_fut, msg_fut, models_fut, ip_fut);
            let (ok, detail) = evaluate_claude_code_semantic_unlock(
                trace_loc.as_deref(),
                msg_status,
                msg_body.as_deref(),
                models_status,
                models_body.as_deref(),
                &ip_sig,
            );
            (ok, api_ms, detail, Some(ip_sig))
        }
        "builtin_unlock_chatgpt" => {
            let trace_fut = async {
                let Ok(resp) = client.get(CHATGPT_TRACE_URL).timeout(timeout).send().await else {
                    return None;
                };
                let bytes = drain_capped_body(resp, 16 * 1024).await.unwrap_or_default();
                let body = String::from_utf8_lossy(&bytes);
                parse_cloudflare_trace_loc(&body)
            };
            let api_fut = async {
                let started = Instant::now();
                match client
                    .get(CHATGPT_API_MODELS_URL)
                    .timeout(timeout)
                    .send()
                    .await
                {
                    Ok(resp) => {
                        let status = resp.status().as_u16();
                        let elapsed_ms = round2(started.elapsed().as_secs_f64() * 1000.0);
                        match drain_capped_body(resp, 32 * 1024).await {
                            Ok(bytes) => {
                                let body = String::from_utf8_lossy(&bytes).into_owned();
                                (Some(status), Some(body), Some(elapsed_ms))
                            }
                            Err(_) if matches!(status, 403 | 429 | 451) => {
                                (Some(status), Some(String::new()), Some(elapsed_ms))
                            }
                            Err(_) => (None, None, None),
                        }
                    }
                    Err(_) => (None, None, None),
                }
            };
            let codex_fut = async {
                match client
                    .get(CHATGPT_CODEX_USAGE_URL)
                    .header(reqwest::header::USER_AGENT, PROBE_BROWSER_UA)
                    .timeout(timeout)
                    .send()
                    .await
                {
                    Ok(resp) => {
                        let status = resp.status().as_u16();
                        match drain_capped_body(resp, 16 * 1024).await {
                            Ok(bytes) => {
                                let body = String::from_utf8_lossy(&bytes).into_owned();
                                (Some(status), Some(body))
                            }
                            Err(_) if matches!(status, 403 | 429 | 451) => {
                                (Some(status), Some(String::new()))
                            }
                            Err(_) => (None, None),
                        }
                    }
                    Err(_) => (None, None),
                }
            };
            let ip_fut = resolve_ip_purity(shared_ip_purity.clone());

            let (trace_loc, (api_status, api_body, api_ms), (codex_status, codex_body), ip_sig) =
                tokio::join!(trace_fut, api_fut, codex_fut, ip_fut);
            let (ok, detail) = evaluate_chatgpt_codex_semantic_unlock(
                trace_loc.as_deref(),
                api_status,
                api_body.as_deref(),
                codex_status,
                codex_body.as_deref(),
                &ip_sig,
            );
            (ok, api_ms, detail, Some(ip_sig))
        }
        "builtin_unlock_gemini" => {
            let app_fut = fetch_gemini_app_status(client, GEMINI_APP_URL, timeout);
            let cloudcode_fut = async {
                match client
                    .post(ANTIGRAVITY_CLOUDCODE_URL)
                    .header(CONTENT_TYPE, "application/json")
                    .body("{}")
                    .timeout(timeout)
                    .send()
                    .await
                {
                    Ok(resp) => {
                        let status = resp.status().as_u16();
                        match drain_capped_body(resp, 16 * 1024).await {
                            Ok(bytes) => {
                                let body = String::from_utf8_lossy(&bytes).into_owned();
                                (Some(status), Some(body))
                            }
                            Err(_) if matches!(status, 403 | 451) => {
                                (Some(status), Some(String::new()))
                            }
                            Err(_) => (None, None),
                        }
                    }
                    Err(_) => (None, None),
                }
            };
            let ip_fut = resolve_ip_purity(shared_ip_purity.clone());

            let (
                (app_status, app_final_url, app_body, app_ms),
                (cc_status, cc_body),
                ip_sig,
            ) = tokio::join!(app_fut, cloudcode_fut, ip_fut);
            let (ok, detail) = evaluate_gemini_antigravity_semantic_unlock(
                app_status,
                app_final_url.as_deref(),
                app_body.as_deref(),
                cc_status,
                cc_body.as_deref(),
                shared_l1.and_then(|ctx| ctx.google_clean),
                shared_l1.and_then(|ctx| ctx.yt_gl.as_deref()),
                shared_l1.and_then(|ctx| ctx.cf_loc.as_deref()),
                &ip_sig,
            );
            (ok, app_ms, detail, Some(ip_sig))
        }
        "builtin_unlock_windsurf" => {
            let api_fut = async {
                let started = Instant::now();
                match client
                    .post(WINDSURF_API_CHAT_URL)
                    .header(CONTENT_TYPE, "application/json")
                    .body("{}")
                    .timeout(timeout)
                    .send()
                    .await
                {
                    Ok(resp) => {
                        let status = resp.status().as_u16();
                        let elapsed_ms = round2(started.elapsed().as_secs_f64() * 1000.0);
                        let via_header = resp
                            .headers()
                            .get("via")
                            .and_then(|v| v.to_str().ok())
                            .map(ToString::to_string);
                        let has_accept_post = resp.headers().contains_key("accept-post");
                        let content_type = resp
                            .headers()
                            .get(CONTENT_TYPE)
                            .and_then(|v| v.to_str().ok())
                            .map(ToString::to_string);
                        match drain_capped_body(resp, 32 * 1024).await {
                            Ok(bytes) => {
                                let body = String::from_utf8_lossy(&bytes).into_owned();
                                (
                                    WindsurfApiResponseSignals {
                                        status: Some(status),
                                        via_header,
                                        has_accept_post,
                                        content_type,
                                        body: Some(body),
                                    },
                                    Some(elapsed_ms),
                                )
                            }
                            Err(_) if matches!(status, 403 | 429 | 451) => (
                                WindsurfApiResponseSignals {
                                    status: Some(status),
                                    via_header,
                                    has_accept_post,
                                    content_type,
                                    body: Some(String::new()),
                                },
                                Some(elapsed_ms),
                            ),
                            Err(_) => (WindsurfApiResponseSignals::default(), None),
                        }
                    }
                    Err(_) => (WindsurfApiResponseSignals::default(), None),
                }
            };
            let devin_fut = async {
                match client
                    .get(DEVIN_APP_URL)
                    .header(reqwest::header::USER_AGENT, PROBE_BROWSER_UA)
                    .timeout(timeout)
                    .send()
                    .await
                {
                    Ok(resp) => {
                        let status = resp.status().as_u16();
                        if matches!(status, 403 | 451) {
                            return Some(false);
                        }
                        let Ok(bytes) = drain_capped_body(resp, 8 * 1024).await else {
                            return None;
                        };
                        let body = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
                        let blocked = WINDSURF_BLOCK_MARKERS.iter().any(|m| body.contains(m));
                        Some(!blocked && status < 500)
                    }
                    Err(_) => None,
                }
            };
            let ip_fut = resolve_ip_purity(shared_ip_purity.clone());
            let ((api_signals, api_ms), devin_ok, ip_signals) =
                tokio::join!(api_fut, devin_fut, ip_fut);
            let (mut ok, mut detail) = evaluate_windsurf_semantic_unlock(&api_signals, &ip_signals);
            if devin_ok == Some(false) {
                ok = false;
                detail.push_str(", devin=blocked");
            } else if devin_ok == Some(true) {
                detail.push_str(", devin=ok");
            }
            (ok, api_ms, detail, Some(ip_signals))
        }
        _ => (
            false,
            None,
            format!("unsupported semantic probe {}", def.id),
            None,
        ),
    };

    let mut unlocked_map = HashMap::new();
    unlocked_map.insert(site_key.to_string(), unlocked);
    if def.id != site_key && !def.id.is_empty() {
        unlocked_map.insert(def.id.clone(), unlocked);
    }

    let (ip_clean, ip_risk_level, ip_asn, ip_risk_flags) = match ip_purity {
        Some(sig) => {
            let level = if sig.ip_risk_level.trim().is_empty() {
                "unknown".to_string()
            } else {
                sig.ip_risk_level
            };
            (sig.ip_clean, Some(level), sig.ip_asn, sig.ip_risk_flags)
        }
        None => (None, None, None, None),
    };

    ProbeResultRecord {
        node_id: node_id.to_string(),
        probe_id: def.id.clone(),
        tested_at: now_rfc3339(),
        ok: unlocked,
        latency_ms,
        unlocked_map,
        detail: Some(detail),
        ip_clean,
        ip_risk_level,
        ip_asn,
        ip_risk_flags,
        ..Default::default()
    }
}

/// Execute an L1 arbitrary site unlock probe with configurable URL, HTTP method,
/// expected status code, and optional response-body regular expression.
/// For built-in AI unlock probes (`builtin_unlock_claude`, `builtin_unlock_chatgpt`,
/// `builtin_unlock_gemini`, `builtin_unlock_windsurf`) without custom regex/status targeting
/// non-loopback endpoints, dispatches to credential-free semantic unlock detection.
pub async fn run_unlock_regex_probe(
    client: &reqwest::Client,
    node_id: &str,
    def: &ProbeDefinition,
) -> ProbeResultRecord {
    run_unlock_regex_probe_with_context(client, node_id, def, None).await
}

pub async fn run_unlock_regex_probe_with_context(
    client: &reqwest::Client,
    node_id: &str,
    def: &ProbeDefinition,
    shared_l1: Option<&L1SharedProbeContext>,
) -> ProbeResultRecord {
    let site_key = infer_unlock_site_key(def);

    let has_body_regex = def
        .body_regex
        .as_deref()
        .is_some_and(|pat| !pat.trim().is_empty());
    if !has_body_regex
        && def.expected_status.is_none()
        && matches!(
            def.id.trim(),
            "builtin_unlock_claude"
                | "builtin_unlock_chatgpt"
                | "builtin_unlock_gemini"
                | "builtin_unlock_windsurf"
        )
        && !is_loopback_url(&def.target_url)
    {
        return run_builtin_ai_semantic_unlock_probe(client, node_id, def, &site_key, shared_l1)
            .await;
    }
    let method = match parse_http_method(&def.method) {
        Ok(m) => m,
        Err(err) => {
            let mut rec = failed_record(node_id, &def.id, format!("invalid method: {err}"));
            rec.unlocked_map.insert(site_key, false);
            return rec;
        }
    };

    let compiled_regex = match def.body_regex.as_deref() {
        Some(pat) if !pat.is_empty() => match Regex::new(pat) {
            Ok(re) => Some(re),
            Err(err) => {
                let mut rec =
                    failed_record(node_id, &def.id, format!("invalid body_regex: {err}"));
                rec.unlocked_map.insert(site_key, false);
                return rec;
            }
        },
        _ => None,
    };

    let timeout = Duration::from_millis(def.timeout_ms.max(200));
    let started = Instant::now();

    match client
        .request(method, def.target_url.trim())
        .timeout(timeout)
        .send()
        .await
    {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let elapsed_ms = round2(started.elapsed().as_secs_f64() * 1000.0);
            let bytes = match drain_capped_body(resp, MAX_INSPECT_BODY_BYTES).await {
                Ok(b) => b,
                Err(err) => {
                    let mut rec = failed_record(
                        node_id,
                        &def.id,
                        format!("failed to read unlock response body: {err}"),
                    );
                    rec.latency_ms = Some(elapsed_ms);
                    rec.unlocked_map.insert(site_key, false);
                    return rec;
                }
            };

            let status_ok = match def.expected_status {
                Some(exp) => status == exp,
                None => (200..400).contains(&status),
            };
            let body_text = String::from_utf8_lossy(&bytes);
            let regex_ok = match &compiled_regex {
                Some(re) => re.is_match(&body_text),
                None => true,
            };

            let unlocked = status_ok && regex_ok;
            let mut unlocked_map = HashMap::new();
            unlocked_map.insert(site_key.clone(), unlocked);
            if def.id != site_key && !def.id.is_empty() {
                unlocked_map.insert(def.id.clone(), unlocked);
            }

            let detail = Some(format!(
                "site={site_key}, status={status}, status_ok={status_ok}, regex_ok={regex_ok}"
            ));

            ProbeResultRecord {
                node_id: node_id.to_string(),
                probe_id: def.id.clone(),
                tested_at: now_rfc3339(),
                ok: unlocked,
                latency_ms: Some(elapsed_ms),
                unlocked_map,
                detail,
                ..Default::default()
            }
        }
        Err(err) => {
            let mut rec = failed_record(node_id, &def.id, format!("request failed: {err}"));
            rec.unlocked_map.insert(site_key, false);
            rec
        }
    }
}

// ============================================================================
// L2: Custom Upload / Download Throughput + 512 KiB Fast-Fuse Blackhole Abort
// ============================================================================

/// Configuration for two-stage throughput probes with fast-fuse blackhole cutoff.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ThroughputProbeConfig {
    /// Stage-1 fast-fuse sample size in bytes (default: 512 KiB).
    pub fuse_bytes: usize,
    /// Minimum Mbps required during Stage-1 to avoid fast-fuse abort (default: 0.2 Mbps).
    pub fuse_min_mbps: f64,
    /// Hard cap on Stage-2 scaled payload bytes (default: 8 MiB).
    pub max_payload_bytes: usize,
}

impl Default for ThroughputProbeConfig {
    fn default() -> Self {
        Self {
            fuse_bytes: FAST_FUSE_PROBE_BYTES,
            fuse_min_mbps: FAST_FUSE_MIN_MBPS,
            max_payload_bytes: MAX_THROUGHPUT_PAYLOAD_BYTES,
        }
    }
}

/// Convert transferred bytes and elapsed duration into Megabits per second (Mbps).
pub fn compute_mbps(bytes: usize, elapsed: Duration) -> f64 {
    if bytes == 0 {
        return 0.0;
    }
    let secs = elapsed.as_secs_f64().max(1e-6);
    round2((bytes as f64 * 8.0) / (secs * 1_000_000.0))
}

/// Adjust the `bytes=<N>` query parameter on a download URL when present so Stage-1
/// truly downloads only 512 KiB before scaling up to `payload_bytes`.
pub fn build_download_stage_url(base_url: &str, stage_bytes: usize) -> String {
    let Ok(mut parsed) = Url::parse(base_url.trim()) else {
        return base_url.to_string();
    };
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let has_bytes_param = pairs.iter().any(|(k, _)| k.eq_ignore_ascii_case("bytes"));
    if !has_bytes_param {
        return base_url.to_string();
    }

    {
        let mut qp = parsed.query_pairs_mut();
        qp.clear();
        for (k, v) in pairs {
            if k.eq_ignore_ascii_case("bytes") {
                qp.append_pair(&k, &stage_bytes.to_string());
            } else {
                qp.append_pair(&k, &v);
            }
        }
    }
    parsed.to_string()
}

/// Decide whether Stage 2 scaling to `target_bytes` is projected to exceed 70% of the probe
/// `timeout` budget at the measured `stage1_mbps`. When true, low-bandwidth links adopt the real
/// Stage 1 speed immediately (`stage1_low_bw_early_done`) instead of marching into a guaranteed
/// Stage 2 timeout.
fn should_early_stop_after_stage1(
    stage1_mbps: f64,
    target_bytes: usize,
    timeout: Duration,
) -> bool {
    if !stage1_mbps.is_finite() || stage1_mbps <= 0.0 {
        return false;
    }
    let estimated_stage2_secs = (target_bytes as f64 * 8.0) / (stage1_mbps * 1_000_000.0);
    let budget_secs = timeout.as_secs_f64() * 0.70;
    estimated_stage2_secs > budget_secs
}

/// Execute an L2 upload throughput probe with default 512 KiB fast-fuse config.
pub async fn run_upload_probe(
    client: &reqwest::Client,
    node_id: &str,
    def: &ProbeDefinition,
) -> ProbeResultRecord {
    run_upload_probe_with_config(client, node_id, def, &ThroughputProbeConfig::default()).await
}

/// Execute an L2 upload throughput probe with injectable fast-fuse thresholds.
pub async fn run_upload_probe_with_config(
    client: &reqwest::Client,
    node_id: &str,
    def: &ProbeDefinition,
    cfg: &ThroughputProbeConfig,
) -> ProbeResultRecord {
    let method = match parse_http_method(if def.method.trim().is_empty() {
        "POST"
    } else {
        &def.method
    }) {
        Ok(m) => m,
        Err(err) => {
            return failed_record(node_id, &def.id, format!("invalid upload method: {err}"));
        }
    };

    let max_cap = cfg.max_payload_bytes.clamp(1024, MAX_THROUGHPUT_PAYLOAD_BYTES);
    let target_bytes = def
        .payload_bytes
        .unwrap_or(DEFAULT_UPLOAD_PAYLOAD_BYTES)
        .clamp(1024, max_cap as u64) as usize;
    let fuse_bytes = cfg.fuse_bytes.clamp(1024, max_cap);
    let stage1_bytes = target_bytes.min(fuse_bytes);
    let timeout = Duration::from_millis(def.timeout_ms.max(200));

    // Stage 1: 512 KiB fast-fuse probe
    let (stage1_mbps, stage1_ms) = match execute_upload_transfer(
        client,
        method.clone(),
        def.target_url.trim(),
        stage1_bytes,
        def.expected_status,
        timeout,
    )
    .await
    {
        Ok(v) => v,
        Err(err) => {
            return failed_record(
                node_id,
                &def.id,
                format!("fast_fuse_upload_abort(stage1={stage1_bytes}B): {err}"),
            );
        }
    };

    if stage1_mbps < cfg.fuse_min_mbps {
        return ProbeResultRecord {
            node_id: node_id.to_string(),
            probe_id: def.id.clone(),
            tested_at: now_rfc3339(),
            ok: false,
            latency_ms: Some(stage1_ms),
            up_mbps: None,
            detail: Some(format!(
                "fast_fuse_triggered: stage1_bytes={stage1_bytes}, up_mbps={stage1_mbps:.2} < {:.2}",
                cfg.fuse_min_mbps
            )),
            ..Default::default()
        };
    }

    if target_bytes <= stage1_bytes {
        return ProbeResultRecord {
            node_id: node_id.to_string(),
            probe_id: def.id.clone(),
            tested_at: now_rfc3339(),
            ok: true,
            latency_ms: Some(stage1_ms),
            up_mbps: Some(stage1_mbps),
            detail: Some(format!(
                "stage1_complete: bytes={stage1_bytes}, up_mbps={stage1_mbps:.2}"
            )),
            ..Default::default()
        };
    }

    if should_early_stop_after_stage1(stage1_mbps, target_bytes, timeout) {
        return ProbeResultRecord {
            node_id: node_id.to_string(),
            probe_id: def.id.clone(),
            tested_at: now_rfc3339(),
            ok: true,
            latency_ms: Some(stage1_ms),
            up_mbps: Some(stage1_mbps),
            detail: Some(format!(
                "stage1_low_bw_early_done: stage1_bytes={stage1_bytes}, target_bytes={target_bytes}, up_mbps={stage1_mbps:.2}"
            )),
            ..Default::default()
        };
    }

    // Stage 2: scale up to configured payload_bytes (capped at 8 MiB)
    match execute_upload_transfer(
        client,
        method,
        def.target_url.trim(),
        target_bytes,
        def.expected_status,
        timeout,
    )
    .await
    {
        Ok((stage2_mbps, stage2_ms)) => ProbeResultRecord {
            node_id: node_id.to_string(),
            probe_id: def.id.clone(),
            tested_at: now_rfc3339(),
            ok: true,
            latency_ms: Some(stage2_ms),
            up_mbps: Some(stage2_mbps),
            detail: Some(format!(
                "scaled_upload_ok: stage1_mbps={stage1_mbps:.2}, stage2_bytes={target_bytes}, up_mbps={stage2_mbps:.2}"
            )),
            ..Default::default()
        },
        Err(err) => ProbeResultRecord {
            node_id: node_id.to_string(),
            probe_id: def.id.clone(),
            tested_at: now_rfc3339(),
            ok: false,
            latency_ms: Some(stage1_ms),
            up_mbps: None,
            detail: Some(format!(
                "stage2_upload_failed(bytes={target_bytes}, stage1_mbps={stage1_mbps:.2}): {err}"
            )),
            ..Default::default()
        },
    }
}

/// Build a deterministic high-entropy payload so upload throughput tests are never inflated
/// by transparent compression or trivial buffer folding along the proxy path.
fn generate_incompressible_upload_payload(payload_bytes: usize) -> Vec<u8> {
    let mut buf = vec![0u8; payload_bytes];
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15 ^ (payload_bytes as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let mut chunks = buf.chunks_exact_mut(8);
    for chunk in &mut chunks {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        chunk.copy_from_slice(&state.to_le_bytes());
    }
    let rem = chunks.into_remainder();
    if !rem.is_empty() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        rem.copy_from_slice(&state.to_le_bytes()[..rem.len()]);
    }
    buf
}

async fn execute_upload_transfer(
    client: &reqwest::Client,
    method: Method,
    url: &str,
    payload_bytes: usize,
    expected_status: Option<u16>,
    timeout: Duration,
) -> CatResult<(f64, f64)> {
    let payload = generate_incompressible_upload_payload(payload_bytes);
    let started = Instant::now();
    let transfer_fut = async {
        let resp = client
            .request(method, url)
            .header(ACCEPT_ENCODING, "identity")
            .header(CONNECTION, "close")
            .header(CACHE_CONTROL, "no-store")
            .body(payload)
            .send()
            .await?;
        let status = resp.status().as_u16();
        let _ = drain_capped_body(resp, 16 * 1024).await;
        Ok::<u16, reqwest::Error>(status)
    };
    let status = match tokio::time::timeout(timeout, transfer_fut).await {
        Ok(Ok(status)) => status,
        Ok(Err(err)) => return Err(err.into()),
        Err(_) => {
            return Err(CatError::Process(format!(
                "upload timed out after {:.2}s ({payload_bytes} bytes)",
                started.elapsed().as_secs_f64()
            )));
        }
    };
    let elapsed = started.elapsed();

    let status_ok = match expected_status {
        Some(exp) => status == exp,
        None => (200..400).contains(&status),
    };
    if !status_ok {
        return Err(CatError::Process(format!(
            "unexpected upload HTTP status {status}"
        )));
    }

    let mbps = compute_mbps(payload_bytes, elapsed);
    let ms = round2(elapsed.as_secs_f64() * 1000.0);
    Ok((mbps, ms))
}

struct DownloadTransferOutcome {
    bytes_read: usize,
    mbps: f64,
    elapsed_ms: f64,
    partial_budget_ok: bool,
    partial_reason: Option<String>,
}

/// Execute an L2 download throughput probe with default 512 KiB fast-fuse config.
pub async fn run_download_probe(
    client: &reqwest::Client,
    node_id: &str,
    def: &ProbeDefinition,
) -> ProbeResultRecord {
    run_download_probe_with_config(client, node_id, def, &ThroughputProbeConfig::default()).await
}

/// Execute an L2 download throughput probe with injectable fast-fuse thresholds.
pub async fn run_download_probe_with_config(
    client: &reqwest::Client,
    node_id: &str,
    def: &ProbeDefinition,
    cfg: &ThroughputProbeConfig,
) -> ProbeResultRecord {
    let method = match parse_http_method(if def.method.trim().is_empty() {
        "GET"
    } else {
        &def.method
    }) {
        Ok(m) => m,
        Err(err) => {
            return failed_record(node_id, &def.id, format!("invalid download method: {err}"));
        }
    };

    let max_cap = cfg.max_payload_bytes.clamp(1024, MAX_THROUGHPUT_PAYLOAD_BYTES);
    let target_bytes = def
        .payload_bytes
        .unwrap_or(DEFAULT_DOWNLOAD_PAYLOAD_BYTES)
        .clamp(1024, max_cap as u64) as usize;
    let fuse_bytes = cfg.fuse_bytes.clamp(1024, max_cap);
    let stage1_bytes = target_bytes.min(fuse_bytes);
    let timeout = Duration::from_millis(def.timeout_ms.max(200));

    let stage1_url = build_download_stage_url(&def.target_url, stage1_bytes);
    let stage1 = match execute_download_transfer(
        client,
        method.clone(),
        &stage1_url,
        stage1_bytes,
        def.expected_status,
        timeout,
        None,
    )
    .await
    {
        Ok(v) => v,
        Err(err) => {
            return failed_record(
                node_id,
                &def.id,
                format!("fast_fuse_download_abort(stage1={stage1_bytes}B): {err}"),
            );
        }
    };
    let stage1_read = stage1.bytes_read;
    let stage1_mbps = stage1.mbps;
    let stage1_ms = stage1.elapsed_ms;

    if stage1_read == 0 || stage1_mbps < cfg.fuse_min_mbps {
        return ProbeResultRecord {
            node_id: node_id.to_string(),
            probe_id: def.id.clone(),
            tested_at: now_rfc3339(),
            ok: false,
            latency_ms: Some(stage1_ms),
            down_mbps: None,
            detail: Some(format!(
                "fast_fuse_triggered: stage1_read={stage1_read}, down_mbps={stage1_mbps:.2} < {:.2}",
                cfg.fuse_min_mbps
            )),
            ..Default::default()
        };
    }

    if target_bytes <= stage1_bytes {
        return ProbeResultRecord {
            node_id: node_id.to_string(),
            probe_id: def.id.clone(),
            tested_at: now_rfc3339(),
            ok: true,
            latency_ms: Some(stage1_ms),
            down_mbps: Some(stage1_mbps),
            detail: Some(format!(
                "stage1_complete: bytes={stage1_read}, down_mbps={stage1_mbps:.2}"
            )),
            ..Default::default()
        };
    }

    if should_early_stop_after_stage1(stage1_mbps, target_bytes, timeout) {
        return ProbeResultRecord {
            node_id: node_id.to_string(),
            probe_id: def.id.clone(),
            tested_at: now_rfc3339(),
            ok: true,
            latency_ms: Some(stage1_ms),
            down_mbps: Some(stage1_mbps),
            detail: Some(format!(
                "stage1_low_bw_early_done: stage1_read={stage1_read}, target_bytes={target_bytes}, down_mbps={stage1_mbps:.2}"
            )),
            ..Default::default()
        };
    }

    // Stage 2: scale up to target payload_bytes (capped at 8 MiB); once >= min(fuse_bytes, target/2)
    // real bytes have been read, any wall-clock budget exhaustion or mid-stream EOF/decode cutoff
    // converts into an honest `partial_budget_ok` rate rather than discarding real transferred data.
    let stage2_url = build_download_stage_url(&def.target_url, target_bytes);
    let stage2_partial_min = fuse_bytes.min(target_bytes / 2).max(1);
    match execute_download_transfer(
        client,
        method,
        &stage2_url,
        target_bytes,
        def.expected_status,
        timeout,
        Some(stage2_partial_min),
    )
    .await
    {
        Ok(outcome) => {
            let detail = if outcome.partial_budget_ok {
                format!(
                    "partial_budget_ok: stage1_mbps={stage1_mbps:.2}, stage2_read={}/{target_bytes}, down_mbps={:.2}, reason={}",
                    outcome.bytes_read,
                    outcome.mbps,
                    outcome.partial_reason.as_deref().unwrap_or("budget_reached")
                )
            } else {
                format!(
                    "scaled_download_ok: stage1_mbps={stage1_mbps:.2}, stage2_read={}, down_mbps={:.2}",
                    outcome.bytes_read, outcome.mbps
                )
            };
            ProbeResultRecord {
                node_id: node_id.to_string(),
                probe_id: def.id.clone(),
                tested_at: now_rfc3339(),
                ok: outcome.bytes_read > 0,
                latency_ms: Some(outcome.elapsed_ms),
                down_mbps: if outcome.bytes_read > 0 {
                    Some(outcome.mbps)
                } else {
                    None
                },
                detail: Some(detail),
                ..Default::default()
            }
        }
        Err(err) => ProbeResultRecord {
            node_id: node_id.to_string(),
            probe_id: def.id.clone(),
            tested_at: now_rfc3339(),
            ok: false,
            latency_ms: Some(stage1_ms),
            down_mbps: None,
            detail: Some(format!(
                "stage2_download_failed(bytes={target_bytes}, stage1_mbps={stage1_mbps:.2}): {err}"
            )),
            ..Default::default()
        },
    }
}

async fn execute_download_transfer(
    client: &reqwest::Client,
    method: Method,
    url: &str,
    max_bytes: usize,
    expected_status: Option<u16>,
    timeout: Duration,
    partial_ok_min_bytes: Option<usize>,
) -> CatResult<DownloadTransferOutcome> {
    let started = Instant::now();
    let send_fut = client
        .request(method, url)
        .header(ACCEPT_ENCODING, "identity")
        .header(CONNECTION, "close")
        .header(CACHE_CONTROL, "no-store")
        .send();
    let mut resp = match tokio::time::timeout(timeout, send_fut).await {
        Ok(Ok(r)) => r,
        Ok(Err(err)) => return Err(err.into()),
        Err(_) => {
            return Err(CatError::Process(format!(
                "download header timed out after {:.2}s",
                started.elapsed().as_secs_f64()
            )));
        }
    };
    let status = resp.status().as_u16();
    let status_ok = match expected_status {
        Some(exp) => status == exp,
        None => (200..400).contains(&status),
    };
    if !status_ok {
        return Err(CatError::Process(format!(
            "unexpected download HTTP status {status}"
        )));
    }

    let can_accept_partial = |read_bytes: usize| -> bool {
        partial_ok_min_bytes.is_some_and(|min_b| min_b > 0 && read_bytes >= min_b)
    };

    let mut total_read = 0usize;
    let mut partial_budget_ok = false;
    let mut partial_reason: Option<String> = None;

    while total_read < max_bytes {
        let elapsed = started.elapsed();
        if elapsed >= timeout {
            if can_accept_partial(total_read) {
                partial_budget_ok = true;
                partial_reason = Some(format!(
                    "budget_exhausted({:.2}s)",
                    elapsed.as_secs_f64()
                ));
                break;
            }
            return Err(CatError::Process(format!(
                "download timed out after {:.2}s ({total_read} bytes received)",
                elapsed.as_secs_f64()
            )));
        }
        let remaining = timeout.saturating_sub(elapsed);
        let chunk_timeout = remaining.min(Duration::from_secs(6));
        let chunk_res = tokio::time::timeout(chunk_timeout, resp.chunk()).await;
        match chunk_res {
            Ok(Ok(Some(chunk))) => {
                let take = chunk.len().min(max_bytes - total_read);
                total_read += take;
            }
            Ok(Ok(None)) => {
                if total_read < max_bytes && can_accept_partial(total_read) {
                    partial_budget_ok = true;
                    partial_reason = Some(format!("early_eof({total_read}B)"));
                }
                break;
            }
            Ok(Err(err)) => {
                if can_accept_partial(total_read) {
                    partial_budget_ok = true;
                    partial_reason = Some(format!("mid_stream_err({err})"));
                    break;
                }
                return Err(err.into());
            }
            Err(_) => {
                if can_accept_partial(total_read) {
                    partial_budget_ok = true;
                    partial_reason = Some(format!(
                        "chunk_stall_or_budget({:.2}s)",
                        started.elapsed().as_secs_f64()
                    ));
                    break;
                }
                return Err(CatError::Process(format!(
                    "download stalled after {total_read} bytes"
                )));
            }
        }
    }

    let elapsed = started.elapsed();
    let mbps = compute_mbps(total_read, elapsed);
    let elapsed_ms = round2(elapsed.as_secs_f64() * 1000.0);
    Ok(DownloadTransferOutcome {
        bytes_read: total_read,
        mbps,
        elapsed_ms,
        partial_budget_ok,
        partial_reason,
    })
}

// ============================================================================
// L2: Silent Keep-Alive Blackhole Verification
// ============================================================================

/// Default `[20s, 40s, 60s]` silent Keep-Alive check schedule.
pub fn default_keepalive_intervals() -> Vec<Duration> {
    DEFAULT_KEEPALIVE_INTERVALS_MS
        .iter()
        .map(|&ms| Duration::from_millis(ms))
        .collect()
}

/// Verify that a reused HTTP/1.1 or HTTP/2 connection survives silent idle intervals
/// (default `[20s, 40s, 60s]`, injectable such as `[50ms, 100ms]` in unit tests) without
/// silently blackholing subsequent requests.
pub async fn run_keepalive_probe(
    client: &reqwest::Client,
    node_id: &str,
    def: &ProbeDefinition,
    silent_intervals: &[Duration],
) -> ProbeResultRecord {
    let intervals: Vec<Duration> = if silent_intervals.is_empty() {
        default_keepalive_intervals()
    } else {
        silent_intervals.to_vec()
    };

    let method = match parse_http_method(&def.method) {
        Ok(m) => m,
        Err(err) => {
            let mut rec =
                failed_record(node_id, &def.id, format!("invalid keepalive method: {err}"));
            rec.keepalive_60s_ok = Some(false);
            return rec;
        }
    };

    // Per-step HTTP request timeout bounded so silent blackhole hangs fail deterministically.
    let step_timeout = Duration::from_millis(def.timeout_ms.clamp(200, 10_000));
    let mut step_latencies: Vec<f64> = Vec::with_capacity(intervals.len() + 1);

    // Step 0: Warm up and establish the persistent connection in the pool.
    match execute_keepalive_ping(
        client,
        method.clone(),
        def.target_url.trim(),
        def.expected_status,
        step_timeout,
    )
    .await
    {
        Ok(ms) => step_latencies.push(ms),
        Err(err) => {
            return ProbeResultRecord {
                node_id: node_id.to_string(),
                probe_id: def.id.clone(),
                tested_at: now_rfc3339(),
                ok: false,
                keepalive_60s_ok: Some(false),
                detail: Some(format!("keepalive_warmup_failed: {err}")),
                ..Default::default()
            };
        }
    }

    // Subsequent steps: stay silent for each configured duration, then reuse the same client pool.
    let mut completed_ms: Vec<u64> = Vec::with_capacity(intervals.len());
    for (idx, interval) in intervals.iter().enumerate() {
        sleep(*interval).await;
        match execute_keepalive_ping(
            client,
            method.clone(),
            def.target_url.trim(),
            def.expected_status,
            step_timeout,
        )
        .await
        {
            Ok(ms) => {
                step_latencies.push(ms);
                completed_ms.push(interval.as_millis() as u64);
            }
            Err(err) => {
                let avg_ms = if step_latencies.is_empty() {
                    None
                } else {
                    Some(round2(
                        step_latencies.iter().sum::<f64>() / step_latencies.len() as f64,
                    ))
                };
                return ProbeResultRecord {
                    node_id: node_id.to_string(),
                    probe_id: def.id.clone(),
                    tested_at: now_rfc3339(),
                    ok: false,
                    latency_ms: avg_ms,
                    keepalive_60s_ok: Some(false),
                    detail: Some(format!(
                        "keepalive_blackhole_at_step={idx} (silent_ms={}): {err}",
                        interval.as_millis()
                    )),
                    ..Default::default()
                };
            }
        }
    }

    let avg_ms = round2(step_latencies.iter().sum::<f64>() / step_latencies.len() as f64);
    ProbeResultRecord {
        node_id: node_id.to_string(),
        probe_id: def.id.clone(),
        tested_at: now_rfc3339(),
        ok: true,
        latency_ms: Some(avg_ms),
        keepalive_60s_ok: Some(true),
        detail: Some(format!(
            "keepalive_ok: intervals_ms={completed_ms:?}, avg_ms={avg_ms:.2}"
        )),
        ..Default::default()
    }
}

async fn execute_keepalive_ping(
    client: &reqwest::Client,
    method: Method,
    url: &str,
    expected_status: Option<u16>,
    timeout: Duration,
) -> CatResult<f64> {
    let started = Instant::now();
    let resp = client
        .request(method, url)
        .timeout(timeout)
        .send()
        .await?;
    let status = resp.status().as_u16();
    // Always consume full body so reqwest returns the connection to the idle keep-alive pool.
    let _ = drain_capped_body(resp, 16 * 1024).await?;
    let elapsed_ms = round2(started.elapsed().as_secs_f64() * 1000.0);

    let status_ok = match expected_status {
        Some(exp) => status == exp,
        None => (200..400).contains(&status),
    };
    if !status_ok {
        return Err(CatError::Process(format!(
            "unexpected keepalive HTTP status {status}"
        )));
    }
    Ok(elapsed_ms)
}

// ============================================================================
// Internal Helpers
// ============================================================================

fn parse_http_method(raw: &str) -> CatResult<Method> {
    let trimmed = raw.trim().to_ascii_uppercase();
    if trimmed.is_empty() {
        return Ok(Method::GET);
    }
    Method::from_bytes(trimmed.as_bytes())
        .map_err(|e| CatError::Validation(format!("invalid HTTP method `{raw}`: {e}")))
}

fn body_read_error_tag(err: &CatError) -> &'static str {
    match err {
        CatError::Http(http_err) if http_err.is_timeout() => return "body_timeout",
        CatError::Io(io_err) if io_err.kind() == std::io::ErrorKind::TimedOut => {
            return "body_timeout";
        }
        _ => {}
    }
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        let lower = e.to_string().to_ascii_lowercase();
        if lower.contains("timed out")
            || lower.contains("timeout")
            || lower.contains("deadline")
            || lower.contains("elapsed")
        {
            return "body_timeout";
        }
        cur = e.source();
    }
    "body_read_error"
}

/// Fetch `gemini.google.com/app` (up to 3 redirect hops within `timeout`) without swallowing
/// response-body read timeouts into an empty 200 body.
///
/// Key invariants:
/// - Authoritative denials (`403`/`429`/`451`, restricted redirect/URL, auth/consent wall)
///   preserve `Some(status)` even if draining the body times out, so real geo/risk blocks are
///   never whitewashed.
/// - On an unrestricted HTTP `200`, a body read timeout/reset or silent 0-byte truncation maps
///   to `(None, Some(effective_url), Some("body_timeout" | "body_read_error" | "empty_body"), None)`
///   so `evaluate_gemini_antigravity_semantic_unlock` reports `app=request_failed(...)` and
///   `account_guard` classifies it as `Inconclusive` instead of false-killing healthy nodes with
///   `missing_gemini_eligibility_marker`.
async fn fetch_gemini_app_status(
    client: &reqwest::Client,
    start_url: &str,
    timeout: Duration,
) -> (Option<u16>, Option<String>, Option<String>, Option<f64>) {
    let started = Instant::now();
    let mut current_url = start_url.to_string();
    let mut final_res: (Option<u16>, Option<String>, Option<String>, Option<f64>) =
        (None, None, None, None);

    for hop in 0..=3 {
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining < Duration::from_millis(250) {
            final_res = (None, None, Some("timeout".to_string()), None);
            break;
        }
        match client
            .get(&current_url)
            .header(reqwest::header::USER_AGENT, PROBE_BROWSER_UA)
            .header(ACCEPT_LANGUAGE, "en-US,en;q=0.9")
            .header(COOKIE, "SOCS=CAI")
            .timeout(remaining)
            .send()
            .await
        {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let elapsed_ms = round2(started.elapsed().as_secs_f64() * 1000.0);
                let loc_header = resp
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(ToString::to_string);
                let final_url = resp.url().to_string();

                if matches!(status, 301 | 302 | 303 | 307 | 308) {
                    if let Some(ref loc_str) = loc_header {
                        let loc_lower = loc_str.to_ascii_lowercase();
                        let loc_restricted =
                            classify_gemini_restricted_redirect_kind(loc_str).is_some();
                        let loc_auth_wall = !loc_restricted
                            && (loc_lower.contains("://accounts.google.com")
                                || loc_lower.contains("://consent.google.com")
                                || loc_lower.contains("/servicelogin"));
                        if loc_restricted || loc_auth_wall || hop == 3 {
                            final_res = (
                                Some(status),
                                Some(loc_str.clone()),
                                None,
                                Some(elapsed_ms),
                            );
                            break;
                        }
                        let joined = Url::parse(&current_url)
                            .ok()
                            .and_then(|base| base.join(loc_str.trim()).ok())
                            .map(|u| u.to_string());
                        let next_url = joined.unwrap_or_else(|| loc_str.clone());
                        if next_url.starts_with("http://") || next_url.starts_with("https://") {
                            let _ = tokio::time::timeout(
                                Duration::from_millis(150),
                                drain_capped_body(resp, 4 * 1024),
                            )
                            .await;
                            current_url = next_url;
                            continue;
                        }
                    }
                    final_res = (
                        Some(status),
                        loc_header.or(Some(final_url)),
                        None,
                        Some(elapsed_ms),
                    );
                    break;
                }

                let effective_url = loc_header
                    .filter(|loc| classify_gemini_restricted_redirect_kind(loc).is_some())
                    .unwrap_or(final_url);
                let effective_lower = effective_url.to_ascii_lowercase();
                let url_restricted =
                    classify_gemini_restricted_redirect_kind(&effective_url).is_some();
                let is_auth_wall = !url_restricted
                    && (effective_lower.contains("://accounts.google.com")
                        || effective_lower.contains("://consent.google.com")
                        || effective_lower.contains("/servicelogin"));
                let authoritative_header_denial =
                    matches!(status, 403 | 429 | 451) || url_restricted || is_auth_wall;

                if authoritative_header_denial {
                    final_res = (
                        Some(status),
                        Some(effective_url),
                        Some(String::new()),
                        Some(elapsed_ms),
                    );
                    break;
                }

                match drain_capped_body(resp, 192 * 1024).await {
                    Ok(bytes) => {
                        if status == 200 && bytes.is_empty() {
                            final_res = (
                                None,
                                Some(effective_url),
                                Some("empty_body".to_string()),
                                None,
                            );
                        } else {
                            let body = String::from_utf8_lossy(&bytes).into_owned();
                            final_res = (
                                Some(status),
                                Some(effective_url),
                                Some(body),
                                Some(elapsed_ms),
                            );
                        }
                    }
                    Err(err) => {
                        final_res = (
                            None,
                            Some(effective_url),
                            Some(body_read_error_tag(&err).to_string()),
                            None,
                        );
                    }
                }
                break;
            }
            Err(err) => {
                let tag = if err.is_timeout() {
                    "timeout"
                } else if err.is_connect() {
                    "connect"
                } else if err.is_redirect() {
                    "redirect"
                } else if err.is_decode() {
                    "decode"
                } else if err.is_body() {
                    "body"
                } else {
                    "http"
                };
                final_res = (None, None, Some(tag.to_string()), None);
                break;
            }
        }
    }
    final_res
}

async fn drain_capped_body_best_effort(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Vec<u8> {
    let mut out = Vec::new();
    if max_bytes == 0 {
        return out;
    }
    while let Ok(Some(chunk)) = resp.chunk().await {
        let remaining = max_bytes.saturating_sub(out.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        out.extend_from_slice(&chunk[..take]);
        if out.len() >= max_bytes {
            break;
        }
    }
    out
}

async fn drain_capped_body(mut resp: reqwest::Response, max_bytes: usize) -> CatResult<Vec<u8>> {
    let mut out = Vec::new();
    if max_bytes == 0 {
        return Ok(out);
    }
    while let Some(chunk) = resp.chunk().await? {
        let remaining = max_bytes.saturating_sub(out.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        out.extend_from_slice(&chunk[..take]);
        if out.len() >= max_bytes {
            break;
        }
    }
    Ok(out)
}

fn failed_record(node_id: &str, probe_id: &str, detail: String) -> ProbeResultRecord {
    ProbeResultRecord {
        node_id: node_id.to_string(),
        probe_id: probe_id.to_string(),
        tested_at: now_rfc3339(),
        ok: false,
        detail: Some(detail),
        ..Default::default()
    }
}

fn now_rfc3339() -> String {
    Utc::now().to_rfc3339()
}

fn round2(val: f64) -> f64 {
    (val * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_stats_computes_average_adjacent_jitter_and_loss() {
        let stats = compute_latency_stats(&[Some(100.0), Some(130.0), Some(110.0)]);
        assert_eq!(stats.ok_count, 3);
        assert_eq!(stats.loss_pct, 0.0);
        assert_eq!(stats.latency_ms, Some(113.33));
        // |130-100| = 30, |110-130| = 20 -> mean jitter = 25.0
        assert_eq!(stats.jitter_ms, Some(25.0));

        let partial = compute_latency_stats(&[Some(80.0), None, Some(120.0)]);
        assert_eq!(partial.ok_count, 2);
        assert_eq!(partial.latency_ms, Some(100.0));
        assert_eq!(partial.jitter_ms, Some(40.0));
        assert_eq!(partial.loss_pct, 33.33);

        let total_loss = compute_latency_stats(&[None, None, None]);
        assert_eq!(total_loss.ok_count, 0);
        assert_eq!(total_loss.loss_pct, 100.0);
        assert!(total_loss.latency_ms.is_none());
    }

    #[test]
    fn google_cleanliness_uses_google_ground_truth_and_never_false_kills_cf_tw_yt_us() {
        // CF=TW while YT=US must stay google_clean=true with an advisory mismatch tag.
        let clean_mismatch = evaluate_google_cleanliness(&GoogleCleanSignals {
            google_status: Some(204),
            google_redirect_location: None,
            yt_gl: Some("US".to_string()),
            ai_studio_status: Some(200),
            ai_studio_redirect_location: None,
            ai_studio_body_snippet: Some("<html>AI Studio Ready</html>".to_string()),
            cf_loc: Some("TW".to_string()),
        });
        assert!(clean_mismatch.google_clean);
        assert!(clean_mismatch.google_risk_mismatch);
        assert_eq!(clean_mismatch.cf_loc.as_deref(), Some("TW"));
        assert_eq!(clean_mismatch.yt_gl.as_deref(), Some("US"));

        // Google 302 redirect to google.cn -> hard fail
        let cn_redirect = evaluate_google_cleanliness(&GoogleCleanSignals {
            google_status: Some(302),
            google_redirect_location: Some("https://www.google.cn/generate_204".to_string()),
            yt_gl: Some("US".to_string()),
            cf_loc: Some("US".to_string()),
            ..Default::default()
        });
        assert!(!cn_redirect.google_clean);
        assert!(!cn_redirect.google_risk_mismatch);

        // Google 302 redirect to /sorry/ captcha wall -> hard fail
        let sorry_redirect = evaluate_google_cleanliness(&GoogleCleanSignals {
            google_status: Some(204),
            google_redirect_location: Some(
                "https://www.google.com/sorry/index?continue=https://www.google.com/".to_string(),
            ),
            yt_gl: Some("US".to_string()),
            cf_loc: Some("US".to_string()),
            ..Default::default()
        });
        assert!(!sorry_redirect.google_clean);
        assert!(is_google_sorry_or_cn_location(
            "https://www.google.com/sorry/index?continue=https://www.google.com/"
        ));
        assert!(!is_google_sorry_or_cn_location("https://www.google.co.jp/"));

        // YouTube GL in {CN, HK} -> hard fail
        for restricted in ["CN", "HK"] {
            let dirty_yt = evaluate_google_cleanliness(&GoogleCleanSignals {
                google_status: Some(204),
                yt_gl: Some(restricted.to_string()),
                cf_loc: Some("SG".to_string()),
                ..Default::default()
            });
            assert!(!dirty_yt.google_clean);
            assert!(dirty_yt.google_risk_mismatch);
        }

        // AI Studio regional block in body -> hard fail
        let dirty_ai = evaluate_google_cleanliness(&GoogleCleanSignals {
            google_status: Some(204),
            yt_gl: Some("JP".to_string()),
            ai_studio_status: Some(200),
            ai_studio_body_snippet: Some(
                "Sorry, this service is not available in your country.".to_string(),
            ),
            cf_loc: Some("JP".to_string()),
            ..Default::default()
        });
        assert!(!dirty_ai.google_clean);
        assert!(dirty_ai.ai_studio_restricted);

        // AI Studio body mentioning "available regions" in a normal doc link must NOT false-fail
        let clean_ai_doc_link = evaluate_google_cleanliness(&GoogleCleanSignals {
            google_status: Some(204),
            yt_gl: Some("US".to_string()),
            ai_studio_status: Some(200),
            ai_studio_body_snippet: Some(
                r#"<html><a href="/docs/available-regions">View available regions</a></html>"#
                    .to_string(),
            ),
            cf_loc: Some("US".to_string()),
            ..Default::default()
        });
        assert!(clean_ai_doc_link.google_clean);
        assert!(!clean_ai_doc_link.ai_studio_restricted);

        // AI Studio exact phrase "Gemini is not currently supported" -> hard fail
        let dirty_ai_gemini_phrase = evaluate_google_cleanliness(&GoogleCleanSignals {
            google_status: Some(204),
            yt_gl: Some("SG".to_string()),
            ai_studio_status: Some(200),
            ai_studio_body_snippet: Some(
                "Gemini is not currently supported in your location.".to_string(),
            ),
            cf_loc: Some("SG".to_string()),
            ..Default::default()
        });
        assert!(!dirty_ai_gemini_phrase.google_clean);
        assert!(dirty_ai_gemini_phrase.ai_studio_restricted);

        // AI Studio 302 redirect to available_regions / available-regions / unsupported -> hard fail
        for loc in [
            "https://ai.google.dev/available_regions",
            "https://ai.google.dev/gemini-api/docs/available-regions",
            "https://aistudio.google.com/unsupported",
            "https://www.google.com/sorry/index",
        ] {
            let dirty_ai_redir = evaluate_google_cleanliness(&GoogleCleanSignals {
                google_status: Some(204),
                yt_gl: Some("US".to_string()),
                ai_studio_status: Some(302),
                ai_studio_redirect_location: Some(loc.to_string()),
                cf_loc: Some("US".to_string()),
                ..Default::default()
            });
            assert!(!dirty_ai_redir.google_clean, "loc={loc} must fail");
            assert!(dirty_ai_redir.ai_studio_restricted, "loc={loc} must restrict AI Studio");
        }
    }

    #[test]
    fn google_endpoints_disables_home_probe_for_loopback_definitions() {
        let prod_def = ProbeDefinition {
            id: "builtin_google_cn".to_string(),
            target_url: DEFAULT_GOOGLE_204_URL.to_string(),
            ..Default::default()
        };
        let prod_ep = GoogleCnEndpoints::from_probe_definition(&prod_def);
        assert_eq!(
            prod_ep.google_home_url.as_deref(),
            Some(DEFAULT_GOOGLE_HOME_URL)
        );

        let local_def = ProbeDefinition {
            id: "test_google".to_string(),
            target_url: "http://127.0.0.1:18080/google_ok".to_string(),
            ..Default::default()
        };
        let local_ep = GoogleCnEndpoints::from_probe_definition(&local_def);
        assert!(local_ep.google_home_url.is_none());
    }

    #[test]
    fn semantic_ai_unlock_evaluators_handle_clean_blocked_and_fallback_cases() {
        // Claude: JP + 401 auth error -> unlocked
        let (ok, _) = evaluate_claude_semantic_unlock(
            Some("JP"),
            Some(401),
            Some(r#"{"type":"error","error":{"type":"authentication_error","message":"x-api-key header is required"}}"#),
        );
        assert!(ok);
        // Claude: trace failed + 400 clean invalid_request -> fallback to api_ok=true
        let (ok, _) = evaluate_claude_semantic_unlock(
            None,
            Some(400),
            Some(r#"{"type":"error","error":{"type":"invalid_request_error","message":"model: Field required"}}"#),
        );
        assert!(ok);
        // Claude: 400 API schema error mentioning broad words ("unsupported", "country", "region")
        // must NOT be misclassified as a geo-block.
        let (ok, _) = evaluate_claude_semantic_unlock(
            Some("US"),
            Some(400),
            Some(r#"{"type":"error","error":{"type":"invalid_request_error","message":"unsupported parameter: country / region is not available in beta"}}"#),
        );
        assert!(ok);
        // Claude: HK in trace -> blocked even if API 401
        let (ok, _) = evaluate_claude_semantic_unlock(Some("HK"), Some(401), Some("authentication_error"));
        assert!(!ok);
        // Claude: 403 or exact geo-block phrase -> blocked
        let (ok, _) = evaluate_claude_semantic_unlock(
            Some("US"),
            Some(403),
            Some("Request not allowed"),
        );
        assert!(!ok);
        for phrase in [
            "Claude is not available in your country",
            "Claude is not available in your region",
            "Your country is not supported",
            "This region is not supported",
            r#"{"error":{"code":"unsupported_country"}}"#,
            r#"{"error":{"code":"unsupported_region"}}"#,
            "Service is unavailable in your country",
        ] {
            let (ok, _) = evaluate_claude_semantic_unlock(Some("US"), Some(400), Some(phrase));
            assert!(!ok, "exact Claude geo-block phrase `{phrase}` must fail");
        }

        // ChatGPT: US + 401 missing api key -> unlocked
        let (ok, _) = evaluate_chatgpt_semantic_unlock(
            Some("US"),
            Some(401),
            Some(r#"{"error":{"message":"You didn't provide an API key."}}"#),
        );
        assert!(ok);
        // ChatGPT: CN in trace -> blocked
        let (ok, _) = evaluate_chatgpt_semantic_unlock(Some("CN"), Some(401), Some("missing key"));
        assert!(!ok);
        // ChatGPT: unsupported_country_region_territory -> blocked
        let (ok, _) = evaluate_chatgpt_semantic_unlock(
            Some("SG"),
            Some(403),
            Some(r#"{"error":{"code":"unsupported_country_region_territory"}}"#),
        );
        assert!(!ok);

        // Gemini / Antigravity: cloudcode 401 UNAUTHENTICATED + eligible Gemini app shell (even with doc link mentioning "available regions") -> unlocked
        let (ok, _) = evaluate_gemini_semantic_unlock(
            Some(401),
            Some(r#"{"error":{"code":401,"status":"UNAUTHENTICATED"}}"#),
            Some(200),
            Some("https://gemini.google.com/app"),
            Some(r#"<html><script>window.WIZ_global_data={"45631641":true};</script><a href="/docs">See available regions</a></html>"#),
        );
        assert!(ok);
        // Gemini: fake API_KEY_INVALID 400 without live app eligibility must NEVER false-green
        let (ok, _) = evaluate_gemini_semantic_unlock(
            Some(400),
            Some(r#"{"error":{"status":"INVALID_ARGUMENT","details":[{"reason":"API_KEY_INVALID"}]}}"#),
            Some(200),
            None,
            Some(r#"<html><a href="/docs">See available regions</a></html>"#),
        );
        assert!(!ok);
        // Gemini: app body exact geo-block phrase -> blocked
        let (ok, _) = evaluate_gemini_semantic_unlock(
            Some(401),
            Some(r#"{"error":{"code":401,"status":"UNAUTHENTICATED"}}"#),
            Some(200),
            None,
            Some("Gemini is not currently supported in this area"),
        );
        assert!(!ok);
        // Gemini: User location is not supported -> blocked
        let (ok, _) = evaluate_gemini_semantic_unlock(
            Some(403),
            Some(r#"{"error":{"message":"User location is not supported for the API use.","status":"FAILED_PRECONDITION"}}"#),
            Some(200),
            None,
            Some("45631641"),
        );
        assert!(!ok);
        // Gemini: redirects to available_regions -> blocked
        let (ok, _) = evaluate_gemini_semantic_unlock(
            Some(401),
            Some(r#"{"error":{"code":401,"status":"UNAUTHENTICATED"}}"#),
            Some(302),
            Some("https://ai.google.dev/available_regions"),
            Some(""),
        );
        assert!(!ok);
    }

    #[test]
    fn chatgpt_semantic_unlock_with_ab_enforces_ab_reachability_and_geo_blocks() {
        let valid_api_body = Some(r#"{"error":{"message":"You didn't provide an API key."}}"#);

        // 1. ab.chatgpt.com timeout / EOF (`None`) -> MUST fail even when trace & api are clean.
        let (ok, detail) = evaluate_chatgpt_semantic_unlock_with_ab(
            Some("US"),
            Some(401),
            valid_api_body,
            None,
            None,
        );
        assert!(!ok);
        assert!(detail.contains("ab=request_failed"), "detail={detail}");

        // 2. ab.chatgpt.com returns 404 / 405 / 400 / 200 (typical Statsig GET responses) -> unlocked.
        for status in [200u16, 202, 204, 400, 401, 404, 405] {
            let (ok, detail) = evaluate_chatgpt_semantic_unlock_with_ab(
                Some("TW"),
                Some(401),
                valid_api_body,
                Some(status),
                Some("Method Not Allowed"),
            );
            assert!(ok, "ab status {status} should pass, detail={detail}");
            assert!(
                detail.contains(&format!("ab=ok(status={status})")),
                "detail={detail}"
            );
        }

        // 3. ab.chatgpt.com returns 403 from Envoy/Statsig origin without WAF/geo block -> pass.
        for origin_403 in [
            r#"{"error":"Missing statsig-api-key"}"#,
            "RBAC: access denied",
        ] {
            let (ok, detail) = evaluate_chatgpt_semantic_unlock_with_ab(
                Some("TW"),
                Some(401),
                valid_api_body,
                Some(403),
                Some(origin_403),
            );
            assert!(
                ok,
                "origin 403 `{origin_403}` proves ab.chatgpt.com reachability, detail={detail}"
            );
        }

        // 4. ab.chatgpt.com returns 451 -> MUST fail.
        let (ok, detail) = evaluate_chatgpt_semantic_unlock_with_ab(
            Some("SG"),
            Some(401),
            valid_api_body,
            Some(451),
            Some("Unavailable For Legal Reasons"),
        );
        assert!(!ok);
        assert!(detail.contains("ab=blocked(status=451"), "detail={detail}");

        // 5. ab.chatgpt.com returns 5xx -> MUST fail.
        let (ok, detail) = evaluate_chatgpt_semantic_unlock_with_ab(
            Some("US"),
            Some(401),
            valid_api_body,
            Some(502),
            Some("Bad Gateway"),
        );
        assert!(!ok);
        assert!(detail.contains("ab=server_error(status=502)"), "detail={detail}");

        // 6. ab.chatgpt.com returns 403/400 with geo-block or Cloudflare WAF challenge -> MUST fail.
        for blocked_body in [
            "<!DOCTYPE html><title>Just a moment...</title>",
            "Attention Required! | Cloudflare",
            r#"{"error":{"code":"unsupported_country"}}"#,
            r#"{"error":{"code":"unsupported_country_region_territory"}}"#,
        ] {
            let (ok, detail) = evaluate_chatgpt_semantic_unlock_with_ab(
                Some("US"),
                Some(401),
                valid_api_body,
                Some(403),
                Some(blocked_body),
            );
            assert!(
                !ok,
                "ab body `{blocked_body}` must fail unlock, detail={detail}"
            );
            assert!(detail.contains("ab=blocked(status=403,geo=true)"), "detail={detail}");
        }
    }

    #[test]
    fn parsers_extract_cf_loc_youtube_gl_and_stage_download_url() {
        let trace = "fl=123f\nh=cp.cloudflare.com\nloc=TW\ntls=TLSv1.3\n";
        assert_eq!(parse_cloudflare_trace_loc(trace).as_deref(), Some("TW"));

        let yt_html = r#"<script>var cfg = {"INNERTUBE_CONTEXT":{"client":{"gl":"JP"}}};</script>"#;
        assert_eq!(parse_youtube_gl(None, yt_html).as_deref(), Some("JP"));
        assert_eq!(parse_youtube_gl(Some("us"), "").as_deref(), Some("US"));

        let staged = build_download_stage_url("http://127.0.0.1:8080/__down?bytes=2097152&tag=a", 524288);
        assert!(staged.contains("bytes=524288"));
        assert!(staged.contains("tag=a"));
    }

    #[tokio::test]
    async fn drain_capped_body_stops_immediately_at_cap() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let total_len = 512 * 1024usize;

        let server = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut req_buf = [0u8; 512];
                let _ = socket.read(&mut req_buf).await;
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {total_len}\r\nConnection: close\r\n\r\n"
                );
                let _ = socket.write_all(header.as_bytes()).await;
                let chunk = vec![b'A'; 16 * 1024];
                for _ in 0..(total_len / chunk.len()) {
                    if socket.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
            }
        });

        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let resp = client
            .get(format!("http://127.0.0.1:{port}/oversized"))
            .send()
            .await
            .unwrap();
        let drained = drain_capped_body(resp, 1024).await.unwrap();
        assert_eq!(drained.len(), 1024);
        assert!(drained.iter().all(|&b| b == b'A'));

        server.abort();
    }

    #[tokio::test]
    async fn latency_probe_warmup_excludes_cold_handshake_and_handles_failures() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted_conns = Arc::new(AtomicUsize::new(0));
        let warm_hits = Arc::new(AtomicUsize::new(0));
        let warmup_fail_hits = Arc::new(AtomicUsize::new(0));
        let fallback_hits = Arc::new(AtomicUsize::new(0));

        let c_conns = Arc::clone(&accepted_conns);
        let c_warm = Arc::clone(&warm_hits);
        let c_wf = Arc::clone(&warmup_fail_hits);
        let c_fb = Arc::clone(&fallback_hits);

        let server = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                c_conns.fetch_add(1, Ordering::SeqCst);
                let c_warm = Arc::clone(&c_warm);
                let c_wf = Arc::clone(&c_wf);
                let c_fb = Arc::clone(&c_fb);

                tokio::spawn(async move {
                    let mut tmp = [0u8; 2048];
                    loop {
                        let mut req_buf = Vec::with_capacity(512);
                        let mut eof = false;
                        while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            let n = socket.read(&mut tmp).await.unwrap_or(0);
                            if n == 0 {
                                eof = true;
                                break;
                            }
                            req_buf.extend_from_slice(&tmp[..n]);
                            if req_buf.len() > 16 * 1024 {
                                eof = true;
                                break;
                            }
                        }
                        if eof && req_buf.is_empty() {
                            break;
                        }
                        let req = String::from_utf8_lossy(&req_buf);
                        let first_line = req.lines().next().unwrap_or_default();
                        let path = first_line.split_whitespace().nth(1).unwrap_or("/");

                        let resp: &[u8] = match path {
                            "/cold_then_hot" => {
                                let idx = c_warm.fetch_add(1, Ordering::SeqCst);
                                if idx == 0 {
                                    // Simulate expensive cold SOCKS5 + TLS handshake (160ms)
                                    sleep(Duration::from_millis(160)).await;
                                } else {
                                    // Simulate fast hot keep-alive RTT (~8ms)
                                    sleep(Duration::from_millis(8)).await;
                                }
                                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                            }
                            "/warmup_fail_then_ok" => {
                                let idx = c_wf.fetch_add(1, Ordering::SeqCst);
                                if idx == 0 {
                                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                                } else {
                                    sleep(Duration::from_millis(5)).await;
                                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                                }
                            }
                            "/warmup_ok_then_fail" => {
                                let idx = c_fb.fetch_add(1, Ordering::SeqCst);
                                if idx == 0 {
                                    sleep(Duration::from_millis(12)).await;
                                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                                } else {
                                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                                }
                            }
                            _ => {
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            }
                        };

                        if socket.write_all(resp).await.is_err() {
                            break;
                        }
                        if path == "/all_fail" {
                            break;
                        }
                    }
                });
            }
        });

        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap();

        // 1. Cold handshake (160ms) stripped; 2 hot samples measured on reused keep-alive socket.
        let def_warm = ProbeDefinition {
            id: "latency_warm".to_string(),
            target_url: format!("http://127.0.0.1:{port}/cold_then_hot"),
            method: "GET".to_string(),
            expected_status: Some(204),
            timeout_ms: 2000,
            ..Default::default()
        };
        let conns_before = accepted_conns.load(Ordering::SeqCst);
        let rec_warm = run_latency_probe_with_warmup(&client, "n1", &def_warm, 3, true).await;
        assert!(rec_warm.ok, "detail={:?}", rec_warm.detail);
        assert_eq!(warm_hits.load(Ordering::SeqCst), 3); // 1 warmup + 2 hot samples
        assert_eq!(
            accepted_conns.load(Ordering::SeqCst) - conns_before,
            1,
            "warmup and measured samples must reuse the same keep-alive connection"
        );
        let rtt = rec_warm.latency_ms.expect("latency_ms present");
        assert!(
            rtt < 80.0,
            "cold 160ms warmup must be excluded from hot RTT, got {rtt}ms (detail={:?})",
            rec_warm.detail
        );
        assert_eq!(rec_warm.loss_pct, Some(0.0));

        // 2. Warmup failure must NOT abort; proceeds with full `sample_count` (3) attempts.
        let def_wf = ProbeDefinition {
            id: "latency_wf".to_string(),
            target_url: format!("http://127.0.0.1:{port}/warmup_fail_then_ok"),
            ..def_warm.clone()
        };
        let rec_wf = run_latency_probe_with_warmup(&client, "n1", &def_wf, 3, true).await;
        assert!(rec_wf.ok, "detail={:?}", rec_wf.detail);
        assert_eq!(warmup_fail_hits.load(Ordering::SeqCst), 4); // 1 failed warmup + 3 ok samples
        assert_eq!(rec_wf.loss_pct, Some(0.0));

        // 3. Warmup succeeds, all hot samples fail -> falls back to warmup timing with honest loss%.
        let def_fb = ProbeDefinition {
            id: "latency_fb".to_string(),
            target_url: format!("http://127.0.0.1:{port}/warmup_ok_then_fail"),
            ..def_warm.clone()
        };
        let rec_fb = run_latency_probe_with_warmup(&client, "n1", &def_fb, 3, true).await;
        assert!(rec_fb.ok, "detail={:?}", rec_fb.detail);
        assert!(rec_fb.latency_ms.unwrap_or(0.0) >= 5.0);
        assert_eq!(rec_fb.loss_pct, Some(66.67));
        assert!(
            rec_fb
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("warmup_fallback=true")
        );

        // 4. Warmup and all samples fail -> ok=false, loss_pct=100.0.
        let def_fail = ProbeDefinition {
            id: "latency_fail".to_string(),
            target_url: format!("http://127.0.0.1:{port}/all_fail"),
            ..def_warm
        };
        let rec_fail = run_latency_probe_with_warmup(&client, "n1", &def_fail, 3, true).await;
        assert!(!rec_fail.ok);
        assert!(rec_fail.latency_ms.is_none());
        assert_eq!(rec_fail.loss_pct, Some(100.0));

        server.abort();
    }

    #[tokio::test]
    async fn latency_probe_early_stops_on_consecutive_blackhole_timeout_or_hard_reset() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let stall_hits = Arc::new(AtomicUsize::new(0));
        let reset_hits = Arc::new(AtomicUsize::new(0));
        let recover_hits = Arc::new(AtomicUsize::new(0));

        let c_stall = Arc::clone(&stall_hits);
        let c_reset = Arc::clone(&reset_hits);
        let c_recover = Arc::clone(&recover_hits);

        let server = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let c_stall = Arc::clone(&c_stall);
                let c_reset = Arc::clone(&c_reset);
                let c_recover = Arc::clone(&c_recover);
                tokio::spawn(async move {
                    let mut req_buf = Vec::with_capacity(1024);
                    let mut tmp = [0u8; 512];
                    loop {
                        req_buf.clear();
                        let mut eof = false;
                        while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            let n = socket.read(&mut tmp).await.unwrap_or(0);
                            if n == 0 {
                                eof = true;
                                break;
                            }
                            req_buf.extend_from_slice(&tmp[..n]);
                            if req_buf.len() > 8 * 1024 {
                                eof = true;
                                break;
                            }
                        }
                        if eof && req_buf.is_empty() {
                            break;
                        }
                        let req = String::from_utf8_lossy(&req_buf);
                        let path = req
                            .lines()
                            .next()
                            .unwrap_or_default()
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or("/");
                        match path {
                            "/blackhole_timeout" => {
                                c_stall.fetch_add(1, Ordering::SeqCst);
                                sleep(Duration::from_secs(5)).await;
                                break;
                            }
                            "/hard_drop" => {
                                c_reset.fetch_add(1, Ordering::SeqCst);
                                // Drop TCP connection immediately without any HTTP response.
                                break;
                            }
                            "/hard_drop_then_ok" => {
                                let idx = c_recover.fetch_add(1, Ordering::SeqCst);
                                if idx == 0 {
                                    break;
                                }
                                if socket
                                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n")
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            _ => break,
                        }
                    }
                });
            }
        });

        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap();

        // 1. Consecutive timeout (warmup + sample #1) early-stops at 2 attempts instead of 4.
        let def_timeout = ProbeDefinition {
            id: "builtin_latency".to_string(),
            target_url: format!("http://127.0.0.1:{port}/blackhole_timeout"),
            method: "GET".to_string(),
            expected_status: Some(204),
            timeout_ms: 250,
            ..Default::default()
        };
        let rec_timeout = run_latency_probe_with_warmup(&client, "n-dead", &def_timeout, 3, true).await;
        assert!(!rec_timeout.ok);
        assert!(rec_timeout.latency_ms.is_none());
        assert_eq!(rec_timeout.loss_pct, Some(100.0));
        assert_eq!(
            stall_hits.load(Ordering::SeqCst),
            2,
            "blackhole timeout must early-stop after warmup + sample #1 (2 attempts, not 4)"
        );
        let detail_t = rec_timeout.detail.as_deref().unwrap_or("");
        assert!(detail_t.contains("blackhole_early_stop"), "detail={detail_t}");
        assert!(
            detail_t.to_ascii_lowercase().contains("timed out"),
            "timeout classification must be preserved in detail={detail_t}"
        );

        // 2. Consecutive hard connection drop (warmup + sample #1) early-stops at 2 attempts.
        let def_drop = ProbeDefinition {
            target_url: format!("http://127.0.0.1:{port}/hard_drop"),
            timeout_ms: 1000,
            ..def_timeout.clone()
        };
        let rec_drop = run_latency_probe_with_warmup(&client, "n-drop", &def_drop, 3, true).await;
        assert!(!rec_drop.ok);
        assert_eq!(rec_drop.loss_pct, Some(100.0));
        assert_eq!(
            reset_hits.load(Ordering::SeqCst),
            2,
            "hard drop must early-stop after warmup + sample #1 (2 attempts, not 4)"
        );
        let detail_d = rec_drop.detail.as_deref().unwrap_or("");
        assert!(detail_d.contains("blackhole_early_stop"), "detail={detail_d}");

        // 3. Warmup hard drop followed by sample #1 success must NOT early-stop (full recovery).
        let def_recover = ProbeDefinition {
            target_url: format!("http://127.0.0.1:{port}/hard_drop_then_ok"),
            timeout_ms: 1000,
            ..def_timeout
        };
        let rec_recover =
            run_latency_probe_with_warmup(&client, "n-rec", &def_recover, 3, true).await;
        assert!(rec_recover.ok, "detail={:?}", rec_recover.detail);
        assert_eq!(rec_recover.loss_pct, Some(0.0));
        assert_eq!(recover_hits.load(Ordering::SeqCst), 4);

        server.abort();
    }

    #[tokio::test]
    async fn throughput_stage2_failure_and_stage1_abort_never_leak_residual_mbps() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let up_hits = Arc::new(AtomicUsize::new(0));
        let down_hits = Arc::new(AtomicUsize::new(0));
        let c_up = Arc::clone(&up_hits);
        let c_down = Arc::clone(&down_hits);

        let server = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let c_up = Arc::clone(&c_up);
                let c_down = Arc::clone(&c_down);
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(4096);
                    let mut tmp = [0u8; 4096];
                    loop {
                        buf.clear();
                        let mut header_end = None;
                        while header_end.is_none() {
                            let n = socket.read(&mut tmp).await.unwrap_or(0);
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                            header_end = buf.windows(4).position(|w| w == b"\r\n\r\n");
                        }
                        let hend = header_end.unwrap();
                        let header_str = String::from_utf8_lossy(&buf[..hend]);
                        let first = header_str.lines().next().unwrap_or("");
                        let path = first.split_whitespace().nth(1).unwrap_or("/");
                        let content_len: usize = header_str
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        let mut read_body = buf.len().saturating_sub(hend + 4);
                        while read_body < content_len {
                            let n = socket.read(&mut tmp).await.unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            read_body += n;
                        }

                        if path.starts_with("/up_stage2_fail") {
                            let hit = c_up.fetch_add(1, Ordering::SeqCst);
                            if hit == 0 {
                                let _ = socket
                                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                                    .await;
                            } else {
                                let _ = socket
                                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                    .await;
                            }
                            return;
                        } else if path.starts_with("/down_stage2_fail") {
                            let hit = c_down.fetch_add(1, Ordering::SeqCst);
                            if hit == 0 {
                                let body = vec![b'D'; 16 * 1024];
                                let hdr = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = socket.write_all(hdr.as_bytes()).await;
                                let _ = socket.write_all(&body).await;
                            } else {
                                let _ = socket
                                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                    .await;
                            }
                            return;
                        } else {
                            let _ = socket
                                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                            return;
                        }
                    }
                });
            }
        });

        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap();
        let cfg = ThroughputProbeConfig {
            fuse_bytes: 16 * 1024,
            fuse_min_mbps: 0.01,
            max_payload_bytes: 64 * 1024,
        };

        // 1. Stage-2 upload failure -> ok=false AND up_mbps=None (stage1_mbps kept in detail only)
        let up_def = ProbeDefinition {
            id: "builtin_upload".to_string(),
            kind: crate::models::ProbeKind::Upload,
            target_url: format!("http://127.0.0.1:{port}/up_stage2_fail"),
            method: "POST".to_string(),
            expected_status: Some(200),
            payload_bytes: Some(32 * 1024),
            timeout_ms: 3000,
            ..Default::default()
        };
        let up_rec = run_upload_probe_with_config(&client, "n1", &up_def, &cfg).await;
        assert!(!up_rec.ok);
        assert_eq!(up_rec.up_mbps, None);
        assert!(
            up_rec
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("stage2_upload_failed")
        );

        // 2. Stage-2 download failure -> ok=false AND down_mbps=None
        let down_def = ProbeDefinition {
            id: "builtin_download".to_string(),
            kind: crate::models::ProbeKind::Download,
            target_url: format!("http://127.0.0.1:{port}/down_stage2_fail?bytes=32768"),
            method: "GET".to_string(),
            expected_status: Some(200),
            payload_bytes: Some(32 * 1024),
            timeout_ms: 3000,
            ..Default::default()
        };
        let down_rec = run_download_probe_with_config(&client, "n1", &down_def, &cfg).await;
        assert!(!down_rec.ok);
        assert_eq!(down_rec.down_mbps, None);
        assert!(
            down_rec
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("stage2_download_failed")
        );

        // 3. Stage-1 HTTP error abort -> ok=false AND up_mbps/down_mbps == None (not Some(0.0))
        let abort_up = ProbeDefinition {
            target_url: format!("http://127.0.0.1:{port}/abort_500"),
            ..up_def
        };
        let rec_abort_up = run_upload_probe_with_config(&client, "n1", &abort_up, &cfg).await;
        assert!(!rec_abort_up.ok);
        assert_eq!(rec_abort_up.up_mbps, None);

        let abort_down = ProbeDefinition {
            target_url: format!("http://127.0.0.1:{port}/abort_500"),
            ..down_def
        };
        let rec_abort_down = run_download_probe_with_config(&client, "n1", &abort_down, &cfg).await;
        assert!(!rec_abort_down.ok);
        assert_eq!(rec_abort_down.down_mbps, None);

        server.abort();
    }

    #[test]
    fn ip_purity_parsers_reject_invalid_or_missing_fields_and_prevent_ip_leak_or_asas_prefix() {
        // 1. ip-api.com: HTTP != 200, status:"fail", or missing both proxy & hosting -> None!
        assert_eq!(parse_ipapi_json(429, r#"{"status":"success","proxy":false,"hosting":false}"#), None);
        assert_eq!(
            parse_ipapi_json(200, r#"{"status":"fail","message":"private range"}"#),
            None
        );
        assert_eq!(
            parse_ipapi_json(200, r#"{"status":"success","countryCode":"TW","isp":"HiNet"}"#),
            None
        );
        assert_eq!(parse_ipapi_json(200, "<html>Rate Limited</html>"), None);

        // Valid ip-api Akari proxy=true payload (must never leak query IP).
        let akari_api = parse_ipapi_json(
            200,
            r#"{"status":"success","query":"203.0.113.88","countryCode":"TW","isp":"Akari Networks","org":"Akari Networks","as":"AS38136 Akari Networks","mobile":false,"proxy":true,"hosting":true}"#,
        )
        .expect("valid akari ip-api payload");
        assert_eq!(akari_api.country_code.as_deref(), Some("TW"));
        assert_eq!(akari_api.proxy, Some(true));
        assert_eq!(akari_api.hosting, Some(true));
        assert_eq!(akari_api.asn.as_deref(), Some("AS38136 Akari Networks"));
        assert!(!akari_api.asn.as_deref().unwrap_or("").contains("203.0.113.88"));

        // 2. ipquery.io: HTTP != 200, missing risk, or empty risk:{} -> None!
        assert_eq!(parse_ipquery_json(503, r#"{"risk":{"is_proxy":false}}"#), None);
        assert_eq!(parse_ipquery_json(200, r#"{"ip":"203.0.113.10","location":{"country_code":"TW"}}"#), None);
        assert_eq!(parse_ipquery_json(200, r#"{"risk":{}}"#), None);

        // ASN prefix deduplication: "ASAS3462", "AS3462", "3462" all normalize cleanly to "AS3462 HiNet".
        let tw_ipq = parse_ipquery_json(
            200,
            r#"{"ip":"198.51.100.7","isp":{"asn":"ASAS3462","org":"HiNet"},"location":{"country_code":"tw"},"risk":{"is_proxy":false,"is_vpn":false,"is_tor":false,"is_datacenter":false,"is_mobile":false,"risk_score":0}}"#,
        )
        .expect("valid tw ipquery payload");
        assert_eq!(tw_ipq.country_code.as_deref(), Some("TW"));
        assert_eq!(tw_ipq.asn.as_deref(), Some("AS3462 HiNet"));
        assert!(!tw_ipq.asn.as_deref().unwrap_or("").contains("ASAS"));
        assert!(!tw_ipq.asn.as_deref().unwrap_or("").contains("198.51.100.7"));

        // Pure numeric ASN and literal IP in org must be normalized/stripped safely.
        assert_eq!(format_asn_label(Some("3462"), Some("HiNet")).as_deref(), Some("AS3462 HiNet"));
        assert_eq!(format_asn_label(Some("198.51.100.1"), Some("2001:db8::1")), None);
    }

    #[test]
    fn windsurf_semantic_unlock_kills_akari_proxy_risk_allows_clean_and_advises_datacenter_vpn() {
        let ok_codeium_api = WindsurfApiResponseSignals {
            status: Some(415),
            via_header: Some("1.1 google".to_string()),
            has_accept_post: true,
            content_type: Some("application/json".to_string()),
            body: Some(r#"{"code":"unknown","message":"unsupported media type"}"#.to_string()),
        };

        // 1a. Authoritative high-risk proxy (ipquery is_proxy=true / Tor / risk_score>=80):
        //     MUST fail unlocked=false + proxy_risk across all 4 AI services!
        let high_risk_ipq = parse_ipquery_json(
            200,
            r#"{"isp":{"asn":"AS38136","org":"Akari Networks"},"location":{"country_code":"TW"},"risk":{"is_proxy":true,"is_vpn":false,"is_tor":false,"is_datacenter":true,"risk_score":85}}"#,
        )
        .unwrap();
        let akari_ipapi = parse_ipapi_json(
            200,
            r#"{"status":"success","countryCode":"TW","as":"AS38136 Akari Networks","proxy":true,"hosting":true,"mobile":false}"#,
        )
        .unwrap();
        let akari_high_sig = merge_ip_purity_signals(Some(&high_risk_ipq), Some(&akari_ipapi));
        assert_eq!(akari_high_sig.ip_risk_level, "proxy_risk");
        assert_eq!(akari_high_sig.ip_clean, Some(false));
        let (ok, detail) = evaluate_windsurf_semantic_unlock(&ok_codeium_api, &akari_high_sig);
        assert!(!ok, "authoritative proxy_risk MUST NOT pass Windsurf semantic unlock: {detail}");
        assert!(detail.starts_with("semantic_windsurf: "), "detail={detail}");
        assert!(detail.contains("reason=high_risk_proxy_ip"), "detail={detail}");
        assert!(detail.contains("ip_risk=proxy_risk"), "detail={detail}");
        assert!(detail.contains("AS38136 Akari Networks"), "detail={detail}");

        // 1b. Lone ip-api proxy=true while ipquery reports clean commercial IDC (is_proxy=false,
        //     risk_score=0, is_datacenter=true) or is unavailable MUST classify as `datacenter`
        //     advisory (ip_clean=false) instead of false-killing usable airport relays as red proxy_risk.
        let benign_idc_ipq = parse_ipquery_json(
            200,
            r#"{"isp":{"asn":"AS38136","org":"Akari Networks"},"location":{"country_code":"TW"},"risk":{"is_proxy":false,"is_vpn":false,"is_tor":false,"is_datacenter":true,"risk_score":0}}"#,
        )
        .unwrap();
        let akari_idc_sig = merge_ip_purity_signals(Some(&benign_idc_ipq), Some(&akari_ipapi));
        assert_eq!(akari_idc_sig.ip_risk_level, "datacenter");
        assert_eq!(akari_idc_sig.ip_clean, Some(false));
        let (ok_idc, detail_idc) = evaluate_windsurf_semantic_unlock(&ok_codeium_api, &akari_idc_sig);
        assert!(ok_idc, "benign IDC with lone ip-api proxy=true should stay unlocked advisory: {detail_idc}");
        assert!(detail_idc.contains("reason=ok_datacenter_advisory"), "detail={detail_idc}");

        let lone_ipapi_sig = merge_ip_purity_signals(None, Some(&akari_ipapi));
        assert_eq!(lone_ipapi_sig.ip_risk_level, "datacenter");
        assert_eq!(lone_ipapi_sig.ip_clean, Some(false));
        assert!(
            lone_ipapi_sig
                .ip_risk_flags
                .as_deref()
                .unwrap_or("")
                .contains("proxy_hint"),
            "flags={:?}",
            lone_ipapi_sig.ip_risk_flags
        );

        // 1c. Gemini semantic unlock preserves concise error tag when app request fails, and
        //     passes with datacenter advisory on benign IDC IPs.
        let (gem_fail, gem_fail_detail) = evaluate_gemini_antigravity_semantic_unlock(
            None,
            None,
            Some("timeout"),
            Some(401),
            Some("UNAUTHENTICATED"),
            Some(true),
            Some("TW"),
            Some("TW"),
            &akari_idc_sig,
        );
        assert!(!gem_fail);
        assert!(gem_fail_detail.contains("app=request_failed(timeout)"), "detail={gem_fail_detail}");

        let (gem_ok, gem_ok_detail) = evaluate_gemini_antigravity_semantic_unlock(
            Some(200),
            Some("https://gemini.google.com/app"),
            Some("<html><script>WIZ_global_data={\"45631641\":true,\"url\":\"gemini.google.com\"}</script></html>"),
            Some(401),
            Some("UNAUTHENTICATED"),
            Some(true),
            Some("TW"),
            Some("TW"),
            &akari_idc_sig,
        );
        assert!(gem_ok, "benign IDC must pass Gemini with datacenter advisory: {gem_ok_detail}");
        assert!(gem_ok_detail.contains("reason=ok_datacenter_advisory"), "detail={gem_ok_detail}");

        // 2. Ordinary airport node: ipquery is_vpn=true + risk_score=35, ip-api proxy=false, hosting=true
        //    MUST be classified as `datacenter` (NOT proxy_risk) and unlocked=true so ordinary
        //    datacenter relays are not false-killed while still carrying ip_clean=Some(false).
        let vpn_ipq = parse_ipquery_json(
            200,
            r#"{"isp":{"asn":"AS20473","org":"Vultr"},"location":{"country_code":"JP"},"risk":{"is_proxy":false,"is_vpn":true,"is_tor":false,"is_datacenter":true,"risk_score":35}}"#,
        )
        .unwrap();
        let vpn_ipapi = parse_ipapi_json(
            200,
            r#"{"status":"success","countryCode":"JP","as":"AS20473 The Constant Company","proxy":false,"hosting":true,"mobile":false}"#,
        )
        .unwrap();
        let dc_sig = merge_ip_purity_signals(Some(&vpn_ipq), Some(&vpn_ipapi));
        assert_eq!(dc_sig.ip_risk_level, "datacenter");
        assert_eq!(dc_sig.ip_clean, Some(false));
        let (ok_dc, detail_dc) = evaluate_windsurf_semantic_unlock(&ok_codeium_api, &dc_sig);
        assert!(ok_dc, "ordinary datacenter/vpn should remain unlocked with advisory: {detail_dc}");
        assert!(detail_dc.contains("ip_risk=datacenter"), "detail={detail_dc}");

        // 3. Taiwan residential ISP (HiNet clean): unlocked=true + ip_clean=Some(true) + clean.
        let tw_ipq = parse_ipquery_json(
            200,
            r#"{"isp":{"asn":"AS3462","org":"HiNet"},"location":{"country_code":"TW"},"risk":{"is_proxy":false,"is_vpn":false,"is_tor":false,"is_datacenter":false,"risk_score":0}}"#,
        )
        .unwrap();
        let tw_ipapi = parse_ipapi_json(
            200,
            r#"{"status":"success","countryCode":"TW","as":"AS3462 Data Communication Business Group","proxy":false,"hosting":false,"mobile":false}"#,
        )
        .unwrap();
        let clean_sig = merge_ip_purity_signals(Some(&tw_ipq), Some(&tw_ipapi));
        assert_eq!(clean_sig.ip_risk_level, "clean");
        assert_eq!(clean_sig.ip_clean, Some(true));
        assert_eq!(clean_sig.ip_risk_flags, None);
        let (ok_clean, detail_clean) = evaluate_windsurf_semantic_unlock(&ok_codeium_api, &clean_sig);
        assert!(ok_clean, "clean TW residential must unlock: {detail_clean}");
        assert!(detail_clean.contains("ip_risk=clean"), "detail={detail_clean}");

        // 4. Blocked jurisdictions (HK / CN): MUST fail unlocked=false even with clean IP & 415 API.
        for blocked_cc in ["HK", "CN"] {
            let blocked_sig = IpPuritySignals {
                country_code: Some(blocked_cc.to_string()),
                ip_clean: Some(true),
                ip_risk_level: "clean".to_string(),
                ip_asn: Some("AS4760 HKT".to_string()),
                ..Default::default()
            };
            let (ok_geo, detail_geo) =
                evaluate_windsurf_semantic_unlock(&ok_codeium_api, &blocked_sig);
            assert!(!ok_geo, "country {blocked_cc} must be geo-blocked: {detail_geo}");
            assert!(detail_geo.contains("reason=geo_blocked"), "detail={detail_geo}");
        }

        // 5. Dual-source failure/timeout -> ip_risk_level="unknown", ip_clean=None; degrades to API truth.
        let unknown_sig = merge_ip_purity_signals(None, None);
        assert_eq!(unknown_sig.ip_risk_level, "unknown");
        assert_eq!(unknown_sig.ip_clean, None);
        let (ok_unknown, detail_unknown) =
            evaluate_windsurf_semantic_unlock(&ok_codeium_api, &unknown_sig);
        assert!(ok_unknown, "unknown IP risk degrades to Codeium API truth: {detail_unknown}");
        assert!(detail_unknown.contains("ip_risk=unknown"), "detail={detail_unknown}");

        // 6. Partial source missing `hosting` (ip-api returns only proxy:false) MUST stay unknown (no fake green).
        let partial_api = parse_ipapi_json(200, r#"{"status":"success","proxy":false}"#).unwrap();
        let partial_sig = merge_ip_purity_signals(None, Some(&partial_api));
        assert_eq!(partial_sig.ip_risk_level, "unknown");
        assert_eq!(partial_sig.ip_clean, None);

        // 7. Codeium API 403 / 429 / Cloudflare challenge / missing gateway signature -> unlocked=false.
        let cf_403 = WindsurfApiResponseSignals {
            status: Some(403),
            body: Some("<html><title>Just a moment...</title></html>".to_string()),
            ..Default::default()
        };
        let (ok_403, _) = evaluate_windsurf_semantic_unlock(&cf_403, &clean_sig);
        assert!(!ok_403);

        let hijack_404 = WindsurfApiResponseSignals {
            status: Some(404),
            content_type: Some("text/html".to_string()),
            body: Some("<html>Captive Portal Not Found</html>".to_string()),
            ..Default::default()
        };
        let (ok_hijack, detail_hijack) = evaluate_windsurf_semantic_unlock(&hijack_404, &clean_sig);
        assert!(!ok_hijack, "404 without ConnectRPC/Google gateway signature must fail: {detail_hijack}");

        // 8. 404/400/401 with bare text/plain (no Google Via or Accept-Post) MUST also fail.
        for status_code in [400u16, 401u16, 404u16] {
            let plain_err = WindsurfApiResponseSignals {
                status: Some(status_code),
                content_type: Some("text/plain".to_string()),
                body: Some("Not Found".to_string()),
                ..Default::default()
            };
            let (ok_plain, detail_plain) =
                evaluate_windsurf_semantic_unlock(&plain_err, &clean_sig);
            assert!(
                !ok_plain,
                "status {status_code} bare text/plain without gateway header must fail: {detail_plain}"
            );
        }

        // 9. Non-ASCII ASN/Org strings must never panic UTF-8 slicing and embedded IPs must be stripped.
        assert_eq!(
            format_asn_label(Some("中华电信"), Some("台湾节点 203.0.113.55")).as_deref(),
            Some("中华电信 台湾节点")
        );
        assert_eq!(
            format_asn_label(Some("AS中国"), Some("AS3462 HiNet 2001:db8::9")).as_deref(),
            Some("AS中国 AS3462 HiNet")
        );

        // 10. Dual-source country mismatch: blocked region (HK/CN) MUST win conservatively over non-blocked (TW).
        let conflict_ipq = parse_ipquery_json(
            200,
            r#"{"isp":{"asn":"AS3462","org":"Broadcast"},"location":{"country_code":"TW"},"risk":{"is_proxy":false,"is_vpn":false,"is_tor":false,"is_datacenter":false,"risk_score":10}}"#,
        )
        .unwrap();
        let conflict_ipapi = parse_ipapi_json(
            200,
            r#"{"status":"success","countryCode":"HK","as":"AS3462 Broadcast","proxy":false,"hosting":false,"mobile":false}"#,
        )
        .unwrap();
        let conflict_sig = merge_ip_purity_signals(Some(&conflict_ipq), Some(&conflict_ipapi));
        assert_eq!(conflict_sig.country_code.as_deref(), Some("HK"));
        let (ok_conflict, detail_conflict) =
            evaluate_windsurf_semantic_unlock(&ok_codeium_api, &conflict_sig);
        assert!(
            !ok_conflict,
            "dual-source conflict with HK must conservatively geo-block: {detail_conflict}"
        );

        // 11. Medium risk_score (50..79) without proxy/tor classifies as datacenter advisory (not proxy_risk).
        let med_risk_ipq = parse_ipquery_json(
            200,
            r#"{"isp":{"asn":"AS20473","org":"Vultr"},"location":{"country_code":"JP"},"risk":{"is_proxy":false,"is_vpn":false,"is_tor":false,"is_datacenter":false,"risk_score":65}}"#,
        )
        .unwrap();
        let med_sig = merge_ip_purity_signals(Some(&med_risk_ipq), None);
        assert_eq!(med_sig.ip_risk_level, "datacenter");
        assert_eq!(med_sig.ip_clean, Some(false));
    }

    #[test]
    fn gemini_antigravity_blocks_google_cn_and_hk_and_requires_app_plus_cloudcode() {
        let clean_tw = IpPuritySignals {
            country_code: Some("TW".to_string()),
            ip_clean: Some(true),
            ip_risk_level: "clean".to_string(),
            ip_asn: Some("AS3462 HiNet".to_string()),
            ..Default::default()
        };
        let valid_app = Some("<html><script>window.WIZ_global_data={\"45631641\":true};</script></html>");
        let valid_cc = Some(r#"{"error":{"code":401,"message":"Request is missing required authentication credential.","status":"UNAUTHENTICATED"}}"#);

        // 1. Clean TW node with live Gemini app + Cloud Code 401 -> unlocked.
        let (ok, detail) = evaluate_gemini_antigravity_semantic_unlock(
            Some(200),
            Some("https://gemini.google.com/app"),
            valid_app,
            Some(401),
            valid_cc,
            Some(true),
            Some("TW"),
            Some("TW"),
            &clean_tw,
        );
        assert!(ok, "clean TW Gemini+Antigravity must pass: {detail}");
        assert!(detail.contains("reason=ok_clean"), "detail={detail}");

        // 2. Node flagged google_clean=false (送中 / HK) MUST NEVER light up Gemini green!
        let (ok_dirty, detail_dirty) = evaluate_gemini_antigravity_semantic_unlock(
            Some(200),
            Some("https://gemini.google.com/app"),
            valid_app,
            Some(401),
            valid_cc,
            Some(false),
            Some("HK"),
            Some("HK"),
            &clean_tw,
        );
        assert!(!ok_dirty, "google_clean=false MUST hard-block Gemini: {detail_dirty}");
        assert!(detail_dirty.contains("reason=google_cn_restricted"), "detail={detail_dirty}");

        // 3. Antigravity Cloud Code backend 403 geo-blocked -> MUST fail even if app shell returned 200.
        let (ok_cc403, _) = evaluate_gemini_antigravity_semantic_unlock(
            Some(200),
            Some("https://gemini.google.com/app"),
            valid_app,
            Some(403),
            Some(r#"{"error":{"status":"PERMISSION_DENIED","message":"User location is not supported"}}"#),
            Some(true),
            Some("TW"),
            Some("TW"),
            &clean_tw,
        );
        assert!(!ok_cc403);
    }

    #[test]
    fn claude_code_and_chatgpt_codex_enforce_real_apis_and_ip_purity_risk() {
        let clean_tw = IpPuritySignals {
            country_code: Some("TW".to_string()),
            ip_clean: Some(true),
            ip_risk_level: "clean".to_string(),
            ip_asn: Some("AS3462 HiNet".to_string()),
            ..Default::default()
        };
        let proxy_cz = IpPuritySignals {
            country_code: Some("CZ".to_string()),
            ip_clean: Some(false),
            ip_risk_level: "proxy_risk".to_string(),
            ip_asn: Some("AS50338 GamerHost".to_string()),
            ip_risk_flags: Some("proxy,datacenter".to_string()),
            ..Default::default()
        };
        let dc_jp = IpPuritySignals {
            country_code: Some("JP".to_string()),
            ip_clean: Some(false),
            ip_risk_level: "datacenter".to_string(),
            ip_asn: Some("AS20473 Vultr".to_string()),
            ip_risk_flags: Some("datacenter".to_string()),
            ..Default::default()
        };
        let anth_401 = Some(r#"{"type":"error","error":{"type":"authentication_error","message":"x-api-key header is required"}}"#);

        // 1. Claude Code: clean TW + dual Anthropic 401 -> unlocked & ok_clean.
        let (ok_cc, d_cc) = evaluate_claude_code_semantic_unlock(
            Some("TW"),
            Some(401),
            anth_401,
            Some(401),
            anth_401,
            &clean_tw,
        );
        assert!(ok_cc, "clean TW Claude Code must pass: {d_cc}");
        assert!(d_cc.contains("reason=ok_clean"), "d={d_cc}");

        // 2. Claude Code on proxy_risk IP (e.g. CZ GamerHost) -> blocked with high_risk_proxy_ip!
        let (ok_risk, d_risk) = evaluate_claude_code_semantic_unlock(
            Some("CZ"),
            Some(401),
            anth_401,
            Some(401),
            anth_401,
            &proxy_cz,
        );
        assert!(!ok_risk, "proxy_risk IP must be flagged blocked for Claude Code: {d_risk}");
        assert!(d_risk.contains("reason=high_risk_proxy_ip"), "d={d_risk}");

        // 3. Claude Code on ordinary datacenter IP -> unlocked with ok_datacenter_advisory.
        let (ok_dc, d_dc) = evaluate_claude_code_semantic_unlock(
            Some("JP"),
            Some(401),
            anth_401,
            Some(401),
            anth_401,
            &dc_jp,
        );
        assert!(ok_dc, "datacenter IP should remain usable with advisory: {d_dc}");
        assert!(d_dc.contains("reason=ok_datacenter_advisory"), "d={d_dc}");

        // 4. ChatGPT / Codex: real codex/usage 401 passes, 403 blocks!
        let oai_401 = Some(r#"{"error":{"message":"You didn't provide an API key."}}"#);
        let (ok_gpt, _) = evaluate_chatgpt_codex_semantic_unlock(
            Some("TW"),
            Some(401),
            oai_401,
            Some(401),
            Some(r#"{"detail":"Unauthorized"}"#),
            &clean_tw,
        );
        assert!(ok_gpt);

        let (ok_gpt_403, _) = evaluate_chatgpt_codex_semantic_unlock(
            Some("TW"),
            Some(401),
            oai_401,
            Some(403),
            Some("Access denied"),
            &clean_tw,
        );
        assert!(!ok_gpt_403, "Codex 403 must not pass");

        // 5. Triple-source ipinfo.io datacenter ASN detection (BAGE CLOUD) vs residential rDNS (HiNet).
        let bage_info = parse_ipinfo_json(
            200,
            r#"{"country":"SG","org":"AS63150 BAGE CLOUD LLC"}"#,
        )
        .unwrap();
        let bage_sig = merge_ip_purity_signals_v3(None, None, Some(&bage_info));
        assert_eq!(bage_sig.ip_risk_level, "datacenter");
    }

    #[tokio::test]
    async fn live_gemini_and_ip_purity_via_optional_env_proxy() {
        let Some(port_raw) = std::env::var("CATCLOUD_LIVE_GEMINI_PROXY_PORT").ok() else {
            // Offline/CI default: verify direct client builder succeeds with enlarged H2 header budget.
            let client = crate::probe::isolated_runner::build_direct_no_proxy_client(
                Duration::from_secs(5),
                true,
                None,
            )
            .expect("direct client with 128KiB H2 header limit");
            drop(client);
            return;
        };
        let port: u16 = port_raw.trim().parse().expect("valid proxy port");
        let client = crate::probe::isolated_runner::build_isolated_http_client_with_options(
            port,
            Duration::from_secs(12),
            crate::probe::isolated_runner::IsolatedProxyScheme::HttpConnect,
            true,
            None,
        )
        .expect("isolated proxy client");

        let ip_sig = query_ip_purity_signals(&client).await;
        println!(
            "[LIVE_PROBE] ip_purity: risk={} ip_clean={:?} cc={:?} asn={:?} flags={:?}",
            ip_sig.ip_risk_level, ip_sig.ip_clean, ip_sig.country_code, ip_sig.ip_asn, ip_sig.ip_risk_flags
        );
        let shared = L1SharedProbeContext {
            google_clean: Some(true),
            yt_gl: Some("TW".to_string()),
            cf_loc: Some("TW".to_string()),
            ip_purity: Some(ip_sig.clone()),
        };

        let reg = crate::probe::ProbeRegistry::with_builtins();
        for probe_id in [
            "builtin_unlock_gemini",
            "builtin_unlock_chatgpt",
            "builtin_unlock_claude",
            "builtin_unlock_windsurf",
        ] {
            let def = reg.get(probe_id).expect("builtin probe def");
            let rec = run_unlock_regex_probe_with_context(&client, "live-node", def, Some(&shared)).await;
            println!("[LIVE_PROBE] {probe_id}: ok={} detail={:?}", rec.ok, rec.detail);
            let detail = rec.detail.as_deref().unwrap_or("");
            if probe_id == "builtin_unlock_gemini" {
                assert!(
                    detail.contains("app=ok(status=200,eligible)"),
                    "real gemini.google.com/app with >30KiB CSP headers MUST succeed: {detail}"
                );
            }
            assert!(
                rec.ok,
                "live {probe_id} through usable proxy must unlock: {detail}"
            );
        }
        assert_ne!(ip_sig.ip_risk_level, "proxy_risk");
    }

    #[test]
    fn incompressible_upload_payload_has_exact_length_and_high_byte_diversity() {
        let p = generate_incompressible_upload_payload(16 * 1024 + 5);
        assert_eq!(p.len(), 16 * 1024 + 5);
        let unique: std::collections::HashSet<u8> = p.iter().copied().collect();
        assert!(
            unique.len() >= 240,
            "upload payload should cover nearly all byte values, got {}",
            unique.len()
        );
    }

    #[test]
    fn v028_google_hk_redirect_and_gemini_sorry_are_strictly_caught() {
        let hk_redirect = "https://www.google.com.hk/url?sa=p&hl=zh-CN&pref=hkredirect&pval=yes&q=https://www.google.com.hk/";
        assert!(is_google_cn_or_hk_redirect_location(hk_redirect));
        assert!(is_google_sorry_or_cn_location(hk_redirect));
        assert!(is_google_cn_or_hk_redirect_location("/url?sa=p&pref=hkredirect"));
        assert!(!is_google_cn_or_hk_redirect_location("https://www.google.com/"));
        assert!(!is_google_cn_or_hk_redirect_location("https://www.google.co.jp/"));
        assert!(!is_google_cn_or_hk_redirect_location("https://www.google.com.tw/"));

        let assessed = evaluate_google_cleanliness(&GoogleCleanSignals {
            google_status: Some(302),
            google_redirect_location: Some(hk_redirect.to_string()),
            yt_gl: Some("TW".to_string()),
            cf_loc: Some("TW".to_string()),
            ..Default::default()
        });
        assert!(!assessed.google_clean, "hkredirect MUST mark google_clean=false");
        assert!(
            assessed
                .reasons
                .iter()
                .any(|r| r.starts_with("google_redirect_to_hk_or_cn:")),
            "expected google_redirect_to_hk_or_cn reason, got {:?}",
            assessed.reasons
        );

        let (gem_ok, gem_detail) = evaluate_gemini_antigravity_semantic_unlock(
            Some(302),
            Some("https://www.google.com/sorry/index?continue=https://gemini.google.com/app"),
            None,
            Some(401),
            Some(r#"{"error":{"status":"UNAUTHENTICATED"}}"#),
            Some(true),
            Some("TW"),
            Some("TW"),
            &IpPuritySignals {
                country_code: Some("TW".to_string()),
                ip_clean: Some(true),
                ip_risk_level: "clean".to_string(),
                ..Default::default()
            },
        );
        assert!(!gem_ok, "302 -> /sorry/index MUST fail Gemini unlock");
        assert!(
            gem_detail.contains("app=blocked(status=302,url=true,body=false)"),
            "expected explicit blocked reason for /sorry/, got {gem_detail}"
        );

        // Percent-encoded hkredirect / google.com.hk variant
        assert!(is_google_cn_or_hk_redirect_location(
            "https://www.google.com/url?pref%3Dhkredirect&q=https%3A%2F%2Fwww.google.com.hk%2F"
        ));

        // Claude HTTP 400 with "User location is not supported" MUST fail geo block (never false-green)
        let (claude_ok, claude_detail) = evaluate_claude_code_semantic_unlock(
            Some("TW"),
            Some(400),
            Some(r#"{"type":"error","error":{"type":"invalid_request_error","message":"User location is not supported"}}"#),
            Some(401),
            Some(r#"{"type":"error","error":{"type":"authentication_error"}}"#),
            &IpPuritySignals::default(),
        );
        assert!(!claude_ok, "Claude 400 location-unsupported MUST fail: {claude_detail}");
        assert!(
            claude_detail.contains("blocked(status=400,geo=true)"),
            "expected geo=true block for Claude 400, got {claude_detail}"
        );

        // Gemini auth/consent redirect produces auth_or_consent_wall (not hard geo block)
        let (wall_ok, wall_detail) = evaluate_gemini_antigravity_semantic_unlock(
            Some(302),
            Some("https://accounts.google.com/ServiceLogin?continue=https://gemini.google.com/app"),
            None,
            Some(401),
            Some(r#"{"error":{"status":"UNAUTHENTICATED"}}"#),
            Some(true),
            Some("TW"),
            Some("TW"),
            &IpPuritySignals::default(),
        );
        assert!(!wall_ok);
        assert!(
            wall_detail.contains("auth_or_consent_wall(status=302)"),
            "expected auth_or_consent_wall, got {wall_detail}"
        );
    }

    #[tokio::test]
    async fn v028_local_mock_http_google_multi_hop_hkredirect_caught() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let resp = match path {
                    "/generate_204" => {
                        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    }
                    "/home" => format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/hop2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        addr.port()
                    ),
                    "/hop2" => {
                        "HTTP/1.1 302 Found\r\nLocation: https://www.google.com.hk/url?sa=p&pref=hkredirect\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    }
                    _ => {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                            .to_string()
                    }
                };
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .expect("client");
        let endpoints = GoogleCnEndpoints {
            google_url: format!("http://127.0.0.1:{}/generate_204", addr.port()),
            google_home_url: Some(format!("http://127.0.0.1:{}/home", addr.port())),
            youtube_url: None,
            ai_studio_url: None,
            cf_trace_url: None,
        };
        let (signals, _) =
            collect_google_clean_signals(&client, &endpoints, Duration::from_secs(3)).await;
        let assessed = evaluate_google_cleanliness(&signals);
        server.abort();

        assert!(
            !assessed.google_clean,
            "multi-hop redirect to google.com.hk?pref=hkredirect MUST be caught, signals={signals:?}"
        );
        assert!(
            assessed
                .reasons
                .iter()
                .any(|r| r.starts_with("google_redirect_to_hk_or_cn:")),
            "expected google_redirect_to_hk_or_cn, got {:?}",
            assessed.reasons
        );
    }

    #[tokio::test]
    async fn strict_three_pass_google_home_probe_catches_third_pass_hkredirect_and_rejects_partial_timeout() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // Case 1: 3 independent HTTP/1.1 short-connection passes where pass 1 & 2 return 200 OK
        // and pass 3 returns `302 -> google.com.hk?pref=hkredirect` MUST catch red!
        let listener1 = TcpListener::bind("127.0.0.1:0").await.expect("bind mock 1");
        let addr1 = listener1.local_addr().expect("addr 1");
        let home_hits = Arc::new(AtomicUsize::new(0));
        let home_hits_srv = Arc::clone(&home_hits);
        let srv1 = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut sock, _)) = listener1.accept().await else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let resp = if path == "/generate_204" {
                    "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    let hit = home_hits_srv.fetch_add(1, Ordering::SeqCst) + 1;
                    if hit < 3 {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    } else {
                        "HTTP/1.1 302 Found\r\nLocation: https://www.google.com.hk/url?sa=p&pref=hkredirect\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    }
                };
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .expect("client");
        let def1 = ProbeDefinition {
            id: "builtin_google_cn".to_string(),
            name: "Google Cleanliness".to_string(),
            kind: crate::models::ProbeKind::GoogleCn,
            target_url: format!("http://127.0.0.1:{}/generate_204", addr1.port()),
            timeout_ms: 6000,
            ..Default::default()
        };
        let ep1 = GoogleCnEndpoints {
            google_url: format!("http://127.0.0.1:{}/generate_204", addr1.port()),
            google_home_url: Some(format!("http://127.0.0.1:{}/home", addr1.port())),
            youtube_url: None,
            ai_studio_url: None,
            cf_trace_url: None,
        };
        let rec1 = run_google_cn_probe_with_home_passes(&client, None, "n-3pass-hk", &def1, Some(&ep1), 3).await;
        srv1.abort();

        assert_eq!(home_hits.load(Ordering::SeqCst), 3, "must execute all 3 independent passes");
        assert_eq!(rec1.google_clean, Some(false), "3rd-pass hkredirect must be caught as dirty");
        assert!(!rec1.ok);
        let detail1 = rec1.detail.as_deref().unwrap_or("");
        assert!(
            detail1.contains("google_redirect_to_hk_or_cn"),
            "expected google_redirect_to_hk_or_cn in detail, got {detail1}"
        );

        // Case 2: 3-pass probe where pass 1 returns 200 OK (and /generate_204 returns 204),
        // but pass 2 stalls until timeout -> MUST NOT emit false-green; must downgrade to
        // `no_google_ground_truth`!
        let listener2 = TcpListener::bind("127.0.0.1:0").await.expect("bind mock 2");
        let addr2 = listener2.local_addr().expect("addr 2");
        let home_hits2 = Arc::new(AtomicUsize::new(0));
        let home_hits2_srv = Arc::clone(&home_hits2);
        let srv2 = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut sock, _)) = listener2.accept().await else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                if path == "/generate_204" {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let _ = sock.shutdown().await;
                } else {
                    let hit = home_hits2_srv.fetch_add(1, Ordering::SeqCst) + 1;
                    if hit == 1 {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                            )
                            .await;
                        let _ = sock.shutdown().await;
                    } else {
                        // Stall pass 2 beyond the short test timeout without responding.
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                            drop(sock);
                        });
                    }
                }
            }
        });

        let def2 = ProbeDefinition {
            id: "builtin_google_cn".to_string(),
            name: "Google Cleanliness".to_string(),
            kind: crate::models::ProbeKind::GoogleCn,
            target_url: format!("http://127.0.0.1:{}/generate_204", addr2.port()),
            timeout_ms: 1200,
            ..Default::default()
        };
        let ep2 = GoogleCnEndpoints {
            google_url: format!("http://127.0.0.1:{}/generate_204", addr2.port()),
            google_home_url: Some(format!("http://127.0.0.1:{}/home", addr2.port())),
            youtube_url: None,
            ai_studio_url: None,
            cf_trace_url: None,
        };
        let rec2 = run_google_cn_probe_with_home_passes(&client, None, "n-3pass-timeout", &def2, Some(&ep2), 3).await;
        srv2.abort();

        assert_eq!(rec2.google_clean, Some(false), "incomplete 3-pass probe must NEVER emit false green");
        assert!(!rec2.ok);
        let detail2 = rec2.detail.as_deref().unwrap_or("");
        assert!(
            detail2.contains("no_google_ground_truth"),
            "incomplete 3-pass timeout must downgrade to no_google_ground_truth, got {detail2}"
        );
    }

    #[tokio::test]
    async fn throughput_probes_send_identity_close_headers_and_early_stop_low_bw_stage1() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let down_hits = Arc::new(AtomicUsize::new(0));
        let up_hits = Arc::new(AtomicUsize::new(0));
        let headers_ok = Arc::new(AtomicUsize::new(0));

        let c_down = Arc::clone(&down_hits);
        let c_up = Arc::clone(&up_hits);
        let c_hdr = Arc::clone(&headers_ok);

        let server = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let c_down = Arc::clone(&c_down);
                let c_up = Arc::clone(&c_up);
                let c_hdr = Arc::clone(&c_hdr);
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(4096);
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos;
                        }
                    };
                    let header_str = String::from_utf8_lossy(&buf[..header_end]);
                    let lower = header_str.to_ascii_lowercase();
                    if lower.contains("accept-encoding: identity")
                        && lower.contains("connection: close")
                        && lower.contains("cache-control: no-store")
                    {
                        c_hdr.fetch_add(1, Ordering::SeqCst);
                    }
                    let first = header_str.lines().next().unwrap_or("");
                    let path = first.split_whitespace().nth(1).unwrap_or("/");
                    let content_len: usize = header_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    let mut body_read = buf.len().saturating_sub(header_end + 4);
                    while body_read < content_len {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        body_read += n;
                    }

                    if path.starts_with("/low_bw_down") {
                        c_down.fetch_add(1, Ordering::SeqCst);
                        // 16 KiB over 180ms => ~0.73 Mbps (>= 0.2 Mbps fuse), so Stage 2 (512 KiB)
                        // is projected to take ~5.6s > 1.2s * 0.70 (0.84s) -> early stop!
                        sleep(Duration::from_millis(180)).await;
                        let body = vec![b'L'; 16 * 1024];
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(&body).await;
                    } else if path.starts_with("/low_bw_up") {
                        c_up.fetch_add(1, Ordering::SeqCst);
                        sleep(Duration::from_millis(180)).await;
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                            .await;
                    }
                });
            }
        });

        let client = crate::probe::isolated_runner::build_direct_throughput_client(
            Duration::from_secs(5),
        )
        .expect("direct throughput client");
        let cfg = ThroughputProbeConfig {
            fuse_bytes: 16 * 1024,
            fuse_min_mbps: 0.2,
            max_payload_bytes: 512 * 1024,
        };

        let down_def = ProbeDefinition {
            id: "builtin_download".to_string(),
            kind: crate::models::ProbeKind::Download,
            target_url: format!("http://127.0.0.1:{port}/low_bw_down?bytes=524288"),
            method: "GET".to_string(),
            expected_status: Some(200),
            payload_bytes: Some(512 * 1024),
            timeout_ms: 1200,
            ..Default::default()
        };
        let down_rec = run_download_probe_with_config(&client, "n-low", &down_def, &cfg).await;
        assert!(down_rec.ok, "low-bw download should early-stop ok: {:?}", down_rec.detail);
        assert!(down_rec.down_mbps.unwrap_or(0.0) >= 0.2);
        assert!(
            down_rec
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("stage1_low_bw_early_done"),
            "detail={:?}",
            down_rec.detail
        );
        assert_eq!(down_hits.load(Ordering::SeqCst), 1, "must NOT launch doomed Stage 2 download");

        let up_def = ProbeDefinition {
            id: "builtin_upload".to_string(),
            kind: crate::models::ProbeKind::Upload,
            target_url: format!("http://127.0.0.1:{port}/low_bw_up"),
            method: "POST".to_string(),
            expected_status: Some(200),
            payload_bytes: Some(512 * 1024),
            timeout_ms: 1200,
            ..Default::default()
        };
        let up_rec = run_upload_probe_with_config(&client, "n-low", &up_def, &cfg).await;
        assert!(up_rec.ok, "low-bw upload should early-stop ok: {:?}", up_rec.detail);
        assert!(up_rec.up_mbps.unwrap_or(0.0) >= 0.2);
        assert!(
            up_rec
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("stage1_low_bw_early_done"),
            "detail={:?}",
            up_rec.detail
        );
        assert_eq!(up_hits.load(Ordering::SeqCst), 1, "must NOT launch doomed Stage 2 upload");
        assert_eq!(
            headers_ok.load(Ordering::SeqCst),
            2,
            "both download and upload must send Accept-Encoding: identity, Connection: close, Cache-Control: no-store"
        );

        server.abort();
    }

    #[tokio::test]
    async fn download_stage2_partial_budget_ok_recovers_speed_on_eof_and_budget_timeout_while_failing_small_aborts() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let eof_hits = Arc::new(AtomicUsize::new(0));
        let stall_hits = Arc::new(AtomicUsize::new(0));
        let tiny_fail_hits = Arc::new(AtomicUsize::new(0));

        let c_eof = Arc::clone(&eof_hits);
        let c_stall = Arc::clone(&stall_hits);
        let c_tiny = Arc::clone(&tiny_fail_hits);

        let server = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let c_eof = Arc::clone(&c_eof);
                let c_stall = Arc::clone(&c_stall);
                let c_tiny = Arc::clone(&c_tiny);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");

                    if path.starts_with("/stage2_mid_eof") {
                        let hit = c_eof.fetch_add(1, Ordering::SeqCst);
                        if hit == 0 {
                            // Stage 1: fast 16 KiB completes cleanly
                            let body = vec![b'A'; 16 * 1024];
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(&body).await;
                        } else {
                            // Stage 2: advertise 64 KiB, deliver 48 KiB (>= 16 KiB threshold), then drop TCP (unexpected EOF)
                            let hdr = "HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n";
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(&vec![b'B'; 48 * 1024]).await;
                            let _ = sock.shutdown().await;
                        }
                    } else if path.starts_with("/stage2_budget_stall") {
                        let hit = c_stall.fetch_add(1, Ordering::SeqCst);
                        if hit == 0 {
                            let body = vec![b'A'; 16 * 1024];
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(&body).await;
                        } else {
                            // Stage 2: advertise 64 KiB, send 40 KiB, then stall past the 600ms timeout
                            let hdr = "HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n";
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(&vec![b'C'; 40 * 1024]).await;
                            sleep(Duration::from_secs(3)).await;
                        }
                    } else if path.starts_with("/stage2_tiny_abort") {
                        let hit = c_tiny.fetch_add(1, Ordering::SeqCst);
                        if hit == 0 {
                            let body = vec![b'A'; 16 * 1024];
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(&body).await;
                        } else {
                            // Stage 2: advertise 64 KiB, send only 2 KiB (< 16 KiB threshold), then drop TCP
                            let hdr = "HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n";
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(&vec![b'X'; 2 * 1024]).await;
                            let _ = sock.shutdown().await;
                        }
                    }
                });
            }
        });

        let client = crate::probe::isolated_runner::build_direct_throughput_client(
            Duration::from_secs(5),
        )
        .expect("direct throughput client");
        let cfg = ThroughputProbeConfig {
            fuse_bytes: 16 * 1024,
            fuse_min_mbps: 0.05,
            max_payload_bytes: 64 * 1024,
        };

        // 1. Mid-stream EOF after reading 48 KiB (>= 16 KiB) -> partial_budget_ok with real speed!
        let eof_def = ProbeDefinition {
            id: "builtin_download".to_string(),
            kind: crate::models::ProbeKind::Download,
            target_url: format!("http://127.0.0.1:{port}/stage2_mid_eof?bytes=65536"),
            method: "GET".to_string(),
            expected_status: Some(200),
            payload_bytes: Some(64 * 1024),
            timeout_ms: 2000,
            ..Default::default()
        };
        let eof_rec = run_download_probe_with_config(&client, "n-eof", &eof_def, &cfg).await;
        assert!(eof_rec.ok, "detail={:?}", eof_rec.detail);
        assert!(eof_rec.down_mbps.unwrap_or(0.0) > 0.0);
        assert!(
            eof_rec
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("partial_budget_ok"),
            "expected partial_budget_ok, got {:?}",
            eof_rec.detail
        );

        // 2. Budget timeout after reading 40 KiB (>= 16 KiB) -> partial_budget_ok with real speed!
        let stall_def = ProbeDefinition {
            target_url: format!("http://127.0.0.1:{port}/stage2_budget_stall?bytes=65536"),
            timeout_ms: 600,
            ..eof_def.clone()
        };
        let stall_rec = run_download_probe_with_config(&client, "n-stall", &stall_def, &cfg).await;
        assert!(stall_rec.ok, "detail={:?}", stall_rec.detail);
        assert!(stall_rec.down_mbps.unwrap_or(0.0) > 0.0);
        assert!(
            stall_rec
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("partial_budget_ok"),
            "expected partial_budget_ok, got {:?}",
            stall_rec.detail
        );

        // 3. Negative case: Stage 2 drops after only 2 KiB (< 16 KiB threshold) -> MUST fail!
        let tiny_def = ProbeDefinition {
            target_url: format!("http://127.0.0.1:{port}/stage2_tiny_abort?bytes=65536"),
            ..eof_def
        };
        let tiny_rec = run_download_probe_with_config(&client, "n-tiny", &tiny_def, &cfg).await;
        assert!(!tiny_rec.ok, "tiny 2KiB abort must fail: {:?}", tiny_rec.detail);
        assert_eq!(tiny_rec.down_mbps, None);
        assert!(
            tiny_rec
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("stage2_download_failed"),
            "detail={:?}",
            tiny_rec.detail
        );

        server.abort();
    }

    #[tokio::test]
    async fn gemini_app_body_timeout_and_empty_body_are_inconclusive_while_real_denials_stay_blocked() {
        use crate::probe::account_guard::{
            AccountGuardService, AccountGuardVerdict, classify_account_guard_records,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut req_buf = [0u8; 1024];
                    let n = socket.read(&mut req_buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&req_buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.contains("/stall-200") {
                        let _ = socket
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n<html><head>",
                            )
                            .await;
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    } else if first_line.contains("/empty-200") {
                        let _ = socket
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    } else if first_line.contains("/stall-403") {
                        let _ = socket
                            .write_all(
                                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    } else if first_line.contains("/missing-marker-200") {
                        let body = b"<html><body>Gemini landing shell without eligibility token</body></html>";
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = socket.write_all(hdr.as_bytes()).await;
                        let _ = socket.write_all(body).await;
                    } else if first_line.contains("/eligible-200") {
                        let body = b"<html><script>window.WIZ_global_data={'45631641':true};</script></html>";
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = socket.write_all(hdr.as_bytes()).await;
                        let _ = socket.write_all(body).await;
                    } else if first_line.contains("/redir-sorry") {
                        let _ = socket
                            .write_all(
                                b"HTTP/1.1 302 Found\r\nLocation: https://www.google.com/sorry/index\r\nContent-Length: 512\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    } else if first_line.contains("/redir-to-stall") {
                        let _ = socket
                            .write_all(
                                b"HTTP/1.1 302 Found\r\nLocation: /stall-200\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    } else if first_line.contains("/trunc-eof") {
                        let _ = socket
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n<html>partial",
                            )
                            .await;
                        let _ = socket.shutdown().await;
                    }
                });
            }
        });

        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let clean_ip = IpPuritySignals {
            country_code: Some("TW".to_string()),
            ip_clean: Some(true),
            ip_risk_level: "clean".to_string(),
            ip_asn: Some("AS3462".to_string()),
            ..Default::default()
        };
        let make_records = |gemini_ok: bool, gemini_detail: String| {
            vec![
                ProbeResultRecord {
                    probe_id: "builtin_google_cn".to_string(),
                    ok: true,
                    google_clean: Some(true),
                    yt_gl: Some("TW".to_string()),
                    cf_loc: Some("TW".to_string()),
                    detail: Some("google_clean=true".to_string()),
                    ..Default::default()
                },
                ProbeResultRecord {
                    probe_id: "builtin_unlock_gemini".to_string(),
                    ok: gemini_ok,
                    ip_clean: Some(true),
                    ip_risk_level: Some("clean".to_string()),
                    detail: Some(gemini_detail),
                    ..Default::default()
                },
            ]
        };

        // 1. Evening slow-body timeout on HTTP 200 MUST report request_failed(body_timeout) -> Inconclusive
        let (st, url, body, ms) = fetch_gemini_app_status(
            &client,
            &format!("http://127.0.0.1:{port}/stall-200"),
            Duration::from_millis(500),
        )
        .await;
        assert_eq!(st, None, "body timeout must not emit fake HTTP 200");
        assert_eq!(ms, None);
        assert_eq!(body.as_deref(), Some("body_timeout"));
        let (ok1, detail1) = evaluate_gemini_antigravity_semantic_unlock(
            st,
            url.as_deref(),
            body.as_deref(),
            Some(401),
            Some("{\"error\":{\"status\":\"UNAUTHENTICATED\"}}"),
            Some(true),
            Some("TW"),
            Some("TW"),
            &clean_ip,
        );
        assert!(!ok1);
        assert!(detail1.contains("app=request_failed(body_timeout)"), "detail={detail1}");
        assert!(!detail1.contains("missing_gemini_eligibility_marker"), "detail={detail1}");
        let v1 = classify_account_guard_records(
            &make_records(ok1, detail1),
            &[AccountGuardService::GoogleClean, AccountGuardService::Gemini],
            Some("TW"),
            Some("clean"),
        );
        assert!(matches!(v1, AccountGuardVerdict::Inconclusive { .. }), "v1={v1:?}");

        // 2. Silent 0-byte HTTP 200 truncation -> request_failed(empty_body) -> Inconclusive
        let (st2, url2, body2, _) = fetch_gemini_app_status(
            &client,
            &format!("http://127.0.0.1:{port}/empty-200"),
            Duration::from_secs(2),
        )
        .await;
        assert_eq!(st2, None);
        assert_eq!(body2.as_deref(), Some("empty_body"));
        let (ok2, detail2) = evaluate_gemini_antigravity_semantic_unlock(
            st2,
            url2.as_deref(),
            body2.as_deref(),
            Some(401),
            Some("{\"error\":{\"status\":\"UNAUTHENTICATED\"}}"),
            Some(true),
            Some("TW"),
            Some("TW"),
            &clean_ip,
        );
        assert!(!ok2);
        assert!(detail2.contains("app=request_failed(empty_body)"), "detail={detail2}");
        let v2 = classify_account_guard_records(
            &make_records(ok2, detail2),
            &[AccountGuardService::GoogleClean, AccountGuardService::Gemini],
            Some("TW"),
            Some("clean"),
        );
        assert!(matches!(v2, AccountGuardVerdict::Inconclusive { .. }), "v2={v2:?}");

        // 3. Authoritative HTTP 403 whose body stalls MUST STILL produce RiskDetected (never whitewashed!)
        let (st3, url3, body3, _) = fetch_gemini_app_status(
            &client,
            &format!("http://127.0.0.1:{port}/stall-403"),
            Duration::from_millis(500),
        )
        .await;
        assert_eq!(st3, Some(403));
        let (ok3, detail3) = evaluate_gemini_antigravity_semantic_unlock(
            st3,
            url3.as_deref(),
            body3.as_deref(),
            Some(401),
            Some("{\"error\":{\"status\":\"UNAUTHENTICATED\"}}"),
            Some(true),
            Some("TW"),
            Some("TW"),
            &clean_ip,
        );
        assert!(!ok3);
        assert!(detail3.contains("app=blocked(status=403"), "detail={detail3}");
        let v3 = classify_account_guard_records(
            &make_records(ok3, detail3),
            &[AccountGuardService::GoogleClean, AccountGuardService::Gemini],
            Some("TW"),
            Some("clean"),
        );
        assert!(matches!(v3, AccountGuardVerdict::RiskDetected { .. }), "v3={v3:?}");

        // 4. Genuine complete non-empty HTTP 200 missing eligibility markers STILL produces RiskDetected
        let (st4, url4, body4, _) = fetch_gemini_app_status(
            &client,
            &format!("http://127.0.0.1:{port}/missing-marker-200"),
            Duration::from_secs(2),
        )
        .await;
        assert_eq!(st4, Some(200));
        let (ok4, detail4) = evaluate_gemini_antigravity_semantic_unlock(
            st4,
            url4.as_deref(),
            body4.as_deref(),
            Some(401),
            Some("{\"error\":{\"status\":\"UNAUTHENTICATED\"}}"),
            Some(true),
            Some("TW"),
            Some("TW"),
            &clean_ip,
        );
        assert!(!ok4);
        assert!(detail4.contains("missing_gemini_eligibility_marker"), "detail={detail4}");
        let v4 = classify_account_guard_records(
            &make_records(ok4, detail4),
            &[AccountGuardService::GoogleClean, AccountGuardService::Gemini],
            Some("TW"),
            Some("clean"),
        );
        assert!(matches!(v4, AccountGuardVerdict::RiskDetected { .. }), "v4={v4:?}");

        // 5. Healthy complete HTTP 200 with eligibility marker -> Clean
        let (st5, url5, body5, _) = fetch_gemini_app_status(
            &client,
            &format!("http://127.0.0.1:{port}/eligible-200"),
            Duration::from_secs(2),
        )
        .await;
        assert_eq!(st5, Some(200));
        let (ok5, detail5) = evaluate_gemini_antigravity_semantic_unlock(
            st5,
            url5.as_deref(),
            body5.as_deref(),
            Some(401),
            Some("{\"error\":{\"status\":\"UNAUTHENTICATED\"}}"),
            Some(true),
            Some("TW"),
            Some("TW"),
            &clean_ip,
        );
        assert!(ok5, "detail={detail5}");
        let v5 = classify_account_guard_records(
            &make_records(ok5, detail5),
            &[AccountGuardService::GoogleClean, AccountGuardService::Gemini],
            Some("TW"),
            Some("clean"),
        );
        assert!(matches!(v5, AccountGuardVerdict::Clean { .. }), "v5={v5:?}");

        // 6. 302 redirect to /sorry/ with stalled body MUST short-circuit fast and stay RiskDetected
        let t_sorry = Instant::now();
        let (st6, url6, body6, _) = fetch_gemini_app_status(
            &client,
            &format!("http://127.0.0.1:{port}/redir-sorry"),
            Duration::from_secs(2),
        )
        .await;
        assert!(t_sorry.elapsed() < Duration::from_secs(1), "restricted 302 must not block draining body");
        assert_eq!(st6, Some(302));
        let (ok6, detail6) = evaluate_gemini_antigravity_semantic_unlock(
            st6,
            url6.as_deref(),
            body6.as_deref(),
            Some(401),
            Some("{\"error\":{\"status\":\"UNAUTHENTICATED\"}}"),
            Some(true),
            Some("TW"),
            Some("TW"),
            &clean_ip,
        );
        assert!(!ok6);
        assert!(detail6.contains("app=blocked(status=302,url=true"), "detail={detail6}");
        let v6 = classify_account_guard_records(
            &make_records(ok6, detail6),
            &[AccountGuardService::GoogleClean, AccountGuardService::Gemini],
            Some("TW"),
            Some("clean"),
        );
        assert!(matches!(v6, AccountGuardVerdict::RiskDetected { .. }), "v6={v6:?}");

        // 7. Benign 302 redirect whose hop-2 body times out -> request_failed(body_timeout) -> Inconclusive
        let (st7, url7, body7, _) = fetch_gemini_app_status(
            &client,
            &format!("http://127.0.0.1:{port}/redir-to-stall"),
            Duration::from_millis(500),
        )
        .await;
        assert_eq!(st7, None);
        assert_eq!(body7.as_deref(), Some("body_timeout"));
        let (ok7, detail7) = evaluate_gemini_antigravity_semantic_unlock(
            st7,
            url7.as_deref(),
            body7.as_deref(),
            Some(401),
            Some("{\"error\":{\"status\":\"UNAUTHENTICATED\"}}"),
            Some(true),
            Some("TW"),
            Some("TW"),
            &clean_ip,
        );
        assert!(!ok7);
        assert!(detail7.contains("app=request_failed(body_timeout)"), "detail={detail7}");
        let v7 = classify_account_guard_records(
            &make_records(ok7, detail7),
            &[AccountGuardService::GoogleClean, AccountGuardService::Gemini],
            Some("TW"),
            Some("clean"),
        );
        assert!(matches!(v7, AccountGuardVerdict::Inconclusive { .. }), "v7={v7:?}");

        // 8. Non-timeout mid-body EOF truncation -> request_failed(body_read_error) -> Inconclusive
        let (st8, url8, body8, _) = fetch_gemini_app_status(
            &client,
            &format!("http://127.0.0.1:{port}/trunc-eof"),
            Duration::from_secs(2),
        )
        .await;
        assert_eq!(st8, None);
        assert_eq!(body8.as_deref(), Some("body_read_error"));
        let (ok8, detail8) = evaluate_gemini_antigravity_semantic_unlock(
            st8,
            url8.as_deref(),
            body8.as_deref(),
            Some(401),
            Some("{\"error\":{\"status\":\"UNAUTHENTICATED\"}}"),
            Some(true),
            Some("TW"),
            Some("TW"),
            &clean_ip,
        );
        assert!(!ok8);
        assert!(detail8.contains("app=request_failed(body_read_error)"), "detail={detail8}");
        let v8 = classify_account_guard_records(
            &make_records(ok8, detail8),
            &[AccountGuardService::GoogleClean, AccountGuardService::Gemini],
            Some("TW"),
            Some("clean"),
        );
        assert!(matches!(v8, AccountGuardVerdict::Inconclusive { .. }), "v8={v8:?}");

        server.abort();
    }

    #[test]
    fn gemini_restricted_redirect_kind_logs_safe_classification_without_relaxing_gate() {
        let clean_ip = IpPuritySignals {
            country_code: Some("TW".to_string()),
            ip_clean: Some(true),
            ip_risk_level: "clean".to_string(),
            ip_asn: Some("AS3462 HiNet".to_string()),
            ..Default::default()
        };
        let valid_cc = Some(r#"{"error":{"status":"UNAUTHENTICATED"}}"#);

        // 1. 302 -> /faq, available_regions, available-regions, unsupported => region_unsupported (sanitized)
        for url in [
            "https://gemini.google.com/faq?hl=en&secret_token=abc123",
            "https://ai.google.dev/available_regions?secret_token=abc123",
            "https://aistudio.google.com/available-regions?secret_token=abc123",
            "https://gemini.google.com/unsupported?secret_token=abc123",
        ] {
            let (ok, detail) = evaluate_gemini_antigravity_semantic_unlock(
                Some(302),
                Some(url),
                None,
                Some(401),
                valid_cc,
                Some(true),
                Some("TW"),
                Some("TW"),
                &clean_ip,
            );
            assert!(!ok, "restricted redirect {url} must fail unlock: {detail}");
            assert!(
                detail.contains(
                    "app=blocked(status=302,url=true,body=false), app_redirect_kind=region_unsupported, cloudcode=ok(status=401)"
                ),
                "expected preserved app_reason and region_unsupported tag for {url}, got {detail}"
            );
            assert!(
                !detail.contains("secret_token")
                    && !detail.contains("abc123")
                    && !detail.contains("https://"),
                "detail must never leak raw redirect URL or query token: {detail}"
            );
        }

        // 2. 302 -> /sorry/index => sorry_captcha (even when continue URL contains /faq), never leaking tokens
        for url in [
            "https://www.google.com/sorry/index?continue=https://gemini.google.com/app&q=tok999",
            "https://www.google.com/sorry/index?continue=https://gemini.google.com/faq&q=tok999",
        ] {
            let (ok, detail) = evaluate_gemini_antigravity_semantic_unlock(
                Some(302),
                Some(url),
                None,
                Some(401),
                valid_cc,
                Some(true),
                Some("TW"),
                Some("TW"),
                &clean_ip,
            );
            assert!(!ok, "/sorry/ redirect {url} must fail unlock: {detail}");
            assert!(
                detail.contains(
                    "app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401)"
                ),
                "expected sorry_captcha classification for {url}, got {detail}"
            );
            assert!(
                !detail.contains("region_unsupported"),
                "/sorry/ must not be misclassified as region_unsupported: {detail}"
            );
            assert!(
                !detail.contains("tok999") && !detail.contains("https://"),
                "detail must never leak /sorry/ query token or raw URL: {detail}"
            );
        }

        // 3. 302 -> google.com.hk (hkredirect) or google.cn => cn_hk_redirect (highest precedence)
        for url in [
            "https://www.google.com.hk/?gws_rd=cr&pref=hkredirect&secret_q=hk123",
            "https://www.google.cn/sorry/index?continue=https://gemini.google.com/faq&secret_q=cn456",
        ] {
            let (ok, detail) = evaluate_gemini_antigravity_semantic_unlock(
                Some(302),
                Some(url),
                None,
                Some(401),
                valid_cc,
                Some(true),
                Some("TW"),
                Some("TW"),
                &clean_ip,
            );
            assert!(!ok, "CN/HK redirect {url} must fail unlock: {detail}");
            assert!(
                detail.contains(
                    "app=blocked(status=302,url=true,body=false), app_redirect_kind=cn_hk_redirect, cloudcode=ok(status=401)"
                ),
                "expected cn_hk_redirect classification for {url}, got {detail}"
            );
            assert!(
                !detail.contains("secret_q")
                    && !detail.contains("hk123")
                    && !detail.contains("cn456")
                    && !detail.contains("https://"),
                "detail must never leak raw CN/HK URL or query token: {detail}"
            );
        }

        // 4. Normal 200 eligible (and non-redirect 403) must omit app_redirect_kind=
        let (ok_200, detail_200) = evaluate_gemini_antigravity_semantic_unlock(
            Some(200),
            Some("https://gemini.google.com/app"),
            Some("<html><script>window.WIZ_global_data={'45631641':true};</script></html>"),
            Some(401),
            valid_cc,
            Some(true),
            Some("TW"),
            Some("TW"),
            &clean_ip,
        );
        assert!(ok_200, "eligible 200 must unlock: {detail_200}");
        assert!(
            detail_200.contains("app=ok(status=200,eligible), cloudcode=ok(status=401)"),
            "normal 200 detail format must remain unchanged: {detail_200}"
        );
        assert!(
            !detail_200.contains("app_redirect_kind="),
            "normal 200 must not include app_redirect_kind=: {detail_200}"
        );

        let (ok_403, detail_403) = evaluate_gemini_antigravity_semantic_unlock(
            Some(403),
            Some("https://gemini.google.com/app"),
            Some(""),
            Some(401),
            valid_cc,
            Some(true),
            Some("TW"),
            Some("TW"),
            &clean_ip,
        );
        assert!(!ok_403);
        assert!(
            detail_403.contains("app=blocked(status=403,url=false,body=false), cloudcode=ok(status=401)"),
            "non-redirect 403 format must remain unchanged: {detail_403}"
        );
        assert!(
            !detail_403.contains("app_redirect_kind="),
            "non-redirect 403 must not include app_redirect_kind=: {detail_403}"
        );
    }

    #[test]
    fn classify_gemini_restricted_redirect_kind_is_set_equivalent_to_legacy_predicates() {
        let cases: &[(&str, Option<&str>)] = &[
            ("", None),
            ("   ", None),
            ("\t\n", None),
            ("https://gemini.google.com/app", None),
            ("https://www.google.com/", None),
            ("https://www.google.co.jp/", None),
            ("https://www.google.com.tw/", None),
            (
                "https://accounts.google.com/ServiceLogin?continue=https://gemini.google.com/app",
                None,
            ),
            ("https://consent.google.com/m", None),
            ("https://gemini.google.com/sorry_not_captcha", None),
            ("https://www.google.cn/", Some("cn_hk_redirect")),
            ("google.cn", Some("cn_hk_redirect")),
            ("//www.google.cn/search", Some("cn_hk_redirect")),
            ("https://www.google.com.hk/?gws_rd=cr&pref=hkredirect", Some("cn_hk_redirect")),
            ("/url?sa=p&pref=hkredirect", Some("cn_hk_redirect")),
            (
                "https://www.google.com/url?pref%3Dhkredirect&q=https%3A%2F%2Fwww.google.com.hk%2F",
                Some("cn_hk_redirect"),
            ),
            (
                "https://WWW.GOOGLE.COM.HK/sorry/index?continue=https://gemini.google.com/faq",
                Some("cn_hk_redirect"),
            ),
            (
                "https://www.google.com/sorry/index?continue=https://gemini.google.com/app&q=tok999",
                Some("sorry_captcha"),
            ),
            (
                "https://www.google.com/sorry?continue=https://gemini.google.com/app",
                Some("sorry_captcha"),
            ),
            ("https://www.google.com/sorry", Some("sorry_captcha")),
            ("  https://www.google.com/SORRY  ", Some("sorry_captcha")),
            (
                "https://www.google.com/sorry/index?continue=https://gemini.google.com/faq&unsupported=1",
                Some("sorry_captcha"),
            ),
            (
                "https://gemini.google.com/faq?hl=en&secret_token=abc123",
                Some("region_unsupported"),
            ),
            ("https://gemini.google.com/FAQ?hl=en", Some("region_unsupported")),
            ("  /faq  ", Some("region_unsupported")),
            ("https://ai.google.dev/available_regions", Some("region_unsupported")),
            ("https://ai.google.dev/available-regions", Some("region_unsupported")),
            ("https://gemini.google.com/unsupported?hl=zh-CN", Some("region_unsupported")),
            ("  https://gemini.google.com/UNSUPPORTED  ", Some("region_unsupported")),
        ];

        for &(u, expected) in cases {
            let actual = classify_gemini_restricted_redirect_kind(u);
            assert_eq!(actual, expected, "classification mismatch for {u:?}");
            let legacy = is_ai_studio_restricted_location(u)
                || is_google_sorry_or_cn_location(u)
                || u.to_ascii_lowercase().contains("/faq");
            assert_eq!(
                actual.is_some(),
                legacy,
                "set equivalence mismatch for {u:?}: actual={actual:?}, legacy={legacy}"
            );
        }
    }
}
