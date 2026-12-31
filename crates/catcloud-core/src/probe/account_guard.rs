//! Runtime AI account protection probe runner and strict verdict classifier.
//!
//! Runs lightweight L1-only semantic checks (never L2 throughput or keepalive) in a two-stage
//! pipeline over a single isolated proxy port:
//! 1. Stage 1 concurrently probes Google cleanliness (`builtin_google_cn`) and multi-source IP
//!    purity (`query_ip_purity_signals`) to assemble a complete `L1SharedProbeContext`.
//! 2. Stage 2 concurrently probes the requested AI unlock services (`gemini`, `claude`, `chatgpt`,
//!    `windsurf`) using the shared L1 context so Google-dirty exits can NEVER emit a false-green
//!    Gemini badge and IP risk APIs are queried at most once per node.
//!
//! Verdict classification strictly separates authoritative server/geo/risk denials
//! (`RiskDetected`) from transient timeouts or upstream 5xx glitches (`Inconclusive`), so
//! intermittent network hiccups never cause false account-guard disconnects while real CN/HK
//! redirects, `/sorry/` gates, 403/451 geo blocks, or `proxy_risk` exits trigger immediate
//! failover.

use crate::error::CatResult;
use crate::models::{ProbeDefinition, ProbeKind, ProbeResultRecord};
use crate::probe::builtins::{
    L1SharedProbeContext, build_google_home_http1_short_conn_client, query_ip_purity_signals,
    run_google_cn_probe_with_home_passes, run_unlock_regex_probe_with_context,
};
use crate::probe::isolated_runner::{
    IsolatedProxyScheme, build_isolated_http_client_with_options, isolated_proxy_url,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::time::Duration;

/// Canonical AI/Google services guarded at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountGuardService {
    GoogleClean,
    Gemini,
    Claude,
    ChatGpt,
    Windsurf,
}

impl AccountGuardService {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GoogleClean => "google_clean",
            Self::Gemini => "gemini",
            Self::Claude => "claude",
            Self::ChatGpt => "chatgpt",
            Self::Windsurf => "windsurf",
        }
    }

    pub fn probe_id(self) -> &'static str {
        match self {
            Self::GoogleClean => "builtin_google_cn",
            Self::Gemini => "builtin_unlock_gemini",
            Self::Claude => "builtin_unlock_claude",
            Self::ChatGpt => "builtin_unlock_chatgpt",
            Self::Windsurf => "builtin_unlock_windsurf",
        }
    }

    pub fn display_label_zh(self) -> &'static str {
        match self {
            Self::GoogleClean => "Google 纯净",
            Self::Gemini => "Gemini / Antigravity",
            Self::Claude => "Claude",
            Self::ChatGpt => "ChatGPT / Codex",
            Self::Windsurf => "Windsurf",
        }
    }

    pub fn from_token(raw: &str) -> Option<Self> {
        let lower = raw.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return None;
        }
        if lower == "google_clean" || lower == "google" || lower == "builtin_google_cn" {
            Some(Self::GoogleClean)
        } else if lower == "gemini"
            || lower == "antigravity"
            || lower == "google_ai"
            || lower == "ai_studio"
            || lower == "builtin_unlock_gemini"
        {
            Some(Self::Gemini)
        } else if lower == "claude"
            || lower == "anthropic"
            || lower == "claude_code"
            || lower == "builtin_unlock_claude"
        {
            Some(Self::Claude)
        } else if lower == "chatgpt"
            || lower == "openai"
            || lower == "codex"
            || lower == "builtin_unlock_chatgpt"
        {
            Some(Self::ChatGpt)
        } else if lower == "windsurf"
            || lower == "devin"
            || lower == "codeium"
            || lower == "builtin_unlock_windsurf"
        {
            Some(Self::Windsurf)
        } else {
            None
        }
    }

    /// Infer all guarded services referenced by a list of tokens or multi-group hard gate
    /// expressions, always preserving deterministic canonical order without duplicates.
    pub fn collect_from_tokens_and_gates(
        base_tokens: &[String],
        hard_gates: &[String],
    ) -> Vec<Self> {
        let mut set: HashSet<Self> = HashSet::new();
        for tok in base_tokens {
            if let Some(svc) = Self::from_token(tok) {
                set.insert(svc);
            }
        }
        for gate in hard_gates {
            let lower = gate.to_ascii_lowercase();
            if lower.contains("google_clean") {
                set.insert(Self::GoogleClean);
            }
            if lower.contains("gemini") || lower.contains("ai_studio") || lower.contains("google_ai")
            {
                set.insert(Self::Gemini);
            }
            if lower.contains("claude") || lower.contains("anthropic") {
                set.insert(Self::Claude);
            }
            if lower.contains("chatgpt") || lower.contains("openai") || lower.contains("codex") {
                set.insert(Self::ChatGpt);
            }
            if lower.contains("windsurf") || lower.contains("devin") || lower.contains("codeium") {
                set.insert(Self::Windsurf);
            }
        }
        // Always include GoogleClean whenever any AI service or empty set is active.
        if set.is_empty() {
            return vec![Self::GoogleClean, Self::Gemini, Self::Claude, Self::ChatGpt];
        }
        set.insert(Self::GoogleClean);
        let canonical = [
            Self::GoogleClean,
            Self::Gemini,
            Self::Claude,
            Self::ChatGpt,
            Self::Windsurf,
        ];
        canonical.into_iter().filter(|s| set.contains(s)).collect()
    }
}

/// High-level verdict from one runtime account protection check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AccountGuardVerdict {
    Clean {
        exit_country: Option<String>,
        ip_risk_level: Option<String>,
        checked_services: Vec<String>,
        checked_at: String,
    },
    RiskDetected {
        reasons: Vec<String>,
        failed_services: Vec<String>,
        exit_country: Option<String>,
        ip_risk_level: Option<String>,
        checked_services: Vec<String>,
        checked_at: String,
    },
    Inconclusive {
        reasons: Vec<String>,
        exit_country: Option<String>,
        ip_risk_level: Option<String>,
        checked_services: Vec<String>,
        checked_at: String,
    },
}

impl AccountGuardVerdict {
    pub fn is_clean(&self) -> bool {
        matches!(self, Self::Clean { .. })
    }

    pub fn is_risk(&self) -> bool {
        matches!(self, Self::RiskDetected { .. })
    }

    pub fn is_inconclusive(&self) -> bool {
        matches!(self, Self::Inconclusive { .. })
    }

    pub fn exit_country(&self) -> Option<&str> {
        match self {
            Self::Clean { exit_country, .. }
            | Self::RiskDetected { exit_country, .. }
            | Self::Inconclusive { exit_country, .. } => exit_country.as_deref(),
        }
    }

    pub fn ip_risk_level(&self) -> Option<&str> {
        match self {
            Self::Clean { ip_risk_level, .. }
            | Self::RiskDetected { ip_risk_level, .. }
            | Self::Inconclusive { ip_risk_level, .. } => ip_risk_level.as_deref(),
        }
    }
}

const BLOCKED_AI_COUNTRIES: &[&str] = &["CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU"];

pub fn is_blocked_country(cc: &str) -> bool {
    let trimmed = cc.trim();
    BLOCKED_AI_COUNTRIES
        .iter()
        .any(|c| trimmed.eq_ignore_ascii_case(c))
}

fn detail_has_confirmed_google_denial(detail: &str) -> Option<&'static str> {
    let lower = detail.to_ascii_lowercase();
    if lower.contains("google_redirect_to_cn") {
        Some("Google 重定向至 google.cn（送中）")
    } else if lower.contains("google_redirect_to_hk_or_cn") {
        Some("Google 重定向至 google.com.hk（送中/受限地区）")
    } else if lower.contains("google_redirect_to_sorry") {
        Some("Google 触发人机验证码（/sorry/ 风控）")
    } else if lower.contains("youtube_gl_restricted") {
        Some("YouTube 地区判定落入 CN/HK 受限区")
    } else if lower.contains("google_http_restricted") {
        Some("Google 返回 403/429/451 访问受限")
    } else if lower.contains("ai_studio_redirect_restricted")
        || lower.contains("ai_studio_body_restricted")
        || lower.contains("ai_studio_http_restricted")
    {
        Some("Google AI Studio 判定当前地区不支持")
    } else {
        None
    }
}

/// Canonical Chinese advisory message for a Gemini web-only `/sorry` CAPTCHA where
/// Antigravity / CloudCode (`401 UNAUTHENTICATED`), Google cleanliness (`google_clean=true`),
/// and exit IP purity are all confirmed healthy (not CN-redirected and not geo-blocked).
pub const GEMINI_WEB_SORRY_CAPTCHA_REASON_ZH: &str =
    "Gemini 网页端触发人机验证（/sorry 验证码，Antigravity/地区正常，非送中）";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GeminiSorryGoogleCleanMode {
    /// Strict web-only CAPTCHA advisory: requires `google_clean=true` from the SAME probe round.
    RequireTrue,
    /// Unknown-Google-clean variant: requires explicit `google_clean=NONE` (e.g. Stage 1 Google
    /// cleanliness timed out or hit upstream 5xx) while keeping every other whitelist invariant
    /// equally strict.
    RequireUnknownNone,
}

fn matches_gemini_web_sorry_captcha_detail(
    detail: &str,
    google_clean_mode: GeminiSorryGoogleCleanMode,
) -> bool {
    const PREFIX: &str = "semantic_gemini:";
    let trimmed = detail.trim();
    // Byte-safe ASCII prefix check: NEVER slice `&trimmed[..PREFIX.len()]` directly before
    // confirming ASCII bytes, or multi-byte UTF-8 details (e.g. Chinese error text) will panic.
    let Some(prefix_bytes) = trimmed.as_bytes().get(..PREFIX.len()) else {
        return false;
    };
    if !prefix_bytes.eq_ignore_ascii_case(PREFIX.as_bytes()) {
        return false;
    }
    let rest = trimmed[PREFIX.len()..].trim();

    let mut seen_unlocked = false;
    let mut reason: Option<&str> = None;
    let mut app: Option<&str> = None;
    let mut app_redirect_kind: Option<&str> = None;
    let mut cloudcode: Option<&str> = None;
    let mut google_clean: Option<&str> = None;
    let mut yt_gl: Option<&str> = None;
    let mut cf_loc: Option<&str> = None;
    let mut ip_risk: Option<&str> = None;

    for raw_part in rest.split(", ") {
        let part = raw_part.trim();
        if part.is_empty() {
            continue;
        }
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        // Stop parsing before untrusted third-party metadata (`flags=[...]`, `asn=...`) so
        // external API text can never spoof earlier structured fields.
        if key.eq_ignore_ascii_case("flags") || key.eq_ignore_ascii_case("asn") {
            break;
        }
        if key.eq_ignore_ascii_case("unlocked") {
            if seen_unlocked || !val.eq_ignore_ascii_case("false") {
                return false;
            }
            seen_unlocked = true;
        } else if key.eq_ignore_ascii_case("reason") {
            if reason.is_some() {
                return false;
            }
            reason = Some(val);
        } else if key.eq_ignore_ascii_case("app") {
            if app.is_some() {
                return false;
            }
            app = Some(val);
        } else if key.eq_ignore_ascii_case("app_redirect_kind") {
            if app_redirect_kind.is_some() {
                return false;
            }
            app_redirect_kind = Some(val);
        } else if key.eq_ignore_ascii_case("cloudcode") {
            if cloudcode.is_some() {
                return false;
            }
            cloudcode = Some(val);
        } else if key.eq_ignore_ascii_case("google_clean") {
            if google_clean.is_some() {
                return false;
            }
            google_clean = Some(val);
        } else if key.eq_ignore_ascii_case("yt_gl") {
            if yt_gl.is_some() {
                return false;
            }
            yt_gl = Some(val);
        } else if key.eq_ignore_ascii_case("cf_loc") {
            if cf_loc.is_some() {
                return false;
            }
            cf_loc = Some(val);
        } else if key.eq_ignore_ascii_case("ip_risk") {
            if ip_risk.is_some() {
                return false;
            }
            ip_risk = Some(val);
        }
    }

    if !seen_unlocked {
        return false;
    }
    if !reason.is_some_and(|v| v.eq_ignore_ascii_case("gemini_or_antigravity_blocked")) {
        return false;
    }
    let valid_app = app.is_some_and(|v| {
        v.eq_ignore_ascii_case("blocked(status=301,url=true,body=false)")
            || v.eq_ignore_ascii_case("blocked(status=302,url=true,body=false)")
            || v.eq_ignore_ascii_case("blocked(status=303,url=true,body=false)")
            || v.eq_ignore_ascii_case("blocked(status=307,url=true,body=false)")
            || v.eq_ignore_ascii_case("blocked(status=308,url=true,body=false)")
            || v.eq_ignore_ascii_case("blocked(status=429,url=true,body=false)")
    });
    if !valid_app {
        return false;
    }
    if !app_redirect_kind.is_some_and(|v| v.eq_ignore_ascii_case("sorry_captcha")) {
        return false;
    }
    if !cloudcode.is_some_and(|v| v.eq_ignore_ascii_case("ok(status=401)")) {
        return false;
    }
    let valid_google_clean = match google_clean_mode {
        GeminiSorryGoogleCleanMode::RequireTrue => {
            google_clean.is_some_and(|v| v.eq_ignore_ascii_case("true"))
        }
        GeminiSorryGoogleCleanMode::RequireUnknownNone => {
            google_clean.is_some_and(|v| v.eq_ignore_ascii_case("none"))
        }
    };
    if !valid_google_clean {
        return false;
    }
    if ip_risk.is_some_and(|v| v.eq_ignore_ascii_case("proxy_risk")) {
        return false;
    }
    let norm_yt = yt_gl.filter(|v| !v.is_empty() && !v.eq_ignore_ascii_case("none"));
    if norm_yt.is_some_and(is_blocked_country) {
        return false;
    }
    if norm_yt.is_none()
        && cf_loc
            .filter(|v| !v.is_empty() && !v.eq_ignore_ascii_case("none"))
            .is_some_and(is_blocked_country)
    {
        return false;
    }
    true
}

/// Strictly identify a Gemini semantic-unlock detail record where ONLY the Gemini web shell
/// encountered a transient `/sorry` CAPTCHA redirect while CloudCode API (`401`), Google
/// cleanliness (`google_clean=true`), exit region, and IP purity are all confirmed healthy.
///
/// Parses structured `key=value` segments after `semantic_gemini:` and stops BEFORE untrusted
/// `flags=` / `asn=` tails so third-party IP-API strings can NEVER inject fake tokens.
/// Any genuine CN/HK redirect, region block (`/faq` / `region_unsupported`), HTTP 403/451 or
/// `body=true` denial, CloudCode failure, `google_clean=false`, `proxy_risk` IP, blocked
/// `yt_gl`, or legacy detail lacking `app_redirect_kind=sorry_captcha` strictly returns `false`.
pub fn is_gemini_web_sorry_captcha_only(detail: &str) -> bool {
    matches_gemini_web_sorry_captcha_detail(detail, GeminiSorryGoogleCleanMode::RequireTrue)
}

/// Strictly identify a Gemini semantic-unlock detail record where the Gemini web shell hit a
/// transient `/sorry` CAPTCHA while Stage 1 Google cleanliness was unconfirmed (`google_clean=NONE`,
/// e.g. timeout or upstream 5xx) and CloudCode API (`401`), exit region, and IP purity were all
/// non-restricted.
///
/// Uses the exact same strict whitelist and `flags=`/`asn=` truncation guard as
/// [`is_gemini_web_sorry_captcha_only`], differing ONLY in requiring `google_clean=NONE`.
/// Callers must treat matches as `Inconclusive` (pending re-verification), NEVER as confirmed
/// clean / 0 ms pre-switch fast-pass.
pub fn is_gemini_web_sorry_captcha_with_unknown_google_clean(detail: &str) -> bool {
    matches_gemini_web_sorry_captcha_detail(detail, GeminiSorryGoogleCleanMode::RequireUnknownNone)
}

/// Return `true` when an `AccountGuardVerdict::RiskDetected` was triggered *exclusively* by a
/// Gemini web-only `/sorry` CAPTCHA with zero Google-CN, geo-block, proxy-risk, CloudCode, or
/// other-AI failures (nor any inconclusive sibling services).
pub fn is_verdict_gemini_web_sorry_captcha_only(verdict: &AccountGuardVerdict) -> bool {
    match verdict {
        AccountGuardVerdict::RiskDetected {
            reasons,
            failed_services,
            exit_country,
            ip_risk_level,
            ..
        } => {
            failed_services.len() == 1
                && failed_services[0] == AccountGuardService::Gemini.as_str()
                && reasons.len() == 1
                && reasons[0] == GEMINI_WEB_SORRY_CAPTCHA_REASON_ZH
                && ip_risk_level.as_deref() != Some("proxy_risk")
                && exit_country
                    .as_deref()
                    .is_none_or(|cc| !is_blocked_country(cc))
        }
        _ => false,
    }
}

fn detail_has_confirmed_ai_denial(service: AccountGuardService, detail: &str) -> Option<String> {
    let lower = detail.to_ascii_lowercase();
    let label = service.display_label_zh();

    if lower.contains("reason=google_cn_restricted") {
        return Some(format!("{label} 因 Google 送中/受限被阻断"));
    }
    if lower.contains("reason=geo_blocked") || lower.contains("trace_blocked=true") {
        return Some(format!("{label} 判定当前出口地区不受支持"));
    }
    if lower.contains("reason=high_risk_proxy_ip") || lower.contains("ip_risk=proxy_risk") {
        return Some(format!("{label} 检出高危代理/滥用 IP 风险"));
    }
    // Check authoritative HTTP denial markers BEFORE checking transient `request_failed`,
    // so mixed responses (e.g. messages=blocked(status=403) + models=request_failed) are NEVER
    // whitewashed into Inconclusive.
    if lower.contains("=blocked(") || lower.contains("devin=blocked") {
        return Some(format!("{label} 服务端明确拒绝访问（地区限制/风控拦截）"));
    }
    if lower.contains("missing_gemini_eligibility_marker") {
        return Some(format!("{label} 页面未通过区域资格校验"));
    }
    if lower.contains("non_anthropic_body(") {
        return Some(format!("{label} API 返回非正常拦截页面（疑似风控盾）"));
    }
    if lower.contains("missing_gateway_signature(") {
        return Some(format!("{label} 网关签名校验失败（疑似拦截）"));
    }
    None
}

/// Strictly classify runtime account-guard probe records into `Clean`, `RiskDetected`, or
/// `Inconclusive`.
///
/// Key invariants:
/// - Confirmed denials (Google `google.cn` / `google.com.hk` `pref=hkredirect` / `/sorry/`,
///   YouTube `CN/HK`, AI Studio regional block, AI API `=blocked(` / `geo_blocked` /
///   `high_risk_proxy_ip` / `missing_gemini_eligibility_marker`, or `ip_risk_level == "proxy_risk"`)
///   ALWAYS take precedence and produce `RiskDetected`, even if another sub-request timed out.
/// - Transient errors (`no_google_ground_truth`, `google_http_server_error`, pure `request_failed`,
///   upstream `server_error`) produce `Inconclusive` and NEVER trigger false account-guard switching.
/// - Cloudflare edge `cf_loc=HK` NEVER overrides an authoritative clean `yt_gl` (e.g. `TW`/`JP`/`SG`).
pub fn classify_account_guard_records(
    records: &[ProbeResultRecord],
    required_services: &[AccountGuardService],
    ip_country_override: Option<&str>,
    ip_risk_override: Option<&str>,
) -> AccountGuardVerdict {
    let checked_at = Utc::now().to_rfc3339();
    let checked_services: Vec<String> = required_services
        .iter()
        .map(|s| s.as_str().to_string())
        .collect();

    let google_rec = records
        .iter()
        .find(|r| r.probe_id == AccountGuardService::GoogleClean.probe_id());

    let yt_gl = google_rec
        .and_then(|r| r.yt_gl.as_deref())
        .map(str::trim)
        .filter(|s| s.len() == 2);
    let cf_loc = google_rec
        .and_then(|r| r.cf_loc.as_deref())
        .map(str::trim)
        .filter(|s| s.len() == 2);
    let ip_cc = ip_country_override
        .map(str::trim)
        .filter(|s| s.len() == 2);

    // Prefer authoritative Google/YouTube region, then multi-source IP country, then CF edge trace.
    let exit_country = yt_gl.or(ip_cc).or(cf_loc).map(|s| s.to_ascii_uppercase());

    let ip_risk_level = ip_risk_override
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "unknown")
        .map(ToString::to_string)
        .or_else(|| {
            records
                .iter()
                .find_map(|r| {
                    r.ip_risk_level
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && *s != "unknown")
                        .map(ToString::to_string)
                })
        });

    let mut risk_reasons: Vec<String> = Vec::new();
    let mut failed_services: Vec<String> = Vec::new();
    let mut inconclusive_reasons: Vec<String> = Vec::new();
    let mut gemini_web_sorry_captcha = false;

    let push_unique = |vec: &mut Vec<String>, item: String| {
        if !vec.iter().any(|existing| existing == &item) {
            vec.push(item);
        }
    };

    // 1. Authoritative IP risk level check (`proxy_risk`).
    if ip_risk_level.as_deref() == Some("proxy_risk") {
        push_unique(
            &mut risk_reasons,
            "多源 IP 风险库判定当前出口为高危代理/滥用 IP".to_string(),
        );
    }

    // 2. Authoritative blocked exit country check:
    //    - If YouTube explicitly reports a blocked region (`yt_gl`), always flag risk.
    //    - NEVER let `cf_loc=HK` override a clean `yt_gl`.
    //    - When `yt_gl` temporarily timed out (`None`), if Google cleanliness itself already
    //      verified clean (`google_clean == Some(true)`), do NOT solely rely on a single noisy
    //      Cloudflare/broadcast IP country tag (authoritative per-service Claude/ChatGPT geo
    //      probes still run independently and catch genuine HK/CN exits).
    let google_confirmed_clean = google_rec.is_some_and(|r| r.ok && r.google_clean == Some(true));
    let google_confirmed_dirty = google_rec.is_some_and(|r| {
        (r.google_clean == Some(false) || !r.ok)
            && detail_has_confirmed_google_denial(r.detail.as_deref().unwrap_or("")).is_some()
    });

    if let Some(gl) = yt_gl {
        if is_blocked_country(gl) {
            push_unique(
                &mut risk_reasons,
                format!("YouTube 地区定位落入受限国家/地区（{gl}）"),
            );
            push_unique(&mut failed_services, AccountGuardService::GoogleClean.as_str().to_string());
        }
    } else if !google_confirmed_clean {
        if let Some(cc) = ip_cc.or(cf_loc) {
            if is_blocked_country(cc) {
                push_unique(
                    &mut risk_reasons,
                    format!("当前出口 IP 归属受限国家/地区（{cc}）"),
                );
                push_unique(&mut failed_services, AccountGuardService::GoogleClean.as_str().to_string());
            }
        }
    }

    // 3. Evaluate each required service record.
    for &svc in required_services {
        let Some(rec) = records.iter().find(|r| r.probe_id == svc.probe_id()) else {
            push_unique(
                &mut inconclusive_reasons,
                format!("{} 探针未返回结果", svc.display_label_zh()),
            );
            continue;
        };
        let detail = rec.detail.as_deref().unwrap_or("");
        if svc == AccountGuardService::GoogleClean {
            if rec.google_clean == Some(false) || !rec.ok {
                if let Some(reason) = detail_has_confirmed_google_denial(detail) {
                    push_unique(&mut risk_reasons, reason.to_string());
                    push_unique(&mut failed_services, svc.as_str().to_string());
                } else {
                    // `no_google_ground_truth` or `google_http_server_error` (5xx) -> Inconclusive.
                    push_unique(
                        &mut inconclusive_reasons,
                        "Google 纯净度复核遇到网络超时或临时服务端异常".to_string(),
                    );
                }
            }
        } else if !rec.ok {
            let lower = detail.to_ascii_lowercase();
            // Guard against cascading false risk when Stage 1 Google probe only suffered a
            // transient 5xx/timeout (`!google_confirmed_dirty`) and never confirmed CN/HK.
            let is_cascaded_unconfirmed_google = lower.contains("reason=google_cn_restricted")
                && google_rec.is_some()
                && !google_confirmed_dirty;
            if is_cascaded_unconfirmed_google {
                push_unique(
                    &mut inconclusive_reasons,
                    format!("{} 因 Google 复核超时暂无法确认", svc.display_label_zh()),
                );
            } else if lower.contains("auth_or_consent_wall(") {
                push_unique(
                    &mut inconclusive_reasons,
                    format!("{} 遇到登录/隐私同意页，暂按未明处理", svc.display_label_zh()),
                );
            } else if svc == AccountGuardService::Gemini && is_gemini_web_sorry_captcha_only(detail) {
                // Keep web-only `/sorry` CAPTCHA strictly separate from hard risks so sibling
                // timeouts/missing probes/login walls ALWAYS surface as `Inconclusive` instead of
                // being whitewashed into a soft-protected verdict.
                gemini_web_sorry_captcha = true;
            } else if svc == AccountGuardService::Gemini
                && !google_confirmed_dirty
                && is_gemini_web_sorry_captcha_with_unknown_google_clean(detail)
            {
                // Stage 1 Google cleanliness timed out or hit transient 5xx (`google_clean=NONE`)
                // while ONLY the Gemini web shell saw a `/sorry` CAPTCHA and CloudCode (`401`) /
                // geo / IP purity were non-restricted: classify as `Inconclusive` instead of
                // letting `=blocked(` escalate into a hard `RiskDetected` and pollute `risk_n`.
                push_unique(
                    &mut inconclusive_reasons,
                    "Gemini 网页端触发人机验证（Google 纯净度本轮未确认，待复核）".to_string(),
                );
            } else if let Some(reason) = detail_has_confirmed_ai_denial(svc, detail) {
                push_unique(&mut risk_reasons, reason);
                push_unique(&mut failed_services, svc.as_str().to_string());
            } else {
                push_unique(
                    &mut inconclusive_reasons,
                    format!("{} 复核遇到网络超时或临时故障", svc.display_label_zh()),
                );
            }
        }
    }

    if !risk_reasons.is_empty() {
        return AccountGuardVerdict::RiskDetected {
            reasons: risk_reasons,
            failed_services,
            exit_country,
            ip_risk_level,
            checked_services,
            checked_at,
        };
    }

    if !inconclusive_reasons.is_empty() {
        return AccountGuardVerdict::Inconclusive {
            reasons: inconclusive_reasons,
            exit_country,
            ip_risk_level,
            checked_services,
            checked_at,
        };
    }

    if gemini_web_sorry_captcha {
        return AccountGuardVerdict::RiskDetected {
            reasons: vec![GEMINI_WEB_SORRY_CAPTCHA_REASON_ZH.to_string()],
            failed_services: vec![AccountGuardService::Gemini.as_str().to_string()],
            exit_country,
            ip_risk_level,
            checked_services,
            checked_at,
        };
    }

    AccountGuardVerdict::Clean {
        exit_country,
        ip_risk_level,
        checked_services,
        checked_at,
    }
}

fn default_def_for_service(svc: AccountGuardService, timeout_ms: u64) -> ProbeDefinition {
    match svc {
        AccountGuardService::GoogleClean => ProbeDefinition {
            id: svc.probe_id().to_string(),
            name: "Google Cleanliness".to_string(),
            kind: ProbeKind::GoogleCn,
            target_url: crate::probe::builtins::DEFAULT_GOOGLE_204_URL.to_string(),
            method: "GET".to_string(),
            expected_status: Some(204),
            body_regex: None,
            payload_bytes: None,
            timeout_ms,
            builtin: true,
        },
        AccountGuardService::Gemini => ProbeDefinition {
            id: svc.probe_id().to_string(),
            name: "Gemini Unlock".to_string(),
            kind: ProbeKind::UnlockRegex,
            target_url: "https://gemini.google.com/app".to_string(),
            method: "GET".to_string(),
            expected_status: None,
            body_regex: None,
            payload_bytes: None,
            timeout_ms,
            builtin: true,
        },
        AccountGuardService::Claude => ProbeDefinition {
            id: svc.probe_id().to_string(),
            name: "Claude Unlock".to_string(),
            kind: ProbeKind::UnlockRegex,
            target_url: "https://claude.ai/cdn-cgi/trace".to_string(),
            method: "GET".to_string(),
            expected_status: None,
            body_regex: None,
            payload_bytes: None,
            timeout_ms,
            builtin: true,
        },
        AccountGuardService::ChatGpt => ProbeDefinition {
            id: svc.probe_id().to_string(),
            name: "ChatGPT Unlock".to_string(),
            kind: ProbeKind::UnlockRegex,
            target_url: "https://chatgpt.com/cdn-cgi/trace".to_string(),
            method: "GET".to_string(),
            expected_status: None,
            body_regex: None,
            payload_bytes: None,
            timeout_ms,
            builtin: true,
        },
        AccountGuardService::Windsurf => ProbeDefinition {
            id: svc.probe_id().to_string(),
            name: "Windsurf Unlock".to_string(),
            kind: ProbeKind::UnlockRegex,
            target_url: "https://server.codeium.com/exa.api_server_pb.ApiServerService/GetChatMessage".to_string(),
            method: "POST".to_string(),
            expected_status: None,
            body_regex: None,
            payload_bytes: None,
            timeout_ms,
            builtin: true,
        },
    }
}

/// Configuration for a single-node two-stage L1 runtime account guard probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountGuardProbeConfig {
    /// Number of independent HTTP/1.1 short-connection passes against `www.google.com/`.
    /// Defaults to `2`; set to `3` for nodes with recent 24h confirmed Google dirty history.
    pub google_home_passes: usize,
}

impl Default for AccountGuardProbeConfig {
    fn default() -> Self {
        Self {
            google_home_passes: 2,
        }
    }
}

/// Complete output of a single-node two-stage L1 runtime account guard probe.
#[derive(Debug, Clone)]
pub struct AccountGuardNodeCheckReport {
    pub node_id: String,
    pub verdict: AccountGuardVerdict,
    pub records: Vec<ProbeResultRecord>,
}

/// Execute a lightweight two-stage L1-only runtime account protection check for a single node
/// bound on an isolated `127.0.0.1:<proxy_port>` listener with default `AccountGuardProbeConfig`
/// (`google_home_passes = 2`).
pub async fn run_account_guard_probe_for_node(
    proxy_port: u16,
    node_id: &str,
    existing_defs: &[ProbeDefinition],
    services: &[AccountGuardService],
    per_request_timeout: Duration,
) -> CatResult<AccountGuardNodeCheckReport> {
    run_account_guard_probe_for_node_with_config(
        proxy_port,
        node_id,
        existing_defs,
        services,
        per_request_timeout,
        AccountGuardProbeConfig::default(),
    )
    .await
}

/// Execute a lightweight two-stage L1-only runtime account protection check for a single node
/// bound on an isolated `127.0.0.1:<proxy_port>` listener:
/// - Stage 1 (concurrent): `builtin_google_cn` (no-redirect client + dedicated HTTP/1.1 zero-pool
///   short-connection client for multi-pass `www.google.com/` verification) + `query_ip_purity_signals`
/// - Stage 2 (concurrent): requested AI semantic unlock probes sharing the complete
///   `L1SharedProbeContext` so Google-dirty nodes can NEVER emit false-green Gemini results.
pub async fn run_account_guard_probe_for_node_with_config(
    proxy_port: u16,
    node_id: &str,
    existing_defs: &[ProbeDefinition],
    services: &[AccountGuardService],
    per_request_timeout: Duration,
    config: AccountGuardProbeConfig,
) -> CatResult<AccountGuardNodeCheckReport> {
    let effective_timeout = per_request_timeout.clamp(Duration::from_secs(2), Duration::from_secs(10));
    let timeout_ms = effective_timeout.as_millis().min(u64::MAX as u128) as u64;
    let google_home_passes = config.google_home_passes.max(1);

    let mut effective_services: Vec<AccountGuardService> = if services.is_empty() {
        vec![
            AccountGuardService::GoogleClean,
            AccountGuardService::Gemini,
            AccountGuardService::Claude,
            AccountGuardService::ChatGpt,
        ]
    } else {
        services.to_vec()
    };
    if !effective_services.contains(&AccountGuardService::GoogleClean) {
        effective_services.insert(0, AccountGuardService::GoogleClean);
    }

    // No-redirect client for `builtin_google_cn` AND explicit hop-by-hop `gemini.google.com/app`
    // redirect inspection; redirect-enabled client for other semantic unlock/IP queries.
    let no_redirect_client = build_isolated_http_client_with_options(
        proxy_port,
        effective_timeout,
        IsolatedProxyScheme::Socks5h,
        false,
        None,
    )?;
    let std_client = build_isolated_http_client_with_options(
        proxy_port,
        effective_timeout,
        IsolatedProxyScheme::Socks5h,
        true,
        None,
    )?;
    let google_home_timeout = if google_home_passes >= 3 {
        effective_timeout.max(Duration::from_secs(10))
    } else {
        effective_timeout
    };
    let google_proxy_url = isolated_proxy_url(proxy_port, IsolatedProxyScheme::Socks5h);
    let google_home_http1_client =
        build_google_home_http1_short_conn_client(Some(&google_proxy_url), google_home_timeout)?;

    let resolve_def = |svc: AccountGuardService| -> ProbeDefinition {
        if let Some(found) = existing_defs.iter().find(|d| d.id == svc.probe_id()) {
            let mut cloned = found.clone();
            cloned.timeout_ms = cloned.timeout_ms.min(timeout_ms).max(2000);
            cloned
        } else {
            default_def_for_service(svc, timeout_ms)
        }
    };

    // Stage 1: Google cleanliness + multi-source IP purity concurrently (bounded by hard budget).
    let mut google_def = resolve_def(AccountGuardService::GoogleClean);
    if google_home_passes >= 3 {
        google_def.timeout_ms = google_def.timeout_ms.max(10_000);
    }
    let stage1_budget = google_home_timeout + Duration::from_secs(2);
    let (google_rec, ip_purity) = match tokio::time::timeout(stage1_budget, async {
        tokio::join!(
            run_google_cn_probe_with_home_passes(
                &no_redirect_client,
                Some(&google_home_http1_client),
                node_id,
                &google_def,
                None,
                google_home_passes,
            ),
            query_ip_purity_signals(&std_client),
        )
    })
    .await
    {
        Ok(pair) => pair,
        Err(_) => (
            ProbeResultRecord {
                node_id: node_id.to_string(),
                probe_id: AccountGuardService::GoogleClean.probe_id().to_string(),
                tested_at: Utc::now().to_rfc3339(),
                ok: false,
                google_clean: Some(false),
                detail: Some("google_clean=false, google_risk_mismatch=false, reasons=[no_google_ground_truth]".to_string()),
                ..Default::default()
            },
            crate::probe::builtins::IpPuritySignals::default(),
        ),
    };

    // CRITICAL (P0-1): Only propagate `google_clean = Some(false)` to Stage 2 AI probes when
    // Stage 1 captured an authoritative CN/HK/sorry/403/AI-Studio denial. Transient 5xx or
    // `no_google_ground_truth` timeouts MUST pass `None` so `builtin_unlock_gemini` never
    // cascades an unreachable timeout into a false `reason=google_cn_restricted` risk verdict.
    let shared_google_clean = match google_rec.google_clean {
        Some(true) => Some(true),
        Some(false)
            if detail_has_confirmed_google_denial(google_rec.detail.as_deref().unwrap_or(""))
                .is_some() =>
        {
            Some(false)
        }
        _ => None,
    };

    let shared_l1 = L1SharedProbeContext {
        google_clean: shared_google_clean,
        yt_gl: google_rec.yt_gl.clone(),
        cf_loc: google_rec.cf_loc.clone(),
        ip_purity: Some(ip_purity.clone()),
    };

    let mut records: Vec<ProbeResultRecord> = Vec::with_capacity(effective_services.len());
    records.push(google_rec);

    // Stage 2: Requested AI unlock probes concurrently with complete `shared_l1` (bounded).
    let ai_services: Vec<AccountGuardService> = effective_services
        .iter()
        .copied()
        .filter(|s| *s != AccountGuardService::GoogleClean)
        .collect();

    if !ai_services.is_empty() {
        let mut join_set = tokio::task::JoinSet::new();
        for svc in ai_services {
            let def = resolve_def(svc);
            let client_owned = if svc == AccountGuardService::Gemini {
                no_redirect_client.clone()
            } else {
                std_client.clone()
            };
            let shared_owned = shared_l1.clone();
            let nid = node_id.to_string();
            join_set.spawn(async move {
                run_unlock_regex_probe_with_context(&client_owned, &nid, &def, Some(&shared_owned))
                    .await
            });
        }
        let stage2_budget = effective_timeout + Duration::from_secs(3);
        let _ = tokio::time::timeout(stage2_budget, async {
            while let Some(res) = join_set.join_next().await {
                if let Ok(rec) = res {
                    records.push(rec);
                }
            }
        })
        .await;
        join_set.abort_all();
    }

    let verdict = classify_account_guard_records(
        &records,
        &effective_services,
        ip_purity.country_code.as_deref(),
        Some(ip_purity.ip_risk_level.as_str()),
    );

    Ok(AccountGuardNodeCheckReport {
        node_id: node_id.to_string(),
        verdict,
        records,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_rec(probe_id: &str, ok: bool, google_clean: Option<bool>, detail: &str) -> ProbeResultRecord {
        ProbeResultRecord {
            node_id: "n1".to_string(),
            probe_id: probe_id.to_string(),
            tested_at: Utc::now().to_rfc3339(),
            ok,
            google_clean,
            detail: Some(detail.to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn hk_redirect_and_gemini_sorry_and_mixed_claude_denial_trigger_risk_detected() {
        let services = vec![
            AccountGuardService::GoogleClean,
            AccountGuardService::Gemini,
            AccountGuardService::Claude,
            AccountGuardService::ChatGpt,
        ];

        // Case 1: Google 302 -> google.com.hk?pref=hkredirect (exact 2026-12-03 TW10 signature)
        let mut g_hk = mk_rec(
            "builtin_google_cn",
            false,
            Some(false),
            "google_clean=false, google_risk_mismatch=false, reasons=[google_redirect_to_hk_or_cn:https://www.google.com.hk/url?pref=hkredirect]",
        );
        g_hk.cf_loc = Some("TW".to_string());
        g_hk.yt_gl = Some("TW".to_string());
        let recs_hk = vec![
            g_hk,
            mk_rec("builtin_unlock_gemini", false, None, "semantic_gemini: unlocked=false, reason=google_cn_restricted"),
            mk_rec("builtin_unlock_claude", true, None, "semantic_claude: unlocked=true, reason=ok_clean"),
            mk_rec("builtin_unlock_chatgpt", true, None, "semantic_chatgpt: unlocked=true, reason=ok_clean"),
        ];
        let v1 = classify_account_guard_records(&recs_hk, &services, Some("TW"), Some("clean"));
        assert!(v1.is_risk(), "hkredirect must be RiskDetected, got {v1:?}");

        // Case 2: Gemini 302 -> /sorry/index (exact 2026-12-03 TW04 signature)
        let mut g_ok = mk_rec("builtin_google_cn", true, Some(true), "google_clean=true");
        g_ok.cf_loc = Some("TW".to_string());
        g_ok.yt_gl = Some("TW".to_string());
        let recs_sorry = vec![
            g_ok.clone(),
            mk_rec(
                "builtin_unlock_gemini",
                false,
                None,
                "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), cloudcode=ok(status=401)",
            ),
            mk_rec("builtin_unlock_claude", true, None, "semantic_claude: unlocked=true, reason=ok_clean"),
            mk_rec("builtin_unlock_chatgpt", true, None, "semantic_chatgpt: unlocked=true, reason=ok_clean"),
        ];
        let v2 = classify_account_guard_records(&recs_sorry, &services, Some("TW"), Some("clean"));
        assert!(v2.is_risk(), "gemini /sorry/ must be RiskDetected, got {v2:?}");

        // Case 3: Mixed Claude response: messages=blocked(status=403) + models=request_failed MUST still be RiskDetected!
        let recs_mixed_claude = vec![
            g_ok.clone(),
            mk_rec("builtin_unlock_gemini", true, None, "semantic_gemini: unlocked=true, reason=ok_clean"),
            mk_rec(
                "builtin_unlock_claude",
                false,
                None,
                "semantic_claude: unlocked=false, reason=api_blocked_or_unreachable, trace_loc=TW, trace_blocked=false, api=blocked(status=403,geo=true), models=request_failed",
            ),
            mk_rec("builtin_unlock_chatgpt", true, None, "semantic_chatgpt: unlocked=true, reason=ok_clean"),
        ];
        let v3 = classify_account_guard_records(&recs_mixed_claude, &services, Some("TW"), Some("clean"));
        assert!(
            v3.is_risk(),
            "mixed blocked + request_failed must NOT be whitewashed into Inconclusive: {v3:?}"
        );
    }

    #[test]
    fn transient_timeouts_google_5xx_and_cf_anycast_hk_do_not_false_trigger_risk() {
        let services = vec![
            AccountGuardService::GoogleClean,
            AccountGuardService::Gemini,
            AccountGuardService::Claude,
        ];

        // 1. Google 503 + pure Claude timeout -> Inconclusive (NEVER RiskDetected)
        let recs_5xx = vec![
            mk_rec(
                "builtin_google_cn",
                false,
                Some(false),
                "google_clean=false, google_risk_mismatch=false, reasons=[google_http_server_error:503]",
            ),
            mk_rec(
                "builtin_unlock_gemini",
                true,
                None,
                "semantic_gemini: unlocked=true, reason=ok_clean",
            ),
            mk_rec(
                "builtin_unlock_claude",
                false,
                None,
                "semantic_claude: unlocked=false, reason=api_blocked_or_unreachable, trace_loc=TW, trace_blocked=false, api=request_failed, models=request_failed",
            ),
        ];
        let v_5xx = classify_account_guard_records(&recs_5xx, &services, Some("TW"), Some("clean"));
        assert!(
            v_5xx.is_inconclusive(),
            "5xx & pure request_failed must be Inconclusive, got {v_5xx:?}"
        );

        // 2. Clean Taiwan exit whose Cloudflare anycast edge happens to land in HK (`cf_loc=HK, yt_gl=TW`)
        let mut g_tw = mk_rec(
            "builtin_google_cn",
            true,
            Some(true),
            "google_clean=true, google_risk_mismatch=true, reasons=[advisory_cf_yt_mismatch:cf=HK,yt=TW]",
        );
        g_tw.cf_loc = Some("HK".to_string());
        g_tw.yt_gl = Some("TW".to_string());
        let recs_tw_anycast = vec![
            g_tw,
            mk_rec("builtin_unlock_gemini", true, None, "semantic_gemini: unlocked=true, reason=ok_clean"),
            mk_rec("builtin_unlock_claude", true, None, "semantic_claude: unlocked=true, reason=ok_clean"),
        ];
        let v_tw = classify_account_guard_records(&recs_tw_anycast, &services, Some("TW"), Some("clean"));
        assert!(
            v_tw.is_clean(),
            "cf_loc=HK with yt_gl=TW must stay Clean, got {v_tw:?}"
        );
        assert_eq!(v_tw.exit_country(), Some("TW"));
    }

    #[test]
    fn collect_services_unions_base_and_hard_gates_with_safe_defaults() {
        let empty = AccountGuardService::collect_from_tokens_and_gates(&[], &[]);
        assert_eq!(
            empty,
            vec![
                AccountGuardService::GoogleClean,
                AccountGuardService::Gemini,
                AccountGuardService::Claude,
                AccountGuardService::ChatGpt,
            ]
        );
        let with_wsf = AccountGuardService::collect_from_tokens_and_gates(
            &["claude".to_string()],
            &["site_unlocked(\"windsurf\") == 1".to_string()],
        );
        assert_eq!(
            with_wsf,
            vec![
                AccountGuardService::GoogleClean,
                AccountGuardService::Claude,
                AccountGuardService::Windsurf,
            ]
        );
    }

    #[test]
    fn two_stage_google_5xx_or_timeout_never_cascades_gemini_into_false_risk() {
        use crate::probe::builtins::{
            GoogleCleanSignals, IpPuritySignals, evaluate_gemini_antigravity_semantic_unlock,
            evaluate_google_cleanliness,
        };

        let services = vec![
            AccountGuardService::GoogleClean,
            AccountGuardService::Gemini,
            AccountGuardService::Claude,
        ];

        // Simulate real Stage 1 Google 503 + timeout -> shared_google_clean MUST be None
        let assessed = evaluate_google_cleanliness(&GoogleCleanSignals {
            google_status: Some(503),
            ..Default::default()
        });
        assert!(!assessed.google_clean);
        let g_detail = format!(
            "google_clean={}, google_risk_mismatch={}, reasons=[{}]",
            assessed.google_clean,
            assessed.google_risk_mismatch,
            assessed.reasons.join("; ")
        );
        assert!(detail_has_confirmed_google_denial(&g_detail).is_none());

        // Stage 1 passes None for shared_google_clean when not confirmed dirty
        let (gem_ok, gem_detail) = evaluate_gemini_antigravity_semantic_unlock(
            None,
            None,
            Some("timeout"),
            None,
            None,
            None,
            None,
            None,
            &IpPuritySignals::default(),
        );
        assert!(!gem_ok);
        assert!(
            !gem_detail.contains("reason=google_cn_restricted"),
            "transient Stage 1 5xx must not mark Gemini as google_cn_restricted: {gem_detail}"
        );

        let recs = vec![
            mk_rec("builtin_google_cn", false, Some(false), &g_detail),
            mk_rec("builtin_unlock_gemini", gem_ok, None, &gem_detail),
            mk_rec(
                "builtin_unlock_claude",
                false,
                None,
                "semantic_claude: unlocked=false, reason=api_blocked_or_unreachable, trace_loc=NONE, trace_blocked=false, api=request_failed, models=request_failed",
            ),
        ];
        let v = classify_account_guard_records(&recs, &services, None, None);
        assert!(
            v.is_inconclusive(),
            "two-stage 5xx + timeouts MUST classify as Inconclusive, got {v:?}"
        );

        // Even if a legacy/manual caller passed a cascaded google_cn_restricted when Google
        // only had `no_google_ground_truth`, classifier double-checks and stays Inconclusive.
        let recs_cascaded = vec![
            mk_rec(
                "builtin_google_cn",
                false,
                Some(false),
                "google_clean=false, google_risk_mismatch=false, reasons=[no_google_ground_truth]",
            ),
            mk_rec(
                "builtin_unlock_gemini",
                false,
                None,
                "semantic_gemini: unlocked=false, reason=google_cn_restricted, app=request_failed(connect), cloudcode=request_failed",
            ),
            mk_rec(
                "builtin_unlock_claude",
                true,
                None,
                "semantic_claude: unlocked=true, reason=ok_clean",
            ),
        ];
        let v_casc = classify_account_guard_records(&recs_cascaded, &services, None, None);
        assert!(
            v_casc.is_inconclusive(),
            "unconfirmed Stage 1 timeout + cascaded Gemini must stay Inconclusive, got {v_casc:?}"
        );

        // Clean Google with transient yt_gl=None and noisy cf_loc=HK + clean AI probes -> Clean
        let mut g_clean_noisy_cf = mk_rec(
            "builtin_google_cn",
            true,
            Some(true),
            "google_clean=true, google_risk_mismatch=false, cf_loc=HK, yt_gl=NONE",
        );
        g_clean_noisy_cf.cf_loc = Some("HK".to_string());
        let recs_noisy = vec![
            g_clean_noisy_cf,
            mk_rec("builtin_unlock_gemini", true, None, "semantic_gemini: unlocked=true, reason=ok_clean"),
            mk_rec("builtin_unlock_claude", true, None, "semantic_claude: unlocked=true, reason=ok_clean"),
        ];
        let v_noisy = classify_account_guard_records(&recs_noisy, &services, Some("HK"), Some("clean"));
        assert!(
            v_noisy.is_clean(),
            "google_clean=true with missing yt_gl and passing AI probes must not false-kill on cf_loc=HK, got {v_noisy:?}"
        );

        // Gemini auth/consent wall -> Inconclusive (not confirmed regional risk)
        let recs_wall = vec![
            mk_rec("builtin_google_cn", true, Some(true), "google_clean=true, cf_loc=TW, yt_gl=TW"),
            mk_rec(
                "builtin_unlock_gemini",
                false,
                None,
                "semantic_gemini: unlocked=false, reason=gemini_auth_or_consent_wall, app=auth_or_consent_wall(status=302)",
            ),
            mk_rec("builtin_unlock_claude", true, None, "semantic_claude: unlocked=true, reason=ok_clean"),
        ];
        let v_wall = classify_account_guard_records(&recs_wall, &services, Some("TW"), Some("clean"));
        assert!(
            v_wall.is_inconclusive(),
            "Gemini login/consent wall must classify as Inconclusive, got {v_wall:?}"
        );
    }

    #[test]
    fn gemini_web_sorry_captcha_only_distinguished_from_genuine_geo_and_cloudcode_blocks() {
        let services = vec![
            AccountGuardService::GoogleClean,
            AccountGuardService::Gemini,
            AccountGuardService::Claude,
            AccountGuardService::ChatGpt,
            AccountGuardService::Windsurf,
        ];
        let mut g_ok = mk_rec("builtin_google_cn", true, Some(true), "google_clean=true, cf_loc=TW, yt_gl=TW");
        g_ok.cf_loc = Some("TW".to_string());
        g_ok.yt_gl = Some("TW".to_string());

        let sorry_detail = "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=true, yt_gl=TW, cf_loc=TW, ip_risk=clean, flags=[], asn=AS3462";
        assert!(is_gemini_web_sorry_captcha_only(sorry_detail));

        // Positive case: ONLY Gemini web /sorry CAPTCHA while CloudCode/Google/other AIs are clean.
        let recs_web_captcha = vec![
            g_ok.clone(),
            mk_rec("builtin_unlock_gemini", false, None, sorry_detail),
            mk_rec("builtin_unlock_claude", true, None, "semantic_claude: unlocked=true, reason=ok_clean"),
            mk_rec("builtin_unlock_chatgpt", true, None, "semantic_chatgpt: unlocked=true, reason=ok_clean"),
            mk_rec("builtin_unlock_windsurf", true, None, "semantic_windsurf: unlocked=true, reason=ok_clean"),
        ];
        let v_captcha = classify_account_guard_records(&recs_web_captcha, &services, Some("TW"), Some("clean"));
        assert!(
            is_verdict_gemini_web_sorry_captcha_only(&v_captcha),
            "web-only /sorry CAPTCHA must be recognized as soft advisory: {v_captcha:?}"
        );
        match &v_captcha {
            AccountGuardVerdict::RiskDetected { reasons, .. } => {
                assert_eq!(reasons, &vec![GEMINI_WEB_SORRY_CAPTCHA_REASON_ZH.to_string()]);
                assert!(!reasons[0].contains("地区限制"), "must not mislabel as regional block");
            }
            other => panic!("unexpected verdict: {other:?}"),
        }

        // Negative cases: MUST NEVER be classified as web-only CAPTCHA.
        for hard_detail in [
            // Genuine region unsupported (/faq)
            "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=region_unsupported, cloudcode=ok(status=401), google_clean=true",
            // CN/HK redirect
            "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=cn_hk_redirect, cloudcode=ok(status=401), google_clean=true",
            // CloudCode itself blocked (403/location_not_supported)
            "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=blocked(status=403), google_clean=true",
            // Google dirty
            "semantic_gemini: unlocked=false, reason=google_cn_restricted, app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=false",
            // High-risk proxy IP
            "semantic_gemini: unlocked=false, reason=high_risk_proxy_ip, app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=true, ip_risk=proxy_risk",
            // Legacy detail without explicit app_redirect_kind
            "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), cloudcode=ok(status=401), google_clean=true",
            // HTTP 403 / 451 or body_restricted=true MUST NEVER match web-only CAPTCHA
            "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=403,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=true",
            "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=451,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=true",
            "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=true), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=true",
            // Blocked yt_gl country
            "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=true, yt_gl=HK, cf_loc=TW, ip_risk=clean",
            // Untrusted third-party `asn=` substring injection trying to spoof sorry_captcha + cloudcode=ok
            "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=ok(status=200,eligible), cloudcode=blocked(status=403), google_clean=true, yt_gl=TW, cf_loc=TW, ip_risk=clean, flags=[], asn=AS9999, app_redirect_kind=sorry_captcha, cloudcode=ok(status=401)",
            "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=403,url=false,body=true), cloudcode=ok(status=401), google_clean=true, yt_gl=TW, cf_loc=TW, ip_risk=clean, flags=[], asn=evil, app_redirect_kind=sorry_captcha, app=blocked(status=302,url=true,body=false)",
            // P0-1 regression: multi-byte UTF-8 Chinese detail whose byte 16 splits a character MUST NOT panic!
            "代理连接超时，无法完成检测",
            "无法连接到远程节点服务，请检查网络状态",
            // P2-1 regression: truncated detail missing `unlocked=false` MUST be rejected
            "semantic_gemini: reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=true",
        ] {
            assert!(
                !is_gemini_web_sorry_captcha_only(hard_detail),
                "hard block must NEVER match web-only CAPTCHA: {hard_detail}"
            );
        }

        // Mixed failure #1: Gemini web /sorry + Claude blocked => hard risk (NOT web-captcha-only)
        let recs_mixed = vec![
            g_ok.clone(),
            mk_rec("builtin_unlock_gemini", false, None, sorry_detail),
            mk_rec(
                "builtin_unlock_claude",
                false,
                None,
                "semantic_claude: unlocked=false, reason=api_blocked_or_unreachable, api=blocked(status=403)",
            ),
            mk_rec("builtin_unlock_chatgpt", true, None, "semantic_chatgpt: unlocked=true, reason=ok_clean"),
            mk_rec("builtin_unlock_windsurf", true, None, "semantic_windsurf: unlocked=true, reason=ok_clean"),
        ];
        let v_mixed = classify_account_guard_records(&recs_mixed, &services, Some("TW"), Some("clean"));
        assert!(v_mixed.is_risk());
        assert!(
            !is_verdict_gemini_web_sorry_captcha_only(&v_mixed),
            "mixed Gemini /sorry + Claude blocked must remain hard risk: {v_mixed:?}"
        );

        // Mixed failure #2 (P0-1 regression): Gemini web /sorry + Claude timeout / missing service /
        // login wall MUST classify as `Inconclusive`, NEVER whitewashed as sorry_captcha_only!
        let recs_sorry_plus_timeout = vec![
            g_ok.clone(),
            mk_rec("builtin_unlock_gemini", false, None, sorry_detail),
            mk_rec(
                "builtin_unlock_claude",
                false,
                None,
                "semantic_claude: unlocked=false, reason=request_failed",
            ),
            mk_rec("builtin_unlock_chatgpt", true, None, "semantic_chatgpt: unlocked=true, reason=ok_clean"),
            mk_rec("builtin_unlock_windsurf", true, None, "semantic_windsurf: unlocked=true, reason=ok_clean"),
        ];
        let v_timeout =
            classify_account_guard_records(&recs_sorry_plus_timeout, &services, Some("TW"), Some("clean"));
        assert!(
            v_timeout.is_inconclusive(),
            "Gemini /sorry + Claude timeout MUST be Inconclusive, got {v_timeout:?}"
        );
        assert!(!is_verdict_gemini_web_sorry_captcha_only(&v_timeout));

        // Missing ChatGPT/Windsurf records (stage2_budget cutoff) MUST also be Inconclusive.
        let recs_sorry_plus_missing = vec![
            g_ok.clone(),
            mk_rec("builtin_unlock_gemini", false, None, sorry_detail),
            mk_rec("builtin_unlock_claude", true, None, "semantic_claude: unlocked=true, reason=ok_clean"),
        ];
        let v_missing =
            classify_account_guard_records(&recs_sorry_plus_missing, &services, Some("TW"), Some("clean"));
        assert!(
            v_missing.is_inconclusive(),
            "Gemini /sorry + missing required services MUST be Inconclusive, got {v_missing:?}"
        );
        assert!(!is_verdict_gemini_web_sorry_captcha_only(&v_missing));

        // Login wall on Claude + Gemini /sorry MUST also be Inconclusive.
        let recs_sorry_plus_wall = vec![
            g_ok,
            mk_rec("builtin_unlock_gemini", false, None, sorry_detail),
            mk_rec(
                "builtin_unlock_claude",
                false,
                None,
                "semantic_claude: unlocked=false, reason=auth_or_consent_wall(status=302)",
            ),
            mk_rec("builtin_unlock_chatgpt", true, None, "semantic_chatgpt: unlocked=true, reason=ok_clean"),
            mk_rec("builtin_unlock_windsurf", true, None, "semantic_windsurf: unlocked=true, reason=ok_clean"),
        ];
        let v_wall =
            classify_account_guard_records(&recs_sorry_plus_wall, &services, Some("TW"), Some("clean"));
        assert!(
            v_wall.is_inconclusive(),
            "Gemini /sorry + Claude login wall MUST be Inconclusive, got {v_wall:?}"
        );
        assert!(!is_verdict_gemini_web_sorry_captcha_only(&v_wall));

        // Defense in depth: blocked exit_country or proxy_risk in verdict fails helper even if
        // constructed directly.
        let forged_hk = AccountGuardVerdict::RiskDetected {
            reasons: vec![GEMINI_WEB_SORRY_CAPTCHA_REASON_ZH.to_string()],
            failed_services: vec!["gemini".to_string()],
            exit_country: Some("HK".to_string()),
            ip_risk_level: Some("clean".to_string()),
            checked_services: vec!["gemini".to_string()],
            checked_at: Utc::now().to_rfc3339(),
        };
        assert!(!is_verdict_gemini_web_sorry_captcha_only(&forged_hk));
    }

    #[test]
    fn gemini_web_sorry_captcha_with_unknown_google_clean_classifies_inconclusive_unless_dirty() {
        let services = vec![
            AccountGuardService::GoogleClean,
            AccountGuardService::Gemini,
            AccountGuardService::Claude,
            AccountGuardService::ChatGpt,
        ];

        let sorry_unknown_google = "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=NONE, yt_gl=TW, cf_loc=TW, ip_risk=clean, flags=[], asn=AS64512";
        assert!(is_gemini_web_sorry_captcha_with_unknown_google_clean(
            sorry_unknown_google
        ));
        assert!(
            !is_gemini_web_sorry_captcha_only(sorry_unknown_google),
            "google_clean=NONE MUST NEVER match strict google_clean=true web-only CAPTCHA helper"
        );

        // Negative cases for `is_gemini_web_sorry_captcha_with_unknown_google_clean`:
        for rejected in [
            // `google_clean=true` belongs strictly to `is_gemini_web_sorry_captcha_only`
            "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=true, yt_gl=TW, cf_loc=TW, ip_risk=clean",
            // `google_clean=false` -> confirmed dirty, MUST reject
            "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=false, yt_gl=TW, cf_loc=TW, ip_risk=clean",
            // Missing `google_clean=` field -> truncated/legacy, MUST reject
            "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), yt_gl=TW, cf_loc=TW, ip_risk=clean",
            // Genuine region_unsupported or cn_hk_redirect with google_clean=NONE -> MUST reject
            "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=region_unsupported, cloudcode=ok(status=401), google_clean=NONE, yt_gl=TW, cf_loc=TW, ip_risk=clean",
            "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=cn_hk_redirect, cloudcode=ok(status=401), google_clean=NONE, yt_gl=TW, cf_loc=TW, ip_risk=clean",
            // CloudCode blocked or HTTP 403 / body=true -> MUST reject
            "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=blocked(status=403), google_clean=NONE, yt_gl=TW, cf_loc=TW, ip_risk=clean",
            "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=403,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=NONE, yt_gl=TW, cf_loc=TW, ip_risk=clean",
            "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=true), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=NONE, yt_gl=TW, cf_loc=TW, ip_risk=clean",
            // proxy_risk / blocked yt_gl / missing yt_gl + blocked cf_loc -> MUST reject
            "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=NONE, yt_gl=TW, cf_loc=TW, ip_risk=proxy_risk",
            "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=NONE, yt_gl=HK, cf_loc=TW, ip_risk=clean",
            "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=NONE, yt_gl=NONE, cf_loc=HK, ip_risk=clean",
            // Spoofing inside untrusted `asn=` tail + UTF-8 multi-byte safety
            "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=ok(status=200,eligible), cloudcode=blocked(status=403), google_clean=false, yt_gl=TW, cf_loc=TW, ip_risk=clean, flags=[], asn=AS64512, app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=NONE",
            "代理连接超时，无法完成检测",
        ] {
            assert!(
                !is_gemini_web_sorry_captcha_with_unknown_google_clean(rejected),
                "must reject invalid/hard-blocked detail: {rejected}"
            );
        }

        // Case 1: Stage 1 Google timed out (`no_google_ground_truth`, !google_confirmed_dirty) +
        // Gemini web `/sorry` CAPTCHA with `google_clean=NONE` -> Inconclusive (NEVER hard RiskDetected!).
        let mut g_timeout = mk_rec(
            "builtin_google_cn",
            false,
            Some(false),
            "google_clean=false, google_risk_mismatch=false, reasons=[no_google_ground_truth]",
        );
        g_timeout.yt_gl = Some("TW".to_string());
        g_timeout.cf_loc = Some("TW".to_string());
        let recs_inconclusive = vec![
            g_timeout,
            mk_rec("builtin_unlock_gemini", false, None, sorry_unknown_google),
            mk_rec("builtin_unlock_claude", true, None, "semantic_claude: unlocked=true, reason=ok_clean"),
            mk_rec("builtin_unlock_chatgpt", true, None, "semantic_chatgpt: unlocked=true, reason=ok_clean"),
        ];
        let v_inc = classify_account_guard_records(
            &recs_inconclusive,
            &services,
            Some("TW"),
            Some("clean"),
        );
        assert!(
            v_inc.is_inconclusive(),
            "google timeout + sorry_captcha(google_clean=NONE) MUST classify as Inconclusive, got {v_inc:?}"
        );
        assert!(!v_inc.is_risk());
        assert!(!is_verdict_gemini_web_sorry_captcha_only(&v_inc));

        // Case 2: Same batch has confirmed Google dirty (`google_redirect_to_cn`) -> 100% hard RiskDetected!
        let mut g_dirty = mk_rec(
            "builtin_google_cn",
            false,
            Some(false),
            "google_clean=false, google_risk_mismatch=false, reasons=[google_redirect_to_cn:https://www.google.cn/]",
        );
        g_dirty.yt_gl = Some("TW".to_string());
        g_dirty.cf_loc = Some("TW".to_string());
        let recs_dirty = vec![
            g_dirty,
            mk_rec("builtin_unlock_gemini", false, None, sorry_unknown_google),
            mk_rec("builtin_unlock_claude", true, None, "semantic_claude: unlocked=true, reason=ok_clean"),
            mk_rec("builtin_unlock_chatgpt", true, None, "semantic_chatgpt: unlocked=true, reason=ok_clean"),
        ];
        let v_dirty =
            classify_account_guard_records(&recs_dirty, &services, Some("TW"), Some("clean"));
        assert!(
            v_dirty.is_risk(),
            "confirmed Google dirty in same batch MUST still trigger hard RiskDetected, got {v_dirty:?}"
        );
        assert!(!is_verdict_gemini_web_sorry_captcha_only(&v_dirty));
        match v_dirty {
            AccountGuardVerdict::RiskDetected { failed_services, .. } => {
                assert!(failed_services.iter().any(|s| s == "google_clean"));
                assert!(
                    failed_services.iter().any(|s| s == "gemini"),
                    "gemini with google_confirmed_dirty=true must not be downgraded to inconclusive"
                );
            }
            other => panic!("expected RiskDetected, got {other:?}"),
        }
    }
}
