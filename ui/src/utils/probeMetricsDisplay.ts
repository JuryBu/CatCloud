import type { NodeHealthHint, ProbeSnapshot } from "../api/tauri";
import type { UiLanguage } from "../i18n";
import type { ResolvedNodeLatency } from "./latencyDisplay";

function parseTimestampMs(raw: string | number | null | undefined): number | null {
  if (typeof raw === "number") {
    return Number.isFinite(raw) && raw > 0 ? raw : null;
  }
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const ms = Date.parse(trimmed);
  return Number.isFinite(ms) && ms > 0 ? ms : null;
}

/**
 * Resolve the latency-relevant timestamp strictly aligned with the latency source chosen by
 * `resolveNodeDisplayLatency`:
 * - `untested` returns `null` (never shows "Untested · 2m ago" from unrelated upload/unlock probes);
 * - `source === "health"` reads `healthHint.probed_at_ms`;
 * - `source === "probe"` reads `snap.per_probe_tested_at.builtin_latency` (or `snap.tested_at`).
 */
export function resolveLatencyTestedAtMs(
  snap?: ProbeSnapshot | null,
  healthHint?: NodeHealthHint | null,
  resolved?: ResolvedNodeLatency | null
): number | null {
  const snapLatTs =
    parseTimestampMs(snap?.per_probe_tested_at?.builtin_latency) ??
    parseTimestampMs(snap?.tested_at);
  const hintTs = parseTimestampMs(healthHint?.probed_at_ms);

  if (resolved) {
    if (resolved.state === "untested" || resolved.source === "none") {
      return null;
    }
    if (resolved.source === "health") {
      return hintTs;
    }
    return snapLatTs;
  }

  if (hintTs !== null && (snapLatTs === null || hintTs > snapLatTs)) {
    return hintTs;
  }
  return snapLatTs;
}

/**
 * Format a compact jitter label (e.g. `±4.2ms` or `±12ms`), returning null when jitter is absent
 * or non-positive.
 */
export function formatJitterLabel(jitterMs: number | null | undefined): string | null {
  if (typeof jitterMs !== "number" || !Number.isFinite(jitterMs) || jitterMs <= 0) {
    return null;
  }
  const value =
    jitterMs >= 10 ? String(Math.round(jitterMs)) : String(Number(jitterMs.toFixed(1)));
  return `±${value}ms`;
}

/**
 * Format a concise relative timestamp for node cards and overview rows across all 4 UI languages.
 */
export function formatRelativeTestedAt(
  isoOrMs: string | number | null | undefined,
  lang: UiLanguage = "zh-CN",
  nowMs: number = Date.now()
): string | null {
  const ts = parseTimestampMs(isoOrMs);
  if (ts === null) return null;

  const diffSec = Math.max(0, Math.floor((nowMs - ts) / 1000));
  if (diffSec < 45) {
    switch (lang) {
      case "en":
        return "just now";
      case "ja":
        return "たった今";
      case "ru":
        return "только что";
      default:
        return "刚刚";
    }
  }
  if (diffSec < 3600) {
    const mins = Math.max(1, Math.floor(diffSec / 60));
    switch (lang) {
      case "en":
        return `${mins}m ago`;
      case "ja":
        return `${mins}分前`;
      case "ru":
        return `${mins} мин назад`;
      default:
        return `${mins}分前`;
    }
  }
  if (diffSec < 86400) {
    const hours = Math.floor(diffSec / 3600);
    switch (lang) {
      case "en":
        return `${hours}h ago`;
      case "ja":
        return `${hours}時間前`;
      case "ru":
        return `${hours} ч назад`;
      default:
        return `${hours}小时前`;
    }
  }
  const days = Math.floor(diffSec / 86400);
  switch (lang) {
    case "en":
      return `${days}d ago`;
    case "ja":
      return `${days}日前`;
    case "ru":
      return `${days} дн. назад`;
    default:
      return `${days}天前`;
  }
}

/**
 * Format a local exact timestamp (`MM-DD HH:mm:ss`) suitable for hover tooltips.
 */
export function formatExactTestedAt(
  isoOrMs: string | number | null | undefined
): string | null {
  const ts = parseTimestampMs(isoOrMs);
  if (ts === null) return null;
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return null;
  const pad2 = (n: number) => String(n).padStart(2, "0");
  return `${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}

export type ProbeFailureCategory =
  | "cn_blocked"
  | "tls_timeout"
  | "timeout"
  | "tls_handshake"
  | "conn_reset"
  | "conn_refused"
  | "dns_error"
  | "auth_error"
  | "core_unavailable"
  | "unreachable";

function classifyFailureCategory(raw: string): ProbeFailureCategory {
  const s = raw.toLowerCase();
  if (
    s.includes("cn_blocked") ||
    s.includes("china blocked") ||
    s.includes("mainland blocked") ||
    s.includes("direct_blocked") ||
    s.includes("need_chain") ||
    s.includes("geo_blocked") ||
    s.includes("禁大陆") ||
    s.includes("建议配前置") ||
    s.includes("大陆阻断") ||
    s.includes("直连受阻") ||
    s.includes("403 forbidden") ||
    s.includes("http 403")
  ) {
    return "cn_blocked";
  }
  const hasTlsMarker =
    s.includes("tls") ||
    s.includes("handshake") ||
    s.includes("ssl") ||
    s.includes("握手");
  const hasTimeoutMarker =
    s.includes("timed out") ||
    s.includes("timeout") ||
    s.includes("deadline") ||
    s.includes("超时");
  if (hasTlsMarker && hasTimeoutMarker) {
    return "tls_timeout";
  }
  if (hasTimeoutMarker) {
    return "timeout";
  }
  if (
    hasTlsMarker ||
    s.includes("certificate") ||
    s.includes("x509")
  ) {
    return "tls_handshake";
  }
  if (
    s.includes("connection reset") ||
    s.includes("econnreset") ||
    s.includes("broken pipe") ||
    s.includes("unexpected eof") ||
    s.includes("eof") ||
    s.includes("10054") ||
    s.includes("closed before") ||
    s.includes("重置") ||
    s.includes("中断")
  ) {
    return "conn_reset";
  }
  if (
    s.includes("connection refused") ||
    s.includes("econnrefused") ||
    s.includes("10061") ||
    s.includes("拒绝")
  ) {
    return "conn_refused";
  }
  if (
    s.includes("dns") ||
    s.includes("no such host") ||
    s.includes("failed to lookup") ||
    s.includes("name or service not known") ||
    s.includes("解析")
  ) {
    return "dns_error";
  }
  if (
    s.includes("auth") ||
    s.includes("unauthorized") ||
    s.includes("407") ||
    s.includes("password") ||
    s.includes("cipher") ||
    s.includes("鉴权")
  ) {
    return "auth_error";
  }
  if (
    s.includes("mihomo") ||
    s.includes("binary") ||
    s.includes("核心") ||
    s.includes("core_available") ||
    s.includes("未就绪")
  ) {
    return "core_unavailable";
  }
  return "unreachable";
}

const FAILURE_LABELS: Record<ProbeFailureCategory, Record<UiLanguage, string>> = {
  cn_blocked: {
    "zh-CN": "疑似禁大陆直连 / 建议配前置",
    en: "Likely CN-blocked · try relay",
    ja: "中国本土直連不可・中継推奨",
    ru: "Блок CN · нужен релей",
  },
  tls_timeout: {
    "zh-CN": "TLS 握手超时",
    en: "TLS handshake timeout",
    ja: "TLS ハンドシェイクタイムアウト",
    ru: "Таймаут TLS-рукопожатия",
  },
  timeout: {
    "zh-CN": "连接超时",
    en: "Connection timed out",
    ja: "接続タイムアウト",
    ru: "Превышено время ожидания",
  },
  tls_handshake: {
    "zh-CN": "TLS 握手失败",
    en: "TLS handshake failed",
    ja: "TLS ハンドシェイク失敗",
    ru: "Ошибка TLS-рукопожатия",
  },
  conn_reset: {
    "zh-CN": "连接重置",
    en: "Connection reset",
    ja: "接続がリセットされました",
    ru: "Соединение сброшено",
  },
  conn_refused: {
    "zh-CN": "节点拒绝连接",
    en: "Connection refused",
    ja: "接続が拒否されました",
    ru: "Подключение отклонено",
  },
  dns_error: {
    "zh-CN": "节点域名解析失败",
    en: "DNS resolution failed",
    ja: "DNS 名前解決に失敗",
    ru: "Ошибка DNS-разрешения",
  },
  auth_error: {
    "zh-CN": "节点鉴权或协议异常",
    en: "Auth or protocol error",
    ja: "認証またはプロトコル異常",
    ru: "Ошибка авторизации или протокола",
  },
  core_unavailable: {
    "zh-CN": "测速核心暂未就绪",
    en: "Probe core unavailable",
    ja: "測定コアが未準備です",
    ru: "Ядро проверки недоступно",
  },
  unreachable: {
    "zh-CN": "节点暂不可达",
    en: "Node unreachable",
    ja: "ノードに到達できません",
    ru: "Узел недоступен",
  },
};

const FAILURE_COMPACT_LABELS: Record<ProbeFailureCategory, Record<UiLanguage, string>> = {
  cn_blocked: {
    "zh-CN": "禁大陆/配前置",
    en: "CN blocked",
    ja: "直連不可",
    ru: "Блок CN",
  },
  tls_timeout: {
    "zh-CN": "TLS 握手超时",
    en: "TLS timeout",
    ja: "TLS 超時",
    ru: "Таймаут TLS",
  },
  timeout: {
    "zh-CN": "连接超时",
    en: "Timed out",
    ja: "タイムアウト",
    ru: "Таймаут",
  },
  tls_handshake: {
    "zh-CN": "TLS 握手失败",
    en: "TLS failed",
    ja: "TLS 失敗",
    ru: "Сбой TLS",
  },
  conn_reset: {
    "zh-CN": "连接重置",
    en: "Conn reset",
    ja: "接続リセット",
    ru: "Сброс",
  },
  conn_refused: {
    "zh-CN": "拒绝连接",
    en: "Refused",
    ja: "接続拒否",
    ru: "Отказ",
  },
  dns_error: {
    "zh-CN": "DNS 失败",
    en: "DNS failed",
    ja: "DNS 失敗",
    ru: "Сбой DNS",
  },
  auth_error: {
    "zh-CN": "鉴权异常",
    en: "Auth error",
    ja: "認証異常",
    ru: "Ошибка авт.",
  },
  core_unavailable: {
    "zh-CN": "核心未就绪",
    en: "Core N/A",
    ja: "コア未準備",
    ru: "Ядро н/д",
  },
  unreachable: {
    "zh-CN": "节点不可达",
    en: "Unreachable",
    ja: "到達不可",
    ru: "Недоступен",
  },
};

/**
 * Classify a sanitized failure category across all error candidates, preferring the first
 * specific (non-fallback) match so an old benign detail string (e.g. "HTTP 204") never shadows
 * a real timeout/DNS reason in a later candidate.
 */
export function classifyProbeFailureReason(
  snap?: ProbeSnapshot | null,
  rawError?: string | null,
  healthHint?: NodeHealthHint | null
): ProbeFailureCategory {
  const candidates = [
    rawError,
    snap?.per_probe_detail?.builtin_latency,
    healthHint?.reason,
  ];
  for (const item of candidates) {
    if (typeof item === "string" && item.trim().length > 0) {
      const cat = classifyFailureCategory(item);
      if (cat !== "unreachable") {
        return cat;
      }
    }
  }
  return "unreachable";
}

export function formatProbeFailureCategory(
  category: ProbeFailureCategory,
  lang: UiLanguage = "zh-CN"
): string {
  return FAILURE_LABELS[category][lang] ?? FAILURE_LABELS[category]["zh-CN"];
}

export function formatProbeFailureCompact(
  category: ProbeFailureCategory,
  lang: UiLanguage = "zh-CN"
): string {
  return FAILURE_COMPACT_LABELS[category][lang] ?? FAILURE_COMPACT_LABELS[category]["zh-CN"];
}

export const DEFAULT_ACCOUNT_GUARD_SERVICES = [
  "google_clean",
  "gemini",
  "claude",
  "chatgpt",
] as const;

const ACCOUNT_GUARD_SERVICE_PROBE_IDS: Record<string, string> = {
  google_clean: "builtin_google_cn",
  gemini: "builtin_unlock_gemini",
  claude: "builtin_unlock_claude",
  chatgpt: "builtin_unlock_chatgpt",
  windsurf: "builtin_unlock_windsurf",
};

/**
 * Resolve the oldest (`min`) verified L1 timestamp across every required account-protection
 * service in `snap.per_probe_tested_at`. Returns `null` if any required service has never been
 * probed, strictly ignoring top-level `snap.tested_at` (which L0 latency checks overwrite).
 */
export function resolveL1AccountGuardTestedAtMs(
  snap?: ProbeSnapshot | null,
  services: readonly string[] = DEFAULT_ACCOUNT_GUARD_SERVICES
): number | null {
  const map = snap?.per_probe_tested_at;
  if (!map || services.length === 0) return null;
  let oldest: number | null = null;
  for (const rawSvc of services) {
    const key = rawSvc.trim().toLowerCase();
    const probeId = ACCOUNT_GUARD_SERVICE_PROBE_IDS[key] ?? key;
    const ts = parseTimestampMs(map[probeId]);
    if (ts === null) return null;
    if (oldest === null || ts < oldest) {
      oldest = ts;
    }
  }
  return oldest;
}

/**
 * Resolve the oldest (`min`) timestamp among ALL L1 account-protection probes that actually
 * exist in `snap.per_probe_tested_at` (ignoring top-level `snap.tested_at` which L0 latency
 * refreshes overwrite). Unlike `resolveL1AccountGuardTestedAtMs`, a missing sibling service
 * (e.g. a legacy snapshot that probed Google + Gemini 2 days ago without Claude) will NEVER
 * return `null` and hide the "stale record" UI badge.
 */
export function resolveDisplayedL1OldestTestedAtMs(
  snap?: ProbeSnapshot | null,
  services: readonly string[] = DEFAULT_ACCOUNT_GUARD_SERVICES
): number | null {
  const map = snap?.per_probe_tested_at;
  if (!map) return null;
  const candidateProbeIds = new Set<string>();
  for (const rawSvc of services) {
    const key = rawSvc.trim().toLowerCase();
    candidateProbeIds.add(ACCOUNT_GUARD_SERVICE_PROBE_IDS[key] ?? key);
  }
  for (const defaultId of Object.values(ACCOUNT_GUARD_SERVICE_PROBE_IDS)) {
    candidateProbeIds.add(defaultId);
  }
  let oldest: number | null = null;
  for (const probeId of candidateProbeIds) {
    const ts = parseTimestampMs(map[probeId]);
    if (ts !== null && (oldest === null || ts < oldest)) {
      oldest = ts;
    }
  }
  return oldest;
}

/**
 * Return `true` when `tsMs` is present and older than `thresholdHours` hours relative to `nowMs`.
 */
export function isProbeSnapshotStale(
  tsMs: number | null | undefined,
  nowMs: number = Date.now(),
  thresholdHours = 6
): boolean {
  if (typeof tsMs !== "number" || !Number.isFinite(tsMs) || tsMs <= 0) {
    return false;
  }
  const thresholdMs = Math.max(1, thresholdHours) * 3600 * 1000;
  return nowMs - tsMs >= thresholdMs;
}

/**
 * Summarize a sanitized, human-readable failure reason from probe details, error strings, or
 * runtime health hints.
 */
export function summarizeProbeFailureReason(
  snap?: ProbeSnapshot | null,
  rawError?: string | null,
  healthHint?: NodeHealthHint | null,
  lang: UiLanguage = "zh-CN"
): string {
  return formatProbeFailureCategory(
    classifyProbeFailureReason(snap, rawError, healthHint),
    lang
  );
}

/**
 * Compact failure label optimized for narrow table latency cells (~80px).
 */
export function summarizeProbeFailureCompact(
  snap?: ProbeSnapshot | null,
  rawError?: string | null,
  healthHint?: NodeHealthHint | null,
  lang: UiLanguage = "zh-CN"
): string {
  return formatProbeFailureCompact(
    classifyProbeFailureReason(snap, rawError, healthHint),
    lang
  );
}
