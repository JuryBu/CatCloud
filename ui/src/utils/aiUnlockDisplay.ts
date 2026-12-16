import type { ExitIpInfo, ProbeSnapshot } from "../api/tauri";

export type AiSiteId = "gemini" | "chatgpt" | "claude" | "windsurf";
export type AiBadgeTone = "green" | "amber" | "red" | "muted";
export type AiUnlockState =
  | "clean"
  | "datacenter"
  | "flaky"
  | "stale"
  | "proxy_risk"
  | "blocked"
  | "legacy_retest"
  | "untested";
export type WindsurfUnlockState = AiUnlockState;

/**
 * L1 Google cleanliness & AI unlock snapshots older than 24 hours are downgraded to muted stale
 * badges so a recent L0 latency click never presents a days-old cached green badge as freshly clean.
 */
export const L1_UNLOCK_STALE_MS = 24 * 60 * 60 * 1000;
export const L1_FUTURE_CLOCK_SKEW_MS = 5 * 60 * 1000;

export function formatStaleAgeCompact(ageMs: number): string {
  const safeMs = Math.max(0, ageMs);
  const hours = Math.floor(safeMs / (60 * 60 * 1000));
  if (hours >= 48) {
    return `${Math.floor(hours / 24)} 天前`;
  }
  return `${Math.max(24, hours)} 小时前`;
}

/**
 * Resolve how stale specific L1 probes are strictly from `snap.per_probe_tested_at` (never fooled
 * by top-level `snap.tested_at` which L0 latency checks overwrite).
 * - Returns `null` when fresh (< 24h and within clock-skew tolerance) or when the snapshot predates
 *   `per_probe_tested_at` instrumentation (missing or empty map).
 * - Treats invalid timestamps, significant future timestamps (> 5m ahead of `nowMs`), non-finite
 *   `nowMs`, or a populated map missing all target L1 keys (e.g. only fresh L0 `builtin_latency`
 *   exists) as stale so unverified/untrustworthy timestamps are never promoted as freshly clean.
 */
export function resolveL1ProbeStaleAgeMs(
  snap: ProbeSnapshot | undefined,
  probeIds: readonly string[],
  nowMs: number = Date.now()
): number | null {
  if (!Number.isFinite(nowMs)) return L1_UNLOCK_STALE_MS;
  if (probeIds.length === 0) return null;
  const map = snap?.per_probe_tested_at;
  if (!map) return null;
  const allKeys = Object.keys(map);
  if (allKeys.length === 0) return null;
  let oldestTsMs: number | null = null;
  for (const pid of probeIds) {
    if (!Object.prototype.hasOwnProperty.call(map, pid)) {
      return L1_UNLOCK_STALE_MS;
    }
    const raw = map[pid];
    if (typeof raw !== "string" || !raw.trim()) return L1_UNLOCK_STALE_MS;
    const parsed = Date.parse(raw.trim());
    if (!Number.isFinite(parsed)) return L1_UNLOCK_STALE_MS;
    if (parsed - nowMs > L1_FUTURE_CLOCK_SKEW_MS) return L1_UNLOCK_STALE_MS;
    if (oldestTsMs === null || parsed < oldestTsMs) {
      oldestTsMs = parsed;
    }
  }
  if (oldestTsMs === null) return L1_UNLOCK_STALE_MS;
  const ageMs = nowMs - oldestTsMs;
  return ageMs >= L1_UNLOCK_STALE_MS ? ageMs : null;
}

export interface WindsurfUnlockDisplay {
  state: WindsurfUnlockState;
  tone: AiBadgeTone;
  label: string;
  shortLabel: string;
  dotLabel: string;
  measured: boolean;
  unlocked: boolean;
  isClean: boolean;
  isRisk: boolean;
  isLegacyRetest: boolean;
  stale?: boolean;
  staleAgeMs?: number | null;
  tooltip: string;
}

export interface AiSiteBadgeDisplay {
  id: AiSiteId;
  name: string;
  label: string;
  shortLabel: string;
  dotLabel: string;
  tone: AiBadgeTone;
  state: AiUnlockState;
  measured: boolean;
  unlocked: boolean;
  stale?: boolean;
  staleAgeMs?: number | null;
  tooltip: string;
  windsurfState?: WindsurfUnlockState;
}

export interface IpPurityBadgeDisplay {
  level: "clean" | "datacenter" | "proxy_risk" | "unknown";
  tone: AiBadgeTone;
  label: string;
  shortLabel: string;
  tooltip: string;
  asn: string | null;
  flags: string | null;
}

function normalizeRiskLevel(raw: string | null | undefined): string | null {
  const trimmed = raw?.trim().toLowerCase();
  return trimmed ? trimmed : null;
}

function formatRiskFlagsHuman(flags: string | null | undefined): string {
  const raw = flags?.trim();
  if (!raw) return "";
  const map: Record<string, string> = {
    proxy: "代理IP",
    vpn: "VPN",
    tor: "Tor出口",
    datacenter: "机房/IDC",
    hosting: "托管机房",
    mobile: "移动网络",
  };
  return raw
    .split(",")
    .map((part) => {
      const p = part.trim();
      if (!p) return "";
      const lower = p.toLowerCase();
      if (lower.startsWith("risk=")) {
        return `风险分 ${p.slice(5)}`;
      }
      return map[lower] ?? p;
    })
    .filter(Boolean)
    .join(" / ");
}

export function isProxyRiskSnapshot(
  snap: Pick<ProbeSnapshot, "ip_risk_level"> | Pick<ExitIpInfo, "ip_risk_level"> | undefined | null
): boolean {
  return normalizeRiskLevel(snap?.ip_risk_level) === "proxy_risk";
}

export function resolveWindsurfUnlockDisplay(
  snap: ProbeSnapshot | undefined,
  nowMs: number = Date.now()
): WindsurfUnlockDisplay {
  const detailRaw = snap?.per_probe_detail?.builtin_unlock_windsurf?.trim() ?? "";
  const hasSemanticMarker = detailRaw.toLowerCase().includes("semantic_windsurf");
  const riskLevel = normalizeRiskLevel(snap?.ip_risk_level);
  const asn = snap?.ip_asn?.trim() || null;
  const flagsText = formatRiskFlagsHuman(snap?.ip_risk_flags);
  const unlockedRaw =
    snap?.unlocked_sites?.windsurf ?? snap?.per_probe_ok?.builtin_unlock_windsurf;

  const extraMetaParts: string[] = [];
  if (asn) extraMetaParts.push(`自治域：${asn}`);
  if (flagsText) extraMetaParts.push(`风险标记：${flagsText}`);
  if (detailRaw) extraMetaParts.push(`探测详情：${detailRaw}`);
  const extraSuffix = extraMetaParts.length > 0 ? `\n${extraMetaParts.join("\n")}` : "";

  if (riskLevel === "proxy_risk") {
    return {
      state: "proxy_risk",
      tone: "red",
      label: "WSF·风控",
      shortLabel: "WSF·风控",
      dotLabel: "WSF!",
      measured: true,
      unlocked: false,
      isClean: false,
      isRisk: true,
      isLegacyRetest: false,
      tooltip: `Windsurf / Devin 高危代理风控：出口被识别为代理/高风险 IP，推理易触发 error 13 或封禁，已拦截不亮绿灯。${extraSuffix}`,
    };
  }

  if (unlockedRaw === undefined) {
    return {
      state: "untested",
      tone: "muted",
      label: "Windsurf",
      shortLabel: "WSF",
      dotLabel: "WSF",
      measured: false,
      unlocked: false,
      isClean: false,
      isRisk: false,
      isLegacyRetest: false,
      tooltip: "Windsurf / Devin：尚未测速，请运行「测延迟 + 送中/AI」核验推理网关与出口 IP 纯净度。",
    };
  }

  if (unlockedRaw === false) {
    return {
      state: "blocked",
      tone: "red",
      label: "WSF·受限",
      shortLabel: "WSF·受限",
      dotLabel: "WSF×",
      measured: true,
      unlocked: false,
      isClean: false,
      isRisk: false,
      isLegacyRetest: false,
      tooltip: `Windsurf / Devin 实测受限：推理网关或地区未通过检测。${extraSuffix}`,
    };
  }

  // unlockedRaw === true
  const isLegacyHomepageRecord =
    !hasSemanticMarker &&
    !riskLevel &&
    snap?.ip_clean == null &&
    (detailRaw.length === 0 || detailRaw.startsWith("site=windsurf,"));
  if (isLegacyHomepageRecord) {
    return {
      state: "legacy_retest",
      tone: "muted",
      label: "WSF·需重测",
      shortLabel: "WSF·重测",
      dotLabel: "WSF?",
      measured: true,
      unlocked: false,
      isClean: false,
      isRisk: false,
      isLegacyRetest: true,
      tooltip: `Windsurf（旧版历史记录）：旧版仅检测了官网可达，请重新测速以核验 AI 推理纯净度与出口 IP 风险。${extraSuffix}`,
    };
  }

  const wsfStaleAgeMs = resolveL1ProbeStaleAgeMs(snap, ["builtin_unlock_windsurf"], nowMs);
  if (wsfStaleAgeMs !== null) {
    const ageLabel = formatStaleAgeCompact(wsfStaleAgeMs);
    return {
      state: "stale",
      tone: "muted",
      label: "WSF·旧",
      shortLabel: "WSF·旧",
      dotLabel: "WSF·旧",
      measured: true,
      unlocked: false,
      isClean: false,
      isRisk: false,
      isLegacyRetest: false,
      stale: true,
      staleAgeMs: wsfStaleAgeMs,
      tooltip: `Windsurf / Devin 旧结果（测于 ${ageLabel}，已超 24 小时）：仅测延迟不会刷新解锁状态，请运行「测延迟 + 送中/AI」复核。${extraSuffix}`,
    };
  }

  if (riskLevel === "clean" || (riskLevel === null && snap?.ip_clean === true)) {
    return {
      state: "clean",
      tone: "green",
      label: "Windsurf",
      shortLabel: "WSF",
      dotLabel: "WSF",
      measured: true,
      unlocked: true,
      isClean: true,
      isRisk: false,
      isLegacyRetest: false,
      tooltip: `Windsurf / Devin 纯净解锁：推理网关可达且出口为纯净住宅/ISP 网络。${extraSuffix}`,
    };
  }

  if (riskLevel === "datacenter" || snap?.ip_clean === false) {
    return {
      state: "datacenter",
      tone: "amber",
      label: "WSF·机房",
      shortLabel: "WSF·机房",
      dotLabel: "WSF",
      measured: true,
      unlocked: true,
      isClean: false,
      isRisk: false,
      isLegacyRetest: false,
      tooltip: `Windsurf / Devin 可用（机房提醒）：推理网关可达，但出口属于机房/托管 IP，高峰或高频调用可能受风控，建议优先选纯净住宅节点。${extraSuffix}`,
    };
  }

  return {
    state: "datacenter",
    tone: "amber",
    label: "WSF·待核",
    shortLabel: "WSF·待核",
    dotLabel: "WSF",
    measured: true,
    unlocked: true,
    isClean: false,
    isRisk: false,
    isLegacyRetest: false,
    tooltip: `Windsurf / Devin 推理网关可达（IP 纯净度情报暂不可用，建议复测确认出口风险）。${extraSuffix}`,
  };
}

function buildMetaSuffix(
  snap: ProbeSnapshot | undefined,
  detail: string | undefined,
  extraLines: string[] = []
): string {
  const parts: string[] = [];
  const asn = snap?.ip_asn?.trim();
  const flagsText = formatRiskFlagsHuman(snap?.ip_risk_flags);
  if (asn) parts.push(`自治域：${asn}`);
  if (flagsText) parts.push(`风险标记：${flagsText}`);
  for (const line of extraLines) {
    if (line.trim()) parts.push(line.trim());
  }
  const trimmedDetail = detail?.trim();
  if (trimmedDetail) parts.push(`探测详情：${trimmedDetail}`);
  return parts.length > 0 ? `\n${parts.join("\n")}` : "";
}

function resolveStandardAiBadge(params: {
  id: "gemini" | "chatgpt" | "claude";
  name: string;
  appLabel: string;
  shortPrefix: string;
  dotPrefix: string;
  val: boolean | undefined;
  detail: string | undefined;
  snap: ProbeSnapshot | undefined;
  extraLines?: string[];
  forceBlockedReason?: string | null;
  flakyReason?: string | null;
  staleAgeMs?: number | null;
  datacenterRiskHint: string;
  proxyRiskHint: string;
}): AiSiteBadgeDisplay {
  const {
    id,
    name,
    appLabel,
    shortPrefix,
    dotPrefix,
    val,
    detail,
    snap,
    extraLines = [],
    forceBlockedReason = null,
    flakyReason = null,
    staleAgeMs = null,
    datacenterRiskHint,
    proxyRiskHint,
  } = params;
  const riskLevel = normalizeRiskLevel(snap?.ip_risk_level);
  const metaSuffix = buildMetaSuffix(snap, detail, extraLines);
  const measured = val !== undefined || Boolean(forceBlockedReason);

  if (forceBlockedReason) {
    return {
      id,
      name,
      label: `${shortPrefix}·受限`,
      shortLabel: `${shortPrefix}·受限`,
      dotLabel: `${dotPrefix}×`,
      tone: "red",
      state: "blocked",
      measured: true,
      unlocked: false,
      tooltip: `${appLabel} 实测受限：${forceBlockedReason}${metaSuffix}`,
    };
  }

  if (measured && riskLevel === "proxy_risk") {
    return {
      id,
      name,
      label: `${shortPrefix}·风控`,
      shortLabel: `${shortPrefix}·风控`,
      dotLabel: `${dotPrefix}!`,
      tone: "red",
      state: "proxy_risk",
      measured: true,
      unlocked: false,
      tooltip: `${appLabel} 高危代理风控：${proxyRiskHint}${metaSuffix}`,
    };
  }

  if (val === undefined) {
    return {
      id,
      name,
      label: name,
      shortLabel: shortPrefix,
      dotLabel: dotPrefix,
      tone: "muted",
      state: "untested",
      measured: false,
      unlocked: false,
      tooltip: `${appLabel}：尚未测速，请运行「测延迟 + 送中/AI」核验真实软件连通与出口纯净度。`,
    };
  }

  if (val === false) {
    return {
      id,
      name,
      label: `${shortPrefix}·受限`,
      shortLabel: `${shortPrefix}·受限`,
      dotLabel: `${dotPrefix}×`,
      tone: "red",
      state: "blocked",
      measured: true,
      unlocked: false,
      tooltip: `${appLabel} 实测受限：对应官方接口或地区校验未通过。${metaSuffix}`,
    };
  }

  if (flakyReason) {
    return {
      id,
      name,
      label: `${shortPrefix}·偶送中`,
      shortLabel: `${shortPrefix}·偶送中`,
      dotLabel: `${dotPrefix}!`,
      tone: "amber",
      state: "flaky",
      measured: true,
      unlocked: false,
      tooltip: `${appLabel} 风险提示：${flakyReason}${metaSuffix}`,
    };
  }

  if (staleAgeMs !== null) {
    const ageLabel = formatStaleAgeCompact(staleAgeMs);
    return {
      id,
      name,
      label: `${shortPrefix}·旧`,
      shortLabel: `${shortPrefix}·旧`,
      dotLabel: `${dotPrefix}·旧`,
      tone: "muted",
      state: "stale",
      measured: true,
      unlocked: false,
      stale: true,
      staleAgeMs,
      tooltip: `${appLabel} 旧结果（测于 ${ageLabel}，已超 24 小时）：仅测延迟不会刷新 AI 解锁与防送中状态，请运行「测延迟 + 送中/AI」复核后再加入主力组。${metaSuffix}`,
    };
  }

  if (riskLevel === "datacenter" || snap?.ip_clean === false) {
    return {
      id,
      name,
      label: `${shortPrefix}·机房`,
      shortLabel: `${shortPrefix}·机房`,
      dotLabel: dotPrefix,
      tone: "amber",
      state: "datacenter",
      measured: true,
      unlocked: true,
      tooltip: `${appLabel} 可用（机房提醒）：${datacenterRiskHint}${metaSuffix}`,
    };
  }

  return {
    id,
    name,
    label: name,
    shortLabel: shortPrefix,
    dotLabel: dotPrefix,
    tone: "green",
    state: "clean",
    measured: true,
    unlocked: true,
    tooltip: `${appLabel} 纯净可用：核心接口、地区资格与出口 IP 均通过核验。${metaSuffix}`,
  };
}

export function getNodeAiBadgeDisplays(
  snap: ProbeSnapshot | undefined,
  nowMs: number = Date.now()
): AiSiteBadgeDisplay[] {
  const sites = snap?.unlocked_sites ?? {};
  const details = snap?.per_probe_detail ?? {};

  const geminiVal =
    sites.gemini ??
    sites.gemini_aistudio ??
    sites.google_ai ??
    snap?.per_probe_ok?.builtin_unlock_gemini;
  const chatgptVal = sites.chatgpt ?? snap?.per_probe_ok?.builtin_unlock_chatgpt;
  const claudeVal = sites.claude ?? snap?.per_probe_ok?.builtin_unlock_claude;

  const geminiExtras: string[] = [];
  if (snap?.cf_loc || snap?.yt_gl) {
    geminiExtras.push(
      `地区参考：CF=${snap.cf_loc ?? "--"} · YT=${snap.yt_gl ?? "--"}`
    );
  }
  const wsf = resolveWindsurfUnlockDisplay(snap, nowMs);

  const geminiForceBlocked =
    snap?.google_clean === false
      ? "当前节点谷歌送中或处于受限地区，无法正常使用 Gemini / 反重力（Antigravity）。"
      : null;

  const recentGoogleDirtyCount =
    typeof snap?.recent_google_dirty_count === "number" &&
    Number.isFinite(snap.recent_google_dirty_count) &&
    snap.recent_google_dirty_count > 0
      ? Math.floor(snap.recent_google_dirty_count)
      : 0;
  const geminiFlakyReason =
    !geminiForceBlocked && recentGoogleDirtyCount > 0
      ? `近 24 小时已检出 ${recentGoogleDirtyCount} 次谷歌送中，动态出口池随时可能触发 Gemini / 反重力 API LOCATION (HTTP 400) 地区拦截，已压制绿灯并建议勿加入主力多选组。`
      : null;

  const geminiProbeIds: string[] = [];
  if (geminiVal === true) geminiProbeIds.push("builtin_unlock_gemini");
  if (snap?.google_clean === true) geminiProbeIds.push("builtin_google_cn");
  const geminiStaleAgeMs = resolveL1ProbeStaleAgeMs(snap, geminiProbeIds, nowMs);
  const chatgptStaleAgeMs = resolveL1ProbeStaleAgeMs(snap, ["builtin_unlock_chatgpt"], nowMs);
  const claudeStaleAgeMs = resolveL1ProbeStaleAgeMs(snap, ["builtin_unlock_claude"], nowMs);

  return [
    resolveStandardAiBadge({
      id: "gemini",
      name: "Gemini",
      appLabel: "Gemini / 反重力 (Antigravity)",
      shortPrefix: "Gemini",
      dotPrefix: "G",
      val: geminiVal,
      detail: details.builtin_unlock_gemini ?? details.builtin_google_cn,
      snap,
      extraLines: geminiExtras,
      forceBlockedReason: geminiForceBlocked,
      flakyReason: geminiFlakyReason,
      staleAgeMs: geminiStaleAgeMs,
      datacenterRiskHint:
        "Gemini 与反重力接口可达，但出口为数据中心/机房段，高峰期可能触发验证码或地区漂移，优先选纯净住宅节点。",
      proxyRiskHint:
        "出口被三源情报识别为高危代理/滥用 IP，使用 Gemini / 反重力易遇风控拦截，已拦截不亮绿灯。",
    }),
    resolveStandardAiBadge({
      id: "chatgpt",
      name: "ChatGPT",
      appLabel: "ChatGPT / Codex",
      shortPrefix: "GPT",
      dotPrefix: "GPT",
      val: chatgptVal,
      detail: details.builtin_unlock_chatgpt,
      snap,
      staleAgeMs: chatgptStaleAgeMs,
      datacenterRiskHint:
        "OpenAI 与 Codex 接口可达，但出口为机房段，高频调用可能触发降级或人机验证，建议优先选纯净住宅节点。",
      proxyRiskHint:
        "出口被识别为高危代理/滥用 IP，使用 ChatGPT / Codex 极易触发风控拦截，已拦截不亮绿灯。",
    }),
    resolveStandardAiBadge({
      id: "claude",
      name: "Claude",
      appLabel: "Claude / Claude Code",
      shortPrefix: "Claude",
      dotPrefix: "C",
      val: claudeVal,
      detail: details.builtin_unlock_claude,
      snap,
      staleAgeMs: claudeStaleAgeMs,
      datacenterRiskHint:
        "Anthropic Messages/Models 接口可达，但出口属于机房/托管 IP，Claude Code 高频使用存在风控封号风险，建议优先纯净家宽节点。",
      proxyRiskHint:
        "出口被三源风控库标记为代理/高危滥用 IP，登录或使用 Claude Code 极易触发风控封号，已拦截不亮绿灯。",
    }),
    {
      id: "windsurf",
      name: "Windsurf",
      label: wsf.label,
      shortLabel: wsf.shortLabel,
      dotLabel: wsf.dotLabel,
      tone: wsf.tone,
      state: wsf.state,
      measured: wsf.measured,
      unlocked: wsf.unlocked,
      stale: wsf.stale,
      staleAgeMs: wsf.staleAgeMs,
      tooltip: wsf.tooltip,
      windsurfState: wsf.state,
    },
  ];
}

export function hasVerifiedAiUnlock(
  snap: ProbeSnapshot | undefined,
  nowMs: number = Date.now()
): boolean {
  if (!snap) return false;
  return getNodeAiBadgeDisplays(snap, nowMs).some((b) => b.unlocked);
}

export function countVerifiedAiUnlocks(
  snap: ProbeSnapshot | undefined,
  nowMs: number = Date.now()
): number {
  if (!snap) return 0;
  return getNodeAiBadgeDisplays(snap, nowMs).filter((b) => b.unlocked).length;
}

export function getGooglePurityState(
  snap: ProbeSnapshot | undefined,
  nowMs: number = Date.now()
): {
  state: "clean" | "stale_clean" | "flaky" | "cn" | "unknown";
  recentDirtyCount: number;
  staleAgeMs: number | null;
} {
  if (!snap) return { state: "unknown", recentDirtyCount: 0, staleAgeMs: null };
  const recentDirtyCount =
    typeof snap.recent_google_dirty_count === "number" &&
    Number.isFinite(snap.recent_google_dirty_count) &&
    snap.recent_google_dirty_count > 0
      ? Math.floor(snap.recent_google_dirty_count)
      : 0;
  if (snap.google_clean === false) {
    return { state: "cn", recentDirtyCount, staleAgeMs: null };
  }
  if (recentDirtyCount > 0) {
    return { state: "flaky", recentDirtyCount, staleAgeMs: null };
  }
  if (snap.google_clean === true) {
    const staleAgeMs = resolveL1ProbeStaleAgeMs(snap, ["builtin_google_cn"], nowMs);
    if (staleAgeMs !== null) {
      return { state: "stale_clean", recentDirtyCount: 0, staleAgeMs };
    }
    return { state: "clean", recentDirtyCount: 0, staleAgeMs: null };
  }
  return { state: "unknown", recentDirtyCount: 0, staleAgeMs: null };
}

export function formatGoogleRegionTooltip(
  snap: ProbeSnapshot | undefined,
  nodeRegionCode?: string,
  nowMs: number = Date.now()
): string {
  if (!snap) return "谷歌地区：尚未测速";
  const purity = getGooglePurityState(snap, nowMs);
  const status =
    purity.state === "flaky"
      ? snap.google_clean === true
        ? `谷歌偶发送中（当前暂通，近 24 小时已检出 ${purity.recentDirtyCount} 次送中）`
        : `谷歌偶发送中（本轮未复核，近 24 小时已检出 ${purity.recentDirtyCount} 次送中）`
      : purity.state === "stale_clean"
        ? `谷歌地区旧结果（测于 ${formatStaleAgeCompact(purity.staleAgeMs ?? L1_UNLOCK_STALE_MS)}，已超 24 小时过期；仅测延迟不会刷新防送中状态，请运行「测延迟 + 送中/AI」复核）`
        : purity.state === "clean"
          ? "谷歌地区正常（未送中）"
          : purity.state === "cn"
            ? "谷歌送中 / 地区受限"
            : "谷歌地区：尚未测速";
  const lines = [status];
  if (purity.recentDirtyCount > 0) {
    const lastAt = snap.last_google_dirty_at?.trim();
    lines.push(
      lastAt
        ? `近 24 小时送中案底：${purity.recentDirtyCount} 次（最近：${lastAt}），自动选优已将其排在 0 送中节点之后`
        : `近 24 小时送中案底：${purity.recentDirtyCount} 次，自动选优已将其排在 0 送中节点之后`
    );
  }
  if (snap.cf_loc || snap.yt_gl) {
    lines.push(`实测地区：Cloudflare=${snap.cf_loc ?? "--"} · YouTube=${snap.yt_gl ?? "--"}`);
  }
  if (
    snap.google_risk_mismatch ||
    (snap.yt_gl && nodeRegionCode && nodeRegionCode !== "UNK" && snap.yt_gl.toUpperCase() !== nodeRegionCode.toUpperCase())
  ) {
    lines.push("提示：不同站点识别出的出口地区存在偏差，仅供参考");
  }
  const googleDetail = snap.per_probe_detail?.builtin_google_cn?.trim();
  if (googleDetail) {
    lines.push(`探测详情：${googleDetail}`);
  }
  if (snap.ip_asn?.trim()) {
    lines.push(`出口自治域：${snap.ip_asn.trim()}`);
  }
  return lines.join("\n");
}

export function formatIpPurityBadge(
  info:
    | Pick<ProbeSnapshot, "ip_clean" | "ip_risk_level" | "ip_asn" | "ip_risk_flags">
    | Pick<ExitIpInfo, "ip_clean" | "ip_risk_level" | "ip_asn" | "ip_risk_flags">
    | undefined
    | null
): IpPurityBadgeDisplay | null {
  if (!info) return null;
  const riskLevel = normalizeRiskLevel(info.ip_risk_level);
  const asn = info.ip_asn?.trim() || null;
  const flags = info.ip_risk_flags?.trim() || null;
  const flagsHuman = formatRiskFlagsHuman(flags);

  const metaParts: string[] = [];
  if (asn) metaParts.push(`自治域：${asn}`);
  if (flagsHuman) metaParts.push(`标签：${flagsHuman}`);
  const metaSuffix = metaParts.length > 0 ? `\n${metaParts.join(" · ")}` : "";

  if (riskLevel === "proxy_risk") {
    return {
      level: "proxy_risk",
      tone: "red",
      label: "高危代理风控",
      shortLabel: "代理风控",
      tooltip: `当前出口 IP 被风险库标记为代理/高风险，Windsurf / Devin 等 AI 编程服务易报错。${metaSuffix}`,
      asn,
      flags: flagsHuman || flags,
    };
  }
  if (riskLevel === "clean" || (riskLevel === null && info.ip_clean === true)) {
    return {
      level: "clean",
      tone: "green",
      label: "纯净住宅/ISP",
      shortLabel: "纯净IP",
      tooltip: `当前出口 IP 纯净度良好，未被标记为公共代理或数据中心机房。${metaSuffix}`,
      asn,
      flags: flagsHuman || flags,
    };
  }
  if (riskLevel === "datacenter" || (riskLevel === null && info.ip_clean === false)) {
    return {
      level: "datacenter",
      tone: "amber",
      label: "机房托管 IP",
      shortLabel: "机房IP",
      tooltip: `当前出口 IP 属于数据中心/机房段，常规可用但高频 AI 调用可能遇风控。${metaSuffix}`,
      asn,
      flags: flagsHuman || flags,
    };
  }
  if (riskLevel === "unknown") {
    return {
      level: "unknown",
      tone: "muted",
      label: "纯净度未知",
      shortLabel: "待核IP",
      tooltip: `IP 风险情报暂不可用，可稍后重测核验。${metaSuffix}`,
      asn,
      flags: flagsHuman || flags,
    };
  }
  return null;
}

export function getAiBadgeToneClass(
  tone: AiBadgeTone,
  variant: "solid" | "soft" | "legacy" = "soft"
): string {
  if (variant === "legacy") {
    return "border border-dashed border-[var(--line-strong)] bg-[var(--bg-elevated)] text-[var(--muted)]";
  }
  switch (tone) {
    case "green":
      return variant === "solid"
        ? "bg-[var(--green)] text-[var(--accent-ink)]"
        : "bg-[var(--green-soft)] text-[var(--green)]";
    case "amber":
      return variant === "solid"
        ? "bg-[var(--amber)] text-[var(--accent-ink)]"
        : "bg-[var(--amber-soft)] text-[var(--amber)]";
    case "red":
      return variant === "solid"
        ? "bg-[var(--red)] text-[var(--accent-ink)]"
        : "bg-[var(--red-soft)] text-[var(--red)]";
    default:
      return "bg-[var(--bg-elevated)] text-[var(--muted)]";
  }
}
