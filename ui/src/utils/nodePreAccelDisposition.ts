import type { ChainDialerTarget, PreAccelOverrideMode, PreAccelRelay } from "../api/types";

export type NodePreAccelTone = "green" | "accent" | "amber" | "red" | "muted";

export type PreAccelAffinityRelayRef = Pick<
  PreAccelRelay,
  "id" | "name" | "enabled" | "priority"
> & {
  supports_ipv6?: boolean;
  last_probe_ms?: number | null;
  last_mbps?: number | null;
  last_up_mbps?: number | null;
  last_down_mbps?: number | null;
  last_direct_up_mbps?: number | null;
  last_direct_down_mbps?: number | null;
};

export type NodePreAccelDispositionKind =
  | "disabled"
  | "active_relayed"
  | "skipped_chained"
  | "skipped_443_native"
  | "skipped_domestic_entry"
  | "skipped_udp_only"
  | "skipped_override"
  | "skipped_ineligible";

export interface NodePreAccelDisposition {
  kind: NodePreAccelDispositionKind;
  tone: NodePreAccelTone;
  badgeText: string;
  shortTag: string;
  detailText: string;
  /** Whether this node's protocol & eligibility can benefit from TCP domestic `:443` relay wrapping. */
  canAccelerate: boolean;
  /** Whether the user can click to toggle/override per-node pre-acceleration from the node list. */
  overrideToggleable: boolean;
  /** Primary enabled per-host affinity relay ID when this node routes via a host-specific relay group. */
  affinityRelayId?: string;
  /** Full display name of the primary enabled per-host affinity relay. */
  affinityRelayName?: string;
}

export interface NodePreAccelInput {
  name?: string | null;
  server?: string | null;
  raw_config?: unknown;
  protocol?: string | null;
  port?: number | null;
  is_443_native?: boolean | null;
  entry_is_cn?: boolean | null;
  entry_direct_verified?: boolean | null;
  preaccel_eligible?: boolean | null;
  preaccel_override?: boolean | null;
  affinity_relay_ids?: readonly string[] | null;
  chain_dialer?: ChainDialerTarget | null;
}

function segmentGraphemes(text: string): string[] {
  const Seg = (Intl as unknown as {
    Segmenter?: new (
      locale?: string,
      opts?: { granularity: "grapheme" }
    ) => { segment(input: string): Iterable<{ segment: string }> };
  }).Segmenter;
  if (typeof Seg === "function") {
    try {
      const seg = new Seg(undefined, { granularity: "grapheme" });
      return Array.from(seg.segment(text), (item) => item.segment);
    } catch {
      // Fallback below when runtime lacks Intl.Segmenter support.
    }
  }
  return Array.from(text);
}

function graphemeDisplayWidth(grapheme: string): number {
  const cp = grapheme.codePointAt(0) ?? 0;
  // ASCII printable & narrow Latin count as 1; CJK, fullwidth, emoji/flags count as 2.
  if (cp >= 0x20 && cp <= 0x7e && grapheme.length === 1) {
    return 1;
  }
  return 2;
}

/**
 * Compact a long proxy node name with grapheme-safe, display-width-aware middle ellipsis so
 * distinguishing suffixes (such as `| 2x [A]`, `家宽₉`, `家宽₁₀`) remain visible without splitting
 * flag emojis or triggering secondary CSS right-truncation.
 */
export function formatCompactNodeName(name: string, maxUnits = 28): string {
  const trimmed = name.trim();
  const graphemes = segmentGraphemes(trimmed);
  const widths = graphemes.map(graphemeDisplayWidth);
  const totalWidth = widths.reduce((sum, w) => sum + w, 0);
  if (totalWidth <= maxUnits || maxUnits < 12) {
    return trimmed;
  }
  // Reserve width for the distinguishing tail suffix (~8-10 display units, e.g. "| 2x [A]" or "家宽₁₀")
  const targetTailUnits = Math.min(11, Math.max(8, Math.floor((maxUnits - 2) * 0.42)));
  let tailUnits = 0;
  let tailStart = graphemes.length;
  while (tailStart > 0 && tailUnits + widths[tailStart - 1] <= targetTailUnits) {
    tailStart -= 1;
    tailUnits += widths[tailStart];
  }
  // Guarantee at least 1 grapheme in the tail
  if (tailStart === graphemes.length && graphemes.length > 0) {
    tailStart = graphemes.length - 1;
    tailUnits = widths[tailStart];
  }
  const targetHeadUnits = Math.max(4, maxUnits - 1 - tailUnits);
  let headUnits = 0;
  let headEnd = 0;
  while (headEnd < tailStart && headUnits + widths[headEnd] <= targetHeadUnits) {
    headUnits += widths[headEnd];
    headEnd += 1;
  }
  if (headEnd >= tailStart) {
    return trimmed;
  }
  const head = graphemes.slice(0, headEnd).join("").trimEnd();
  const tail = graphemes.slice(tailStart).join("").trimStart();
  return `${head}…${tail}`;
}

const UDP_ONLY_PROTOCOLS = new Set(["hysteria2", "hy2", "hysteria", "tuic", "wireguard"]);

export function isUdpOnlyProtocol(protocol?: string | null): boolean {
  return UDP_ONLY_PROTOCOLS.has((protocol ?? "").trim().toLowerCase());
}

/**
 * Compact a relay name for narrow inline badges (`专线·短名`) while keeping full relay name in `title`.
 */
export function formatCompactRelayShortName(name: string, maxUnits = 8): string {
  const trimmed = name.trim();
  if (!trimmed) return "";
  const graphemes = segmentGraphemes(trimmed);
  const widths = graphemes.map(graphemeDisplayWidth);
  const totalWidth = widths.reduce((sum, w) => sum + w, 0);
  if (totalWidth <= maxUnits) {
    return trimmed;
  }
  let used = 0;
  let end = 0;
  while (end < graphemes.length && used + widths[end] <= Math.max(2, maxUnits - 1)) {
    used += widths[end];
    end += 1;
  }
  const prefix = graphemes.slice(0, Math.max(1, end)).join("").trimEnd();
  return `${prefix}…`;
}

const RELAY_E2E_MIN_MBPS = 3.0;
const RELAY_DIRECT_MIN_UP_MBPS = 3.0;
const RELAY_DIRECT_MIN_DOWN_MBPS = 2.0;
const RELAY_HIGH_LATENCY_DEGRADED_MS = 100.0;
const RELAY_HEALTHY_LATENCY_REF_MS = 60.0;

const EXCLUSIVE_V6_NAME_MARKERS: readonly string[] = [
  "ipv6-only",
  "ipv6 only",
  "ipv6_only",
  "ipv6only",
  "v6-only",
  "v6 only",
  "v6_only",
  "v6only",
  "纯ipv6",
  "纯 ipv6",
  "纯v6",
  "纯 v6",
  "仅ipv6",
  "仅 ipv6",
  "仅v6",
  "仅 v6",
  "only-ipv6",
  "only ipv6",
  "only-v6",
  "only v6",
];

function isIpv4Quad(part: string): boolean {
  const octets = part.split(".");
  if (octets.length !== 4) return false;
  for (const o of octets) {
    if (!/^\d{1,3}$/.test(o)) return false;
    const n = Number(o);
    if (!Number.isInteger(n) || n < 0 || n > 255) return false;
  }
  return true;
}

function isIpv6AddressLiteral(raw: string): boolean {
  const s = raw.trim().replace(/^\[/, "").replace(/\]$/, "");
  if (!s || !s.includes(":")) return false;
  // Exclude single-colon `host:port` patterns; every valid IPv6 literal contains at least 2 colons.
  const colonMatches = s.match(/:/g);
  if (!colonMatches || colonMatches.length < 2) return false;
  if (s.includes(":::")) return false;
  const doubleParts = s.split("::");
  if (doubleParts.length > 2) return false;

  const parseGroups = (segment: string, allowTrailingIpv4: boolean): number | null => {
    if (!segment) return 0;
    const parts = segment.split(":");
    let count = 0;
    for (let i = 0; i < parts.length; i += 1) {
      const p = parts[i];
      if (allowTrailingIpv4 && i === parts.length - 1 && p.includes(".")) {
        if (!isIpv4Quad(p)) return null;
        count += 2;
      } else if (/^[0-9a-fA-F]{1,4}$/.test(p)) {
        count += 1;
      } else {
        return null;
      }
    }
    return count;
  };

  if (doubleParts.length === 1) {
    const groups = parseGroups(doubleParts[0], true);
    return groups === 8;
  }
  const left = parseGroups(doubleParts[0], false);
  const right = parseGroups(doubleParts[1], true);
  if (left === null || right === null) return false;
  return left + right < 8;
}

/**
 * Conservatively classify whether `node` is an IPv6-only business proxy, mirroring
 * `catcloud_core::models::is_ipv6_only_node` (avoiding false positives on dual-stack names
 * such as `HK-01-IPv6`).
 */
export function isIpv6OnlyNode(node: NodePreAccelInput): boolean {
  const rawCfg =
    node.raw_config && typeof node.raw_config === "object" && !Array.isArray(node.raw_config)
      ? (node.raw_config as Record<string, unknown>)
      : null;
  const serverFromNode = typeof node.server === "string" ? node.server.trim() : "";
  const serverFromCfg = typeof rawCfg?.server === "string" ? rawCfg.server.trim() : "";
  const rawServer = serverFromNode || serverFromCfg;
  const cleanServer = rawServer
    .replace(/^\[/, "")
    .replace(/\]$/, "")
    .replace(/\.+$/, "");

  if (cleanServer && isIpv6AddressLiteral(cleanServer)) {
    return true;
  }

  const rawIpVersion = typeof rawCfg?.["ip-version"] === "string" ? rawCfg["ip-version"].trim().toLowerCase() : "";
  if (rawIpVersion === "ipv6" || rawIpVersion === "ipv6-only") {
    return true;
  }

  const serverLower = cleanServer.toLowerCase();
  if (
    serverLower &&
    !serverLower.includes("dual") &&
    !serverLower.includes("v4") &&
    (serverLower.startsWith("ipv6.") ||
      serverLower.startsWith("v6.") ||
      serverLower.includes(".ipv6.") ||
      serverLower.includes(".v6.") ||
      serverLower.includes("-ipv6.") ||
      serverLower.includes("-v6."))
  ) {
    return true;
  }

  const nameLower = (node.name ?? "").trim().toLowerCase();
  return nameLower.length > 0 && EXCLUSIVE_V6_NAME_MARKERS.some((marker) => nameLower.includes(marker));
}

function validPositiveMetric(val: number | null | undefined): number | null {
  return typeof val === "number" && Number.isFinite(val) && val > 0 ? val : null;
}

function validMeasuredThroughput(val: number | null | undefined): number | null {
  return typeof val === "number" && Number.isFinite(val) && val >= 0 ? val : null;
}

function isRelayThroughputDegraded(relay: PreAccelAffinityRelayRef): boolean {
  const e2eUp =
    validMeasuredThroughput(relay.last_up_mbps) ?? validMeasuredThroughput(relay.last_mbps);
  const e2eDown = validMeasuredThroughput(relay.last_down_mbps);
  if (e2eUp !== null || e2eDown !== null) {
    return (
      (e2eUp !== null && e2eUp < RELAY_E2E_MIN_MBPS) ||
      (e2eDown !== null && e2eDown < RELAY_E2E_MIN_MBPS)
    );
  }
  const directUp = validMeasuredThroughput(relay.last_direct_up_mbps);
  const directDown = validMeasuredThroughput(relay.last_direct_down_mbps);
  return (
    (directUp !== null && directUp < RELAY_DIRECT_MIN_UP_MBPS) ||
    (directDown !== null && directDown < RELAY_DIRECT_MIN_DOWN_MBPS)
  );
}

function isRelayHighLatencyDegraded(
  relay: PreAccelAffinityRelayRef,
  relays: readonly PreAccelAffinityRelayRef[]
): boolean {
  const rttMs = validPositiveMetric(relay.last_probe_ms);
  if (rttMs === null || rttMs < RELAY_HIGH_LATENCY_DEGRADED_MS) {
    return false;
  }
  return relays.some((other) => {
    if (!other.enabled || other.id === relay.id || isRelayThroughputDegraded(other)) {
      return false;
    }
    const otherRtt = validPositiveMetric(other.last_probe_ms);
    return otherRtt !== null && otherRtt < RELAY_HEALTHY_LATENCY_REF_MS;
  });
}

function isRelayDegradedInPool(
  relay: PreAccelAffinityRelayRef,
  relays: readonly PreAccelAffinityRelayRef[]
): boolean {
  return isRelayThroughputDegraded(relay) || isRelayHighLatencyDegraded(relay, relays);
}

function resolvePrimaryEffectiveAffinityRelay(
  node: NodePreAccelInput,
  enabledRelays?: readonly PreAccelAffinityRelayRef[]
): PreAccelAffinityRelayRef | null {
  if (!enabledRelays || enabledRelays.length === 0) return null;
  const rawIds = node.affinity_relay_ids;
  if (!rawIds || rawIds.length === 0) return null;
  const allowed = new Set<string>();
  for (const id of rawIds) {
    const trimmed = id.trim();
    if (trimmed) allowed.add(trimmed);
  }
  if (allowed.size === 0) return null;

  const requireIpv6 = isIpv6OnlyNode(node) && node.preaccel_override !== true;
  const healthy: PreAccelAffinityRelayRef[] = [];
  const degraded: PreAccelAffinityRelayRef[] = [];

  for (const r of enabledRelays) {
    if (!r.enabled || !allowed.has(r.id)) continue;
    if (requireIpv6 && r.supports_ipv6 !== true) continue;
    if (isRelayDegradedInPool(r, enabledRelays)) {
      degraded.push(r);
    } else {
      healthy.push(r);
    }
  }

  const byPriority = (a: PreAccelAffinityRelayRef, b: PreAccelAffinityRelayRef) =>
    a.priority - b.priority || a.id.localeCompare(b.id);
  healthy.sort(byPriority);
  degraded.sort(byPriority);
  return healthy[0] ?? degraded[0] ?? null;
}

/**
 * Resolve whether a specific proxy node actually routes through the domestic `:443` relay
 * (`dialer-proxy`), mirroring `catcloud_core::preaccel::resolve_node_preaccel_target`.
 *
 * Smart `:443` & per-host affinity policy:
 * - Only `:443` nodes verified as China Mainland entry IPs (`entry_is_cn === true` without
 *   probe-verified direct fallback) are skipped under `skip443Native`.
 * - When `enabledRelays` is supplied and the node's `affinity_relay_ids` intersects with enabled
 *   relays, per-host affinity overrides bare `entry_direct_verified` direct fallback so the UI
 *   truthfully reflects the active per-host domestic relay.
 * - Overseas direct `:443` nodes (`entry_is_cn === false` or unclassified) automatically receive
 *   domestic `:443` pre-acceleration.
 */
const PREACCEL_DIALER_TARGETS = new Set([
  "⚡ 国内预加速入口",
  "🔄 预加速自动双活",
  "⚖️ 预加速多云均衡",
]);
const PREACCEL_AFFINITY_PREFIX = "🎯 预加速亲和 · ";

/**
 * Extract a custom legacy `raw_config["dialer-proxy"]` / `dialer_proxy` target name when no
 * structured `chain_dialer` is set, mirroring `catcloud_core::models::extract_legacy_raw_dialer_proxy`.
 */
export function getLegacyRawDialerProxy(
  node: Pick<NodePreAccelInput, "chain_dialer" | "raw_config"> | null | undefined
): string | null {
  if (!node || node.chain_dialer) {
    return null;
  }
  const raw = node.raw_config;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return null;
  }
  const obj = raw as Record<string, unknown>;
  for (const key of ["dialer-proxy", "dialer_proxy"] as const) {
    const val = obj[key];
    if (typeof val !== "string") {
      continue;
    }
    const trimmed = val.trim();
    if (!trimmed) {
      continue;
    }
    if (
      trimmed.toUpperCase() === "DIRECT" ||
      PREACCEL_DIALER_TARGETS.has(trimmed) ||
      trimmed.startsWith(PREACCEL_AFFINITY_PREFIX)
    ) {
      return null;
    }
    return trimmed;
  }
  return null;
}

export function resolveNodePreAccelDisposition(
  node: NodePreAccelInput | null | undefined,
  preaccelEnabled: boolean,
  skip443Native: boolean,
  hasEnabledRelay: boolean,
  enabledRelays?: readonly PreAccelAffinityRelayRef[]
): NodePreAccelDisposition {
  if (!preaccelEnabled || !hasEnabledRelay || !node) {
    return {
      kind: "disabled",
      tone: "muted",
      badgeText: "国内提速未开启",
      shortTag: "",
      detailText: "当前未开启国内 443 提速或尚未启用可用国内中转。",
      canAccelerate: false,
      overrideToggleable: false,
    };
  }
  const legacyDialer = getLegacyRawDialerProxy(node);
  if (node.chain_dialer || legacyDialer) {
    return {
      kind: "skipped_chained",
      tone: "accent",
      badgeText: "前置接力",
      shortTag: "",
      detailText: legacyDialer
        ? `当前落地节点带有配置级前置接力（dialer-proxy: ${legacyDialer}），跳过直接套用国内 443 提速（由前置节点自身按策略走国内提速）。`
        : "当前落地节点已配置前置接力，跳过直接套用国内 443 提速（由前置节点或前置组自身按策略走国内提速）。",
      canAccelerate: false,
      overrideToggleable: false,
    };
  }
  if (node.preaccel_override === true) {
    const forcedAffinityRelay = resolvePrimaryEffectiveAffinityRelay(node, enabledRelays);
    if (forcedAffinityRelay) {
      const fullName = forcedAffinityRelay.name.trim() || forcedAffinityRelay.id;
      const shortName = formatCompactRelayShortName(fullName);
      return {
        kind: "active_relayed",
        tone: "green",
        badgeText: `强提速 · ${fullName}`,
        shortTag: `强提速·${shortName}`,
        detailText: `当前节点已手动设置为强制走国内 443 提速，并按主机亲和路由至国内中转「${fullName}」（点击可恢复智能默认）。`,
        canAccelerate: true,
        overrideToggleable: true,
        affinityRelayId: forcedAffinityRelay.id,
        affinityRelayName: fullName,
      };
    }
    return {
      kind: "active_relayed",
      tone: "green",
      badgeText: "已强制走国内提速",
      shortTag: "强提速",
      detailText: "当前节点已手动设置为强制走国内 443 中转专线加速（点击可恢复智能默认）。",
      canAccelerate: true,
      overrideToggleable: true,
    };
  }
  if (node.preaccel_override === false) {
    return {
      kind: "skipped_override",
      tone: "muted",
      badgeText: "单节点已关闭提速",
      shortTag: "已关提速",
      detailText: "当前节点已手动设置为不走国内 443 提速（点击可恢复智能默认）。",
      canAccelerate: !isUdpOnlyProtocol(node.protocol) && node.preaccel_eligible !== false,
      overrideToggleable: true,
    };
  }
  if (node.preaccel_eligible === false) {
    return {
      kind: "skipped_ineligible",
      tone: "muted",
      badgeText: "直连（无需提速）",
      shortTag: "直连",
      detailText: "当前节点未标记为可走国内提速。",
      canAccelerate: false,
      overrideToggleable: false,
    };
  }
  if (isUdpOnlyProtocol(node.protocol)) {
    const portSuffix = typeof node.port === "number" && node.port > 0 ? `:${node.port}` : "";
    return {
      kind: "skipped_udp_only",
      tone: "amber",
      badgeText: "纯 UDP·不走提速",
      shortTag: "纯UDP·不加速",
      detailText: node.is_443_native
        ? `当前节点为纯 UDP 协议（${node.protocol ?? "UDP"}${portSuffix}），无法通过 TCP 国内中转提速，默认直接直连。`
        : `当前节点为纯 UDP 协议（${node.protocol ?? "UDP"}${portSuffix}），无法通过 TCP 国内中转提速，默认直接裸连；限速或晚高峰网络下建议改用同组 AnyTLS / VLESS / Trojan / SS 节点吃国内提速。`,
      canAccelerate: false,
      overrideToggleable: false,
    };
  }

  const isNativeCn443Skipped =
    skip443Native &&
    node.is_443_native === true &&
    node.entry_is_cn === true &&
    node.entry_direct_verified !== true;
  if (isNativeCn443Skipped) {
    return {
      kind: "skipped_443_native",
      tone: "accent",
      badgeText: "国内 443 专线直连",
      shortTag: "国内443直连",
      detailText:
        "已识别该 443 节点入口为中国大陆 IP（国内中转/IEPL 专线），已智能跳过避免国内套国内；点击可手动强制走国内提速。",
      canAccelerate: true,
      overrideToggleable: true,
    };
  }

  // Per-host relay affinity takes precedence over bare `entry_direct_verified` direct fallback
  // whenever at least one bound affinity relay is currently enabled.
  const effectiveAffinityRelay = resolvePrimaryEffectiveAffinityRelay(node, enabledRelays);
  if (effectiveAffinityRelay) {
    const fullName = effectiveAffinityRelay.name.trim() || effectiveAffinityRelay.id;
    const shortName = formatCompactRelayShortName(fullName);
    return {
      kind: "active_relayed",
      tone: "green",
      badgeText: `专线提速 · ${fullName}`,
      shortTag: `专线·${shortName}`,
      detailText: `已为该节点主机匹配可达国内中转「${fullName}」，自动避开默认中转不可达路径并保持专线提速（点击可单节点关闭提速）。`,
      canAccelerate: true,
      overrideToggleable: true,
      affinityRelayId: effectiveAffinityRelay.id,
      affinityRelayName: fullName,
    };
  }

  if (skip443Native && node.is_443_native && (node.entry_is_cn === true || node.entry_direct_verified === true)) {
    return {
      kind: "skipped_443_native",
      tone: "accent",
      badgeText: "国内 443 专线直连",
      shortTag: "国内443直连",
      detailText:
        "已识别该 443 节点入口为中国大陆 IP（国内中转/IEPL 专线），已智能跳过避免国内套国内；点击可手动强制走国内提速。",
      canAccelerate: true,
      overrideToggleable: true,
    };
  }
  if (!node.is_443_native && node.entry_direct_verified === true) {
    return {
      kind: "skipped_domestic_entry",
      tone: "accent",
      badgeText: "国内优化入口直连",
      shortTag: "国内入口直连",
      detailText:
        "实测该非 443 节点经国内中转失败且直连低延迟畅通，已自动回退直连避免中转套中转超时；点击可手动强制走国内提速。",
      canAccelerate: true,
      overrideToggleable: true,
    };
  }
  if (node.is_443_native && node.entry_is_cn === false) {
    return {
      kind: "active_relayed",
      tone: "green",
      badgeText: "已走国内 443 提速",
      shortTag: "已提速",
      detailText:
        "已识别该 443 节点为海外直连入口，已智能纳入国内 443 中转专线加速，有效缓解晚高峰跨境拥堵（点击可单节点关闭提速）。",
      canAccelerate: true,
      overrideToggleable: true,
    };
  }
  return {
    kind: "active_relayed",
    tone: "green",
    badgeText: "已走国内 443 提速",
    shortTag: "已提速",
    detailText:
      "当前节点已通过国内 443 中转专线加速，有效绕过非 443 限速与国际出口拥堵（点击可单节点关闭提速）。",
    canAccelerate: true,
    overrideToggleable: true,
  };
}

/**
 * Compute the next one-click per-node override mode and human-readable feedback toast.
 *
 * - Manual override (`force_on` / `force_off`) -> restore `"inherit"` (smart default).
 * - Active per-host affinity node -> `"force_off"` (currently accelerated via bound relay).
 * - Smart-skipped domestic entry (`:443` `entry_is_cn === true` or direct fallback without active affinity) -> `"force_on"`.
 * - Smart-accelerated node -> `"force_off"`.
 */
export function getNextPreAccelOverrideCycle(
  node: NodePreAccelInput,
  skip443Native: boolean,
  enabledRelays?: readonly PreAccelAffinityRelayRef[]
): { nextMode: PreAccelOverrideMode; toastLabel: string } | null {
  if (node.chain_dialer || getLegacyRawDialerProxy(node)) {
    return null;
  }
  if (node.preaccel_override === true || node.preaccel_override === false) {
    return { nextMode: "inherit", toastLabel: "已恢复智能默认提速策略" };
  }
  if (node.preaccel_eligible === false || isUdpOnlyProtocol(node.protocol)) {
    return null;
  }
  const isNativeCn443Skipped =
    skip443Native &&
    node.is_443_native === true &&
    node.entry_is_cn === true &&
    node.entry_direct_verified !== true;
  if (isNativeCn443Skipped) {
    return { nextMode: "force_on", toastLabel: "已设为强制走国内提速" };
  }
  if (resolvePrimaryEffectiveAffinityRelay(node, enabledRelays)) {
    return { nextMode: "force_off", toastLabel: "已单节点关闭国内提速" };
  }
  if (
    (skip443Native && node.is_443_native && (node.entry_is_cn === true || node.entry_direct_verified === true)) ||
    (!node.is_443_native && node.entry_direct_verified === true)
  ) {
    return { nextMode: "force_on", toastLabel: "已设为强制走国内提速" };
  }
  return { nextMode: "force_off", toastLabel: "已单节点关闭国内提速" };
}
