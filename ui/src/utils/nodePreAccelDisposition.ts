import type { PreAccelOverrideMode } from "../api/types";

export type NodePreAccelTone = "green" | "accent" | "amber" | "red" | "muted";

export type NodePreAccelDispositionKind =
  | "disabled"
  | "active_relayed"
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
}

export interface NodePreAccelInput {
  protocol?: string | null;
  port?: number | null;
  is_443_native?: boolean | null;
  entry_is_cn?: boolean | null;
  entry_direct_verified?: boolean | null;
  preaccel_eligible?: boolean | null;
  preaccel_override?: boolean | null;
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
 * Resolve whether a specific proxy node actually routes through the domestic `:443` relay
 * (`dialer-proxy`), mirroring `ProxyNode::should_apply_preaccel` in `catcloud-core`.
 *
 * Smart `:443` policy:
 * - Only `:443` nodes verified as China Mainland entry IPs (`entry_is_cn === true`) are
 *   automatically skipped under `skip443Native` (avoiding domestic-on-domestic double hopping).
 * - Overseas direct `:443` nodes (`entry_is_cn === false` or unclassified) automatically receive
 *   domestic `:443` pre-acceleration.
 */
export function resolveNodePreAccelDisposition(
  node: NodePreAccelInput | null | undefined,
  preaccelEnabled: boolean,
  skip443Native: boolean,
  hasEnabledRelay: boolean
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
  if (node.preaccel_override === true) {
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
 * - Smart-skipped domestic entry (`:443` `entry_is_cn === true` or non-443 `entry_direct_verified === true`) -> `"force_on"`.
 * - Smart-accelerated node -> `"force_off"`.
 */
export function getNextPreAccelOverrideCycle(
  node: NodePreAccelInput,
  skip443Native: boolean
): { nextMode: PreAccelOverrideMode; toastLabel: string } | null {
  if (node.preaccel_override === true || node.preaccel_override === false) {
    return { nextMode: "inherit", toastLabel: "已恢复智能默认提速策略" };
  }
  if (node.preaccel_eligible === false || isUdpOnlyProtocol(node.protocol)) {
    return null;
  }
  if (
    (skip443Native && node.is_443_native && (node.entry_is_cn === true || node.entry_direct_verified === true)) ||
    (!node.is_443_native && node.entry_direct_verified === true)
  ) {
    return { nextMode: "force_on", toastLabel: "已设为强制走国内提速" };
  }
  return { nextMode: "force_off", toastLabel: "已单节点关闭国内提速" };
}
