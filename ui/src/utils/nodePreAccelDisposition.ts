export type NodePreAccelTone = "green" | "accent" | "amber" | "red" | "muted";

export type NodePreAccelDispositionKind =
  | "disabled"
  | "active_relayed"
  | "skipped_443_native"
  | "skipped_udp_only"
  | "skipped_override"
  | "skipped_ineligible";

export interface NodePreAccelDisposition {
  kind: NodePreAccelDispositionKind;
  tone: NodePreAccelTone;
  badgeText: string;
  shortTag: string;
  detailText: string;
}

const UDP_ONLY_PROTOCOLS = new Set(["hysteria2", "hy2", "hysteria", "tuic", "wireguard"]);

export function isUdpOnlyProtocol(protocol?: string | null): boolean {
  return UDP_ONLY_PROTOCOLS.has((protocol ?? "").trim().toLowerCase());
}

/**
 * Resolve whether a specific proxy node actually routes through the domestic `:443` relay
 * (`dialer-proxy`), mirroring `ProxyNode::should_apply_preaccel` in `catcloud-core`.
 */
export function resolveNodePreAccelDisposition(
  node:
    | {
        protocol?: string | null;
        port?: number | null;
        is_443_native?: boolean | null;
        preaccel_eligible?: boolean | null;
        preaccel_override?: boolean | null;
      }
    | null
    | undefined,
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
    };
  }
  if (node.preaccel_override === true) {
    return {
      kind: "active_relayed",
      tone: "green",
      badgeText: "已走国内 443 提速",
      shortTag: "443提速",
      detailText: "当前节点已强制走国内 443 中转专线加速。",
    };
  }
  if (node.preaccel_override === false) {
    return {
      kind: "skipped_override",
      tone: "muted",
      badgeText: "单节点已关闭提速",
      shortTag: "已关提速",
      detailText: "当前节点已手动设置为不走国内 443 提速。",
    };
  }
  if (node.preaccel_eligible === false) {
    return {
      kind: "skipped_ineligible",
      tone: "muted",
      badgeText: "直连（无需提速）",
      shortTag: "直连",
      detailText: "当前节点未标记为可走国内提速。",
    };
  }
  if (isUdpOnlyProtocol(node.protocol)) {
    const portSuffix = typeof node.port === "number" && node.port > 0 ? `:${node.port}` : "";
    return {
      kind: "skipped_udp_only",
      tone: "amber",
      badgeText: "纯 UDP 未走提速",
      shortTag: node.is_443_native ? "直连UDP443" : "裸连UDP",
      detailText: node.is_443_native
        ? `当前节点为纯 UDP 协议（${node.protocol ?? "UDP"}${portSuffix}），默认跳过国内提速直接直连。`
        : `当前节点为非 443 纯 UDP 协议（${node.protocol ?? "UDP"}${portSuffix}），已跳过国内 443 提速直接裸连；校园网/限速网络下持续上传易被压限，建议改用同组 TCP/AnyTLS 节点走国内提速。`,
    };
  }
  if (skip443Native && node.is_443_native) {
    return {
      kind: "skipped_443_native",
      tone: "amber",
      badgeText: "原生 443 直连（未走中转）",
      shortTag: "直连443",
      detailText:
        "当前节点端口为 443，已按「已是高速通道的线路自动跳过」设置直接直连海外。若晚高峰直连海外拥堵掉速，请点击前往「国内提速」关闭该跳过开关，让 443 节点也走国内中转提速。",
    };
  }
  return {
    kind: "active_relayed",
    tone: "green",
    badgeText: "已走国内 443 提速",
    shortTag: "443提速",
    detailText: "当前节点已通过国内 443 中转专线加速，有效绕过非 443 限速与国际出口拥堵。",
  };
}
