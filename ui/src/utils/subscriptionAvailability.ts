import type { ChainDialerTarget, MultiGroup, ProxyNode, SubscriptionRecord } from "../api/types";
import { getLegacyRawDialerProxy } from "./nodePreAccelDisposition.ts";

export type SubscriptionAvailability = "healthy" | "exhausted" | "expired";
export type UnavailableSubscriptionStatus = Exclude<SubscriptionAvailability, "healthy">;

export type SubscriptionAvailabilityInput = Pick<
  SubscriptionRecord,
  "traffic_used_bytes" | "traffic_total_bytes" | "expires_at"
>;

export type ChainDialerNodeRef = Pick<ProxyNode, "id" | "enabled"> & {
  sub_id?: string | null;
  name?: string | null;
  chain_dialer?: ProxyNode["chain_dialer"];
  raw_config?: unknown;
};

export type ChainDialerGroupRef = Pick<MultiGroup, "id" | "member_node_ids"> & {
  name?: string | null;
  state?: string;
};

export type EffectiveSubNodeRef = Pick<ProxyNode, "id" | "sub_id" | "enabled"> & {
  name?: string | null;
  chain_dialer?: ProxyNode["chain_dialer"];
  raw_config?: unknown;
};

export type ChainDialerOwnerRef = Pick<ProxyNode, "id"> & {
  sub_id?: string | null;
  name?: string | null;
  chain_dialer?: ProxyNode["chain_dialer"];
  raw_config?: unknown;
};

export type LegacyGroupIssue = "circuit_open" | "empty" | "no_enabled_members";

export type LegacyDialerResolution =
  | {
      status: "resolved_node";
      rawName: string;
      nodeId: string;
      nodeName: string;
      target: { kind: "node"; node_id: string };
    }
  | {
      status: "resolved_group";
      rawName: string;
      groupId: string;
      groupName: string;
      target: { kind: "group"; group_id: string };
      groupIssue: LegacyGroupIssue | null;
    }
  | {
      status: "ambiguous";
      rawName: string;
      reason: string;
    }
  | {
      status: "disabled";
      rawName: string;
      disabledCount: number;
      reason: string;
    }
  | {
      status: "missing";
      rawName: string;
      reason: string;
    }
  | {
      status: "self_reference";
      rawName: string;
      reason: string;
    };

export interface LegacyDialerDisplayStatus {
  isBroken: boolean;
  /** Concise status tag for modal / topology badges. */
  statusLabel: string;
  /** Compact badge text for narrow table rows. */
  rowBrokenBadge: string;
  /** Compact badge text for multi-group cards. */
  cardBrokenBadge: string;
  /** Detailed human-readable explanation for tooltips and banners. */
  detailText: string;
}

const RESERVED_BUILTIN_DIALER_TARGETS = new Set([
  "REJECT",
  "REJECT-DROP",
  "PASS",
  "COMPATIBLE",
  "GLOBAL",
]);

function canonicalGroupRouteName(group: ChainDialerGroupRef): string {
  const trimmedName = typeof group.name === "string" ? group.name.trim() : "";
  if (trimmedName) return trimmedName;
  return typeof group.id === "string" ? group.id.trim() : "";
}

function inspectGroupDialerIssue(
  group: ChainDialerGroupRef,
  selfId: string,
  nodesById: ReadonlyMap<string, ChainDialerNodeRef>
): LegacyGroupIssue | null {
  if (
    typeof group.state === "string" &&
    group.state.trim().toLowerCase() === "circuit_open"
  ) {
    return "circuit_open";
  }
  if (!Array.isArray(group.member_node_ids) || group.member_node_ids.length === 0) {
    return "empty";
  }
  const hasUsableMember = group.member_node_ids.some((rawMemberId) => {
    const memberId = typeof rawMemberId === "string" ? rawMemberId.trim() : "";
    if (!memberId || memberId === selfId) return false;
    const member = nodesById.get(memberId);
    return Boolean(member && member.enabled);
  });
  return hasUsableMember ? null : "no_enabled_members";
}

/**
 * Return `true` when `node` carries either a structured `chain_dialer` or a custom legacy
 * `raw_config["dialer-proxy"]` / `dialer_proxy` target.
 */
export function hasEffectiveChainDialer(
  node: Pick<ChainDialerOwnerRef, "chain_dialer" | "raw_config"> | null | undefined
): boolean {
  return Boolean(node && (node.chain_dialer || getLegacyRawDialerProxy(node)));
}

/**
 * Resolve a node's legacy `raw_config["dialer-proxy"]` / `dialer_proxy` target name following the
 * exact precedence and fail-closed semantics of backend `ChainResolutionIndex::resolve_legacy_name`:
 * - Returns `null` when structured `node.chain_dialer` is set (structured binding always wins).
 * - Returns `null` when no custom legacy `dialer-proxy` is present (empty, `DIRECT`, or pre-accel).
 * - Rejects self-name references and built-in Mihomo actions (`REJECT`, `GLOBAL`, etc.).
 * - Checks same-subscription nodes first (excluding self):
 *   - 1 enabled same-sub node + 0 matching groups -> `resolved_node`
 *   - 1 enabled same-sub node + >=1 matching groups -> `ambiguous`
 *   - >1 enabled same-sub nodes -> `ambiguous`
 *   - 0 enabled + >=1 disabled same-sub nodes -> `disabled` (never silently jumps cross-sub)
 * - Falls back to global enabled nodes and multi-groups:
 *   - 1 enabled node + 0 groups -> `resolved_node`
 *   - 0 enabled nodes + 1 group -> `resolved_group` (with `groupIssue` reflecting circuit/empty state)
 *   - Any multi-match or node/group collision -> `ambiguous`
 *   - 0 enabled nodes + 0 groups + >=1 disabled nodes -> `disabled`
 *   - Otherwise -> `missing`
 */
export function resolveLegacyDialerTarget(
  node: ChainDialerOwnerRef | null | undefined,
  allNodes: Iterable<ChainDialerNodeRef>,
  groups: Iterable<ChainDialerGroupRef>
): LegacyDialerResolution | null {
  if (!node || node.chain_dialer) {
    return null;
  }
  const rawName = getLegacyRawDialerProxy(node);
  if (!rawName) {
    return null;
  }

  const selfId = typeof node.id === "string" ? node.id.trim() : "";
  const ownerSubId = typeof node.sub_id === "string" ? node.sub_id.trim() : "";
  const ownerName = typeof node.name === "string" ? node.name.trim() : "";

  if (ownerName && ownerName === rawName) {
    return {
      status: "self_reference",
      rawName,
      reason: `配置级前置 dialer-proxy「${rawName}」指向节点自身，形成自循环`,
    };
  }

  if (RESERVED_BUILTIN_DIALER_TARGETS.has(rawName.toUpperCase())) {
    return {
      status: "missing",
      rawName,
      reason: `配置级前置 dialer-proxy「${rawName}」为内置保留策略名，无法解析为可用前置节点或多选组`,
    };
  }

  const nodesById = new Map<string, ChainDialerNodeRef>();
  const matchedNodes: ChainDialerNodeRef[] = [];
  const seenNodeIds = new Set<string>();
  for (const candidate of allNodes) {
    const cid = typeof candidate.id === "string" ? candidate.id.trim() : "";
    if (cid) {
      if (seenNodeIds.has(cid)) continue;
      seenNodeIds.add(cid);
      nodesById.set(cid, candidate);
    }
    if (cid && cid === selfId) continue;
    const cname = typeof candidate.name === "string" ? candidate.name.trim() : "";
    if (cname === rawName) {
      matchedNodes.push(candidate);
    }
  }

  const matchedGroups: ChainDialerGroupRef[] = [];
  const seenGroupIds = new Set<string>();
  for (const grp of groups) {
    const gid = typeof grp.id === "string" ? grp.id.trim() : "";
    if (gid) {
      if (seenGroupIds.has(gid)) continue;
      seenGroupIds.add(gid);
    }
    if (canonicalGroupRouteName(grp) === rawName) {
      matchedGroups.push(grp);
    }
  }

  if (ownerSubId) {
    const sameSubEnabled: ChainDialerNodeRef[] = [];
    let sameSubDisabledCount = 0;
    for (const candidate of matchedNodes) {
      const cSub = typeof candidate.sub_id === "string" ? candidate.sub_id.trim() : "";
      if (cSub === ownerSubId) {
        if (candidate.enabled) {
          sameSubEnabled.push(candidate);
        } else {
          sameSubDisabledCount += 1;
        }
      }
    }

    if (sameSubEnabled.length === 1) {
      if (matchedGroups.length > 0) {
        return {
          status: "ambiguous",
          rawName,
          reason: `前置名称「${rawName}」同时命中同订阅节点与 ${matchedGroups.length} 个多选组，存在重名歧义`,
        };
      }
      const resolved = sameSubEnabled[0];
      return {
        status: "resolved_node",
        rawName,
        nodeId: resolved.id,
        nodeName: (typeof resolved.name === "string" && resolved.name.trim()) || rawName,
        target: { kind: "node", node_id: resolved.id },
      };
    }

    if (sameSubEnabled.length > 1) {
      if (matchedGroups.length === 1) {
        const grp = matchedGroups[0];
        return {
          status: "resolved_group",
          rawName,
          groupId: grp.id,
          groupName: canonicalGroupRouteName(grp),
          target: { kind: "group", group_id: grp.id },
          groupIssue: inspectGroupDialerIssue(grp, selfId, nodesById),
        };
      }
      return {
        status: "ambiguous",
        rawName,
        reason: `同订阅内存在 ${sameSubEnabled.length} 个同名启用前置节点「${rawName}」，存在重名歧义`,
      };
    }

    if (sameSubDisabledCount > 0) {
      return {
        status: "disabled",
        rawName,
        disabledCount: sameSubDisabledCount,
        reason: `同订阅内前置节点「${rawName}」已被停用（已防止跨订阅误切）`,
      };
    }
  }

  const globalEnabledNodes = matchedNodes.filter((n) => n.enabled);
  const globalDisabledCount = matchedNodes.length - globalEnabledNodes.length;

  if (globalEnabledNodes.length === 1 && matchedGroups.length === 0) {
    const resolved = globalEnabledNodes[0];
    return {
      status: "resolved_node",
      rawName,
      nodeId: resolved.id,
      nodeName: (typeof resolved.name === "string" && resolved.name.trim()) || rawName,
      target: { kind: "node", node_id: resolved.id },
    };
  }

  if (
    (globalEnabledNodes.length === 0 || globalEnabledNodes.length >= 2) &&
    matchedGroups.length === 1
  ) {
    const grp = matchedGroups[0];
    return {
      status: "resolved_group",
      rawName,
      groupId: grp.id,
      groupName: canonicalGroupRouteName(grp),
      target: { kind: "group", group_id: grp.id },
      groupIssue: inspectGroupDialerIssue(grp, selfId, nodesById),
    };
  }

  if (globalEnabledNodes.length > 0 && matchedGroups.length > 0) {
    return {
      status: "ambiguous",
      rawName,
      reason: `前置名称「${rawName}」同时命中 ${globalEnabledNodes.length} 个启用节点与 ${matchedGroups.length} 个多选组，存在重名歧义`,
    };
  }

  if (globalEnabledNodes.length > 1) {
    return {
      status: "ambiguous",
      rawName,
      reason: `跨订阅存在 ${globalEnabledNodes.length} 个同名启用前置节点「${rawName}」，存在重名歧义`,
    };
  }

  if (matchedGroups.length > 1) {
    return {
      status: "ambiguous",
      rawName,
      reason: `存在 ${matchedGroups.length} 个同名多选组「${rawName}」，存在重名歧义`,
    };
  }

  if (globalDisabledCount > 0) {
    return {
      status: "disabled",
      rawName,
      disabledCount: globalDisabledCount,
      reason: `前置节点「${rawName}」当前已被停用`,
    };
  }

  return {
    status: "missing",
    rawName,
    reason: `未找到名为「${rawName}」的可用前置节点或多选组`,
  };
}

/**
 * Resolve a node's effective `ChainDialerTarget`: structured `node.chain_dialer` takes precedence,
 * falling back to unambiguous `resolveLegacyDialerTarget`.
 */
export function getEffectiveChainDialerTarget(
  node: ChainDialerOwnerRef | null | undefined,
  nodesById: ReadonlyMap<string, ChainDialerNodeRef>,
  groupsById: ReadonlyMap<string, ChainDialerGroupRef>
): ChainDialerTarget | null {
  if (!node) return null;
  if (node.chain_dialer) return node.chain_dialer;
  const legacy = resolveLegacyDialerTarget(node, nodesById.values(), groupsById.values());
  if (!legacy) return null;
  if (legacy.status === "resolved_node" || legacy.status === "resolved_group") {
    return legacy.target;
  }
  return null;
}

/**
 * Produce user-facing status badges and tooltips for a `LegacyDialerResolution`.
 */
export function describeLegacyDialerStatus(
  resolution: LegacyDialerResolution,
  options?: { isBrokenOverride?: boolean }
): LegacyDialerDisplayStatus {
  switch (resolution.status) {
    case "resolved_node": {
      if (options?.isBrokenOverride) {
        return {
          isBroken: true,
          statusLabel: "前置闭环",
          rowBrokenBadge: "前置闭环 · 修复",
          cardBrokenBadge: "前置闭环 · 请重选（已防直连）",
          detailText: `配置级前置 dialer-proxy「${resolution.rawName}」与前置节点「${resolution.nodeName}」构成两跳闭环，内核与测速已安全阻断（不会回退直连），请重新绑定或清除前置。`,
        };
      }
      return {
        isBroken: false,
        statusLabel: "正常指向节点",
        rowBrokenBadge: "",
        cardBrokenBadge: "",
        detailText: `继承自配置原文 dialer-proxy「${resolution.rawName}」，当前唯一解析至前置节点「${resolution.nodeName}」（点击可转为结构化绑定或清除）。`,
      };
    }
    case "resolved_group": {
      if (resolution.groupIssue === "circuit_open") {
        return {
          isBroken: true,
          statusLabel: "前置组已熔断",
          rowBrokenBadge: "前置熔断 · 修复",
          cardBrokenBadge: "前置组熔断 · 请重选（已防直连）",
          detailText: `配置级前置 dialer-proxy「${resolution.rawName}」指向的多选组「${resolution.groupName}」当前处于熔断状态，内核与测速已安全阻断（不会回退直连），请修复或清除前置。`,
        };
      }
      if (resolution.groupIssue === "empty" || resolution.groupIssue === "no_enabled_members") {
        return {
          isBroken: true,
          statusLabel: "前置组无可用成员",
          rowBrokenBadge: "前置空组 · 修复",
          cardBrokenBadge: "前置组为空 · 请重选（已防直连）",
          detailText: `配置级前置 dialer-proxy「${resolution.rawName}」指向的多选组「${resolution.groupName}」暂无可用启用成员，内核与测速已安全阻断（不会回退直连），请补充成员、重选或清除前置。`,
        };
      }
      return {
        isBroken: false,
        statusLabel: "正常指向多选组",
        rowBrokenBadge: "",
        cardBrokenBadge: "",
        detailText: `继承自配置原文 dialer-proxy「${resolution.rawName}」，当前唯一解析至前置多选组「${resolution.groupName}」（点击可转为结构化绑定或清除）。`,
      };
    }
    case "ambiguous":
      return {
        isBroken: true,
        statusLabel: "重名歧义",
        rowBrokenBadge: "前置重名 · 修复",
        cardBrokenBadge: "前置重名 · 请重选（已防直连）",
        detailText: `${resolution.reason}。内核与测速已按安全策略阻断（不会回退直连），请点击指定唯一前置或清除旧式 dialer-proxy。`,
      };
    case "disabled":
      return {
        isBroken: true,
        statusLabel: "前置已停用",
        rowBrokenBadge: "前置停用 · 修复",
        cardBrokenBadge: "前置停用 · 请重选（已防直连）",
        detailText: `${resolution.reason}。内核与测速已按安全策略阻断（不会回退直连），请重新启用前置、改绑其他前置或清除旧式 dialer-proxy。`,
      };
    case "self_reference":
      return {
        isBroken: true,
        statusLabel: "前置自循环",
        rowBrokenBadge: "前置闭环 · 修复",
        cardBrokenBadge: "前置闭环 · 请重选（已防直连）",
        detailText: `${resolution.reason}。内核与测速已按安全策略阻断（不会回退直连），请重选前置或清除旧式 dialer-proxy。`,
      };
    case "missing":
      return {
        isBroken: true,
        statusLabel: "未找到前置",
        rowBrokenBadge: "前置缺失 · 修复",
        cardBrokenBadge: "前置缺失 · 请重选（已防直连）",
        detailText: `${resolution.reason}。内核与测速已按安全策略阻断（不会回退直连），请导入对应前置、重新绑定或清除旧式 dialer-proxy。`,
      };
  }
}

/**
 * Strict RFC 3339 full timestamp matcher (`YYYY-MM-DD[Tt ]HH:MM:SS(.frac)?(Z|z|±HH:MM)`),
 * aligned with Rust `chrono::DateTime::parse_from_rfc3339` so date-only or timezone-less
 * strings never trigger local-vs-UTC timezone drift false positives.
 */
const RFC3339_TIMESTAMP_RE =
  /^(\d{4})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])[Tt ]([01]\d|2[0-3]):([0-5]\d):([0-5]\d)(?:\.(\d+))?(?:[Zz]|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/;

/**
 * Parse a strict RFC 3339 timestamp string into UTC epoch milliseconds, returning `null`
 * for empty, date-only, timezone-less, non-RFC3339, or invalid calendar dates (e.g. Feb 30).
 */
export function parseRfc3339TimestampMs(raw: string | null | undefined): number | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const match = RFC3339_TIMESTAMP_RE.exec(trimmed);
  if (!match) return null;

  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const checkDate = new Date(Date.UTC(year, month - 1, day));
  if (
    checkDate.getUTCFullYear() !== year ||
    checkDate.getUTCMonth() !== month - 1 ||
    checkDate.getUTCDate() !== day
  ) {
    return null;
  }

  const normalized = trimmed
    .replace(/^(\d{4}-\d{2}-\d{2})[Tt ]/, "$1T")
    .replace(/z$/, "Z");
  const ts = Date.parse(normalized);
  return Number.isFinite(ts) ? ts : null;
}

/**
 * Determine subscription availability for auto-routing & UI display.
 *
 * Anti-false-positive invariants:
 * - `expires_at` only marks `"expired"` when it is a valid RFC 3339 full timestamp
 *   (with `T`/`t`/` ` separator and explicit `Z`/`z` or `±HH:MM` offset) `<= nowMs`
 *   (takes precedence over `"exhausted"` when both apply).
 * - Traffic exhaustion only marks `"exhausted"` when `traffic_total_bytes > 0` and
 *   `traffic_used_bytes >= traffic_total_bytes` (`traffic_total_bytes <= 0` or missing NEVER marks exhausted).
 * - `traffic_error` is strictly ignored here and NEVER marks a subscription unavailable.
 */
export function getSubscriptionAvailability(
  sub: SubscriptionAvailabilityInput,
  nowMs = Date.now()
): SubscriptionAvailability {
  const safeNowMs = Number.isFinite(nowMs) ? nowMs : Date.now();

  const expiresTs = parseRfc3339TimestampMs(sub.expires_at);
  if (expiresTs !== null && expiresTs <= safeNowMs) {
    return "expired";
  }

  const totalBytes = Number(sub.traffic_total_bytes);
  const usedBytes = Number(sub.traffic_used_bytes);
  if (
    Number.isFinite(totalBytes) &&
    totalBytes > 0 &&
    Number.isFinite(usedBytes) &&
    usedBytes >= totalBytes
  ) {
    return "exhausted";
  }

  return "healthy";
}

export function buildUnavailableSubMap(
  subs: ReadonlyArray<Pick<SubscriptionRecord, "id"> & SubscriptionAvailabilityInput>,
  nowMs = Date.now()
): Map<string, UnavailableSubscriptionStatus> {
  const map = new Map<string, UnavailableSubscriptionStatus>();
  for (const sub of subs) {
    const status = getSubscriptionAvailability(sub, nowMs);
    if (status !== "healthy") {
      map.set(sub.id, status);
    }
  }
  return map;
}

/**
 * Return `true` when a chained node's effective upstream dialer target (structured `chain_dialer`
 * or legacy `raw_config["dialer-proxy"]` / `dialer_proxy`) is missing, disabled, ambiguous,
 * self-looped, forms a direct 2-hop cycle (`A -> B -> A`), or resolves to a relay group that is
 * missing, `circuit_open`, empty (`member_node_ids.length === 0`), or has zero enabled non-self
 * members. Non-chained nodes always return `false`.
 */
export function isChainDialerBroken(
  node: ChainDialerOwnerRef,
  nodesById: ReadonlyMap<string, ChainDialerNodeRef>,
  groupsById: ReadonlyMap<string, ChainDialerGroupRef>
): boolean {
  let dialer: ChainDialerTarget | null = node.chain_dialer ?? null;
  if (!dialer) {
    if (!getLegacyRawDialerProxy(node)) {
      return false;
    }
    const legacy = resolveLegacyDialerTarget(node, nodesById.values(), groupsById.values());
    if (!legacy) return false;
    if (legacy.status === "resolved_node") {
      dialer = legacy.target;
    } else if (legacy.status === "resolved_group") {
      if (legacy.groupIssue !== null) return true;
      dialer = legacy.target;
    } else {
      return true;
    }
  }
  const selfId = typeof node.id === "string" ? node.id.trim() : "";

  if (dialer.kind === "node") {
    const targetId = typeof dialer.node_id === "string" ? dialer.node_id.trim() : "";
    if (!targetId || targetId === selfId) return true;
    const targetNode = nodesById.get(targetId);
    if (!targetNode || !targetNode.enabled) return true;

    // Direct 2-hop cycle guard (`A -> node B` and `B -> node A`), covering legacy edges too.
    const targetDialer = getEffectiveChainDialerTarget(targetNode, nodesById, groupsById);
    if (targetDialer?.kind === "node") {
      const backId =
        typeof targetDialer.node_id === "string" ? targetDialer.node_id.trim() : "";
      if (backId && backId === selfId) {
        return true;
      }
    }
    return false;
  }

  if (dialer.kind === "group") {
    const groupId = typeof dialer.group_id === "string" ? dialer.group_id.trim() : "";
    if (!groupId) return true;
    const targetGroup = groupsById.get(groupId);
    if (!targetGroup) return true;
    return inspectGroupDialerIssue(targetGroup, selfId, nodesById) !== null;
  }

  return true;
}

/**
 * Resolve whether a chained node's effective upstream front hop (structured `chain_dialer` or
 * unambiguously resolved legacy `raw_config["dialer-proxy"]` / `dialer_proxy`) — either a single
 * front node or ALL enabled non-self members of a front relay group — belongs to an unavailable
 * (expired / exhausted) subscription.
 * Returns `null` if the node is not chained, its upstream is broken/unresolved (handled as broken
 * chain), or at least one enabled front pool member belongs to a healthy subscription.
 */
export function resolveChainFrontSubAvailability(
  node: ChainDialerOwnerRef,
  unavailableSubMap: ReadonlyMap<string, UnavailableSubscriptionStatus>,
  nodesById: ReadonlyMap<string, EffectiveSubNodeRef>,
  groupsById: ReadonlyMap<string, ChainDialerGroupRef>
): UnavailableSubscriptionStatus | null {
  if (unavailableSubMap.size === 0) return null;
  const dialer = getEffectiveChainDialerTarget(node, nodesById, groupsById);
  if (!dialer) return null;
  const selfId = typeof node.id === "string" ? node.id.trim() : "";

  if (dialer.kind === "node") {
    const targetId = typeof dialer.node_id === "string" ? dialer.node_id.trim() : "";
    if (!targetId || targetId === selfId) return null;
    const frontNode = nodesById.get(targetId);
    if (!frontNode || !frontNode.enabled) return null;
    return unavailableSubMap.get(frontNode.sub_id) ?? null;
  }

  if (dialer.kind === "group") {
    const groupId = typeof dialer.group_id === "string" ? dialer.group_id.trim() : "";
    if (!groupId) return null;
    const targetGroup = groupsById.get(groupId);
    if (
      !targetGroup ||
      !Array.isArray(targetGroup.member_node_ids) ||
      targetGroup.member_node_ids.length === 0
    ) {
      return null;
    }
    if (
      typeof targetGroup.state === "string" &&
      targetGroup.state.trim().toLowerCase() === "circuit_open"
    ) {
      return null;
    }

    let enabledMemberCount = 0;
    let resolvedStatus: UnavailableSubscriptionStatus | null = null;
    const seen = new Set<string>();
    for (const rawMemberId of targetGroup.member_node_ids) {
      const memberId = typeof rawMemberId === "string" ? rawMemberId.trim() : "";
      if (!memberId || memberId === selfId || seen.has(memberId)) continue;
      seen.add(memberId);
      const member = nodesById.get(memberId);
      if (!member || !member.enabled) continue;
      enabledMemberCount += 1;
      const memberStatus = unavailableSubMap.get(member.sub_id);
      if (!memberStatus) {
        // Any healthy enabled relay member keeps the front pool routable.
        return null;
      }
      if (memberStatus === "expired") {
        resolvedStatus = "expired";
      } else if (resolvedStatus === null) {
        resolvedStatus = memberStatus;
      }
    }
    return enabledMemberCount > 0 ? resolvedStatus : null;
  }

  return null;
}

/**
 * Resolve the effective subscription unavailability for a node:
 * 1. Check the node's own `sub_id` in `unavailableSubMap`;
 * 2. If own subscription is healthy and the node has an effective chain dialer (structured or
 *    legacy `raw_config["dialer-proxy"]`), propagate unavailability from its front node or front
 *    relay group (only when every enabled non-self member in the front group is unavailable;
 *    `"expired"` takes precedence over `"exhausted"`).
 */
export function resolveEffectiveNodeSubAvailability(
  node: Pick<ProxyNode, "id" | "sub_id"> & Omit<ChainDialerOwnerRef, "id" | "sub_id">,
  unavailableSubMap: ReadonlyMap<string, UnavailableSubscriptionStatus>,
  nodesById: ReadonlyMap<string, EffectiveSubNodeRef>,
  groupsById: ReadonlyMap<string, ChainDialerGroupRef>
): UnavailableSubscriptionStatus | null {
  if (unavailableSubMap.size === 0) return null;
  const ownStatus = unavailableSubMap.get(node.sub_id);
  if (ownStatus) return ownStatus;
  return resolveChainFrontSubAvailability(node, unavailableSubMap, nodesById, groupsById);
}
