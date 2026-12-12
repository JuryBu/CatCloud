import type { MultiGroup, ProxyNode, SubscriptionRecord } from "../api/types";

export type SubscriptionAvailability = "healthy" | "exhausted" | "expired";
export type UnavailableSubscriptionStatus = Exclude<SubscriptionAvailability, "healthy">;

export type SubscriptionAvailabilityInput = Pick<
  SubscriptionRecord,
  "traffic_used_bytes" | "traffic_total_bytes" | "expires_at"
>;

export type ChainDialerNodeRef = Pick<ProxyNode, "id" | "enabled"> & {
  chain_dialer?: ProxyNode["chain_dialer"];
};

export type ChainDialerGroupRef = Pick<MultiGroup, "id" | "member_node_ids"> & {
  state?: string;
};

export type EffectiveSubNodeRef = Pick<ProxyNode, "id" | "sub_id" | "enabled"> & {
  chain_dialer?: ProxyNode["chain_dialer"];
};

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
 * Return `true` when a chained node's upstream dialer target is missing, disabled, self-looped,
 * forms a direct 2-hop cycle (`A -> B -> A`), or resolves to a relay group that is missing,
 * `circuit_open`, empty (`member_node_ids.length === 0`), or has zero enabled non-self members.
 * Non-chained nodes always return `false`.
 */
export function isChainDialerBroken(
  node: Pick<ProxyNode, "id" | "chain_dialer">,
  nodesById: ReadonlyMap<string, ChainDialerNodeRef>,
  groupsById: ReadonlyMap<string, ChainDialerGroupRef>
): boolean {
  const dialer = node.chain_dialer;
  if (!dialer) return false;
  const selfId = typeof node.id === "string" ? node.id.trim() : "";

  if (dialer.kind === "node") {
    const targetId = typeof dialer.node_id === "string" ? dialer.node_id.trim() : "";
    if (!targetId || targetId === selfId) return true;
    const targetNode = nodesById.get(targetId);
    if (!targetNode || !targetNode.enabled) return true;

    // Direct 2-hop cycle guard (`A -> node B` and `B -> node A`).
    const targetDialer = targetNode.chain_dialer;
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
    if (!targetGroup || !Array.isArray(targetGroup.member_node_ids)) return true;
    if (
      typeof targetGroup.state === "string" &&
      targetGroup.state.trim().toLowerCase() === "circuit_open"
    ) {
      return true;
    }
    // Static empty group is treated as broken (aligned with backend).
    if (targetGroup.member_node_ids.length === 0) return true;

    const hasUsableMember = targetGroup.member_node_ids.some((rawMemberId) => {
      const memberId = typeof rawMemberId === "string" ? rawMemberId.trim() : "";
      if (!memberId || memberId === selfId) return false;
      const member = nodesById.get(memberId);
      return Boolean(member && member.enabled);
    });
    return !hasUsableMember;
  }

  return true;
}

/**
 * Resolve whether a chained node's upstream front hop (single node or ALL enabled non-self
 * members of a front relay group) belongs to an unavailable (expired / exhausted) subscription.
 * Returns `null` if the node has no chain dialer, its upstream is missing/disabled (handled as
 * broken chain), or at least one enabled front pool member belongs to a healthy subscription.
 */
export function resolveChainFrontSubAvailability(
  node: Pick<ProxyNode, "id" | "chain_dialer">,
  unavailableSubMap: ReadonlyMap<string, UnavailableSubscriptionStatus>,
  nodesById: ReadonlyMap<string, EffectiveSubNodeRef>,
  groupsById: ReadonlyMap<string, ChainDialerGroupRef>
): UnavailableSubscriptionStatus | null {
  if (unavailableSubMap.size === 0) return null;
  const dialer = node.chain_dialer;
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
 * 2. If own subscription is healthy and the node uses `chain_dialer`, propagate unavailability
 *    from its front node or front relay group (only when every enabled non-self member in the
 *    front group is unavailable; `"expired"` takes precedence over `"exhausted"`).
 */
export function resolveEffectiveNodeSubAvailability(
  node: Pick<ProxyNode, "id" | "sub_id" | "chain_dialer">,
  unavailableSubMap: ReadonlyMap<string, UnavailableSubscriptionStatus>,
  nodesById: ReadonlyMap<string, EffectiveSubNodeRef>,
  groupsById: ReadonlyMap<string, ChainDialerGroupRef>
): UnavailableSubscriptionStatus | null {
  if (unavailableSubMap.size === 0) return null;
  const ownStatus = unavailableSubMap.get(node.sub_id);
  if (ownStatus) return ownStatus;
  return resolveChainFrontSubAvailability(node, unavailableSubMap, nodesById, groupsById);
}
