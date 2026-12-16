import type { NodeHealthHint, ProbeSnapshot, ProxyNode } from "../../api/types.ts";
import {
  getGooglePurityState,
  getNodeAiBadgeDisplays,
  hasVerifiedAiUnlock,
} from "../../utils/aiUnlockDisplay.ts";
import {
  hasValidDownMbps,
  hasValidUpMbps,
  resolveNodeDisplayLatency,
} from "../../utils/latencyDisplay.ts";
import {
  type PreAccelAffinityRelayRef,
  resolveNodePreAccelDisposition,
} from "../../utils/nodePreAccelDisposition.ts";

export type AiFilterTier = "any" | "any_ai" | "all4_unlocked" | "all4_clean";
export type PreAccelNodeFilter = "any" | "relayed_or_443" | "relayed_only" | "exclude_bare_udp";

export interface NodeMetricFilterCriteria {
  googleClean: boolean;
  noRegionMismatch: boolean;
  aiTier: AiFilterTier;
  preaccelFilter: PreAccelNodeFilter;
  minUpMbps: number | null;
  minDownMbps: number | null;
  maxLatencyMs: number | null;
}

export const DEFAULT_NODE_METRIC_FILTER: NodeMetricFilterCriteria = {
  googleClean: false,
  noRegionMismatch: false,
  aiTier: "any",
  preaccelFilter: "any",
  minUpMbps: null,
  minDownMbps: null,
  maxLatencyMs: null,
};

export function parseOptionalPositiveNumber(raw: string): number | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const num = Number(trimmed);
  if (!Number.isFinite(num) || num <= 0) return null;
  return num;
}

export function isAllFourAiClean(snap: ProbeSnapshot | undefined): boolean {
  if (!snap) return false;
  const badges = getNodeAiBadgeDisplays(snap);
  return badges.length === 4 && badges.every((b) => b.state === "clean");
}

export function isAllFourAiUnlocked(snap: ProbeSnapshot | undefined): boolean {
  if (!snap) return false;
  const badges = getNodeAiBadgeDisplays(snap);
  return badges.length === 4 && badges.every((b) => b.unlocked);
}

export function hasNoGoogleRegionMismatch(snap: ProbeSnapshot | undefined): boolean {
  if (!snap) return false;
  const gp = getGooglePurityState(snap);
  if (gp.state !== "clean") return false;
  return !snap.google_risk_mismatch;
}

export function nodeMatchesMetricCriteria(
  node: ProxyNode,
  snap: ProbeSnapshot | undefined,
  healthHint: NodeHealthHint | undefined,
  criteria: NodeMetricFilterCriteria,
  preaccelContext: {
    enabled: boolean;
    skip443Native: boolean;
    hasEnabledRelay: boolean;
    enabledRelays?: readonly PreAccelAffinityRelayRef[];
  }
): boolean {
  if (criteria.googleClean && getGooglePurityState(snap).state !== "clean") {
    return false;
  }
  if (criteria.noRegionMismatch && !hasNoGoogleRegionMismatch(snap)) {
    return false;
  }

  switch (criteria.aiTier) {
    case "any":
      break;
    case "any_ai":
      if (!hasVerifiedAiUnlock(snap)) return false;
      break;
    case "all4_unlocked":
      if (!isAllFourAiUnlocked(snap)) return false;
      break;
    case "all4_clean":
      if (!isAllFourAiClean(snap)) return false;
      break;
  }

  if (criteria.preaccelFilter !== "any") {
    const disp = resolveNodePreAccelDisposition(
      node,
      preaccelContext.enabled,
      preaccelContext.skip443Native,
      preaccelContext.hasEnabledRelay,
      preaccelContext.enabledRelays
    );
    if (criteria.preaccelFilter === "relayed_only" && disp.kind !== "active_relayed") {
      return false;
    }
    if (
      criteria.preaccelFilter === "relayed_or_443" &&
      disp.kind !== "active_relayed" &&
      disp.kind !== "skipped_443_native" &&
      disp.kind !== "skipped_domestic_entry"
    ) {
      return false;
    }
    if (
      criteria.preaccelFilter === "exclude_bare_udp" &&
      disp.kind === "skipped_udp_only" &&
      !node.is_443_native
    ) {
      return false;
    }
  }

  if (criteria.minUpMbps !== null) {
    if (!hasValidUpMbps(snap) || (snap?.up_mbps ?? 0) < criteria.minUpMbps) {
      return false;
    }
  }

  if (criteria.minDownMbps !== null) {
    if (!hasValidDownMbps(snap) || (snap?.down_mbps ?? 0) < criteria.minDownMbps) {
      return false;
    }
  }

  if (criteria.maxLatencyMs !== null) {
    const resolved = resolveNodeDisplayLatency(snap, healthHint);
    if (!resolved.ok || resolved.latencyMs === null || resolved.latencyMs > criteria.maxLatencyMs) {
      return false;
    }
  }

  return true;
}

export function countActiveAdvancedMetricFilters(criteria: NodeMetricFilterCriteria): number {
  let count = 0;
  if (criteria.noRegionMismatch) count += 1;
  if (criteria.aiTier === "all4_clean" || criteria.aiTier === "all4_unlocked") count += 1;
  if (criteria.preaccelFilter !== "any") count += 1;
  if (criteria.minUpMbps !== null) count += 1;
  if (criteria.minDownMbps !== null) count += 1;
  if (criteria.maxLatencyMs !== null) count += 1;
  return count;
}
