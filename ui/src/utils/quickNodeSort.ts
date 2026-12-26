import type { NodeHealthHint, ProbeSnapshot, ProxyNode } from "../api/tauri";
import {
  countVerifiedAiUnlocks,
  getGooglePurityState,
  isProxyRiskSnapshot,
  isSnapshotGeminiWebSorryCaptchaOnly,
} from "./aiUnlockDisplay.ts";
import {
  hasValidDownMbps,
  hasValidUpMbps,
  resolveNodeDisplayLatency,
} from "./latencyDisplay.ts";
import { hasRealProbeData } from "./probeSnapshotMerge.ts";

export type QuickNodeSortKey = "recommended" | "latency" | "down" | "up" | "name";
export type QuickNodeSortDir = "asc" | "desc";

export const QUICK_NODE_SORT_KEYS = [
  "recommended",
  "latency",
  "down",
  "up",
  "name",
] as const satisfies readonly QuickNodeSortKey[];

export const QUICK_NODE_SORT_DIRS = [
  "asc",
  "desc",
] as const satisfies readonly QuickNodeSortDir[];

export function defaultQuickNodeSortDir(key: QuickNodeSortKey): QuickNodeSortDir {
  switch (key) {
    case "latency":
    case "name":
      return "asc";
    case "recommended":
    case "down":
    case "up":
      return "desc";
  }
}

function googleCleanTier(snap: ProbeSnapshot | undefined, nowMs: number): number {
  if (!snap || !hasRealProbeData(snap)) return 1;
  if (isProxyRiskSnapshot(snap)) return 0;
  const gp = getGooglePurityState(snap, nowMs);
  if (gp.state === "cn") return 0;
  if (gp.state === "flaky") return 1;
  if (gp.state === "clean") return 3;
  // Both untested and >24h stale_clean rank strictly behind freshly verified clean nodes.
  return 2;
}

function instabilityObservationTier(snap: ProbeSnapshot | undefined): number {
  if (!snap) return 0;
  if ((snap.recent_6h_storm_count ?? 0) > 0 || (snap.recent_instability_count ?? 0) >= 2) {
    return 1;
  }
  return 0;
}

export interface NodeInstabilityBadgeInfo {
  kind: "storm" | "instability";
  count: number;
  instabilityCount: number;
  stormCount: number;
  storm6hCount: number;
  lastInstabilityAt: string | null;
}

/**
 * Extract compact amber instability/storm badge data from a `ProbeSnapshot`.
 * Returns `null` when the node has no recorded 24h instability or storm events.
 */
export function getNodeInstabilityBadgeInfo(
  snap: ProbeSnapshot | undefined
): NodeInstabilityBadgeInfo | null {
  if (!snap) return null;
  const instabilityCount = Math.max(0, Math.floor(snap.recent_instability_count ?? 0));
  const stormCount = Math.max(0, Math.floor(snap.recent_storm_count ?? 0));
  const storm6hCount = Math.max(0, Math.floor(snap.recent_6h_storm_count ?? 0));
  if (instabilityCount === 0 && stormCount === 0 && storm6hCount === 0) {
    return null;
  }
  const effectiveStorm = Math.max(stormCount, storm6hCount);
  const lastInstabilityAt = snap.last_instability_at?.trim() || null;
  if (effectiveStorm > 0) {
    return {
      kind: "storm",
      count: effectiveStorm,
      instabilityCount: Math.max(instabilityCount, effectiveStorm),
      stormCount: effectiveStorm,
      storm6hCount,
      lastInstabilityAt,
    };
  }
  return {
    kind: "instability",
    count: instabilityCount,
    instabilityCount,
    stormCount: 0,
    storm6hCount: 0,
    lastInstabilityAt,
  };
}

function aiUnlockCount(snap: ProbeSnapshot | undefined, nowMs: number): number {
  return countVerifiedAiUnlocks(snap, nowMs);
}

function compareNullableMetric(
  a: number | null,
  b: number | null,
  dir: QuickNodeSortDir
): number {
  const aValid = a !== null && Number.isFinite(a);
  const bValid = b !== null && Number.isFinite(b);
  if (aValid !== bValid) {
    // Missing/untested metrics always sink to the bottom regardless of sort direction
    // so flipping asc/desc compares real measured nodes instead of pushing "--" to the top.
    return aValid ? -1 : 1;
  }
  if (!aValid || !bValid) return 0;
  return dir === "asc" ? a! - b! : b! - a!;
}

export interface SortQuickPickerNodesParams {
  nodes: readonly ProxyNode[];
  probes: Readonly<Record<string, ProbeSnapshot | undefined>>;
  healthHints?: Readonly<Record<string, NodeHealthHint | undefined>>;
  currentNodeId: string;
  sortKey: QuickNodeSortKey;
  sortDir: QuickNodeSortDir;
  nowMs?: number;
}

export function sortQuickPickerNodes({
  nodes,
  probes,
  healthHints,
  currentNodeId,
  sortKey,
  sortDir,
  nowMs = Date.now(),
}: SortQuickPickerNodesParams): ProxyNode[] {
  const metrics = new Map<
    string,
    {
      ok: boolean;
      failed: boolean;
      latency: number | null;
      down: number | null;
      up: number | null;
      googleTier: number;
      instabilityTier: number;
      aiCount: number;
      webCaptcha: boolean;
    }
  >();

  for (const node of nodes) {
    const snap = probes[node.id];
    const resolved = resolveNodeDisplayLatency(snap, healthHints?.[node.id]);
    const ok = resolved.ok && resolved.latencyMs !== null;
    metrics.set(node.id, {
      ok,
      failed: resolved.state === "failed",
      latency: ok ? resolved.latencyMs : null,
      down: hasValidDownMbps(snap) ? snap!.down_mbps! : null,
      up: hasValidUpMbps(snap) ? snap!.up_mbps! : null,
      googleTier: googleCleanTier(snap, nowMs),
      instabilityTier: instabilityObservationTier(snap),
      aiCount: aiUnlockCount(snap, nowMs),
      webCaptcha: isSnapshotGeminiWebSorryCaptchaOnly(snap),
    });
  }

  const compareByName = (a: ProxyNode, b: ProxyNode) =>
    a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: "base" });

  const compareRecommendedDesc = (a: ProxyNode, b: ProxyNode) => {
    const ma = metrics.get(a.id)!;
    const mb = metrics.get(b.id)!;
    if (ma.ok !== mb.ok) return ma.ok ? -1 : 1;
    if (ma.failed !== mb.failed) return ma.failed ? 1 : -1;
    if (ma.googleTier !== mb.googleTier) return mb.googleTier - ma.googleTier;
    if (ma.instabilityTier !== mb.instabilityTier) {
      return ma.instabilityTier - mb.instabilityTier;
    }
    if (ma.aiCount !== mb.aiCount) return mb.aiCount - ma.aiCount;
    if (ma.webCaptcha !== mb.webCaptcha) return ma.webCaptcha ? 1 : -1;
    if (ma.latency !== null && mb.latency !== null && ma.latency !== mb.latency) {
      return ma.latency - mb.latency;
    }
    return compareByName(a, b);
  };

  return [...nodes].sort((a, b) => {
    if (sortKey === "recommended") {
      if (sortDir === "desc") {
        if (a.id === currentNodeId) return -1;
        if (b.id === currentNodeId) return 1;
        return compareRecommendedDesc(a, b);
      }
      return -compareRecommendedDesc(a, b);
    }

    const ma = metrics.get(a.id)!;
    const mb = metrics.get(b.id)!;

    if (sortKey === "latency") {
      const cmp = compareNullableMetric(ma.latency, mb.latency, sortDir);
      if (cmp !== 0) return cmp;
      if (ma.failed !== mb.failed) return ma.failed ? 1 : -1;
      return compareByName(a, b);
    }

    if (sortKey === "down") {
      const cmp = compareNullableMetric(ma.down, mb.down, sortDir);
      if (cmp !== 0) return cmp;
      const latCmp = compareNullableMetric(ma.latency, mb.latency, "asc");
      if (latCmp !== 0) return latCmp;
      return compareByName(a, b);
    }

    if (sortKey === "up") {
      const cmp = compareNullableMetric(ma.up, mb.up, sortDir);
      if (cmp !== 0) return cmp;
      const latCmp = compareNullableMetric(ma.latency, mb.latency, "asc");
      if (latCmp !== 0) return latCmp;
      return compareByName(a, b);
    }

    // sortKey === "name"
    const cmp = compareByName(a, b);
    return sortDir === "asc" ? cmp : -cmp;
  });
}
