import type { ProbeSnapshot } from "../api/tauri";

const BUILTIN_LATENCY_ID = "builtin_latency";
const BUILTIN_UPLOAD_ID = "builtin_upload";
const BUILTIN_DOWNLOAD_ID = "builtin_download";
const BUILTIN_GOOGLE_CN_ID = "builtin_google_cn";
const BUILTIN_KEEPALIVE_ID = "builtin_keepalive_60s";
const BUILTIN_UNLOCK_WINDSURF_ID = "builtin_unlock_windsurf";
const BUILTIN_UNLOCK_PREFIX = "builtin_unlock_";

const UNLOCK_PROBE_SITE_MAP: Record<string, string> = {
  builtin_unlock_windsurf: "windsurf",
  builtin_unlock_claude: "claude",
  builtin_unlock_chatgpt: "chatgpt",
  builtin_unlock_gemini: "gemini",
};

/**
 * Return `true` when `snap` carries at least one real probe measurement
 * (mirroring Rust `ProbeSnapshot::has_real_probe_data`), distinguishing real
 * probed snapshots from pure runtime-instability synthetic snapshots (`ok: false`,
 * `tested_at: ""`, empty probe maps).
 */
export function hasRealProbeData(snap?: ProbeSnapshot | null): boolean {
  return Boolean(
    snap &&
      (snap.tested_at?.trim() ||
        snap.ok ||
        snap.latency_ms != null ||
        snap.up_mbps != null ||
        snap.down_mbps != null ||
        snap.google_clean != null ||
        snap.keepalive_60s_ok != null ||
        snap.ip_clean != null ||
        snap.ip_risk_level?.trim() ||
        Object.keys(snap.per_probe_ok || {}).length > 0 ||
        Object.keys(snap.unlocked_sites || {}).length > 0)
  );
}

function isValidPositive(val: number | null | undefined): val is number {
  return typeof val === "number" && Number.isFinite(val) && val > 0;
}

function compareIsoTimestamps(a: string, b: string): number {
  const ta = Date.parse(a);
  const tb = Date.parse(b);
  if (Number.isFinite(ta) && Number.isFinite(tb)) {
    return ta - tb;
  }
  return a.localeCompare(b);
}

function pickNewerIso(prevTs: string, incomingTs: string): string {
  const p = prevTs?.trim() ?? "";
  const inc = incomingTs?.trim() ?? "";
  if (!p) return inc;
  if (!inc) return p;
  return compareIsoTimestamps(inc, p) >= 0 ? inc : p;
}

function normalizeNonNegativeInt(val: number | null | undefined): number | undefined {
  if (typeof val === "number" && Number.isFinite(val)) {
    return Math.max(0, Math.floor(val));
  }
  return undefined;
}

function pickNewerOptionalIso(
  prevTs: string | null | undefined,
  incomingTs: string | null | undefined
): string | null {
  const p = prevTs?.trim() ?? "";
  const inc = incomingTs?.trim() ?? "";
  if (!p && !inc) return null;
  if (!p) return inc;
  if (!inc) return p;
  return compareIsoTimestamps(inc, p) >= 0 ? inc : p;
}

function resolveGoogleDirtyFields(
  prev: ProbeSnapshot | undefined,
  incoming: ProbeSnapshot
): Pick<ProbeSnapshot, "recent_google_dirty_count" | "last_google_dirty_at"> {
  const incomingDirtyCount = normalizeNonNegativeInt(incoming.recent_google_dirty_count);
  const prevDirtyCount = normalizeNonNegativeInt(prev?.recent_google_dirty_count) ?? 0;
  const nextRecentGoogleDirtyCount =
    incomingDirtyCount !== undefined ? incomingDirtyCount : prevDirtyCount;
  const nextLastGoogleDirtyAt =
    nextRecentGoogleDirtyCount === 0 && incomingDirtyCount === 0
      ? null
      : incoming.last_google_dirty_at !== undefined
        ? (incoming.last_google_dirty_at ?? prev?.last_google_dirty_at ?? null)
        : (prev?.last_google_dirty_at ?? null);
  return {
    recent_google_dirty_count: nextRecentGoogleDirtyCount,
    last_google_dirty_at: nextLastGoogleDirtyAt,
  };
}

function resolveInstabilityFields(
  prev: ProbeSnapshot | undefined,
  incoming: ProbeSnapshot,
  isAuthoritativeOrFullDb: boolean
): Pick<
  ProbeSnapshot,
  | "recent_instability_count"
  | "recent_storm_count"
  | "recent_6h_storm_count"
  | "last_instability_at"
> {
  const incInstab = normalizeNonNegativeInt(incoming.recent_instability_count);
  const incStorm = normalizeNonNegativeInt(incoming.recent_storm_count);
  const inc6hStorm = normalizeNonNegativeInt(incoming.recent_6h_storm_count);

  const prevInstab = normalizeNonNegativeInt(prev?.recent_instability_count) ?? 0;
  const prevStorm = normalizeNonNegativeInt(prev?.recent_storm_count) ?? 0;
  const prev6hStorm = normalizeNonNegativeInt(prev?.recent_6h_storm_count) ?? 0;

  if (isAuthoritativeOrFullDb) {
    const nextInstab = incInstab !== undefined ? incInstab : prevInstab;
    const nextStorm = incStorm !== undefined ? incStorm : prevStorm;
    const next6hStorm = inc6hStorm !== undefined ? inc6hStorm : prev6hStorm;
    const nextLastAt =
      nextInstab === 0 && incInstab === 0
        ? null
        : incoming.last_instability_at !== undefined
          ? (incoming.last_instability_at ?? prev?.last_instability_at ?? null)
          : (prev?.last_instability_at ?? null);
    return {
      recent_instability_count: nextInstab,
      recent_storm_count: nextStorm,
      recent_6h_storm_count: next6hStorm,
      last_instability_at: nextLastAt,
    };
  }

  // Partial L0/lightweight probe snapshots may omit or zero-default 24h instability counters;
  // never wipe previously known 24h instability history during partial merges.
  const nextInstab = Math.max(prevInstab, incInstab ?? 0);
  const nextStorm = Math.max(prevStorm, incStorm ?? 0);
  const next6hStorm = Math.max(prev6hStorm, inc6hStorm ?? 0);
  const nextLastAt =
    nextInstab === 0
      ? null
      : pickNewerOptionalIso(prev?.last_instability_at, incoming.last_instability_at);
  return {
    recent_instability_count: nextInstab,
    recent_storm_count: nextStorm,
    recent_6h_storm_count: next6hStorm,
    last_instability_at: nextLastAt,
  };
}

function isUploadProbeId(
  id: string,
  prev: ProbeSnapshot,
  incoming: ProbeSnapshot
): boolean {
  if (id === BUILTIN_UPLOAD_ID) return true;
  if (
    prev.per_probe_up_mbps?.[id] !== undefined ||
    incoming.per_probe_up_mbps?.[id] !== undefined
  ) {
    return true;
  }
  const lower = id.toLowerCase();
  return lower.includes("upload") || lower.endsWith("_up");
}

function isDownloadProbeId(
  id: string,
  prev: ProbeSnapshot,
  incoming: ProbeSnapshot
): boolean {
  if (id === BUILTIN_DOWNLOAD_ID) return true;
  if (
    prev.per_probe_down_mbps?.[id] !== undefined ||
    incoming.per_probe_down_mbps?.[id] !== undefined
  ) {
    return true;
  }
  const lower = id.toLowerCase();
  return lower.includes("download") || lower.endsWith("_down");
}

export interface MergeProbeSnapshotOptions {
  /**
   * When true, `incoming` is an authoritative full aggregated snapshot read back
   * directly from SQLite (e.g. `EVENT_PROBE_PROGRESS.snapshot`). Deleted probe IDs
   * lingering in memory are dropped cleanly and cleared metrics are never resurrected.
   */
  authoritative?: boolean;
  /**
   * Optional explicit set of probe IDs whose `ProbeKind` is `"latency"`.
   * Unknown custom probe IDs outside this set (and without `latency`/`ping` roots)
   * default to non-latency probes so custom unlock/script failures never clobber
   * healthy `latency_ms` and `ok`.
   */
  latencyProbeIds?: ReadonlySet<string>;
}

function isLatencyProbeId(
  id: string,
  options?: MergeProbeSnapshotOptions
): boolean {
  if (id === BUILTIN_LATENCY_ID) return true;
  if (options?.latencyProbeIds?.has(id)) return true;
  if (
    id === BUILTIN_UPLOAD_ID ||
    id === BUILTIN_DOWNLOAD_ID ||
    id === BUILTIN_GOOGLE_CN_ID ||
    id === BUILTIN_KEEPALIVE_ID ||
    id.startsWith(BUILTIN_UNLOCK_PREFIX)
  ) {
    return false;
  }
  const lower = id.toLowerCase();
  return lower.includes("latency") || lower.includes("ping");
}

function pickLatestRateInMap(
  rateMap: Record<string, number>,
  okMap: Record<string, boolean>,
  testedAtMap: Record<string, string>,
  preferredBuiltinId: string,
  allowFailedHistorical: boolean
): number | null {
  let bestVal: number | null = null;
  let bestTs = "";

  for (const [pid, val] of Object.entries(rateMap)) {
    if (!isValidPositive(val)) continue;
    if (!allowFailedHistorical && okMap[pid] === false) continue;
    const ts = testedAtMap[pid] ?? "";
    if (bestVal === null) {
      bestVal = val;
      bestTs = ts;
      continue;
    }
    if (ts && bestTs) {
      const cmp = compareIsoTimestamps(ts, bestTs);
      if (cmp > 0 || (cmp === 0 && pid === preferredBuiltinId)) {
        bestVal = val;
        bestTs = ts;
      }
    } else if (ts && !bestTs) {
      bestVal = val;
      bestTs = ts;
    } else if (!ts && !bestTs && pid === preferredBuiltinId) {
      bestVal = val;
    }
  }

  return bestVal;
}

function pickLatestRateWithHistoricalFallback(
  rateMap: Record<string, number>,
  okMap: Record<string, boolean>,
  testedAtMap: Record<string, string>,
  preferredBuiltinId: string
): number | null {
  const healthy = pickLatestRateInMap(
    rateMap,
    okMap,
    testedAtMap,
    preferredBuiltinId,
    false
  );
  if (healthy !== null) {
    return healthy;
  }
  return pickLatestRateInMap(
    rateMap,
    okMap,
    testedAtMap,
    preferredBuiltinId,
    true
  );
}

/**
 * Safely merge an incoming `ProbeSnapshot` onto a previous cached snapshot while
 * staying 100% consistent with cold SQLite re-reads:
 *
 * - Full DB aggregated snapshots (whose `per_probe_ok` covers all previously known
 *   probe IDs) act as the authoritative source of truth for latency, unlocks, and
 *   deleted probes, while strictly retaining last-known positive historical upload /
 *   download speeds whenever bandwidth retests fail (`per_probe_ok[pid] === false`)
 *   so valid speeds are never wiped to `--`.
 * - Partial single-tier / single-probe snapshots preserve historical fields for
 *   probe categories that did NOT run (including `latency_ms`/`jitter_ms`/`loss_pct`
 *   when latency probes did not run), clear stale latency/unlock badges on failure,
 *   and retain historical positive upload/download rates on bandwidth failure while
 *   keeping `per_probe_ok[pid] = false` and the latest `per_probe_detail[pid]`.
 * - Merges `per_probe_tested_at` per probe ID keeping the newest timestamp.
 */
export function mergeProbeSnapshotSafe(
  prev: ProbeSnapshot | undefined,
  incoming: ProbeSnapshot,
  options?: MergeProbeSnapshotOptions
): ProbeSnapshot {
  if (options?.authoritative === true) {
    const prevReal = prev && hasRealProbeData(prev) ? prev : undefined;
    const incomingOkMap: Record<string, boolean> = { ...(incoming.per_probe_ok ?? {}) };
    const refSnap = prevReal ?? incoming;
    const nextUpMap: Record<string, number> = {};
    for (const [pid, val] of Object.entries(incoming.per_probe_up_mbps ?? {})) {
      if (
        isValidPositive(val) &&
        (incomingOkMap[pid] !== false || isUploadProbeId(pid, refSnap, incoming))
      ) {
        nextUpMap[pid] = val;
      }
    }
    const nextDownMap: Record<string, number> = {};
    for (const [pid, val] of Object.entries(incoming.per_probe_down_mbps ?? {})) {
      if (
        isValidPositive(val) &&
        (incomingOkMap[pid] !== false || isDownloadProbeId(pid, refSnap, incoming))
      ) {
        nextDownMap[pid] = val;
      }
    }
    if (prevReal) {
      for (const [pid, val] of Object.entries(prevReal.per_probe_up_mbps ?? {})) {
        if (
          isValidPositive(val) &&
          nextUpMap[pid] === undefined &&
          Object.prototype.hasOwnProperty.call(incomingOkMap, pid) &&
          incomingOkMap[pid] === false &&
          isUploadProbeId(pid, prevReal, incoming)
        ) {
          nextUpMap[pid] = val;
        }
      }
      for (const [pid, val] of Object.entries(prevReal.per_probe_down_mbps ?? {})) {
        if (
          isValidPositive(val) &&
          nextDownMap[pid] === undefined &&
          Object.prototype.hasOwnProperty.call(incomingOkMap, pid) &&
          incomingOkMap[pid] === false &&
          isDownloadProbeId(pid, prevReal, incoming)
        ) {
          nextDownMap[pid] = val;
        }
      }
    }
    const nextPingMap: Record<string, number> = {};
    for (const [pid, val] of Object.entries(incoming.per_probe_ping_ms ?? {})) {
      if (isValidPositive(val) && incomingOkMap[pid] !== false) {
        nextPingMap[pid] = val;
      }
    }
    const incomingTestedAt: Record<string, string> = {
      ...(incoming.per_probe_tested_at ?? {}),
    };
    const anyFailedUploadInAuth =
      prevReal !== undefined &&
      Object.entries(incomingOkMap).some(
        ([pid, ok]) => ok === false && isUploadProbeId(pid, prevReal, incoming)
      );
    const anyFailedDownloadInAuth =
      prevReal !== undefined &&
      Object.entries(incomingOkMap).some(
        ([pid, ok]) => ok === false && isDownloadProbeId(pid, prevReal, incoming)
      );
    const nextUpMbps = isValidPositive(incoming.up_mbps)
      ? incoming.up_mbps
      : (pickLatestRateWithHistoricalFallback(
          nextUpMap,
          incomingOkMap,
          incomingTestedAt,
          BUILTIN_UPLOAD_ID
        ) ?? (anyFailedUploadInAuth && isValidPositive(prevReal?.up_mbps) ? prevReal.up_mbps : null));
    const nextDownMbps = isValidPositive(incoming.down_mbps)
      ? incoming.down_mbps
      : (pickLatestRateWithHistoricalFallback(
          nextDownMap,
          incomingOkMap,
          incomingTestedAt,
          BUILTIN_DOWNLOAD_ID
        ) ?? (anyFailedDownloadInAuth && isValidPositive(prevReal?.down_mbps) ? prevReal.down_mbps : null));
    const authInstability = resolveInstabilityFields(prev, incoming, true);
    const authGoogleDirty = resolveGoogleDirtyFields(prev, incoming);
    return {
      ...incoming,
      tested_at: incoming.tested_at?.trim() ?? "",
      latency_ms:
        incoming.ok && isValidPositive(incoming.latency_ms)
          ? incoming.latency_ms
          : null,
      jitter_ms: incoming.ok ? incoming.jitter_ms : null,
      up_mbps: nextUpMbps,
      down_mbps: nextDownMbps,
      ...authGoogleDirty,
      ...authInstability,
      unlocked_sites: { ...(incoming.unlocked_sites ?? {}) },
      per_probe_ok: incomingOkMap,
      per_probe_up_mbps: nextUpMap,
      per_probe_down_mbps: nextDownMap,
      per_probe_ping_ms: nextPingMap,
      per_probe_detail: { ...(incoming.per_probe_detail ?? {}) },
      per_probe_tested_at: incomingTestedAt,
    };
  }

  // Never inherit `prev.ok` or empty `prev.tested_at` from a pure instability synthetic snapshot,
  // while preserving previously recorded 24h instability counters/timestamps.
  if (!prev || !hasRealProbeData(prev)) {
    const preservedInstability = prev ? resolveInstabilityFields(prev, incoming, false) : {};
    return {
      ...incoming,
      tested_at: incoming.tested_at?.trim() ?? "",
      ...preservedInstability,
      unlocked_sites: { ...(incoming.unlocked_sites ?? {}) },
      per_probe_ok: { ...(incoming.per_probe_ok ?? {}) },
      per_probe_up_mbps: { ...(incoming.per_probe_up_mbps ?? {}) },
      per_probe_down_mbps: { ...(incoming.per_probe_down_mbps ?? {}) },
      per_probe_ping_ms: { ...(incoming.per_probe_ping_ms ?? {}) },
      per_probe_detail: { ...(incoming.per_probe_detail ?? {}) },
      per_probe_tested_at: { ...(incoming.per_probe_tested_at ?? {}) },
    };
  }

  // Conversely, a pure instability synthetic incoming snapshot must never overwrite real probe
  // measurements in `prev`; merge only its 24h instability counters/timestamps.
  if (!hasRealProbeData(incoming)) {
    const mergedInstability = resolveInstabilityFields(prev, incoming, false);
    return {
      ...prev,
      ...mergedInstability,
      unlocked_sites: { ...(prev.unlocked_sites ?? {}) },
      per_probe_ok: { ...(prev.per_probe_ok ?? {}) },
      per_probe_up_mbps: { ...(prev.per_probe_up_mbps ?? {}) },
      per_probe_down_mbps: { ...(prev.per_probe_down_mbps ?? {}) },
      per_probe_ping_ms: { ...(prev.per_probe_ping_ms ?? {}) },
      per_probe_detail: { ...(prev.per_probe_detail ?? {}) },
      per_probe_tested_at: { ...(prev.per_probe_tested_at ?? {}) },
    };
  }

  const prevOkMap = prev.per_probe_ok ?? {};
  const incomingOkMap = incoming.per_probe_ok ?? {};
  const prevProbeIds = Object.keys(prevOkMap);
  const incomingProbeIds = Object.keys(incomingOkMap);

  // Guard against L0-only partial retests (e.g. `per_probe_ok = { builtin_latency: true }`)
  // falsely matching `isFullDbSnapshot` when `prev` only recorded `builtin_latency` in
  // `per_probe_ok` yet already carries L1 cleanliness / IP purity / AI unlock metadata.
  const prevHasL1OrUnlockData =
    prev.google_clean != null ||
    prev.cf_loc != null ||
    prev.yt_gl != null ||
    prev.keepalive_60s_ok != null ||
    prev.ip_clean != null ||
    prev.ip_risk_level != null ||
    prev.ip_asn != null ||
    prev.ip_risk_flags != null ||
    Object.keys(prev.unlocked_sites ?? {}).length > 0;
  const incomingHasNonLatencyProbe = incomingProbeIds.some(
    (pid) => !isLatencyProbeId(pid, options)
  );

  const isFullDbSnapshot =
    prevProbeIds.length > 0 &&
    prevProbeIds.every((pid) => Object.prototype.hasOwnProperty.call(incomingOkMap, pid)) &&
    (!prevHasL1OrUnlockData || incomingHasNonLatencyProbe);

  const incomingRanLatency =
    incomingProbeIds.some((pid) => isLatencyProbeId(pid, options)) ||
    (incomingProbeIds.length === 0 &&
      (isValidPositive(incoming.latency_ms) ||
        incoming.jitter_ms !== null ||
        incoming.loss_pct !== null ||
        incoming.ok === false));

  const incomingTouchedUpload =
    incomingProbeIds.some((pid) => isUploadProbeId(pid, prev, incoming)) ||
    isValidPositive(incoming.up_mbps);

  const incomingTouchedDownload =
    incomingProbeIds.some((pid) => isDownloadProbeId(pid, prev, incoming)) ||
    isValidPositive(incoming.down_mbps);

  const incomingTouchedGoogleCn = Object.prototype.hasOwnProperty.call(
    incomingOkMap,
    BUILTIN_GOOGLE_CN_ID
  );

  const incomingTouchedKeepalive = Object.prototype.hasOwnProperty.call(
    incomingOkMap,
    BUILTIN_KEEPALIVE_ID
  );

  const incomingTouchedWindsurf =
    Object.prototype.hasOwnProperty.call(incomingOkMap, BUILTIN_UNLOCK_WINDSURF_ID) ||
    incoming.ip_risk_level != null ||
    incoming.ip_clean != null;

  // 1. Merge per-probe maps & purge stale values for probes that explicitly failed.
  const mergedPerProbeOk: Record<string, boolean> = {
    ...prevOkMap,
    ...incomingOkMap,
  };

  const mergedPerProbeUp: Record<string, number> = {
    ...(prev.per_probe_up_mbps ?? {}),
  };
  for (const [pid, val] of Object.entries(incoming.per_probe_up_mbps ?? {})) {
    if (
      isValidPositive(val) &&
      (incomingOkMap[pid] !== false || isUploadProbeId(pid, prev, incoming))
    ) {
      mergedPerProbeUp[pid] = val;
    }
  }

  const mergedPerProbeDown: Record<string, number> = {
    ...(prev.per_probe_down_mbps ?? {}),
  };
  for (const [pid, val] of Object.entries(incoming.per_probe_down_mbps ?? {})) {
    if (
      isValidPositive(val) &&
      (incomingOkMap[pid] !== false || isDownloadProbeId(pid, prev, incoming))
    ) {
      mergedPerProbeDown[pid] = val;
    }
  }

  const mergedPerProbePing: Record<string, number> = {
    ...(prev.per_probe_ping_ms ?? {}),
  };
  for (const [pid, val] of Object.entries(incoming.per_probe_ping_ms ?? {})) {
    if (isValidPositive(val) && incomingOkMap[pid] !== false) {
      mergedPerProbePing[pid] = val;
    }
  }

  const mergedPerProbeDetail: Record<string, string> = {
    ...(prev.per_probe_detail ?? {}),
  };
  for (const [pid, detail] of Object.entries(incoming.per_probe_detail ?? {})) {
    mergedPerProbeDetail[pid] = detail;
  }

  for (const [pid, ok] of Object.entries(incomingOkMap)) {
    if (ok === false) {
      // Bandwidth probes retain their last valid historical speed when a retest fails
      // (while `per_probe_ok[pid] = false` and `per_probe_detail[pid]` expose the failure).
      if (!isUploadProbeId(pid, prev, incoming)) {
        delete mergedPerProbeUp[pid];
      }
      if (!isDownloadProbeId(pid, prev, incoming)) {
        delete mergedPerProbeDown[pid];
      }
      delete mergedPerProbePing[pid];
    } else if (
      ok === true &&
      !Object.prototype.hasOwnProperty.call(incoming.per_probe_detail ?? {}, pid)
    ) {
      delete mergedPerProbeDetail[pid];
    }
  }

  // When a full DB snapshot drops a non-bandwidth speed entry, honor that removal,
  // while preserving historical positive speeds for failed upload/download probes
  // (as well as any backend-backfilled positive rates).
  if (isFullDbSnapshot) {
    for (const pid of Object.keys(mergedPerProbeUp)) {
      const keepFailedUploadHistory =
        incomingOkMap[pid] === false && isUploadProbeId(pid, prev, incoming);
      if (
        !keepFailedUploadHistory &&
        Object.prototype.hasOwnProperty.call(incomingOkMap, pid) &&
        !isValidPositive(incoming.per_probe_up_mbps?.[pid])
      ) {
        delete mergedPerProbeUp[pid];
      }
    }
    for (const pid of Object.keys(mergedPerProbeDown)) {
      const keepFailedDownloadHistory =
        incomingOkMap[pid] === false && isDownloadProbeId(pid, prev, incoming);
      if (
        !keepFailedDownloadHistory &&
        Object.prototype.hasOwnProperty.call(incomingOkMap, pid) &&
        !isValidPositive(incoming.per_probe_down_mbps?.[pid])
      ) {
        delete mergedPerProbeDown[pid];
      }
    }
  }

  // 2. Merge per_probe_tested_at keeping newest timestamp per probe.
  const mergedPerProbeTestedAt: Record<string, string> = {
    ...(prev.per_probe_tested_at ?? {}),
  };
  for (const [pid, ts] of Object.entries(incoming.per_probe_tested_at ?? {})) {
    if (typeof ts === "string" && ts.trim().length > 0) {
      const prevTs = mergedPerProbeTestedAt[pid];
      if (!prevTs || compareIsoTimestamps(ts, prevTs) >= 0) {
        mergedPerProbeTestedAt[pid] = ts;
      }
    }
  }

  // 3. Resolve top-level latency / ok fields.
  const prevHasLatencyState =
    prevProbeIds.some((pid) => isLatencyProbeId(pid, options)) ||
    isValidPositive(prev.latency_ms);

  let nextOk: boolean;
  let nextLatencyMs: number | null;
  let nextJitterMs: number | null;
  let nextLossPct: number | null;

  if (incomingRanLatency) {
    nextOk = incoming.ok;
    nextLatencyMs = incoming.ok && isValidPositive(incoming.latency_ms)
      ? incoming.latency_ms
      : null;
    nextJitterMs = incoming.ok ? incoming.jitter_ms : null;
    nextLossPct = incoming.loss_pct;
  } else if (isFullDbSnapshot) {
    nextOk = incoming.ok;
    nextLatencyMs = incoming.latency_ms;
    nextJitterMs = incoming.jitter_ms;
    nextLossPct = incoming.loss_pct;
  } else if (prevHasLatencyState) {
    // Partial non-latency probe (e.g. upload/download/unlock only): preserve prior latency state.
    nextOk = prev.ok;
    nextLatencyMs = prev.latency_ms;
    nextJitterMs = prev.jitter_ms;
    nextLossPct = prev.loss_pct;
  } else {
    // Neither prev nor incoming has a latency probe yet: mirror backend any_ok fallback.
    nextOk = Boolean(prev.ok || incoming.ok);
    nextLatencyMs = prev.latency_ms;
    nextJitterMs = prev.jitter_ms;
    nextLossPct = prev.loss_pct;
  }

  // 4. Resolve top-level upload/download throughput while preserving last-known valid
  //    historical rates whenever bandwidth probes fail (`per_probe_ok[pid] === false`).
  const anyFailedUploadInIncoming = incomingProbeIds.some(
    (pid) => isUploadProbeId(pid, prev, incoming) && incomingOkMap[pid] === false
  );
  let nextUpMbps: number | null;
  if (isFullDbSnapshot) {
    nextUpMbps = isValidPositive(incoming.up_mbps)
      ? incoming.up_mbps
      : (pickLatestRateWithHistoricalFallback(
          mergedPerProbeUp,
          mergedPerProbeOk,
          mergedPerProbeTestedAt,
          BUILTIN_UPLOAD_ID
        ) ?? (anyFailedUploadInIncoming && isValidPositive(prev.up_mbps) ? prev.up_mbps : null));
  } else if (incomingTouchedUpload) {
    if (isValidPositive(incoming.up_mbps)) {
      const anyIncomingUploadOk = incomingProbeIds.some(
        (pid) => isUploadProbeId(pid, prev, incoming) && incomingOkMap[pid] === true
      );
      const allIncomingUploadsFailed =
        incomingProbeIds.some((pid) => isUploadProbeId(pid, prev, incoming)) &&
        !anyIncomingUploadOk;
      nextUpMbps = allIncomingUploadsFailed
        ? (pickLatestRateWithHistoricalFallback(
            mergedPerProbeUp,
            mergedPerProbeOk,
            mergedPerProbeTestedAt,
            BUILTIN_UPLOAD_ID
          ) ?? incoming.up_mbps)
        : incoming.up_mbps;
    } else {
      nextUpMbps =
        pickLatestRateWithHistoricalFallback(
          mergedPerProbeUp,
          mergedPerProbeOk,
          mergedPerProbeTestedAt,
          BUILTIN_UPLOAD_ID
        ) ?? (anyFailedUploadInIncoming && isValidPositive(prev.up_mbps) ? prev.up_mbps : null);
    }
  } else {
    nextUpMbps = prev.up_mbps;
  }

  const anyFailedDownloadInIncoming = incomingProbeIds.some(
    (pid) => isDownloadProbeId(pid, prev, incoming) && incomingOkMap[pid] === false
  );
  let nextDownMbps: number | null;
  if (isFullDbSnapshot) {
    nextDownMbps = isValidPositive(incoming.down_mbps)
      ? incoming.down_mbps
      : (pickLatestRateWithHistoricalFallback(
          mergedPerProbeDown,
          mergedPerProbeOk,
          mergedPerProbeTestedAt,
          BUILTIN_DOWNLOAD_ID
        ) ??
          (anyFailedDownloadInIncoming && isValidPositive(prev.down_mbps)
            ? prev.down_mbps
            : null));
  } else if (incomingTouchedDownload) {
    if (isValidPositive(incoming.down_mbps)) {
      const anyIncomingDownloadOk = incomingProbeIds.some(
        (pid) => isDownloadProbeId(pid, prev, incoming) && incomingOkMap[pid] === true
      );
      const allIncomingDownloadsFailed =
        incomingProbeIds.some((pid) => isDownloadProbeId(pid, prev, incoming)) &&
        !anyIncomingDownloadOk;
      nextDownMbps = allIncomingDownloadsFailed
        ? (pickLatestRateWithHistoricalFallback(
            mergedPerProbeDown,
            mergedPerProbeOk,
            mergedPerProbeTestedAt,
            BUILTIN_DOWNLOAD_ID
          ) ?? incoming.down_mbps)
        : incoming.down_mbps;
    } else {
      nextDownMbps =
        pickLatestRateWithHistoricalFallback(
          mergedPerProbeDown,
          mergedPerProbeOk,
          mergedPerProbeTestedAt,
          BUILTIN_DOWNLOAD_ID
        ) ??
        (anyFailedDownloadInIncoming && isValidPositive(prev.down_mbps)
          ? prev.down_mbps
          : null);
    }
  } else {
    nextDownMbps = prev.down_mbps;
  }

  // 5. Resolve Google cleanliness / region & keepalive fields.
  let nextCfLoc: string | null;
  let nextYtGl: string | null;
  let nextGoogleClean: boolean | null;
  let nextGoogleRiskMismatch: boolean;

  if (isFullDbSnapshot || incomingTouchedGoogleCn) {
    const googleCnFailedWithNull =
      incomingTouchedGoogleCn &&
      incomingOkMap[BUILTIN_GOOGLE_CN_ID] === false &&
      incoming.google_clean === null;
    nextCfLoc = googleCnFailedWithNull ? null : (incoming.cf_loc ?? null);
    nextYtGl = googleCnFailedWithNull ? null : (incoming.yt_gl ?? null);
    nextGoogleClean = googleCnFailedWithNull ? null : (incoming.google_clean ?? null);
    nextGoogleRiskMismatch = googleCnFailedWithNull
      ? false
      : incoming.google_clean !== null && incoming.google_clean !== undefined
        ? incoming.google_risk_mismatch
        : false;
  } else {
    nextCfLoc = incoming.cf_loc ?? prev.cf_loc;
    nextYtGl = incoming.yt_gl ?? prev.yt_gl;
    nextGoogleClean = incoming.google_clean ?? prev.google_clean;
    nextGoogleRiskMismatch =
      incoming.google_clean !== null && incoming.google_clean !== undefined
        ? incoming.google_risk_mismatch
        : prev.google_risk_mismatch;
  }

  let nextKeepalive60sOk: boolean | null;
  if (isFullDbSnapshot || incomingTouchedKeepalive) {
    if (incomingTouchedKeepalive && incomingOkMap[BUILTIN_KEEPALIVE_ID] === false) {
      nextKeepalive60sOk =
        incoming.keepalive_60s_ok === false ? false : null;
    } else {
      nextKeepalive60sOk = incoming.keepalive_60s_ok ?? null;
    }
  } else {
    nextKeepalive60sOk = incoming.keepalive_60s_ok ?? prev.keepalive_60s_ok;
  }

  // 5b. Protect IP purity fields from being wiped by partial latency/speed probes.
  let nextIpClean: boolean | null;
  let nextIpRiskLevel: ProbeSnapshot["ip_risk_level"];
  let nextIpAsn: string | null;
  let nextIpRiskFlags: string | null;
  if (isFullDbSnapshot || incomingTouchedWindsurf) {
    nextIpClean = incoming.ip_clean ?? null;
    nextIpRiskLevel = incoming.ip_risk_level ?? null;
    nextIpAsn = incoming.ip_asn ?? null;
    nextIpRiskFlags = incoming.ip_risk_flags ?? null;
  } else {
    nextIpClean = prev.ip_clean ?? null;
    nextIpRiskLevel = prev.ip_risk_level ?? null;
    nextIpAsn = prev.ip_asn ?? null;
    nextIpRiskFlags = prev.ip_risk_flags ?? null;
  }

  // 6. Merge unlocked_sites (protecting builtin_unlock_gemini precedence over builtin_google_cn).
  let mergedUnlocked: Record<string, boolean>;
  if (isFullDbSnapshot) {
    mergedUnlocked = { ...(incoming.unlocked_sites ?? {}) };
  } else {
    mergedUnlocked = { ...(prev.unlocked_sites ?? {}) };
    const prevHasDedicatedGemini = Object.prototype.hasOwnProperty.call(
      prevOkMap,
      "builtin_unlock_gemini"
    );
    const incomingHasDedicatedGemini = Object.prototype.hasOwnProperty.call(
      incomingOkMap,
      "builtin_unlock_gemini"
    );
    for (const [site, unlocked] of Object.entries(incoming.unlocked_sites ?? {})) {
      if (
        site === "gemini" &&
        prevHasDedicatedGemini &&
        !incomingHasDedicatedGemini &&
        incomingTouchedGoogleCn
      ) {
        continue;
      }
      mergedUnlocked[site] = unlocked;
    }
    for (const [probeId, siteKey] of Object.entries(UNLOCK_PROBE_SITE_MAP)) {
      if (
        incomingOkMap[probeId] === false &&
        !Object.prototype.hasOwnProperty.call(incoming.unlocked_sites ?? {}, siteKey)
      ) {
        mergedUnlocked[siteKey] = false;
      }
    }
  }

  const mergedGoogleDirty = resolveGoogleDirtyFields(prev, incoming);
  const mergedInstability = resolveInstabilityFields(prev, incoming, isFullDbSnapshot);

  return {
    ...prev,
    ...incoming,
    tested_at: pickNewerIso(prev.tested_at, incoming.tested_at),
    ok: nextOk,
    latency_ms: nextLatencyMs,
    jitter_ms: nextJitterMs,
    loss_pct: nextLossPct,
    up_mbps: nextUpMbps,
    down_mbps: nextDownMbps,
    cf_loc: nextCfLoc,
    yt_gl: nextYtGl,
    google_clean: nextGoogleClean,
    google_risk_mismatch: nextGoogleRiskMismatch,
    ...mergedGoogleDirty,
    ...mergedInstability,
    keepalive_60s_ok: nextKeepalive60sOk,
    ip_clean: nextIpClean,
    ip_risk_level: nextIpRiskLevel,
    ip_asn: nextIpAsn,
    ip_risk_flags: nextIpRiskFlags,
    unlocked_sites: mergedUnlocked,
    per_probe_ok: mergedPerProbeOk,
    per_probe_up_mbps: mergedPerProbeUp,
    per_probe_down_mbps: mergedPerProbeDown,
    per_probe_ping_ms: mergedPerProbePing,
    per_probe_detail: mergedPerProbeDetail,
    per_probe_tested_at: mergedPerProbeTestedAt,
  };
}
