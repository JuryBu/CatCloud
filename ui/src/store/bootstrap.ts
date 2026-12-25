import {
  type AppConfig,
  type CoreRuntimeInfo,
  type GlobalPreAccelStatus,
  type PendingUpdatePromptDto,
  type ProbeSnapshot,
  type SiteCheckItem,
  catcloudApi,
  formatErrorMessage,
  hasPreviewUpdateModalFlag,
  isTauriEnv,
  normalizeAccountGuardStatus,
  normalizeCoreRuntimeInfo,
} from "../api/tauri";
import {
  normalizePreAccelInstallState,
  normalizePreAccelVerifyState,
} from "../utils/preaccelStatus";
import { mergeProbeSnapshotSafe } from "../utils/probeSnapshotMerge";
import { formatNodeDisplayName } from "../utils/regions";
import { formatGroupDisplayName } from "../utils/releaseUrl";
import {
  canTriggerAutoTrafficBackfill,
  isTrafficTailStaleOnFocus,
} from "../utils/trafficGap";
import {
  type StoreCore,
  alignConfigWithRuntimeTun,
  hasPrimaryRouteIdentityChanged,
  mergeGroupsPreservingLocalEdits,
  mergeIncomingAppConfig,
} from "./core";
import { createProbeProgressBatcher } from "./probeBatcher";
import {
  UI_PREFS_STORAGE_KEY,
  VALID_ROUTES,
  applyPersonalizationToDom,
  detectNavFromHash,
  detectWindowModeFromLocation,
  hasExplicitRouteHash,
  hasPendingOnboardingSync,
  loadCachedUiPrefs,
  normalizeAllowedNavRoute,
  resolveThemeBySchedule,
  saveCachedUiPrefs,
  setPendingOnboardingSync,
} from "./themeWallpaper";
import { TRAFFIC_HISTORY_CAPACITY } from "./trafficRingBuffer";
import { type NavRouteId, buildPendingExitIp } from "./types";

function getProbeSnapshotFreshnessMs(snap: ProbeSnapshot | undefined): number {
  if (!snap) return 0;
  let best = 0;
  const tested = Date.parse(snap.tested_at ?? "");
  if (Number.isFinite(tested) && tested > best) {
    best = tested;
  }
  if (snap.per_probe_tested_at) {
    for (const ts of Object.values(snap.per_probe_tested_at)) {
      const parsed = Date.parse(ts ?? "");
      if (Number.isFinite(parsed) && parsed > best) {
        best = parsed;
      }
    }
  }
  return best;
}

function filterProbeMapByValidNodes(
  map: Record<string, ProbeSnapshot>,
  validNodeIds: ReadonlySet<string> | null
): Record<string, ProbeSnapshot> {
  if (!validNodeIds) return map;
  const filtered: Record<string, ProbeSnapshot> = {};
  for (const [nodeId, snap] of Object.entries(map)) {
    if (validNodeIds.has(nodeId)) {
      filtered[nodeId] = snap;
    }
  }
  return filtered;
}

/**
 * Safely reconcile an incoming probe snapshot table against newer in-memory snapshots
 * (e.g. from concurrent `probe-progress` events) without rolling back fresher results
 * or resurrecting nodes deleted in the authoritative node list.
 */
function mergeProbeSnapshotMapSafely(
  prevMap: Record<string, ProbeSnapshot>,
  incomingMap: Record<string, ProbeSnapshot>,
  validNodeIds: ReadonlySet<string> | null,
  latencyProbeIds: ReadonlySet<string>
): Record<string, ProbeSnapshot> {
  const next: Record<string, ProbeSnapshot> = {};
  const allKeys = new Set<string>([
    ...Object.keys(prevMap),
    ...Object.keys(incomingMap),
  ]);
  for (const nodeId of allKeys) {
    if (validNodeIds && !validNodeIds.has(nodeId)) {
      continue;
    }
    const prevSnap = prevMap[nodeId];
    const incSnap = incomingMap[nodeId];
    if (prevSnap && incSnap) {
      const prevTs = getProbeSnapshotFreshnessMs(prevSnap);
      const incTs = getProbeSnapshotFreshnessMs(incSnap);
      next[nodeId] =
        prevTs >= incTs
          ? mergeProbeSnapshotSafe(incSnap, prevSnap, { latencyProbeIds })
          : mergeProbeSnapshotSafe(prevSnap, incSnap, { latencyProbeIds });
    } else if (prevSnap) {
      next[nodeId] = prevSnap;
    } else if (incSnap) {
      next[nodeId] = incSnap;
    }
  }
  return next;
}

export interface BootstrapDeps {
  setNav: (nav: NavRouteId) => void;
  refreshRuntime: () => Promise<CoreRuntimeInfo | null>;
  refreshGlobalPreAccelStatus: () => Promise<GlobalPreAccelStatus>;
  refreshPendingUpdate: () => Promise<PendingUpdatePromptDto | null>;
  loadGeodataStatus: (force?: boolean) => Promise<void>;
  openTunAdminPrompt: (reason?: string | null) => void;
  pollLiveCaptureIfActive: () => void;
  disposeProbeRuntime: () => void;
  disposeCaptureRuntime: () => void;
  resetPreAccelRuntime: () => void;
}

export function createStoreBootstrap(core: StoreCore, deps: BootstrapDeps) {
  let disposeTraffic: (() => void) | null = null;
  let disposeRuntime: (() => void) | null = null;
  let disposeProbeProgress: (() => void) | null = null;
  let disposeStrategySwitch: (() => void) | null = null;
  let disposeConfigUpdate: (() => void) | null = null;
  let disposeTunNeedsAdmin: (() => void) | null = null;
  let disposeUpdateReady: (() => void) | null = null;
  let disposeGroupsUpdated: (() => void) | null = null;
  let disposeRelaysUpdated: (() => void) | null = null;
  let disposeNodesUpdated: (() => void) | null = null;
  let disposeSubscriptionsUpdated: (() => void) | null = null;
  let disposeAccountGuard: (() => void) | null = null;
  let disposeNavigate: (() => void) | null = null;

  let groupsRefreshDebounceTimer: number | null = null;
  let groupsConflictReconcileTimer: ReturnType<typeof setTimeout> | null = null;
  let groupsConflictRetryCount = 0;
  const MAX_GROUPS_CONFLICT_RETRIES = 2;
  let relaysRefreshDebounceTimer: number | null = null;
  let nodesRefreshDebounceTimer: number | null = null;
  let subscriptionsRefreshDebounceTimer: number | null = null;
  let groupsRefreshSeq = 0;
  let relaysRefreshSeq = 0;
  let nodesRefreshSeq = 0;
  let subscriptionsRefreshSeq = 0;
  let strategySwitchRefreshSeq = 0;
  let themeClockTimer: number | null = null;
  let trafficBackfillInFlight = false;
  let lastAutoTrafficBackfillAt = 0;
  let lastFocusRuntimeRefreshAt = 0;
  let globalPreAccelDirtyWhileHidden = false;

  const probeBatcher = createProbeProgressBatcher(core);

  function clearGroupsConflictReconcileTimer(): void {
    if (groupsConflictReconcileTimer !== null) {
      clearTimeout(groupsConflictReconcileTimer);
      groupsConflictReconcileTimer = null;
    }
  }

  function runGroupsRefreshNow(): void {
    clearGroupsConflictReconcileTimer();
    const mySeq = ++groupsRefreshSeq;
    const startGroupsVer = core.getDomainVersion("groups");
    const baselineGroups = core.getState().groups;
    void catcloudApi
      .listGroups()
      .then((latestGroups) => {
        if (!core.isBootStarted() || mySeq !== groupsRefreshSeq) {
          return;
        }
        if (core.getDomainVersion("groups") === startGroupsVer) {
          groupsConflictRetryCount = 0;
          core.setState((prev) => ({ ...prev, groups: latestGroups }));
          return;
        }

        // Version conflict: preserve locally edited/created/deleted groups while immediately
        // merging unrelated groups updated in another window, then schedule a bounded follow-up
        // full readback once local edits settle.
        let hadLocalConflict = false;
        core.setState((prev) => {
          const reconciled = mergeGroupsPreservingLocalEdits(
            baselineGroups,
            prev.groups,
            latestGroups
          );
          hadLocalConflict = reconciled.hadLocalConflict;
          return { ...prev, groups: reconciled.merged };
        });

        if (hadLocalConflict && groupsConflictRetryCount < MAX_GROUPS_CONFLICT_RETRIES) {
          groupsConflictRetryCount += 1;
          clearGroupsConflictReconcileTimer();
          groupsConflictReconcileTimer = setTimeout(() => {
            groupsConflictReconcileTimer = null;
            if (!core.isBootStarted()) return;
            runGroupsRefreshNow();
          }, 180);
        } else if (!hadLocalConflict) {
          groupsConflictRetryCount = 0;
        }
      })
      .catch(() => {
        /* ignore transient cross-window group refresh error */
      });
  }

  function scheduleGroupsRefresh(): void {
    groupsConflictRetryCount = 0;
    clearGroupsConflictReconcileTimer();
    if (typeof window === "undefined") {
      runGroupsRefreshNow();
      return;
    }
    if (groupsRefreshDebounceTimer !== null) {
      window.clearTimeout(groupsRefreshDebounceTimer);
    }
    groupsRefreshDebounceTimer = window.setTimeout(() => {
      groupsRefreshDebounceTimer = null;
      runGroupsRefreshNow();
    }, 100);
  }

  function scheduleRelaysRefresh(): void {
    if (typeof window === "undefined") {
      const mySeq = ++relaysRefreshSeq;
      void catcloudApi
        .listPreAccelRelays()
        .then((latestRelays) => {
          if (!core.isBootStarted() || mySeq !== relaysRefreshSeq) return;
          core.setState((prev) => ({ ...prev, preAccelRelays: latestRelays }));
        })
        .catch(() => {
          /* ignore transient cross-window relay refresh error */
        });
      return;
    }
    if (relaysRefreshDebounceTimer !== null) {
      window.clearTimeout(relaysRefreshDebounceTimer);
    }
    relaysRefreshDebounceTimer = window.setTimeout(() => {
      relaysRefreshDebounceTimer = null;
      const mySeq = ++relaysRefreshSeq;
      void catcloudApi
        .listPreAccelRelays()
        .then((latestRelays) => {
          if (!core.isBootStarted() || mySeq !== relaysRefreshSeq) return;
          core.setState((prev) => ({ ...prev, preAccelRelays: latestRelays }));
        })
        .catch(() => {
          /* ignore transient cross-window relay refresh error */
        });
    }, 100);
  }

  function runNodesRefreshNow(): void {
    const mySeq = ++nodesRefreshSeq;
    const startSubsVer = core.getDomainVersion("subscriptions");
    const startProbesVer = core.getDomainVersion("probes");
    void Promise.allSettled([
      catcloudApi.listNodes(),
      catcloudApi.listSubscriptions(),
      catcloudApi.listProbeSnapshots(),
      deps.refreshRuntime(),
    ]).then(([nodesRes, subsRes, probesRes]) => {
      if (!core.isBootStarted() || mySeq !== nodesRefreshSeq) return;
      const subsUnchanged = core.getDomainVersion("subscriptions") === startSubsVer;
      const probesUnchanged = core.getDomainVersion("probes") === startProbesVer;
      const knownLatencyIds = core.getKnownLatencyProbeIds();
      core.setState((prev) => {
        const nextNodes = nodesRes.status === "fulfilled" ? nodesRes.value : prev.nodes;
        const validNodeIds =
          nodesRes.status === "fulfilled"
            ? new Set(nextNodes.map((n) => n.id))
            : null;
        const nextSubs =
          subsRes.status === "fulfilled" && subsUnchanged
            ? subsRes.value
            : prev.subscriptions;
        let nextProbes = prev.probes;
        if (probesRes.status === "fulfilled") {
          nextProbes = probesUnchanged
            ? filterProbeMapByValidNodes(probesRes.value, validNodeIds)
            : mergeProbeSnapshotMapSafely(
                prev.probes,
                probesRes.value,
                validNodeIds,
                knownLatencyIds
              );
        } else if (validNodeIds) {
          nextProbes = filterProbeMapByValidNodes(prev.probes, validNodeIds);
        }
        return {
          ...prev,
          nodes: nextNodes,
          subscriptions: nextSubs,
          probes: nextProbes,
        };
      });
    });
  }

  function scheduleNodesRefresh(): void {
    if (typeof window === "undefined") {
      runNodesRefreshNow();
      return;
    }
    if (nodesRefreshDebounceTimer !== null) {
      window.clearTimeout(nodesRefreshDebounceTimer);
    }
    nodesRefreshDebounceTimer = window.setTimeout(() => {
      nodesRefreshDebounceTimer = null;
      runNodesRefreshNow();
    }, 200);
  }

  function scheduleSubscriptionsRefresh(): void {
    const runNow = () => {
      const mySeq = ++subscriptionsRefreshSeq;
      const startSubsVer = core.getDomainVersion("subscriptions");
      void catcloudApi
        .listSubscriptions()
        .then((latestSubs) => {
          if (
            !core.isBootStarted() ||
            mySeq !== subscriptionsRefreshSeq ||
            core.getDomainVersion("subscriptions") !== startSubsVer
          ) {
            return;
          }
          core.setState((prev) => ({ ...prev, subscriptions: latestSubs }));
        })
        .catch(() => {
          /* ignore transient lightweight subscription refresh error */
        });
    };
    if (typeof window === "undefined") {
      runNow();
      return;
    }
    if (subscriptionsRefreshDebounceTimer !== null) {
      window.clearTimeout(subscriptionsRefreshDebounceTimer);
    }
    subscriptionsRefreshDebounceTimer = window.setTimeout(() => {
      subscriptionsRefreshDebounceTimer = null;
      runNow();
    }, 100);
  }

  function syncResolvedThemeFromClock(): void {
    const cur = core.getState();
    const p = cur.config.personalization;
    const resolved = resolveThemeBySchedule(p.theme_mode, p.theme_schedule);
    applyPersonalizationToDom(resolved, p, cur.windowMode);
    if (resolved !== cur.resolvedTheme) {
      core.setState((prev) => ({ ...prev, resolvedTheme: resolved }));
    }
  }

  async function backfillTrafficHistory(coreRunning: boolean): Promise<void> {
    if (!isTauriEnv() || !coreRunning || trafficBackfillInFlight) return;
    trafficBackfillInFlight = true;
    const startEpoch = core.getTrafficSessionEpoch();
    try {
      const history = await catcloudApi.getTrafficHistory();
      if (
        !core.isBootStarted() ||
        !core.getState().runtime.running ||
        core.getTrafficSessionEpoch() !== startEpoch
      ) {
        return;
      }
      if (history.length === 0) {
        lastAutoTrafficBackfillAt = 0;
        return;
      }
      lastAutoTrafficBackfillAt = Date.now();

      const trafficBuffer = core.getTrafficBuffer();
      const merged = new Map<number, { up: number; down: number; ts: number }>();
      for (const pt of history) {
        if (pt.timestamp_ms > 0) {
          merged.set(pt.timestamp_ms, {
            up: pt.up_bps,
            down: pt.down_bps,
            ts: pt.timestamp_ms,
          });
        }
      }
      const existingLen = trafficBuffer.length;
      for (let i = 0; i < existingLen; i++) {
        const ts = trafficBuffer.tsAt(i);
        if (ts > 0) {
          merged.set(ts, {
            up: trafficBuffer.upAt(i),
            down: trafficBuffer.downAt(i),
            ts,
          });
        }
      }
      const sorted = Array.from(merged.values()).sort((a, b) => a.ts - b.ts);
      const tailSlice =
        sorted.length > TRAFFIC_HISTORY_CAPACITY
          ? sorted.slice(sorted.length - TRAFFIC_HISTORY_CAPACITY)
          : sorted;
      trafficBuffer.clear();
      for (const pt of tailSlice) {
        trafficBuffer.push(pt.up, pt.down, pt.ts);
      }
      const lastHist = history[history.length - 1];
      const newest = tailSlice[tailSlice.length - 1];
      const latestLive = core.getLatestTraffic();
      const hasNewerLive = latestLive.timestamp_ms > lastHist.timestamp_ms;
      const nextLatest = hasNewerLive
        ? {
            ...latestLive,
            up_bps: newest ? newest.up : latestLive.up_bps,
            down_bps: newest ? newest.down : latestLive.down_bps,
            timestamp_ms: newest ? newest.ts : latestLive.timestamp_ms,
          }
        : {
            ...latestLive,
            up_bps: newest ? newest.up : lastHist.up_bps,
            down_bps: newest ? newest.down : lastHist.down_bps,
            up_total_bytes: lastHist.up_total_bytes || latestLive.up_total_bytes,
            down_total_bytes: lastHist.down_total_bytes || latestLive.down_total_bytes,
            connections: lastHist.connections,
            tunnel_connections: lastHist.tunnel_connections ?? 0,
            memory_mb: lastHist.memory_mb,
            timestamp_ms: newest ? newest.ts : lastHist.timestamp_ms,
          };
      core.commitBackfilledTraffic(nextLatest);
    } catch {
      lastAutoTrafficBackfillAt = 0;
      /* ignore optional history backfill failure on older backend */
    } finally {
      trafficBackfillInFlight = false;
    }
  }

  function handleHashChange(): void {
    const nextWindowMode = detectWindowModeFromLocation();
    const nextNav = detectNavFromHash();
    core.setState((prev) => ({
      ...prev,
      windowMode: nextWindowMode,
      activeNav: nextWindowMode === "main" ? nextNav : prev.activeNav,
    }));
    const cur = core.getState();
    applyPersonalizationToDom(cur.resolvedTheme, cur.config.personalization, nextWindowMode);
  }

  function triggerThrottledTrafficBackfill(): void {
    if (!isTauriEnv() || !core.isBootStarted() || !core.getState().runtime.running) {
      return;
    }
    const now = Date.now();
    if (!canTriggerAutoTrafficBackfill(lastAutoTrafficBackfillAt, now)) {
      return;
    }
    void backfillTrafficHistory(true);
  }

  /**
   * Focus restoration guard (complements `visibilitychange` on Windows WebView2 where
   * restoring a minimized/tray-hidden window may fire `focus` without firing `visibilitychange`):
   * flush deferred updates (including hidden-period gaps), reconcile runtime if the core was
   * started via tray while hidden, and backfill backend traffic ring buffer when empty or stale.
   */
  function handleWindowFocus(): void {
    if (core.isDocumentHidden() || !core.isBootStarted()) {
      return;
    }
    core.flushHiddenPending();
    if (!isTauriEnv()) {
      return;
    }
    const now = Date.now();
    if (now - lastFocusRuntimeRefreshAt < 3_000) {
      if (core.getState().runtime.running) {
        const buf = core.getTrafficBuffer();
        const lastTs = buf.length > 0 ? buf.tsAt(buf.length - 1) : 0;
        if (buf.length === 0 || isTrafficTailStaleOnFocus(lastTs, now)) {
          triggerThrottledTrafficBackfill();
        }
      }
      return;
    }
    lastFocusRuntimeRefreshAt = now;
    void (async () => {
      const latestRuntime = await deps.refreshRuntime();
      if (!core.isBootStarted()) return;
      if (core.getState().windowMode === "main") {
        void deps.refreshGlobalPreAccelStatus();
      }
      const isRunning = latestRuntime
        ? latestRuntime.running
        : core.getState().runtime.running;
      if (isRunning) {
        const buf = core.getTrafficBuffer();
        const lastTs = buf.length > 0 ? buf.tsAt(buf.length - 1) : 0;
        if (buf.length === 0 || isTrafficTailStaleOnFocus(lastTs, Date.now())) {
          void backfillTrafficHistory(true);
        }
      }
    })();
  }

  /**
   * Visibility restoration guard:
   * 1. Immediately flush hidden-period pending state and re-emit traffic for canvas repaint.
   * 2. Actively call `refreshRuntime()` (`catcloudApi.getRuntimeInfo()`) to recover any
   *    backend suppressed runtime snapshots, then backfill traffic history based on the
   *    LATEST `runtime.running`.
   * 3. Trigger an immediate `pollOnce()` if a live capture session is active.
   * Wallpaper CSS variables are never torn down while hidden (no solid-color flash on restore).
   */
  function handleVisibilityChange(): void {
    if (typeof document === "undefined" || document.visibilityState !== "visible") {
      return;
    }

    // 1. Flush deferred state & traffic updates accumulated while hidden
    core.flushHiddenPending();
    syncResolvedThemeFromClock();
    core.emitTraffic();

    // 2. Actively refresh runtime from backend & backfill traffic based on latest running state
    if (isTauriEnv()) {
      void (async () => {
        const latestRuntime = await deps.refreshRuntime();
        if (!core.isBootStarted()) return;
        const isRunning = latestRuntime
          ? latestRuntime.running
          : core.getState().runtime.running;
        if (isRunning) {
          void backfillTrafficHistory(true);
        }
        if (globalPreAccelDirtyWhileHidden && core.getState().windowMode === "main") {
          globalPreAccelDirtyWhileHidden = false;
          void deps.refreshGlobalPreAccelStatus();
        }
      })();
    }

    // 3. Resume active live capture session immediately
    deps.pollLiveCaptureIfActive();
  }

  function handleStorageSync(ev: StorageEvent): void {
    if (ev.key !== UI_PREFS_STORAGE_KEY || !ev.newValue) return;
    try {
      const parsed = JSON.parse(ev.newValue) as Partial<AppConfig["personalization"]>;
      if (!parsed || typeof parsed !== "object") return;
      const cur = core.getState();
      const nextPersonalization: AppConfig["personalization"] = {
        ...cur.config.personalization,
        ...parsed,
        theme_schedule: parsed.theme_schedule
          ? { ...cur.config.personalization.theme_schedule, ...parsed.theme_schedule }
          : cur.config.personalization.theme_schedule,
      };
      const nextConfig: AppConfig = {
        ...cur.config,
        personalization: nextPersonalization,
      };
      const resolved = resolveThemeBySchedule(
        nextPersonalization.theme_mode,
        nextPersonalization.theme_schedule
      );
      applyPersonalizationToDom(resolved, nextPersonalization, cur.windowMode);
      core.setState((prev) => ({
        ...prev,
        config: nextConfig,
        resolvedTheme: resolved,
      }));
    } catch {
      /* ignore malformed storage sync payload */
    }
  }

  async function hydrateFromBackend(): Promise<void> {
    const inDesktop = isTauriEnv();
    const initialSnap = core.getState();
    const isMainWindow = initialSnap.windowMode === "main";
    const startRuntimeVer = core.getDomainVersion("runtime");
    const startGroupsVer = core.getDomainVersion("groups");
    const baselineGroups = initialSnap.groups;
    const startSubsVer = core.getDomainVersion("subscriptions");
    const startProbesVer = core.getDomainVersion("probes");
    // Never fire outbound network requests (exit IP / site checks) on startup in desktop mode
    // so launching the app consumes 0 B of unexpected traffic until the user explicitly requests a check.
    const results = await Promise.allSettled([
      catcloudApi.getConfig(),
      catcloudApi.getRuntimeInfo(),
      catcloudApi.listGroups(),
      catcloudApi.listNodes(),
      catcloudApi.listProbeSnapshots(),
      catcloudApi.listProbeDefinitions(),
      catcloudApi.listSubscriptions(),
      catcloudApi.listPreAccelRelays(),
      catcloudApi.getFullConfig(),
      catcloudApi.getGlobalPreAccelStatus(),
      inDesktop ? Promise.resolve(null) : catcloudApi.getExitIpInfo(),
      inDesktop ? Promise.resolve(null) : catcloudApi.checkQuickSites(),
      isMainWindow ? catcloudApi.getPendingStagedUpdate() : Promise.resolve(null),
      catcloudApi.getAccountGuardStatus(),
    ]);

    const [
      cfgRes,
      runtimeRes,
      groupsRes,
      nodesRes,
      probesRes,
      probeDefsRes,
      subsRes,
      relaysRes,
      fullCfgRes,
      globalPreAccelRes,
      exitIpRes,
      quickSitesRes,
      pendingUpdateRes,
      accountGuardRes,
    ] = results;

    if (probeDefsRes.status === "fulfilled" && Array.isArray(probeDefsRes.value)) {
      core.syncKnownLatencyProbeIds(probeDefsRes.value);
    }

    const state = core.getState();
    const configHydratedOk = cfgRes.status === "fulfilled";
    const cfg = configHydratedOk ? cfgRes.value : state.config;
    const pendingOnboardingSync = hasPendingOnboardingSync();
    if (
      configHydratedOk &&
      cfg.personalization.onboarding_completed === true &&
      pendingOnboardingSync
    ) {
      setPendingOnboardingSync(false);
    }
    const effectiveOnboardingCompleted =
      cfg.personalization.onboarding_completed === true || pendingOnboardingSync;
    if (
      configHydratedOk &&
      pendingOnboardingSync &&
      cfg.personalization.onboarding_completed !== true
    ) {
      void catcloudApi
        .markOnboardingCompleted()
        .then(() => {
          setPendingOnboardingSync(false);
        })
        .catch(() => {
          /* keep pending sync flag until backend write succeeds */
        });
    }
    const hydratedAutoDownload =
      typeof cfg.update?.auto_download === "boolean"
        ? cfg.update.auto_download
        : fullCfgRes.status === "fulfilled" &&
            typeof fullCfgRes.value?.update?.auto_download === "boolean"
          ? fullCfgRes.value.update.auto_download
          : (state.config.update.auto_download ?? true);
    const hydratedSkippedVersion =
      cfg.update?.skipped_version !== undefined
        ? cfg.update.skipped_version
        : fullCfgRes.status === "fulfilled" &&
            fullCfgRes.value?.update?.skipped_version !== undefined
          ? fullCfgRes.value.update.skipped_version
          : (state.config.update.skipped_version ?? null);
    const hydratedMinimizeToTray =
      fullCfgRes.status === "fulfilled" &&
      fullCfgRes.value?.behavior?.minimize_to_tray_on_close !== undefined
        ? fullCfgRes.value.behavior.minimize_to_tray_on_close
        : (cfg.behavior?.minimize_to_tray_on_close ??
          state.config.behavior?.minimize_to_tray_on_close ??
          true);
    const mergedConfig: AppConfig = inDesktop
      ? {
          ...cfg,
          behavior: {
            ...cfg.behavior,
            minimize_to_tray_on_close: hydratedMinimizeToTray,
          },
          update: {
            ...cfg.update,
            auto_download: hydratedAutoDownload,
            skipped_version: hydratedSkippedVersion,
          },
          personalization: {
            ...cfg.personalization,
            onboarding_completed: effectiveOnboardingCompleted,
          },
        }
      : {
          ...cfg,
          behavior: {
            ...cfg.behavior,
            minimize_to_tray_on_close: hydratedMinimizeToTray,
          },
          update: {
            ...cfg.update,
            auto_download: hydratedAutoDownload,
            skipped_version: hydratedSkippedVersion,
          },
          personalization: {
            ...cfg.personalization,
            ...loadCachedUiPrefs(),
            ...(effectiveOnboardingCompleted ? { onboarding_completed: true } : {}),
          },
        };

    const resolved = resolveThemeBySchedule(
      mergedConfig.personalization.theme_mode,
      mergedConfig.personalization.theme_schedule
    );
    applyPersonalizationToDom(resolved, mergedConfig.personalization, state.windowMode);

    let hydratedSites: SiteCheckItem[] = state.quickSites;
    if (
      !inDesktop &&
      quickSitesRes.status === "fulfilled" &&
      Array.isArray(quickSitesRes.value)
    ) {
      hydratedSites = quickSitesRes.value;
    } else if (
      inDesktop &&
      fullCfgRes.status === "fulfilled" &&
      fullCfgRes.value &&
      Array.isArray(fullCfgRes.value.core_runtime?.quick_check_sites)
    ) {
      const existingById = new Map(state.quickSites.map((s) => [s.id, s]));
      hydratedSites = fullCfgRes.value.core_runtime.quick_check_sites.map((s) => {
        const prev = existingById.get(s.id);
        return {
          id: s.id,
          name: s.name,
          url: s.url,
          latency_ms: prev?.latency_ms ?? null,
          ok: prev?.ok ?? null,
        };
      });
    }

    let startupNav: NavRouteId | null = null;
    if (
      !core.isStartupPageApplied() &&
      !core.isUserNavigatedManually() &&
      state.windowMode === "main" &&
      !hasExplicitRouteHash() &&
      fullCfgRes.status === "fulfilled" &&
      fullCfgRes.value
    ) {
      const rawStartup = fullCfgRes.value.behavior?.startup_page?.trim().toLowerCase();
      const mappedStartup = rawStartup === "speedtest" ? "nodes" : rawStartup;
      if (mappedStartup && VALID_ROUTES.has(mappedStartup as NavRouteId)) {
        startupNav = mappedStartup as NavRouteId;
      }
    }
    core.setStartupPageApplied(true);

    const groupsVersionUnchanged = core.getDomainVersion("groups") === startGroupsVer;
    const subsVersionUnchanged = core.getDomainVersion("subscriptions") === startSubsVer;
    const probesVersionUnchanged = core.getDomainVersion("probes") === startProbesVer;

    const resolvedGroups =
      groupsRes.status === "fulfilled" && groupsVersionUnchanged
        ? groupsRes.value
        : state.groups;
    const resolvedNodes = nodesRes.status === "fulfilled" ? nodesRes.value : state.nodes;
    const resolvedSubs =
      subsRes.status === "fulfilled" && subsVersionUnchanged
        ? subsRes.value
        : state.subscriptions;
    const resolvedRelays =
      relaysRes.status === "fulfilled" ? relaysRes.value : state.preAccelRelays;
    const hasExistingUserData =
      resolvedNodes.length > 0 ||
      resolvedSubs.length > 0 ||
      resolvedRelays.length > 0 ||
      resolvedGroups.length > 0;
    const forcePreviewOnboarding =
      !inDesktop &&
      typeof window !== "undefined" &&
      new URLSearchParams(window.location.search).get("onboarding") === "1";
    const alreadyCompletedOnboarding = mergedConfig.personalization.onboarding_completed === true;
    const shouldAutoSkipOnboarding =
      !forcePreviewOnboarding && !alreadyCompletedOnboarding && hasExistingUserData;

    const hasAuthoritativePendingUpdate =
      isMainWindow && pendingUpdateRes.status === "fulfilled";
    const authoritativePendingUpdate = hasAuthoritativePendingUpdate
      ? pendingUpdateRes.value
      : null;
    const hydratedGeoRuleContext =
      fullCfgRes.status === "fulfilled" && fullCfgRes.value
        ? {
            domesticDirectEnabled:
              fullCfgRes.value.rules_override?.domestic_direct_enabled ?? true,
            customRulesOnly: Boolean(fullCfgRes.value.rules_override?.custom_rules_only),
            geodataMode: Boolean(fullCfgRes.value.geodata_mode),
          }
        : null;

    const knownLatencyIds = core.getKnownLatencyProbeIds();

    core.setState((prev) => {
      const effectiveRuntime =
        runtimeRes.status === "fulfilled" &&
        core.getDomainVersion("runtime") === startRuntimeVer
          ? normalizeCoreRuntimeInfo(runtimeRes.value)
          : prev.runtime;
      const effectiveGroups =
        groupsRes.status === "fulfilled"
          ? core.getDomainVersion("groups") === startGroupsVer
            ? groupsRes.value
            : mergeGroupsPreservingLocalEdits(baselineGroups, prev.groups, groupsRes.value).merged
          : prev.groups;
      const effectiveSubs =
        subsRes.status === "fulfilled" &&
        core.getDomainVersion("subscriptions") === startSubsVer
          ? subsRes.value
          : prev.subscriptions;
      const effectiveNodes =
        nodesRes.status === "fulfilled" ? nodesRes.value : prev.nodes;
      const validNodeIds =
        nodesRes.status === "fulfilled"
          ? new Set(effectiveNodes.map((n) => n.id))
          : null;
      const effectiveProbes =
        probesRes.status === "fulfilled"
          ? probesVersionUnchanged && core.getDomainVersion("probes") === startProbesVer
            ? filterProbeMapByValidNodes(probesRes.value, validNodeIds)
            : mergeProbeSnapshotMapSafely(
                prev.probes,
                probesRes.value,
                validNodeIds,
                knownLatencyIds
              )
          : prev.probes;

      const resolvedPendingUpdate = hasAuthoritativePendingUpdate
        ? authoritativePendingUpdate
        : prev.pendingUpdate;
      const shouldOpenUpdateModal =
        isMainWindow &&
        resolvedPendingUpdate !== null &&
        !resolvedPendingUpdate.silent_badge_only &&
        (!resolvedPendingUpdate.dismissed_in_session ||
          (!inDesktop && hasPreviewUpdateModalFlag()));
      const resolvedUpdateModalVisible =
        resolvedPendingUpdate === null
          ? false
          : prev.updateModalVisible || shouldOpenUpdateModal;
      return {
        ...prev,
        initialized: true,
        onboardingHydratedOk: prev.onboardingHydratedOk || configHydratedOk,
        activeNav: startupNav ?? prev.activeNav,
        config: alignConfigWithRuntimeTun(mergedConfig, effectiveRuntime),
        geoRuleContext: hydratedGeoRuleContext ?? prev.geoRuleContext,
        resolvedTheme: resolved,
        runtime: effectiveRuntime,
        groups: effectiveGroups,
        nodes: effectiveNodes,
        probes: effectiveProbes,
        subscriptions: effectiveSubs,
        preAccelRelays: resolvedRelays,
        globalPreAccel:
          globalPreAccelRes.status === "fulfilled"
            ? globalPreAccelRes.value
            : prev.globalPreAccel,
        exitIp:
          !inDesktop && exitIpRes.status === "fulfilled" && exitIpRes.value
            ? exitIpRes.value
            : prev.exitIp,
        quickSites: hydratedSites,
        onboardingAutoSkipped: prev.onboardingAutoSkipped || shouldAutoSkipOnboarding,
        onboardingModalOpen: prev.onboardingModalOpen || forcePreviewOnboarding,
        pendingUpdate: resolvedPendingUpdate,
        updateModalVisible: resolvedUpdateModalVisible,
        accountGuard:
          accountGuardRes.status === "fulfilled" && accountGuardRes.value
            ? normalizeAccountGuardStatus(accountGuardRes.value)
            : prev.accountGuard,
      };
    });

    // Backfill backend 10-minute traffic ring buffer AFTER writing `effectiveRuntime` into store
    // state so `backfillTrafficHistory`'s `runtime.running` guard sees the authoritative running
    // flag immediately when a tray-hidden window is rebuilt from scratch.
    if (inDesktop && core.getState().runtime.running) {
      void backfillTrafficHistory(true);
    }

    // Resolve local wallpaper after hydrated config is written to state so the
    // path-consistency check in ensureLocalWallpaperLoaded matches immediately.
    if (core.getState().windowMode !== "capsule") {
      void core.syncWallpaperForConfig(
        mergedConfig.personalization.wallpaper_path,
        resolved,
        mergedConfig.personalization,
        core.getState().windowMode
      );
    }
  }

  function init(): void {
    if (core.isBootStarted()) return;
    core.setBootStarted(true);
    core.registerProbeBatchFlusher(probeBatcher.flush);
    core.registerTrafficGapHandler(() => {
      triggerThrottledTrafficBackfill();
    });

    const initState = core.getState();
    applyPersonalizationToDom(
      initState.resolvedTheme,
      initState.config.personalization,
      initState.windowMode
    );

    clearGroupsConflictReconcileTimer();
    groupsConflictRetryCount = 0;

    if (typeof window !== "undefined") {
      window.addEventListener("hashchange", handleHashChange);
      window.addEventListener("storage", handleStorageSync);
      window.addEventListener("focus", handleWindowFocus);
      document.addEventListener("visibilitychange", handleVisibilityChange);

      themeClockTimer = window.setInterval(() => {
        if (
          document.visibilityState === "visible" &&
          core.getState().config.personalization.theme_mode === "auto_time"
        ) {
          syncResolvedThemeFromClock();
        }
      }, 30_000);
    }

    disposeTraffic = catcloudApi.subscribeTraffic((sample) => {
      core.recordLiveTrafficSample(sample);
    });

    disposeRuntime = catcloudApi.subscribeRuntimeUpdate((rawInfo) => {
      const info = normalizeCoreRuntimeInfo(rawInfo);
      const currentState = core.getState();
      const wasRunning = currentState.runtime.running;
      if (wasRunning && !info.running) {
        // Core stopped: append clean 0 B/s landing sample & zero live speeds
        core.recordTrafficStopSample(false);
      } else if (!wasRunning && info.running) {
        // Fresh core session started: clear previous session's stale buffer
        core.resetTrafficSession(false);
      }
      const globalStateChanged =
        info.global_preaccel_active !== currentState.runtime.global_preaccel_active ||
        info.global_windivert_active !== currentState.runtime.global_windivert_active ||
        info.global_preaccel_mode !== currentState.runtime.global_preaccel_mode ||
        info.global_preaccel_socks_port !== currentState.runtime.global_preaccel_socks_port ||
        info.preaccel_install_state !== currentState.runtime.preaccel_install_state ||
        info.global_preaccel_verify_state !== currentState.runtime.global_preaccel_verify_state ||
        info.global_preaccel_verify_ms !== currentState.runtime.global_preaccel_verify_ms;
      const hasGlobalRuntimePatch =
        info.global_preaccel_active !== undefined ||
        info.global_windivert_active !== undefined ||
        info.global_preaccel_mode !== undefined ||
        info.global_preaccel_socks_port !== undefined ||
        info.global_preaccel_connections !== undefined ||
        info.preaccel_install_state !== undefined ||
        info.global_preaccel_verify_state !== undefined ||
        info.global_preaccel_verify_ms !== undefined;

      core.setStateDeferredIfHidden((prev) => {
        const nextRunning = info.global_preaccel_active ?? prev.globalPreAccel.running;
        const nextMode = info.global_preaccel_mode ?? prev.globalPreAccel.mode;
        const nextWinDivertActive =
          info.global_windivert_active !== undefined
            ? Boolean(info.global_windivert_active)
            : Boolean(nextRunning && nextMode === "windivert");
        const nextInstallState =
          info.preaccel_install_state !== undefined
            ? normalizePreAccelInstallState(info.preaccel_install_state)
            : prev.globalPreAccel.install_state;
        const nextVerifyState =
          info.global_preaccel_verify_state !== undefined
            ? normalizePreAccelVerifyState(info.global_preaccel_verify_state)
            : (prev.globalPreAccel.verify_state ?? "idle");
        const nextVerifyMs =
          info.global_preaccel_verify_ms !== undefined
            ? info.global_preaccel_verify_ms
            : (prev.globalPreAccel.verify_latency_ms ?? null);
        const nextTunConfigured =
          typeof info.tun_configured === "boolean"
            ? info.tun_configured
            : prev.runtime.tun_configured;
        const nextTunNeedsElevation =
          typeof info.tun_needs_elevation === "boolean"
            ? info.tun_needs_elevation
            : typeof nextTunConfigured === "boolean"
              ? nextTunConfigured && !info.tun_admin_ready
              : prev.runtime.tun_needs_elevation;
        return {
          ...prev,
          config: alignConfigWithRuntimeTun(prev.config, info),
          runtime: {
            ...info,
            tun_configured: nextTunConfigured,
            tun_needs_elevation: nextTunNeedsElevation,
            tun_privilege_source:
              info.tun_privilege_source ?? prev.runtime.tun_privilege_source,
            tun_service_status:
              info.tun_service_status ?? prev.runtime.tun_service_status,
            tun_service_available:
              info.tun_service_available !== undefined
                ? info.tun_service_available
                : prev.runtime.tun_service_available,
            tun_service_version:
              info.tun_service_version !== undefined
                ? info.tun_service_version
                : prev.runtime.tun_service_version,
            global_windivert_active: nextWinDivertActive,
            preaccel_install_state:
              info.preaccel_install_state ?? prev.runtime.preaccel_install_state,
            global_preaccel_verify_state:
              info.global_preaccel_verify_state ?? prev.runtime.global_preaccel_verify_state,
            global_preaccel_verify_ms:
              info.global_preaccel_verify_ms !== undefined
                ? info.global_preaccel_verify_ms
                : prev.runtime.global_preaccel_verify_ms,
            preaccel_effective_carrier:
              info.preaccel_effective_carrier ?? prev.runtime.preaccel_effective_carrier,
            standalone_tunnel_suspended_for_tun:
              info.standalone_tunnel_suspended_for_tun !== undefined
                ? info.standalone_tunnel_suspended_for_tun
                : prev.runtime.standalone_tunnel_suspended_for_tun,
            dns_tls_diagnostics:
              info.dns_tls_diagnostics !== undefined
                ? info.dns_tls_diagnostics
                : prev.runtime.dns_tls_diagnostics,
            node_health_hints: info.node_health_hints ?? prev.runtime.node_health_hints,
          },
          globalPreAccel: hasGlobalRuntimePatch
            ? {
                ...prev.globalPreAccel,
                running: nextRunning,
                mode: nextMode,
                is_windivert_active: nextWinDivertActive,
                install_state: nextInstallState,
                verify_state: nextVerifyState,
                verify_latency_ms: nextVerifyMs,
                socks_port:
                  info.global_preaccel_socks_port !== undefined
                    ? info.global_preaccel_socks_port
                    : prev.globalPreAccel.socks_port,
                active_connections:
                  info.global_preaccel_connections ?? prev.globalPreAccel.active_connections,
                process_stats: nextRunning ? prev.globalPreAccel.process_stats : [],
                accelerated_processes: nextRunning
                  ? prev.globalPreAccel.accelerated_processes
                  : [],
              }
            : prev.globalPreAccel,
        };
      });

      if (globalStateChanged && isTauriEnv() && core.getState().windowMode === "main") {
        if (core.isDocumentHidden()) {
          globalPreAccelDirtyWhileHidden = true;
        } else {
          void deps.refreshGlobalPreAccelStatus();
        }
      }
    });

    const unsubProbeProgress = catcloudApi.subscribeProbeProgress((ev) => {
      probeBatcher.push(ev);
    });

    disposeProbeProgress = () => {
      unsubProbeProgress();
      probeBatcher.dispose();
      core.registerProbeBatchFlusher(null);
    };

    disposeStrategySwitch = catcloudApi.subscribeStrategySwitch((ev) => {
      const rawGroupLabel = ev.group_name?.trim();
      const groupLabel = rawGroupLabel
        ? formatGroupDisplayName(rawGroupLabel)
        : "当前多选组";
      const rawToLabel = ev.to_node?.trim();
      const toLabel = rawToLabel ? formatNodeDisplayName(rawToLabel) : "最优节点";
      const rawReasonText = ev.reason?.trim();
      const reasonText = rawReasonText ? formatNodeDisplayName(rawReasonText) : "";
      const rawFromLabel = ev.from_node?.trim();
      const fromLabel = rawFromLabel ? formatNodeDisplayName(rawFromLabel) : "";
      const detail = reasonText
        ? reasonText
        : fromLabel
          ? `原节点 ${fromLabel} 异常`
          : "检测到原节点异常";

      core.pushToast(
        `智能策略已生效：「${groupLabel}」${detail}，已自动切换至 ${toLabel}`,
        "info",
        5000
      );

      const mySwitchSeq = ++strategySwitchRefreshSeq;
      const startRuntimeVer = core.getDomainVersion("runtime");
      const startGroupsVer = core.getDomainVersion("groups");
      const baselineGroups = core.getState().groups;

      void Promise.allSettled([
        catcloudApi.getRuntimeInfo(),
        catcloudApi.listGroups(),
      ]).then(([rtRes, groupsRes]) => {
        if (!core.isBootStarted() || mySwitchSeq !== strategySwitchRefreshSeq) return;
        const canApplyRuntime =
          rtRes.status === "fulfilled" &&
          core.getDomainVersion("runtime") === startRuntimeVer;
        const hasIncomingGroups = groupsRes.status === "fulfilled";
        if (!canApplyRuntime && !hasIncomingGroups) return;
        core.setState((prev) => {
          const nextRuntime = canApplyRuntime
            ? normalizeCoreRuntimeInfo(rtRes.value)
            : prev.runtime;
          const nextGroups = hasIncomingGroups
            ? core.getDomainVersion("groups") === startGroupsVer
              ? groupsRes.value
              : mergeGroupsPreservingLocalEdits(baselineGroups, prev.groups, groupsRes.value).merged
            : prev.groups;
          const routeChanged =
            canApplyRuntime && hasPrimaryRouteIdentityChanged(prev.runtime, nextRuntime);
          return {
            ...prev,
            runtime: nextRuntime,
            groups: nextGroups,
            exitIp: routeChanged
              ? buildPendingExitIp(nextRuntime.running)
              : prev.exitIp,
          };
        });
      });
    });

    disposeConfigUpdate = catcloudApi.subscribeConfigUpdate((incomingCfg) => {
      const state = core.getState();
      const mergedConfig = mergeIncomingAppConfig(incomingCfg, state.config);
      const resolved = resolveThemeBySchedule(
        mergedConfig.personalization.theme_mode,
        mergedConfig.personalization.theme_schedule
      );
      saveCachedUiPrefs(mergedConfig.personalization);
      applyPersonalizationToDom(resolved, mergedConfig.personalization, state.windowMode);

      const prevPreAccel = state.config.preaccel;
      const prevIncludePrerelease = Boolean(state.config.update.include_prerelease);
      const preAccelChanged =
        mergedConfig.preaccel.enabled !== prevPreAccel.enabled ||
        mergedConfig.preaccel.global_bypass_enabled !== prevPreAccel.global_bypass_enabled ||
        mergedConfig.preaccel.standalone_windivert_enabled !==
          prevPreAccel.standalone_windivert_enabled ||
        mergedConfig.preaccel.global_scope !== prevPreAccel.global_scope ||
        JSON.stringify(mergedConfig.preaccel.global_excluded_processes ?? []) !==
          JSON.stringify(prevPreAccel.global_excluded_processes ?? []);
      const includePrereleaseChanged =
        Boolean(mergedConfig.update.include_prerelease) !== prevIncludePrerelease;
      core.setState((prev) => ({
        ...prev,
        config: mergedConfig,
        resolvedTheme: resolved,
      }));
      if (state.windowMode !== "capsule") {
        void core.syncWallpaperForConfig(
          mergedConfig.personalization.wallpaper_path,
          resolved,
          mergedConfig.personalization,
          state.windowMode
        );
      }
      if (preAccelChanged && isTauriEnv() && state.windowMode === "main") {
        void deps.refreshGlobalPreAccelStatus();
      }
      if (includePrereleaseChanged && isTauriEnv() && state.windowMode === "main") {
        void deps.refreshPendingUpdate();
      }
      if (isTauriEnv() && state.windowMode === "main") {
        void catcloudApi
          .getFullConfig()
          .then((fullCfg) => {
            if (!core.isBootStarted() || !fullCfg) return;
            core.setState((prev) => ({
              ...prev,
              geoRuleContext: {
                domesticDirectEnabled:
                  fullCfg.rules_override?.domestic_direct_enabled ?? true,
                customRulesOnly: Boolean(fullCfg.rules_override?.custom_rules_only),
                geodataMode: Boolean(fullCfg.geodata_mode),
              },
            }));
          })
          .catch(() => {
            /* ignore transient full-config refresh error */
          });
      }
    });

    if (initState.windowMode === "main") {
      disposeUpdateReady = catcloudApi.subscribeUpdateReady((dto) => {
        if (core.getState().windowMode !== "main") return;
        core.setState((prev) => ({
          ...prev,
          pendingUpdate: dto,
          updateModalVisible:
            !dto.silent_badge_only && !dto.dismissed_in_session
              ? true
              : prev.updateModalVisible,
        }));
      });
    }

    disposeGroupsUpdated = catcloudApi.subscribeGroupsUpdated(() => {
      scheduleGroupsRefresh();
    });

    disposeRelaysUpdated = catcloudApi.subscribeRelaysUpdated(() => {
      scheduleRelaysRefresh();
    });

    disposeNodesUpdated = catcloudApi.subscribeNodesUpdated(() => {
      scheduleNodesRefresh();
    });

    disposeSubscriptionsUpdated = catcloudApi.subscribeSubscriptionsUpdated(() => {
      scheduleSubscriptionsRefresh();
    });

    disposeAccountGuard = catcloudApi.subscribeAccountGuard((status) => {
      const normalizedStatus = normalizeAccountGuardStatus(status);
      core.setStateDeferredIfHidden((prev) => ({
        ...prev,
        accountGuard: normalizedStatus,
      }));
    });

    if (initState.windowMode === "main") {
      disposeNavigate = catcloudApi.subscribeNavigate((rawNav) => {
        if (core.getState().windowMode !== "main") return;
        const validNav = normalizeAllowedNavRoute(rawNav);
        if (validNav) {
          deps.setNav(validNav);
        }
      });
    }

    if (isTauriEnv()) {
      let tunAdminDisposed = false;
      let tunAdminUnlisten: (() => void) | null = null;
      void import("@tauri-apps/api/event")
        .then(({ listen }) =>
          listen<unknown>("catcloud://tun-needs-admin", (ev) => {
            if (tunAdminDisposed || core.getState().windowMode === "capsule") return;
            if (core.getState().tunAdminPromptBusy) return;
            const payload = ev.payload;
            let rawReason: string | null = null;
            if (typeof payload === "string") {
              rawReason = payload;
            } else if (payload && typeof payload === "object") {
              const rec = payload as { reason?: unknown; message?: unknown };
              if (typeof rec.reason === "string") rawReason = rec.reason;
              else if (typeof rec.message === "string") rawReason = rec.message;
            }
            if (rawReason) {
              const prefix = "NEEDS_ADMIN:";
              const idx = rawReason.indexOf(prefix);
              if (idx >= 0) {
                rawReason = rawReason.slice(idx + prefix.length).trim() || null;
              }
            }
            core.setState((prev) => {
              const configured = Boolean(
                prev.runtime.tun_configured ?? prev.config.tun_enabled
              );
              return {
                ...prev,
                runtime: {
                  ...prev.runtime,
                  tun_admin_ready: false,
                  tun_enabled: false,
                  tun_needs_elevation: configured,
                },
              };
            });
            deps.openTunAdminPrompt(rawReason);
          })
        )
        .then((unlisten) => {
          if (tunAdminDisposed) {
            unlisten();
          } else {
            tunAdminUnlisten = unlisten;
          }
        })
        .catch(() => {
          /* ignore event listener setup errors outside desktop runtime */
        });
      disposeTunNeedsAdmin = () => {
        tunAdminDisposed = true;
        tunAdminUnlisten?.();
        tunAdminUnlisten = null;
      };
    }

    void hydrateFromBackend()
      .then(() => {
        if (!core.isBootStarted() || core.getState().windowMode !== "main") return;
        if (isTauriEnv()) {
          void deps.loadGeodataStatus();
        }
        void catcloudApi
          .consumePendingNav()
          .then((rawNav) => {
            if (!core.isBootStarted() || core.getState().windowMode !== "main") return;
            const validNav = normalizeAllowedNavRoute(rawNav);
            if (validNav) {
              deps.setNav(validNav);
            }
          })
          .catch(() => {
            /* ignore pending nav consume failure on older backends */
          });
      })
      .catch((err) => {
        core.setState((prev) => ({ ...prev, initialized: true }));
        if (isTauriEnv()) {
          core.pushToast(`初始化状态同步失败：${formatErrorMessage(err)}`, "warn");
        }
      });
  }

  function dispose(): void {
    disposeTraffic?.();
    disposeTraffic = null;
    disposeRuntime?.();
    disposeRuntime = null;
    disposeProbeProgress?.();
    disposeProbeProgress = null;
    disposeStrategySwitch?.();
    disposeStrategySwitch = null;
    disposeConfigUpdate?.();
    disposeConfigUpdate = null;
    disposeTunNeedsAdmin?.();
    disposeTunNeedsAdmin = null;
    disposeUpdateReady?.();
    disposeUpdateReady = null;
    disposeGroupsUpdated?.();
    disposeGroupsUpdated = null;
    disposeRelaysUpdated?.();
    disposeRelaysUpdated = null;
    disposeNodesUpdated?.();
    disposeNodesUpdated = null;
    disposeSubscriptionsUpdated?.();
    disposeSubscriptionsUpdated = null;
    disposeAccountGuard?.();
    disposeAccountGuard = null;
    disposeNavigate?.();
    disposeNavigate = null;

    clearGroupsConflictReconcileTimer();
    groupsConflictRetryCount = 0;

    if (typeof window !== "undefined") {
      if (groupsRefreshDebounceTimer !== null) {
        window.clearTimeout(groupsRefreshDebounceTimer);
        groupsRefreshDebounceTimer = null;
      }
      if (relaysRefreshDebounceTimer !== null) {
        window.clearTimeout(relaysRefreshDebounceTimer);
        relaysRefreshDebounceTimer = null;
      }
      if (nodesRefreshDebounceTimer !== null) {
        window.clearTimeout(nodesRefreshDebounceTimer);
        nodesRefreshDebounceTimer = null;
      }
      if (subscriptionsRefreshDebounceTimer !== null) {
        window.clearTimeout(subscriptionsRefreshDebounceTimer);
        subscriptionsRefreshDebounceTimer = null;
      }
      if (themeClockTimer !== null) {
        window.clearInterval(themeClockTimer);
        themeClockTimer = null;
      }
      window.removeEventListener("hashchange", handleHashChange);
      window.removeEventListener("storage", handleStorageSync);
      window.removeEventListener("focus", handleWindowFocus);
      document.removeEventListener("visibilitychange", handleVisibilityChange);
    }

    probeBatcher.dispose();
    core.registerTrafficGapHandler(null);
    lastAutoTrafficBackfillAt = 0;
    globalPreAccelDirtyWhileHidden = false;

    groupsRefreshSeq += 1;
    relaysRefreshSeq += 1;
    nodesRefreshSeq += 1;
    subscriptionsRefreshSeq += 1;
    strategySwitchRefreshSeq += 1;

    deps.disposeProbeRuntime();
    deps.disposeCaptureRuntime();
    deps.resetPreAccelRuntime();
    core.resetCoreRuntimeOnDispose();
  }

  return {
    init,
    dispose,
    hydrateFromBackend,
    backfillTrafficHistory,
  };
}
