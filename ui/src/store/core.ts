import {
  type AccountGuardStatusDto,
  type AppConfig,
  type CoreRuntimeInfo,
  DEFAULT_APP_CONFIG,
  DEFAULT_GLOBAL_PREACCEL_STATUS,
  type ExitIpInfo,
  type MultiGroup,
  type PendingUpdatePromptDto,
  type ProbeKind,
  type ResolvedTheme,
  type TrafficSample,
  type TunPrivilegeSource,
  type TunServiceStatusKind,
  catcloudApi,
  generateSeedTrafficSamples,
  getPreviewQueryParam,
  hasPreviewTunNeedsAdminFlag,
  isTauriEnv,
  normalizeActiveChainTopology,
} from "../api/tauri";
import { detectNavigatorOs } from "../utils/platform";
import { isTrafficSampleGap } from "../utils/trafficGap";
import {
  detectNavFromHash,
  detectWindowModeFromLocation,
  disposeWallpaperCache,
  ensureLocalWallpaperLoaded,
  loadCachedUiPrefs,
  resolveThemeBySchedule,
  saveCachedUiPrefs,
  setPendingOnboardingSync,
} from "./themeWallpaper";
import {
  EMPTY_TRAFFIC,
  TRAFFIC_HISTORY_CAPACITY,
  TrafficRingBuffer,
} from "./trafficRingBuffer";
import {
  type AppState,
  type BgTasksState,
  type MascotState,
  type ToastNotice,
  buildPendingExitIp,
  createInitialBgTasks,
  createInitialSessionDrafts,
} from "./types";

/* ============================================================================
 * Pure Config & Route Identity Reconciliation Helpers
 * ============================================================================ */

export type StoreDomain = "runtime" | "groups" | "subscriptions" | "probes";

/**
 * Strip stale `active_chain_topology` whenever runtime is stopped, in direct mode,
 * or the topology's `node_id` no longer matches the current `active_node_id`.
 */
export function sanitizeRuntimeTopology(runtime: CoreRuntimeInfo): CoreRuntimeInfo {
  const rawTopo = runtime.active_chain_topology;
  if (!rawTopo) return runtime;
  if (!runtime.running || runtime.proxy_mode === "direct") {
    return { ...runtime, active_chain_topology: null };
  }
  const topo = normalizeActiveChainTopology(rawTopo);
  if (!topo) {
    return { ...runtime, active_chain_topology: null };
  }
  const activeNodeId = runtime.active_node_id?.trim() ?? "";
  const topoNodeId = topo.node_id?.trim() ?? "";
  if (activeNodeId && topoNodeId && activeNodeId !== topoNodeId) {
    return { ...runtime, active_chain_topology: null };
  }
  if (
    !Array.isArray(rawTopo.front_candidates) ||
    !Array.isArray(rawTopo.front_member_ids) ||
    !rawTopo.version ||
    typeof rawTopo.version !== "object"
  ) {
    return { ...runtime, active_chain_topology: topo };
  }
  return runtime;
}

/**
 * Detect whether an incoming `CoreRuntimeInfo` carries a strictly older monotonic
 * topology/route selection version than the current store runtime, preventing stale
 * async readbacks from rolling back newer runtime state.
 */
export function isRuntimeVersionRegressed(
  prev: CoreRuntimeInfo,
  next: CoreRuntimeInfo
): boolean {
  const prevVer = prev.active_chain_topology?.version;
  const nextVer = next.active_chain_topology?.version;
  if (!prevVer || !nextVer) return false;
  if (nextVer.core_session_id !== prevVer.core_session_id) {
    return nextVer.core_session_id < prevVer.core_session_id;
  }
  if (nextVer.route_selection_gen !== prevVer.route_selection_gen) {
    return nextVer.route_selection_gen < prevVer.route_selection_gen;
  }
  return nextVer.topology_gen < prevVer.topology_gen;
}

function areMultiGroupsEquivalent(a: MultiGroup, b: MultiGroup): boolean {
  if (a === b) return true;
  try {
    return JSON.stringify(a) === JSON.stringify(b);
  } catch {
    return false;
  }
}

/**
 * Reconcile a full `listGroups()` snapshot against concurrent local group edits:
 * - Untouched groups (e.g. group B renamed in another window) adopt the incoming snapshot.
 * - Locally modified/added/deleted groups (e.g. group A edited locally while read was in flight)
 *   are preserved instead of rolled back or resurrected.
 */
export function mergeGroupsPreservingLocalEdits(
  baselineGroups: readonly MultiGroup[],
  currentGroups: readonly MultiGroup[],
  incomingGroups: readonly MultiGroup[]
): { merged: MultiGroup[]; hadLocalConflict: boolean } {
  const baselineById = new Map<string, MultiGroup>(baselineGroups.map((g) => [g.id, g]));
  const currentById = new Map<string, MultiGroup>(currentGroups.map((g) => [g.id, g]));

  const locallyModifiedIds = new Set<string>();
  const locallyDeletedIds = new Set<string>();
  const locallyAddedGroups: MultiGroup[] = [];

  for (const [id, baseGroup] of baselineById.entries()) {
    const curGroup = currentById.get(id);
    if (!curGroup) {
      locallyDeletedIds.add(id);
    } else if (!areMultiGroupsEquivalent(curGroup, baseGroup)) {
      locallyModifiedIds.add(id);
    }
  }
  for (const curGroup of currentGroups) {
    if (!baselineById.has(curGroup.id)) {
      locallyAddedGroups.push(curGroup);
    }
  }

  const hadLocalConflict =
    locallyModifiedIds.size > 0 ||
    locallyDeletedIds.size > 0 ||
    locallyAddedGroups.length > 0;

  const merged: MultiGroup[] = [];
  const seenIds = new Set<string>();

  for (const incGroup of incomingGroups) {
    if (seenIds.has(incGroup.id)) continue;
    if (locallyDeletedIds.has(incGroup.id)) {
      continue;
    }
    if (locallyModifiedIds.has(incGroup.id)) {
      const curGroup = currentById.get(incGroup.id);
      if (curGroup) {
        merged.push(curGroup);
        seenIds.add(incGroup.id);
      }
      continue;
    }
    const curGroup = currentById.get(incGroup.id);
    if (curGroup && !baselineById.has(incGroup.id)) {
      merged.push(curGroup);
      seenIds.add(incGroup.id);
      continue;
    }
    merged.push(incGroup);
    seenIds.add(incGroup.id);
  }

  for (const added of locallyAddedGroups) {
    if (!seenIds.has(added.id)) {
      merged.push(added);
      seenIds.add(added.id);
    }
  }

  return { merged, hadLocalConflict };
}

/**
 * Stable identity fingerprint for the active primary route.
 * Changes whenever running state, proxy mode, primary route mode, primary group,
 * primary exit node, or core session changes — stays unchanged when only a
 * secondary independent group or front relay pool changes.
 */
export function getPrimaryRouteFingerprint(
  runtime: Pick<
    CoreRuntimeInfo,
    | "running"
    | "proxy_mode"
    | "route_mode"
    | "active_group_id"
    | "active_node_id"
    | "active_chain_topology"
  >
): string {
  const mode = runtime.route_mode ?? "group";
  const groupPart = mode === "single" ? "__single__" : (runtime.active_group_id?.trim() ?? "");
  const nodePart = runtime.active_node_id?.trim() ?? "";
  const sessionId = runtime.active_chain_topology?.version?.core_session_id;
  const sessionPart = typeof sessionId === "number" ? String(sessionId) : "";
  return `${runtime.running ? "1" : "0"}|${runtime.proxy_mode}|${mode}|${groupPart}|${nodePart}|${sessionPart}`;
}

/**
 * Returns `true` when the primary route identity has changed between `prev` and `next`,
 * meaning any cached primary `exitIp` or in-flight exit-IP probe must be invalidated.
 */
export function hasPrimaryRouteIdentityChanged(
  prev: CoreRuntimeInfo,
  next: CoreRuntimeInfo
): boolean {
  if (prev.running !== next.running) return true;
  if (prev.proxy_mode !== next.proxy_mode) return true;
  const prevMode = prev.route_mode ?? "group";
  const nextMode = next.route_mode ?? "group";
  if (prevMode !== nextMode) return true;
  if (
    nextMode !== "single" &&
    (prev.active_group_id?.trim() ?? "") !== (next.active_group_id?.trim() ?? "")
  ) {
    return true;
  }
  const prevNodeId = prev.active_node_id?.trim() ?? "";
  const nextNodeId = next.active_node_id?.trim() ?? "";
  if (prevNodeId !== nextNodeId) {
    return true;
  }
  if (
    !prevNodeId &&
    !nextNodeId &&
    (prev.active_node_name?.trim() ?? "") !== (next.active_node_name?.trim() ?? "")
  ) {
    return true;
  }
  const prevSess = prev.active_chain_topology?.version?.core_session_id;
  const nextSess = next.active_chain_topology?.version?.core_session_id;
  if (prevSess !== undefined && nextSess !== undefined && prevSess !== nextSess) {
    return true;
  }
  return false;
}

export function mergeIncomingAppConfig(
  incoming: AppConfig,
  prev: AppConfig,
  fallbackAutoDownload?: boolean
): AppConfig {
  const autoDownload =
    typeof incoming.update?.auto_download === "boolean"
      ? incoming.update.auto_download
      : typeof fallbackAutoDownload === "boolean"
        ? fallbackAutoDownload
        : (prev.update.auto_download ?? true);
  const skippedVersion =
    incoming.update?.skipped_version !== undefined
      ? incoming.update.skipped_version
      : (prev.update.skipped_version ?? null);
  return {
    ...incoming,
    behavior: incoming.behavior ?? prev.behavior,
    update: {
      ...incoming.update,
      auto_download: autoDownload,
      skipped_version: skippedVersion,
    },
  };
}

export function alignConfigWithRuntimeTun(
  config: AppConfig,
  runtime: CoreRuntimeInfo
): AppConfig {
  if (
    typeof runtime.tun_configured === "boolean" &&
    config.tun_enabled !== runtime.tun_configured
  ) {
    return { ...config, tun_enabled: runtime.tun_configured };
  }
  return config;
}

/* ============================================================================
 * Initial Store State Construction
 * ============================================================================ */

const runningInTauri = isTauriEnv();
const previewTunNeedsAdmin = !runningInTauri && hasPreviewTunNeedsAdminFlag();
const VALID_PREVIEW_TUN_SVC_STATUSES = new Set<TunServiceStatusKind>([
  "unsupported",
  "not_installed",
  "running",
  "stopped",
  "core_mismatch",
  "service_outdated",
  "auth_unavailable",
  "error",
]);
const rawPreviewTunServiceStatus = !runningInTauri
  ? getPreviewQueryParam("preview_tun_service_status")
  : null;
const initialPreviewTunServiceStatus: TunServiceStatusKind =
  rawPreviewTunServiceStatus &&
  VALID_PREVIEW_TUN_SVC_STATUSES.has(rawPreviewTunServiceStatus as TunServiceStatusKind)
    ? (rawPreviewTunServiceStatus as TunServiceStatusKind)
    : previewTunNeedsAdmin
      ? "not_installed"
      : "running";
const initialPreviewTunServiceAvailable =
  initialPreviewTunServiceStatus !== "unsupported" &&
  getPreviewQueryParam("preview_tun_service_available") !== "0";
const initialPreviewTunAdminReady =
  !previewTunNeedsAdmin && initialPreviewTunServiceStatus === "running";
const initialPreviewTunPrivilegeSource: TunPrivilegeSource =
  initialPreviewTunServiceStatus === "running" ? "service" : "none";
const initialPreviewTunServiceVersion: string | null =
  initialPreviewTunServiceStatus === "not_installed" ||
  initialPreviewTunServiceStatus === "unsupported"
    ? null
    : initialPreviewTunServiceStatus === "service_outdated"
      ? "0.1.9"
      : "0.2.2";
const initialPrefs = loadCachedUiPrefs();
const initialConfig: AppConfig = runningInTauri
  ? {
      ...structuredClone(DEFAULT_APP_CONFIG),
      system_proxy_enabled: false,
      autostart_enabled: false,
      gomemlimit_mb: 0,
      memory_tier: "auto",
      preaccel: {
        ...DEFAULT_APP_CONFIG.preaccel,
        enabled: false,
      },
      personalization: {
        ...DEFAULT_APP_CONFIG.personalization,
        ...initialPrefs,
      },
    }
  : {
      ...structuredClone(DEFAULT_APP_CONFIG),
      system_proxy_enabled: previewTunNeedsAdmin
        ? true
        : DEFAULT_APP_CONFIG.system_proxy_enabled,
      tun_enabled: previewTunNeedsAdmin ? true : DEFAULT_APP_CONFIG.tun_enabled,
      tun_service_mode: initialPreviewTunServiceStatus === "running",
      personalization: {
        ...DEFAULT_APP_CONFIG.personalization,
        ...initialPrefs,
      },
    };

const initialWindowMode = detectWindowModeFromLocation();
const initialResolvedTheme = resolveThemeBySchedule(
  initialConfig.personalization.theme_mode,
  initialConfig.personalization.theme_schedule
);

const trafficBuffer = new TrafficRingBuffer(TRAFFIC_HISTORY_CAPACITY);
let initialTraffic: TrafficSample = EMPTY_TRAFFIC;
let initialTrafficVersion = 0;
if (!runningInTauri) {
  const seedSamples = generateSeedTrafficSamples(300, 1000);
  for (const s of seedSamples) {
    trafficBuffer.push(s.up_bps, s.down_bps, s.timestamp_ms);
  }
  initialTraffic = seedSamples[seedSamples.length - 1] ?? EMPTY_TRAFFIC;
  initialTrafficVersion = seedSamples.length;
}

const initialDetectedOs = detectNavigatorOs();
const initialOsLabel =
  initialDetectedOs === "macos"
    ? "macos"
    : initialDetectedOs === "linux"
      ? "linux"
      : "windows";

const initialRuntime: CoreRuntimeInfo = runningInTauri
  ? {
      running: false,
      status: "idle",
      core_name: "Mihomo Meta",
      core_version: "--",
      proxy_mode: initialConfig.proxy_mode,
      mixed_port: initialConfig.mixed_port,
      controller_addr: `127.0.0.1:${initialConfig.controller_port}`,
      uptime_sec: 0,
      rule_count: 0,
      route_mode: "group",
      active_group_id: "",
      active_group_name: "等待连接",
      active_node_id: "",
      active_node_name: "待核心就绪",
      active_node_region: "--",
      active_node_latency_ms: null,
      active_node_up_mbps: null,
      preaccel_active: false,
      preaccel_enabled: false,
      preaccel_relay_name: null,
      global_preaccel_active: false,
      global_windivert_active: false,
      global_preaccel_mode: "off",
      global_preaccel_socks_port: null,
      global_preaccel_connections: 0,
      preaccel_install_state: "idle",
      global_preaccel_verify_state: "idle",
      global_preaccel_verify_ms: null,
      node_health_hints: {},
      captive_portal_required: false,
      system_proxy_enabled: false,
      tun_enabled: false,
      tun_configured: false,
      tun_needs_elevation: false,
      tun_admin_ready: false,
      tun_privilege_source: "none",
      tun_service_status: initialDetectedOs === "windows" ? "not_installed" : "unsupported",
      tun_service_available: initialDetectedOs === "windows",
      tun_service_version: null,
      app_version: "0.2.2",
      os_label: initialOsLabel,
      autostart_enabled: false,
      portable_mode: false,
      last_update_check: null,
    }
  : {
      running: true,
      status: "preaccel",
      core_name: "Mihomo Meta",
      core_version: "v1.19.34",
      proxy_mode: initialConfig.proxy_mode,
      mixed_port: initialConfig.mixed_port,
      controller_addr: `127.0.0.1:${initialConfig.controller_port}`,
      uptime_sec: 4820,
      rule_count: 1428,
      route_mode: "group",
      active_group_id: "grp-ai",
      active_group_name: "AI 专线粘性组",
      active_node_id: "node-jp-01",
      active_node_name: "JP-Tokyo-01 · 1x",
      active_node_region: "JP",
      active_node_latency_ms: 68,
      active_node_up_mbps: 14.8,
      preaccel_active: true,
      preaccel_enabled: initialConfig.preaccel.enabled,
      preaccel_relay_name: "CN-East-443 Primary",
      global_preaccel_active: false,
      global_windivert_active: false,
      global_preaccel_mode: "off",
      global_preaccel_socks_port: null,
      global_preaccel_connections: 0,
      preaccel_install_state: "idle",
      global_preaccel_verify_state: "idle",
      global_preaccel_verify_ms: null,
      node_health_hints: {},
      captive_portal_required: false,
      system_proxy_enabled: initialConfig.system_proxy_enabled,
      tun_enabled: initialConfig.tun_enabled && initialPreviewTunAdminReady,
      tun_configured: initialConfig.tun_enabled,
      tun_needs_elevation: initialConfig.tun_enabled && !initialPreviewTunAdminReady,
      tun_admin_ready: initialPreviewTunAdminReady,
      tun_privilege_source: initialPreviewTunPrivilegeSource,
      tun_service_status: initialPreviewTunServiceStatus,
      tun_service_available: initialPreviewTunServiceAvailable,
      tun_service_version: initialPreviewTunServiceVersion,
      app_version: "0.2.2",
      os_label: "Windows 11 x64",
      autostart_enabled: true,
      portable_mode: true,
      last_update_check: "2026-11-23 04:30",
    };

const initialExitIp: ExitIpInfo = runningInTauri
  ? {
      ip_masked: "--.--.--.***",
      ip_raw: null,
      isp: "待核心启动探测",
      location: "未连接",
      timezone: "UTC+8",
      google_clean: null,
      core_running: false,
    }
  : {
      ip_masked: "203.0.113.***",
      ip_raw: "203.0.113.10",
      isp: "东京示例线路",
      location: "Tokyo, JP",
      timezone: "Asia/Tokyo (UTC+9)",
      google_clean: true,
      core_running: true,
    };

/* ============================================================================
 * Store Core Kernel (Zero Reverse Imports from actions/* or appStore.ts)
 * ============================================================================ */

const rawPreviewGuardMode = !runningInTauri
  ? getPreviewQueryParam("preview_account_guard")
  : null;
const initialAccountGuard: AccountGuardStatusDto = runningInTauri
  ? {
      enabled: true,
      running: false,
      state: "idle",
      active_node_id: null,
      active_node_name: null,
      exit_country: null,
      ip_risk_level: null,
      checked_services: ["google_clean", "gemini", "claude", "chatgpt"],
      failed_services: [],
      reasons: [],
      last_checked_at: null,
      next_check_at: null,
      last_action_summary: null,
      last_switched_from: null,
      last_switched_to: null,
      closed_connections: 0,
      l1_stale_hours: 24,
      targets: [],
      recent_events: [],
    }
  : rawPreviewGuardMode === "risk"
    ? {
        enabled: true,
        running: false,
        state: "risk_alert",
        active_node_id: "node-jp-01",
        active_node_name: "JP-Tokyo-01 · 1x",
        exit_country: "HK",
        ip_risk_level: "clean",
        checked_services: ["google_clean", "gemini", "claude", "chatgpt"],
        failed_services: ["google_clean", "gemini"],
        reasons: ["Google 首页重定向至香港/中国区送中页面", "Gemini 返回验证码/风控限制页"],
        last_checked_at: new Date(Date.now() - 2 * 60 * 1000).toISOString(),
        next_check_at: new Date(Date.now() + 8 * 60 * 1000).toISOString(),
        last_action_summary: "当前出口节点检测到 Google 送中与 Gemini 风控跳转，建议立即切离",
        last_switched_from: null,
        last_switched_to: null,
        closed_connections: 0,
        l1_stale_hours: 24,
        targets: [],
        recent_events: [],
      }
    : {
        enabled: rawPreviewGuardMode !== "disabled",
        running: false,
        state: rawPreviewGuardMode === "disabled" ? "disabled" : "protected",
        active_node_id: "node-jp-01",
        active_node_name: "JP-Tokyo-01 · 1x",
        exit_country: "JP",
        ip_risk_level: "clean",
        checked_services: ["google_clean", "gemini", "claude", "chatgpt"],
        failed_services: [],
        reasons: [],
        last_checked_at: new Date(Date.now() - 4 * 60 * 1000).toISOString(),
        next_check_at: new Date(Date.now() + 6 * 60 * 1000).toISOString(),
        last_action_summary: null,
        last_switched_from: null,
        last_switched_to: null,
        closed_connections: 0,
        l1_stale_hours: 24,
        targets: [],
        recent_events: [],
      };

let state: AppState = {
  initialized: false,
  isTauri: runningInTauri,
  windowMode: initialWindowMode,
  activeNav: detectNavFromHash(),
  aiRouteHint: null,
  settingsTabHint: null,
  settingsOpenAgentDocs: false,
  multiGroupCreateHint: null,
  geoRuleContext: {
    domesticDirectEnabled: true,
    customRulesOnly: false,
    geodataMode: false,
  },
  nodesTabHint: null,
  config: initialConfig,
  resolvedTheme: initialResolvedTheme,
  wallpaperPreviewUrl: null,
  wallpaperError: null,
  mascotState: "idle",
  runtime: initialRuntime,
  accountGuard: initialAccountGuard,
  groups: [],
  nodes: [],
  probes: {},
  probeProgress: {
    running: false,
    completed: 0,
    total: 0,
    currentNodeName: null,
    cancelled: false,
  },
  lastProbeSummary: null,
  subscriptions: [],
  trafficRefreshingSubIds: {},
  trafficRefreshingAll: false,
  preAccelRelays: [],
  relayChainLatencies: {},
  globalPreAccel: { ...DEFAULT_GLOBAL_PREACCEL_STATUS },
  exitIp: initialExitIp,
  quickSites: [],
  latestTraffic: initialTraffic,
  trafficVersion: initialTrafficVersion,
  toast: null,
  onboardingHydratedOk: false,
  onboardingModalOpen: false,
  onboardingAutoSkipped: false,
  tunAdminPromptOpen: false,
  tunAdminPromptBusy: false,
  tunAdminPromptReason: null,
  pendingUpdate: null,
  updateModalVisible: false,
  danglingRulesAudit: null,
  repairingDanglingRules: false,
  bgTasks: createInitialBgTasks(),
  sessionDrafts: createInitialSessionDrafts(),
};

const listeners = new Set<() => void>();
const trafficListeners = new Set<() => void>();
const inFlightTasks = new Map<string, Promise<unknown>>();

// Internal traffic snapshot & hidden-state deferral tracking
let latestTrafficSnapshot: TrafficSample = initialTraffic;
let trafficVersionCounter = initialTrafficVersion;
let trafficDirtyWhileHidden = false;
let trafficGapDetectedWhileHidden = false;
let trafficSessionEpoch = 0;
let stateDirtyWhileHidden = false;

// Shared lightweight coordination primitives
let toastTimer: number | null = null;
let mascotResetTimer: number | null = null;
let toastSeq = 0;
let toastShownAt = 0;
let toastQueue: Array<{ text: string; tone: ToastNotice["tone"]; durationMs: number }> = [];
let activeMascotTaskCount = 0;
let knownLatencyProbeIds: Set<string> = new Set(["builtin_latency"]);
let probePendingQueue: string[] = [];
let probePauseRequested = false;
let probeBatchFlusher: (() => void) | null = null;
let trafficGapHandler: ((gapMs: number) => void) | null = null;
let bootStarted = false;
let startupPageApplied = false;
let userNavigatedManually = false;
let personalizationReqSeq = 0;

// Monotonic per-domain version gates & request epochs to prevent stale async rollbacks
const domainVersions: Record<StoreDomain, number> = {
  runtime: 0,
  groups: 0,
  subscriptions: 0,
  probes: 0,
};
let exitIpRouteEpoch = 0;
let exitIpReqSeq = 0;
let exitIpBusySeq = 0;
let exitIpBusyToken: number | null = null;
let primaryRouteOpSeq = 0;
const groupRouteOpSeqs = new Map<string, number>();

function isDocumentHidden(): boolean {
  return typeof document !== "undefined" && document.hidden === true;
}

function emitState(): void {
  for (const fn of listeners) fn();
}

function emitTraffic(): void {
  for (const fn of trafficListeners) fn();
}

function reconcileStateTransition(prev: AppState, rawNext: AppState): AppState {
  if (rawNext === prev) return prev;
  let next = rawNext;

  if (next.runtime !== prev.runtime) {
    const sanitizedRuntime = sanitizeRuntimeTopology(next.runtime);
    if (sanitizedRuntime !== next.runtime) {
      next = { ...next, runtime: sanitizedRuntime };
    }
    if (hasPrimaryRouteIdentityChanged(prev.runtime, next.runtime)) {
      exitIpRouteEpoch += 1;
      exitIpReqSeq += 1;
      exitIpBusyToken = null;
      const hadRealExitIp = Boolean(
        prev.exitIp.ip_masked &&
          !prev.exitIp.ip_masked.includes("--") &&
          prev.exitIp.location !== "未连接" &&
          prev.exitIp.location !== "待检测"
      );
      if (next.exitIp === prev.exitIp && (prev.initialized || hadRealExitIp)) {
        next = {
          ...next,
          exitIp: buildPendingExitIp(next.runtime.running),
        };
      }
      if (next.bgTasks.home.refreshingExitIp) {
        next = {
          ...next,
          bgTasks: {
            ...next.bgTasks,
            home: {
              ...next.bgTasks.home,
              refreshingExitIp: false,
            },
          },
        };
      }
    }
  }

  if (next.runtime !== prev.runtime) domainVersions.runtime += 1;
  if (next.groups !== prev.groups) domainVersions.groups += 1;
  if (next.subscriptions !== prev.subscriptions) domainVersions.subscriptions += 1;
  if (next.probes !== prev.probes) domainVersions.probes += 1;

  return next;
}

function setState(updater: (prev: AppState) => AppState): void {
  const prev = state;
  const next = reconcileStateTransition(prev, updater(prev));
  if (next === prev) return;
  state = next;
  stateDirtyWhileHidden = false;
  emitState();
}

/**
 * Update in-memory state immediately, but defer React subscriber notifications
 * while the window is hidden (`document.hidden === true`). Flushed automatically
 * on visibility restore via `flushHiddenPending()`.
 */
function setStateDeferredIfHidden(updater: (prev: AppState) => AppState): void {
  const prev = state;
  const next = reconcileStateTransition(prev, updater(prev));
  if (next === prev) return;
  state = next;
  if (isDocumentHidden()) {
    stateDirtyWhileHidden = true;
    return;
  }
  stateDirtyWhileHidden = false;
  emitState();
}

function updateBgTasks(updater: (prev: BgTasksState) => BgTasksState): void {
  setState((prev) => {
    const nextBg = updater(prev.bgTasks);
    if (nextBg === prev.bgTasks) return prev;
    return { ...prev, bgTasks: nextBg };
  });
}

function flushHiddenPending(): void {
  let flushedTraffic = false;
  if (trafficDirtyWhileHidden) {
    trafficDirtyWhileHidden = false;
    state = {
      ...state,
      latestTraffic: latestTrafficSnapshot,
      trafficVersion: trafficVersionCounter,
    };
    flushedTraffic = true;
  }
  const hadHiddenTrafficGap = trafficGapDetectedWhileHidden;
  trafficGapDetectedWhileHidden = false;
  if (stateDirtyWhileHidden) {
    stateDirtyWhileHidden = false;
    emitState();
  }
  if (flushedTraffic) {
    emitTraffic();
  }
  if (hadHiddenTrafficGap) {
    trafficGapHandler?.(0);
  }
}

function recordLiveTrafficSample(sample: TrafficSample): void {
  const prevTs =
    trafficBuffer.length > 0 ? trafficBuffer.tsAt(trafficBuffer.length - 1) : 0;
  const hasGap = isTrafficSampleGap(prevTs, sample.timestamp_ms);
  trafficBuffer.push(sample.up_bps, sample.down_bps, sample.timestamp_ms);
  latestTrafficSnapshot = sample;
  trafficVersionCounter += 1;
  if (isDocumentHidden()) {
    // Avoid cloning the entire AppState every second while minimized/hidden, but remember
    // any gap observed while hidden so window restore/focus immediately backfills it.
    trafficDirtyWhileHidden = true;
    if (hasGap) {
      trafficGapDetectedWhileHidden = true;
    }
    return;
  }
  trafficDirtyWhileHidden = false;
  state = {
    ...state,
    latestTraffic: sample,
    trafficVersion: trafficVersionCounter,
  };
  emitTraffic();
  if (hasGap) {
    trafficGapHandler?.(sample.timestamp_ms - prevTs);
  }
}

function recordTrafficStopSample(forceEmit = false): void {
  trafficSessionEpoch += 1;
  trafficGapDetectedWhileHidden = false;
  const stopTs = Date.now();
  if (trafficBuffer.length > 0) {
    trafficBuffer.push(0, 0, stopTs);
  }
  const stoppedSample: TrafficSample = {
    ...latestTrafficSnapshot,
    up_bps: 0,
    down_bps: 0,
    connections: 0,
    tunnel_connections: 0,
    memory_mb: 0,
    timestamp_ms: stopTs,
  };
  latestTrafficSnapshot = stoppedSample;
  trafficVersionCounter += 1;
  if (!forceEmit && isDocumentHidden()) {
    trafficDirtyWhileHidden = true;
    return;
  }
  trafficDirtyWhileHidden = false;
  state = {
    ...state,
    latestTraffic: stoppedSample,
    trafficVersion: trafficVersionCounter,
  };
  emitTraffic();
}

function resetTrafficSession(forceEmit = false): void {
  trafficSessionEpoch += 1;
  trafficGapDetectedWhileHidden = false;
  trafficBuffer.clear();
  const freshSample: TrafficSample = { ...EMPTY_TRAFFIC, timestamp_ms: Date.now() };
  latestTrafficSnapshot = freshSample;
  trafficVersionCounter += 1;
  if (!forceEmit && isDocumentHidden()) {
    trafficDirtyWhileHidden = true;
    return;
  }
  trafficDirtyWhileHidden = false;
  state = {
    ...state,
    latestTraffic: freshSample,
    trafficVersion: trafficVersionCounter,
  };
  emitTraffic();
}

function commitBackfilledTraffic(nextLatest: TrafficSample): void {
  latestTrafficSnapshot = nextLatest;
  trafficVersionCounter += 1;
  trafficDirtyWhileHidden = false;
  state = {
    ...state,
    latestTraffic: nextLatest,
    trafficVersion: trafficVersionCounter,
  };
  emitTraffic();
}

/* ============================================================================
 * Toast Queue & Mascot Busy Ref-Counting
 * ============================================================================ */

function showToastNow(item: {
  text: string;
  tone: ToastNotice["tone"];
  durationMs: number;
}): void {
  toastSeq += 1;
  const id = toastSeq;
  toastShownAt = Date.now();
  setState((prev) => ({ ...prev, toast: { id, text: item.text, tone: item.tone } }));
  if (typeof window === "undefined") return;
  if (toastTimer !== null) {
    window.clearTimeout(toastTimer);
  }
  toastTimer = window.setTimeout(() => {
    toastTimer = null;
    const nextQueued = toastQueue.shift();
    if (nextQueued) {
      showToastNow(nextQueued);
      return;
    }
    setState((prev) => (prev.toast?.id === id ? { ...prev, toast: null } : prev));
  }, item.durationMs);
}

function pushToast(
  text: string,
  tone: ToastNotice["tone"] = "info",
  durationMs = 3000
): void {
  const normalized = text.trim();
  if (!normalized) return;

  if (!state.toast || toastTimer === null) {
    showToastNow({ text: normalized, tone, durationMs });
    return;
  }

  // Deduplicate identical consecutive toast text
  if (
    state.toast.text === normalized ||
    (toastQueue.length > 0 && toastQueue[toastQueue.length - 1].text === normalized)
  ) {
    return;
  }

  const elapsed = Date.now() - toastShownAt;
  if (elapsed >= 1500) {
    toastQueue = [];
    showToastNow({ text: normalized, tone, durationMs });
    return;
  }

  // Brief anti-clobber queue when multiple background tasks finish almost simultaneously
  if (toastQueue.length >= 3) {
    const dropIdx = toastQueue.findIndex((item) => item.tone !== "warn");
    if (dropIdx >= 0) {
      toastQueue.splice(dropIdx, 1);
    } else {
      toastQueue.shift();
    }
  }
  toastQueue.push({ text: normalized, tone, durationMs });

  const remaining = Math.max(450, 1600 - elapsed);
  window.clearTimeout(toastTimer);
  const currentId = state.toast.id;
  toastTimer = window.setTimeout(() => {
    toastTimer = null;
    const nextQueued = toastQueue.shift();
    if (nextQueued) {
      showToastNow(nextQueued);
      return;
    }
    setState((prev) => (prev.toast?.id === currentId ? { ...prev, toast: null } : prev));
  }, remaining);
}

function beginMascotBusy(mode: MascotState = "searching"): void {
  activeMascotTaskCount += 1;
  if (mascotResetTimer !== null && typeof window !== "undefined") {
    window.clearTimeout(mascotResetTimer);
    mascotResetTimer = null;
  }
  setState((prev) => (prev.mascotState === mode ? prev : { ...prev, mascotState: mode }));
}

function celebrateMascotComplete(durationMs = 4000): void {
  if (activeMascotTaskCount > 0 || state.probeProgress.running) {
    return;
  }
  if (mascotResetTimer !== null && typeof window !== "undefined") {
    window.clearTimeout(mascotResetTimer);
    mascotResetTimer = null;
  }
  setStateDeferredIfHidden((prev) =>
    prev.mascotState === "complete" ? prev : { ...prev, mascotState: "complete" }
  );
  if (typeof window !== "undefined") {
    mascotResetTimer = window.setTimeout(() => {
      mascotResetTimer = null;
      if (activeMascotTaskCount === 0 && !state.probeProgress.running) {
        setStateDeferredIfHidden((prev) =>
          prev.mascotState === "complete" ? { ...prev, mascotState: "idle" } : prev
        );
      }
    }, durationMs);
  }
}

function endMascotBusy(celebrate = false): void {
  activeMascotTaskCount = Math.max(0, activeMascotTaskCount - 1);
  if (activeMascotTaskCount === 0 && !state.probeProgress.running) {
    if (celebrate) {
      celebrateMascotComplete(4000);
      return;
    }
    setState((prev) =>
      prev.mascotState === "searching" ||
      prev.mascotState === "thinking" ||
      prev.mascotState === "typing"
        ? { ...prev, mascotState: "idle" }
        : prev
    );
  }
}

function runInFlight<T>(
  taskKey: string,
  runner: () => Promise<T>,
  options?: { mascot?: boolean | MascotState; celebrate?: boolean }
): Promise<T> {
  const existing = inFlightTasks.get(taskKey);
  if (existing) {
    return existing as Promise<T>;
  }
  const mascotOpt = options?.mascot ?? false;
  const mascotMode: MascotState | null =
    mascotOpt === true ? "searching" : mascotOpt === false ? null : mascotOpt;
  if (mascotMode) {
    beginMascotBusy(mascotMode);
  }
  let succeeded = false;
  const promise = Promise.resolve()
    .then(async () => {
      const res = await runner();
      succeeded = true;
      return res;
    })
    .finally(() => {
      if (inFlightTasks.get(taskKey) === promise) {
        inFlightTasks.delete(taskKey);
      }
      if (mascotMode) {
        endMascotBusy(Boolean(options?.celebrate && succeeded));
      }
    });
  inFlightTasks.set(taskKey, promise);
  return promise;
}

/* ============================================================================
 * Shared Slice Patchers & Wallpaper/Onboarding Helpers
 * ============================================================================ */

function patchUpdateSlice(patch: {
  pendingUpdate?: PendingUpdatePromptDto | null;
  updateModalVisible?: boolean;
  skippedVersion?: string | null;
  settingsPatch?: Partial<BgTasksState["settings"]>;
}): void {
  setState((prev) => ({
    ...prev,
    ...(patch.pendingUpdate !== undefined ? { pendingUpdate: patch.pendingUpdate } : {}),
    ...(patch.updateModalVisible !== undefined
      ? { updateModalVisible: patch.updateModalVisible }
      : {}),
    ...(patch.skippedVersion !== undefined
      ? {
          config: {
            ...prev.config,
            update: { ...prev.config.update, skipped_version: patch.skippedVersion },
          },
        }
      : {}),
    ...(patch.settingsPatch
      ? {
          bgTasks: {
            ...prev.bgTasks,
            settings: { ...prev.bgTasks.settings, ...patch.settingsPatch },
          },
        }
      : {}),
  }));
}

function patchSettingsBg(settingsPatch: Partial<BgTasksState["settings"]>): void {
  patchUpdateSlice({ settingsPatch });
}

function syncKnownLatencyProbeIds(
  defs: ReadonlyArray<{ id: string; kind: ProbeKind }>
): void {
  const next = new Set<string>(["builtin_latency"]);
  for (const def of defs) {
    if (def.kind === "latency" && def.id.trim().length > 0) {
      next.add(def.id.trim());
    }
  }
  knownLatencyProbeIds = next;
}

function syncWallpaperForConfig(
  rawPath: string | null | undefined,
  resolvedTheme: ResolvedTheme,
  personalization: AppConfig["personalization"],
  windowMode = state.windowMode
): Promise<void> {
  return ensureLocalWallpaperLoaded(rawPath, resolvedTheme, personalization, windowMode, {
    getCurrentWallpaperPath: () => state.config.personalization.wallpaper_path,
    setWallpaperState: (patch) => {
      setState((prev) => {
        const nextPreview =
          patch.wallpaperPreviewUrl !== undefined
            ? patch.wallpaperPreviewUrl
            : prev.wallpaperPreviewUrl;
        const nextError =
          patch.wallpaperError !== undefined ? patch.wallpaperError : prev.wallpaperError;
        if (prev.wallpaperPreviewUrl === nextPreview && prev.wallpaperError === nextError) {
          return prev;
        }
        return {
          ...prev,
          wallpaperPreviewUrl: nextPreview,
          wallpaperError: nextError,
        };
      });
    },
  });
}

async function persistOnboardingCompletedLight(): Promise<void> {
  const nextPersonalization: AppConfig["personalization"] = {
    ...state.config.personalization,
    onboarding_completed: true,
  };
  saveCachedUiPrefs(nextPersonalization);
  setPendingOnboardingSync(true);
  setState((prev) => ({
    ...prev,
    config: {
      ...prev.config,
      personalization: {
        ...prev.config.personalization,
        onboarding_completed: true,
      },
    },
  }));
  try {
    await catcloudApi.markOnboardingCompleted();
    setPendingOnboardingSync(false);
  } catch {
    /* Keep local optimistic pending-sync fallback so onboarding never re-pops on next launch */
  }
}

function resetCoreRuntimeOnDispose(): void {
  if (typeof window !== "undefined") {
    if (toastTimer !== null) {
      window.clearTimeout(toastTimer);
      toastTimer = null;
    }
    if (mascotResetTimer !== null) {
      window.clearTimeout(mascotResetTimer);
      mascotResetTimer = null;
    }
  }
  toastQueue = [];
  inFlightTasks.clear();
  probePendingQueue = [];
  probePauseRequested = false;
  probeBatchFlusher = null;
  trafficGapHandler = null;
  activeMascotTaskCount = 0;
  bootStarted = false;
  startupPageApplied = false;
  userNavigatedManually = false;
  trafficDirtyWhileHidden = false;
  trafficGapDetectedWhileHidden = false;
  trafficSessionEpoch += 1;
  stateDirtyWhileHidden = false;
  // Advance domain versions & request epochs on dispose so any lingering async promises
  // started before dispose can never clobber a freshly booted session.
  domainVersions.runtime += 1;
  domainVersions.groups += 1;
  domainVersions.subscriptions += 1;
  domainVersions.probes += 1;
  exitIpRouteEpoch += 1;
  exitIpReqSeq += 1;
  exitIpBusyToken = null;
  if (state.bgTasks.home.refreshingExitIp) {
    state = {
      ...state,
      bgTasks: {
        ...state.bgTasks,
        home: {
          ...state.bgTasks.home,
          refreshingExitIp: false,
        },
      },
    };
  }
  primaryRouteOpSeq += 1;
  groupRouteOpSeqs.clear();
  disposeWallpaperCache();
}

export const storeCore = {
  getState(): AppState {
    return state;
  },
  setState,
  setStateDeferredIfHidden,
  updateBgTasks,
  isDocumentHidden,
  flushHiddenPending,
  subscribe(listener: () => void): () => void {
    listeners.add(listener);
    return () => listeners.delete(listener);
  },
  subscribeTraffic(listener: () => void): () => void {
    trafficListeners.add(listener);
    return () => trafficListeners.delete(listener);
  },
  emitState,
  emitTraffic,
  getTrafficBuffer(): TrafficRingBuffer {
    return trafficBuffer;
  },
  getTrafficVersion(): number {
    return trafficVersionCounter;
  },
  getLatestTraffic(): TrafficSample {
    return latestTrafficSnapshot;
  },
  getTrafficSessionEpoch(): number {
    return trafficSessionEpoch;
  },
  recordLiveTrafficSample,
  recordTrafficStopSample,
  resetTrafficSession,
  commitBackfilledTraffic,
  pushToast,
  beginMascotBusy,
  endMascotBusy,
  celebrateMascotComplete,
  getActiveMascotTaskCount(): number {
    return activeMascotTaskCount;
  },
  inFlightTasks,
  runInFlight,
  patchUpdateSlice,
  patchSettingsBg,
  getKnownLatencyProbeIds(): ReadonlySet<string> {
    return knownLatencyProbeIds;
  },
  syncKnownLatencyProbeIds,
  getProbePendingQueue(): string[] {
    return probePendingQueue;
  },
  setProbePendingQueue(ids: string[]): void {
    probePendingQueue = ids;
  },
  removeFromProbePendingQueue(nodeId: string): void {
    probePendingQueue = probePendingQueue.filter((id) => id !== nodeId);
  },
  isProbePauseRequested(): boolean {
    return probePauseRequested;
  },
  setProbePauseRequested(flag: boolean): void {
    probePauseRequested = flag;
  },
  registerProbeBatchFlusher(flusher: (() => void) | null): void {
    probeBatchFlusher = flusher;
  },
  registerTrafficGapHandler(handler: ((gapMs: number) => void) | null): void {
    trafficGapHandler = handler;
  },
  flushProbeBatch(): void {
    probeBatchFlusher?.();
  },
  isBootStarted(): boolean {
    return bootStarted;
  },
  setBootStarted(flag: boolean): void {
    bootStarted = flag;
  },
  isStartupPageApplied(): boolean {
    return startupPageApplied;
  },
  setStartupPageApplied(flag: boolean): void {
    startupPageApplied = flag;
  },
  isUserNavigatedManually(): boolean {
    return userNavigatedManually;
  },
  setUserNavigatedManually(flag: boolean): void {
    userNavigatedManually = flag;
  },
  nextPersonalizationReqSeq(): number {
    personalizationReqSeq += 1;
    return personalizationReqSeq;
  },
  getPersonalizationReqSeq(): number {
    return personalizationReqSeq;
  },
  getDomainVersion(domain: StoreDomain): number {
    return domainVersions[domain];
  },
  bumpDomainVersion(domain: StoreDomain): number {
    domainVersions[domain] += 1;
    return domainVersions[domain];
  },
  getExitIpRouteEpoch(): number {
    return exitIpRouteEpoch;
  },
  nextExitIpReqSeq(): number {
    exitIpReqSeq += 1;
    return exitIpReqSeq;
  },
  getExitIpReqSeq(): number {
    return exitIpReqSeq;
  },
  beginExitIpBusy(): number {
    exitIpBusySeq += 1;
    const token = exitIpBusySeq;
    exitIpBusyToken = token;
    updateBgTasks((bg) =>
      bg.home.refreshingExitIp ? bg : { ...bg, home: { ...bg.home, refreshingExitIp: true } }
    );
    return token;
  },
  endExitIpBusy(token: number): void {
    if (exitIpBusyToken !== token) return;
    exitIpBusyToken = null;
    updateBgTasks((bg) =>
      bg.home.refreshingExitIp ? { ...bg, home: { ...bg.home, refreshingExitIp: false } } : bg
    );
  },
  getExitIpBusyToken(): number | null {
    return exitIpBusyToken;
  },
  invalidateExitIpRequests(): number {
    exitIpRouteEpoch += 1;
    exitIpReqSeq += 1;
    exitIpBusyToken = null;
    if (state.bgTasks.home.refreshingExitIp) {
      updateBgTasks((bg) =>
        bg.home.refreshingExitIp ? { ...bg, home: { ...bg.home, refreshingExitIp: false } } : bg
      );
    }
    return exitIpReqSeq;
  },
  nextPrimaryRouteOpSeq(): number {
    primaryRouteOpSeq += 1;
    return primaryRouteOpSeq;
  },
  getPrimaryRouteOpSeq(): number {
    return primaryRouteOpSeq;
  },
  nextGroupRouteOpSeq(groupId: string): number {
    const next = (groupRouteOpSeqs.get(groupId) ?? 0) + 1;
    groupRouteOpSeqs.set(groupId, next);
    return next;
  },
  getGroupRouteOpSeq(groupId: string): number {
    return groupRouteOpSeqs.get(groupId) ?? 0;
  },
  nextSwitchNextBestSeq(): number {
    primaryRouteOpSeq += 1;
    return primaryRouteOpSeq;
  },
  getSwitchNextBestSeq(): number {
    return primaryRouteOpSeq;
  },
  syncWallpaperForConfig,
  persistOnboardingCompletedLight,
  resetCoreRuntimeOnDispose,
};

export type StoreCore = typeof storeCore;
