/**
 * CatCloud Strongly-Typed Tauri v2 IPC Client with Lazy Browser Preview Fallback.
 *
 * - In Tauri runtime (`window.__TAURI_INTERNALS__`), delegates directly to `@tauri-apps/api/core`
 *   and `@tauri-apps/api/event`, surfacing backend IPC errors instead of silently returning null.
 * - In standalone browser preview (`pnpm dev` / `pnpm preview`), dynamically imports
 *   `./previewMock` on demand so desktop builds never pay for preview fixture weight.
 */

import { normalizeUiLanguage, type UiLanguage } from "../i18n/types";
import {
  extractDialogSinglePath,
  isTauriEnv,
  subscribeTauriEmptyEvent,
  subscribeTauriEvent,
  tauriInvokeOrThrow,
} from "./ipc";
import {
  DEFAULT_APP_CONFIG,
  normalizeGlobalPreAccelStatus,
  normalizeLiveCaptureStatus,
  normalizeMultiGroup,
  normalizeTrafficSample,
  type RawTrafficPayload,
} from "./normalizers";
import type {
  ProxyMode,
  PreAccelOverrideMode,
  GlobalPreAccelScope,
  AgentPromptMode,
  GlobalPreAccelStatus,
  AppConfig,
  GatewayExportOptions,
  GatewayExportOutput,
  BulkRulesParseResult,
  FullAppConfig,
  SubscriptionRecord,
  ProxyNode,
  ChainDialerTarget,
  ProbeDefinition,
  ProbeSnapshot,
  MultiGroup,
  StrategySwitchEvent,
  PreAccelRelay,
  TrafficSample,
  SanitizedDiagnosticsDto,
  CoreRuntimeInfo,
  RuntimeInfoDto,
  TunServiceStatusDto,
  InstallTunServiceResultDto,
  UninstallTunServiceResultDto,
  ExitIpInfo,
  SiteCheckItem,
  SwitchResult,
  ReloadOutcome,
  RunIsolatedProbesResult,
  ProbeProgressEvent,
  PickWallpaperResult,
  RefreshSubscriptionResult,
  RefreshAllSubscriptionsResult,
  RefreshSubTrafficResult,
  RefreshAllSubTrafficResult,
  PreAccelTestResult,
  PreAccelSpeedTestResult,
  PreAccelComparisonResult,
  RelayAffinityReprobeReport,
  CampusPortalStatus,
  ConnectionsSnapshotDto,
  CoreLogLineDto,
  AgentModuleDoc,
  SubscriptionUpdateMode,
  SubscriptionNodesUpdateResult,
  MergeSubscriptionsResult,
  ShareBundlePreview,
  ShareBundleExportOutcome,
  ShareBundleImportOutcome,
  SyncSendSessionDto,
  SyncReceiveSessionDto,
  SyncEncryptedFileExportDto,
  SyncPreviewDto,
  SyncReceivedEvent,
  SyncSessionUpdatedEvent,
  LanSyncFirewallStatusDto,
  ExportAgentDocOutcome,
  AgentBootstrapPromptDto,
  GithubIssueDraftDto,
  GroupEvaluationReport,
  CompiledYamlPreview,
  MigrationPreviewDto,
  MigrationTextPreviewResult,
  ProcessCandidateDto,
  ProcessInspectResult,
  DesktopAppCandidate,
  LiveCaptureStartDto,
  LiveCaptureStatusDto,
  LiveCaptureOutcomeDto,
  RefreshGeoDbResult,
  GeoDataStatusDto,
  AppUpdateCheckResult,
  DownloadAndStageUpdateResult,
  PendingUpdatePromptDto,
  MigrationApplyOutcome,
  DanglingRulesAudit,
  DanglingRuleRepairReport,
  SkipUpdateResultDto,
  ApplyUpdateRestartResultDto,
  ExportBackupResult,
  ImportBackupResult,
  UwpLoopbackResult,
  HotSwapCoreResult,
  AccountGuardEventDto,
  AccountGuardStateKind,
  AccountGuardStatusDto,
  AccountGuardTargetStatusDto,
  DomesticImBypassStatusDto,
  WatchdogDecisionEventDto,
  WatchdogDiagnosticsSnapshotDto,
  WatchdogStateSnapshotDto,
  ActiveChainTopologyCandidateDto,
  ActiveChainTopologyDto,
  ChainAttributionAction,
  ChainAttributionOutcome,
  ChainAttributionRecordDto,
  ChainAttributionSummaryDto,
  ChainProbeSampleDto,
  ChainSegmentStatus,
  PreAccelLiveHealthSnapshotDto,
  TopologyVersionDto,
} from "./types";

export { LOCAL_CHAIN_CLONES_SUB_ID } from "./types";
export type * from "./types";
export * from "./errors";
export * from "./ipc";
export * from "./normalizers";

const VALID_ACCOUNT_GUARD_STATES = new Set<AccountGuardStateKind>([
  "idle",
  "checking",
  "protected",
  "switched",
  "risk_alert",
  "inconclusive",
  "disabled",
]);

const DEFAULT_CHAIN_PROBE_SAMPLE: ChainProbeSampleDto = {
  status: "not_probed",
  delay_ms: null,
};

const VALID_CHAIN_ATTRIBUTION_OUTCOMES = new Set<ChainAttributionOutcome>([
  "local_network",
  "domestic_cloud",
  "front_hop",
  "front_to_landing",
  "landing",
  "inconclusive",
  "transient_self_healed",
]);

const VALID_CHAIN_ATTRIBUTION_ACTIONS = new Set<ChainAttributionAction>([
  "keep_current",
  "wait_for_local_network",
  "verify_and_switch_global_cloud",
  "refresh_affinity_cloud",
  "switch_front",
  "try_business_backup_without_blame",
  "use_verified_business_backup",
]);

function normalizeStringArray(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  return raw.filter((item): item is string => typeof item === "string");
}

function safeNonNegNumber(raw: unknown): number {
  return typeof raw === "number" && Number.isFinite(raw) && raw >= 0 ? raw : 0;
}

function safeNullableString(raw: unknown): string | null {
  return typeof raw === "string" ? raw : null;
}

function normalizeAccountGuardState(
  raw: unknown,
  fallback: AccountGuardStateKind
): AccountGuardStateKind {
  if (typeof raw === "string" && VALID_ACCOUNT_GUARD_STATES.has(raw as AccountGuardStateKind)) {
    return raw as AccountGuardStateKind;
  }
  return fallback;
}

function normalizeAccountGuardTarget(raw: unknown): AccountGuardTargetStatusDto | null {
  if (!raw || typeof raw !== "object") return null;
  const r = raw as Partial<AccountGuardTargetStatusDto>;
  return {
    target_kind: typeof r.target_kind === "string" && r.target_kind.trim() ? r.target_kind : "primary_group",
    group_id: safeNullableString(r.group_id),
    group_name: safeNullableString(r.group_name),
    node_id: safeNullableString(r.node_id),
    node_name: safeNullableString(r.node_name),
    state: normalizeAccountGuardState(r.state, "idle"),
    exit_country: safeNullableString(r.exit_country),
    ip_risk_level: safeNullableString(r.ip_risk_level),
    checked_services: normalizeStringArray(r.checked_services),
    failed_services: normalizeStringArray(r.failed_services),
    reasons: normalizeStringArray(r.reasons),
    checked_at: safeNullableString(r.checked_at),
    last_switched_from: safeNullableString(r.last_switched_from),
    last_switched_to: safeNullableString(r.last_switched_to),
    closed_connections: safeNonNegNumber(r.closed_connections),
  };
}

function normalizeAccountGuardEvent(raw: unknown): AccountGuardEventDto | null {
  if (!raw || typeof raw !== "object") return null;
  const r = raw as Partial<AccountGuardEventDto>;
  return {
    timestamp: typeof r.timestamp === "string" ? r.timestamp : "",
    kind: typeof r.kind === "string" && r.kind.trim() ? r.kind : "protected",
    target_label: typeof r.target_label === "string" ? r.target_label : "",
    from_node_name: safeNullableString(r.from_node_name),
    to_node_name: safeNullableString(r.to_node_name),
    reasons: normalizeStringArray(r.reasons),
    closed_connections: safeNonNegNumber(r.closed_connections),
    summary: typeof r.summary === "string" ? r.summary : "",
  };
}

/**
 * Inbound fault-tolerant normalizer for `AccountGuardStatusDto` so legacy or partial
 * backend payloads never throw `.length` / iteration errors on array fields.
 */
export function normalizeAccountGuardStatus(raw: unknown): AccountGuardStatusDto {
  if (!raw || typeof raw !== "object") {
    return {
      enabled: false,
      running: false,
      state: "disabled",
      active_node_id: null,
      active_node_name: null,
      exit_country: null,
      ip_risk_level: null,
      checked_services: [],
      failed_services: [],
      reasons: [],
      last_checked_at: null,
      next_check_at: null,
      last_action_summary: null,
      last_switched_from: null,
      last_switched_to: null,
      closed_connections: 0,
      targets: [],
      recent_events: [],
    };
  }
  const r = raw as Partial<AccountGuardStatusDto>;
  const enabled = Boolean(r.enabled);
  const targets = Array.isArray(r.targets)
    ? r.targets
        .map((item) => normalizeAccountGuardTarget(item))
        .filter((item): item is AccountGuardTargetStatusDto => item !== null)
    : [];
  const recentEvents = Array.isArray(r.recent_events)
    ? r.recent_events
        .map((item) => normalizeAccountGuardEvent(item))
        .filter((item): item is AccountGuardEventDto => item !== null)
    : [];
  const l1StaleHours =
    typeof r.l1_stale_hours === "number" &&
    Number.isFinite(r.l1_stale_hours) &&
    r.l1_stale_hours > 0
      ? r.l1_stale_hours
      : undefined;

  return {
    enabled,
    running: Boolean(r.running),
    state: normalizeAccountGuardState(r.state, enabled ? "idle" : "disabled"),
    active_node_id: safeNullableString(r.active_node_id),
    active_node_name: safeNullableString(r.active_node_name),
    exit_country: safeNullableString(r.exit_country),
    ip_risk_level: safeNullableString(r.ip_risk_level),
    checked_services: normalizeStringArray(r.checked_services),
    failed_services: normalizeStringArray(r.failed_services),
    reasons: normalizeStringArray(r.reasons),
    last_checked_at: safeNullableString(r.last_checked_at),
    next_check_at: safeNullableString(r.next_check_at),
    last_action_summary: safeNullableString(r.last_action_summary),
    last_switched_from: safeNullableString(r.last_switched_from),
    last_switched_to: safeNullableString(r.last_switched_to),
    closed_connections: safeNonNegNumber(r.closed_connections),
    ...(l1StaleHours !== undefined ? { l1_stale_hours: l1StaleHours } : {}),
    targets,
    recent_events: recentEvents,
  };
}

function normalizeTopologyVersion(raw: unknown): TopologyVersionDto {
  if (!raw || typeof raw !== "object") {
    return { core_session_id: 0, topology_gen: 0, route_selection_gen: 0 };
  }
  const r = raw as Partial<TopologyVersionDto>;
  return {
    core_session_id: safeNonNegNumber(r.core_session_id),
    topology_gen: safeNonNegNumber(r.topology_gen),
    route_selection_gen: safeNonNegNumber(r.route_selection_gen),
  };
}

/**
 * Inbound fault-tolerant normalizer for `ActiveChainTopologyDto` guaranteeing
 * iterable array fields (`front_candidates`, `front_member_ids`) even on partial/legacy payloads.
 */
export function normalizeActiveChainTopology(raw: unknown): ActiveChainTopologyDto | null {
  if (!raw || typeof raw !== "object") return null;
  const r = raw as Partial<ActiveChainTopologyDto>;
  const frontMemberIds = normalizeStringArray(r.front_member_ids);
  const rawCandidates: unknown[] = Array.isArray(r.front_candidates) ? r.front_candidates : [];
  const frontCandidates: ActiveChainTopologyCandidateDto[] = rawCandidates
    .filter((item): item is { node_id: string; entry_kind?: unknown } =>
      Boolean(item && typeof item === "object" && typeof (item as { node_id?: unknown }).node_id === "string")
    )
    .map((item) => ({
      node_id: item.node_id,
      entry_kind: typeof item.entry_kind === "string" ? item.entry_kind : "unknown",
    }));

  return {
    version: normalizeTopologyVersion(r.version),
    node_id: typeof r.node_id === "string" ? r.node_id : "",
    front_id: safeNullableString(r.front_id),
    configured_front_id: safeNullableString(r.configured_front_id),
    selection_source: typeof r.selection_source === "string" ? r.selection_source : "unknown",
    selection_verified_live: Boolean(r.selection_verified_live),
    topology_source: typeof r.topology_source === "string" ? r.topology_source : "unknown",
    relay_group_id: safeNullableString(r.relay_group_id),
    is_select_group: typeof r.is_select_group === "boolean" ? r.is_select_group : null,
    front_member_ids: frontMemberIds,
    front_candidates: frontCandidates,
    shared_landing_count:
      typeof r.shared_landing_count === "number" && Number.isFinite(r.shared_landing_count)
        ? r.shared_landing_count
        : null,
    other_landing_count:
      typeof r.other_landing_count === "number" && Number.isFinite(r.other_landing_count)
        ? r.other_landing_count
        : null,
    entry_kind: typeof r.entry_kind === "string" ? r.entry_kind : "unknown",
    cloud_id: safeNullableString(r.cloud_id),
    unresolved: Boolean(r.unresolved),
  };
}

export function normalizeCoreRuntimeInfo(raw: CoreRuntimeInfo): CoreRuntimeInfo {
  if (!raw || typeof raw !== "object") return raw;
  if (raw.active_chain_topology === undefined || raw.active_chain_topology === null) {
    return raw;
  }
  return {
    ...raw,
    active_chain_topology: normalizeActiveChainTopology(raw.active_chain_topology),
  };
}

function normalizeChainProbeSample(raw: unknown): ChainProbeSampleDto {
  if (!raw || typeof raw !== "object") {
    return { ...DEFAULT_CHAIN_PROBE_SAMPLE };
  }
  const r = raw as Partial<ChainProbeSampleDto>;
  const status: ChainSegmentStatus =
    r.status === "not_probed" ||
    r.status === "unverified_route" ||
    r.status === "incomplete" ||
    r.status === "healthy" ||
    r.status === "failed"
      ? r.status
      : "not_probed";
  const delayMs =
    typeof r.delay_ms === "number" && Number.isFinite(r.delay_ms) ? r.delay_ms : null;
  return { status, delay_ms: delayMs };
}

export function normalizeChainAttributionSummary(raw: unknown): ChainAttributionSummaryDto {
  const r = (raw && typeof raw === "object" ? raw : {}) as Partial<ChainAttributionSummaryDto>;
  const outcome: ChainAttributionOutcome =
    typeof r.outcome === "string" &&
    VALID_CHAIN_ATTRIBUTION_OUTCOMES.has(r.outcome as ChainAttributionOutcome)
      ? (r.outcome as ChainAttributionOutcome)
      : "inconclusive";
  const suggestedAction: ChainAttributionAction =
    typeof r.suggested_action === "string" &&
    VALID_CHAIN_ATTRIBUTION_ACTIONS.has(r.suggested_action as ChainAttributionAction)
      ? (r.suggested_action as ChainAttributionAction)
      : "keep_current";
  return {
    outcome,
    blame_allowed: Boolean(r.blame_allowed),
    node_id: typeof r.node_id === "string" ? r.node_id : "",
    ...(r.origin_group_id !== undefined ? { origin_group_id: safeNullableString(r.origin_group_id) } : {}),
    ...(r.origin_kind !== undefined ? { origin_kind: safeNullableString(r.origin_kind) } : {}),
    relay_group_id: safeNullableString(r.relay_group_id),
    from_relay_id: safeNullableString(r.from_relay_id),
    to_relay_id: safeNullableString(r.to_relay_id),
    cloud_id: safeNullableString(r.cloud_id),
    cloud_scope: r.cloud_scope === "global" || r.cloud_scope === "affinity" ? r.cloud_scope : null,
    affinity_group_name: safeNullableString(r.affinity_group_name),
    cloud_selection_rechecked: Boolean(r.cloud_selection_rechecked),
    alternate_cloud_id: safeNullableString(r.alternate_cloud_id),
    business_group_id: safeNullableString(r.business_group_id),
    business_backup_id: safeNullableString(r.business_backup_id),
    evidence_note: typeof r.evidence_note === "string" ? r.evidence_note : "",
    suggested_action: suggestedAction,
    local_network: normalizeChainProbeSample(r.local_network),
    domestic_cloud: normalizeChainProbeSample(r.domestic_cloud),
    front_path: normalizeChainProbeSample(r.front_path),
    control_path: normalizeChainProbeSample(r.control_path),
    alternate_path: normalizeChainProbeSample(r.alternate_path),
    business_backup_path: normalizeChainProbeSample(r.business_backup_path),
    landing_segment: normalizeChainProbeSample(r.landing_segment),
  };
}

function normalizeChainAttributionRecord(raw: unknown): ChainAttributionRecordDto | null {
  if (!raw || typeof raw !== "object") return null;
  const r = raw as Partial<ChainAttributionRecordDto>;
  if (typeof r.sampled_at !== "string") return null;
  return {
    ...(r.attribution_id !== undefined ? { attribution_id: safeNullableString(r.attribution_id) } : {}),
    sampled_at: r.sampled_at,
    version: r.version && typeof r.version === "object" ? normalizeTopologyVersion(r.version) : null,
    summary: normalizeChainAttributionSummary(r.summary),
    action: typeof r.action === "string" ? r.action : "",
    recovered: typeof r.recovered === "boolean" ? r.recovered : null,
  };
}

function normalizeWatchdogState(raw: unknown): WatchdogStateSnapshotDto | null {
  if (!raw || typeof raw !== "object") return null;
  const r = raw as Partial<WatchdogStateSnapshotDto>;
  return {
    updated_at: typeof r.updated_at === "string" ? r.updated_at : "",
    active_backoffs: Array.isArray(r.active_backoffs) ? r.active_backoffs : [],
    cooldown_nodes: Array.isArray(r.cooldown_nodes) ? r.cooldown_nodes : [],
    ...(r.group_selection_origins && typeof r.group_selection_origins === "object"
      ? { group_selection_origins: r.group_selection_origins }
      : {}),
    recent_events: Array.isArray(r.recent_events)
      ? r.recent_events.filter((ev): ev is WatchdogDecisionEventDto => Boolean(ev && typeof ev === "object"))
      : [],
  };
}

export function normalizeWatchdogDiagnosticsSnapshot(raw: unknown): WatchdogDiagnosticsSnapshotDto {
  if (!raw || typeof raw !== "object") {
    return {
      watchdog_state: null,
      chain_attributions: [],
      preaccel_live_health: null,
      primary_group_id: null,
      primary_latest_attribution: null,
      primary_latest_decision: null,
      latest_attribution_by_group: {},
    };
  }
  const r = raw as Partial<WatchdogDiagnosticsSnapshotDto>;
  const chainAttributions = Array.isArray(r.chain_attributions)
    ? r.chain_attributions
        .map((item) => normalizeChainAttributionRecord(item))
        .filter((item): item is ChainAttributionRecordDto => item !== null)
    : [];
  const latestByGroup: Record<string, ChainAttributionRecordDto> = {};
  if (r.latest_attribution_by_group && typeof r.latest_attribution_by_group === "object") {
    for (const [gid, rec] of Object.entries(r.latest_attribution_by_group)) {
      const normalizedRec = normalizeChainAttributionRecord(rec);
      if (normalizedRec) {
        latestByGroup[gid] = normalizedRec;
      }
    }
  }
  const rawHealth = r.preaccel_live_health;
  const preaccelLiveHealth: PreAccelLiveHealthSnapshotDto | null =
    rawHealth && typeof rawHealth === "object"
      ? {
          sampled_at: typeof rawHealth.sampled_at === "string" ? rawHealth.sampled_at : "",
          active_relay: safeNullableString(rawHealth.active_relay),
          degraded_direct: Boolean(rawHealth.degraded_direct),
          samples: Array.isArray(rawHealth.samples) ? rawHealth.samples : [],
        }
      : null;

  return {
    watchdog_state: normalizeWatchdogState(r.watchdog_state),
    chain_attributions: chainAttributions,
    preaccel_live_health: preaccelLiveHealth,
    primary_group_id: safeNullableString(r.primary_group_id),
    primary_latest_attribution: normalizeChainAttributionRecord(r.primary_latest_attribution),
    primary_latest_decision:
      r.primary_latest_decision && typeof r.primary_latest_decision === "object"
        ? r.primary_latest_decision
        : null,
    latest_attribution_by_group: latestByGroup,
  };
}

let previewMockPromise: Promise<typeof import("./previewMock")> | null = null;

/**
 * Dynamically load browser preview mock helpers and fixtures on demand.
 */
export async function loadPreviewMock(): Promise<typeof import("./previewMock")> {
  if (!previewMockPromise) {
    previewMockPromise = import("./previewMock");
  }
  return previewMockPromise;
}

function subscribePreviewMock(
  setup: (mod: typeof import("./previewMock")) => () => void
): () => void {
  let disposed = false;
  let unsub: (() => void) | null = null;
  void loadPreviewMock().then((mod) => {
    if (!disposed) {
      unsub = setup(mod);
    }
  });
  return () => {
    disposed = true;
    unsub?.();
  };
}

export const catcloudApi = {
  async getConfig(): Promise<AppConfig> {
    if (isTauriEnv()) return tauriInvokeOrThrow<AppConfig>("get_app_config");
    const { previewApi } = await loadPreviewMock();
    return previewApi.getConfig();
  },

  async saveConfig(next: AppConfig): Promise<AppConfig> {
    if (isTauriEnv()) {
      const wireUpdate: AppConfig["update"] = {
        repo: next.update.repo,
        mode: next.update.mode,
        check_interval_min: next.update.check_interval_min,
        include_prerelease: next.update.include_prerelease,
        auto_download: next.update.auto_download ?? true,
      };
      const wireConfig: AppConfig = {
        ...next,
        update: wireUpdate,
      };
      delete wireConfig.behavior;
      return tauriInvokeOrThrow<AppConfig>("save_app_config", { config: wireConfig });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.saveConfig(next);
  },

  async markOnboardingCompleted(): Promise<void> {
    if (isTauriEnv()) {
      await tauriInvokeOrThrow<void>("mark_onboarding_completed");
      return;
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.markOnboardingCompleted();
  },

  async getFullConfig(): Promise<FullAppConfig> {
    if (isTauriEnv()) return tauriInvokeOrThrow<FullAppConfig>("get_full_config");
    const { previewApi } = await loadPreviewMock();
    return previewApi.getFullConfig();
  },

  async saveFullConfig(next: FullAppConfig): Promise<FullAppConfig> {
    if (isTauriEnv()) return tauriInvokeOrThrow<FullAppConfig>("save_full_config", { next });
    const { previewApi } = await loadPreviewMock();
    return previewApi.saveFullConfig(next);
  },

  async saveExtendedSettings(patch: Record<string, unknown>): Promise<FullAppConfig> {
    if (isTauriEnv()) return tauriInvokeOrThrow<FullAppConfig>("save_extended_settings", { patch });
    const { previewApi } = await loadPreviewMock();
    return previewApi.saveExtendedSettings(patch);
  },

  async getRuntimeInfo(): Promise<CoreRuntimeInfo> {
    if (isTauriEnv()) {
      return normalizeCoreRuntimeInfo(await tauriInvokeOrThrow<CoreRuntimeInfo>("get_runtime_info"));
    }
    const { previewApi } = await loadPreviewMock();
    return normalizeCoreRuntimeInfo(await previewApi.getRuntimeInfo());
  },

  async startCore(): Promise<CoreRuntimeInfo> {
    if (isTauriEnv()) {
      return normalizeCoreRuntimeInfo(await tauriInvokeOrThrow<CoreRuntimeInfo>("start_core"));
    }
    const { previewApi } = await loadPreviewMock();
    return normalizeCoreRuntimeInfo(await previewApi.startCore());
  },

  async stopCore(): Promise<CoreRuntimeInfo> {
    if (isTauriEnv()) {
      return normalizeCoreRuntimeInfo(await tauriInvokeOrThrow<CoreRuntimeInfo>("stop_core"));
    }
    const { previewApi } = await loadPreviewMock();
    return normalizeCoreRuntimeInfo(await previewApi.stopCore());
  },

  async disableAllProxyAndStopCore(): Promise<RuntimeInfoDto> {
    if (isTauriEnv()) {
      return normalizeCoreRuntimeInfo(
        await tauriInvokeOrThrow<RuntimeInfoDto>("disable_all_proxy_and_stop_core")
      );
    }
    const { previewApi } = await loadPreviewMock();
    return normalizeCoreRuntimeInfo(await previewApi.disableAllProxyAndStopCore());
  },

  async enableProxyPower(): Promise<CoreRuntimeInfo> {
    if (isTauriEnv()) {
      return normalizeCoreRuntimeInfo(await tauriInvokeOrThrow<CoreRuntimeInfo>("enable_proxy_power"));
    }
    const { previewApi } = await loadPreviewMock();
    return normalizeCoreRuntimeInfo(await previewApi.enableProxyPower());
  },

  async consumePendingNav(): Promise<string | null> {
    if (isTauriEnv()) {
      const raw = await tauriInvokeOrThrow<string | null>("consume_pending_nav");
      return typeof raw === "string" && raw.trim() ? raw.trim() : null;
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.consumePendingNav();
  },

  async restartCore(): Promise<CoreRuntimeInfo> {
    if (isTauriEnv()) {
      return normalizeCoreRuntimeInfo(await tauriInvokeOrThrow<CoreRuntimeInfo>("restart_core"));
    }
    const { previewApi } = await loadPreviewMock();
    return normalizeCoreRuntimeInfo(await previewApi.restartCore());
  },

  async reloadCoreConfig(forceDiskReload = false): Promise<ReloadOutcome> {
    if (isTauriEnv()) return tauriInvokeOrThrow<ReloadOutcome>("reload_core_config", { forceDiskReload });
    const { previewApi } = await loadPreviewMock();
    return previewApi.reloadCoreConfig(forceDiskReload);
  },

  async setProxyMode(mode: ProxyMode): Promise<ProxyMode> {
    if (isTauriEnv()) return tauriInvokeOrThrow<ProxyMode>("set_proxy_mode", { mode });
    const { previewApi } = await loadPreviewMock();
    return previewApi.setProxyMode(mode);
  },

  async toggleSystemProxy(enabled: boolean): Promise<boolean> {
    if (isTauriEnv()) return tauriInvokeOrThrow<boolean>("set_system_proxy", { enabled });
    const { previewApi } = await loadPreviewMock();
    return previewApi.toggleSystemProxy(enabled);
  },

  async toggleTun(enabled: boolean): Promise<boolean> {
    if (isTauriEnv()) return tauriInvokeOrThrow<boolean>("set_tun_enabled", { enabled });
    const { previewApi } = await loadPreviewMock();
    return previewApi.toggleTun(enabled);
  },

  async switchNextBestNode(groupId = ""): Promise<SwitchResult> {
    if (isTauriEnv()) return tauriInvokeOrThrow<SwitchResult>("switch_next_best_node", { groupId });
    const { previewApi } = await loadPreviewMock();
    return previewApi.switchNextBestNode(groupId);
  },

  async selectGroupNode(groupId: string, nodeId: string, closeOld = true, activateGroup?: boolean): Promise<SwitchResult> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<SwitchResult>("select_group_node", {
        groupId,
        nodeId,
        closeOld,
        activateGroup: activateGroup ?? null,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.selectGroupNode(groupId, nodeId, closeOld, activateGroup);
  },

  async setActiveGroup(groupId: string): Promise<CoreRuntimeInfo> {
    if (isTauriEnv()) {
      return normalizeCoreRuntimeInfo(
        await tauriInvokeOrThrow<CoreRuntimeInfo>("set_active_group", { groupId })
      );
    }
    const { previewApi } = await loadPreviewMock();
    return normalizeCoreRuntimeInfo(await previewApi.setActiveGroup(groupId));
  },

  async selectSingleNode(nodeId: string): Promise<CoreRuntimeInfo> {
    if (isTauriEnv()) {
      return normalizeCoreRuntimeInfo(
        await tauriInvokeOrThrow<CoreRuntimeInfo>("select_single_node", { nodeId })
      );
    }
    const { previewApi } = await loadPreviewMock();
    return normalizeCoreRuntimeInfo(await previewApi.selectSingleNode(nodeId));
  },

  async toggleCapsuleWindow(): Promise<boolean> {
    if (isTauriEnv()) return tauriInvokeOrThrow<boolean>("toggle_capsule_window");
    const { previewApi } = await loadPreviewMock();
    return previewApi.toggleCapsuleWindow();
  },

  async showMainWindow(): Promise<void> {
    if (isTauriEnv()) {
      await tauriInvokeOrThrow<void>("show_main_window");
      return;
    }
    const { previewApi } = await loadPreviewMock();
    await previewApi.showMainWindow();
  },

  async enterWindowlessMode(): Promise<void> {
    if (isTauriEnv()) {
      await tauriInvokeOrThrow<void>("enter_windowless_mode");
      return;
    }
    const { previewApi } = await loadPreviewMock();
    await previewApi.enterWindowlessMode();
  },

  async listGroups(): Promise<MultiGroup[]> {
    if (isTauriEnv()) {
      const rows = await tauriInvokeOrThrow<MultiGroup[]>("list_multi_groups");
      return rows.map(normalizeMultiGroup);
    }
    const { previewApi } = await loadPreviewMock();
    return (await previewApi.listGroups()).map(normalizeMultiGroup);
  },

  async upsertMultiGroup(group: MultiGroup): Promise<MultiGroup> {
    if (isTauriEnv()) {
      return normalizeMultiGroup(
        await tauriInvokeOrThrow<MultiGroup>("upsert_multi_group", { group })
      );
    }
    const { previewApi } = await loadPreviewMock();
    return normalizeMultiGroup(await previewApi.upsertMultiGroup(group));
  },

  async deleteMultiGroup(groupId: string): Promise<boolean> {
    if (isTauriEnv()) return tauriInvokeOrThrow<boolean>("delete_multi_group", { groupId });
    const { previewApi } = await loadPreviewMock();
    return previewApi.deleteMultiGroup(groupId);
  },

  async updateMultiGroupMembers(groupId: string, memberNodeIds: string[]): Promise<MultiGroup> {
    if (isTauriEnv()) {
      return normalizeMultiGroup(
        await tauriInvokeOrThrow<MultiGroup>("update_multi_group_members", {
          groupId,
          memberNodeIds,
        })
      );
    }
    const { previewApi } = await loadPreviewMock();
    return normalizeMultiGroup(
      await previewApi.updateMultiGroupMembers(groupId, memberNodeIds)
    );
  },

  async updateGroupFallbackMembers(
    groupId: string,
    fallbackNodeIds: string[]
  ): Promise<MultiGroup> {
    if (isTauriEnv()) {
      return normalizeMultiGroup(
        await tauriInvokeOrThrow<MultiGroup>("update_group_fallback_members", {
          groupId,
          fallbackNodeIds,
        })
      );
    }
    const { previewApi } = await loadPreviewMock();
    return normalizeMultiGroup(
      await previewApi.updateGroupFallbackMembers(groupId, fallbackNodeIds)
    );
  },

  async listNodes(): Promise<ProxyNode[]> {
    if (isTauriEnv()) return tauriInvokeOrThrow<ProxyNode[]>("list_nodes");
    const { previewApi } = await loadPreviewMock();
    return previewApi.listNodes();
  },

  async setNodesPreAccelOverride(nodeIds: string[], overrideMode: PreAccelOverrideMode): Promise<number> {
    if (isTauriEnv()) return tauriInvokeOrThrow<number>("set_nodes_preaccel_override", { nodeIds, overrideMode });
    const { previewApi } = await loadPreviewMock();
    return previewApi.setNodesPreAccelOverride(nodeIds, overrideMode);
  },

  async setNodesChainProxy(nodeIds: string[], chainTarget: ChainDialerTarget | null): Promise<number> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<number>("set_nodes_chain_proxy", {
        nodeIds,
        chainTarget,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.setNodesChainProxy(nodeIds, chainTarget);
  },

  async cloneNodeWithChain(params: {
    sourceNodeId: string;
    name?: string | null;
    chainTarget: ChainDialerTarget | null;
    addToGroupIds?: string[] | null;
  }): Promise<ProxyNode> {
    const trimmedName = params.name?.trim() || null;
    const addToGroupIds =
      params.addToGroupIds && params.addToGroupIds.length > 0 ? params.addToGroupIds : null;
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<ProxyNode>("clone_node_with_chain", {
        sourceNodeId: params.sourceNodeId,
        name: trimmedName,
        chainTarget: params.chainTarget,
        addToGroupIds,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.cloneNodeWithChain({
      sourceNodeId: params.sourceNodeId,
      name: trimmedName,
      chainTarget: params.chainTarget,
      addToGroupIds,
    });
  },

  async renameNode(nodeId: string, newName: string): Promise<boolean> {
    const trimmed = newName.trim();
    if (!trimmed) {
      throw new Error("节点名称不能为空");
    }
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<boolean>("rename_node", {
        nodeId,
        newName: trimmed,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.renameNode(nodeId, trimmed);
  },

  async deleteNode(nodeId: string): Promise<number> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<number>("delete_node", { nodeId });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.deleteNode(nodeId);
  },

  async listProbeDefinitions(): Promise<ProbeDefinition[]> {
    if (isTauriEnv()) return tauriInvokeOrThrow<ProbeDefinition[]>("list_probe_definitions");
    const { previewApi } = await loadPreviewMock();
    return previewApi.listProbeDefinitions();
  },

  async upsertProbeDefinition(probe: ProbeDefinition): Promise<ProbeDefinition> {
    if (isTauriEnv()) return tauriInvokeOrThrow<ProbeDefinition>("upsert_probe_definition", { probe });
    const { previewApi } = await loadPreviewMock();
    return previewApi.upsertProbeDefinition(probe);
  },

  async deleteProbeDefinition(probeId: string): Promise<boolean> {
    if (isTauriEnv()) return tauriInvokeOrThrow<boolean>("delete_probe_definition", { probeId });
    const { previewApi } = await loadPreviewMock();
    return previewApi.deleteProbeDefinition(probeId);
  },

  async listProbeSnapshots(): Promise<Record<string, ProbeSnapshot>> {
    if (isTauriEnv()) return tauriInvokeOrThrow<Record<string, ProbeSnapshot>>("list_probe_snapshots");
    const { previewApi } = await loadPreviewMock();
    return previewApi.listProbeSnapshots();
  },

  async runIsolatedProbes(nodeIds: string[], probeIds: string[], maxTier: "latency" | "unlock" | "full" = "full", includeKeepalive = false, usePreaccel?: boolean): Promise<RunIsolatedProbesResult> {
    if (isTauriEnv()) {
      const args: Record<string, unknown> = {
        nodeIds,
        probeIds,
        maxTier,
        includeKeepalive,
      };
      if (usePreaccel !== undefined) {
        args.usePreaccel = usePreaccel;
      }
      return tauriInvokeOrThrow<RunIsolatedProbesResult>("run_isolated_probes", args);
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.runIsolatedProbes(nodeIds, probeIds, maxTier, includeKeepalive, usePreaccel);
  },

  async cancelIsolatedProbes(): Promise<boolean> {
    if (isTauriEnv()) return tauriInvokeOrThrow<boolean>("cancel_isolated_probes");
    const { previewApi } = await loadPreviewMock();
    return previewApi.cancelIsolatedProbes();
  },

  async pickWallpaperImage(): Promise<PickWallpaperResult> {
    if (isTauriEnv()) return tauriInvokeOrThrow<PickWallpaperResult>("pick_wallpaper_image");
    const { previewApi } = await loadPreviewMock();
    return previewApi.pickWallpaperImage();
  },

  async resolveWallpaperDataUrl(path: string): Promise<string | null> {
    if (isTauriEnv()) return tauriInvokeOrThrow<string | null>("resolve_wallpaper_data_url", { path });
    const { previewApi } = await loadPreviewMock();
    return previewApi.resolveWallpaperDataUrl(path);
  },

  async listSubscriptions(): Promise<SubscriptionRecord[]> {
    if (isTauriEnv()) return tauriInvokeOrThrow<SubscriptionRecord[]>("list_subscriptions");
    const { previewApi } = await loadPreviewMock();
    return previewApi.listSubscriptions();
  },

  async upsertSubscription(record: SubscriptionRecord): Promise<SubscriptionRecord> {
    const { source: legacySource, ...cleanRecord } = record as SubscriptionRecord & {
          source?: string;
        };
    const payloadRecord: SubscriptionRecord = {
          ...cleanRecord,
          url_or_cmd: cleanRecord.url_or_cmd || legacySource || "",
        };
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<SubscriptionRecord>("upsert_subscription", {
        record: payloadRecord,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.upsertSubscription(record);
  },

  async deleteSubscription(subId: string): Promise<boolean> {
    if (isTauriEnv()) return tauriInvokeOrThrow<boolean>("delete_subscription", { subId });
    const { previewApi } = await loadPreviewMock();
    return previewApi.deleteSubscription(subId);
  },

  async renameSubscription(subId: string, newName: string): Promise<SubscriptionRecord> {
    const trimmed = newName.trim();
    if (!trimmed) {
      throw new Error("订阅组名称不能为空");
    }
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<SubscriptionRecord>("rename_subscription", {
        subId,
        newName: trimmed,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.renameSubscription(subId, newName);
  },

  async applyNodesToExistingSubscription(targetSubId: string, nodes: ProxyNode[], mode: SubscriptionUpdateMode): Promise<SubscriptionNodesUpdateResult> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<SubscriptionNodesUpdateResult>(
        "apply_nodes_to_existing_subscription",
        {
          targetSubId,
          nodes,
          mode,
        }
      );
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.applyNodesToExistingSubscription(targetSubId, nodes, mode);
  },

  async mergeSubscriptions(params: {
    sourceSubId: string;
    targetSubId: string;
    newTargetName?: string | null;
    deduplicate?: boolean;
    convertTargetToMigrated?: boolean;
    trafficPolicy?: "keep_target" | "keep_source" | "sum_traffic" | "clear";
  }): Promise<MergeSubscriptionsResult> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<MergeSubscriptionsResult>("merge_subscriptions", {
        sourceSubId: params.sourceSubId,
        targetSubId: params.targetSubId,
        newTargetName: params.newTargetName?.trim() || null,
        deduplicate: params.deduplicate ?? true,
        convertTargetToMigrated: params.convertTargetToMigrated ?? false,
        trafficPolicy: params.trafficPolicy ?? "keep_target",
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.mergeSubscriptions(params);
  },

  async exportShareBundleDialog(params: {
    name: string;
    description?: string | null;
    nodeIds: string[];
    relayIds: string[];
  }): Promise<ShareBundleExportOutcome> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<ShareBundleExportOutcome>("export_share_bundle_dialog", {
        name: params.name.trim() || "猫猫云梯分享包",
        description: params.description?.trim() || null,
        nodeIds: params.nodeIds,
        relayIds: params.relayIds,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.exportShareBundleDialog(params);
  },

  async pickAndPreviewShareBundle(): Promise<ShareBundlePreview | null> {
    if (isTauriEnv()) return tauriInvokeOrThrow<ShareBundlePreview | null>("pick_and_preview_share_bundle");
    const { previewApi } = await loadPreviewMock();
    return previewApi.pickAndPreviewShareBundle();
  },

  async importShareBundle(params: {
    zipPath: string;
    selectedNodeIds: string[];
    selectedRelayIds: string[];
    targetSubId?: string | null;
    newSubName?: string | null;
    updateMode?: SubscriptionUpdateMode;
  }): Promise<ShareBundleImportOutcome> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<ShareBundleImportOutcome>("import_share_bundle", {
        zipPath: params.zipPath,
        selectedNodeIds: params.selectedNodeIds,
        selectedRelayIds: params.selectedRelayIds,
        targetSubId: params.targetSubId ?? null,
        newSubName: params.newSubName?.trim() || null,
        updateMode: params.updateMode ?? "merge_dedup",
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.importShareBundle(params);
  },

  async startSyncSendSession(params: {
    name?: string | null;
    description?: string | null;
    nodeIds: string[];
    relayIds: string[];
    includeGroups?: boolean;
    customEndpoint?: string | null;
    ttlSec?: number | null;
    allowMultiple?: boolean;
  }): Promise<SyncSendSessionDto> {
    const customEndpoint = params.customEndpoint?.trim() || null;
    const ttlSec = params.ttlSec ?? 180;
    const allowMultiple = params.allowMultiple ?? false;
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<SyncSendSessionDto>("start_sync_send_session", {
        name: params.name?.trim() || "CatCloud Sync",
        description: params.description?.trim() || null,
        nodeIds: params.nodeIds,
        relayIds: params.relayIds,
        includeGroups: params.includeGroups ?? true,
        customEndpoint,
        ttlSec,
        allowMultiple,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.startSyncSendSession(params);
  },

  async cancelSyncSendSession(sessionId: string): Promise<boolean> {
    if (isTauriEnv()) return tauriInvokeOrThrow<boolean>("cancel_sync_send_session", { sessionId });
    const { previewApi } = await loadPreviewMock();
    return previewApi.cancelSyncSendSession(sessionId);
  },

  async exportEncryptedSyncFile(params: {
    name?: string | null;
    description?: string | null;
    nodeIds: string[];
    relayIds: string[];
    includeGroups?: boolean;
  }): Promise<SyncEncryptedFileExportDto> {
    const name = params.name?.trim() || "CatCloud Sync";
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<SyncEncryptedFileExportDto>("export_encrypted_sync_file", {
        name,
        description: params.description?.trim() || null,
        nodeIds: params.nodeIds,
        relayIds: params.relayIds,
        includeGroups: params.includeGroups ?? true,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.exportEncryptedSyncFile(params);
  },

  async startSyncReceiveListener(params?: {
    customEndpoint?: string | null;
    ttlSec?: number | null;
    allowMultiple?: boolean;
  }): Promise<SyncReceiveSessionDto> {
    const customEndpoint = params?.customEndpoint?.trim() || null;
    const ttlSec = params?.ttlSec ?? 180;
    const allowMultiple = params?.allowMultiple ?? false;
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<SyncReceiveSessionDto>("start_sync_receive_listener", {
        customEndpoint,
        ttlSec,
        allowMultiple,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.startSyncReceiveListener(params);
  },

  async cancelSyncReceiveSession(sessionId: string): Promise<boolean> {
    if (isTauriEnv()) return tauriInvokeOrThrow<boolean>("cancel_sync_receive_session", { sessionId });
    const { previewApi } = await loadPreviewMock();
    return previewApi.cancelSyncReceiveSession(sessionId);
  },

  async getLanSyncFirewallStatus(): Promise<LanSyncFirewallStatusDto> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<LanSyncFirewallStatusDto>("get_lan_sync_firewall_status");
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.getLanSyncFirewallStatus();
  },

  async allowLanSyncFirewall(): Promise<LanSyncFirewallStatusDto> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<LanSyncFirewallStatusDto>("allow_lan_sync_firewall");
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.allowLanSyncFirewall();
  },

  async previewSyncSource(params: {
    sourceInput?: string | null;
    pin?: string | null;
    pendingToken?: string | null;
    pickCcsyncFile?: boolean;
  }): Promise<SyncPreviewDto | null> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<SyncPreviewDto | null>("preview_sync_source", {
        sourceInput: params.sourceInput?.trim() || null,
        pin: params.pin?.trim() || null,
        pendingToken: params.pendingToken?.trim() || null,
        pickCcsyncFile: params.pickCcsyncFile ?? false,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.previewSyncSource(params);
  },

  async applySyncImport(params: {
    pendingToken: string;
    selectedNodeIds: string[];
    selectedRelayIds: string[];
    importGroups?: boolean;
    targetSubId?: string | null;
    newSubName?: string | null;
    updateMode?: SubscriptionUpdateMode;
  }): Promise<ShareBundleImportOutcome> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<ShareBundleImportOutcome>("apply_sync_import", {
        pendingToken: params.pendingToken,
        selectedNodeIds: params.selectedNodeIds,
        selectedRelayIds: params.selectedRelayIds,
        importGroups: params.importGroups ?? true,
        targetSubId: params.targetSubId ?? null,
        newSubName: params.newSubName?.trim() || null,
        updateMode: params.updateMode ?? "merge_dedup",
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.applySyncImport(params);
  },

  async refreshSubscription(subId: string, options?: { bearerSecret?: string | null; endpointUrl?: string | null }): Promise<RefreshSubscriptionResult> {
    if (isTauriEnv()) {
      const args: Record<string, unknown> = { subId };
      if (options?.bearerSecret !== undefined) {
        args.bearerSecret = options.bearerSecret;
      }
      if (options?.endpointUrl !== undefined) {
        args.endpointUrl = options.endpointUrl;
      }
      return tauriInvokeOrThrow<RefreshSubscriptionResult>("refresh_subscription", args);
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.refreshSubscription(subId, options);
  },

  async refreshAllSubscriptions(): Promise<RefreshAllSubscriptionsResult> {
    if (isTauriEnv()) return tauriInvokeOrThrow<RefreshAllSubscriptionsResult>("refresh_all_subscriptions");
    const { previewApi } = await loadPreviewMock();
    return previewApi.refreshAllSubscriptions();
  },

  async refreshSubscriptionTraffic(subId: string): Promise<RefreshSubTrafficResult> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<RefreshSubTrafficResult>("refresh_subscription_traffic", { subId });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.refreshSubscriptionTraffic(subId);
  },

  async refreshAllSubscriptionTraffic(opts?: {
    onlyWithQuota?: boolean;
    force?: boolean;
    minAgeSec?: number;
  }): Promise<RefreshAllSubTrafficResult> {
    if (isTauriEnv()) {
      const args: Record<string, unknown> = {};
      if (opts?.onlyWithQuota !== undefined) args.onlyWithQuota = opts.onlyWithQuota;
      if (opts?.force !== undefined) args.force = opts.force;
      if (opts?.minAgeSec !== undefined) args.minAgeSec = opts.minAgeSec;
      return tauriInvokeOrThrow<RefreshAllSubTrafficResult>("refresh_all_subscription_traffic", args);
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.refreshAllSubscriptionTraffic(opts);
  },

  async updateSubscriptionSettings(
    subId: string,
    patch: { name?: string; url_or_cmd?: string; nodes_locked?: boolean }
  ): Promise<SubscriptionRecord> {
    if (isTauriEnv()) {
      const args: Record<string, unknown> = { subId };
      if (patch.name !== undefined) args.name = patch.name;
      if (patch.url_or_cmd !== undefined) args.urlOrCmd = patch.url_or_cmd;
      if (patch.nodes_locked !== undefined) args.nodesLocked = patch.nodes_locked;
      return tauriInvokeOrThrow<SubscriptionRecord>("update_subscription_settings", args);
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.updateSubscriptionSettings(subId, patch);
  },

  async listPreAccelRelays(): Promise<PreAccelRelay[]> {
    if (isTauriEnv()) return tauriInvokeOrThrow<PreAccelRelay[]>("list_preaccel_relays");
    const { previewApi } = await loadPreviewMock();
    return previewApi.listPreAccelRelays();
  },

  async upsertPreAccelRelay(relay: PreAccelRelay): Promise<PreAccelRelay> {
    if (isTauriEnv()) return tauriInvokeOrThrow<PreAccelRelay>("upsert_preaccel_relay", { relay });
    const { previewApi } = await loadPreviewMock();
    return previewApi.upsertPreAccelRelay(relay);
  },

  async deletePreAccelRelay(relayId: string): Promise<boolean> {
    if (isTauriEnv()) return tauriInvokeOrThrow<boolean>("delete_preaccel_relay", { relayId });
    const { previewApi } = await loadPreviewMock();
    return previewApi.deletePreAccelRelay(relayId);
  },

  async togglePreAccel(enabled: boolean): Promise<boolean> {
    if (isTauriEnv()) return tauriInvokeOrThrow<boolean>("toggle_preaccel", { enabled });
    const { previewApi } = await loadPreviewMock();
    return previewApi.togglePreAccel(enabled);
  },

  async getGlobalPreAccelStatus(): Promise<GlobalPreAccelStatus> {
    if (isTauriEnv()) {
      const raw = await tauriInvokeOrThrow<unknown>("get_global_preaccel_status");
      return normalizeGlobalPreAccelStatus(raw);
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.getGlobalPreAccelStatus();
  },

  async toggleGlobalPreAccel(enabled: boolean): Promise<GlobalPreAccelStatus> {
    if (isTauriEnv()) {
      const raw = await tauriInvokeOrThrow<unknown>("toggle_global_preaccel", { enabled });
      if (raw && typeof raw === "object" && "running" in raw) {
        return normalizeGlobalPreAccelStatus(raw);
      }
      return catcloudApi.getGlobalPreAccelStatus();
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.toggleGlobalPreAccel(enabled);
  },

  async updateGlobalPreAccelSettings(
    scope: GlobalPreAccelScope,
    targetProcesses: string[],
    windivertDir: string | null = null,
    excludedProcesses?: string[],
    standaloneWindivertEnabled?: boolean
  ): Promise<GlobalPreAccelStatus> {
    if (isTauriEnv()) {
      const payload: Record<string, unknown> = {
        scope,
        targetProcesses,
        windivertDir,
      };
      if (excludedProcesses !== undefined) {
        payload.excludedProcesses = excludedProcesses;
      }
      if (standaloneWindivertEnabled !== undefined) {
        payload.standaloneWindivertEnabled = standaloneWindivertEnabled;
      }
      const raw = await tauriInvokeOrThrow<unknown>("update_global_preaccel_settings", payload);
      if (raw && typeof raw === "object" && "running" in raw) {
        return normalizeGlobalPreAccelStatus(raw);
      }
      return catcloudApi.getGlobalPreAccelStatus();
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.updateGlobalPreAccelSettings(
      scope,
      targetProcesses,
      windivertDir,
      excludedProcesses,
      standaloneWindivertEnabled
    );
  },

  async installWinDivertDriver(): Promise<GlobalPreAccelStatus> {
    if (isTauriEnv()) {
      const raw = await tauriInvokeOrThrow<unknown>("install_windivert_driver");
      if (raw && typeof raw === "object" && "running" in raw) {
        return normalizeGlobalPreAccelStatus(raw);
      }
      const latest = await catcloudApi.getGlobalPreAccelStatus();
      if (typeof raw === "string" && raw.trim() && !latest.windivert_path) {
        return { ...latest, windivert_available: true, windivert_path: raw.trim() };
      }
      return latest;
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.installWinDivertDriver();
  },

  async relaunchAsAdminForGlobalPreAccel(): Promise<boolean> {
    if (isTauriEnv()) return tauriInvokeOrThrow<boolean>("relaunch_as_admin_for_global_preaccel");
    const { previewApi } = await loadPreviewMock();
    return previewApi.relaunchAsAdminForGlobalPreAccel();
  },

  async verifyGlobalPreAccel(): Promise<GlobalPreAccelStatus> {
    if (isTauriEnv()) {
      const raw = await tauriInvokeOrThrow<unknown>("verify_global_preaccel");
      return normalizeGlobalPreAccelStatus(raw);
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.verifyGlobalPreAccel();
  },

  async failoverPreAccel(): Promise<string | null> {
    if (isTauriEnv()) return tauriInvokeOrThrow<string | null>("failover_preaccel");
    const { previewApi } = await loadPreviewMock();
    return previewApi.failoverPreAccel();
  },

  async selectPreAccelRelay(relayId: string): Promise<string> {
    if (isTauriEnv()) return tauriInvokeOrThrow<string>("select_preaccel_relay", { relayId });
    const { previewApi } = await loadPreviewMock();
    return previewApi.selectPreAccelRelay(relayId);
  },

  async reorderPreAccelRelays(orderedIds: string[]): Promise<PreAccelRelay[]> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<PreAccelRelay[]>("reorder_preaccel_relays", { orderedIds });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.reorderPreAccelRelays(orderedIds);
  },

  async getDirectHostsEligibleForRelayReprobe(): Promise<string[]> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<string[]>("get_direct_hosts_eligible_for_relay_reprobe");
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.getDirectHostsEligibleForRelayReprobe();
  },

  async reprobeDirectHostsRelayAffinity(force = false): Promise<RelayAffinityReprobeReport> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<RelayAffinityReprobeReport>(
        "reprobe_direct_hosts_relay_affinity",
        { force }
      );
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.reprobeDirectHostsRelayAffinity(force);
  },

  async importMmRelayInput(raw: string): Promise<PreAccelRelay[]> {
    if (isTauriEnv()) return tauriInvokeOrThrow<PreAccelRelay[]>("import_mmrelay_input", { raw });
    const { previewApi } = await loadPreviewMock();
    return previewApi.importMmRelayInput(raw);
  },

  async testPreAccelRelays(relayIds: string[] | null = null): Promise<PreAccelTestResult[]> {
    if (isTauriEnv()) return tauriInvokeOrThrow<PreAccelTestResult[]>("test_preaccel_relays", { relayIds });
    const { previewApi } = await loadPreviewMock();
    return previewApi.testPreAccelRelays(relayIds);
  },

  async testPreAccelRelaySpeeds(relayIds: string[] | null = null, nodeId: string | null = null): Promise<PreAccelSpeedTestResult[]> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<PreAccelSpeedTestResult[]>("test_preaccel_relay_speeds", {
        relayIds,
        nodeId,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.testPreAccelRelaySpeeds(relayIds, nodeId);
  },

  async benchmarkPreAccelComparison(relayId?: string | null, nodeId?: string | null): Promise<PreAccelComparisonResult> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<PreAccelComparisonResult>("benchmark_preaccel_comparison", {
        relayId: relayId ?? null,
        nodeId: nodeId ?? null,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.benchmarkPreAccelComparison(relayId, nodeId);
  },

  async checkCampusPortal(): Promise<CampusPortalStatus> {
    if (isTauriEnv()) return tauriInvokeOrThrow<CampusPortalStatus>("check_campus_portal");
    const { previewApi } = await loadPreviewMock();
    return previewApi.checkCampusPortal();
  },

  async getExitIpInfo(): Promise<ExitIpInfo> {
    if (isTauriEnv()) return tauriInvokeOrThrow<ExitIpInfo>("get_exit_ip_info");
    const { previewApi } = await loadPreviewMock();
    return previewApi.getExitIpInfo();
  },

  async checkQuickSites(): Promise<SiteCheckItem[]> {
    if (isTauriEnv()) return tauriInvokeOrThrow<SiteCheckItem[]>("check_quick_sites");
    const { previewApi } = await loadPreviewMock();
    return previewApi.checkQuickSites();
  },

  async getActiveConnections(): Promise<ConnectionsSnapshotDto> {
    if (isTauriEnv()) return tauriInvokeOrThrow<ConnectionsSnapshotDto>("get_active_connections");
    const { previewApi } = await loadPreviewMock();
    return previewApi.getActiveConnections();
  },

  async closeConnection(id: string): Promise<boolean> {
    if (isTauriEnv()) return tauriInvokeOrThrow<boolean>("close_connection", { id });
    const { previewApi } = await loadPreviewMock();
    return previewApi.closeConnection(id);
  },

  async closeGroupConnections(groupName: string): Promise<number> {
    if (isTauriEnv()) return tauriInvokeOrThrow<number>("close_group_connections", { groupName });
    const { previewApi } = await loadPreviewMock();
    return previewApi.closeGroupConnections(groupName);
  },

  async closeAllConnections(): Promise<number> {
    if (isTauriEnv()) return tauriInvokeOrThrow<number>("close_all_connections");
    const { previewApi } = await loadPreviewMock();
    return previewApi.closeAllConnections();
  },

  async getRecentLogs(limit: number | null = 300): Promise<CoreLogLineDto[]> {
    if (isTauriEnv()) return tauriInvokeOrThrow<CoreLogLineDto[]>("get_recent_logs", { limit });
    const { previewApi } = await loadPreviewMock();
    return previewApi.getRecentLogs(limit);
  },

  async listAgentDocs(lang?: UiLanguage): Promise<AgentModuleDoc[]> {
    const normalizedLang = lang ? normalizeUiLanguage(lang) : null;
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<AgentModuleDoc[]>("list_agent_docs", {
        lang: normalizedLang,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.listAgentDocs(lang);
  },

  async exportAgentDocs(moduleId: string, asJson = false, lang?: UiLanguage): Promise<string> {
    const normalizedLang = lang ? normalizeUiLanguage(lang) : null;
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<string>("export_agent_docs", {
        moduleId,
        asJson,
        lang: normalizedLang,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.exportAgentDocs(moduleId, asJson, lang);
  },

  async buildAgentBootstrapPrompt(lang?: UiLanguage, currentPage?: string, mode: AgentPromptMode = "autopilot"): Promise<AgentBootstrapPromptDto> {
    const normalizedLang = normalizeUiLanguage(lang ?? DEFAULT_APP_CONFIG.personalization.ui_language);
    const resolvedMode: AgentPromptMode =
          mode === "readonly"
            ? "readonly"
            : mode === "troubleshoot_issue"
              ? "troubleshoot_issue"
              : "autopilot";
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<AgentBootstrapPromptDto>("build_agent_bootstrap_prompt", {
        lang: normalizedLang,
        currentPage: currentPage ?? null,
        mode: resolvedMode,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.buildAgentBootstrapPrompt(lang, currentPage, mode);
  },

  async exportAgentDocFileDialog(moduleId: string, lang?: UiLanguage): Promise<ExportAgentDocOutcome> {
    const normalizedLang = normalizeUiLanguage(lang ?? DEFAULT_APP_CONFIG.personalization.ui_language);
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<ExportAgentDocOutcome>("export_agent_doc_file_dialog", {
        moduleId,
        lang: normalizedLang,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.exportAgentDocFileDialog(moduleId, lang);
  },

  async buildGithubIssueUrl(summary?: string | null, lang?: UiLanguage): Promise<GithubIssueDraftDto> {
    const normalizedLang = normalizeUiLanguage(lang ?? DEFAULT_APP_CONFIG.personalization.ui_language);
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<GithubIssueDraftDto>("build_github_issue_url", {
        summary: summary?.trim() || null,
        lang: normalizedLang,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.buildGithubIssueUrl(summary, lang);
  },

  async validateFormulaExpr(expr: string): Promise<boolean> {
    if (isTauriEnv()) return tauriInvokeOrThrow<boolean>("validate_formula_expr", { expr });
    const { previewApi } = await loadPreviewMock();
    return previewApi.validateFormulaExpr(expr);
  },

  async evaluateMultiGroup(groupId: string): Promise<GroupEvaluationReport> {
    if (isTauriEnv()) return tauriInvokeOrThrow<GroupEvaluationReport>("evaluate_multi_group", { groupId });
    const { previewApi } = await loadPreviewMock();
    return previewApi.evaluateMultiGroup(groupId);
  },

  async compilePreviewYaml(): Promise<CompiledYamlPreview> {
    if (isTauriEnv()) return tauriInvokeOrThrow<CompiledYamlPreview>("compile_preview_yaml");
    const { previewApi } = await loadPreviewMock();
    return previewApi.compilePreviewYaml();
  },

  async exportGatewayYaml(options: GatewayExportOptions): Promise<GatewayExportOutput> {
    if (isTauriEnv()) return tauriInvokeOrThrow<GatewayExportOutput>("export_gateway_yaml", { options });
    const { previewApi } = await loadPreviewMock();
    return previewApi.exportGatewayYaml(options);
  },

  async saveGatewayYamlDialog(options: GatewayExportOptions): Promise<string | null> {
    if (isTauriEnv()) return tauriInvokeOrThrow<string | null>("save_gateway_yaml_dialog", { options });
    const { previewApi } = await loadPreviewMock();
    return previewApi.saveGatewayYamlDialog(options);
  },

  async parseBulkRulesPreview(rawText: string): Promise<BulkRulesParseResult> {
    if (isTauriEnv()) return tauriInvokeOrThrow<BulkRulesParseResult>("parse_bulk_rules_preview", { rawText });
    const { previewApi } = await loadPreviewMock();
    return previewApi.parseBulkRulesPreview(rawText);
  },

  async scanLocalMigrations(): Promise<MigrationPreviewDto[]> {
    if (isTauriEnv()) return tauriInvokeOrThrow<MigrationPreviewDto[]>("scan_local_migrations");
    const { previewApi } = await loadPreviewMock();
    return previewApi.scanLocalMigrations();
  },

  async pickMigrationDirectory(
    title = "选择已有代理软件配置目录（只读，不改动原软件）"
  ): Promise<string | null> {
    if (!isTauriEnv()) {
      return null;
    }
    const raw = await tauriInvokeOrThrow<unknown>("plugin:dialog|open", {
      options: {
        directory: true,
        multiple: false,
        title,
      },
    });
    return extractDialogSinglePath(raw);
  },

  async pickMigrationFile(
    title = "选择代理配置文件（只读，不改动原文件）"
  ): Promise<string | null> {
    if (!isTauriEnv()) {
      return null;
    }
    const raw = await tauriInvokeOrThrow<unknown>("plugin:dialog|open", {
      options: {
        directory: false,
        multiple: false,
        title,
        filters: [
          {
            name: "代理配置文件",
            extensions: ["yaml", "yml", "json", "txt"],
          },
        ],
      },
    });
    return extractDialogSinglePath(raw);
  },

  async scanMigrationPath(path: string): Promise<MigrationPreviewDto[]> {
    if (isTauriEnv()) return tauriInvokeOrThrow<MigrationPreviewDto[]>("scan_migration_path", { path });
    const { previewApi } = await loadPreviewMock();
    return previewApi.scanMigrationPath(path);
  },

  async previewMigrationFromText(name: string, rawYaml: string): Promise<MigrationTextPreviewResult> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<MigrationTextPreviewResult>("preview_migration_from_text", {
        name,
        rawYaml,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.previewMigrationFromText(name, rawYaml);
  },

  async applyMigrationNodes(sourceName: string, nodes: ProxyNode[]): Promise<number> {
    if (isTauriEnv()) return tauriInvokeOrThrow<number>("apply_migration_nodes", { sourceName, nodes });
    const { previewApi } = await loadPreviewMock();
    return previewApi.applyMigrationNodes(sourceName, nodes);
  },

  async applyMigrationNodesWithMeta(sourceName: string, nodes: ProxyNode[], options?: {
      includeRules?: boolean;
      prependRules?: string[];
      appendRules?: string[];
      danglingRulePolicy?: "drop" | "rewrite";
      sourceUrl?: string | null;
    }): Promise<MigrationApplyOutcome> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<MigrationApplyOutcome>("apply_migration_nodes_with_meta", {
        sourceName,
        nodes,
        includeRules: options?.includeRules ?? false,
        prependRules: options?.prependRules ?? [],
        appendRules: options?.appendRules ?? [],
        danglingRulePolicy: options?.danglingRulePolicy ?? null,
        sourceUrl: options?.sourceUrl ?? null,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.applyMigrationNodesWithMeta(sourceName, nodes, options);
  },

  async auditDanglingRules(): Promise<DanglingRulesAudit> {
    if (isTauriEnv()) return tauriInvokeOrThrow<DanglingRulesAudit>("audit_dangling_rules");
    const { previewApi } = await loadPreviewMock();
    return previewApi.auditDanglingRules();
  },

  async repairDanglingRules(mode: "remove" | "rewrite", targetGroup?: string | null, restartCoreIfNeeded = true): Promise<DanglingRuleRepairReport> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<DanglingRuleRepairReport>("repair_dangling_rules", {
        mode,
        targetGroup: targetGroup ?? null,
        restartCoreIfNeeded,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.repairDanglingRules(mode, targetGroup, restartCoreIfNeeded);
  },

  async listRunningProcesses(onlyLikelyProxy: boolean): Promise<ProcessCandidateDto[]> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<ProcessCandidateDto[]>("list_running_processes", {
        onlyLikelyProxy,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.listRunningProcesses(onlyLikelyProxy);
  },

  async inspectProcessSource(pid: number): Promise<ProcessInspectResult> {
    if (isTauriEnv()) return tauriInvokeOrThrow<ProcessInspectResult>("inspect_process_source", { pid });
    const { previewApi } = await loadPreviewMock();
    return previewApi.inspectProcessSource(pid);
  },

  async listDesktopAppCandidates(baselinePids?: number[]): Promise<DesktopAppCandidate[]> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<DesktopAppCandidate[]>("list_desktop_app_candidates", {
        baselinePids: baselinePids ?? null,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.listDesktopAppCandidates(baselinePids);
  },

  async startLiveCaptureSession(targetPid: number): Promise<LiveCaptureStartDto> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<LiveCaptureStartDto>("start_live_capture_session", {
        targetPid,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.startLiveCaptureSession(targetPid);
  },

  async pollLiveCaptureSession(sessionId: string): Promise<LiveCaptureStatusDto> {
    if (isTauriEnv()) {
      const raw = await tauriInvokeOrThrow<unknown>("poll_live_capture_session", {
        sessionId,
      });
      return normalizeLiveCaptureStatus(raw, sessionId);
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.pollLiveCaptureSession(sessionId);
  },

  async finishLiveCaptureSession(sessionId: string): Promise<LiveCaptureOutcomeDto> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<LiveCaptureOutcomeDto>("finish_live_capture_session", {
        sessionId,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.finishLiveCaptureSession(sessionId);
  },

  async cancelLiveCaptureSession(sessionId: string): Promise<boolean> {
    if (isTauriEnv()) return tauriInvokeOrThrow<boolean>("cancel_live_capture_session", { sessionId });
    const { previewApi } = await loadPreviewMock();
    return previewApi.cancelLiveCaptureSession(sessionId);
  },

  async capsuleDragStart(): Promise<boolean> {
    if (isTauriEnv()) return tauriInvokeOrThrow<boolean>("capsule_drag_start");
    const { previewApi } = await loadPreviewMock();
    return previewApi.capsuleDragStart();
  },

  async capsuleDragStep(): Promise<boolean> {
    if (isTauriEnv()) return tauriInvokeOrThrow<boolean>("capsule_drag_step");
    const { previewApi } = await loadPreviewMock();
    return previewApi.capsuleDragStep();
  },

  async capsuleDragEnd(): Promise<boolean> {
    if (isTauriEnv()) return tauriInvokeOrThrow<boolean>("capsule_drag_end");
    const { previewApi } = await loadPreviewMock();
    return previewApi.capsuleDragEnd();
  },

  async exportShellEnv(shell: string): Promise<string> {
    if (isTauriEnv()) return tauriInvokeOrThrow<string>("export_shell_env", { shell });
    const { previewApi } = await loadPreviewMock();
    return previewApi.exportShellEnv(shell);
  },

  async buildAiOnboardingPrompt(lang?: UiLanguage, moduleId?: string | null): Promise<string> {
    const normalizedLang = lang ? normalizeUiLanguage(lang) : null;
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<string>("build_ai_onboarding_prompt", {
        lang: normalizedLang,
        moduleId: moduleId ?? null,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.buildAiOnboardingPrompt(lang, moduleId);
  },

  async exportSanitizedDiagnostics(): Promise<SanitizedDiagnosticsDto> {
    if (isTauriEnv()) return tauriInvokeOrThrow<SanitizedDiagnosticsDto>("export_sanitized_diagnostics");
    const { previewApi } = await loadPreviewMock();
    return previewApi.exportSanitizedDiagnostics();
  },

  async refreshGeoDb(targets: string[] | null = null): Promise<RefreshGeoDbResult> {
    if (isTauriEnv()) return tauriInvokeOrThrow<RefreshGeoDbResult>("refresh_geo_db", { targets });
    const { previewApi } = await loadPreviewMock();
    return previewApi.refreshGeoDb(targets);
  },

  async getGeodataStatus(): Promise<GeoDataStatusDto> {
    if (isTauriEnv()) return tauriInvokeOrThrow<GeoDataStatusDto>("get_geodata_status");
    const { previewApi } = await loadPreviewMock();
    return previewApi.getGeodataStatus();
  },

  async relaunchAsAdmin(enableTun = true): Promise<boolean> {
    if (isTauriEnv()) return tauriInvokeOrThrow<boolean>("relaunch_as_admin", { enableTun });
    const { previewApi } = await loadPreviewMock();
    return previewApi.relaunchAsAdmin(enableTun);
  },

  async getTunServiceStatus(): Promise<TunServiceStatusDto> {
    if (isTauriEnv()) return tauriInvokeOrThrow<TunServiceStatusDto>("get_tun_service_status");
    const { previewApi } = await loadPreviewMock();
    return previewApi.getTunServiceStatus();
  },

  async installTunService(enableTun = true): Promise<InstallTunServiceResultDto> {
    if (isTauriEnv()) {
      const res = await tauriInvokeOrThrow<InstallTunServiceResultDto>("install_tun_service", {
        enableTun,
      });
      return { ...res, runtime: normalizeCoreRuntimeInfo(res.runtime) };
    }
    const { previewApi } = await loadPreviewMock();
    const res = await previewApi.installTunService(enableTun);
    return { ...res, runtime: normalizeCoreRuntimeInfo(res.runtime) };
  },

  async uninstallTunService(): Promise<UninstallTunServiceResultDto> {
    if (isTauriEnv()) {
      const res = await tauriInvokeOrThrow<UninstallTunServiceResultDto>("uninstall_tun_service");
      return { ...res, runtime: normalizeCoreRuntimeInfo(res.runtime) };
    }
    const { previewApi } = await loadPreviewMock();
    const res = await previewApi.uninstallTunService();
    return { ...res, runtime: normalizeCoreRuntimeInfo(res.runtime) };
  },

  async dismissAppError(): Promise<CoreRuntimeInfo> {
    if (isTauriEnv()) {
      return normalizeCoreRuntimeInfo(await tauriInvokeOrThrow<CoreRuntimeInfo>("dismiss_app_error"));
    }
    const { previewApi } = await loadPreviewMock();
    return normalizeCoreRuntimeInfo(await previewApi.dismissAppError());
  },

  async checkAppUpdate(): Promise<AppUpdateCheckResult> {
    if (isTauriEnv()) return tauriInvokeOrThrow<AppUpdateCheckResult>("check_app_update");
    const { previewApi } = await loadPreviewMock();
    return previewApi.checkAppUpdate();
  },

  async downloadAndStageUpdate(): Promise<DownloadAndStageUpdateResult> {
    if (isTauriEnv()) return tauriInvokeOrThrow<DownloadAndStageUpdateResult>("download_and_stage_update");
    const { previewApi } = await loadPreviewMock();
    return previewApi.downloadAndStageUpdate();
  },

  async getPendingStagedUpdate(): Promise<PendingUpdatePromptDto | null> {
    if (isTauriEnv()) return tauriInvokeOrThrow<PendingUpdatePromptDto | null>("get_pending_staged_update");
    const { previewApi } = await loadPreviewMock();
    return previewApi.getPendingStagedUpdate();
  },

  async dismissUpdatePromptForSession(version: string): Promise<boolean> {
    if (isTauriEnv()) return tauriInvokeOrThrow<boolean>("dismiss_update_prompt_for_session", { version });
    const { previewApi } = await loadPreviewMock();
    return previewApi.dismissUpdatePromptForSession(version);
  },

  async skipUpdateVersion(version: string): Promise<SkipUpdateResultDto> {
    if (isTauriEnv()) return tauriInvokeOrThrow<SkipUpdateResultDto>("skip_update_version", { version });
    const { previewApi } = await loadPreviewMock();
    return previewApi.skipUpdateVersion(version);
  },

  async clearSkippedUpdateVersion(): Promise<boolean> {
    if (isTauriEnv()) return tauriInvokeOrThrow<boolean>("clear_skipped_update_version");
    const { previewApi } = await loadPreviewMock();
    return previewApi.clearSkippedUpdateVersion();
  },

  async applyStagedUpdateAndRestart(): Promise<ApplyUpdateRestartResultDto> {
    if (isTauriEnv()) return tauriInvokeOrThrow<ApplyUpdateRestartResultDto>("apply_staged_update_and_restart");
    const { previewApi } = await loadPreviewMock();
    return previewApi.applyStagedUpdateAndRestart();
  },

  async exportBackupBundle(targetPath: string | null = null): Promise<ExportBackupResult> {
    if (isTauriEnv()) return tauriInvokeOrThrow<ExportBackupResult>("export_backup_bundle", { targetPath });
    const { previewApi } = await loadPreviewMock();
    return previewApi.exportBackupBundle(targetPath);
  },

  async importBackupBundle(bundleJson: string): Promise<ImportBackupResult> {
    if (isTauriEnv()) return tauriInvokeOrThrow<ImportBackupResult>("import_backup_bundle", { bundleJson });
    const { previewApi } = await loadPreviewMock();
    return previewApi.importBackupBundle(bundleJson);
  },

  async launchUwpLoopback(): Promise<UwpLoopbackResult> {
    if (isTauriEnv()) return tauriInvokeOrThrow<UwpLoopbackResult>("launch_uwp_loopback");
    const { previewApi } = await loadPreviewMock();
    return previewApi.launchUwpLoopback();
  },

  async hotSwapCore(binaryPath: string): Promise<HotSwapCoreResult> {
    if (isTauriEnv()) return tauriInvokeOrThrow<HotSwapCoreResult>("hot_swap_core", { binaryPath });
    const { previewApi } = await loadPreviewMock();
    return previewApi.hotSwapCore(binaryPath);
  },

  async openAppDir(kind: string): Promise<string> {
    if (isTauriEnv()) return tauriInvokeOrThrow<string>("open_app_dir", { kind });
    const { previewApi } = await loadPreviewMock();
    return previewApi.openAppDir(kind);
  },

  async openWebUi(url: string | null = null): Promise<string> {
    if (isTauriEnv()) return tauriInvokeOrThrow<string>("open_web_ui", { url });
    const { previewApi } = await loadPreviewMock();
    return previewApi.openWebUi(url);
  },

  async openExternalUrl(url: string): Promise<string> {
    const trimmed = url.trim();
    if (!trimmed) {
      throw new Error("外部链接不能为空");
    }
    if (isTauriEnv()) return tauriInvokeOrThrow<string>("open_external_url", { url: trimmed });
    const { previewApi } = await loadPreviewMock();
    return previewApi.openExternalUrl(url);
  },

  async getTrafficHistory(): Promise<TrafficSample[]> {
    if (!isTauriEnv()) {
      const { previewApi } = await loadPreviewMock();
      return previewApi.getTrafficHistory();
    }
    let rows: RawTrafficPayload[];
    try {
      rows = await tauriInvokeOrThrow<RawTrafficPayload[]>("get_traffic_history");
    } catch {
      return [];
    }
    if (!Array.isArray(rows)) return [];
    return rows
      .filter((r) => Boolean(r && typeof r === "object"))
      .map((r) => normalizeTrafficSample(r))
      .filter((s) => s.timestamp_ms > 0);
  },

  subscribeTraffic(onSample: (sample: TrafficSample) => void): () => void {
    if (isTauriEnv()) {
      return subscribeTauriEvent<RawTrafficPayload>("catcloud://traffic", (payload) => {
        onSample(normalizeTrafficSample(payload, Date.now()));
      });
    }
    return subscribePreviewMock((mod) => mod.previewApi.subscribeTraffic(onSample));
  },

  subscribeRuntimeUpdate(onUpdate: (info: CoreRuntimeInfo) => void): () => void {
    const wrapped = (info: CoreRuntimeInfo) => onUpdate(normalizeCoreRuntimeInfo(info));
    if (isTauriEnv()) {
      return subscribeTauriEvent("catcloud://runtime", wrapped);
    }
    return subscribePreviewMock((mod) => mod.previewApi.subscribeRuntimeUpdate(wrapped));
  },

  subscribeProbeProgress(onProgress: (ev: ProbeProgressEvent) => void): () => void {
    if (isTauriEnv()) {
      return subscribeTauriEvent("catcloud://probe-progress", onProgress);
    }
    return subscribePreviewMock((mod) => mod.previewApi.subscribeProbeProgress(onProgress));
  },

  subscribeStrategySwitch(onSwitch: (ev: StrategySwitchEvent) => void): () => void {
    if (isTauriEnv()) {
      return subscribeTauriEvent("catcloud://strategy-switch", onSwitch);
    }
    return subscribePreviewMock((mod) => mod.previewApi.subscribeStrategySwitch(onSwitch));
  },

  subscribeConfigUpdate(onUpdate: (cfg: AppConfig) => void): () => void {
    if (isTauriEnv()) {
      return subscribeTauriEvent("catcloud://config-updated", onUpdate);
    }
    return subscribePreviewMock((mod) => mod.previewApi.subscribeConfigUpdate(onUpdate));
  },

  subscribeSyncReceived(onReceived: (ev: SyncReceivedEvent) => void): () => void {
    if (isTauriEnv()) {
      return subscribeTauriEvent("catcloud://sync-received", onReceived);
    }
    return subscribePreviewMock((mod) => mod.previewApi.subscribeSyncReceived(onReceived));
  },

  subscribeSyncSessionUpdated(onUpdate: (ev: SyncSessionUpdatedEvent) => void): () => void {
    if (isTauriEnv()) {
      return subscribeTauriEvent("catcloud://sync-session-updated", onUpdate);
    }
    return subscribePreviewMock((mod) => mod.previewApi.subscribeSyncSessionUpdated(onUpdate));
  },

  subscribeUpdateReady(cb: (payload: PendingUpdatePromptDto) => void): () => void {
    if (isTauriEnv()) {
      return subscribeTauriEvent<PendingUpdatePromptDto>("catcloud://update-ready", cb);
    }
    return subscribePreviewMock((mod) => mod.previewApi.subscribeUpdateReady(cb));
  },

  subscribeGroupsUpdated(onUpdate: () => void): () => void {
    if (isTauriEnv()) {
      return subscribeTauriEmptyEvent("catcloud://groups-updated", onUpdate);
    }
    return subscribePreviewMock((mod) => mod.previewApi.subscribeGroupsUpdated(onUpdate));
  },

  subscribeRelaysUpdated(onUpdate: () => void): () => void {
    if (isTauriEnv()) {
      return subscribeTauriEmptyEvent("catcloud://relays-updated", onUpdate);
    }
    return subscribePreviewMock((mod) => mod.previewApi.subscribeRelaysUpdated(onUpdate));
  },

  subscribeNodesUpdated(handler: () => void): () => void {
    if (isTauriEnv()) {
      return subscribeTauriEmptyEvent("catcloud://nodes-updated", handler);
    }
    return subscribePreviewMock((mod) => mod.previewApi.subscribeNodesUpdated(handler));
  },

  subscribeSubscriptionsUpdated(handler: () => void): () => void {
    if (isTauriEnv()) {
      return subscribeTauriEmptyEvent("catcloud://subscriptions-updated", handler);
    }
    return subscribePreviewMock((mod) => mod.previewApi.subscribeSubscriptionsUpdated(handler));
  },

  async getAccountGuardStatus(): Promise<AccountGuardStatusDto> {
    if (isTauriEnv()) {
      const raw = await tauriInvokeOrThrow<unknown>("get_account_guard_status");
      return normalizeAccountGuardStatus(raw);
    }
    const { previewApi } = await loadPreviewMock();
    return normalizeAccountGuardStatus(await previewApi.getAccountGuardStatus());
  },

  async runAccountGuardNow(): Promise<AccountGuardStatusDto> {
    if (isTauriEnv()) {
      const raw = await tauriInvokeOrThrow<unknown>("run_account_guard_now");
      return normalizeAccountGuardStatus(raw);
    }
    const { previewApi } = await loadPreviewMock();
    return normalizeAccountGuardStatus(await previewApi.runAccountGuardNow());
  },

  async switchToCleanNode(): Promise<SwitchResult> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<SwitchResult>("switch_to_clean_node");
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.switchToCleanNode();
  },

  async getDomesticImBypassStatus(): Promise<DomesticImBypassStatusDto> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<DomesticImBypassStatusDto>("get_domestic_im_bypass_status");
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.getDomesticImBypassStatus();
  },

  async refreshDomesticImBypassCidrs(applyLive = true): Promise<DomesticImBypassStatusDto> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<DomesticImBypassStatusDto>("refresh_domestic_im_bypass_cidrs", {
        applyLive,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.refreshDomesticImBypassCidrs(applyLive);
  },

  async getWatchdogDiagnosticsSnapshot(): Promise<WatchdogDiagnosticsSnapshotDto> {
    if (isTauriEnv()) {
      const raw = await tauriInvokeOrThrow<unknown>("get_watchdog_diagnostics_snapshot");
      return normalizeWatchdogDiagnosticsSnapshot(raw);
    }
    const { previewApi } = await loadPreviewMock();
    return normalizeWatchdogDiagnosticsSnapshot(await previewApi.getWatchdogDiagnosticsSnapshot());
  },

  async getActiveChainTopology(
    nodeId?: string | null
  ): Promise<ActiveChainTopologyDto | null> {
    if (isTauriEnv()) {
      const raw = await tauriInvokeOrThrow<unknown>("get_active_chain_topology", {
        nodeId: nodeId ?? null,
      });
      return normalizeActiveChainTopology(raw);
    }
    const { previewApi } = await loadPreviewMock();
    return normalizeActiveChainTopology(await previewApi.getActiveChainTopology(nodeId));
  },

  async diagnoseChainThreeTier(nodeId: string): Promise<ChainAttributionSummaryDto> {
    if (isTauriEnv()) {
      const raw = await tauriInvokeOrThrow<unknown>("diagnose_chain_three_tier", {
        nodeId,
      });
      return normalizeChainAttributionSummary(raw);
    }
    const { previewApi } = await loadPreviewMock();
    return normalizeChainAttributionSummary(await previewApi.diagnoseChainThreeTier(nodeId));
  },

  async checkChainProtocolAdvisory(
    landingNodeId: string,
    frontNodeIds: string[],
    frontGroupId?: string | null
  ): Promise<string | null> {
    if (isTauriEnv()) {
      return tauriInvokeOrThrow<string | null>("check_chain_protocol_advisory", {
        landingNodeId,
        frontNodeIds,
        frontGroupId: frontGroupId ?? null,
      });
    }
    const { previewApi } = await loadPreviewMock();
    return previewApi.checkChainProtocolAdvisory(landingNodeId, frontNodeIds, frontGroupId);
  },

  subscribeAccountGuard(handler: (status: AccountGuardStatusDto) => void): () => void {
    const wrapped = (raw: unknown) => handler(normalizeAccountGuardStatus(raw));
    if (isTauriEnv()) {
      return subscribeTauriEvent<unknown>("catcloud://account-guard", wrapped);
    }
    return subscribePreviewMock((mod) => mod.previewApi.subscribeAccountGuard(wrapped));
  },

  subscribeNavigate(handler: (nav: string) => void): () => void {
    if (isTauriEnv()) {
      return subscribeTauriEvent<unknown>("catcloud://navigate", (payload) => {
        if (typeof payload === "string") {
          const trimmed = payload.trim();
          if (trimmed) handler(trimmed);
          return;
        }
        if (payload && typeof payload === "object") {
          const rec = payload as { nav?: unknown; route?: unknown; target?: unknown };
          const raw =
            typeof rec.nav === "string"
              ? rec.nav
              : typeof rec.route === "string"
                ? rec.route
                : typeof rec.target === "string"
                  ? rec.target
                  : "";
          const trimmed = raw.trim();
          if (trimmed) handler(trimmed);
        }
      });
    }
    return subscribePreviewMock((mod) => mod.previewApi.subscribeNavigate(handler));
  },
};
