import type {
  CoreRuntimeInfo,
  GlobalPreAccelStatus,
  PreAccelVerifyState,
} from "../api/types.ts";

export type PreAccelInstallState =
  | "idle"
  | "downloading"
  | "verifying"
  | "ready"
  | "need_elevation"
  | "failed";

export type PreAccelSummaryTone = "green" | "accent" | "amber" | "red" | "muted";

export interface PreAccelCoreState {
  enabled: boolean;
  proxyActive: boolean;
  realWinDivertActive: boolean;
  localSocksActive: boolean;
  suspendedForTun: boolean;
  effectiveCarrier: string;
  installState: PreAccelInstallState;
  verifyState: PreAccelVerifyState;
  verifyLatencyMs: number | null;
  relayName: string | null;
  socksPort: number | null;
  verifyMessage: string | null;
  lastError: string | null;
  windivertPrivilegeReady: boolean;
  serviceUpgradeRequired: boolean;
}

export type RuntimePreAccelFields = Pick<
  CoreRuntimeInfo,
  | "running"
  | "system_proxy_enabled"
  | "tun_enabled"
  | "preaccel_active"
  | "preaccel_enabled"
  | "preaccel_relay_name"
  | "global_preaccel_active"
  | "global_preaccel_mode"
  | "global_preaccel_socks_port"
> & {
  preaccel_effective_carrier?: string;
  standalone_tunnel_suspended_for_tun?: boolean;
  global_windivert_active?: boolean;
  preaccel_install_state?: string;
  global_preaccel_verify_state?: PreAccelVerifyState | string;
  global_preaccel_verify_ms?: number | null;
  service_supports_global_preaccel?: boolean;
};

export type GlobalPreAccelFields = Pick<
  GlobalPreAccelStatus,
  | "running"
  | "mode"
  | "socks_port"
  | "windivert_available"
  | "is_elevated"
  | "last_error"
> & {
  is_windivert_active?: boolean;
  install_state?: string;
  verify_state?: PreAccelVerifyState | string;
  verify_latency_ms?: number | null;
  verify_message?: string | null;
  service_supports_global_preaccel?: boolean;
  service_upgrade_required?: boolean;
};

const VALID_INSTALL_STATES = new Set<PreAccelInstallState>([
  "idle",
  "downloading",
  "verifying",
  "ready",
  "need_elevation",
  "failed",
]);

const VALID_VERIFY_STATES = new Set<PreAccelVerifyState>([
  "idle",
  "probing",
  "verified",
  "degraded",
  "failed",
]);

export function normalizePreAccelInstallState(raw?: string | null): PreAccelInstallState {
  const normalized = (raw ?? "").trim().toLowerCase() as PreAccelInstallState;
  return VALID_INSTALL_STATES.has(normalized) ? normalized : "idle";
}

export function normalizePreAccelVerifyState(raw?: string | null): PreAccelVerifyState {
  const normalized = (raw ?? "").trim().toLowerCase() as PreAccelVerifyState;
  return VALID_VERIFY_STATES.has(normalized) ? normalized : "idle";
}

/**
 * Strictly returns true ONLY when real WinDivert kernel-level interception is running.
 * Local SOCKS5 fallback (`mode === "local_socks5"`) MUST NEVER be reported as real WinDivert active.
 */
export function isRealWinDivertActive(
  runtime: Pick<RuntimePreAccelFields, "global_windivert_active"> | null | undefined,
  globalPreAccel: Pick<GlobalPreAccelFields, "running" | "mode"> | null | undefined
): boolean {
  return (
    Boolean(globalPreAccel && globalPreAccel.running && globalPreAccel.mode === "windivert") ||
    Boolean(runtime?.global_windivert_active)
  );
}

/**
 * Pure language-independent PreAccel state resolver for store/status consumers.
 */
export function resolvePreAccelCoreState(
  runtime: RuntimePreAccelFields | null | undefined,
  globalPreAccel: GlobalPreAccelFields | null | undefined,
  configPreAccelEnabled?: boolean,
  hasEnabledRelay?: boolean,
  standaloneWinDivertEnabled = true
): PreAccelCoreState {
  const proxyActive = Boolean(
    runtime?.running && (runtime.system_proxy_enabled || runtime.tun_enabled)
  );
  const liveTunActive = Boolean(runtime?.running && runtime.tun_enabled);
  const rawCarrierInput = (runtime?.preaccel_effective_carrier ?? "").trim().toLowerCase();
  const suspendedForTun = Boolean(
    liveTunActive &&
      (runtime?.standalone_tunnel_suspended_for_tun ||
        globalPreAccel?.mode === "suspended_for_tun" ||
        runtime?.global_preaccel_mode === "suspended_for_tun" ||
        rawCarrierInput === "main_core_tun_suspended_standalone" ||
        (runtime?.preaccel_enabled ?? configPreAccelEnabled ?? false))
  );
  const rawCarrier =
    !suspendedForTun && rawCarrierInput === "main_core_tun_suspended_standalone"
      ? ""
      : rawCarrierInput;
  const realWinDivertActive = suspendedForTun
    ? false
    : isRealWinDivertActive(runtime, globalPreAccel);
  const localSocksActive = Boolean(
    !suspendedForTun && globalPreAccel?.running && globalPreAccel.mode === "local_socks5"
  );
  const enabled = Boolean(
    (runtime?.preaccel_enabled ?? configPreAccelEnabled ?? false) ||
      realWinDivertActive ||
      suspendedForTun
  );
  const effectiveCarrier = !enabled
    ? "off"
    : rawCarrier && rawCarrier !== "off"
      ? rawCarrier
      : suspendedForTun
        ? "main_core_tun_suspended_standalone"
        : proxyActive
          ? "main_core_proxy_only"
          : realWinDivertActive
            ? "standalone_windivert"
            : localSocksActive
              ? "standalone_socks5"
              : "off";

  const globalState = normalizePreAccelInstallState(globalPreAccel?.install_state);
  const runtimeState = normalizePreAccelInstallState(runtime?.preaccel_install_state);
  let installState: PreAccelInstallState =
    globalState !== "idle" ? globalState : runtimeState;

  const windivertPrivilegeReady = Boolean(
    globalPreAccel?.is_elevated ||
      globalPreAccel?.service_supports_global_preaccel ||
      runtime?.service_supports_global_preaccel
  );
  const serviceUpgradeRequired = Boolean(globalPreAccel?.service_upgrade_required);

  if ((!standaloneWinDivertEnabled || windivertPrivilegeReady) && installState === "need_elevation") {
    installState = "ready";
  }

  if (
    standaloneWinDivertEnabled &&
    (installState === "idle" || installState === "ready") &&
    enabled &&
    hasEnabledRelay !== false &&
    !realWinDivertActive &&
    !suspendedForTun &&
    globalPreAccel?.windivert_available &&
    !windivertPrivilegeReady &&
    globalPreAccel.is_elevated === false
  ) {
    installState = "need_elevation";
  }

  const globalVerifyState = normalizePreAccelVerifyState(globalPreAccel?.verify_state);
  const runtimeVerifyState = normalizePreAccelVerifyState(runtime?.global_preaccel_verify_state);
  const verifyState: PreAccelVerifyState =
    globalVerifyState !== "idle" ? globalVerifyState : runtimeVerifyState;

  const rawVerifyLatency =
    globalPreAccel?.verify_latency_ms ?? runtime?.global_preaccel_verify_ms ?? null;
  const verifyLatencyMs =
    typeof rawVerifyLatency === "number" &&
    Number.isFinite(rawVerifyLatency) &&
    rawVerifyLatency > 0
      ? Math.round(rawVerifyLatency)
      : null;

  return {
    enabled,
    proxyActive,
    realWinDivertActive,
    localSocksActive,
    suspendedForTun,
    effectiveCarrier,
    installState,
    verifyState,
    verifyLatencyMs,
    relayName: runtime?.preaccel_relay_name?.trim() || null,
    socksPort: globalPreAccel?.socks_port ?? runtime?.global_preaccel_socks_port ?? null,
    verifyMessage: globalPreAccel?.verify_message?.trim() || null,
    lastError: globalPreAccel?.last_error?.trim() || null,
    windivertPrivilegeReady,
    serviceUpgradeRequired,
  };
}

/**
 * Determine whether the TUN-suspended summary shortcut is strictly valid (requires BOTH an active
 * live TUN suspension and an active live proxy takeover so a stopped core can NEVER render a
 * green active proxy/preaccel state).
 */
export function isSuspendedForTunSummaryValid(
  state: Pick<PreAccelCoreState, "suspendedForTun" | "proxyActive" | "relayName">,
  runtimePreaccelActive?: boolean
): boolean {
  return Boolean(
    state.suspendedForTun &&
      state.proxyActive &&
      (runtimePreaccelActive || state.relayName || state.proxyActive)
  );
}
