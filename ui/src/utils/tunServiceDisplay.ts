import type { TunPrivilegeSource, TunServiceStatusKind } from "../api/types";
import type { TranslationDict } from "../i18n";
import type { DeepStringDict } from "../i18n/types";
import type { PlatformOs } from "./platform";

type UiDict = DeepStringDict<TranslationDict>;

export function isWinServiceModeSupported(
  platformOs: PlatformOs,
  serviceAvailable?: boolean,
  serviceStatus?: TunServiceStatusKind
): boolean {
  return (
    platformOs === "windows" &&
    serviceAvailable !== false &&
    serviceStatus !== "unsupported"
  );
}

export function isWinServiceSyncStatus(status?: TunServiceStatusKind): boolean {
  return status === "core_mismatch" || status === "service_outdated";
}

export function isWinServiceRepairStatus(status?: TunServiceStatusKind): boolean {
  return status === "auth_unavailable" || status === "error";
}

export function isWinServiceInstalledStatus(status?: TunServiceStatusKind): boolean {
  return (
    status === "running" ||
    status === "stopped" ||
    status === "core_mismatch" ||
    status === "service_outdated" ||
    status === "auth_unavailable" ||
    status === "error"
  );
}

/**
 * Short capsule/pill label when TUN is configured but inactive due to missing privilege/service.
 */
export function resolveTunNeedsAuthLabel(
  dict: UiDict,
  platformOs: PlatformOs,
  serviceAvailable?: boolean,
  serviceStatus?: TunServiceStatusKind,
  compact = false
): string {
  if (!isWinServiceModeSupported(platformOs, serviceAvailable, serviceStatus)) {
    return compact ? dict.home.tunNeedsAdminShort : dict.home.tunNeedsAdmin;
  }
  if (serviceStatus === "running") {
    return compact ? dict.home.tunNeedsAdminShort : dict.home.tunNeedsAdmin;
  }
  if (isWinServiceSyncStatus(serviceStatus)) {
    return compact ? dict.home.tunServiceSyncShort : dict.home.tunServiceSync;
  }
  if (serviceStatus === "stopped") {
    return compact ? dict.home.tunServiceStoppedShort : dict.home.tunServiceStopped;
  }
  if (isWinServiceRepairStatus(serviceStatus)) {
    return compact ? dict.home.tunServiceRepairShort : dict.home.tunServiceRepair;
  }
  return compact ? dict.home.tunNeedsServiceShort : dict.home.tunNeedsService;
}

/**
 * Hover/tooltip summary when TUN is configured but inactive.
 */
export function resolveTunNeedsAuthHover(
  dict: UiDict,
  platformOs: PlatformOs,
  serviceAvailable?: boolean,
  serviceStatus?: TunServiceStatusKind
): string {
  if (!isWinServiceModeSupported(platformOs, serviceAvailable, serviceStatus)) {
    return dict.home.tunNeedsAdminHover;
  }
  if (serviceStatus === "running") {
    return dict.tunService.hintAdminFallbackClick;
  }
  if (isWinServiceSyncStatus(serviceStatus)) {
    return dict.home.tunServiceSyncHover;
  }
  if (serviceStatus === "stopped") {
    return dict.home.tunServiceStoppedHover;
  }
  if (isWinServiceRepairStatus(serviceStatus)) {
    return dict.home.tunServiceRepairHover;
  }
  return dict.home.tunNeedsServiceHover;
}

/**
 * Tooltip for the TUN quick toggle button across Overview and Sidebar.
 */
export function resolveTunToggleTooltip(
  dict: UiDict,
  platformOs: PlatformOs,
  opts: {
    tunNeedsElevation?: boolean;
    tunAdminReady: boolean;
    serviceAvailable?: boolean;
    serviceStatus?: TunServiceStatusKind;
    privilegeSource?: TunPrivilegeSource;
  }
): string {
  const winService = isWinServiceModeSupported(
    platformOs,
    opts.serviceAvailable,
    opts.serviceStatus
  );
  if (opts.tunNeedsElevation) {
    if (platformOs === "linux") {
      return dict.tunService.hintNeedsAuthLinux;
    }
    if (platformOs === "macos") {
      return dict.tunService.hintNeedsAuthMacos;
    }
    if (winService) {
      if (opts.serviceStatus === "running") {
        return dict.tunService.hintAdminFallbackClick;
      }
      if (isWinServiceSyncStatus(opts.serviceStatus)) {
        return dict.tunService.hintSyncClick;
      }
      if (opts.serviceStatus === "stopped") {
        return dict.tunService.hintStoppedClick;
      }
      if (isWinServiceRepairStatus(opts.serviceStatus)) {
        return dict.tunService.hintRepairClick;
      }
      return dict.tunService.hintSetupClick;
    }
    return dict.tunService.hintNeedsAuthAdmin;
  }
  if (opts.tunAdminReady) {
    if (platformOs === "windows" && opts.privilegeSource === "service") {
      return dict.tunService.hintReadyService;
    }
    return dict.tunService.hintReadyGeneric;
  }
  if (platformOs === "linux") {
    return dict.tunService.hintEnableLinux;
  }
  if (platformOs === "macos") {
    return dict.tunService.hintEnableMacos;
  }
  if (winService) {
    if (opts.serviceStatus === "running") {
      return dict.tunService.hintAdminFallbackClick;
    }
    if (isWinServiceSyncStatus(opts.serviceStatus)) {
      return dict.tunService.hintSyncClick;
    }
    if (opts.serviceStatus === "stopped") {
      return dict.tunService.hintStoppedClick;
    }
    if (isWinServiceRepairStatus(opts.serviceStatus)) {
      return dict.tunService.hintRepairClick;
    }
    return dict.tunService.hintSetupClick;
  }
  return dict.tunService.hintEnableAdmin;
}

/**
 * Concise Windows-service-aware short reason phrase for Overview hero status line.
 */
export function resolveWinServiceShortStatePhrase(
  dict: UiDict,
  serviceStatus?: TunServiceStatusKind
): string {
  if (serviceStatus === "running") {
    return dict.tunService.shortPhraseAdminFallback;
  }
  if (isWinServiceSyncStatus(serviceStatus)) {
    return dict.tunService.shortPhraseSync;
  }
  if (serviceStatus === "stopped") {
    return dict.tunService.shortPhraseStopped;
  }
  if (isWinServiceRepairStatus(serviceStatus)) {
    return dict.tunService.shortPhraseRepair;
  }
  return dict.tunService.shortPhraseSetup;
}
