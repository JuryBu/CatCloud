import type { PreAccelVerifyState } from "../api/tauri";
import {
  formatI18nTemplate,
  getUiDictSync,
  normalizeUiLanguage,
  type UiLanguage,
} from "../i18n";
import {
  type GlobalPreAccelFields,
  type PreAccelCoreState,
  type PreAccelInstallState,
  type PreAccelSummaryTone,
  type RuntimePreAccelFields,
  isRealWinDivertActive,
  isSuspendedForTunSummaryValid,
  normalizePreAccelInstallState,
  normalizePreAccelVerifyState,
  resolvePreAccelCoreState,
} from "./preaccelCoreState.ts";

export type {
  GlobalPreAccelFields,
  PreAccelCoreState,
  PreAccelInstallState,
  PreAccelSummaryTone,
  PreAccelVerifyState,
  RuntimePreAccelFields,
};
export {
  isRealWinDivertActive,
  isSuspendedForTunSummaryValid,
  normalizePreAccelInstallState,
  normalizePreAccelVerifyState,
  resolvePreAccelCoreState,
};

export interface PreAccelSummary {
  enabled: boolean;
  proxyActive: boolean;
  realWinDivertActive: boolean;
  localSocksActive: boolean;
  suspendedForTun: boolean;
  effectiveCarrier: string;
  installState: PreAccelInstallState;
  verifyState: PreAccelVerifyState;
  verifyLatencyMs: number | null;
  badgeText: string;
  subBadgeText: string | null;
  plainText: string;
  detailText: string;
  tone: PreAccelSummaryTone;
}

function normalizeCopyLang(raw?: UiLanguage | string): UiLanguage {
  if (!raw) return "zh-CN";
  const lower = raw.trim().toLowerCase();
  if (lower === "zh-cn" || lower === "zh" || lower.startsWith("zh-")) return "zh-CN";
  if (lower === "ja" || lower.startsWith("ja-")) return "ja";
  if (lower === "ru" || lower.startsWith("ru-")) return "ru";
  return normalizeUiLanguage(raw) === "zh-CN" ? "en" : normalizeUiLanguage(raw);
}

export function resolvePreAccelSummary(
  runtime: RuntimePreAccelFields | null | undefined,
  globalPreAccel: GlobalPreAccelFields | null | undefined,
  configPreAccelEnabled?: boolean,
  hasEnabledRelay?: boolean,
  uiLang?: UiLanguage | string,
  standaloneWinDivertEnabled = true
): PreAccelSummary {
  const copy = getUiDictSync(normalizeCopyLang(uiLang)).preaccelStatus;
  const state = resolvePreAccelCoreState(
    runtime,
    globalPreAccel,
    configPreAccelEnabled,
    hasEnabledRelay,
    standaloneWinDivertEnabled
  );
  const {
    enabled,
    proxyActive,
    realWinDivertActive,
    localSocksActive,
    effectiveCarrier,
    installState,
    verifyState,
    verifyLatencyMs,
    relayName,
    socksPort,
    verifyMessage,
    lastError,
  } = state;

  const msPart = verifyLatencyMs ? formatI18nTemplate(copy.msSuffix, { ms: verifyLatencyMs }) : "";
  const fmtRelay = (withRelay: string, noRelay: string): string =>
    relayName ? formatI18nTemplate(withRelay, { relay: relayName }) : noRelay;
  const fmtRelayMs = (withRelay: string, noRelay: string): string =>
    relayName
      ? formatI18nTemplate(withRelay, { relay: relayName, msPart })
      : formatI18nTemplate(noRelay, { msPart });
  const fmtPort = (withPort: string, noPort: string): string =>
    socksPort ? formatI18nTemplate(withPort, { port: socksPort }) : noPort;

  if (!enabled) {
    return {
      enabled: false,
      proxyActive,
      realWinDivertActive: false,
      localSocksActive: false,
      suspendedForTun: false,
      effectiveCarrier: "off",
      installState: "idle",
      verifyState: "idle",
      verifyLatencyMs: null,
      badgeText: copy.offBadge,
      subBadgeText: null,
      plainText: copy.offPlain,
      detailText: copy.offDetail,
      tone: "muted",
    };
  }

  // Bug 5 hard guard: when no enabled domestic relay exists, NEVER claim standby/active
  // regardless of whether main proxy or TUN is running.
  if (hasEnabledRelay === false) {
    return {
      enabled: true,
      proxyActive,
      realWinDivertActive: false,
      localSocksActive: false,
      suspendedForTun: false,
      effectiveCarrier: "off",
      installState,
      verifyState,
      verifyLatencyMs: null,
      badgeText: copy.addRelayBadge,
      subBadgeText: null,
      plainText: copy.addRelayPlain,
      detailText: copy.addRelayDetail,
      tone: "amber",
    };
  }

  if (isSuspendedForTunSummaryValid(state, runtime?.preaccel_active)) {
    return {
      enabled: true,
      proxyActive,
      realWinDivertActive: false,
      localSocksActive: false,
      suspendedForTun: true,
      effectiveCarrier: "main_core_tun_suspended_standalone",
      installState,
      verifyState,
      verifyLatencyMs,
      badgeText: copy.activeBadge,
      subBadgeText:
        verifyState === "verified" && verifyLatencyMs ? `${verifyLatencyMs} ms` : null,
      plainText: fmtRelayMs(copy.tunPlainWithRelay, copy.tunPlainNoRelay),
      detailText: fmtRelayMs(copy.tunDetailWithRelay, copy.tunDetailNoRelay),
      tone: "green",
    };
  }

  if (proxyActive) {
    if (!runtime?.preaccel_active && !realWinDivertActive && !relayName) {
      return {
        enabled: true,
        proxyActive: true,
        realWinDivertActive: false,
        localSocksActive,
        suspendedForTun: false,
        effectiveCarrier,
        installState,
        verifyState,
        verifyLatencyMs,
        badgeText: copy.addRelayBadge,
        subBadgeText: null,
        plainText: copy.addRelayPlain,
        detailText: copy.addRelayDetail,
        tone: "amber",
      };
    }

    let subBadgeText: string | null = null;
    let badgeText: string = copy.activeBadge;
    let tone: PreAccelSummaryTone = "green";
    let plainText: string;
    let detailText: string;

    if (realWinDivertActive) {
      if (verifyState === "probing") {
        badgeText = copy.probingBadge;
        subBadgeText = copy.probingShort;
        tone = "amber";
        plainText = fmtRelay(copy.proxyDualProbingPlainWithRelay, copy.proxyDualProbingPlainNoRelay);
        detailText = fmtRelay(
          copy.proxyDualProbingDetailWithRelay,
          copy.proxyDualProbingDetailNoRelay
        );
      } else if (verifyState === "degraded" || verifyState === "failed") {
        badgeText = copy.degradedBadge;
        subBadgeText = copy.degradedShort;
        tone = "amber";
        plainText = fmtRelay(copy.proxyDegradedPlainWithRelay, copy.proxyDegradedPlainNoRelay);
        detailText = verifyMessage || lastError || copy.proxyDegradedFallbackDetail;
      } else if (verifyState === "verified") {
        subBadgeText = verifyLatencyMs ? `${verifyLatencyMs} ms` : null;
        plainText = fmtRelayMs(
          copy.proxyDualVerifiedPlainWithRelay,
          copy.proxyDualVerifiedPlainNoRelay
        );
        detailText =
          verifyLatencyMs || !verifyMessage
            ? fmtRelayMs(
                copy.proxyDualVerifiedDetailWithRelay,
                copy.proxyDualVerifiedDetailNoRelay
              )
            : verifyMessage;
      } else {
        subBadgeText = null;
        plainText = fmtRelay(copy.proxyDualActivePlainWithRelay, copy.proxyDualActivePlainNoRelay);
        detailText = fmtRelay(
          copy.proxyDualActiveDetailWithRelay,
          copy.proxyDualActiveDetailNoRelay
        );
      }
    } else if (verifyState === "probing") {
      badgeText = copy.probingBadge;
      subBadgeText = copy.probingShort;
      tone = "amber";
      plainText = fmtRelay(copy.proxyDualProbingPlainWithRelay, copy.proxyDualProbingPlainNoRelay);
      detailText = fmtRelay(
        copy.proxyProbingOtherDetailWithRelay,
        copy.proxyProbingOtherDetailNoRelay
      );
    } else if (verifyState === "degraded" || verifyState === "failed") {
      badgeText = copy.degradedBadge;
      subBadgeText = copy.degradedShort;
      tone = "amber";
      plainText = fmtRelay(copy.proxyDegradedPlainWithRelay, copy.proxyDegradedPlainNoRelay);
      detailText = verifyMessage || lastError || copy.proxyDegradedFallbackDetail;
    } else if (installState === "downloading" || installState === "verifying") {
      plainText = fmtRelay(copy.proxyInstallingPlainWithRelay, copy.proxyInstallingPlainNoRelay);
      detailText = fmtRelay(
        copy.proxyInstallingDetailWithRelay,
        copy.proxyInstallingDetailNoRelay
      );
    } else if (installState === "need_elevation") {
      plainText = fmtRelay(copy.proxyNeedAdminPlainWithRelay, copy.proxyNeedAdminPlainNoRelay);
      detailText = fmtRelay(copy.proxyNeedAdminDetailWithRelay, copy.proxyNeedAdminDetailNoRelay);
    } else {
      plainText = fmtRelay(copy.proxyOnlyPlainWithRelay, copy.proxyOnlyPlainNoRelay);
      detailText = fmtRelay(copy.proxyOnlyDetailWithRelay, copy.proxyOnlyDetailNoRelay);
    }

    return {
      enabled: true,
      proxyActive: true,
      realWinDivertActive,
      localSocksActive,
      suspendedForTun: false,
      effectiveCarrier,
      installState,
      verifyState,
      verifyLatencyMs,
      badgeText,
      subBadgeText,
      plainText,
      detailText,
      tone,
    };
  }

  if (realWinDivertActive || effectiveCarrier === "standalone_windivert") {
    if (verifyState === "probing") {
      return {
        enabled: true,
        proxyActive: false,
        realWinDivertActive: true,
        localSocksActive: false,
        suspendedForTun: false,
        effectiveCarrier: "standalone_windivert",
        installState: "ready",
        verifyState,
        verifyLatencyMs,
        badgeText: copy.probingBadge,
        subBadgeText: null,
        plainText: fmtRelay(copy.standaloneProbingPlainWithRelay, copy.standaloneProbingPlainNoRelay),
        detailText: fmtRelay(
          copy.standaloneProbingDetailWithRelay,
          copy.standaloneProbingDetailNoRelay
        ),
        tone: "amber",
      };
    }

    if (verifyState === "verified") {
      return {
        enabled: true,
        proxyActive: false,
        realWinDivertActive: true,
        localSocksActive: false,
        suspendedForTun: false,
        effectiveCarrier: "standalone_windivert",
        installState: "ready",
        verifyState,
        verifyLatencyMs,
        badgeText: copy.boostingOtherBadge,
        subBadgeText: verifyLatencyMs ? `${verifyLatencyMs} ms` : null,
        plainText: fmtRelayMs(
          copy.standaloneVerifiedPlainWithRelay,
          copy.standaloneVerifiedPlainNoRelay
        ),
        detailText:
          verifyLatencyMs || !verifyMessage
            ? fmtRelayMs(
                copy.standaloneVerifiedDetailWithRelay,
                copy.standaloneVerifiedDetailNoRelay
              )
            : verifyMessage,
        tone: "green",
      };
    }

    return {
      enabled: true,
      proxyActive: false,
      realWinDivertActive: true,
      localSocksActive: false,
      suspendedForTun: false,
      effectiveCarrier: "standalone_windivert",
      installState: "ready",
      verifyState,
      verifyLatencyMs,
      badgeText: copy.boostingOtherBadge,
      subBadgeText: verifyLatencyMs ? `${verifyLatencyMs} ms` : null,
      plainText: fmtRelay(copy.standaloneActivePlainWithRelay, copy.standaloneActivePlainNoRelay),
      detailText: fmtRelay(copy.standaloneActiveDetailWithRelay, copy.standaloneActiveDetailNoRelay),
      tone: "accent",
    };
  }

  if (installState === "downloading" || installState === "verifying") {
    return {
      enabled: true,
      proxyActive: false,
      realWinDivertActive: false,
      localSocksActive,
      suspendedForTun: false,
      effectiveCarrier,
      installState,
      verifyState,
      verifyLatencyMs,
      badgeText: copy.preparingBadge,
      subBadgeText: null,
      plainText:
        installState === "verifying" ? copy.verifyingDriverPlain : copy.downloadingDriverPlain,
      detailText:
        installState === "verifying" ? copy.verifyingDriverDetail : copy.downloadingDriverDetail,
      tone: "amber",
    };
  }

  if (installState === "need_elevation") {
    const upgradeRequired = Boolean(globalPreAccel?.service_upgrade_required);
    const homeCopy = getUiDictSync(normalizeCopyLang(uiLang)).home;
    return {
      enabled: true,
      proxyActive: false,
      realWinDivertActive: false,
      localSocksActive,
      suspendedForTun: false,
      effectiveCarrier,
      installState,
      verifyState,
      verifyLatencyMs,
      badgeText: upgradeRequired ? homeCopy.preaccelQuickUpgradeServiceBtn : copy.needAdminBadge,
      subBadgeText: null,
      plainText: upgradeRequired ? homeCopy.preaccelQuickUpgradeServiceBtn : copy.needAdminPlain,
      detailText: upgradeRequired
        ? homeCopy.preaccelQuickUpgradeServiceDesc
        : fmtPort(copy.needAdminDetailWithPort, copy.needAdminDetailNoPort),
      tone: "amber",
    };
  }

  if (verifyState === "probing") {
    return {
      enabled: true,
      proxyActive: false,
      realWinDivertActive: false,
      localSocksActive,
      suspendedForTun: false,
      effectiveCarrier,
      installState,
      verifyState,
      verifyLatencyMs,
      badgeText: copy.probingBadge,
      subBadgeText: null,
      plainText: fmtRelay(copy.probingLinkPlainWithRelay, copy.probingLinkPlainNoRelay),
      detailText:
        verifyMessage || fmtRelay(copy.probingLinkDetailWithRelay, copy.probingLinkDetailNoRelay),
      tone: "amber",
    };
  }

  if (verifyState === "degraded") {
    return {
      enabled: true,
      proxyActive: false,
      realWinDivertActive: false,
      localSocksActive,
      suspendedForTun: false,
      effectiveCarrier,
      installState,
      verifyState,
      verifyLatencyMs,
      badgeText: copy.degradedBadge,
      subBadgeText: null,
      plainText: copy.degradedStandalonePlain,
      detailText:
        verifyMessage ||
        lastError ||
        fmtPort(copy.degradedStandaloneDetailWithPort, copy.degradedStandaloneDetailNoPort),
      tone: "amber",
    };
  }

  const plainText =
    installState === "failed"
      ? copy.installFailedPlain
      : verifyState === "failed"
        ? copy.verifyFailedPlain
        : localSocksActive || socksPort
          ? fmtRelay(copy.localReadyPlainWithRelay, copy.localReadyPlainNoRelay)
          : fmtRelay(copy.standbyPlainWithRelay, copy.standbyPlainNoRelay);

  const relayPart = relayName
    ? formatI18nTemplate(copy.localSocksRelayPart, { relay: relayName })
    : "";
  const localSocksDetail = socksPort
    ? formatI18nTemplate(copy.localSocksDetailWithPort, { port: socksPort, relayPart })
    : formatI18nTemplate(copy.localSocksDetailNoPort, { relayPart });

  const detailText =
    installState === "failed" && lastError
      ? socksPort
        ? formatI18nTemplate(copy.installFailedDetailWithPort, { err: lastError, port: socksPort })
        : formatI18nTemplate(copy.installFailedDetailNoPort, { err: lastError })
      : verifyState === "failed" && (verifyMessage || lastError)
        ? verifyMessage ||
          lastError ||
          fmtPort(copy.verifyFailedDetailWithPort, copy.verifyFailedDetailNoPort)
        : localSocksActive || socksPort
          ? localSocksDetail
          : fmtRelay(copy.standbyDetailWithRelay, copy.standbyDetailNoRelay);

  return {
    enabled: true,
    proxyActive: false,
    realWinDivertActive: false,
    localSocksActive,
    suspendedForTun: false,
    effectiveCarrier,
    installState,
    verifyState,
    verifyLatencyMs,
    badgeText: localSocksActive ? copy.localReadyBadge : copy.standbyBadge,
    subBadgeText: null,
    plainText,
    detailText,
    tone: "amber",
  };
}

export {
  formatCompactRelayShortName,
  getNextPreAccelOverrideCycle,
  isUdpOnlyProtocol,
  resolveNodePreAccelDisposition,
  type NodePreAccelDisposition,
  type NodePreAccelDispositionKind,
  type NodePreAccelInput,
  type PreAccelAffinityRelayRef,
} from "./nodePreAccelDisposition";
