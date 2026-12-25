import { ChevronDown, ChevronUp, ShieldAlert, ShieldCheck, Sparkles } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  type ChainAttributionOutcome,
  type ChainAttributionRecordDto,
  type ChainProbeSampleDto,
  type CoreRuntimeInfo,
  type MultiGroup,
  type PreAccelRelay,
  type ProxyNode,
  type WatchdogDecisionEventDto,
  type WatchdogDiagnosticsSnapshotDto,
  catcloudApi,
} from "../api/tauri";
import { formatI18nTemplate, normalizeUiLanguage, useUiDict } from "../i18n";
import { useAppSelector } from "../store/appStore";
import { resolveAuthoritativeActiveGroup } from "../utils/groupRole";
import { formatNodeDisplayName } from "../utils/regions";
import { formatGroupDisplayName } from "../utils/releaseUrl";
import {
  formatChainOutcomeLabel,
  formatSegmentSample,
} from "./ChainTopologyBar";

export interface WatchdogDecisionStripProps {
  runtime: CoreRuntimeInfo;
  nodes: ProxyNode[];
  groups: MultiGroup[];
  relays: PreAccelRelay[];
}

type WatchdogDict = ReturnType<typeof useUiDict>["watchdog"];

const RECENT_WINDOW_MS = 30 * 60 * 1000;
const REFRESH_DEBOUNCE_MS = 300;
const DEFAULT_SAMPLE: ChainProbeSampleDto = { status: "not_probed", delay_ms: null };
const SINGLE_SENTINEL_GROUP_IDS = new Set(["", "single", "__single__", "default", "单节点"]);
const EXPLICIT_SINGLE_SENTINEL_GROUP_IDS = new Set(["single", "__single__", "单节点"]);

function formatRelativeMinutes(
  iso: string,
  nowMs: number,
  wDict: WatchdogDict
): string | null {
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return null;
  const diffMs = Math.max(0, nowMs - ts);
  if (diffMs < 60_000) return wDict.justNow;
  const mins = Math.floor(diffMs / 60_000);
  if (mins < 60) return formatI18nTemplate(wDict.minutesAgo, { mins });
  return null;
}

function isWithinRecentWindow(iso: string, nowMs: number): boolean {
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return false;
  const diff = nowMs - ts;
  return diff >= -60_000 && diff <= RECENT_WINDOW_MS;
}

function safeSample(raw: unknown): ChainProbeSampleDto {
  if (raw && typeof raw === "object") {
    const rec = raw as Record<string, unknown>;
    const status = typeof rec.status === "string" ? rec.status : "not_probed";
    const delay = typeof rec.delay_ms === "number" ? rec.delay_ms : null;
    return {
      status: status as ChainProbeSampleDto["status"],
      delay_ms: delay,
    };
  }
  return DEFAULT_SAMPLE;
}

function isValidAttributionRecord(
  item: unknown,
  nowMs: number
): item is ChainAttributionRecordDto {
  if (!item || typeof item !== "object") return false;
  const rec = item as Record<string, unknown>;
  if (typeof rec.sampled_at !== "string" || !isWithinRecentWindow(rec.sampled_at, nowMs)) {
    return false;
  }
  const summary = rec.summary;
  if (!summary || typeof summary !== "object") return false;
  const sum = summary as Record<string, unknown>;
  return typeof sum.outcome === "string";
}

function isSingleSentinelGroupId(raw: string | null | undefined): boolean {
  const trimmed = (raw ?? "").trim().toLowerCase();
  return SINGLE_SENTINEL_GROUP_IDS.has(trimmed);
}

function isExplicitSingleSentinelGroupId(raw: string | null | undefined): boolean {
  const trimmed = (raw ?? "").trim().toLowerCase();
  return trimmed.length > 0 && EXPLICIT_SINGLE_SENTINEL_GROUP_IDS.has(trimmed);
}

function isSubstantiveAttribution(rec: ChainAttributionRecordDto | null): boolean {
  if (!rec) return false;
  const outcome = rec.summary.outcome;
  const action = rec.action;
  return outcome !== "inconclusive" && action !== "hold" && action !== "observe_only";
}

function getRelevantSegmentKeys(outcome: ChainAttributionOutcome): ReadonlySet<string> {
  switch (outcome) {
    case "local_network":
      return new Set(["local"]);
    case "domestic_cloud":
      return new Set(["cloud", "local"]);
    case "front_hop":
      return new Set(["front", "control"]);
    case "front_to_landing":
      return new Set(["front", "control", "alt"]);
    case "landing":
      return new Set(["landing", "control", "backup"]);
    case "transient_self_healed":
      return new Set(["control"]);
    case "inconclusive":
    default:
      return new Set<string>();
  }
}

export function formatExecutedActionLabel(
  action: string,
  wDict?: WatchdogDict
): string {
  switch (action) {
    case "front_switched":
      return wDict?.actionFrontSwitched ?? "已原地切换前置";
    case "front_switch_skipped":
      return wDict?.actionFrontSwitchSkipped ?? "共享落地保护，已跳过切前置";
    case "cloud_switched":
      return wDict?.actionCloudSwitched ?? "已切换国内提速中转";
    case "cloud_not_blamed":
      return wDict?.actionCloudNotBlamed ?? "已确认非国内中转故障";
    case "affinity_switched":
    case "affinity_refreshed":
      return wDict?.actionAffinitySwitched ?? "已切换亲和国内中转";
    case "affinity_unchanged":
      return wDict?.actionAffinityUnchanged ?? "亲和国内中转复核后保持不变";
    case "affinity_unconfirmed":
      return wDict?.actionAffinityUnconfirmed ?? "亲和国内中转切换待对账";
    case "reconcile_cloud":
      return wDict?.actionReconcileCloud ?? "国内云切换读回待对账";
    case "reconcile_selection":
      return wDict?.actionReconcileSelection ?? "前置组切换读回待对账";
    case "business_switched":
      return wDict?.actionBusinessSwitched ?? "已切换业务组备选节点";
    case "business_switch_unconfirmed":
      return wDict?.actionBusinessSwitchUnconfirmed ?? "业务组切换结果待核实";
    case "no_business_backup":
      return wDict?.actionNoBusinessBackup ?? "暂无可用业务备选节点";
    case "switch_node":
    case "switch":
      return wDict?.actionSwitchNode ?? "已自动切优";
    case "circuit_break_reject":
      return wDict?.actionCircuitBreakReject ?? "触发严格熔断保护";
    case "backoff_all_candidates_failed":
      return wDict?.actionBackoffAllFailed ?? "全候选暂不可达，已进入退避复检";
    case "account_guard_switch":
      return wDict?.actionAccountGuardSwitch ?? "保号守卫已切至洁净节点";
    case "background_sustained_speed_switch":
      return wDict?.actionBackgroundSpeedSwitch ?? "后台择优已切至更流畅节点";
    case "background_cheap_multiplier_return":
      return wDict?.actionBackgroundCheapReturn ?? "后台已回切低倍率优选节点";
    case "background_preaccel_return":
      return wDict?.actionBackgroundPreaccelReturn ?? "后台已回切国内提速优选链路";
    case "fresh_control_healthy":
      return wDict?.actionFreshControlHealthy ?? "新连接探活已恢复正常";
    case "stale_inner_closed":
      return wDict?.actionStaleInnerClosed ?? "已清理残留旧隧道并恢复";
    case "observe_only":
      return wDict?.actionObserveOnly ?? "仅观察记录（未切换）";
    case "hold":
      return wDict?.actionHold ?? "保持现役线路";
    case "check_cloud":
      return wDict?.actionCheckCloud ?? "已触发国内云跨云复核";
    case "verify_backup":
      return wDict?.actionVerifyBackup ?? "已触发备选核验";
    case "verified_exit_fault":
      return wDict?.actionVerifiedExitFault ?? "已确认出口故障";
    default:
      return wDict?.actionFallback ?? "已记录自动处置";
  }
}

function formatRecoveredBadge(
  recovered: boolean | null,
  outcome: ChainAttributionOutcome,
  action: string,
  wDict: WatchdogDict
): { label: string; cls: string } | null {
  if (recovered === true) {
    return {
      label: wDict.badgeRecovered,
      cls: "border-[var(--green)]/40 bg-[var(--green-soft)] text-[var(--green)]",
    };
  }
  if (recovered === false) {
    return {
      label: wDict.badgeUnrecovered,
      cls: "border-[var(--red)]/45 bg-[var(--red-soft)] text-[var(--red)]",
    };
  }
  // Do not stamp a misleading "Pending" badge on passive/inconclusive observations.
  if (outcome === "inconclusive" || action === "hold" || action === "observe_only") {
    return null;
  }
  return {
    label: wDict.badgePendingVerify,
    cls: "border-[var(--line-strong)] bg-[var(--card)] text-[var(--muted)]",
  };
}

export function WatchdogDecisionStrip({
  runtime,
  nodes,
  groups,
  relays,
}: WatchdogDecisionStripProps) {
  const uiLang = useAppSelector((s) =>
    normalizeUiLanguage(s.config.personalization.ui_language)
  );
  const dict = useUiDict(uiLang);
  const wDict = dict.watchdog;

  const [snapshot, setSnapshot] = useState<WatchdogDiagnosticsSnapshotDto | null>(null);
  const [expanded, setExpanded] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const mountedRef = useRef(true);
  const reqSeqRef = useRef(0);
  const debounceTimerRef = useRef<number | null>(null);
  const dirtyWhileInactiveOrHiddenRef = useRef(false);

  const isActiveProxyRouting = Boolean(runtime.running && runtime.proxy_mode !== "direct");
  const isActiveProxyRoutingRef = useRef(isActiveProxyRouting);
  isActiveProxyRoutingRef.current = isActiveProxyRouting;
  const isSingleMode = runtime.route_mode === "single";
  const authoritativeGroup = useMemo(
    () => resolveAuthoritativeActiveGroup(groups, runtime),
    [groups, runtime]
  );
  const activeGroupId = isSingleMode
    ? ""
    : authoritativeGroup?.id ?? runtime.active_group_id?.trim() ?? "";
  const activeNodeId = runtime.active_node_id?.trim() ?? "";
  const routeScopeKey = `${runtime.route_mode ?? "group"}:${activeGroupId}:${activeNodeId}:${runtime.proxy_mode}`;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (debounceTimerRef.current !== null) {
        window.clearTimeout(debounceTimerRef.current);
        debounceTimerRef.current = null;
      }
    };
  }, []);

  // Collapse detail drawer whenever the active primary route / group changes.
  useEffect(() => {
    setExpanded(false);
  }, [routeScopeKey]);

  const nodeById = useMemo(() => {
    const map = new Map<string, ProxyNode>();
    for (const n of nodes) map.set(n.id, n);
    return map;
  }, [nodes]);

  const groupById = useMemo(() => {
    const map = new Map<string, MultiGroup>();
    for (const g of groups) map.set(g.id, g);
    return map;
  }, [groups]);

  const relayById = useMemo(() => {
    const map = new Map<string, PreAccelRelay>();
    for (const r of relays) map.set(r.id, r);
    return map;
  }, [relays]);

  const cancelPendingRefresh = useCallback(() => {
    if (debounceTimerRef.current !== null) {
      window.clearTimeout(debounceTimerRef.current);
      debounceTimerRef.current = null;
    }
  }, []);

  const isDocumentHidden = () =>
    typeof document !== "undefined" && Boolean(document.hidden);

  const fetchSnapshotNow = useCallback(async () => {
    if (!isActiveProxyRoutingRef.current || isDocumentHidden()) {
      dirtyWhileInactiveOrHiddenRef.current = true;
      cancelPendingRefresh();
      return;
    }
    dirtyWhileInactiveOrHiddenRef.current = false;
    const seq = ++reqSeqRef.current;
    try {
      const next = await catcloudApi.getWatchdogDiagnosticsSnapshot();
      if (!mountedRef.current || reqSeqRef.current !== seq) return;
      setSnapshot(next);
      setNowMs(Date.now());
    } catch {
      /* read-only optional strip: fail quietly */
    }
  }, [cancelPendingRefresh]);

  const scheduleRefresh = useCallback(() => {
    if (!isActiveProxyRoutingRef.current || isDocumentHidden()) {
      dirtyWhileInactiveOrHiddenRef.current = true;
      cancelPendingRefresh();
      return;
    }
    cancelPendingRefresh();
    debounceTimerRef.current = window.setTimeout(() => {
      debounceTimerRef.current = null;
      if (!mountedRef.current || !isActiveProxyRoutingRef.current || isDocumentHidden()) {
        dirtyWhileInactiveOrHiddenRef.current = true;
        return;
      }
      void fetchSnapshotNow();
    }, REFRESH_DEBOUNCE_MS);
  }, [cancelPendingRefresh, fetchSnapshotNow]);

  const routeSelectionGen = runtime.active_chain_topology?.version?.route_selection_gen ?? null;

  useEffect(() => {
    if (!isActiveProxyRouting) {
      cancelPendingRefresh();
      return;
    }
    if (isDocumentHidden()) {
      dirtyWhileInactiveOrHiddenRef.current = true;
      cancelPendingRefresh();
      return;
    }
    void fetchSnapshotNow();
  }, [
    cancelPendingRefresh,
    fetchSnapshotNow,
    isActiveProxyRouting,
    runtime.route_mode,
    runtime.active_node_id,
    runtime.active_group_id,
    runtime.running,
    runtime.proxy_mode,
    runtime.preaccel_relay_name,
    routeSelectionGen,
  ]);

  // Suppress background diagnostic IPC while hidden; merge into one fetch when visible & running again.
  useEffect(() => {
    const syncOnVisible = () => {
      if (isDocumentHidden()) {
        cancelPendingRefresh();
        return;
      }
      if (dirtyWhileInactiveOrHiddenRef.current && isActiveProxyRoutingRef.current) {
        dirtyWhileInactiveOrHiddenRef.current = false;
        void fetchSnapshotNow();
      }
    };
    const onFocus = () => {
      if (!isDocumentHidden()) {
        syncOnVisible();
      }
    };
    document.addEventListener("visibilitychange", syncOnVisible);
    window.addEventListener("focus", onFocus);
    return () => {
      document.removeEventListener("visibilitychange", syncOnVisible);
      window.removeEventListener("focus", onFocus);
    };
  }, [cancelPendingRefresh, fetchSnapshotNow]);

  useEffect(() => {
    const unsubSwitch = catcloudApi.subscribeStrategySwitch(() => {
      scheduleRefresh();
    });
    const unsubGroups = catcloudApi.subscribeGroupsUpdated(() => {
      scheduleRefresh();
    });
    const unsubRelays = catcloudApi.subscribeRelaysUpdated(() => {
      scheduleRefresh();
    });
    const unsubGuard = catcloudApi.subscribeAccountGuard(() => {
      scheduleRefresh();
    });
    return () => {
      unsubSwitch();
      unsubGroups();
      unsubRelays();
      unsubGuard();
    };
  }, [scheduleRefresh]);

  const matchesAttributionScope = useCallback(
    (rec: ChainAttributionRecordDto, fromPrimarySlot: boolean): boolean => {
      const sum = rec.summary;
      const bizGid = sum.business_group_id?.trim() || "";
      const originGid = sum.origin_group_id?.trim() || "";
      const originKind = (sum.origin_kind ?? "").trim().toLowerCase();
      const recNodeId = sum.node_id?.trim() || "";

      if (isSingleMode) {
        if (originKind === "independent_group" || originKind === "primary_group") {
          return false;
        }
        if (bizGid && !isSingleSentinelGroupId(bizGid)) {
          return false;
        }
        if (originGid && !isSingleSentinelGroupId(originGid)) {
          return false;
        }
        if (!activeNodeId || recNodeId !== activeNodeId) {
          return false;
        }
        // Require explicit single-node route provenance so legacy unattributed records
        // (which may belong to an independent group sharing the same node_id) never masquerade
        // as single-node attributions on the primary strip.
        const hasExplicitSingleProvenance =
          originKind === "single" ||
          originKind === "single_node" ||
          isExplicitSingleSentinelGroupId(originGid) ||
          isExplicitSingleSentinelGroupId(bizGid) ||
          (fromPrimarySlot &&
            typeof snapshot?.primary_group_id === "string" &&
            isExplicitSingleSentinelGroupId(snapshot.primary_group_id));
        return hasExplicitSingleProvenance;
      }

      // Group mode: never leak other groups (including independent routing groups)
      // via shared node_id or relay_group_id.
      if (!activeGroupId) {
        return false;
      }
      if (originKind === "single" || originKind === "single_node") {
        return false;
      }
      // Explicitly owned by another business/origin group -> strict reject even if node_id matches.
      if (bizGid && bizGid !== activeGroupId) {
        return false;
      }
      if (originGid && !isSingleSentinelGroupId(originGid) && originGid !== activeGroupId) {
        return false;
      }
      if (bizGid === activeGroupId || originGid === activeGroupId) {
        return true;
      }
      // Unattributed records are only accepted when the backend explicitly pinned them
      // to `primary_latest_attribution` for the exact same `primary_group_id` and not an independent group.
      if (
        fromPrimarySlot &&
        originKind !== "independent_group" &&
        snapshot?.primary_group_id?.trim() === activeGroupId
      ) {
        return true;
      }
      return false;
    },
    [isSingleMode, activeNodeId, activeGroupId, snapshot?.primary_group_id]
  );

  const matchesEventScope = useCallback(
    (ev: WatchdogDecisionEventDto): boolean => {
      const evGid = ev.group_id?.trim() || "";
      if (isSingleMode) {
        if (!isSingleSentinelGroupId(evGid)) {
          return false;
        }
        if (activeNodeId && (ev.to_node_id || ev.from_node_id)) {
          return ev.to_node_id === activeNodeId || ev.from_node_id === activeNodeId;
        }
        return true;
      }
      if (!activeGroupId) return false;
      return evGid === activeGroupId;
    },
    [isSingleMode, activeNodeId, activeGroupId]
  );

  const activeAttribution: ChainAttributionRecordDto | null = useMemo(() => {
    if (!isActiveProxyRouting || !snapshot) return null;

    const primaryCand = snapshot.primary_latest_attribution;
    if (
      primaryCand &&
      isValidAttributionRecord(primaryCand, nowMs) &&
      matchesAttributionScope(primaryCand, true)
    ) {
      return primaryCand;
    }

    if (!isSingleMode && activeGroupId && snapshot.latest_attribution_by_group) {
      const groupCand = snapshot.latest_attribution_by_group[activeGroupId];
      if (
        groupCand &&
        isValidAttributionRecord(groupCand, nowMs) &&
        matchesAttributionScope(groupCand, false)
      ) {
        return groupCand;
      }
    }

    const list = Array.isArray(snapshot.chain_attributions) ? snapshot.chain_attributions : [];
    let latestFallback: ChainAttributionRecordDto | null = null;
    let latestTs = -Infinity;
    for (const item of list) {
      if (isValidAttributionRecord(item, nowMs) && matchesAttributionScope(item, false)) {
        const ts = Date.parse(item.sampled_at);
        if (Number.isFinite(ts) && ts >= latestTs) {
          latestTs = ts;
          latestFallback = item;
        }
      }
    }
    return latestFallback;
  }, [isActiveProxyRouting, snapshot, nowMs, matchesAttributionScope, isSingleMode, activeGroupId]);

  const activeWatchdogEvent: WatchdogDecisionEventDto | null = useMemo(() => {
    if (!isActiveProxyRouting || !snapshot) return null;

    const primaryDecision = snapshot.primary_latest_decision;
    if (
      primaryDecision &&
      typeof primaryDecision.timestamp === "string" &&
      isWithinRecentWindow(primaryDecision.timestamp, nowMs) &&
      matchesEventScope(primaryDecision)
    ) {
      return primaryDecision;
    }

    const list = Array.isArray(snapshot.watchdog_state?.recent_events)
      ? snapshot.watchdog_state!.recent_events
      : [];
    for (let i = list.length - 1; i >= 0; i -= 1) {
      const ev = list[i];
      if (
        ev &&
        typeof ev.timestamp === "string" &&
        isWithinRecentWindow(ev.timestamp, nowMs) &&
        matchesEventScope(ev)
      ) {
        return ev;
      }
    }
    return null;
  }, [isActiveProxyRouting, snapshot, nowMs, matchesEventScope]);

  // Unified clock visibility: once both records age past 30m (or routing goes direct/stopped),
  // stop the 30s interval timer cleanly.
  const hasVisibleItem = isActiveProxyRouting && Boolean(activeAttribution || activeWatchdogEvent);

  useEffect(() => {
    if (!hasVisibleItem) return;
    let timer: number | null = null;
    const start = () => {
      if (timer !== null) return;
      timer = window.setInterval(() => setNowMs(Date.now()), 30_000);
    };
    const stop = () => {
      if (timer !== null) {
        window.clearInterval(timer);
        timer = null;
      }
    };
    const onVisibility = () => {
      if (document.hidden) stop();
      else {
        setNowMs(Date.now());
        start();
      }
    };
    if (!document.hidden) start();
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      stop();
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [hasVisibleItem]);

  if (!hasVisibleItem) {
    return null;
  }

  const resolveNodeLabel = (
    id: string | null | undefined
  ): { display: string; raw: string } => {
    if (!id) return { display: "", raw: "" };
    const found = nodeById.get(id);
    if (!found) return { display: wDict.removedNode, raw: wDict.removedNode };
    return {
      display: formatNodeDisplayName(found.name, { hideLeadingFlagCode: false }),
      raw: found.name,
    };
  };

  const resolveGroupName = (id: string | null | undefined): string => {
    if (!id) return "";
    const g = groupById.get(id);
    return g ? formatGroupDisplayName(g.name) : wDict.removedGroup;
  };

  const resolveRelayName = (id: string | null | undefined): string => {
    if (!id) return "";
    return relayById.get(id)?.name ?? wDict.domesticRelayFallback;
  };

  // BUG-02: substantive watchdog decisions (switch_node, circuit_break_reject, etc.)
  // must not be overshadowed by passive inconclusive/hold/observe_only attributions.
  const preferAttribution =
    Boolean(activeAttribution) &&
    (!activeWatchdogEvent ||
      (isSubstantiveAttribution(activeAttribution) &&
        Date.parse(activeAttribution!.sampled_at) >= Date.parse(activeWatchdogEvent.timestamp)));

  if (preferAttribution && activeAttribution) {
    const { summary, action, recovered, sampled_at } = activeAttribution;
    const outcomeMeta = formatChainOutcomeLabel(summary.outcome, wDict);
    const actionLabel = formatExecutedActionLabel(action, wDict);
    const recBadge = formatRecoveredBadge(recovered ?? null, summary.outcome, action, wDict);
    const relTime = formatRelativeMinutes(sampled_at, nowMs, wDict);

    const containerCls =
      outcomeMeta.tone === "red"
        ? "border-[var(--red)]/45 bg-[var(--red-soft)]/35"
        : outcomeMeta.tone === "amber"
          ? "border-[var(--amber)]/45 bg-[var(--amber-soft)]/35"
          : outcomeMeta.tone === "green"
            ? "border-[var(--green)]/40 bg-[var(--green-soft)]/30"
            : "border-[var(--line)] bg-[var(--bg-elevated)]/75";

    const relevantKeys = getRelevantSegmentKeys(summary.outcome);
    const allSamples = [
      { key: "local", label: wDict.segLocalLabel, sample: safeSample(summary.local_network), hint: wDict.segLocalHint },
      { key: "cloud", label: wDict.segCloudLabel, sample: safeSample(summary.domestic_cloud), hint: wDict.segCloudHint },
      { key: "front", label: wDict.segFrontLabel, sample: safeSample(summary.front_path), hint: wDict.segFrontHint },
      { key: "control", label: wDict.segControlLabel, sample: safeSample(summary.control_path), hint: wDict.segControlHint },
      { key: "alt", label: wDict.segAltLabel, sample: safeSample(summary.alternate_path), hint: wDict.segAltHint },
      { key: "backup", label: wDict.segBackupLabel, sample: safeSample(summary.business_backup_path), hint: wDict.segBackupHint },
      { key: "landing", label: wDict.segLandingLabel, sample: safeSample(summary.landing_segment), hint: wDict.segLandingHint },
    ];
    const visibleSamples = allSamples.filter(
      (item) => item.sample.status !== "not_probed" || relevantKeys.has(item.key)
    );

    const switchDetailParts: Array<{ key: string; text: string; title: string }> = [];
    const verifiedBizGroupId =
      summary.business_group_id?.trim() ||
      (!isSingleSentinelGroupId(summary.origin_group_id) ? summary.origin_group_id?.trim() : "") ||
      (!isSingleMode ? activeGroupId : "");
    if (verifiedBizGroupId) {
      const grpName = resolveGroupName(verifiedBizGroupId);
      switchDetailParts.push({
        key: "group",
        text: formatI18nTemplate(wDict.detailGroup, { name: grpName }),
        title: grpName,
      });
    }
    if (summary.node_id) {
      const exitNode = resolveNodeLabel(summary.node_id);
      switchDetailParts.push({
        key: "exit",
        text: formatI18nTemplate(wDict.detailExit, { name: exitNode.display }),
        title: exitNode.raw,
      });
    }
    if (summary.business_backup_id) {
      const backupNode = resolveNodeLabel(summary.business_backup_id);
      switchDetailParts.push({
        key: "backup",
        text: formatI18nTemplate(wDict.detailBackup, { name: backupNode.display }),
        title: backupNode.raw,
      });
    }
    if (summary.from_relay_id && summary.to_relay_id) {
      const fromRelay = resolveNodeLabel(summary.from_relay_id);
      const toRelay = resolveNodeLabel(summary.to_relay_id);
      switchDetailParts.push({
        key: "front-switch",
        text: formatI18nTemplate(wDict.detailFrontSwitch, {
          from: fromRelay.display,
          to: toRelay.display,
        }),
        title: `${fromRelay.raw} → ${toRelay.raw}`,
      });
    } else if (summary.cloud_id && summary.alternate_cloud_id) {
      const fromCloud = resolveRelayName(summary.cloud_id);
      const toCloud = resolveRelayName(summary.alternate_cloud_id);
      switchDetailParts.push({
        key: "cloud-switch",
        text: formatI18nTemplate(wDict.detailCloudSwitch, {
          from: fromCloud,
          to: toCloud,
        }),
        title: `${fromCloud} → ${toCloud}`,
      });
    } else if (summary.relay_group_id) {
      const relayGrpName = resolveGroupName(summary.relay_group_id);
      switchDetailParts.push({
        key: "relay-group",
        text: formatI18nTemplate(wDict.detailRelayGroup, { name: relayGrpName }),
        title: relayGrpName,
      });
    }

    return (
      <div
        data-testid="home-watchdog-decision-strip"
        className={`rounded-xl border px-3 py-1.5 text-[11px] transition-colors ${containerCls}`}
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <button
            type="button"
            onClick={() => setExpanded((v) => !v)}
            className="flex min-w-0 flex-1 items-center gap-1.5 text-left"
          >
            {outcomeMeta.tone === "red" ? (
              <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-[var(--red)]" />
            ) : outcomeMeta.tone === "green" ? (
              <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-[var(--green)]" />
            ) : (
              <Sparkles className="h-3.5 w-3.5 shrink-0 text-[var(--amber)]" />
            )}
            <span className="shrink-0 whitespace-nowrap font-semibold text-[var(--text)]">
              {wDict.title}
            </span>
            {relTime && (
              <span className="shrink-0 whitespace-nowrap text-[10px] text-[var(--muted)]">
                {relTime}
              </span>
            )}
            <span className="shrink-0 whitespace-nowrap font-medium text-[var(--text)]">
              {outcomeMeta.label}
            </span>
            <span className="min-w-0 truncate text-[10.5px] text-[var(--text-secondary)]">
              · {actionLabel}
            </span>
          </button>

          <div className="flex shrink-0 items-center gap-1.5">
            {recBadge && (
              <span
                className={`shrink-0 whitespace-nowrap rounded-full border px-1.5 py-[1px] text-[10px] font-semibold ${recBadge.cls}`}
              >
                {recBadge.label}
              </span>
            )}
            <button
              type="button"
              onClick={() => setExpanded((v) => !v)}
              aria-label={expanded ? wDict.collapseAria : wDict.expandAria}
              className="inline-flex h-5 w-5 items-center justify-center rounded-md text-[var(--muted)] hover:bg-[var(--card)] hover:text-[var(--text)]"
            >
              {expanded ? (
                <ChevronUp className="h-3.5 w-3.5" />
              ) : (
                <ChevronDown className="h-3.5 w-3.5" />
              )}
            </button>
          </div>
        </div>

        {expanded && (
          <div className="mt-2 space-y-1.5 border-t border-[var(--line)]/70 pt-2 text-[10.5px]">
            {typeof summary.evidence_note === "string" && summary.evidence_note && (
              <div
                title={summary.evidence_note}
                className="break-words leading-relaxed text-[var(--text-secondary)]"
              >
                {formatNodeDisplayName(summary.evidence_note)}
              </div>
            )}
            {switchDetailParts.length > 0 && (
              <div className="flex flex-wrap gap-x-3 gap-y-1 text-[10px] text-[var(--muted)]">
                {switchDetailParts.map((part) => (
                  <span key={part.key} title={part.title} className="truncate">
                    {part.text}
                  </span>
                ))}
              </div>
            )}
            {visibleSamples.length > 0 && (
              <div className="flex flex-wrap gap-1.5 pt-0.5">
                {visibleSamples.map((item) => {
                  const fmt = formatSegmentSample(item.sample, wDict);
                  return (
                    <span
                      key={item.key}
                      title={item.hint}
                      className="inline-flex items-center gap-1 rounded-md border border-[var(--line)] bg-[var(--card)] px-1.5 py-0.5 text-[10px]"
                    >
                      <span className="text-[var(--muted)]">{item.label}:</span>
                      <span
                        className={`cc-mono font-semibold ${
                          fmt.tone === "green"
                            ? "text-[var(--green)]"
                            : fmt.tone === "red"
                              ? "text-[var(--red)]"
                              : fmt.tone === "amber"
                                ? "text-[var(--amber)]"
                                : "text-[var(--muted)]"
                        }`}
                      >
                        {fmt.text}
                      </span>
                    </span>
                  );
                })}
              </div>
            )}
          </div>
        )}
      </div>
    );
  }

  const ev = activeWatchdogEvent!;
  const relTime = formatRelativeMinutes(ev.timestamp, nowMs, wDict);
  const rawFromName = ev.from_node_name?.trim() || "";
  const rawToName = ev.to_node_name?.trim() || "";
  const formattedFromName = rawFromName
    ? formatNodeDisplayName(rawFromName, { hideLeadingFlagCode: false })
    : "";
  const formattedToName = rawToName
    ? formatNodeDisplayName(rawToName, { hideLeadingFlagCode: false })
    : "";
  const formattedGroupName =
    ev.group_name?.trim() && !isSingleSentinelGroupId(ev.group_id)
      ? formatGroupDisplayName(ev.group_name)
      : "";
  const nodeTransitionDisplay =
    formattedFromName && formattedToName
      ? `${formattedFromName} → ${formattedToName}`
      : formattedToName;
  const nodeTransitionRaw =
    rawFromName && rawToName ? `${rawFromName} → ${rawToName}` : rawToName;
  const transitionDisplay =
    formattedGroupName && nodeTransitionDisplay
      ? `[${formattedGroupName}] ${nodeTransitionDisplay}`
      : nodeTransitionDisplay || formattedGroupName;
  const transitionTitle =
    formattedGroupName && nodeTransitionRaw
      ? `[${formattedGroupName}] ${nodeTransitionRaw}`
      : nodeTransitionRaw || formattedGroupName;
  const rawTriggerReason = ev.trigger_reason?.trim() || "";
  const rawProbeSummary = ev.current_probe_summary?.trim() || "";
  const triggerReason = rawTriggerReason ? formatNodeDisplayName(rawTriggerReason) : "";
  const probeSummary = rawProbeSummary ? formatNodeDisplayName(rawProbeSummary) : "";
  const hasDetails = Boolean(triggerReason || probeSummary);

  return (
    <div
      data-testid="home-watchdog-decision-strip"
      className="rounded-xl border border-[var(--line)] bg-[var(--bg-elevated)]/75 px-3 py-1.5 text-[11px]"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <button
          type="button"
          disabled={!hasDetails}
          onClick={() => hasDetails && setExpanded((v) => !v)}
          className={`flex min-w-0 flex-1 items-center gap-1.5 text-left ${
            hasDetails ? "cursor-pointer" : "cursor-default"
          }`}
        >
          <Sparkles className="h-3.5 w-3.5 shrink-0 text-[var(--accent)]" />
          <span className="shrink-0 whitespace-nowrap font-semibold text-[var(--text)]">
            {wDict.title}
          </span>
          {relTime && (
            <span className="shrink-0 whitespace-nowrap text-[10px] text-[var(--muted)]">
              {relTime}
            </span>
          )}
          <span className="shrink-0 whitespace-nowrap text-[var(--text-secondary)]">
            {formatExecutedActionLabel(ev.action, wDict)}
          </span>
          {transitionDisplay && (
            <span
              title={transitionTitle}
              className="min-w-0 truncate text-[10.5px] font-medium text-[var(--text)]"
            >
              · {transitionDisplay}
            </span>
          )}
        </button>

        {hasDetails && (
          <button
            type="button"
            onClick={() => setExpanded((v) => !v)}
            aria-label={expanded ? wDict.collapseAria : wDict.expandAria}
            className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-md text-[var(--muted)] hover:bg-[var(--card)] hover:text-[var(--text)]"
          >
            {expanded ? (
              <ChevronUp className="h-3.5 w-3.5" />
            ) : (
              <ChevronDown className="h-3.5 w-3.5" />
            )}
          </button>
        )}
      </div>

      {expanded && hasDetails && (
        <div className="mt-1.5 space-y-1 border-t border-[var(--line)]/70 pt-1.5 text-[10.5px] leading-relaxed text-[var(--text-secondary)]">
          {triggerReason && <div className="break-words">{triggerReason}</div>}
          {probeSummary && (
            <div className="break-words text-[10px] text-[var(--muted)]">{probeSummary}</div>
          )}
        </div>
      )}
    </div>
  );
}
