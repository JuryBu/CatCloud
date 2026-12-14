import {
  Activity,
  AlertTriangle,
  ArrowRight,
  ChevronDown,
  ChevronUp,
  Cloud,
  Layers,
  Link2,
  Loader2,
  MapPin,
  RefreshCw,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  type ActiveChainTopologyDto,
  type ChainAttributionAction,
  type ChainAttributionOutcome,
  type ChainAttributionSummaryDto,
  type ChainProbeSampleDto,
  type CoreRuntimeInfo,
  type MultiGroup,
  type PreAccelRelay,
  type ProxyNode,
  catcloudApi,
  formatErrorMessage,
} from "../api/tauri";
import { normalizeUiLanguage, useUiDict } from "../i18n";
import { appActions, useAppSelector } from "../store/appStore";
import { formatGroupDisplayName } from "../utils/releaseUrl";
import {
  buildUnavailableSubMap,
  describeLegacyDialerStatus,
  isChainDialerBroken,
  resolveChainFrontSubAvailability,
  resolveLegacyDialerTarget,
} from "../utils/subscriptionAvailability";
import { AppSelect, type AppSelectOption } from "./AppSelect";

export interface ChainTopologyBarProps {
  runtime: CoreRuntimeInfo;
  nodes: ProxyNode[];
  groups: MultiGroup[];
  relays: PreAccelRelay[];
}

export function formatChainOutcomeLabel(outcome: ChainAttributionOutcome): {
  label: string;
  tone: "green" | "amber" | "red" | "muted";
} {
  switch (outcome) {
    case "local_network":
      return { label: "本机网络异常", tone: "red" };
    case "domestic_cloud":
      return { label: "国内提速中转异常", tone: "amber" };
    case "front_hop":
      return { label: "前置跳节点异常", tone: "amber" };
    case "front_to_landing":
      return { label: "前置到落地链路异常", tone: "amber" };
    case "landing":
      return { label: "落地出口节点故障", tone: "red" };
    case "transient_self_healed":
      return { label: "瞬时抖动已恢复", tone: "green" };
    case "inconclusive":
    default:
      return { label: "证据不足（不记落地失稳）", tone: "muted" };
  }
}

export function formatChainActionLabel(action: ChainAttributionAction): string {
  switch (action) {
    case "keep_current":
      return "建议保持现役线路";
    case "wait_for_local_network":
      return "等待本机网络恢复";
    case "verify_and_switch_global_cloud":
      return "建议复核并切换国内提速中转";
    case "refresh_affinity_cloud":
      return "建议刷新亲和国内中转";
    case "switch_front":
      return "建议原地切换前置节点（保留原落地）";
    case "try_business_backup_without_blame":
      return "可平滑切业务备选（不记落地失稳）";
    case "use_verified_business_backup":
      return "建议切至已验通业务备选节点";
    default:
      return action;
  }
}

export function formatSegmentSample(sample: ChainProbeSampleDto): {
  text: string;
  tone: "green" | "red" | "amber" | "muted";
} {
  switch (sample.status) {
    case "healthy":
      return {
        text:
          typeof sample.delay_ms === "number"
            ? `正常 · ${Math.round(sample.delay_ms)} ms`
            : "正常",
        tone: "green",
      };
    case "failed":
      return { text: "不可达", tone: "red" };
    case "unverified_route":
      return { text: "路径未核实", tone: "amber" };
    case "incomplete":
      return { text: "探测未完", tone: "amber" };
    case "not_probed":
    default:
      return { text: "未测", tone: "muted" };
  }
}

function tonePillClass(tone: "green" | "amber" | "red" | "muted"): string {
  switch (tone) {
    case "green":
      return "border-[var(--green)]/40 bg-[var(--green-soft)] text-[var(--green)]";
    case "amber":
      return "border-[var(--amber)]/45 bg-[var(--amber-soft)] text-[var(--amber)]";
    case "red":
      return "border-[var(--red)]/45 bg-[var(--red-soft)] text-[var(--red)]";
    default:
      return "border-[var(--line)] bg-[var(--card)] text-[var(--muted)]";
  }
}

function resolveEntryLabel(
  entryKind: string,
  runtime: CoreRuntimeInfo,
  diagCloudName: string | null
): string {
  if (diagCloudName) {
    return `国内云 · ${diagCloudName}`;
  }
  switch (entryKind) {
    case "global_preaccel":
      return runtime.preaccel_relay_name
        ? `国内云 · ${runtime.preaccel_relay_name}`
        : "全局国内提速";
    case "affinity_preaccel":
      return "亲和国内专线";
    case "direct":
      return "原生直连入口";
    case "multi_level":
      return "多级接力入口";
    default:
      return runtime.preaccel_active && runtime.preaccel_relay_name
        ? `国内云 · ${runtime.preaccel_relay_name}`
        : runtime.preaccel_active
          ? "国内提速（按前置策略）"
          : "直连入口";
  }
}

export function ChainTopologyBar({
  runtime,
  nodes,
  groups,
  relays,
}: ChainTopologyBarProps) {
  const uiLang = useAppSelector((s) =>
    normalizeUiLanguage(s.config.personalization.ui_language)
  );
  const subscriptions = useAppSelector((s) => s.subscriptions);
  const dict = useUiDict(uiLang);
  const [availabilityNowMs, setAvailabilityNowMs] = useState(() => Date.now());
  const [fetchedTopology, setFetchedTopology] = useState<ActiveChainTopologyDto | null>(null);
  const [diagnosing, setDiagnosing] = useState(false);
  const [diagError, setDiagError] = useState<string | null>(null);
  const [diagSummary, setDiagSummary] = useState<ChainAttributionSummaryDto | null>(null);
  const [diagExpanded, setDiagExpanded] = useState(false);
  const [switchingFront, setSwitchingFront] = useState(false);
  const diagReqSeqRef = useRef(0);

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

  const activeNodeId = runtime.active_node_id || "";
  const activeNode = activeNodeId ? (nodeById.get(activeNodeId) ?? null) : null;
  const runtimeTopology = runtime.active_chain_topology ?? null;
  const legacyResolution = useMemo(
    () => (activeNode ? resolveLegacyDialerTarget(activeNode, nodes, groups) : null),
    [activeNode, nodes, groups]
  );
  const isLegacyChain = Boolean(activeNode && !activeNode.chain_dialer && legacyResolution);
  const hasChainDialer = Boolean(activeNode?.chain_dialer || legacyResolution);

  useEffect(() => {
    setDiagnosing(false);
    setDiagSummary(null);
    setDiagError(null);
    setDiagExpanded(false);
    diagReqSeqRef.current += 1;
  }, [activeNodeId]);

  useEffect(() => {
    if (runtimeTopology || !hasChainDialer || !activeNodeId) {
      setFetchedTopology(null);
      return;
    }
    let cancelled = false;
    void catcloudApi
      .getActiveChainTopology(activeNodeId)
      .then((res) => {
        if (!cancelled) setFetchedTopology(res);
      })
      .catch(() => {
        if (!cancelled) setFetchedTopology(null);
      });
    return () => {
      cancelled = true;
    };
  }, [runtimeTopology, hasChainDialer, activeNodeId, runtime.running]);

  const topology = runtimeTopology ?? fetchedTopology;

  const isChained = Boolean(
    topology &&
      (topology.front_id || topology.relay_group_id || topology.unresolved)
  ) || hasChainDialer;

  const hasExpiringSub = useMemo(
    () =>
      subscriptions.some(
        (s) => typeof s.expires_at === "string" && s.expires_at.trim().length > 0
      ),
    [subscriptions]
  );

  useEffect(() => {
    if (!isChained || !hasExpiringSub || typeof window === "undefined") return;
    setAvailabilityNowMs(Date.now());
    let timerId: number | null = null;
    const stop = () => {
      if (timerId !== null) {
        window.clearInterval(timerId);
        timerId = null;
      }
    };
    const start = () => {
      if (timerId !== null) return;
      timerId = window.setInterval(() => setAvailabilityNowMs(Date.now()), 60_000);
    };
    if (typeof document === "undefined" || document.visibilityState === "visible") {
      start();
    }
    const onVisibility = () => {
      if (document.visibilityState === "visible") {
        setAvailabilityNowMs(Date.now());
        start();
      } else {
        stop();
      }
    };
    document?.addEventListener("visibilitychange", onVisibility);
    return () => {
      stop();
      document?.removeEventListener("visibilitychange", onVisibility);
    };
  }, [isChained, hasExpiringSub]);

  const unavailableSubMap = useMemo(
    () => buildUnavailableSubMap(subscriptions, availabilityNowMs),
    [subscriptions, availabilityNowMs]
  );

  const frontSubUnavailableStatus = useMemo(() => {
    if (!activeNode) return null;
    const effectiveDialer =
      activeNode.chain_dialer ??
      (topology?.relay_group_id
        ? ({ kind: "group", group_id: topology.relay_group_id } as const)
        : topology?.front_id
          ? ({ kind: "node", node_id: topology.front_id } as const)
          : legacyResolution?.status === "resolved_node" ||
              legacyResolution?.status === "resolved_group"
            ? legacyResolution.target
            : null);
    if (!effectiveDialer) return null;
    return resolveChainFrontSubAvailability(
      {
        id: activeNode.id,
        sub_id: activeNode.sub_id,
        name: activeNode.name,
        chain_dialer: effectiveDialer,
        raw_config: activeNode.raw_config,
      },
      unavailableSubMap,
      nodeById,
      groupById
    );
  }, [
    activeNode,
    topology?.relay_group_id,
    topology?.front_id,
    legacyResolution,
    unavailableSubMap,
    nodeById,
    groupById,
  ]);

  const relayGroupId =
    topology?.relay_group_id ??
    (activeNode?.chain_dialer?.kind === "group"
      ? activeNode.chain_dialer.group_id
      : legacyResolution?.status === "resolved_group"
        ? legacyResolution.groupId
        : null);
  const relayGroup = relayGroupId ? (groupById.get(relayGroupId) ?? null) : null;

  const fixedFrontId =
    topology?.front_id ??
    (activeNode?.chain_dialer?.kind === "node"
      ? activeNode.chain_dialer.node_id
      : legacyResolution?.status === "resolved_node"
        ? legacyResolution.nodeId
        : null);

  const diagVerifiedFrontId =
    diagSummary && diagSummary.node_id === activeNodeId ? diagSummary.from_relay_id : null;

  const configuredFrontId =
    topology?.configured_front_id ??
    (topology?.selection_source !== "unknown" ? (relayGroup?.active_node_id ?? null) : null);

  const displayFrontId = fixedFrontId ?? diagVerifiedFrontId ?? configuredFrontId;
  const displayFrontNode = displayFrontId ? (nodeById.get(displayFrontId) ?? null) : null;

  const frontSelectionStatusNote = useMemo(() => {
    if (isLegacyChain) return "配置级前置（dialer-proxy）";
    if (fixedFrontId) return "固定前置";
    if (diagVerifiedFrontId) return "本次诊断已核对";
    if (topology?.is_select_group === false) return "负载均衡（无唯一前置）";
    if (configuredFrontId && topology?.selection_verified_live === false) {
      return "已保存配置（未实时核对）";
    }
    if (topology?.selection_source === "unknown") return "前置选择待核对";
    return null;
  }, [isLegacyChain, fixedFrontId, diagVerifiedFrontId, topology, configuredFrontId]);

  const effectiveEntryKind = useMemo(() => {
    if (!topology) return "unknown";
    if (topology.entry_kind && topology.entry_kind !== "unknown") {
      return topology.entry_kind;
    }
    if (displayFrontId && topology.front_candidates.length > 0) {
      const matched = topology.front_candidates.find((c) => c.node_id === displayFrontId);
      if (matched?.entry_kind) return matched.entry_kind;
    }
    return "unknown";
  }, [topology, displayFrontId]);

  const diagCloudName = useMemo(() => {
    if (!diagSummary?.cloud_id) return null;
    const found = relayById.get(diagSummary.cloud_id);
    if (found?.name) return found.name;
    return "国内提速中转";
  }, [diagSummary, relayById]);

  const frontSwitchOptions = useMemo<AppSelectOption[]>(() => {
    if (!relayGroupId || topology?.is_select_group !== true) return [];
    const candidateIds =
      topology.front_candidates.length > 0
        ? topology.front_candidates.map((c) => c.node_id)
        : topology.front_member_ids;
    const seen = new Set<string>();
    const opts: AppSelectOption[] = [];
    for (const id of candidateIds) {
      if (seen.has(id)) continue;
      seen.add(id);
      const n = nodeById.get(id);
      opts.push({
        value: id,
        label: n ? n.name : "已移除前置节点",
      });
    }
    return opts;
  }, [relayGroupId, topology, nodeById]);

  const handleQuickSwitchFront = useCallback(
    async (nextFrontId: string) => {
      if (!relayGroupId || !nextFrontId || switchingFront) return;
      if (nextFrontId === displayFrontId && topology?.selection_verified_live === true) return;
      setSwitchingFront(true);
      try {
        const closeOld = relayGroup ? relayGroup.switch_mode === "force_close_old" : true;
        await appActions.selectGroupNode(relayGroupId, nextFrontId, closeOld, false);
        setDiagSummary(null);
      } finally {
        setSwitchingFront(false);
      }
    },
    [
      relayGroupId,
      switchingFront,
      displayFrontId,
      relayGroup,
      topology?.selection_verified_live,
    ]
  );

  const handleRunDiagnose = useCallback(async () => {
    if (!activeNodeId || diagnosing) return;
    const reqId = ++diagReqSeqRef.current;
    setDiagnosing(true);
    setDiagError(null);
    setDiagExpanded(true);
    try {
      const summary = await catcloudApi.diagnoseChainThreeTier(activeNodeId);
      if (diagReqSeqRef.current !== reqId) return;
      setDiagSummary(summary);
    } catch (err) {
      if (diagReqSeqRef.current !== reqId) return;
      setDiagError(formatErrorMessage(err));
    } finally {
      if (diagReqSeqRef.current === reqId) {
        setDiagnosing(false);
      }
    }
  }, [activeNodeId, diagnosing]);

  const handleReselectFront = useCallback(() => {
    appActions.openNodesWorkspace("nodes", activeNode?.sub_id || null);
  }, [activeNode]);

  if (!isChained) return null;

  const isBrokenLocally = Boolean(
    activeNode && isChainDialerBroken(activeNode, nodeById, groupById)
  );
  const isUnresolved = Boolean(topology?.unresolved || isBrokenLocally);
  const legacyDisplay =
    isLegacyChain && legacyResolution
      ? describeLegacyDialerStatus(legacyResolution, { isBrokenOverride: isBrokenLocally })
      : null;
  const unresolvedBadgeText =
    isLegacyChain && legacyDisplay
      ? `${legacyDisplay.statusLabel} · 未回退直连`
      : dict.speedTest.chainTopologyOfflineBadge;
  const unresolvedNoticeText =
    isLegacyChain && legacyDisplay
      ? legacyDisplay.detailText
      : dict.speedTest.chainTopologyUnresolvedNotice;
  const frontSubStatus = isUnresolved ? null : frontSubUnavailableStatus;
  const isFrontSubExpired = frontSubStatus === "expired";
  const isFrontSubUnavailable = frontSubStatus !== null;
  const sharedOtherCount = topology?.other_landing_count ?? 0;
  const entryLabel = resolveEntryLabel(effectiveEntryKind, runtime, diagCloudName);
  const landingLabel = activeNode?.name || runtime.active_node_name || "当前落地节点";
  const frontTitle = isUnresolved
    ? isLegacyChain && legacyResolution
      ? `dialer-proxy: ${legacyResolution.rawName}（${legacyDisplay?.statusLabel ?? "未解析"}）`
      : dict.speedTest.chainTopologyFrontOfflineBtn
    : relayGroup
      ? formatGroupDisplayName(relayGroup.name)
      : displayFrontNode?.name ||
        (legacyResolution ? `dialer-proxy: ${legacyResolution.rawName}` : "未解析前置");

  const segmentItems: Array<{
    key: string;
    label: string;
    sample: ChainProbeSampleDto;
    hint?: string;
  }> = diagSummary
    ? [
        { key: "local", label: "本机直连", sample: diagSummary.local_network },
        { key: "cloud", label: "国内提速云", sample: diagSummary.domestic_cloud },
        { key: "front", label: "前置单跳", sample: diagSummary.front_path },
        {
          key: "ctrl",
          label: "现行整链",
          sample: diagSummary.control_path,
          hint: "整链往返耗时（非落地单段）",
        },
        {
          key: "alt",
          label: "对照整链",
          sample: diagSummary.alternate_path,
          hint: "替换上游后的整链耗时",
        },
        {
          key: "biz",
          label: "业务备选整链",
          sample: diagSummary.business_backup_path,
        },
        { key: "landing", label: "落地单段", sample: diagSummary.landing_segment },
      ]
    : [];

  return (
    <div
      data-testid="home-chain-topology-bar"
      className={`rounded-xl border px-3 py-2 text-[11px] transition-colors ${
        isUnresolved
          ? "border-[var(--red)]/55 bg-[var(--red-soft)]/45"
          : isFrontSubExpired
            ? "border-[var(--red)]/40 bg-[var(--red-soft)]/35"
            : isFrontSubUnavailable
              ? "border-[var(--amber)]/45 bg-[var(--amber-soft)]/40"
              : "border-[var(--accent)]/35 bg-[var(--accent-soft)]/30"
      }`}
    >
      {/* Header row: Title + shared badge + diagnose button */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-1.5">
          <Link2
            className={`h-3.5 w-3.5 shrink-0 ${
              isUnresolved || isFrontSubExpired
                ? "text-[var(--red)]"
                : isFrontSubUnavailable
                  ? "text-[var(--amber)]"
                  : "text-[var(--accent)]"
            }`}
          />
          <span className="shrink-0 whitespace-nowrap font-semibold text-[var(--text)]">
            链式三跳路径
          </span>
          {isUnresolved && (
            <span
              data-testid="chain-unresolved-badge"
              title={unresolvedNoticeText}
              className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-full border border-[var(--red)]/45 bg-[var(--red-soft)] px-1.5 py-[1px] text-[10px] font-semibold text-[var(--red)]"
            >
              <AlertTriangle className="h-2.5 w-2.5 shrink-0" />
              <span>{unresolvedBadgeText}</span>
            </span>
          )}
          {!isUnresolved && isFrontSubUnavailable && (
            <span
              data-testid="chain-front-sub-unavailable-badge"
              data-front-sub-status={frontSubStatus}
              title={
                isFrontSubExpired
                  ? dict.speedTest.chainTopologyFrontSubExpiredNotice
                  : dict.speedTest.chainTopologyFrontSubExhaustedNotice
              }
              className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-full border px-1.5 py-[1px] text-[10px] font-semibold ${
                isFrontSubExpired
                  ? "border-[var(--red)]/40 bg-[var(--red-soft)] text-[var(--red)]"
                  : "border-[var(--amber)]/45 bg-[var(--amber-soft)] text-[var(--amber)]"
              }`}
            >
              <AlertTriangle className="h-2.5 w-2.5 shrink-0" />
              <span>
                {isFrontSubExpired
                  ? dict.speedTest.chainTopologyFrontSubExpiredBadge
                  : dict.speedTest.chainTopologyFrontSubExhaustedBadge}
              </span>
            </span>
          )}
          {!isUnresolved && sharedOtherCount > 0 && (
            <span
              title={`该前置多选组当前共被 ${topology?.shared_landing_count ?? sharedOtherCount + 1} 个落地节点共享，切前置时会自动保护共享健康落地`}
              className="shrink-0 whitespace-nowrap rounded-full border border-[var(--line-strong)] bg-[var(--card)] px-1.5 py-[1px] text-[10px] font-medium text-[var(--text-secondary)]"
            >
              与另 {sharedOtherCount} 个落地共享
            </span>
          )}
          {frontSelectionStatusNote && !isUnresolved && (
            <span
              title={
                isLegacyChain && legacyDisplay
                  ? legacyDisplay.detailText
                  : diagVerifiedFrontId
                    ? "前置节点已由本次三段诊断从控制器实时核对"
                    : topology?.selection_verified_live === false && configuredFrontId
                      ? "当前显示的是已保存配置中的前置节点，尚未经控制器实时核对；点击右侧「三段诊断」可做实时核验"
                      : frontSelectionStatusNote
              }
              className="shrink-0 whitespace-nowrap rounded-full border border-[var(--line)] bg-[var(--card)]/90 px-1.5 py-[1px] text-[10px] text-[var(--muted)]"
            >
              {frontSelectionStatusNote}
            </span>
          )}
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          {diagSummary && (
            <button
              type="button"
              onClick={() => setDiagExpanded((v) => !v)}
              className="inline-flex shrink-0 items-center gap-0.5 whitespace-nowrap rounded-lg border border-[var(--line)] bg-[var(--card)] px-2 py-0.5 text-[10.5px] font-medium text-[var(--text-secondary)] transition-colors hover:border-[var(--accent)] hover:text-[var(--text)]"
            >
              <span>{diagExpanded ? "收起结果" : "查看结果"}</span>
              {diagExpanded ? (
                <ChevronUp className="h-3 w-3 shrink-0" />
              ) : (
                <ChevronDown className="h-3 w-3 shrink-0" />
              )}
            </button>
          )}
          <button
            type="button"
            data-testid="chain-diagnose-btn"
            disabled={diagnosing || !activeNodeId || !runtime.running}
            onClick={() => void handleRunDiagnose()}
            title="纯只读隔离核三段归因，不改动现役连接与节点状态"
            className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-[var(--accent)]/50 bg-[var(--card)] px-2 py-0.5 text-[10.5px] font-semibold text-[var(--accent)] transition-colors hover:bg-[var(--accent)] hover:text-[var(--accent-ink)] disabled:cursor-not-allowed disabled:opacity-55"
          >
            {diagnosing ? (
              <Loader2 className="h-3 w-3 shrink-0 animate-spin" />
            ) : (
              <Activity className="h-3 w-3 shrink-0" />
            )}
            <span>{diagnosing ? "诊断中..." : "三段诊断"}</span>
          </button>
        </div>
      </div>

      {/* Three-hop capsule strip */}
      <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
        {/* Hop 1: Entry */}
        <span
          title={entryLabel}
          className="inline-flex max-w-full min-w-0 items-center gap-1 rounded-lg border border-[var(--line)] bg-[var(--card)] px-2 py-0.5 text-[10.5px] text-[var(--text-secondary)]"
        >
          <Cloud className="h-3 w-3 shrink-0 text-[var(--accent)]" />
          <span className="max-w-[160px] truncate">{entryLabel}</span>
        </span>

        <ArrowRight className="h-3 w-3 shrink-0 text-[var(--muted)]" />

        {/* Hop 2: Front-hop node or group (+ optional quick switch for select group) */}
        {isUnresolved ? (
          <button
            type="button"
            data-testid="chain-reselect-front-btn"
            onClick={handleReselectFront}
            title={unresolvedNoticeText}
            className="inline-flex max-w-full min-w-0 cursor-pointer items-center gap-1.5 rounded-lg border border-[var(--red)]/55 bg-[var(--red-soft)]/70 px-2 py-0.5 text-[10.5px] font-semibold text-[var(--red)] transition-colors hover:bg-[var(--red)] hover:text-[var(--accent-ink)]"
          >
            <AlertTriangle className="h-3 w-3 shrink-0" />
            <span className="max-w-[200px] truncate">{frontTitle}</span>
          </button>
        ) : (
          <div
            className={`inline-flex max-w-full min-w-0 items-center gap-1.5 rounded-lg border bg-[var(--card)] px-2 py-0.5 text-[10.5px] text-[var(--text)] ${
              isFrontSubExpired
                ? "border-[var(--red)]/45"
                : isFrontSubUnavailable
                  ? "border-[var(--amber)]/50"
                  : "border-[var(--line-strong)]"
            }`}
          >
            <Layers
              className={`h-3 w-3 shrink-0 ${
                isFrontSubExpired
                  ? "text-[var(--red)]"
                  : isFrontSubUnavailable
                    ? "text-[var(--amber)]"
                    : "text-[var(--accent)]"
              }`}
            />
            <span className="max-w-[165px] truncate font-medium" title={frontTitle}>
              {frontTitle}
            </span>
            {relayGroup && displayFrontNode && frontSwitchOptions.length <= 1 && (
              <span
                className="max-w-[130px] truncate text-[10px] text-[var(--muted)]"
                title={
                  diagVerifiedFrontId || topology?.selection_verified_live
                    ? `当前前置：${displayFrontNode.name}`
                    : `已保存前置（未实时核对）：${displayFrontNode.name}`
                }
              >
                ({displayFrontNode.name})
              </span>
            )}
            {relayGroupId && frontSwitchOptions.length > 1 && (
              <div className="w-[136px] shrink-0">
                <AppSelect
                  size="xs"
                  value={displayFrontId ?? ""}
                  disabled={switchingFront}
                  onChange={(val) => void handleQuickSwitchFront(val)}
                  options={frontSwitchOptions}
                  placeholder="切换前置"
                  aria-label="快速切换前置节点"
                  title="原地切换前置多选组当前节点（主路由保持不变）"
                />
              </div>
            )}
          </div>
        )}

        <ArrowRight className="h-3 w-3 shrink-0 text-[var(--muted)]" />

        {/* Hop 3: Landing exit */}
        <span
          title={`落地出口：${landingLabel}`}
          className="inline-flex max-w-full min-w-0 items-center gap-1 rounded-lg border border-[var(--green)]/40 bg-[var(--green-soft)]/50 px-2 py-0.5 text-[10.5px] font-medium text-[var(--text)]"
        >
          <MapPin className="h-3 w-3 shrink-0 text-[var(--green)]" />
          <span className="max-w-[170px] truncate">{landingLabel}</span>
        </span>
      </div>

      {/* Prominent clickable notice when upstream relay is offline (never falls back to direct) */}
      {isUnresolved && (
        <button
          type="button"
          data-testid="chain-unresolved-notice"
          onClick={handleReselectFront}
          className="mt-1.5 flex w-full cursor-pointer items-center gap-1.5 rounded-lg border border-[var(--red)]/40 bg-[var(--red-soft)]/70 px-2.5 py-1 text-left text-[10.5px] font-medium text-[var(--red)] transition-colors hover:border-[var(--red)]/70 hover:bg-[var(--red-soft)]"
        >
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
          <span className="min-w-0 flex-1 break-words">
            {unresolvedNoticeText}
          </span>
        </button>
      )}

      {/* Soft actionable notice when front relay or all enabled front pool members belong to expired/exhausted subscriptions */}
      {!isUnresolved && isFrontSubUnavailable && (
        <button
          type="button"
          data-testid="chain-front-sub-unavailable-notice"
          data-front-sub-status={frontSubStatus}
          onClick={handleReselectFront}
          className={`mt-1.5 flex w-full cursor-pointer items-center gap-1.5 rounded-lg border px-2.5 py-1 text-left text-[10.5px] font-medium transition-colors ${
            isFrontSubExpired
              ? "border-[var(--red)]/35 bg-[var(--red-soft)]/55 text-[var(--red)] hover:border-[var(--red)]/60 hover:bg-[var(--red-soft)]"
              : "border-[var(--amber)]/40 bg-[var(--amber-soft)]/60 text-[var(--amber)] hover:border-[var(--amber)]/65 hover:bg-[var(--amber-soft)]"
          }`}
        >
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
          <span className="min-w-0 flex-1 break-words">
            {isFrontSubExpired
              ? dict.speedTest.chainTopologyFrontSubExpiredNotice
              : dict.speedTest.chainTopologyFrontSubExhaustedNotice}
          </span>
        </button>
      )}

      {/* Error feedback */}
      {diagError && (
        <div className="mt-2 flex items-center gap-1.5 rounded-lg border border-[var(--red)]/40 bg-[var(--red-soft)] px-2.5 py-1.5 text-[10.5px] text-[var(--red)]">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
          <span className="min-w-0 break-words">{diagError}</span>
        </div>
      )}

      {/* Expandable 3-tier diagnosis panel */}
      {diagSummary && diagExpanded && (
        <div
          data-testid="chain-diagnose-result"
          className="mt-2 space-y-2 rounded-lg border border-[var(--line)] bg-[var(--card)]/95 p-2.5"
        >
          <div className="flex flex-wrap items-center justify-between gap-1.5">
            <div className="flex min-w-0 flex-wrap items-center gap-1.5">
              {(() => {
                const meta = formatChainOutcomeLabel(diagSummary.outcome);
                return (
                  <span
                    className={`shrink-0 whitespace-nowrap rounded-full border px-2 py-0.5 text-[10px] font-semibold ${tonePillClass(
                      meta.tone
                    )}`}
                  >
                    {meta.label}
                  </span>
                );
              })()}
              <span className="text-[10.5px] font-medium text-[var(--text)]">
                {formatChainActionLabel(diagSummary.suggested_action)}
              </span>
              {!diagSummary.blame_allowed && (
                <span className="shrink-0 whitespace-nowrap rounded-full border border-[var(--line)] bg-[var(--bg-elevated)] px-1.5 py-[1px] text-[10px] text-[var(--muted)]">
                  不记落地失稳
                </span>
              )}
            </div>
            <button
              type="button"
              disabled={diagnosing}
              onClick={() => void handleRunDiagnose()}
              className="inline-flex shrink-0 items-center gap-1 text-[10px] text-[var(--muted)] hover:text-[var(--accent)]"
            >
              <RefreshCw className={`h-2.5 w-2.5 ${diagnosing ? "animate-spin" : ""}`} />
              <span>重测</span>
            </button>
          </div>

          {diagSummary.evidence_note && (
            <div className="break-words text-[10.5px] leading-relaxed text-[var(--text-secondary)]">
              {diagSummary.evidence_note}
            </div>
          )}

          <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-3 lg:grid-cols-4">
            {segmentItems.map((item) => {
              const fmt = formatSegmentSample(item.sample);
              return (
                <div
                  key={item.key}
                  title={item.hint || item.label}
                  className="flex min-w-0 flex-col gap-0.5 rounded-lg border border-[var(--line)] bg-[var(--bg-elevated)]/75 px-2 py-1"
                >
                  <span className="truncate text-[10px] text-[var(--muted)]">{item.label}</span>
                  <span
                    className={`cc-mono truncate text-[10.5px] font-semibold ${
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
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
