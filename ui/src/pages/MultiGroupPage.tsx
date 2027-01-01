import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  ChevronDown,
  Coins,
  Link2,
  Loader2,
  Lock,
  Pencil,
  Play,
  Settings2,
  Square,
  Zap,
} from "lucide-react";
import { type FormEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  type DynamicFilterSpec,
  type GroupEvaluationReport,
  type MultiGroup,
  type ProbeSnapshot,
  type ProxyNode,
  catcloudApi,
  formatErrorMessage,
  isTauriEnv,
} from "../api/tauri";
import { PaginationBar } from "../components/ContinentRegionFilter";
import {
  cancelPendingGroupMemberUpdates,
  clipFallbackIdsToMembers,
  flushPendingGroupMemberUpdates,
  getPendingGroupMemberIds,
  scheduleGroupMembersUpdate,
} from "../components/GroupMembershipPopover";
import { formatI18nTemplate, normalizeUiLanguage, useUiDict } from "../i18n";
import {
  appActions,
  appStore,
  selectIsProbeEngineBusy,
  useAppSelector,
} from "../store/appStore";
import {
  GEMINI_GATE_EXPR,
  HARD_GATE_PRESETS,
  LEGACY_GEMINI_GATE_EXPR,
  assessNodeAgainstGates,
  detectFormulaPreset,
  evaluateFormulaSafely,
} from "../utils/formulaEvaluator";
import { buildFrontGroupReferenceIndex, isPureChainRelayGroup } from "../utils/groupRole";
import {
  MISSING_LATENCY_PENALTY_MS,
  hasValidDownMbps,
  hasValidUpMbps,
  resolveNodeDisplayLatency,
} from "../utils/latencyDisplay";
import { INVALID_MATCH_RULE_MSG, parseUserMatchRules } from "../utils/mihomoRuleParser";
import {
  type ContinentId,
  buildContinentRegionStats,
  formatNodeDisplayName,
  getRegionLabel,
  nodeMatchesContinentAndRegion,
  resolveNodeRegionCode,
} from "../utils/regions";
import { formatGroupDisplayName } from "../utils/releaseUrl";
import { isBoolPref, oneOfPref, usePersistedState } from "../utils/uiPrefs";
import {
  GroupConfigDrawer,
  type TriggerMeta,
  applyPrimaryTriggerExpr,
  applyPrimaryTriggerMeta,
  formatDynamicFilter,
  getGroupModeMeta,
  getPrimaryTriggerExpr,
  getPrimaryTriggerMeta,
  isDynamicGroupMemberPool,
  normalizeGroupForBackend,
  parseUploadTriggerInfo,
  toggleUploadTriggerExpr,
} from "./multi-group/GroupConfigDrawer";
import {
  GroupFilterBar,
  type NodeSortMode,
  type NodeViewMode,
} from "./multi-group/GroupFilterBar";
import { GroupNodeCard } from "./multi-group/GroupNodeCard";
import { GroupSidebarList } from "./multi-group/GroupSidebarList";
import { getNextPreAccelOverrideCycle } from "../utils/preaccelStatus";
import {
  buildUnavailableSubMap,
  describeLegacyDialerStatus,
  isChainDialerBroken,
  resolveEffectiveNodeSubAvailability,
  resolveLegacyDialerTarget,
} from "../utils/subscriptionAvailability";
import {
  type AiFilterTier,
  type PreAccelNodeFilter,
  countActiveAdvancedMetricFilters,
  nodeMatchesMetricCriteria,
  parseOptionalPositiveNumber,
} from "./multi-group/nodeMetricFilter";

const NODE_PAGE_SIZE_OPTIONS = [24, 48, 96] as const;

interface MultiGroupDraftCache {
  dirtyGroupIds: Record<string, boolean>;
  draftGroupsById: Record<string, MultiGroup>;
  triggerMetas: Record<string, TriggerMeta>;
}

let multiGroupDraftCache: MultiGroupDraftCache = {
  dirtyGroupIds: {},
  draftGroupsById: {},
  triggerMetas: {},
};

const isStringPref = (raw: unknown): string | undefined =>
  typeof raw === "string" ? raw : undefined;

const MULTIGROUP_CONTINENT_VALIDATOR = oneOfPref([
  "all",
  "common",
  "asia",
  "middle_east",
  "europe",
  "north_america",
  "south_america",
  "oceania",
  "africa",
  "other",
] as const);

export function MultiGroupPage() {
  const storeGroups = useAppSelector((s) => s.groups);
  const uiLang = useAppSelector((s) =>
    normalizeUiLanguage(s.config.personalization.ui_language)
  );
  const dict = useUiDict(uiLang);
  const nodes = useAppSelector((s) => s.nodes);
  const probes = useAppSelector((s) => s.probes);
  const subscriptions = useAppSelector((s) => s.subscriptions);
  const runtimeRouteMode = useAppSelector((s) => s.runtime.route_mode);
  const runtimeActiveGroupId = useAppSelector((s) => s.runtime.active_group_id);
  const runtimeActiveNodeId = useAppSelector((s) => s.runtime.active_node_id);
  const runtimeActiveNodeName = useAppSelector((s) => s.runtime.active_node_name);
  const runtimeNodeHealthHints = useAppSelector((s) => s.runtime.node_health_hints);
  const configPreaccelEnabled = useAppSelector((s) => s.config.preaccel.enabled);
  const configSkip443Native = useAppSelector((s) => s.config.preaccel.skip_443_native);
  const preAccelRelays = useAppSelector((s) => s.preAccelRelays);
  const enabledPreaccelRelays = useMemo(
    () => preAccelRelays.filter((r) => r.enabled),
    [preAccelRelays]
  );
  const hasEnabledPreaccelRelay = enabledPreaccelRelays.length > 0;
  const isGroupMode = runtimeRouteMode !== "single";
  const initialized = useAppSelector((s) => s.initialized);
  const probingNodeIds = useAppSelector((s) => s.bgTasks.groups.probingNodeIds);
  const probingGroupId = useAppSelector((s) => s.bgTasks.groups.probingGroupId);
  const probeProgress = useAppSelector((s) => s.probeProgress);
  const probeActiveNodeIds = useAppSelector((s) => s.bgTasks.probeActiveNodeIds);
  const probeIsPausing = useAppSelector((s) => s.bgTasks.probeIsPausing);
  const evaluatingGroupId = useAppSelector((s) => s.bgTasks.groups.evaluatingGroupId);
  const evalReports = useAppSelector((s) => s.bgTasks.groups.evalReports);
  const isProbeEngineBusy = useAppSelector(selectIsProbeEngineBusy);
  const benchmarkRunning = useAppSelector((s) => s.bgTasks.preaccel.benchmark.running);
  const savedDraftSelectedId = useAppSelector((s) => s.sessionDrafts.multiGroup.selectedId);
  const inTauri = isTauriEnv();

  // Local group drafts (keeps unsaved strategy edits per group while syncing live active_node_id & members)
  const [groups, setGroups] = useState<MultiGroup[]>(() =>
    storeGroups.map((sg) => {
      if (multiGroupDraftCache.dirtyGroupIds[sg.id] && multiGroupDraftCache.draftGroupsById[sg.id]) {
        return {
          ...multiGroupDraftCache.draftGroupsById[sg.id],
          member_node_ids: sg.member_node_ids,
          fallback_member_node_ids: clipFallbackIdsToMembers(
            sg.member_node_ids,
            sg.fallback_member_node_ids
          ),
          active_node_id: sg.active_node_id,
        };
      }
      return sg;
    })
  );
  const [selectedId, setSelectedId] = useState<string>(
    () => savedDraftSelectedId || runtimeActiveGroupId || storeGroups[0]?.id || ""
  );
  const [triggerMetas, setTriggerMetas] = useState<Record<string, TriggerMeta>>(() => ({
    ...multiGroupDraftCache.triggerMetas,
  }));
  const [dirtyGroupIds, setDirtyGroupIds] = useState<Record<string, boolean>>(() => ({
    ...multiGroupDraftCache.dirtyGroupIds,
  }));

  // Center pane: inline rename, filters (persisted across tab switches & reloads), pagination, batch clear confirm, single-node actions
  const [editingName, setEditingName] = useState(false);
  const [nameDraft, setNameDraft] = useState("");
  const [selectedSubId, setSelectedSubId] = usePersistedState<string>(
    "multigroup.selectedSubId",
    "all",
    isStringPref
  );
  const [filterContinent, setFilterContinent] = usePersistedState<ContinentId>(
    "multigroup.filterContinent",
    "all",
    MULTIGROUP_CONTINENT_VALIDATOR
  );
  const [filterRegion, setFilterRegion] = usePersistedState<string>(
    "multigroup.filterRegion",
    "all",
    isStringPref
  );
  const [searchQuery, setSearchQuery] = usePersistedState<string>(
    "multigroup.searchQuery",
    "",
    isStringPref
  );
  const [viewMode, setViewMode] = usePersistedState<NodeViewMode>(
    "multigroup.viewMode",
    "all",
    oneOfPref(["all", "members"] as const)
  );
  const [sortMode, setSortMode] = usePersistedState<NodeSortMode>(
    "multigroup.sortMode",
    "default",
    oneOfPref(["default", "up_desc", "down_desc", "latency_asc"] as const)
  );
  const [filterGoogleClean, setFilterGoogleClean] = usePersistedState<boolean>(
    "multigroup.filterGoogleClean",
    false,
    isBoolPref
  );
  const [filterNoRegionMismatch, setFilterNoRegionMismatch] = usePersistedState<boolean>(
    "multigroup.filterNoRegionMismatch",
    false,
    isBoolPref
  );
  const [filterAiTier, setFilterAiTier] = usePersistedState<AiFilterTier>(
    "multigroup.filterAiTier",
    "any",
    oneOfPref(["any", "any_ai", "all4_unlocked", "all4_clean"] as const)
  );
  const [filterPreaccel, setFilterPreaccel] = usePersistedState<PreAccelNodeFilter>(
    "multigroup.filterPreaccel",
    "any",
    oneOfPref(["any", "relayed_or_443", "relayed_only", "exclude_bare_udp"] as const)
  );
  const [minUpInput, setMinUpInput] = usePersistedState<string>(
    "multigroup.minUpInput",
    "",
    isStringPref
  );
  const [minDownInput, setMinDownInput] = usePersistedState<string>(
    "multigroup.minDownInput",
    "",
    isStringPref
  );
  const [maxLatencyInput, setMaxLatencyInput] = usePersistedState<string>(
    "multigroup.maxLatencyInput",
    "",
    isStringPref
  );
  const [moreFiltersOpen, setMoreFiltersOpen] = usePersistedState<boolean>(
    "multigroup.moreFiltersOpen",
    false,
    isBoolPref
  );
  const [nodePage, setNodePage] = useState(1);
  const [nodePageSize, setNodePageSize] = usePersistedState<number>(
    "multigroup.pageSize",
    24,
    oneOfPref(NODE_PAGE_SIZE_OPTIONS)
  );
  const [confirmClearMembers, setConfirmClearMembers] = useState(false);
  const [confirmReplaceWithFiltered, setConfirmReplaceWithFiltered] = useState(false);
  const replaceConfirmTimerRef = useRef<number | null>(null);
  const [confirmPromoteIndepGroupId, setConfirmPromoteIndepGroupId] = useState<string | null>(null);
  const promoteIndepTimerRef = useRef<number | null>(null);
  const [switchingNext, setSwitchingNext] = useState(false);
  const [selectingNodeId, setSelectingNodeId] = useState<string | null>(null);
  const [togglingPreAccelNodeId, setTogglingPreAccelNodeId] = useState<string | null>(null);
  const togglingPreAccelRef = useRef<string | null>(null);
  togglingPreAccelRef.current = togglingPreAccelNodeId;
  const [togglingFallbackNodeId, setTogglingFallbackNodeId] = useState<string | null>(null);
  const togglingFallbackRef = useRef<string | null>(null);
  togglingFallbackRef.current = togglingFallbackNodeId;
  const fallbackTogglePromiseRef = useRef<Promise<void> | null>(null);
  const [fallbackSectionOpen, setFallbackSectionOpen] = useState(true);
  const [groupProbeMenuOpen, setGroupProbeMenuOpen] = useState(false);
  const [groupProbeTier, setGroupProbeTier] = usePersistedState<"latency" | "unlock" | "full">(
    "multigroup.probeTier",
    "unlock",
    oneOfPref(["latency", "unlock", "full"] as const)
  );
  const groupProbeMenuRef = useRef<HTMLDivElement | null>(null);
  const [relativeNowMs, setRelativeNowMs] = useState(() => Date.now());

  useEffect(() => {
    let timerId: number | null = null;
    const stop = () => {
      if (timerId !== null) {
        window.clearInterval(timerId);
        timerId = null;
      }
    };
    const start = () => {
      if (timerId !== null) return;
      timerId = window.setInterval(() => setRelativeNowMs(Date.now()), 30_000);
    };
    if (typeof document === "undefined" || document.visibilityState === "visible") {
      start();
    }
    const onVisibility = () => {
      if (document.visibilityState === "visible") {
        setRelativeNowMs(Date.now());
        start();
      } else {
        stop();
      }
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      stop();
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, []);

  // Right strategy drawer: collapsed by default so node grid gets huge breathing room
  const [drawerOpen, setDrawerOpen] = usePersistedState<boolean>(
    "multigroup.drawerOpen",
    false,
    isBoolPref
  );
  const [isWideDesktop, setIsWideDesktop] = useState<boolean>(() =>
    typeof window !== "undefined" ? window.innerWidth >= 1280 : true
  );
  const [advancedOpen, setAdvancedOpen] = usePersistedState<boolean>(
    "multigroup.advancedOpen",
    false,
    isBoolPref
  );
  const [savingGroup, setSavingGroup] = useState(false);
  const savingGroupRef = useRef(false);
  savingGroupRef.current = savingGroup;
  const [newRuleInput, setNewRuleInput] = useState("");
  const [customGateInput, setCustomGateInput] = useState("");
  const [backendFormulaValidation, setBackendFormulaValidation] = useState<{
    checkedExpr: string;
    ok: boolean;
    error: string | null;
  } | null>(null);

  const probingNodeIdSet = useMemo(() => new Set(probingNodeIds), [probingNodeIds]);
  const probeActiveNodeIdSet = useMemo(() => new Set(probeActiveNodeIds), [probeActiveNodeIds]);

  useEffect(() => {
    if (!groupProbeMenuOpen) return;
    const handlePointerDown = (ev: MouseEvent) => {
      if (
        groupProbeMenuRef.current &&
        !groupProbeMenuRef.current.contains(ev.target as Node)
      ) {
        setGroupProbeMenuOpen(false);
      }
    };
    const handleKey = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") setGroupProbeMenuOpen(false);
    };
    document.addEventListener("mousedown", handlePointerDown);
    document.addEventListener("keydown", handleKey);
    return () => {
      document.removeEventListener("mousedown", handlePointerDown);
      document.removeEventListener("keydown", handleKey);
    };
  }, [groupProbeMenuOpen]);

  // Stable order snapshot so clicking node cards in "all" view toggles colors in-place without jumping!
  const [pinnedOrder, setPinnedOrder] = useState<{
    groupId: string;
    activeId: string | null;
    memberIds: Set<string>;
  }>({
    groupId: "",
    activeId: null,
    memberIds: new Set<string>(),
  });

  const dirtyGroupIdsRef = useRef(dirtyGroupIds);
  dirtyGroupIdsRef.current = dirtyGroupIds;
  const draftGenByIdRef = useRef<Record<string, number>>({});
  const groupsRef = useRef(groups);
  groupsRef.current = groups;
  const triggerMetasRef = useRef(triggerMetas);
  triggerMetasRef.current = triggerMetas;
  const latestMembersRef = useRef<Record<string, string[]>>({});
  const clearConfirmTimerRef = useRef<number | null>(null);
  const section5Ref = useRef<HTMLDivElement | null>(null);
  const pendingScrollSection5Ref = useRef(false);

  const handleOpenIndepSection = () => {
    pendingScrollSection5Ref.current = true;
    if (drawerOpen) {
      window.requestAnimationFrame(() => {
        section5Ref.current?.scrollIntoView({ behavior: "smooth", block: "start" });
        pendingScrollSection5Ref.current = false;
      });
    } else {
      setDrawerOpen(true);
    }
  };

  useEffect(() => {
    if (drawerOpen && pendingScrollSection5Ref.current) {
      pendingScrollSection5Ref.current = false;
      const tid = window.setTimeout(() => {
        section5Ref.current?.scrollIntoView({ behavior: "smooth", block: "start" });
      }, 60);
      return () => window.clearTimeout(tid);
    }
  }, [drawerOpen]);

  useEffect(() => {
    if (savedDraftSelectedId && storeGroups.some((g) => g.id === savedDraftSelectedId)) {
      setSelectedId((prev) => (prev === savedDraftSelectedId ? prev : savedDraftSelectedId));
    }
  }, [savedDraftSelectedId, storeGroups]);

  useEffect(() => {
    return () => {
      if (clearConfirmTimerRef.current !== null) window.clearTimeout(clearConfirmTimerRef.current);
      if (replaceConfirmTimerRef.current !== null) {
        window.clearTimeout(replaceConfirmTimerRef.current);
      }
      if (promoteIndepTimerRef.current !== null) {
        window.clearTimeout(promoteIndepTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const mq = window.matchMedia("(min-width: 1280px)");
    const sync = () => setIsWideDesktop(mq.matches);
    sync();
    mq.addEventListener("change", sync);
    return () => mq.removeEventListener("change", sync);
  }, []);

  useEffect(() => {
    if (isWideDesktop || !drawerOpen) return;
    const onKeyDown = (ev: globalThis.KeyboardEvent) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        setDrawerOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [drawerOpen, isWideDesktop, setDrawerOpen]);

  // Sync store groups smoothly without wiping unsaved strategy drafts
  useEffect(() => {
    if (!initialized && storeGroups.length === 0) return;
    const validGroupIds = new Set(storeGroups.map((g) => g.id));
    for (const key of Object.keys(latestMembersRef.current)) {
      if (!validGroupIds.has(key)) {
        delete latestMembersRef.current[key];
      }
    }
    for (const sg of storeGroups) {
      const pendingIds = getPendingGroupMemberIds(sg.id);
      latestMembersRef.current[sg.id] = pendingIds ?? sg.member_node_ids;
    }
    setGroups((prev) => {
      const prevById = new Map(prev.map((g) => [g.id, g]));
      return storeGroups.map((sg) => {
        const pendingIds = getPendingGroupMemberIds(sg.id);
        const effectiveMembers = pendingIds ?? sg.member_node_ids;
        const local = prevById.get(sg.id) ?? multiGroupDraftCache.draftGroupsById[sg.id];
        if (local && dirtyGroupIdsRef.current[sg.id]) {
          return {
            ...local,
            name: sg.name,
            member_node_ids: effectiveMembers,
            fallback_member_node_ids: clipFallbackIdsToMembers(
              effectiveMembers,
              sg.fallback_member_node_ids
            ),
            active_node_id: sg.active_node_id,
          };
        }
        return pendingIds
          ? {
              ...sg,
              member_node_ids: effectiveMembers,
              fallback_member_node_ids: clipFallbackIdsToMembers(
                effectiveMembers,
                sg.fallback_member_node_ids
              ),
            }
          : sg;
      });
    });
    setSelectedId((prev) => {
      if (prev && storeGroups.some((g) => g.id === prev)) return prev;
      if (runtimeActiveGroupId && storeGroups.some((g) => g.id === runtimeActiveGroupId)) {
        return runtimeActiveGroupId;
      }
      return storeGroups[0]?.id ?? "";
    });
    setDirtyGroupIds((prev) => {
      const validIds = new Set(storeGroups.map((g) => g.id));
      let changed = false;
      const next: Record<string, boolean> = {};
      for (const [id, isDirty] of Object.entries(prev)) {
        if (isDirty && validIds.has(id)) {
          next[id] = true;
        } else if (isDirty) {
          changed = true;
        }
      }
      return changed ? next : prev;
    });
  }, [storeGroups, initialized, runtimeActiveGroupId]);

  useEffect(() => {
    if (selectedId && selectedId !== appStore.getState().sessionDrafts.multiGroup.selectedId) {
      appActions.patchSessionDraft("multiGroup", { selectedId });
    }
  }, [selectedId]);

  const hasDirtyDrafts = useMemo(
    () => Object.values(dirtyGroupIds).some(Boolean),
    [dirtyGroupIds]
  );

  useEffect(() => {
    const dirtyIds: Record<string, boolean> = {};
    const draftGroupsById: Record<string, MultiGroup> = {};
    const nextTriggerMetas: Record<string, TriggerMeta> = {};
    for (const g of groups) {
      if (dirtyGroupIds[g.id]) {
        dirtyIds[g.id] = true;
        draftGroupsById[g.id] = g;
        if (triggerMetas[g.id]) {
          nextTriggerMetas[g.id] = triggerMetas[g.id];
        }
      }
    }
    multiGroupDraftCache = {
      dirtyGroupIds: dirtyIds,
      draftGroupsById,
      triggerMetas: nextTriggerMetas,
    };
    if (hasDirtyDrafts !== appStore.getState().sessionDrafts.multiGroup.hasDirtyDrafts) {
      appActions.patchSessionDraft("multiGroup", { hasDirtyDrafts });
    }
  }, [groups, dirtyGroupIds, triggerMetas, hasDirtyDrafts]);

  const selectedGroup = useMemo(
    () => groups.find((g) => g.id === selectedId) ?? groups[0] ?? null,
    [groups, selectedId]
  );
  const selectedGroupId = selectedGroup?.id ?? null;
  const evaluating = Boolean(selectedGroup && evaluatingGroupId === selectedGroup.id);
  const anyEvaluating = evaluatingGroupId !== null;
  const evalReport: GroupEvaluationReport | null = selectedGroup
    ? (evalReports[selectedGroup.id] ?? null)
    : null;

  // Refresh pinned display ordering when switching groups or changing view/filters
  useEffect(() => {
    if (!selectedGroup) return;
    setPinnedOrder({
      groupId: selectedGroup.id,
      activeId: selectedGroup.active_node_id,
      memberIds: new Set(selectedGroup.member_node_ids),
    });
    setEditingName(false);
    setConfirmClearMembers(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedGroup?.id, viewMode]);

  useEffect(() => {
    setNodePage(1);
  }, [
    selectedGroupId,
    viewMode,
    searchQuery,
    selectedSubId,
    filterContinent,
    filterRegion,
    sortMode,
    filterGoogleClean,
    filterNoRegionMismatch,
    filterAiTier,
    filterPreaccel,
    minUpInput,
    minDownInput,
    maxLatencyInput,
  ]);

  // Debounced backend authoritative formula validation in Tauri runtime (only when advanced panel is open)
  const currentFormulaExpr = selectedGroup?.formula_expr ?? "";
  useEffect(() => {
    if (!inTauri || !selectedGroup || !advancedOpen) {
      setBackendFormulaValidation(null);
      return;
    }
    const expr = currentFormulaExpr.trim();
    if (!expr) {
      setBackendFormulaValidation({
        checkedExpr: currentFormulaExpr,
        ok: false,
        error: "公式不能为空",
      });
      return;
    }
    let cancelled = false;
    const timer = window.setTimeout(() => {
      void catcloudApi
        .validateFormulaExpr(expr)
        .then((ok) => {
          if (!cancelled) {
            setBackendFormulaValidation({
              checkedExpr: currentFormulaExpr,
              ok,
              error: ok ? null : "后端公式校验未通过",
            });
          }
        })
        .catch((err) => {
          if (!cancelled) {
            setBackendFormulaValidation({
              checkedExpr: currentFormulaExpr,
              ok: false,
              error: formatErrorMessage(err),
            });
          }
        });
    }, 280);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [currentFormulaExpr, inTauri, selectedGroup?.id, advancedOpen]);

  // Fast lookup maps for 430+ nodes (zero O(N^2) loops)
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

  const frontRefIndex = useMemo(
    () => buildFrontGroupReferenceIndex(nodes, groups),
    [nodes, groups]
  );

  const configuredLandingsByGroupId = frontRefIndex.configuredLandingsByGroupId;
  const enabledLandingsByGroupId = frontRefIndex.enabledLandingsByGroupId;

  const subNameById = useMemo(() => {
    const map = new Map<string, string>();
    for (const s of subscriptions) map.set(s.id, s.name);
    return map;
  }, [subscriptions]);

  const unavailableSubMap = useMemo(
    () => buildUnavailableSubMap(subscriptions, relativeNowMs),
    [subscriptions, relativeNowMs]
  );

  const providerTabs = useMemo(() => {
    const counts = new Map<string, number>();
    for (const n of nodes) {
      if (!n.enabled) continue;
      const sid = n.sub_id || "__unknown__";
      counts.set(sid, (counts.get(sid) ?? 0) + 1);
    }
    const items: Array<{ id: string; name: string; count: number }> = [];
    const seen = new Set<string>();
    for (const sub of subscriptions) {
      const cnt = counts.get(sub.id) ?? 0;
      if (cnt > 0) {
        items.push({ id: sub.id, name: sub.name, count: cnt });
        seen.add(sub.id);
      }
    }
    for (const [sid, cnt] of counts.entries()) {
      if (!seen.has(sid)) {
        items.push({
          id: sid,
          name: sid === "__unknown__" ? "其他来源" : sid,
          count: cnt,
        });
      }
    }
    return items;
  }, [nodes, subscriptions]);

  const enabledNodes = useMemo(() => nodes.filter((n) => n.enabled), [nodes]);

  const subScopedNodes = useMemo(() => {
    if (selectedSubId === "all") return enabledNodes;
    return enabledNodes.filter((n) => (n.sub_id || "__unknown__") === selectedSubId);
  }, [enabledNodes, selectedSubId]);

  const regionStats = useMemo(
    () => buildContinentRegionStats(subScopedNodes),
    [subScopedNodes]
  );

  useEffect(() => {
    if (!initialized || selectedSubId === "all") return;
    if (!providerTabs.some((sub) => sub.id === selectedSubId)) {
      setSelectedSubId("all");
    }
  }, [initialized, selectedSubId, providerTabs, setSelectedSubId]);

  useEffect(() => {
    if (filterContinent !== "all" && regionStats.continentCounts[filterContinent] === 0) {
      setFilterContinent("all");
    }
    if (
      filterRegion !== "all" &&
      !regionStats.allRegions.some((r) => r.code === filterRegion)
    ) {
      setFilterRegion("all");
    }
  }, [regionStats, filterContinent, filterRegion, setFilterContinent, setFilterRegion]);

  const effectiveSelectedMemberIds = useMemo(() => {
    if (!selectedGroup) return [] as string[];
    return selectedGroup.member_node_ids.filter((id) => nodeById.has(id));
  }, [selectedGroup, nodeById]);

  const memberIdSet = useMemo(
    () => new Set(effectiveSelectedMemberIds),
    [effectiveSelectedMemberIds]
  );

  const effectiveSelectedFallbackIds = useMemo(
    () =>
      clipFallbackIdsToMembers(
        effectiveSelectedMemberIds,
        selectedGroup?.fallback_member_node_ids
      ),
    [effectiveSelectedMemberIds, selectedGroup?.fallback_member_node_ids]
  );

  const fallbackIdSet = useMemo(
    () => new Set(effectiveSelectedFallbackIds),
    [effectiveSelectedFallbackIds]
  );

  const enabledGroupMemberIds = useMemo(() => {
    if (!selectedGroup) return [] as string[];
    const trimmedManualIds = selectedGroup.member_node_ids
      .map((id) => id.trim())
      .filter((id) => id.length > 0);

    // Manual mode strictly intersects configured `member_node_ids` with enabled nodes
    // and never applies a legacy/stale `dynamic_filter`.
    const isManual = selectedGroup.mode === "manual";
    const rawFilter = isManual ? null : selectedGroup.dynamic_filter;
    const filter: DynamicFilterSpec | null =
      rawFilter && typeof rawFilter === "object" ? (rawFilter as DynamicFilterSpec) : null;

    const matchesDynamicFilter = (node: ProxyNode): boolean => {
      if (!filter) return true;
      if (Array.isArray(filter.sub_ids) && filter.sub_ids.length > 0) {
        if (!filter.sub_ids.some((sid) => typeof sid === "string" && sid.trim() === node.sub_id)) {
          return false;
        }
      }
      if (Array.isArray(filter.region_codes) && filter.region_codes.length > 0) {
        const nodeRegion = resolveNodeRegionCode(node).toUpperCase();
        const rawRegion = node.region_code.trim().toUpperCase();
        if (
          !filter.region_codes.some((code) => {
            if (typeof code !== "string") return false;
            const c = code.trim().toUpperCase();
            return c === nodeRegion || c === rawRegion;
          })
        ) {
          return false;
        }
      }
      if (
        typeof filter.max_multiplier === "number" &&
        Number.isFinite(filter.max_multiplier) &&
        node.multiplier > filter.max_multiplier
      ) {
        return false;
      }
      if (Array.isArray(filter.protocols) && filter.protocols.length > 0) {
        const proto = node.protocol.trim().toLowerCase();
        if (
          !filter.protocols.some(
            (p) => typeof p === "string" && p.trim().toLowerCase() === proto
          )
        ) {
          return false;
        }
      }
      if (filter.require_443_native === true && !node.is_443_native) {
        return false;
      }
      if (filter.require_google_clean === true && probes[node.id]?.google_clean === false) {
        return false;
      }
      return true;
    };

    // Never fall back to full library when the user configured explicit members (even if all disabled).
    if (trimmedManualIds.length > 0) {
      const ids: string[] = [];
      const seen = new Set<string>();
      for (const id of trimmedManualIds) {
        if (seen.has(id)) continue;
        const node = nodeById.get(id);
        if (node && node.enabled && (isManual || matchesDynamicFilter(node))) {
          seen.add(id);
          ids.push(id);
        }
      }
      return ids;
    }

    if (isDynamicGroupMemberPool(selectedGroup)) {
      return enabledNodes.filter(matchesDynamicFilter).map((n) => n.id);
    }
    return [] as string[];
  }, [selectedGroup, nodeById, enabledNodes, probes]);

  const untestedGroupMemberIds = useMemo(
    () => enabledGroupMemberIds.filter((id) => !probes[id]),
    [enabledGroupMemberIds, probes]
  );

  const groupAvailabilitySummary = useMemo(() => {
    if (!selectedGroup) return { unavailableCount: 0, brokenChainCount: 0 };
    const memberIds =
      effectiveSelectedMemberIds.length > 0
        ? effectiveSelectedMemberIds
        : enabledGroupMemberIds;
    let unavailableCount = 0;
    let brokenChainCount = 0;
    const seen = new Set<string>();
    for (const rawId of memberIds) {
      const id = rawId.trim();
      if (!id || seen.has(id)) continue;
      seen.add(id);
      const node = nodeById.get(id);
      if (!node || !node.enabled) continue;
      if (
        resolveEffectiveNodeSubAvailability(
          node,
          unavailableSubMap,
          nodeById,
          groupById
        ) !== null
      ) {
        unavailableCount += 1;
      }
      if (isChainDialerBroken(node, nodeById, groupById)) brokenChainCount += 1;
    }
    return { unavailableCount, brokenChainCount };
  }, [
    selectedGroup,
    effectiveSelectedMemberIds,
    enabledGroupMemberIds,
    nodeById,
    groupById,
    unavailableSubMap,
  ]);

  const isProbingCurrentGroup = Boolean(
    selectedGroup && probeProgress.running && probingGroupId === selectedGroup.id
  );
  const isProbingAnyGroup = Boolean(probeProgress.running && probingGroupId !== null);

  useEffect(() => {
    setGroupProbeMenuOpen(false);
  }, [selectedGroupId, isProbeEngineBusy]);

  const metricCriteria = useMemo(
    () => ({
      googleClean: filterGoogleClean,
      noRegionMismatch: filterNoRegionMismatch,
      aiTier: filterAiTier,
      preaccelFilter: filterPreaccel,
      minUpMbps: parseOptionalPositiveNumber(minUpInput),
      minDownMbps: parseOptionalPositiveNumber(minDownInput),
      maxLatencyMs: parseOptionalPositiveNumber(maxLatencyInput),
    }),
    [
      filterGoogleClean,
      filterNoRegionMismatch,
      filterAiTier,
      filterPreaccel,
      minUpInput,
      minDownInput,
      maxLatencyInput,
    ]
  );

  const preaccelFilterContext = useMemo(
    () => ({
      enabled: configPreaccelEnabled,
      skip443Native: configSkip443Native,
      hasEnabledRelay: hasEnabledPreaccelRelay,
      enabledRelays: enabledPreaccelRelays,
    }),
    [
      configPreaccelEnabled,
      configSkip443Native,
      hasEnabledPreaccelRelay,
      enabledPreaccelRelays,
    ]
  );

  const moreFilterActiveCount =
    (selectedSubId !== "all" ? 1 : 0) +
    (filterContinent !== "all" || filterRegion !== "all" ? 1 : 0) +
    (sortMode !== "default" ? 1 : 0) +
    countActiveAdvancedMetricFilters(metricCriteria);

  const hasAnyActiveFilter =
    Boolean(searchQuery) ||
    selectedSubId !== "all" ||
    filterContinent !== "all" ||
    filterRegion !== "all" ||
    filterGoogleClean ||
    filterNoRegionMismatch ||
    filterAiTier !== "any" ||
    filterPreaccel !== "any" ||
    metricCriteria.minUpMbps !== null ||
    metricCriteria.minDownMbps !== null ||
    metricCriteria.maxLatencyMs !== null ||
    sortMode !== "default";

  const handleResetFilters = () => {
    setSearchQuery("");
    setSelectedSubId("all");
    setFilterContinent("all");
    setFilterRegion("all");
    setFilterGoogleClean(false);
    setFilterNoRegionMismatch(false);
    setFilterAiTier("any");
    setFilterPreaccel("any");
    setMinUpInput("");
    setMinDownInput("");
    setMaxLatencyInput("");
    setSortMode("default");
    setConfirmReplaceWithFiltered(false);
    setNodePage(1);
  };

  // Only bind live probe/member/active dependencies when needed
  const memberFilterSet = viewMode === "members" ? memberIdSet : null;
  const memberActiveId =
    viewMode === "members" ? (selectedGroup?.active_node_id ?? null) : null;
  const needsLiveProbes =
    viewMode === "members" ||
    sortMode !== "default" ||
    filterGoogleClean ||
    filterNoRegionMismatch ||
    filterAiTier !== "any" ||
    metricCriteria.minUpMbps !== null ||
    metricCriteria.minDownMbps !== null ||
    metricCriteria.maxLatencyMs !== null;
  const activeFilterProbes = needsLiveProbes ? probes : null;

  const filteredNodes = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const list = enabledNodes.filter((node) => {
      if (memberFilterSet && !memberFilterSet.has(node.id)) return false;
      if (selectedSubId !== "all" && (node.sub_id || "__unknown__") !== selectedSubId) return false;
      if (!nodeMatchesContinentAndRegion(node, filterContinent, filterRegion)) {
        return false;
      }
      if (
        !nodeMatchesMetricCriteria(
          node,
          activeFilterProbes?.[node.id],
          runtimeNodeHealthHints?.[node.id],
          metricCriteria,
          preaccelFilterContext
        )
      ) {
        return false;
      }
      if (q) {
        const subName = (subNameById.get(node.sub_id) ?? "").toLowerCase();
        const resolvedCode = resolveNodeRegionCode(node);
        const regionCn = getRegionLabel(resolvedCode).toLowerCase();
        const hay =
          `${node.name} ${node.region_code} ${resolvedCode} ${regionCn} ${node.protocol} ${subName}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const usePinned = pinnedOrder.groupId === selectedGroupId;
    const pinnedActive = usePinned ? pinnedOrder.activeId : null;
    const pinnedMembers = usePinned ? pinnedOrder.memberIds : null;

    const healthHints = runtimeNodeHealthHints;
    const getMetricRank = (
      nodeId: string,
      snap: ProbeSnapshot | undefined
    ): { tier: number; primary: number; secondary: number } => {
      const resolved = resolveNodeDisplayLatency(snap, healthHints?.[nodeId]);
      if (resolved.state === "untested" && !snap) {
        return { tier: 2, primary: 0, secondary: MISSING_LATENCY_PENALTY_MS };
      }
      if (resolved.state === "failed") {
        return { tier: 3, primary: 0, secondary: MISSING_LATENCY_PENALTY_MS };
      }
      const lat = resolved.latencyMs ?? MISSING_LATENCY_PENALTY_MS;
      const validUp = hasValidUpMbps(snap) ? snap!.up_mbps! : null;
      const validDown = hasValidDownMbps(snap) ? snap!.down_mbps! : null;
      if (sortMode === "up_desc") {
        if (validUp !== null) {
          return { tier: 0, primary: -validUp, secondary: lat };
        }
        return { tier: 1, primary: lat, secondary: 0 };
      }
      if (sortMode === "down_desc") {
        if (validDown !== null) {
          return { tier: 0, primary: -validDown, secondary: lat };
        }
        return { tier: 1, primary: lat, secondary: 0 };
      }
      if (resolved.latencyMs !== null) {
        return { tier: 0, primary: resolved.latencyMs, secondary: -(validUp ?? -1) };
      }
      return { tier: 1, primary: MISSING_LATENCY_PENALTY_MS, secondary: 0 };
    };

    const sorted = [...list];
    sorted.sort((a, b) => {
      if (sortMode !== "default") {
        const ra = getMetricRank(a.id, activeFilterProbes?.[a.id]);
        const rb = getMetricRank(b.id, activeFilterProbes?.[b.id]);
        if (ra.tier !== rb.tier) return ra.tier - rb.tier;
        if (ra.primary !== rb.primary) return ra.primary - rb.primary;
        if (ra.secondary !== rb.secondary) return ra.secondary - rb.secondary;
        return a.name.localeCompare(b.name);
      }
      if (viewMode === "members") {
        const aAct = memberActiveId === a.id ? 1 : 0;
        const bAct = memberActiveId === b.id ? 1 : 0;
        if (aAct !== bAct) return bAct - aAct;
        const aRes = resolveNodeDisplayLatency(
          activeFilterProbes?.[a.id],
          healthHints?.[a.id]
        );
        const bRes = resolveNodeDisplayLatency(
          activeFilterProbes?.[b.id],
          healthHints?.[b.id]
        );
        const aLat = aRes.ok && aRes.latencyMs !== null ? aRes.latencyMs : MISSING_LATENCY_PENALTY_MS;
        const bLat = bRes.ok && bRes.latencyMs !== null ? bRes.latencyMs : MISSING_LATENCY_PENALTY_MS;
        if (aLat !== bLat) return aLat - bLat;
        return a.name.localeCompare(b.name);
      }
      if (!pinnedMembers) return 0;
      const aWeight = a.id === pinnedActive ? 2 : pinnedMembers.has(a.id) ? 1 : 0;
      const bWeight = b.id === pinnedActive ? 2 : pinnedMembers.has(b.id) ? 1 : 0;
      if (aWeight !== bWeight) return bWeight - aWeight;
      return 0;
    });

    return sorted;
  }, [
    enabledNodes,
    viewMode,
    sortMode,
    metricCriteria,
    preaccelFilterContext,
    memberFilterSet,
    selectedSubId,
    filterContinent,
    filterRegion,
    searchQuery,
    subNameById,
    pinnedOrder,
    selectedGroupId,
    memberActiveId,
    activeFilterProbes,
    runtimeNodeHealthHints,
  ]);

  const selectedPersistedGroup = selectedGroup
    ? (storeGroups.find((g) => g.id === selectedGroup.id) ?? selectedGroup)
    : null;
  const isSelectedGroupChainOnly = Boolean(
    selectedGroup &&
      selectedPersistedGroup &&
      isPureChainRelayGroup(
        selectedPersistedGroup,
        storeGroups,
        nodes,
        isGroupMode ? runtimeActiveGroupId : null,
        frontRefIndex.configuredIds
      )
  );
  const canToggleFallbackOnSelectedGroup = Boolean(
    selectedGroup &&
      !isSelectedGroupChainOnly &&
      (selectedGroup.mode === "sticky_best" || selectedGroup.mode === "conditional_pool")
  );
  const fallbackSemanticsActive = canToggleFallbackOnSelectedGroup;
  const shouldSplitFallbackSection =
    viewMode === "members" && fallbackSemanticsActive && fallbackIdSet.size > 0;

  const primaryFilteredNodes = useMemo(
    () =>
      shouldSplitFallbackSection
        ? filteredNodes.filter((n) => !fallbackIdSet.has(n.id))
        : filteredNodes,
    [filteredNodes, shouldSplitFallbackSection, fallbackIdSet]
  );

  const fallbackFilteredNodes = useMemo(
    () =>
      shouldSplitFallbackSection
        ? filteredNodes.filter((n) => fallbackIdSet.has(n.id))
        : [],
    [filteredNodes, shouldSplitFallbackSection, fallbackIdSet]
  );

  const totalNodePages = Math.max(1, Math.ceil(primaryFilteredNodes.length / nodePageSize));
  const safeNodePage = Math.min(Math.max(1, nodePage), totalNodePages);

  useEffect(() => {
    if (nodePage > totalNodePages) {
      setNodePage(totalNodePages);
    }
  }, [nodePage, totalNodePages]);

  const pagedFilteredNodes = useMemo(
    () =>
      primaryFilteredNodes.slice(
        (safeNodePage - 1) * nodePageSize,
        safeNodePage * nodePageSize
      ),
    [primaryFilteredNodes, safeNodePage, nodePageSize]
  );

  const unjoinedInFilterIds = useMemo(() => {
    const ids: string[] = [];
    for (const n of filteredNodes) {
      if (!memberIdSet.has(n.id)) ids.push(n.id);
    }
    return ids;
  }, [filteredNodes, memberIdSet]);

  const measuredMemberNotice = useMemo(() => {
    if (!selectedGroup || selectedGroup.mode === "manual" || selectedGroup.hard_gates.length === 0) {
      return null;
    }
    let testedMemberCount = 0;
    let failedTestedCount = 0;
    for (const id of selectedGroup.member_node_ids) {
      const node = nodeById.get(id);
      const snap = probes[id];
      if (!node || !snap) continue;
      testedMemberCount += 1;
      const res = assessNodeAgainstGates(node, snap, selectedGroup.hard_gates);
      if (res.hasMeasuredFailure) failedTestedCount += 1;
    }
    if (testedMemberCount > 0 && failedTestedCount === testedMemberCount) {
      return "组内已测速的节点暂未满足右侧勾选的要求，建议测速其他节点或放宽右侧标准";
    }
    return null;
  }, [selectedGroup, nodeById, probes]);

  const currentTriggerMeta: TriggerMeta = selectedGroup
    ? (triggerMetas[selectedGroup.id] ?? getPrimaryTriggerMeta(selectedGroup))
    : { consecutiveFailures: 2, bypassCooldownOnDisconnect: true };

  const currentTriggerExpr = selectedGroup ? getPrimaryTriggerExpr(selectedGroup) : "";
  const uploadTriggerInfo = useMemo(
    () => parseUploadTriggerInfo(currentTriggerExpr),
    [currentTriggerExpr]
  );
  const isSelectedDirty = selectedGroup ? Boolean(dirtyGroupIds[selectedGroup.id]) : false;

  const activeRuleCount = useMemo(() => {
    if (!selectedGroup) return 0;
    if (selectedGroup.mode === "manual") {
      return selectedGroup.match_rules.length > 0 ? 1 : 0;
    }
    let count = selectedGroup.hard_gates.length;
    if (currentTriggerExpr.trim()) count += 1;
    if (selectedGroup.match_rules.length > 0) count += 1;
    return count;
  }, [selectedGroup, currentTriggerExpr]);

  const referencedFrontGroupIds = frontRefIndex.configuredIds;

  const pureChainRelayGroupIds = useMemo(() => {
    const activeId = isGroupMode ? runtimeActiveGroupId : null;
    const set = new Set<string>();
    for (const g of groups) {
      if (isPureChainRelayGroup(g, groups, nodes, activeId, referencedFrontGroupIds)) {
        set.add(g.id);
      }
    }
    return set;
  }, [groups, nodes, isGroupMode, runtimeActiveGroupId, referencedFrontGroupIds]);

  const otherGroups = useMemo(() => {
    const currentFallbackId = selectedGroup?.fallback_pool_id ?? null;
    return groups.filter((g) => {
      if (g.id === selectedGroup?.id) return false;
      if (!pureChainRelayGroupIds.has(g.id)) return true;
      return Boolean(currentFallbackId && g.id === currentFallbackId);
    });
  }, [groups, selectedGroup?.id, selectedGroup?.fallback_pool_id, pureChainRelayGroupIds]);

  const formulaSyntaxCheck = useMemo(() => {
    if (!selectedGroup) return { ok: true, error: null as string | null, source: "local" as const };
    if (
      inTauri &&
      backendFormulaValidation &&
      backendFormulaValidation.checkedExpr === selectedGroup.formula_expr
    ) {
      return {
        ok: backendFormulaValidation.ok,
        error: backendFormulaValidation.error,
        source: "backend" as const,
      };
    }
    const sampleOutcome = evaluateFormulaSafely(selectedGroup.formula_expr, {
      vars: {
        up_mbps: 12,
        down_mbps: 150,
        ping_ms: 80,
        latency_ms: 80,
        jitter_ms: 5,
        loss_pct: 0,
        multiplier: 1,
        keepalive_ok: 1,
        google_clean: 1,
        ip_clean: 1,
        unlocked: 1,
        is_443_native: 1,
        ok: 1,
      },
      probeUp: { antigravity: 12 },
      probeDown: { dl: 150 },
      probePing: { chatgpt: 80 },
      probeOk: { builtin_unlock_windsurf: true },
      unlockedSites: { chatgpt: true, google_ai: true, claude: true, windsurf: true },
    });
    return { ok: sampleOutcome.ok, error: sampleOutcome.error, source: "local" as const };
  }, [selectedGroup, inTauri, backendFormulaValidation]);

  const formattedDynamicFilter = selectedGroup
    ? formatDynamicFilter(selectedGroup.dynamic_filter)
    : "";

  const updateSelectedGroup = (updater: (group: MultiGroup) => MultiGroup) => {
    if (!selectedGroup) return;
    const targetId = selectedGroup.id;
    draftGenByIdRef.current[targetId] = (draftGenByIdRef.current[targetId] ?? 0) + 1;
    dirtyGroupIdsRef.current = { ...dirtyGroupIdsRef.current, [targetId]: true };
    setGroups((prev) => prev.map((g) => (g.id === targetId ? updater(g) : g)));
    setDirtyGroupIds((prev) => (prev[targetId] ? prev : { ...prev, [targetId]: true }));
  };

  const updateTriggerMeta = (patch: Partial<TriggerMeta>) => {
    if (!selectedGroup) return;
    const targetId = selectedGroup.id;
    const baseMeta = triggerMetasRef.current[targetId] ?? getPrimaryTriggerMeta(selectedGroup);
    const nextMeta: TriggerMeta = {
      consecutiveFailures: Math.max(
        1,
        Math.round(
          patch.consecutiveFailures !== undefined && Number.isFinite(patch.consecutiveFailures)
            ? patch.consecutiveFailures
            : baseMeta.consecutiveFailures
        )
      ),
      bypassCooldownOnDisconnect:
        patch.bypassCooldownOnDisconnect !== undefined
          ? Boolean(patch.bypassCooldownOnDisconnect)
          : baseMeta.bypassCooldownOnDisconnect,
    };
    triggerMetasRef.current = {
      ...triggerMetasRef.current,
      [targetId]: nextMeta,
    };
    setTriggerMetas((prev) => ({
      ...prev,
      [targetId]: nextMeta,
    }));
    updateSelectedGroup((g) => applyPrimaryTriggerMeta(g, nextMeta));
  };

  const selectedGroupRef = useRef(selectedGroup);
  selectedGroupRef.current = selectedGroup;
  const storeGroupsRef = useRef(storeGroups);
  storeGroupsRef.current = storeGroups;
  const nodesRef = useRef(nodes);
  nodesRef.current = nodes;
  const runtimeRouteModeRef = useRef(runtimeRouteMode);
  runtimeRouteModeRef.current = runtimeRouteMode;
  const runtimeActiveGroupIdRef = useRef(runtimeActiveGroupId);
  runtimeActiveGroupIdRef.current = runtimeActiveGroupId;
  const probingNodeIdSetRef = useRef(probingNodeIdSet);
  probingNodeIdSetRef.current = probingNodeIdSet;
  const isProbeEngineBusyRef = useRef(isProbeEngineBusy);
  isProbeEngineBusyRef.current = isProbeEngineBusy;
  const selectingNodeIdRef = useRef(selectingNodeId);
  selectingNodeIdRef.current = selectingNodeId;
  const referencedFrontGroupIdsRef = useRef(referencedFrontGroupIds);
  referencedFrontGroupIdsRef.current = referencedFrontGroupIds;

  const persistGroupMembers = useCallback(
    async (
      groupId: string,
      nextMemberIds: string[],
      toastText?: string,
      options?: { immediate?: boolean }
    ): Promise<boolean> => {
      const uniqueNext = Array.from(new Set(nextMemberIds));
      latestMembersRef.current[groupId] = uniqueNext;

      return scheduleGroupMembersUpdate(groupId, uniqueNext, {
        immediate: options?.immediate,
        onOptimisticSync: (gid, optimisticIds, optimisticFallbackIds) => {
          latestMembersRef.current[gid] = optimisticIds;
          setGroups((prev) =>
            prev.map((g) =>
              g.id === gid
                ? {
                    ...g,
                    member_node_ids: optimisticIds,
                    fallback_member_node_ids:
                      optimisticFallbackIds !== undefined
                        ? optimisticFallbackIds
                        : clipFallbackIdsToMembers(optimisticIds, g.fallback_member_node_ids),
                  }
                : g
            )
          );
        },
        onAuthoritativeSync: (saved, preserveOptimisticMembers) => {
          if (!preserveOptimisticMembers) {
            latestMembersRef.current[saved.id] = saved.member_node_ids;
          }
          setGroups((prev) =>
            prev.map((g) => {
              if (g.id !== saved.id) return g;
              const nextMembers = preserveOptimisticMembers
                ? (latestMembersRef.current[saved.id] ?? g.member_node_ids)
                : saved.member_node_ids;
              return {
                ...g,
                member_node_ids: nextMembers,
                fallback_member_node_ids: clipFallbackIdsToMembers(
                  nextMembers,
                  saved.fallback_member_node_ids
                ),
                active_node_id: saved.active_node_id,
              };
            })
          );
        },
        onRollbackSync: (gid, rollbackIds, rollbackFallbackIds) => {
          latestMembersRef.current[gid] = rollbackIds;
          setGroups((prev) =>
            prev.map((g) =>
              g.id === gid
                ? {
                    ...g,
                    member_node_ids: rollbackIds,
                    fallback_member_node_ids:
                      rollbackFallbackIds !== undefined
                        ? clipFallbackIdsToMembers(rollbackIds, rollbackFallbackIds)
                        : clipFallbackIdsToMembers(rollbackIds, g.fallback_member_node_ids),
                  }
                : g
            )
          );
        },
        onSuccess: () => {
          if (toastText) appActions.showToast(toastText, "ok");
        },
        onError: (err) => {
          appActions.showToast(`更新组成员失败：${formatErrorMessage(err)}`, "warn");
        },
      });
    },
    []
  );

  // Stable callbacks for React.memo GroupNodeCard
  const handleToggleNodeMembership = useCallback(
    (node: ProxyNode) => {
      const grp = selectedGroupRef.current;
      if (!grp) return;
      const currentIds =
        getPendingGroupMemberIds(grp.id) ?? latestMembersRef.current[grp.id] ?? grp.member_node_ids;
      const exists = currentIds.includes(node.id);
      if (exists && grp.active_node_id === node.id) {
        appActions.showToast("当前正在使用这个节点，请先切到其它节点再移出", "info");
        return;
      }
      const nextIds = exists
        ? currentIds.filter((id) => id !== node.id)
        : [...currentIds, node.id];
      void persistGroupMembers(grp.id, nextIds);
    },
    [persistGroupMembers]
  );

  const handleUseNode = useCallback(
    async (node: ProxyNode) => {
      const grp = selectedGroupRef.current;
      if (!grp || selectingNodeIdRef.current === node.id) return;
      setSelectingNodeId(node.id);
      try {
        const currentIds =
          getPendingGroupMemberIds(grp.id) ??
          latestMembersRef.current[grp.id] ??
          grp.member_node_ids;
        if (!currentIds.includes(node.id)) {
          const joined = await persistGroupMembers(
            grp.id,
            [...currentIds, node.id],
            undefined,
            { immediate: true }
          );
          if (!joined) return;
        } else {
          await flushPendingGroupMemberUpdates(grp.id);
        }
        const closeOld = grp.switch_mode === "force_close_old";
        const persistedGroup = storeGroupsRef.current.find((g) => g.id === grp.id);
        const isPrimaryActiveGroup =
          runtimeRouteModeRef.current === "group" &&
          Boolean(runtimeActiveGroupIdRef.current) &&
          grp.id === runtimeActiveGroupIdRef.current;
        const isSecondaryIndependent =
          Boolean(persistedGroup?.independent_routing) && !isPrimaryActiveGroup;
        const isChainOnlyRelayGroup = Boolean(
          persistedGroup &&
            isPureChainRelayGroup(
              persistedGroup,
              storeGroupsRef.current,
              nodesRef.current,
              runtimeRouteModeRef.current === "group"
                ? runtimeActiveGroupIdRef.current
                : null,
              referencedFrontGroupIdsRef.current
            )
        );
        const switched = await appActions.selectGroupNode(
          grp.id,
          node.id,
          closeOld,
          isSecondaryIndependent || isChainOnlyRelayGroup ? false : undefined
        );
        if (switched) {
          setGroups((prev) =>
            prev.map((g) => (g.id === grp.id ? { ...g, active_node_id: node.id } : g))
          );
        }
      } finally {
        setSelectingNodeId((cur) => (cur === node.id ? null : cur));
      }
    },
    [persistGroupMembers]
  );

  const handleToggleNodeFallback = useCallback(
    async (node: ProxyNode) => {
      const grp = selectedGroupRef.current;
      if (!grp || togglingFallbackRef.current || savingGroupRef.current) return;
      const targetGroupId = grp.id;
      togglingFallbackRef.current = node.id;
      setTogglingFallbackNodeId(node.id);
      const run = (async () => {
        try {
          // Flush any pending debounced membership edits first so newly added nodes are already
          // persisted before designating them as in-group fallback seats.
          await flushPendingGroupMemberUpdates(targetGroupId);
          const authoritative =
            appStore.getState().groups.find((g) => g.id === targetGroupId) ??
            (selectedGroupRef.current?.id === targetGroupId ? selectedGroupRef.current : null);
          if (!authoritative || !authoritative.member_node_ids.includes(node.id)) {
            return;
          }
          const currentFallbacks = clipFallbackIdsToMembers(
            authoritative.member_node_ids,
            authoritative.fallback_member_node_ids
          );
          const wasFallback = currentFallbacks.includes(node.id);
          const nextFallbackIds = wasFallback
            ? currentFallbacks.filter((id) => id !== node.id)
            : [...currentFallbacks, node.id];
          const saved = await catcloudApi.updateGroupFallbackMembers(
            targetGroupId,
            nextFallbackIds
          );
          appActions.upsertAuthoritativeGroup(saved);
          const pendingMembers = getPendingGroupMemberIds(saved.id);
          setGroups((prev) =>
            prev.map((g) => {
              if (g.id !== saved.id) return g;
              const effectiveMembers = pendingMembers ?? g.member_node_ids;
              return {
                ...g,
                fallback_member_node_ids: clipFallbackIdsToMembers(
                  effectiveMembers,
                  saved.fallback_member_node_ids
                ),
                active_node_id: saved.active_node_id,
              };
            })
          );
          const displayName = formatNodeDisplayName(node.name);
          const switchedAwayFromDemotedActive =
            !wasFallback &&
            authoritative.active_node_id === node.id &&
            saved.active_node_id !== authoritative.active_node_id;
          if (switchedAwayFromDemotedActive) {
            void appActions.refreshRuntime();
            appActions.showToast(
              formatI18nTemplate(dict.groups.fallbackDemotedSwitchedToast, { name: displayName }),
              "ok"
            );
          } else {
            appActions.showToast(
              formatI18nTemplate(
                wasFallback ? dict.groups.fallbackPromotedToast : dict.groups.fallbackDemotedToast,
                { name: displayName }
              ),
              "ok"
            );
          }
        } catch (err) {
          appActions.showToast(
            formatI18nTemplate(dict.groups.fallbackUpdateFailedToast, {
              error: formatErrorMessage(err),
            }),
            "warn"
          );
        } finally {
          togglingFallbackRef.current = null;
          setTogglingFallbackNodeId(null);
        }
      })();
      fallbackTogglePromiseRef.current = run;
      try {
        await run;
      } finally {
        if (fallbackTogglePromiseRef.current === run) {
          fallbackTogglePromiseRef.current = null;
        }
      }
    },
    [dict]
  );

  const handleProbeSingleNode = useCallback(async (node: ProxyNode) => {
    if (probingNodeIdSetRef.current.has(node.id) || isProbeEngineBusyRef.current) return;
    await appActions.runMultiGroupNodeProbe(node.id);
  }, []);

  const handleProbeCurrentGroup = (scope: "untested" | "all") => {
    setGroupProbeMenuOpen(false);
    if (!selectedGroup) return;
    if (isProbeEngineBusy) {
      appActions.showToast("当前已有测速或对比任务正在进行，请稍候完成后再试", "info");
      return;
    }
    const targetIds = scope === "untested" ? untestedGroupMemberIds : enabledGroupMemberIds;
    if (targetIds.length === 0) {
      appActions.showToast(
        scope === "untested" && enabledGroupMemberIds.length > 0
          ? dict.groups.probeGroupAllTestedHint
          : dict.groups.probeGroupNoMembersHint,
        "info"
      );
      return;
    }
    void appActions.runIsolatedProbesBg({
      nodeIds: targetIds,
      probeIds: [],
      maxTier: groupProbeTier,
      lockedOrderIds: enabledGroupMemberIds,
      sourceGroupId: selectedGroup.id,
    });
  };

  const handleAddFilteredToGroup = () => {
    if (!selectedGroup || unjoinedInFilterIds.length === 0) return;
    const currentIds =
      getPendingGroupMemberIds(selectedGroup.id) ??
      latestMembersRef.current[selectedGroup.id] ??
      selectedGroup.member_node_ids;
    const nextIds = [...currentIds, ...unjoinedInFilterIds];
    void persistGroupMembers(
      selectedGroup.id,
      nextIds,
      `已将 ${unjoinedInFilterIds.length} 个节点加入「${formatGroupDisplayName(selectedGroup.name)}」`
    );
  };

  const handleReplaceWithFiltered = () => {
    if (!selectedGroup || filteredNodes.length === 0) return;
    if (!confirmReplaceWithFiltered) {
      setConfirmReplaceWithFiltered(true);
      if (replaceConfirmTimerRef.current !== null) {
        window.clearTimeout(replaceConfirmTimerRef.current);
      }
      replaceConfirmTimerRef.current = window.setTimeout(() => {
        setConfirmReplaceWithFiltered(false);
        replaceConfirmTimerRef.current = null;
      }, 4000);
      return;
    }
    setConfirmReplaceWithFiltered(false);
    if (replaceConfirmTimerRef.current !== null) {
      window.clearTimeout(replaceConfirmTimerRef.current);
      replaceConfirmTimerRef.current = null;
    }
    const nextIdList = filteredNodes.map((n) => n.id);
    const nextIdSet = new Set(nextIdList);
    // Keep live active node in group if it's currently serving traffic to prevent unintended disconnects
    const protectedActiveId =
      selectedGroup.active_node_id &&
      selectedGroup.member_node_ids.includes(selectedGroup.active_node_id)
        ? selectedGroup.active_node_id
        : null;
    let keptActiveExtra = false;
    if (protectedActiveId && !nextIdSet.has(protectedActiveId) && nodeById.has(protectedActiveId)) {
      nextIdList.unshift(protectedActiveId);
      keptActiveExtra = true;
    }
    const suffix = keptActiveExtra ? "（已保留当前正在用节点防断流）" : "";
    void persistGroupMembers(
      selectedGroup.id,
      nextIdList,
      `已将「${formatGroupDisplayName(selectedGroup.name)}」更新为筛选出的 ${filteredNodes.length} 个节点${suffix}`
    );
  };

  const isRuntimeActiveGroup =
    isGroupMode && Boolean(selectedGroup) && runtimeActiveGroupId === selectedGroup?.id;

  const selectedGroupConfiguredLandings = selectedGroup
    ? (configuredLandingsByGroupId.get(selectedGroup.id) ?? [])
    : [];
  const selectedGroupEnabledLandings = selectedGroup
    ? (enabledLandingsByGroupId.get(selectedGroup.id) ?? [])
    : [];
  const isSelectedGroupSecondaryIndependent = Boolean(
    selectedGroup &&
      selectedPersistedGroup?.independent_routing &&
      !isRuntimeActiveGroup
  );
  const enabledPrimaryMemberCount = useMemo(() => {
    if (!selectedGroup) return 0;
    let count = 0;
    for (const id of enabledGroupMemberIds) {
      if (!fallbackIdSet.has(id)) count += 1;
    }
    return count;
  }, [selectedGroup, enabledGroupMemberIds, fallbackIdSet]);
  const selectedGroupInFallbackMode = Boolean(
    selectedGroup &&
      canToggleFallbackOnSelectedGroup &&
      enabledPrimaryMemberCount > 0 &&
      selectedGroup.active_node_id &&
      fallbackIdSet.has(selectedGroup.active_node_id)
  );

  const hasOwnActiveMember = Boolean(
    selectedGroup &&
      selectedGroup.active_node_id &&
      selectedGroup.member_node_ids.includes(selectedGroup.active_node_id)
  );
  const hasProtectedActiveMember = Boolean(
    selectedGroup &&
      (isRuntimeActiveGroup
        ? hasOwnActiveMember ||
          (Boolean(runtimeActiveNodeId) &&
            selectedGroup.member_node_ids.includes(runtimeActiveNodeId))
        : (isSelectedGroupSecondaryIndependent || isSelectedGroupChainOnly) &&
          hasOwnActiveMember)
  );

  const filterBarDict = useMemo(() => {
    if (isRuntimeActiveGroup || !hasProtectedActiveMember) {
      return dict;
    }
    const customConfirm = isSelectedGroupSecondaryIndependent
      ? "当前独立分流组包含正在使用的出口节点，清空后将影响本组独立分流（不会改动首页主路由），确定清空吗？"
      : isSelectedGroupChainOnly
        ? "当前链式前置池包含正在使用的前置节点，清空后将影响依赖它的链式落地节点（不会改动首页主路由），确定清空吗？"
        : dict.groups.clearActiveProtectedConfirm;
    return {
      ...dict,
      groups: {
        ...dict.groups,
        clearActiveProtectedConfirm: customConfirm,
      },
    };
  }, [
    dict,
    hasProtectedActiveMember,
    isRuntimeActiveGroup,
    isSelectedGroupChainOnly,
    isSelectedGroupSecondaryIndependent,
  ]);

  useEffect(() => {
    setConfirmClearMembers(false);
    setConfirmPromoteIndepGroupId(null);
    if (clearConfirmTimerRef.current !== null) {
      window.clearTimeout(clearConfirmTimerRef.current);
      clearConfirmTimerRef.current = null;
    }
    if (promoteIndepTimerRef.current !== null) {
      window.clearTimeout(promoteIndepTimerRef.current);
      promoteIndepTimerRef.current = null;
    }
  }, [selectedGroupId]);

  const handleCancelClearGroupMembers = () => {
    setConfirmClearMembers(false);
    if (clearConfirmTimerRef.current !== null) {
      window.clearTimeout(clearConfirmTimerRef.current);
      clearConfirmTimerRef.current = null;
    }
  };

  const handleConfirmClearGroupMembers = () => {
    if (!selectedGroup || selectedGroup.member_node_ids.length === 0) return;
    handleCancelClearGroupMembers();
    void persistGroupMembers(
      selectedGroup.id,
      [],
      `已清空「${formatGroupDisplayName(selectedGroup.name)}」中的节点`
    );
  };

  const handleClearGroupMembers = () => {
    if (!selectedGroup || selectedGroup.member_node_ids.length === 0) return;
    if (!confirmClearMembers) {
      setConfirmClearMembers(true);
      if (clearConfirmTimerRef.current !== null) {
        window.clearTimeout(clearConfirmTimerRef.current);
      }
      if (!hasProtectedActiveMember) {
        clearConfirmTimerRef.current = window.setTimeout(() => {
          setConfirmClearMembers(false);
          clearConfirmTimerRef.current = null;
        }, 3500);
      }
      return;
    }
    handleConfirmClearGroupMembers();
  };

  const handleSwitchNextBestInGroup = async () => {
    if (!selectedGroup || switchingNext) return;
    if (effectiveSelectedMemberIds.length === 0 && selectedGroup.mode !== "conditional_pool") {
      appActions.showToast("当前组里还没有节点，请先点卡片右上角「+ 加组」加入本组", "warn");
      return;
    }
    const targetGroupId = selectedGroup.id;
    const targetGroupName = selectedGroup.name;
    const targetGroupIndependent = Boolean(selectedGroup.independent_routing);
    const startRuntime = appStore.getState().runtime;
    const startRouteMode = startRuntime.route_mode;
    const startActiveGroupId = startRuntime.active_group_id;
    setSwitchingNext(true);
    try {
      await flushPendingGroupMemberUpdates(targetGroupId);
      const res = await catcloudApi.switchNextBestNode(targetGroupId);
      const liveState = appStore.getState();
      const persistedGroup = liveState.groups.find((g) => g.id === targetGroupId);
      const isPrimaryActiveTarget =
        liveState.runtime.route_mode === "group" &&
        liveState.runtime.active_group_id === targetGroupId;
      const isChainOnlySwitch = Boolean(
        persistedGroup &&
          isPureChainRelayGroup(
            persistedGroup,
            liveState.groups,
            nodesRef.current,
            liveState.runtime.route_mode === "group"
              ? liveState.runtime.active_group_id
              : null,
            referencedFrontGroupIdsRef.current
          )
      );
      const isSecondaryIndependentSwitch =
        Boolean(persistedGroup?.independent_routing || targetGroupIndependent) &&
        !isPrimaryActiveTarget;
      const keepPrimaryUnchanged = isChainOnlySwitch || isSecondaryIndependentSwitch;

      // Never overwrite the primary route with a whole-runtime readback when switching
      // a secondary independent group or a chain-only front pool.
      if (!keepPrimaryUnchanged) {
        const rt = await catcloudApi.getRuntimeInfo();
        const latestRt = appStore.getState().runtime;
        const primaryChangedConcurrently =
          latestRt.route_mode !== startRouteMode ||
          (latestRt.active_group_id !== startActiveGroupId &&
            latestRt.active_group_id !== targetGroupId);
        if (!primaryChangedConcurrently) {
          const nextSyncedRuntime = !isPrimaryActiveTarget
            ? rt
            : {
                ...rt,
                route_mode: "group" as const,
                active_group_id: rt.active_group_id || targetGroupId,
                active_group_name: rt.active_group_name || targetGroupName,
                active_node_id: rt.active_node_id || res.active_node_id,
                active_node_name: rt.active_node_name || res.active_node_name,
              };
          appActions.syncRuntime(
            nextSyncedRuntime,
            isPrimaryActiveTarget ? { forceInvalidateExitIp: true } : undefined
          );
        }
      }
      // Authoritative global patch: only update this group's active_node_id without leaking other groups' unsaved drafts.
      appActions.patchGroupActiveNode(targetGroupId, res.active_node_id);
      setGroups((prev) =>
        prev.map((g) =>
          g.id === targetGroupId ? { ...g, active_node_id: res.active_node_id } : g
        )
      );
      const formattedNextNodeName = formatNodeDisplayName(res.active_node_name);
      if (isSecondaryIndependentSwitch) {
        appActions.showToast(
          `已将独立分流组「${formatGroupDisplayName(targetGroupName)}」切至下一个最快节点：${formattedNextNodeName}（主路由保持不变）`,
          "ok"
        );
      } else if (isChainOnlySwitch) {
        appActions.showToast(
          `已将前置池「${formatGroupDisplayName(targetGroupName)}」切至下一个最快节点：${formattedNextNodeName}（主路由保持不变）`,
          "ok"
        );
      } else {
        appActions.showToast(`已切至下一个最快节点：${formattedNextNodeName}`, "ok");
      }
    } catch (err) {
      appActions.showToast(`切换失败：${formatErrorMessage(err)}`, "warn");
    } finally {
      setSwitchingNext(false);
    }
  };

  const handleGroupCreated = (saved: MultiGroup) => {
    latestMembersRef.current[saved.id] = saved.member_node_ids;
    appActions.upsertAuthoritativeGroup(saved);
    setGroups((prev) => [...prev, saved]);
    setSelectedId(saved.id);
    setViewMode("all");
  };

  const handleGroupDeleted = (group: MultiGroup) => {
    cancelPendingGroupMemberUpdates(group.id);
    delete latestMembersRef.current[group.id];
    delete draftGenByIdRef.current[group.id];
    appActions.deleteAuthoritativeGroup(group.id);
    setDirtyGroupIds((prev) => {
      if (!prev[group.id]) return prev;
      const nextDirty = { ...prev };
      delete nextDirty[group.id];
      dirtyGroupIdsRef.current = nextDirty;
      return nextDirty;
    });
    setTriggerMetas((prev) => {
      if (!prev[group.id]) return prev;
      const nextMetas = { ...prev };
      delete nextMetas[group.id];
      triggerMetasRef.current = nextMetas;
      return nextMetas;
    });
    const nextLocal = groups.filter((g) => g.id !== group.id);
    setGroups(nextLocal);
    if (selectedGroup?.id === group.id) {
      setSelectedId(nextLocal[0]?.id ?? "");
    }
    void appActions.refreshRuntime();
    void appActions.refreshDanglingRulesAudit();
  };

  const handleCommitRename = async () => {
    if (!selectedGroup) return;
    const trimmed = nameDraft.trim();
    setEditingName(false);
    // Compare strictly against persisted raw key (`selectedGroup.name`), never formatted display label.
    if (!trimmed || trimmed === selectedGroup.name) {
      return;
    }

    const targetId = selectedGroup.id;
    if (fallbackTogglePromiseRef.current) {
      await fallbackTogglePromiseRef.current;
    }
    await flushPendingGroupMemberUpdates(targetId);
    // Always derive rename payload from authoritative global baseline AFTER pending flushes so
    // unsaved strategy drafts are never persisted and concurrent fallback toggles are preserved.
    const persistedBase = appStore.getState().groups.find((g) => g.id === targetId);
    if (!persistedBase) return;
    const latestMembers =
      getPendingGroupMemberIds(targetId) ??
      latestMembersRef.current[targetId] ??
      persistedBase.member_node_ids;
    const renamePayload: MultiGroup = {
      ...persistedBase,
      member_node_ids: latestMembers,
      fallback_member_node_ids: clipFallbackIdsToMembers(
        latestMembers,
        persistedBase.fallback_member_node_ids
      ),
      name: trimmed,
    };

    try {
      const saved = await catcloudApi.upsertMultiGroup(renamePayload);
      const pendingMemberIds = getPendingGroupMemberIds(saved.id);
      if (!pendingMemberIds) {
        latestMembersRef.current[saved.id] = saved.member_node_ids;
      }
      // Merge ONLY `name` into local state so any strategy edits made while rename was in flight stay intact.
      setGroups((prev) =>
        prev.map((g) => (g.id === saved.id ? { ...g, name: saved.name } : g))
      );
      appActions.upsertAuthoritativeGroup(saved);
      appActions.showToast(`已重命名为：${formatGroupDisplayName(saved.name)}`, "ok");
    } catch (err) {
      appActions.showToast(`重命名失败：${formatErrorMessage(err)}`, "warn");
    }
  };

  const applySavedGroupReceipt = (
    saved: MultiGroup,
    submitGen: number
  ): { clearedDirty: boolean } => {
    const pendingMemberIds = getPendingGroupMemberIds(saved.id);
    if (!pendingMemberIds) {
      latestMembersRef.current[saved.id] = saved.member_node_ids;
    }
    const unchanged = (draftGenByIdRef.current[saved.id] ?? 0) === submitGen;
    if (unchanged) {
      dirtyGroupIdsRef.current = { ...dirtyGroupIdsRef.current, [saved.id]: false };
      setDirtyGroupIds((prev) => ({ ...prev, [saved.id]: false }));
      if (triggerMetasRef.current[saved.id]) {
        const nextMetas = { ...triggerMetasRef.current };
        delete nextMetas[saved.id];
        triggerMetasRef.current = nextMetas;
        setTriggerMetas(nextMetas);
      }
      setGroups((prev) =>
        prev.map((g) =>
          g.id === saved.id
            ? pendingMemberIds
              ? {
                  ...saved,
                  member_node_ids: pendingMemberIds,
                  fallback_member_node_ids: clipFallbackIdsToMembers(
                    pendingMemberIds,
                    saved.fallback_member_node_ids
                  ),
                }
              : saved
            : g
        )
      );
    } else {
      // Newer local edits arrived while save RPC was in flight: preserve draft fields & dirty flag,
      // updating only authoritative baseline metadata (`name`, `member_node_ids`, `fallback_member_node_ids`, `active_node_id`).
      setGroups((prev) =>
        prev.map((g) => {
          if (g.id !== saved.id) return g;
          const nextMembers =
            pendingMemberIds ?? latestMembersRef.current[saved.id] ?? saved.member_node_ids;
          return {
            ...g,
            name: saved.name,
            member_node_ids: nextMembers,
            fallback_member_node_ids: clipFallbackIdsToMembers(
              nextMembers,
              saved.fallback_member_node_ids
            ),
            active_node_id: saved.active_node_id,
          };
        })
      );
    }
    appActions.upsertAuthoritativeGroup(saved);
    return { clearedDirty: unchanged };
  };

  const handleSaveSelectedGroup = async () => {
    if (!selectedGroup || savingGroup) return;
    const targetId = selectedGroup.id;
    setSavingGroup(true);
    try {
      if (fallbackTogglePromiseRef.current) {
        await fallbackTogglePromiseRef.current;
      }
      await flushPendingGroupMemberUpdates(targetId);
      const draftToSave = groupsRef.current.find((g) => g.id === targetId) ?? selectedGroup;
      const submitGen = draftGenByIdRef.current[targetId] ?? 0;
      const metaToSave = triggerMetasRef.current[targetId] ?? getPrimaryTriggerMeta(draftToSave);
      const authoritativeGroup = appStore.getState().groups.find((g) => g.id === targetId);
      const latestMemberIds =
        getPendingGroupMemberIds(targetId) ??
        authoritativeGroup?.member_node_ids ??
        latestMembersRef.current[targetId] ??
        draftToSave.member_node_ids;
      const latestFallbackIds = clipFallbackIdsToMembers(
        latestMemberIds,
        authoritativeGroup?.fallback_member_node_ids ?? draftToSave.fallback_member_node_ids
      );
      const payload = normalizeGroupForBackend(
        {
          ...draftToSave,
          member_node_ids: latestMemberIds,
          fallback_member_node_ids: latestFallbackIds,
        },
        metaToSave
      );
      const saved = await catcloudApi.upsertMultiGroup(payload);
      const { clearedDirty } = applySavedGroupReceipt(saved, submitGen);
      appActions.showToast(
        clearedDirty
          ? `策略已保存并生效：${formatGroupDisplayName(saved.name)}`
          : `上一版策略已保存：「${formatGroupDisplayName(saved.name)}」有新改动待再次应用`,
        clearedDirty ? "ok" : "info"
      );
    } catch (err) {
      appActions.showToast(`保存策略失败：${formatErrorMessage(err)}`, "warn");
    } finally {
      setSavingGroup(false);
    }
  };

  const handleToggleGate = (expr: string) => {
    updateSelectedGroup((g) => {
      if (expr === GEMINI_GATE_EXPR) {
        const hasAnyGemini =
          g.hard_gates.includes(GEMINI_GATE_EXPR) ||
          g.hard_gates.includes(LEGACY_GEMINI_GATE_EXPR);
        const cleaned = g.hard_gates.filter(
          (item) => item !== GEMINI_GATE_EXPR && item !== LEGACY_GEMINI_GATE_EXPR
        );
        return {
          ...g,
          hard_gates: hasAnyGemini ? cleaned : [...cleaned, GEMINI_GATE_EXPR],
        };
      }
      const exists = g.hard_gates.includes(expr);
      return {
        ...g,
        hard_gates: exists
          ? g.hard_gates.filter((item) => item !== expr)
          : [...g.hard_gates, expr],
      };
    });
  };

  const handleAddCustomGate = (ev: FormEvent) => {
    ev.preventDefault();
    const expr = customGateInput.trim();
    if (!expr || !selectedGroup) return;
    if (!selectedGroup.hard_gates.includes(expr)) {
      updateSelectedGroup((g) => ({ ...g, hard_gates: [...g.hard_gates, expr] }));
    }
    setCustomGateInput("");
  };

  const setPrimaryTriggerExpr = (nextExpr: string) => {
    if (!selectedGroup) return;
    const targetId = selectedGroup.id;
    updateSelectedGroup((g) => {
      const meta = triggerMetasRef.current[targetId] ?? getPrimaryTriggerMeta(g);
      return applyPrimaryTriggerExpr(g, nextExpr, meta);
    });
  };

  const handleToggleUploadTrigger = () => {
    if (!selectedGroup) return;
    const toggled = toggleUploadTriggerExpr(currentTriggerExpr);
    if (!toggled.changed) return;
    setPrimaryTriggerExpr(toggled.nextExpr);
  };

  const handleUploadThresholdChange = (raw: string) => {
    const num = Number(raw);
    if (!Number.isFinite(num) || num < 0) return;
    if (uploadTriggerInfo.isSimple || !currentTriggerExpr.trim()) {
      setPrimaryTriggerExpr(`${uploadTriggerInfo.prefix} < ${num}`);
    } else {
      const replaced = currentTriggerExpr.replace(
        /(up_mbps|probe_up\(\s*["'][^"']+["']\s*\))\s*<\s*\d+(?:\.\d+)?/,
        `$1 < ${num}`
      );
      setPrimaryTriggerExpr(replaced);
    }
  };

  const handleAddMatchRule = (ev: FormEvent) => {
    ev.preventDefault();
    if (!selectedGroup) return;
    const raw = newRuleInput.trim();
    if (!raw) return;

    const { rules, invalidTokens } = parseUserMatchRules(raw);
    if (rules.length === 0) {
      appActions.showToast(INVALID_MATCH_RULE_MSG, "warn");
      return;
    }

    const existing = new Set(selectedGroup.match_rules);
    const toAdd = rules.filter((r) => !existing.has(r));
    if (toAdd.length > 0) {
      updateSelectedGroup((g) => ({
        ...g,
        match_rules: [...g.match_rules, ...toAdd],
      }));
    }

    if (invalidTokens.length > 0) {
      appActions.showToast(
        `已忽略无效条目（${invalidTokens.join("、")}），${INVALID_MATCH_RULE_MSG}`,
        "warn"
      );
      setNewRuleInput(invalidTokens.join("; "));
      return;
    }

    setNewRuleInput("");
  };

  const handleInsertFormulaToken = (snippet: string) => {
    if (!selectedGroup) return;
    updateSelectedGroup((g) => {
      const base = g.formula_expr.trim();
      return {
        ...g,
        formula_expr: base ? `${base} + ${snippet}` : snippet,
      };
    });
  };

  const handleEvaluateBackend = async () => {
    if (!selectedGroup || evaluating || anyEvaluating || savingGroup) return;
    const targetId = selectedGroup.id;
    if (fallbackTogglePromiseRef.current) {
      await fallbackTogglePromiseRef.current;
    }
    await flushPendingGroupMemberUpdates(targetId);
    if (dirtyGroupIdsRef.current[targetId]) {
      setSavingGroup(true);
      try {
        const draftToSave = groupsRef.current.find((g) => g.id === targetId) ?? selectedGroup;
        const submitGen = draftGenByIdRef.current[targetId] ?? 0;
        const metaToSave = triggerMetasRef.current[targetId] ?? getPrimaryTriggerMeta(draftToSave);
        const authoritativeGroup = appStore.getState().groups.find((g) => g.id === targetId);
        const latestMemberIds =
          getPendingGroupMemberIds(targetId) ??
          authoritativeGroup?.member_node_ids ??
          latestMembersRef.current[targetId] ??
          draftToSave.member_node_ids;
        const latestFallbackIds = clipFallbackIdsToMembers(
          latestMemberIds,
          authoritativeGroup?.fallback_member_node_ids ?? draftToSave.fallback_member_node_ids
        );
        const payload = normalizeGroupForBackend(
          {
            ...draftToSave,
            member_node_ids: latestMemberIds,
            fallback_member_node_ids: latestFallbackIds,
          },
          metaToSave
        );
        const saved = await catcloudApi.upsertMultiGroup(payload);
        applySavedGroupReceipt(saved, submitGen);
      } catch (err) {
        appActions.showToast(`保存策略失败：${formatErrorMessage(err)}`, "warn");
        return;
      } finally {
        setSavingGroup(false);
      }
    }
    await appActions.runEvaluateMultiGroup(targetId);
  };

  const handleToggleNodePreAccelOverride = useCallback(
    async (node: ProxyNode) => {
      if (togglingPreAccelRef.current) return;
      const cycle = getNextPreAccelOverrideCycle(
        node,
        configSkip443Native,
        enabledPreaccelRelays
      );
      if (!cycle) return;
      togglingPreAccelRef.current = node.id;
      setTogglingPreAccelNodeId(node.id);
      try {
        await appActions.setNodesPreAccelOverride(
          [node.id],
          cycle.nextMode,
          `${formatNodeDisplayName(node.name)}：${cycle.toastLabel}`
        );
      } finally {
        togglingPreAccelRef.current = null;
        setTogglingPreAccelNodeId(null);
      }
    },
    [configSkip443Native, enabledPreaccelRelays]
  );

  const activeNodeInSelectedGroup = selectedGroup?.active_node_id
    ? (nodeById.get(selectedGroup.active_node_id) ?? null)
    : null;

  const customHardGates = useMemo(() => {
    if (!selectedGroup) return [];
    const presetSet = new Set([
      ...HARD_GATE_PRESETS.map((p) => p.expr),
      LEGACY_GEMINI_GATE_EXPR,
    ]);
    return selectedGroup.hard_gates.filter((expr) => !presetSet.has(expr));
  }, [selectedGroup]);

  const evalUntestedCount = useMemo(() => {
    if (!evalReport) return 0;
    const candidateIds = new Set<string>();
    for (const c of evalReport.gate_passed) candidateIds.add(c.node_id);
    for (const c of evalReport.gate_rejected) candidateIds.add(c.node_id);
    if (candidateIds.size === 0 && selectedGroup) {
      for (const id of selectedGroup.member_node_ids) candidateIds.add(id);
    }
    let untested = 0;
    for (const id of candidateIds) {
      if (!probes[id]) untested += 1;
    }
    return untested;
  }, [evalReport, selectedGroup, probes]);

  const selectedGroupDisplayName = selectedGroup
    ? formatGroupDisplayName(selectedGroup.name)
    : "";

  return (
    <div className="flex min-h-[calc(100vh-4.25rem)] flex-col gap-3.5 lg:flex-row lg:items-stretch">
      {/* COLUMN 1: LEFT SIDEBAR — Create Group & Existing Groups List */}
      <GroupSidebarList
        groups={groups}
        selectedGroupId={selectedGroup?.id ?? null}
        isGroupMode={isGroupMode}
        runtimeActiveGroupId={runtimeActiveGroupId}
        runtimeActiveNodeName={runtimeActiveNodeName}
        nodeById={nodeById}
        dirtyGroupIds={dirtyGroupIds}
        dict={dict}
        onSelectGroup={setSelectedId}
        onGroupCreated={handleGroupCreated}
        onGroupDeleted={handleGroupDeleted}
      />

      {/* COLUMN 2: CENTER MAIN STAGE — Node Grid & Instant Actions */}
      {selectedGroup ? (
        <section className="flex min-w-0 flex-1 flex-col gap-3">
          {/* Compact Top Header Bar */}
          <div className="cc-card cc-glass rounded-2xl px-4 py-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-3">
                  {editingName ? (
                    <form
                      onSubmit={(ev) => {
                        ev.preventDefault();
                        void handleCommitRename();
                      }}
                      className="flex min-w-0 max-w-full items-center gap-1.5"
                    >
                      <input
                        type="text"
                        autoFocus
                        value={nameDraft}
                        title={
                          nameDraft.trim()
                            ? `预览：${formatGroupDisplayName(nameDraft.trim())}`
                            : undefined
                        }
                        onChange={(e) => setNameDraft(e.target.value)}
                        onBlur={() => void handleCommitRename()}
                        onKeyDown={(e) => {
                          if (e.key === "Escape") {
                            setEditingName(false);
                          }
                        }}
                        className="min-w-0 w-full max-w-[260px] rounded-lg border border-[var(--accent)] bg-[var(--bg-elevated)] px-2.5 py-1 text-sm font-semibold text-[var(--text)] outline-none"
                      />
                    </form>
                  ) : (
                    <div className="inline-flex min-w-0 max-w-full items-center gap-2">
                      <h1
                        title={selectedGroup.name}
                        className="truncate text-base font-semibold tracking-tight text-[var(--text)]"
                      >
                        {selectedGroupDisplayName}
                      </h1>
                      <button
                        type="button"
                        onClick={() => {
                          // Initialize rename input with raw persisted `selectedGroup.name` (never display-formatted label).
                          setNameDraft(selectedGroup.name);
                          setEditingName(true);
                        }}
                        title="点击修改多选组名称"
                        aria-label="修改多选组名称"
                        className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-lg text-[var(--muted)] transition-colors hover:bg-[var(--bg-elevated)] hover:text-[var(--accent)]"
                      >
                        <Pencil className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  )}

                  {isRuntimeActiveGroup ? (
                    <span className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border border-[var(--green)]/40 bg-[var(--green-soft)] px-2.5 py-0.5 text-[11px] font-semibold text-[var(--green)]">
                      <span className="h-1.5 w-1.5 rounded-full bg-[var(--green)]" />
                      {dict.groups.mainFallbackActive}
                    </span>
                  ) : isSelectedGroupChainOnly ? (
                    <span
                      data-testid="multigroup-header-chain-only-badge"
                      title={
                        selectedGroupEnabledLandings.length > 0
                          ? `此组已配置为 ${selectedGroupConfiguredLandings.length} 个链式落地的前置接力（当前启用 ${selectedGroupEnabledLandings.length} 个：${selectedGroupConfiguredLandings.map((n) => formatNodeDisplayName(n.name)).join("、")}），仅作链式前置接力，不可设为主路由；点击下方节点可原地切换前置`
                          : `此组已配置为 ${selectedGroupConfiguredLandings.length} 个停用落地的前置接力（${selectedGroupConfiguredLandings.map((n) => formatNodeDisplayName(n.name)).join("、")}），仅作链式前置接力，不可设为主路由`
                      }
                      className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border border-[var(--accent)]/40 bg-[var(--accent-soft)] px-2.5 py-0.5 text-[11px] font-semibold text-[var(--accent)]"
                    >
                      <Link2 className="h-3 w-3 shrink-0" />
                      <span>
                        {selectedGroupEnabledLandings.length > 0
                          ? `仅作链式前置 · ${selectedGroupEnabledLandings.length} 落地`
                          : `仅作链式前置 · ${selectedGroupConfiguredLandings.length} 停用落地`}
                      </span>
                    </span>
                  ) : selectedGroup.independent_routing ? (
                    <div className="inline-flex shrink-0 flex-wrap items-center gap-1.5">
                      <span
                        data-testid="multigroup-header-indep-role-badge"
                        title={
                          !isGroupMode
                            ? selectedGroup.match_rules.length > 0
                              ? dict.groups.indepSingleModeActiveBanner
                              : "独立分流已开启（单节点模式下照常生效；自定义独立入口/专属监听端口可保持为空，也可在右侧第 5 节按需添加规则）"
                            : selectedGroup.match_rules.length > 0
                              ? "该组已开启独立分流，命中其规则的流量会自动走此组，无需设为全机主兜底组"
                              : "该组已开启独立分流（当前无内置匹配规则；自定义独立入口/专属监听端口可保持为空，也可在右侧第 5 节按需添加规则）"
                        }
                        className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                          selectedGroup.match_rules.length > 0
                            ? "border-[var(--amber)]/45 bg-[var(--amber-soft)] text-[var(--amber)]"
                            : "border-dashed border-[var(--amber)]/45 bg-[var(--amber-soft)]/45 text-[var(--amber)]"
                        }`}
                      >
                        <span className="h-1.5 w-1.5 rounded-full bg-[var(--amber)]" />
                        <span>
                          {selectedGroup.match_rules.length > 0
                            ? "独立分流中"
                            : "独立 · 无内置规则"}
                        </span>
                      </span>
                      {confirmPromoteIndepGroupId === selectedGroup.id ? (
                        <span
                          data-testid="multigroup-promote-indep-confirm"
                          className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border border-[var(--amber)]/55 bg-[var(--amber-soft)] px-2.5 py-0.5 text-[10.5px] font-medium text-[var(--amber)]"
                        >
                          <span>确定将全机默认流量也切到此独立分流组？</span>
                          <button
                            type="button"
                            onClick={() => {
                              setConfirmPromoteIndepGroupId(null);
                              if (promoteIndepTimerRef.current !== null) {
                                window.clearTimeout(promoteIndepTimerRef.current);
                                promoteIndepTimerRef.current = null;
                              }
                              void appActions.setActiveGroup(selectedGroup.id);
                            }}
                            className="rounded-full bg-[var(--amber)] px-2 py-0.2 text-[10px] font-semibold text-[var(--accent-ink)] hover:opacity-90"
                          >
                            确认设为兜底
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              setConfirmPromoteIndepGroupId(null);
                              if (promoteIndepTimerRef.current !== null) {
                                window.clearTimeout(promoteIndepTimerRef.current);
                                promoteIndepTimerRef.current = null;
                              }
                            }}
                            className="rounded-full border border-[var(--line-strong)] bg-[var(--card)] px-1.5 py-0.2 text-[10px] text-[var(--text-secondary)] hover:text-[var(--text)]"
                          >
                            取消
                          </button>
                        </span>
                      ) : (
                        <button
                          type="button"
                          data-testid="multigroup-promote-indep-btn"
                          title="该组已开启独立分流无需设为主组；若确需将全机默认兜底流量也走此组，可点击此弱入口二次确认"
                          onClick={() => {
                            setConfirmPromoteIndepGroupId(selectedGroup.id);
                            if (promoteIndepTimerRef.current !== null) {
                              window.clearTimeout(promoteIndepTimerRef.current);
                            }
                            promoteIndepTimerRef.current = window.setTimeout(() => {
                              setConfirmPromoteIndepGroupId(null);
                              promoteIndepTimerRef.current = null;
                            }, 6000);
                          }}
                          className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-full border border-[var(--line)] bg-[var(--bg-elevated)] px-2 py-0.5 text-[10.5px] font-medium text-[var(--muted)] transition-colors hover:border-[var(--amber)]/55 hover:text-[var(--text-secondary)]"
                        >
                          <span>设为主兜底</span>
                        </button>
                      )}
                    </div>
                  ) : (
                    <button
                      type="button"
                      onClick={() => void appActions.setActiveGroup(selectedGroup.id)}
                      className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-full bg-[var(--accent)] px-3 py-1 text-[11px] font-semibold text-[var(--accent-ink)] shadow-xs transition-opacity hover:opacity-90"
                    >
                      <Play className="h-2.5 w-2.5 fill-current" />
                      <span>使用此组</span>
                    </button>
                  )}

                  {selectedGroupConfiguredLandings.length > 0 && !isSelectedGroupChainOnly && (
                    <span
                      data-testid="multigroup-header-chain-relay-badge"
                      title={
                        selectedGroupEnabledLandings.length > 0
                          ? `同时作为链式前置池，已配置 ${selectedGroupConfiguredLandings.length} 个落地（当前启用 ${selectedGroupEnabledLandings.length} 个）：${selectedGroupConfiguredLandings.map((n) => formatNodeDisplayName(n.name)).join("、")}`
                          : `同时作为链式前置池，已配置 ${selectedGroupConfiguredLandings.length} 个停用落地：${selectedGroupConfiguredLandings.map((n) => formatNodeDisplayName(n.name)).join("、")}`
                      }
                      className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-full border border-[var(--accent)]/40 bg-[var(--accent-soft)] px-2.5 py-0.5 text-[11px] font-semibold text-[var(--accent)]"
                    >
                      <Link2 className="h-3 w-3 shrink-0" />
                      <span>
                        {selectedGroupEnabledLandings.length > 0
                          ? `前置池 · ${selectedGroupEnabledLandings.length} 落地`
                          : `前置池 · ${selectedGroupConfiguredLandings.length} 停用落地`}
                      </span>
                    </span>
                  )}

                  {selectedGroupInFallbackMode && (
                    <span
                      data-testid="multigroup-header-fallback-active-badge"
                      title={dict.groups.fallbackActiveTip}
                      className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border border-[var(--amber)]/55 bg-[var(--amber-soft)] px-2.5 py-0.5 text-[11px] font-semibold text-[var(--amber)]"
                    >
                      <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--amber)]" />
                      <span>{dict.groups.fallbackActiveBadge}</span>
                    </span>
                  )}

                  {selectedGroup.mode === "manual" && (
                    <button
                      type="button"
                      data-testid="group-manual-mode-badge"
                      onClick={() => setDrawerOpen(true)}
                      title={dict.groups.manualModeNoticeDesc}
                      className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-full border border-[var(--accent)]/45 bg-[var(--accent-soft)] px-2.5 py-0.5 text-[11px] font-semibold text-[var(--accent)] transition-colors hover:border-[var(--accent)]"
                    >
                      <Lock className="h-3 w-3 shrink-0" />
                      <span>{getGroupModeMeta("manual", dict).shortLabel}</span>
                    </button>
                  )}

                  {selectedGroup.mode !== "manual" &&
                    detectFormulaPreset(selectedGroup.formula_expr) === "cheap_first" && (
                      <button
                        type="button"
                        data-testid="group-cheap-first-badge"
                        onClick={() => setDrawerOpen(true)}
                        title="已开启按倍率省流优先：低倍率节点优先，故障借高倍率兜底，便宜恢复后后台无感切回"
                        className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-full border border-[var(--green)]/50 bg-[var(--green-soft)] px-2.5 py-0.5 text-[11px] font-semibold text-[var(--green)] transition-colors hover:border-[var(--green)]"
                      >
                        <Coins className="h-3 w-3 shrink-0" />
                        <span>省流优先</span>
                      </button>
                    )}

                  {/* Persistent Independent Routing Status Capsule */}
                  <button
                    type="button"
                    data-testid="multigroup-header-indep-capsule"
                    onClick={handleOpenIndepSection}
                    title={
                      selectedGroup.independent_routing && !isGroupMode
                        ? `${dict.groups.indepSingleModeActiveBanner}。点击展开右侧策略抽屉查看规则`
                        : "点击展开右侧策略抽屉并定位到「5. 分流规则（独立分流）」"
                    }
                    className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-0.5 text-[11px] font-semibold transition-colors ${
                      selectedGroup.independent_routing
                        ? selectedGroup.match_rules.length > 0
                          ? "border-[var(--amber)]/55 bg-[var(--amber-soft)] text-[var(--amber)] hover:border-[var(--amber)]"
                          : "border-dashed border-[var(--amber)]/55 bg-[var(--amber-soft)]/50 text-[var(--amber)] hover:border-[var(--amber)]"
                        : "border-[var(--line)] bg-[var(--bg-elevated)] font-medium text-[var(--muted)] hover:border-[var(--amber)]/45 hover:text-[var(--text-secondary)]"
                    }`}
                  >
                    <span
                      className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                        selectedGroup.independent_routing
                          ? "bg-[var(--amber)]"
                          : "bg-[var(--muted)]/55"
                      }`}
                    />
                    <span>
                      {selectedGroup.independent_routing
                        ? selectedGroup.match_rules.length > 0
                          ? formatI18nTemplate(dict.groups.indepCapsuleActive, {
                              count: selectedGroup.match_rules.length,
                            })
                          : dict.groups.indepCapsulePending
                        : dict.groups.indepCapsuleOff}
                    </span>
                  </button>

                  <button
                    type="button"
                    onClick={() => appActions.setNav("overview")}
                    className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-full border border-[var(--line)] bg-[var(--bg-elevated)] px-2.5 py-0.5 text-[11px] font-medium text-[var(--text-secondary)] transition-colors hover:border-[var(--accent)] hover:text-[var(--accent)]"
                  >
                    <ArrowLeft className="h-3 w-3 shrink-0" />
                    <span>返回总览</span>
                  </button>
                </div>

                <p className="mt-1 truncate text-xs text-[var(--muted)]">
                  {effectiveSelectedMemberIds.length > 0 ? (
                    <>
                      {fallbackSemanticsActive && effectiveSelectedFallbackIds.length > 0 ? (
                        <span>
                          {formatI18nTemplate(dict.groups.headerMembersWithFallback, {
                            total: effectiveSelectedMemberIds.length,
                            fallback: effectiveSelectedFallbackIds.length,
                          })}
                        </span>
                      ) : (
                        <>
                          已加入{" "}
                          <span className="cc-mono font-semibold text-[var(--text)]">
                            {effectiveSelectedMemberIds.length}
                          </span>{" "}
                          个节点
                        </>
                      )}
                      <span className="mx-1.5 opacity-50">·</span>
                      {isRuntimeActiveGroup ? "正在用：" : "组内选定："}
                      <span
                        title={activeNodeInSelectedGroup?.name}
                        className={`font-medium ${
                          isRuntimeActiveGroup ? "text-[var(--green)]" : "text-[var(--text-secondary)]"
                        }`}
                      >
                        {activeNodeInSelectedGroup
                          ? formatNodeDisplayName(activeNodeInSelectedGroup.name)
                          : "尚未选定"}
                      </span>
                    </>
                  ) : (
                    <span>{dict.groups.emptyMembersGuide}</span>
                  )}
                </p>
              </div>

              <div className="flex shrink-0 flex-wrap items-center gap-2">
                {isProbingCurrentGroup || isProbingAnyGroup ? (
                  <div className="inline-flex shrink-0 items-center gap-1.5 rounded-xl border border-[var(--accent)]/50 bg-[var(--accent-soft)] px-2.5 py-1.5 text-xs">
                    <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-[var(--accent)]" />
                    <span className="cc-mono cc-tabular whitespace-nowrap font-semibold text-[var(--accent)]">
                      {formatI18nTemplate(dict.groups.probingGroupProgress, {
                        done: probeProgress.completed,
                        total: probeProgress.total,
                      })}
                    </span>
                    <button
                      type="button"
                      data-testid="multigroup-probe-pause-btn"
                      disabled={probeIsPausing}
                      onClick={() => void appActions.pauseIsolatedProbesBg()}
                      className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-[var(--line-strong)] bg-[var(--card)] px-2 py-0.5 text-[11px] font-medium text-[var(--text-secondary)] transition-colors hover:border-[var(--red)]/55 hover:text-[var(--red)] disabled:opacity-55"
                    >
                      <Square className="h-2.5 w-2.5 fill-current" />
                      <span>
                        {probeIsPausing ? dict.groups.pausingProbeBtn : dict.groups.pauseProbeBtn}
                      </span>
                    </button>
                  </div>
                ) : (
                  <div ref={groupProbeMenuRef} className="relative">
                    <button
                      type="button"
                      data-testid="multigroup-probe-group-btn"
                      disabled={enabledGroupMemberIds.length === 0 || isProbeEngineBusy}
                      aria-expanded={groupProbeMenuOpen}
                      aria-haspopup="menu"
                      title={
                        enabledGroupMemberIds.length === 0
                          ? dict.groups.probeGroupNoMembersHint
                          : benchmarkRunning
                            ? "国内提速对比测速正在后台进行，完成后可测本组"
                            : isProbeEngineBusy
                              ? "测速任务进行中，请等待当前测速完成"
                              : dict.groups.probeGroupTitle
                      }
                      onClick={() => setGroupProbeMenuOpen((v) => !v)}
                      className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-xl border px-3 py-2 text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-55 ${
                        groupProbeMenuOpen
                          ? "border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]"
                          : "border-[var(--line-strong)] bg-[var(--bg-elevated)] text-[var(--text)] hover:border-[var(--accent)] hover:text-[var(--accent)]"
                      }`}
                    >
                      <Activity className="h-3.5 w-3.5 shrink-0 text-[var(--accent)]" />
                      <span>{dict.groups.probeGroupBtn}</span>
                      {enabledGroupMemberIds.length > 0 && (
                        <span className="cc-mono rounded-full bg-[var(--card)] px-1.5 py-0.2 text-[10px] font-semibold text-[var(--text-secondary)]">
                          {enabledGroupMemberIds.length}
                        </span>
                      )}
                      <ChevronDown
                        className={`h-3 w-3 shrink-0 transition-transform ${
                          groupProbeMenuOpen ? "rotate-180" : ""
                        }`}
                      />
                    </button>

                    {groupProbeMenuOpen && (
                      <div
                        data-testid="multigroup-probe-menu"
                        role="menu"
                        className="absolute right-0 top-full z-40 mt-1.5 w-64 rounded-2xl border border-[var(--line-strong)] bg-[var(--surface)] p-2.5 text-xs shadow-lg"
                      >
                        <div className="mb-2">
                          <div className="mb-1 text-[10.5px] font-medium text-[var(--muted)]">
                            {dict.groups.probeTierLabel}
                          </div>
                          <div className="grid grid-cols-1 gap-1">
                            {(
                              [
                                { id: "latency", label: dict.groups.probeTierLatency },
                                { id: "unlock", label: dict.groups.probeTierUnlock },
                                { id: "full", label: dict.groups.probeTierFull },
                              ] as const
                            ).map((opt) => {
                              const selected = groupProbeTier === opt.id;
                              return (
                                <button
                                  key={opt.id}
                                  type="button"
                                  onClick={() => setGroupProbeTier(opt.id)}
                                  className={`flex items-center justify-between rounded-lg border px-2.5 py-1.5 text-left text-[11px] font-medium transition-colors ${
                                    selected
                                      ? "border-[var(--accent)]/60 bg-[var(--accent-soft)] text-[var(--accent)]"
                                      : "border-[var(--line)] bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:border-[var(--line-strong)] hover:text-[var(--text)]"
                                  }`}
                                >
                                  <span>{opt.label}</span>
                                  {selected && (
                                    <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--accent)]" />
                                  )}
                                </button>
                              );
                            })}
                          </div>
                        </div>

                        <div className="space-y-1.5 border-t border-[var(--line)] pt-2">
                          <button
                            type="button"
                            data-testid="multigroup-probe-untested-btn"
                            disabled={isProbeEngineBusy || untestedGroupMemberIds.length === 0}
                            onClick={() => handleProbeCurrentGroup("untested")}
                            title={
                              untestedGroupMemberIds.length === 0
                                ? dict.groups.probeGroupAllTestedHint
                                : undefined
                            }
                            className="flex w-full items-center justify-between gap-2 rounded-xl border border-[var(--line)] bg-[var(--bg-elevated)] px-2.5 py-2 text-left text-[11.5px] font-medium text-[var(--text)] transition-colors hover:border-[var(--accent)] hover:text-[var(--accent)] disabled:cursor-not-allowed disabled:opacity-50"
                          >
                            <span>
                              {formatI18nTemplate(dict.groups.probeGroupUntestedBtn, {
                                count: untestedGroupMemberIds.length,
                              })}
                            </span>
                          </button>

                          <button
                            type="button"
                            data-testid="multigroup-probe-all-btn"
                            disabled={isProbeEngineBusy || enabledGroupMemberIds.length === 0}
                            onClick={() => handleProbeCurrentGroup("all")}
                            className="flex w-full items-center justify-between gap-2 rounded-xl bg-[var(--accent)] px-2.5 py-2 text-left text-[11.5px] font-semibold text-[var(--accent-ink)] transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-50"
                          >
                            <span>
                              {formatI18nTemplate(dict.groups.probeGroupAllBtn, {
                                count: enabledGroupMemberIds.length,
                              })}
                            </span>
                            <Activity className="h-3.5 w-3.5 shrink-0" />
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                )}

                <button
                  type="button"
                  disabled={switchingNext}
                  onClick={() => void handleSwitchNextBestInGroup()}
                  className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-xl bg-[var(--accent)] px-3.5 py-2 text-xs font-semibold text-[var(--accent-ink)] shadow-xs transition-opacity hover:opacity-90 disabled:opacity-60"
                >
                  {switchingNext ? (
                    <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin" />
                  ) : (
                    <Zap className="h-3.5 w-3.5 shrink-0" />
                  )}
                  <span>{switchingNext ? "切换中..." : "换下一个最快"}</span>
                </button>

                <button
                  type="button"
                  onClick={() => setDrawerOpen((v) => !v)}
                  className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-xl border px-3 py-2 text-xs font-medium transition-colors ${
                    drawerOpen
                      ? "border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]"
                      : "border-[var(--line-strong)] bg-[var(--bg-elevated)] text-[var(--text)] hover:border-[var(--accent)] hover:text-[var(--accent)]"
                  }`}
                >
                  <Settings2 className="h-3.5 w-3.5 shrink-0" />
                  <span>{drawerOpen ? "收起策略与标准" : "策略与标准"}</span>
                  {activeRuleCount > 0 && (
                    <span className="cc-mono rounded-full bg-[var(--card)] px-1.5 py-0.2 text-[10px] font-semibold text-[var(--accent)]">
                      {activeRuleCount}
                    </span>
                  )}
                  {isSelectedDirty && (
                    <span
                      className="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--amber)]"
                      title="有未应用的策略改动"
                    />
                  )}
                </button>
              </div>
            </div>

            {!isGroupMode && selectedGroup.independent_routing && (
              <div
                data-testid="multigroup-single-indep-active-banner"
                className="mt-2.5 flex items-center gap-2 rounded-xl border border-[var(--amber)]/40 bg-[var(--amber-soft)]/55 px-3 py-1.5 text-[11px] font-medium text-[var(--amber)]"
              >
                <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--amber)]" />
                <span>{dict.groups.indepSingleModeActiveBanner}</span>
              </div>
            )}

            {measuredMemberNotice && (
              <div className="mt-2.5 flex items-center gap-2 rounded-xl border border-[var(--amber)]/35 bg-[var(--amber-soft)] px-3 py-1.5 text-[11px] text-[var(--amber)]">
                <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                <span>{measuredMemberNotice}</span>
              </div>
            )}

            {(groupAvailabilitySummary.unavailableCount > 0 ||
              groupAvailabilitySummary.brokenChainCount > 0) && (
              <div
                data-testid="multigroup-availability-notice"
                className={`mt-2 flex flex-wrap items-center justify-between gap-2 rounded-xl border px-3 py-1.5 text-[11px] ${
                  groupAvailabilitySummary.brokenChainCount > 0
                    ? "border-[var(--red)]/35 bg-[var(--red-soft)]/65 text-[var(--red)]"
                    : "border-[var(--amber)]/35 bg-[var(--amber-soft)]/70 text-[var(--amber)]"
                }`}
              >
                <div className="flex min-w-0 flex-1 flex-wrap items-center gap-x-2.5 gap-y-1">
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                  {groupAvailabilitySummary.unavailableCount > 0 && (
                    <span className="min-w-0 break-words">
                      {formatI18nTemplate(dict.groups.unavailableMembersNotice, {
                        count: groupAvailabilitySummary.unavailableCount,
                      })}
                    </span>
                  )}
                  {groupAvailabilitySummary.brokenChainCount > 0 && (
                    <span className="min-w-0 break-words font-medium">
                      {formatI18nTemplate(dict.groups.brokenChainMembersNotice, {
                        count: groupAvailabilitySummary.brokenChainCount,
                      })}
                    </span>
                  )}
                </div>
                {groupAvailabilitySummary.brokenChainCount > 0 && (
                  <button
                    type="button"
                    data-testid="multigroup-reselect-chain-btn"
                    onClick={() => appActions.openNodesWorkspace("nodes")}
                    className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-[var(--red)]/40 bg-[var(--card)]/90 px-2 py-0.5 text-[10.5px] font-semibold text-[var(--red)] transition-colors hover:bg-[var(--red)] hover:text-[var(--accent-ink)]"
                  >
                    <Link2 className="h-3 w-3 shrink-0" />
                    <span>{dict.groups.reselectChainBtn}</span>
                  </button>
                )}
              </div>
            )}
          </div>

          {/* Clean Compact Filter Bar with Collapsible More Filters Drawer */}
          <GroupFilterBar
            searchQuery={searchQuery}
            setSearchQuery={setSearchQuery}
            viewMode={viewMode}
            setViewMode={setViewMode}
            effectiveMemberCount={effectiveSelectedMemberIds.length}
            filterGoogleClean={filterGoogleClean}
            setFilterGoogleClean={setFilterGoogleClean}
            filterNoRegionMismatch={filterNoRegionMismatch}
            setFilterNoRegionMismatch={setFilterNoRegionMismatch}
            filterAiTier={filterAiTier}
            setFilterAiTier={setFilterAiTier}
            filterPreaccel={filterPreaccel}
            setFilterPreaccel={setFilterPreaccel}
            minUpInput={minUpInput}
            setMinUpInput={setMinUpInput}
            minDownInput={minDownInput}
            setMinDownInput={setMinDownInput}
            maxLatencyInput={maxLatencyInput}
            setMaxLatencyInput={setMaxLatencyInput}
            moreFiltersOpen={moreFiltersOpen}
            setMoreFiltersOpen={setMoreFiltersOpen}
            moreFilterActiveCount={moreFilterActiveCount}
            hasAnyActiveFilter={hasAnyActiveFilter}
            onResetFilters={handleResetFilters}
            selectedSubId={selectedSubId}
            setSelectedSubId={setSelectedSubId}
            enabledNodesCount={enabledNodes.length}
            providerTabs={providerTabs}
            regionStats={regionStats}
            filterContinent={filterContinent}
            filterRegion={filterRegion}
            onContinentChange={(c) => {
              setFilterContinent(c);
              setNodePage(1);
            }}
            onRegionChange={(r) => {
              setFilterRegion(r);
              setNodePage(1);
            }}
            sortMode={sortMode}
            setSortMode={setSortMode}
            unjoinedInFilterCount={unjoinedInFilterIds.length}
            onAddFilteredToGroup={handleAddFilteredToGroup}
            confirmReplaceWithFiltered={confirmReplaceWithFiltered}
            onReplaceWithFiltered={handleReplaceWithFiltered}
            confirmClearMembers={confirmClearMembers}
            hasProtectedActiveMember={hasProtectedActiveMember}
            onClearGroupMembers={handleClearGroupMembers}
            onCancelClearGroupMembers={handleCancelClearGroupMembers}
            onConfirmClearGroupMembers={handleConfirmClearGroupMembers}
            filteredCount={filteredNodes.length}
            safeNodePage={safeNodePage}
            totalNodePages={totalNodePages}
            dict={filterBarDict}
          />

          {/* Responsive Node Card Grid Container */}
          <div className="cc-card cc-glass flex flex-1 flex-col rounded-2xl p-3">
            {primaryFilteredNodes.length > 0 && totalNodePages > 1 && (
              <PaginationBar
                currentPage={safeNodePage}
                totalPages={totalNodePages}
                totalItems={primaryFilteredNodes.length}
                pageSize={nodePageSize}
                pageSizeOptions={NODE_PAGE_SIZE_OPTIONS}
                onPageChange={setNodePage}
                onPageSizeChange={(s) => {
                  setNodePageSize(s);
                  setNodePage(1);
                }}
                compact
                className="mb-2.5 border-b border-[var(--line)]/60 pb-2"
              />
            )}

            {(() => {
              const gridColsClass =
                drawerOpen && isWideDesktop
                  ? "2xl:grid-cols-2"
                  : "sm:grid-cols-2 min-[1400px]:grid-cols-3 2xl:grid-cols-4";

              const renderGroupNodeCard = (node: ProxyNode) => {
                const isActive = selectedGroup.active_node_id === node.id;
                const subAvailability =
                  resolveEffectiveNodeSubAvailability(
                    node,
                    unavailableSubMap,
                    nodeById,
                    groupById
                  ) ?? "healthy";
                const chainDialerBroken = isChainDialerBroken(node, nodeById, groupById);
                let chainTargetLabel: string | null = null;
                let chainTargetTooltip: string | null = null;
                let chainBrokenBadgeText: string | null = null;
                const nodeDisplayName = formatNodeDisplayName(node.name);
                if (node.chain_dialer) {
                  if (chainDialerBroken) {
                    chainTargetLabel = "未解析";
                    chainTargetTooltip = dict.groups.cardChainBrokenTooltip;
                  } else if (node.chain_dialer.kind === "node") {
                    const frontNode = nodeById.get(node.chain_dialer.node_id);
                    if (frontNode) {
                      const frontDisplay = formatNodeDisplayName(frontNode.name);
                      chainTargetLabel = frontDisplay;
                      chainTargetTooltip = `链式路径：前置节点「${frontDisplay}」→ 落地「${nodeDisplayName}」`;
                    }
                  } else {
                    const frontGroup = groupById.get(node.chain_dialer.group_id);
                    if (frontGroup) {
                      const grpDisplayName = formatGroupDisplayName(frontGroup.name);
                      const activeFront = frontGroup.active_node_id
                        ? nodeById.get(frontGroup.active_node_id)
                        : null;
                      chainTargetLabel = grpDisplayName;
                      chainTargetTooltip = `链式路径：前置池「${grpDisplayName}」${activeFront ? `（当前：${formatNodeDisplayName(activeFront.name)}）` : ""} → 落地「${nodeDisplayName}」`;
                    }
                  }
                } else {
                  const legacyRes = resolveLegacyDialerTarget(node, nodes, groups);
                  if (legacyRes) {
                    const legacyInfo = describeLegacyDialerStatus(legacyRes, {
                      isBrokenOverride: chainDialerBroken,
                    });
                    if (chainDialerBroken) {
                      chainTargetLabel = "未解析";
                      chainTargetTooltip = `${legacyInfo.detailText} 请前往「节点与测速」重选或清除前置。`;
                      chainBrokenBadgeText = legacyInfo.cardBrokenBadge;
                    } else if (legacyRes.status === "resolved_node") {
                      const frontNode = nodeById.get(legacyRes.nodeId);
                      const frontDisplay = formatNodeDisplayName(
                        frontNode?.name ?? legacyRes.rawName
                      );
                      chainTargetLabel = frontDisplay;
                      chainTargetTooltip = `配置级链式路径（dialer-proxy: ${legacyRes.rawName}）：前置节点「${frontDisplay}」→ 落地「${nodeDisplayName}」`;
                    } else if (legacyRes.status === "resolved_group") {
                      const frontGroup = groupById.get(legacyRes.groupId);
                      const grpDisplayName = frontGroup
                        ? formatGroupDisplayName(frontGroup.name)
                        : formatGroupDisplayName(legacyRes.rawName);
                      const activeFront = frontGroup?.active_node_id
                        ? nodeById.get(frontGroup.active_node_id)
                        : null;
                      chainTargetLabel = grpDisplayName;
                      chainTargetTooltip = `配置级链式路径（dialer-proxy: ${legacyRes.rawName}）：前置池「${grpDisplayName}」${activeFront ? `（当前：${formatNodeDisplayName(activeFront.name)}）` : ""} → 落地「${nodeDisplayName}」`;
                    }
                  }
                }
                const isMember = memberIdSet.has(node.id);
                return (
                  <GroupNodeCard
                    key={node.id}
                    node={node}
                    snap={probes[node.id]}
                    healthHint={runtimeNodeHealthHints?.[node.id]}
                    subName={subNameById.get(node.sub_id) ?? "订阅节点"}
                    hardGates={selectedGroup.mode === "manual" ? [] : selectedGroup.hard_gates}
                    isActive={isActive}
                    isLiveActive={isActive && isRuntimeActiveGroup}
                    isChainOnlyGroup={isSelectedGroupChainOnly}
                    isIndependentGroup={isSelectedGroupSecondaryIndependent}
                    preaccelEnabled={configPreaccelEnabled}
                    skip443Native={configSkip443Native}
                    hasEnabledRelay={hasEnabledPreaccelRelay}
                    enabledRelays={enabledPreaccelRelays}
                    isTogglingPreAccel={togglingPreAccelNodeId === node.id}
                    chainTargetLabel={chainTargetLabel}
                    chainTargetTooltip={chainTargetTooltip}
                    chainBrokenBadgeText={chainBrokenBadgeText}
                    subAvailability={subAvailability}
                    chainDialerBroken={chainDialerBroken}
                    isMember={isMember}
                    isFallbackMember={
                      isMember && fallbackSemanticsActive && fallbackIdSet.has(node.id)
                    }
                    canToggleFallback={canToggleFallbackOnSelectedGroup}
                    isTogglingFallback={togglingFallbackNodeId === node.id || savingGroup}
                    isProbing={
                      probingNodeIdSet.has(node.id) || probeActiveNodeIdSet.has(node.id)
                    }
                    isSelecting={selectingNodeId === node.id}
                    isProbeEngineBusy={isProbeEngineBusy}
                    benchmarkRunning={benchmarkRunning}
                    nowMs={relativeNowMs}
                    lang={uiLang}
                    dict={dict}
                    onToggleMembership={handleToggleNodeMembership}
                    onToggleFallback={handleToggleNodeFallback}
                    onProbeSingleNode={handleProbeSingleNode}
                    onUseNode={handleUseNode}
                    onTogglePreAccelOverride={handleToggleNodePreAccelOverride}
                  />
                );
              };

              const hasAnyCards =
                pagedFilteredNodes.length > 0 || fallbackFilteredNodes.length > 0;

              return hasAnyCards ? (
                <>
                  {pagedFilteredNodes.length > 0 && (
                    <div className={`grid grid-cols-1 gap-2.5 ${gridColsClass}`}>
                      {pagedFilteredNodes.map(renderGroupNodeCard)}
                    </div>
                  )}

                  {fallbackFilteredNodes.length > 0 && (
                    <div
                      data-testid="multigroup-fallback-section"
                      className={
                        pagedFilteredNodes.length > 0
                          ? "mt-3.5 border-t border-dashed border-[var(--line-strong)]/70 pt-3"
                          : ""
                      }
                    >
                      <button
                        type="button"
                        data-testid="multigroup-fallback-section-toggle"
                        aria-expanded={fallbackSectionOpen}
                        onClick={() => setFallbackSectionOpen((v) => !v)}
                        className="mb-2 flex w-full items-center justify-between gap-2 rounded-xl px-1.5 py-1 text-left transition-colors hover:bg-[var(--bg-elevated)]/70"
                      >
                        <span className="inline-flex min-w-0 items-center gap-2 text-xs">
                          <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--amber)]" />
                          <span className="font-semibold text-[var(--text-secondary)]">
                            {formatI18nTemplate(dict.groups.fallbackSectionTitle, {
                              count: fallbackFilteredNodes.length,
                            })}
                          </span>
                          <span className="truncate text-[11px] text-[var(--muted)]">
                            · {dict.groups.fallbackSectionHint}
                          </span>
                        </span>
                        <ChevronDown
                          className={`h-3.5 w-3.5 shrink-0 text-[var(--muted)] transition-transform ${
                            fallbackSectionOpen ? "rotate-180" : ""
                          }`}
                        />
                      </button>
                      {fallbackSectionOpen && (
                        <div className={`grid grid-cols-1 gap-2.5 ${gridColsClass}`}>
                          {fallbackFilteredNodes.map(renderGroupNodeCard)}
                        </div>
                      )}
                    </div>
                  )}
                </>
              ) : (
                <div className="flex flex-1 flex-col items-center justify-center px-6 py-12 text-center">
                  <p className="text-xs font-medium text-[var(--text-secondary)]">
                    {enabledNodes.length === 0
                      ? "节点库里还没有节点，请先去「节点与测速 → 订阅与导入」导入订阅"
                      : viewMode === "members" && effectiveSelectedMemberIds.length === 0
                        ? dict.groups.emptyMembersFilterGuide
                        : "没有找到符合当前筛选条件的节点"}
                  </p>
                  {enabledNodes.length === 0 && (
                    <button
                      type="button"
                      onClick={() => appActions.openNodesWorkspace("subs")}
                      className="mt-3 rounded-xl bg-[var(--accent)] px-3.5 py-1.5 text-xs font-semibold text-[var(--accent-ink)] hover:opacity-90"
                    >
                      去导入订阅
                    </button>
                  )}
                  {viewMode === "members" &&
                    effectiveSelectedMemberIds.length === 0 &&
                    enabledNodes.length > 0 && (
                      <button
                        type="button"
                        onClick={() => setViewMode("all")}
                        className="mt-3 rounded-xl bg-[var(--accent)] px-3.5 py-1.5 text-xs font-semibold text-[var(--accent-ink)] hover:opacity-90"
                      >
                        切到「全部节点」挑选加入
                      </button>
                    )}
                  {hasAnyActiveFilter && (
                    <button
                      type="button"
                      onClick={handleResetFilters}
                      className="mt-3 rounded-xl border border-[var(--line)] bg-[var(--bg-elevated)] px-3.5 py-1.5 text-xs font-medium text-[var(--text-secondary)] hover:border-[var(--accent)] hover:text-[var(--accent)]"
                    >
                      {dict.groups.resetFiltersBtn}
                    </button>
                  )}
                </div>
              );
            })()}

            {primaryFilteredNodes.length > 0 && (
              <PaginationBar
                currentPage={safeNodePage}
                totalPages={totalNodePages}
                totalItems={primaryFilteredNodes.length}
                pageSize={nodePageSize}
                pageSizeOptions={NODE_PAGE_SIZE_OPTIONS}
                onPageChange={setNodePage}
                onPageSizeChange={(s) => {
                  setNodePageSize(s);
                  setNodePage(1);
                }}
                className="mt-3 border-t border-[var(--line)]/60 pt-2.5"
              />
            )}
          </div>
        </section>
      ) : (
        <section className="cc-card cc-glass flex flex-1 items-center justify-center rounded-2xl p-10 text-center text-xs text-[var(--muted)]">
          暂无多选组，请点击左侧「+ 新建多选组」创建首个分组。
        </section>
      )}

      {/* COLUMN 3: RIGHT COLLAPSIBLE STRATEGY DRAWER */}
      {selectedGroup && !drawerOpen && (
        <aside className="hidden xl:flex xl:shrink-0 xl:flex-col">
          <button
            type="button"
            onClick={() => setDrawerOpen(true)}
            title="点击展开右侧策略与标准设置"
            className="cc-card cc-glass flex w-[44px] flex-1 flex-col items-center justify-start gap-3 rounded-2xl py-4 text-[var(--text-secondary)] transition-colors hover:border-[var(--accent)] hover:text-[var(--accent)]"
          >
            <span className="flex flex-col items-center gap-3 xl:sticky xl:top-4">
              <Settings2 className="h-4 w-4 text-[var(--accent)]" />
              <span
                className="text-xs font-medium tracking-widest"
                style={{ writingMode: "vertical-rl" }}
              >
                点击展开策略与标准
              </span>
              {activeRuleCount > 0 && (
                <span className="cc-mono flex h-5 w-5 items-center justify-center rounded-full bg-[var(--accent-soft)] text-[10px] font-semibold text-[var(--accent)]">
                  {activeRuleCount}
                </span>
              )}
            </span>
          </button>
        </aside>
      )}

      {selectedGroup && drawerOpen && (
        <GroupConfigDrawer
          selectedGroup={selectedGroup}
          selectedGroupDisplayName={selectedGroupDisplayName}
          otherGroups={otherGroups}
          pureChainRelayGroupIds={pureChainRelayGroupIds}
          isWideDesktop={isWideDesktop}
          advancedOpen={advancedOpen}
          setAdvancedOpen={setAdvancedOpen}
          setDrawerOpen={setDrawerOpen}
          section5Ref={section5Ref}
          dict={dict}
          formattedDynamicFilter={formattedDynamicFilter}
          customHardGates={customHardGates}
          uploadTriggerInfo={uploadTriggerInfo}
          currentTriggerMeta={currentTriggerMeta}
          currentTriggerExpr={currentTriggerExpr}
          newRuleInput={newRuleInput}
          setNewRuleInput={setNewRuleInput}
          customGateInput={customGateInput}
          setCustomGateInput={setCustomGateInput}
          formulaSyntaxCheck={formulaSyntaxCheck}
          evaluating={evaluating}
          anyEvaluating={anyEvaluating}
          evalReport={evalReport}
          evalUntestedCount={evalUntestedCount}
          savingGroup={savingGroup}
          isSelectedDirty={isSelectedDirty}
          updateSelectedGroup={updateSelectedGroup}
          updateTriggerMeta={updateTriggerMeta}
          setPrimaryTriggerExpr={setPrimaryTriggerExpr}
          onToggleGate={handleToggleGate}
          onAddCustomGate={handleAddCustomGate}
          onToggleUploadTrigger={handleToggleUploadTrigger}
          onUploadThresholdChange={handleUploadThresholdChange}
          onAddMatchRule={handleAddMatchRule}
          onInsertFormulaToken={handleInsertFormulaToken}
          onEvaluateBackend={() => void handleEvaluateBackend()}
          onSaveSelectedGroup={() => void handleSaveSelectedGroup()}
        />
      )}
    </div>
  );
}
