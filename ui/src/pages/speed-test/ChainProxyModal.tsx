import {
  AlertTriangle,
  Check,
  Copy,
  Info,
  Layers,
  Link2,
  Link2Off,
  Loader2,
  Pencil,
  Plus,
  Search,
  Server,
  Trash2,
  X,
} from "lucide-react";
import { type FormEvent, useEffect, useMemo, useState } from "react";
import { createPortal } from "react-dom";
import {
  type ChainDialerTarget,
  type MultiGroup,
  type ProbeSnapshot,
  type ProxyNode,
  catcloudApi,
  formatErrorMessage,
} from "../../api/tauri";
import { formatI18nTemplate, type useUiDict } from "../../i18n";
import { appActions, appStore } from "../../store/appStore";
import { FORMULA_COST_EFFECTIVE } from "../../utils/formulaEvaluator";
import { isUdpOnlyProtocol } from "../../utils/nodePreAccelDisposition";
import {
  formatNodeDisplayName,
  getRegionLabel,
  resolveNodeRegionCode,
} from "../../utils/regions";
import { formatGroupDisplayName } from "../../utils/releaseUrl";
import {
  type LegacyDialerResolution,
  describeLegacyDialerStatus,
  getEffectiveChainDialerTarget,
  isChainDialerBroken,
  resolveLegacyDialerTarget,
} from "../../utils/subscriptionAvailability";

const CROSS_OCEAN_REGION_CODES = new Set([
  "US",
  "CA",
  "MX",
  "BR",
  "AR",
  "CL",
  "GB",
  "UK",
  "IE",
  "DE",
  "FR",
  "IT",
  "ES",
  "PT",
  "NL",
  "BE",
  "CH",
  "AT",
  "SE",
  "NO",
  "DK",
  "FI",
  "IS",
  "PL",
  "CZ",
  "HU",
  "RO",
  "BG",
  "EE",
  "LV",
  "LT",
  "UA",
  "GR",
  "EU",
]);

export type ChainProxyModalMode = "bind" | "clone";

export interface ChainProxyModalProps {
  open: boolean;
  mode: ChainProxyModalMode;
  targetNodes: ProxyNode[];
  allNodes: ProxyNode[];
  groups: MultiGroup[];
  probes: Record<string, ProbeSnapshot>;
  subNameById: ReadonlyMap<string, string>;
  dict: ReturnType<typeof useUiDict>;
  busy: boolean;
  error: string | null;
  onClose: () => void;
  onSubmitBind: (chainTarget: ChainDialerTarget | null) => Promise<void>;
  onSubmitClone: (payload: {
    sourceNodeId: string;
    name: string;
    chainTarget: ChainDialerTarget | null;
    addToGroupIds: string[];
  }) => Promise<void>;
}

type SelectorChoice = "node" | "group" | "clear";

function measureChainDepth(
  nodeId: string,
  nodeById: ReadonlyMap<string, ProxyNode>,
  groupById: ReadonlyMap<string, MultiGroup>,
  blockedTargetIds: ReadonlySet<string>,
  visited: Set<string> = new Set()
): { depth: number; hitsBlockedOrCycle: boolean } {
  if (blockedTargetIds.has(nodeId) || visited.has(nodeId)) {
    return { depth: 99, hitsBlockedOrCycle: true };
  }
  const node = nodeById.get(nodeId);
  const effectiveDialer = getEffectiveChainDialerTarget(node, nodeById, groupById);
  if (!node || !effectiveDialer) {
    return { depth: 0, hitsBlockedOrCycle: false };
  }
  visited.add(nodeId);
  const nextIds =
    effectiveDialer.kind === "node"
      ? [effectiveDialer.node_id]
      : (groupById.get(effectiveDialer.group_id)?.member_node_ids ?? []).filter(
          (mid) => nodeById.get(mid)?.enabled
        );
  let maxDepth = 0;
  for (const nid of nextIds) {
    const res = measureChainDepth(nid, nodeById, groupById, blockedTargetIds, visited);
    if (res.hitsBlockedOrCycle) {
      visited.delete(nodeId);
      return { depth: 99, hitsBlockedOrCycle: true };
    }
    maxDepth = Math.max(maxDepth, 1 + res.depth);
  }
  visited.delete(nodeId);
  return { depth: maxDepth, hitsBlockedOrCycle: false };
}

export function ChainProxyModal({
  open,
  mode,
  targetNodes,
  allNodes,
  groups,
  probes,
  subNameById,
  dict,
  busy,
  error,
  onClose,
  onSubmitBind,
  onSubmitClone,
}: ChainProxyModalProps) {
  const [choice, setChoice] = useState<SelectorChoice>("node");
  const [selectedRelayNodeId, setSelectedRelayNodeId] = useState<string>("");
  const [selectedRelayGroupId, setSelectedRelayGroupId] = useState<string>("");
  const [nodeSearch, setNodeSearch] = useState<string>("");
  const [onlyTcpNodes, setOnlyTcpNodes] = useState<boolean>(false);
  const [cloneName, setCloneName] = useState<string>("");
  const [addToGroupIds, setAddToGroupIds] = useState<string[]>([]);
  const [localError, setLocalError] = useState<string | null>(null);
  const [protocolAdvisory, setProtocolAdvisory] = useState<string | null>(null);

  // Inline "one-click create relay pool" state inside the relay group tab
  const [showCreateRelayGroup, setShowCreateRelayGroup] = useState<boolean>(false);
  const [createGroupName, setCreateGroupName] = useState<string>("");
  const [createGroupSearch, setCreateGroupSearch] = useState<string>("");
  const [createGroupOnlyTcp, setCreateGroupOnlyTcp] = useState<boolean>(false);
  const [createGroupMemberIds, setCreateGroupMemberIds] = useState<string[]>([]);
  const [creatingRelayGroup, setCreatingRelayGroup] = useState<boolean>(false);
  const [createGroupError, setCreateGroupError] = useState<string | null>(null);
  const [createdGroups, setCreatedGroups] = useState<MultiGroup[]>([]);

  const primaryNode = targetNodes[0] ?? null;
  const targetIdSet = useMemo(
    () => new Set(targetNodes.map((n) => n.id)),
    [targetNodes]
  );

  const firstCrossOceanTarget = useMemo(() => {
    for (const n of targetNodes) {
      const raw = (n.region_code ?? "").trim().toUpperCase();
      if (CROSS_OCEAN_REGION_CODES.has(raw)) {
        return n;
      }
    }
    for (const n of targetNodes) {
      const resolved = resolveNodeRegionCode(n).toUpperCase();
      if (CROSS_OCEAN_REGION_CODES.has(resolved)) {
        return n;
      }
    }
    return null;
  }, [targetNodes]);
  const hasCrossOceanTarget = Boolean(firstCrossOceanTarget);
  const advisoryTargetNode = firstCrossOceanTarget ?? primaryNode;

  const effectiveGroups = useMemo(() => {
    if (createdGroups.length === 0) return groups;
    const seen = new Set(groups.map((g) => g.id));
    const extras = createdGroups.filter((g) => !seen.has(g.id));
    return extras.length > 0 ? [...groups, ...extras] : groups;
  }, [groups, createdGroups]);

  const nodeById = useMemo(() => {
    const map = new Map<string, ProxyNode>();
    for (const n of allNodes) map.set(n.id, n);
    return map;
  }, [allNodes]);

  const groupById = useMemo(() => {
    const map = new Map<string, MultiGroup>();
    for (const g of effectiveGroups) map.set(g.id, g);
    return map;
  }, [effectiveGroups]);

  const sharedLandingCountByGroupId = useMemo(() => {
    const counts = new Map<string, number>();
    for (const n of allNodes) {
      if (!n.enabled) continue;
      const target = getEffectiveChainDialerTarget(n, nodeById, groupById);
      if (target?.kind === "group") {
        const gid = target.group_id;
        counts.set(gid, (counts.get(gid) ?? 0) + 1);
      }
    }
    return counts;
  }, [allNodes, nodeById, groupById]);

  const legacyTargetsInfo = useMemo(() => {
    return targetNodes
      .map((n) => {
        const resolution = resolveLegacyDialerTarget(n, allNodes, effectiveGroups);
        if (!resolution) return null;
        const broken = isChainDialerBroken(n, nodeById, groupById);
        const display = describeLegacyDialerStatus(resolution, { isBrokenOverride: broken });
        return { node: n, resolution, broken, display };
      })
      .filter(
        (
          item
        ): item is {
          node: ProxyNode;
          resolution: LegacyDialerResolution;
          broken: boolean;
          display: ReturnType<typeof describeLegacyDialerStatus>;
        } => item !== null
      );
  }, [targetNodes, allNodes, effectiveGroups, nodeById, groupById]);

  // Compute max existing upstream depth (nodes already referencing any target node directly or via group)
  // so in `bind` mode we enforce `upstreamDepth + 1 + downstreamDepth <= 2` matching backend validator.
  const maxUpstreamDepth = useMemo(() => {
    if (mode !== "bind") return 0;
    const directUpstreamByNode = new Map<string, Set<string>>();
    const addEdge = (relayId: string, consumerId: string) => {
      let set = directUpstreamByNode.get(relayId);
      if (!set) {
        set = new Set();
        directUpstreamByNode.set(relayId, set);
      }
      set.add(consumerId);
    };
    for (const n of allNodes) {
      if (!n.enabled) continue;
      const target = getEffectiveChainDialerTarget(n, nodeById, groupById);
      if (!target) continue;
      if (target.kind === "node") {
        addEdge(target.node_id, n.id);
      } else {
        const grp = groupById.get(target.group_id);
        if (grp) {
          for (const mid of grp.member_node_ids) {
            addEdge(mid, n.id);
          }
        }
      }
    }
    const calcUp = (id: string, seen: Set<string>): number => {
      const parents = directUpstreamByNode.get(id);
      if (!parents || parents.size === 0) return 0;
      let best = 0;
      for (const p of parents) {
        if (seen.has(p)) continue;
        seen.add(p);
        best = Math.max(best, 1 + calcUp(p, seen));
        seen.delete(p);
      }
      return best;
    };
    let maxUp = 0;
    for (const t of targetNodes) {
      maxUp = Math.max(maxUp, calcUp(t.id, new Set([t.id])));
    }
    return maxUp;
  }, [mode, allNodes, nodeById, groupById, targetNodes]);

  // Eligible relay nodes: enabled, not in targetNodes (prevent self-loop), and adding 1 hop stays <= 2 with no cycle
  const eligibleRelayNodes = useMemo(() => {
    const blocked = mode === "bind" ? targetIdSet : new Set<string>();
    return allNodes.filter((candidate) => {
      if (!candidate.enabled) return false;
      if (targetIdSet.has(candidate.id)) return false;
      const check = measureChainDepth(candidate.id, nodeById, groupById, blocked);
      return !check.hitsBlockedOrCycle && maxUpstreamDepth + 1 + check.depth <= 2;
    });
  }, [allNodes, mode, targetIdSet, nodeById, groupById, maxUpstreamDepth]);

  // Eligible relay groups: must have >= 1 enabled static member, none in targetNodes, and no cycle / depth > 2
  const eligibleRelayGroups = useMemo(() => {
    const blocked = mode === "bind" ? targetIdSet : new Set<string>();
    return effectiveGroups
      .map((grp) => {
        const enabledStaticMembers = grp.member_node_ids.filter(
          (mid) => nodeById.get(mid)?.enabled
        );
        if (enabledStaticMembers.length === 0) return null;
        for (const mid of enabledStaticMembers) {
          if (blocked.has(mid)) return null;
          const check = measureChainDepth(mid, nodeById, groupById, blocked);
          if (check.hitsBlockedOrCycle || maxUpstreamDepth + 1 + check.depth > 2) return null;
        }
        return {
          group: grp,
          enabledCount: enabledStaticMembers.length,
          activeName: grp.active_node_id ? (nodeById.get(grp.active_node_id)?.name ?? null) : null,
          sharedCount: sharedLandingCountByGroupId.get(grp.id) ?? 0,
        };
      })
      .filter(
        (
          item
        ): item is {
          group: MultiGroup;
          enabledCount: number;
          activeName: string | null;
          sharedCount: number;
        } => item !== null
      );
  }, [
    effectiveGroups,
    mode,
    targetIdSet,
    nodeById,
    groupById,
    maxUpstreamDepth,
    sharedLandingCountByGroupId,
  ]);

  const filteredRelayNodes = useMemo(() => {
    const q = nodeSearch.trim().toLowerCase();
    return eligibleRelayNodes.filter((n) => {
      if (onlyTcpNodes && isUdpOnlyProtocol(n.protocol)) return false;
      if (!q) return true;
      const regCode = resolveNodeRegionCode(n);
      const regLabel = getRegionLabel(regCode);
      const subName = subNameById.get(n.sub_id) ?? "";
      return `${n.name} ${regCode} ${regLabel} ${subName} ${n.protocol}`.toLowerCase().includes(q);
    });
  }, [eligibleRelayNodes, nodeSearch, onlyTcpNodes, subNameById]);

  const filteredCreateGroupNodes = useMemo(() => {
    const q = createGroupSearch.trim().toLowerCase();
    return eligibleRelayNodes.filter((n) => {
      if (createGroupOnlyTcp && isUdpOnlyProtocol(n.protocol)) return false;
      if (!q) return true;
      const regCode = resolveNodeRegionCode(n);
      const regLabel = getRegionLabel(regCode);
      const subName = subNameById.get(n.sub_id) ?? "";
      return `${n.name} ${regCode} ${regLabel} ${subName} ${n.protocol}`.toLowerCase().includes(q);
    });
  }, [eligibleRelayNodes, createGroupSearch, createGroupOnlyTcp, subNameById]);

  const selectedRelayGroupSharedCount = selectedRelayGroupId
    ? (sharedLandingCountByGroupId.get(selectedRelayGroupId) ?? 0)
    : 0;

  // Hydrate initial state whenever the modal opens
  useEffect(() => {
    if (!open) return;
    setNodeSearch("");
    setOnlyTcpNodes(false);
    setLocalError(null);
    setProtocolAdvisory(null);
    setAddToGroupIds([]);
    setShowCreateRelayGroup(false);
    setCreateGroupName("");
    setCreateGroupSearch("");
    setCreateGroupOnlyTcp(false);
    setCreateGroupMemberIds([]);
    setCreateGroupError(null);
    setCreatedGroups([]);

    const existingStructured =
      targetNodes.length === 1 ? (targetNodes[0]?.chain_dialer ?? null) : null;
    const existingLegacy =
      targetNodes.length === 1 && !existingStructured
        ? (legacyTargetsInfo[0]?.resolution ?? null)
        : null;
    const existing =
      existingStructured ??
      (existingLegacy?.status === "resolved_node" || existingLegacy?.status === "resolved_group"
        ? existingLegacy.target
        : null);
    const validExistingNodeId =
      existing?.kind === "node" && eligibleRelayNodes.some((n) => n.id === existing.node_id)
        ? existing.node_id
        : "";
    const validExistingGroupId =
      existing?.kind === "group" && eligibleRelayGroups.some((g) => g.group.id === existing.group_id)
        ? existing.group_id
        : "";

    if (mode === "clone") {
      setCloneName(primaryNode ? `${primaryNode.name} [链式]` : "");
      if (validExistingNodeId) {
        setChoice("node");
        setSelectedRelayNodeId(validExistingNodeId);
        setSelectedRelayGroupId(eligibleRelayGroups[0]?.group.id ?? "");
      } else if (validExistingGroupId) {
        setChoice("group");
        setSelectedRelayGroupId(validExistingGroupId);
        setSelectedRelayNodeId(eligibleRelayNodes[0]?.id ?? "");
      } else {
        setChoice(eligibleRelayNodes.length > 0 ? "node" : eligibleRelayGroups.length > 0 ? "group" : "clear");
        setSelectedRelayNodeId(eligibleRelayNodes[0]?.id ?? "");
        setSelectedRelayGroupId(eligibleRelayGroups[0]?.group.id ?? "");
      }
      return;
    }

    if (validExistingNodeId) {
      setChoice("node");
      setSelectedRelayNodeId(validExistingNodeId);
      setSelectedRelayGroupId(eligibleRelayGroups[0]?.group.id ?? "");
    } else if (validExistingGroupId) {
      setChoice("group");
      setSelectedRelayGroupId(validExistingGroupId);
      setSelectedRelayNodeId(eligibleRelayNodes[0]?.id ?? "");
    } else {
      setChoice(eligibleRelayNodes.length > 0 ? "node" : eligibleRelayGroups.length > 0 ? "group" : "clear");
      setSelectedRelayNodeId(eligibleRelayNodes[0]?.id ?? "");
      setSelectedRelayGroupId(eligibleRelayGroups[0]?.group.id ?? "");
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, mode, primaryNode?.id, targetNodes.length]);

  // Backend authoritative cross-ocean protocol guardrail (non-blocking advisory)
  useEffect(() => {
    if (!open || !advisoryTargetNode) {
      setProtocolAdvisory(null);
      return;
    }
    let frontIds: string[] = [];
    let frontGroupId: string | null = null;
    if (choice === "node") {
      if (!selectedRelayNodeId) {
        setProtocolAdvisory(null);
        return;
      }
      frontIds = [selectedRelayNodeId];
    } else if (choice === "group") {
      if (showCreateRelayGroup) {
        if (createGroupMemberIds.length === 0) {
          setProtocolAdvisory(null);
          return;
        }
        frontIds = createGroupMemberIds;
      } else {
        if (!selectedRelayGroupId) {
          setProtocolAdvisory(null);
          return;
        }
        frontGroupId = selectedRelayGroupId;
      }
    } else {
      setProtocolAdvisory(null);
      return;
    }

    let cancelled = false;
    setProtocolAdvisory(null);
    void catcloudApi
      .checkChainProtocolAdvisory(advisoryTargetNode.id, frontIds, frontGroupId)
      .then((msg) => {
        if (!cancelled) {
          setProtocolAdvisory(msg && msg.trim() ? msg.trim() : null);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setProtocolAdvisory(null);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [
    open,
    advisoryTargetNode?.id,
    choice,
    selectedRelayNodeId,
    selectedRelayGroupId,
    showCreateRelayGroup,
    createGroupMemberIds,
  ]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape" && !busy && !creatingRelayGroup) {
        if (showCreateRelayGroup) {
          setShowCreateRelayGroup(false);
          setCreateGroupError(null);
        } else {
          onClose();
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, busy, creatingRelayGroup, showCreateRelayGroup, onClose]);

  // If user selects a relay group in clone mode, remove that group from addToGroupIds to prevent cycle
  useEffect(() => {
    if (mode !== "clone" || choice !== "group" || !selectedRelayGroupId) return;
    setAddToGroupIds((prev) =>
      prev.includes(selectedRelayGroupId)
        ? prev.filter((id) => id !== selectedRelayGroupId)
        : prev
    );
  }, [mode, choice, selectedRelayGroupId]);

  if (!open || targetNodes.length === 0 || typeof document === "undefined") {
    return null;
  }

  const displayError = localError ?? error;

  const toggleJoinGroup = (groupId: string) => {
    setAddToGroupIds((prev) =>
      prev.includes(groupId) ? prev.filter((id) => id !== groupId) : [...prev, groupId]
    );
  };

  const handleToggleCreateRelayGroup = () => {
    if (busy || creatingRelayGroup) return;
    setCreateGroupError(null);
    setShowCreateRelayGroup((prev) => {
      const next = !prev;
      if (next && !createGroupName.trim()) {
        const hasHkCandidate = eligibleRelayNodes.some(
          (n) => resolveNodeRegionCode(n).toUpperCase() === "HK"
        );
        setCreateGroupName(hasHkCandidate ? "香港TCP链式前置池" : "链式前置接力池");
      }
      return next;
    });
  };

  const toggleCreateGroupMember = (nodeId: string) => {
    setCreateGroupMemberIds((prev) =>
      prev.includes(nodeId) ? prev.filter((id) => id !== nodeId) : [...prev, nodeId]
    );
    if (createGroupError) setCreateGroupError(null);
  };

  const handleCreateRelayGroup = async () => {
    if (busy || creatingRelayGroup) return;
    const trimmedName = createGroupName.trim();
    if (!trimmedName) {
      setCreateGroupError("请输入前置池名称");
      return;
    }
    if (createGroupMemberIds.length === 0) {
      setCreateGroupError("请至少勾选 1 个前置节点");
      return;
    }

    setCreatingRelayGroup(true);
    setCreateGroupError(null);
    const created: MultiGroup = {
      id: `grp-${Date.now().toString(36)}`,
      name: trimmedName,
      mode: "sticky_best",
      independent_routing: false,
      match_rules: [],
      member_node_ids: [...createGroupMemberIds],
      dynamic_filter: null,
      primary_probe_id: null,
      hard_gates: [],
      trigger_rules: [],
      trigger_expr: null,
      formula_expr: FORMULA_COST_EFFECTIVE,
      fallback_policy: "degrade_best_warn",
      fallback_pool_id: null,
      escalated_since: null,
      recover_probe_interval_sec: 120,
      switch_mode: "force_close_old",
      cooldown_sec: 60,
      hysteresis_pct: 20,
      active_node_id: createGroupMemberIds[0] ?? null,
    };

    try {
      const saved = await catcloudApi.upsertMultiGroup(created);
      try {
        const latestGroups = await catcloudApi.listGroups();
        appActions.syncGroups(
          latestGroups.some((g) => g.id === saved.id) ? latestGroups : [...latestGroups, saved]
        );
      } catch {
        const prevStoreGroups = appStore.getState().groups;
        appActions.syncGroups(
          prevStoreGroups.some((g) => g.id === saved.id)
            ? prevStoreGroups.map((g) => (g.id === saved.id ? saved : g))
            : [...prevStoreGroups, saved]
        );
      }
      setCreatedGroups((prev) => [...prev.filter((g) => g.id !== saved.id), saved]);
      setChoice("group");
      setSelectedRelayGroupId(saved.id);
      setShowCreateRelayGroup(false);
      setCreateGroupName("");
      setCreateGroupSearch("");
      setCreateGroupMemberIds([]);
      setCreateGroupError(null);
      setLocalError(null);
      appActions.showToast(`已新建前置池「${formatGroupDisplayName(saved.name)}」并选中`, "ok");
    } catch (err) {
      setCreateGroupError(`新建前置池失败：${formatErrorMessage(err)}`);
    } finally {
      setCreatingRelayGroup(false);
    }
  };

  const handleSubmit = async (ev: FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    if (busy || creatingRelayGroup) return;
    setLocalError(null);

    let target: ChainDialerTarget | null = null;
    if (choice === "node") {
      if (!selectedRelayNodeId) {
        setLocalError("请选择一个前置节点");
        return;
      }
      target = { kind: "node", node_id: selectedRelayNodeId };
    } else if (choice === "group") {
      if (!selectedRelayGroupId) {
        setLocalError("请选择一个前置多选组");
        return;
      }
      target = { kind: "group", group_id: selectedRelayGroupId };
    }

    if (mode === "clone") {
      if (!primaryNode) return;
      const trimmedName = cloneName.trim();
      if (!trimmedName) {
        setLocalError("请输入副本名称");
        return;
      }
      await onSubmitClone({
        sourceNodeId: primaryNode.id,
        name: trimmedName,
        chainTarget: target,
        addToGroupIds,
      });
      return;
    }

    await onSubmitBind(target);
  };

  const isSubmitDisabled =
    busy ||
    creatingRelayGroup ||
    (choice === "group" && showCreateRelayGroup) ||
    (choice === "node" && !selectedRelayNodeId) ||
    (choice === "group" && !selectedRelayGroupId) ||
    (mode === "clone" && !cloneName.trim());

  const title =
    mode === "clone" ? dict.speedTest.chainModalCloneTitle : dict.speedTest.chainModalBindTitle;
  const subtitle =
    mode === "clone"
      ? dict.speedTest.chainModalCloneDesc
      : targetNodes.length === 1 && primaryNode
        ? formatI18nTemplate(dict.speedTest.chainModalBindDescSingle, {
            name: formatNodeDisplayName(primaryNode.name),
          })
        : formatI18nTemplate(dict.speedTest.chainModalBindDescBatch, { count: targetNodes.length });

  return createPortal(
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 p-4 backdrop-blur-[2px]"
      onClick={() => {
        if (!busy && !creatingRelayGroup) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={title}
        data-testid="chain-proxy-modal"
        data-chain-modal-mode={mode}
        onClick={(e) => e.stopPropagation()}
        className="cc-surface flex max-h-[calc(100vh-2rem)] w-full max-w-lg flex-col overflow-hidden rounded-2xl border border-[var(--line-strong)] shadow-2xl"
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-3 border-b border-[var(--line)] px-5 py-4">
          <div className="flex min-w-0 items-start gap-2.5">
            <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-[var(--sky-soft)] text-[var(--sky)]">
              {mode === "clone" ? <Copy className="h-4 w-4" /> : <Link2 className="h-4 w-4" />}
            </span>
            <div className="min-w-0">
              <h3 className="text-sm font-semibold text-[var(--text)]">{title}</h3>
              <p className="mt-0.5 text-[11px] leading-relaxed text-[var(--muted)]">{subtitle}</p>
            </div>
          </div>
          <button
            type="button"
            data-testid="chain-proxy-close-btn"
            disabled={busy || creatingRelayGroup}
            onClick={onClose}
            aria-label={dict.common.cancel}
            className="rounded-lg p-1 text-[var(--muted)] transition-colors hover:bg-[var(--bg-elevated)] hover:text-[var(--text)] disabled:opacity-50"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Body */}
        <form
          onSubmit={(e) => void handleSubmit(e)}
          className="flex min-h-0 flex-1 flex-col overflow-hidden"
        >
          <div className="min-h-0 flex-1 space-y-3.5 overflow-y-auto px-5 py-4">
            {/* Clone Name Input */}
            {mode === "clone" && (
              <label className="block text-[11px] font-medium text-[var(--text-secondary)]">
                <span>
                  {dict.speedTest.chainCloneNameLabel} <span className="text-[var(--red)]">*</span>
                </span>
                <input
                  type="text"
                  autoFocus
                  disabled={busy}
                  value={cloneName}
                  onChange={(e) => {
                    setCloneName(e.target.value);
                    if (localError) setLocalError(null);
                  }}
                  placeholder={dict.speedTest.chainCloneNamePlaceholder}
                  data-testid="chain-clone-name-input"
                  className="mt-1 w-full rounded-xl border border-[var(--line)] bg-[var(--card)] px-3 py-2 text-xs text-[var(--text)] outline-none focus:border-[var(--accent)] disabled:opacity-60"
                />
              </label>
            )}

            {/* Legacy raw_config dialer-proxy status banner */}
            {legacyTargetsInfo.length > 0 && (() => {
              const singleLegacy = targetNodes.length === 1 ? legacyTargetsInfo[0] : null;
              const brokenCount = legacyTargetsInfo.filter((item) => item.broken).length;
              const hasBroken = brokenCount > 0;
              return (
                <div
                  data-testid="chain-legacy-dialer-banner"
                  data-legacy-broken={hasBroken ? "true" : "false"}
                  className={`rounded-xl border px-3 py-2.5 text-[11px] leading-relaxed ${
                    hasBroken
                      ? "border-[var(--red)]/45 bg-[var(--red-soft)]/55 text-[var(--text)]"
                      : "border-[var(--sky)]/40 bg-[var(--sky-soft)]/50 text-[var(--text)]"
                  }`}
                >
                  {singleLegacy ? (
                    <div className="space-y-1.5">
                      <div className="flex flex-wrap items-center justify-between gap-1.5">
                        <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                          {singleLegacy.broken ? (
                            <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-[var(--red)]" />
                          ) : (
                            <Info className="h-3.5 w-3.5 shrink-0 text-[var(--sky)]" />
                          )}
                          <span className="font-semibold">配置原文携带旧式前置</span>
                          <span
                            className={`shrink-0 whitespace-nowrap rounded-full border px-1.5 py-[1px] text-[10px] font-semibold ${
                              singleLegacy.broken
                                ? "border-[var(--red)]/45 bg-[var(--red-soft)] text-[var(--red)]"
                                : "border-[var(--sky)]/40 bg-[var(--card)] text-[var(--sky)]"
                            }`}
                          >
                            {singleLegacy.display.statusLabel}
                          </span>
                        </div>
                        {mode === "bind" && choice !== "clear" && (
                          <button
                            type="button"
                            data-testid="chain-legacy-quick-clear-btn"
                            disabled={busy || creatingRelayGroup}
                            onClick={() => {
                              setChoice("clear");
                              setShowCreateRelayGroup(false);
                              setLocalError(null);
                            }}
                            className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-[var(--amber)]/50 bg-[var(--card)] px-2 py-0.5 text-[10.5px] font-semibold text-[var(--amber)] transition-colors hover:bg-[var(--amber-soft)] disabled:opacity-50"
                          >
                            <Link2Off className="h-3 w-3 shrink-0" />
                            <span>清除恢复直连</span>
                          </button>
                        )}
                      </div>
                      <div className="cc-mono break-all rounded-lg border border-[var(--line)] bg-[var(--card)]/85 px-2 py-1 text-[10.5px] text-[var(--text)]">
                        dialer-proxy: {formatNodeDisplayName(singleLegacy.resolution.rawName)}
                        {singleLegacy.resolution.status === "resolved_node" &&
                          ` -> 节点「${formatNodeDisplayName(singleLegacy.resolution.nodeName)}」`}
                        {singleLegacy.resolution.status === "resolved_group" &&
                          ` -> 多选组「${formatGroupDisplayName(singleLegacy.resolution.groupName)}」`}
                      </div>
                      <p className="text-[10.5px] text-[var(--text-secondary)]">
                        {singleLegacy.display.detailText}
                      </p>
                    </div>
                  ) : (
                    <div className="space-y-1.5">
                      <div className="flex flex-wrap items-center justify-between gap-1.5">
                        <div className="flex min-w-0 items-center gap-1.5">
                          {hasBroken ? (
                            <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-[var(--red)]" />
                          ) : (
                            <Info className="h-3.5 w-3.5 shrink-0 text-[var(--sky)]" />
                          )}
                          <span className="font-semibold">
                            所选节点含 {legacyTargetsInfo.length} 个配置级旧式 dialer-proxy
                            {brokenCount > 0 ? `（${brokenCount} 个解析异常）` : ""}
                          </span>
                        </div>
                        {mode === "bind" && choice !== "clear" && (
                          <button
                            type="button"
                            data-testid="chain-legacy-quick-clear-btn"
                            disabled={busy || creatingRelayGroup}
                            onClick={() => {
                              setChoice("clear");
                              setShowCreateRelayGroup(false);
                              setLocalError(null);
                            }}
                            className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-[var(--amber)]/50 bg-[var(--card)] px-2 py-0.5 text-[10.5px] font-semibold text-[var(--amber)] transition-colors hover:bg-[var(--amber-soft)] disabled:opacity-50"
                          >
                            <Link2Off className="h-3 w-3 shrink-0" />
                            <span>批量清除恢复直连</span>
                          </button>
                        )}
                      </div>
                      <div className="space-y-0.5 text-[10.5px] text-[var(--text-secondary)]">
                        {legacyTargetsInfo.slice(0, 3).map(({ node, resolution, broken, display }) => (
                          <div key={node.id} className="flex items-center justify-between gap-2">
                            <span className="min-w-0 truncate" title={node.name}>
                              {formatNodeDisplayName(node.name)}：
                              <span className="cc-mono">
                                dialer-proxy: {formatNodeDisplayName(resolution.rawName)}
                              </span>
                            </span>
                            <span
                              className={`shrink-0 whitespace-nowrap font-medium ${
                                broken ? "text-[var(--red)]" : "text-[var(--sky)]"
                              }`}
                            >
                              {display.statusLabel}
                            </span>
                          </div>
                        ))}
                        {legacyTargetsInfo.length > 3 && (
                          <div className="text-[10px] text-[var(--muted)]">
                            等共 {legacyTargetsInfo.length} 个节点；重新绑定或清除前置后会同步清理旧式 dialer-proxy
                          </div>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              );
            })()}

            {/* 3-Way Mode Selector */}
            <div className="grid grid-cols-3 gap-1.5 rounded-xl border border-[var(--line)] bg-[var(--bg-elevated)] p-1">
              <button
                type="button"
                data-testid="chain-mode-node"
                disabled={busy}
                onClick={() => {
                  setChoice("node");
                  setShowCreateRelayGroup(false);
                  setLocalError(null);
                }}
                className={`inline-flex items-center justify-center gap-1 rounded-lg px-2 py-1.5 text-[11px] font-medium transition-colors ${
                  choice === "node"
                    ? "bg-[var(--card)] text-[var(--accent)] shadow-xs"
                    : "text-[var(--text-secondary)] hover:text-[var(--text)]"
                }`}
              >
                <Server className="h-3 w-3 shrink-0" />
                <span className="truncate">{dict.speedTest.chainModeNode}</span>
              </button>
              <button
                type="button"
                data-testid="chain-mode-group"
                disabled={busy}
                onClick={() => {
                  setChoice("group");
                  setLocalError(null);
                }}
                className={`inline-flex items-center justify-center gap-1 rounded-lg px-2 py-1.5 text-[11px] font-medium transition-colors ${
                  choice === "group"
                    ? "bg-[var(--card)] text-[var(--accent)] shadow-xs"
                    : "text-[var(--text-secondary)] hover:text-[var(--text)]"
                }`}
              >
                <Layers className="h-3 w-3 shrink-0" />
                <span className="truncate">{dict.speedTest.chainModeGroup}</span>
              </button>
              <button
                type="button"
                data-testid="chain-mode-clear"
                disabled={busy}
                onClick={() => {
                  setChoice("clear");
                  setShowCreateRelayGroup(false);
                  setLocalError(null);
                }}
                className={`inline-flex items-center justify-center gap-1 rounded-lg px-2 py-1.5 text-[11px] font-medium transition-colors ${
                  choice === "clear"
                    ? "bg-[var(--card)] text-[var(--amber)] shadow-xs"
                    : "text-[var(--text-secondary)] hover:text-[var(--text)]"
                }`}
              >
                <Link2Off className="h-3 w-3 shrink-0" />
                <span className="truncate">
                  {mode === "clone"
                    ? dict.speedTest.chainModeNoneClone
                    : dict.speedTest.chainModeClear}
                </span>
              </button>
            </div>

            {/* Option 1: Single Relay Node Picker */}
            {choice === "node" && (
              <div className="space-y-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <div className="relative min-w-[140px] flex-1">
                    <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--muted)]" />
                    <input
                      type="text"
                      disabled={busy}
                      value={nodeSearch}
                      onChange={(e) => setNodeSearch(e.target.value)}
                      placeholder={dict.speedTest.chainSearchPlaceholder}
                      data-testid="chain-node-search-input"
                      className="w-full rounded-xl border border-[var(--line)] bg-[var(--card)] py-1.5 pl-8 pr-7 text-xs text-[var(--text)] outline-none focus:border-[var(--accent)]"
                    />
                    {nodeSearch && (
                      <button
                        type="button"
                        onClick={() => setNodeSearch("")}
                        className="absolute right-2 top-1/2 -translate-y-1/2 text-[var(--muted)] hover:text-[var(--text)]"
                        aria-label="清空搜索"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                  <button
                    type="button"
                    data-testid="chain-node-tcp-only-toggle"
                    disabled={busy}
                    onClick={() => setOnlyTcpNodes((v) => !v)}
                    title="过滤 Hysteria / Hysteria2 / TUIC / WireGuard 等纯 UDP 协议，优先查看适合跨洋链式的 TCP 前置节点"
                    className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-xl border px-2.5 py-1.5 text-[11px] font-medium transition-colors disabled:opacity-50 ${
                      onlyTcpNodes
                        ? "border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]"
                        : "border-[var(--line)] bg-[var(--card)] text-[var(--text-secondary)] hover:border-[var(--accent)] hover:text-[var(--text)]"
                    }`}
                  >
                    {onlyTcpNodes && <Check className="h-3 w-3 shrink-0" />}
                    <span>仅看 TCP 协议</span>
                  </button>
                  {hasCrossOceanTarget && (
                    <span
                      data-testid="chain-node-cross-ocean-hint"
                      className="shrink-0 whitespace-nowrap rounded-full border border-[var(--accent)]/35 bg-[var(--accent-soft)] px-2 py-0.5 text-[10px] font-medium text-[var(--accent)]"
                    >
                      跨洋推荐 TCP
                    </span>
                  )}
                </div>

                <div className="max-h-52 space-y-1 overflow-y-auto rounded-xl border border-[var(--line)] bg-[var(--bg-elevated)]/65 p-1.5">
                  {filteredRelayNodes.length === 0 ? (
                    <div className="px-3 py-6 text-center text-[11px] text-[var(--muted)]">
                      {dict.speedTest.chainNoMatchNodes}
                    </div>
                  ) : (
                    filteredRelayNodes.map((n) => {
                      const active = selectedRelayNodeId === n.id;
                      const regCode = resolveNodeRegionCode(n);
                      const subName = subNameById.get(n.sub_id) ?? n.sub_id;
                      const latMs = probes[n.id]?.ok ? probes[n.id]?.latency_ms : null;
                      return (
                        <button
                          key={n.id}
                          type="button"
                          disabled={busy}
                          onClick={() => {
                            setSelectedRelayNodeId(n.id);
                            setLocalError(null);
                          }}
                          className={`flex w-full items-center justify-between gap-2 rounded-lg border px-2.5 py-2 text-left text-xs transition-colors ${
                            active
                              ? "border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--text)]"
                              : "border-transparent bg-transparent text-[var(--text-secondary)] hover:bg-[var(--card)] hover:text-[var(--text)]"
                          }`}
                        >
                          <div className="flex min-w-0 flex-1 items-center gap-2">
                            <span
                              className={`inline-flex h-4 w-4 shrink-0 items-center justify-center rounded-full border ${
                                active
                                  ? "border-[var(--accent)] bg-[var(--accent)] text-[var(--accent-ink)]"
                                  : "border-[var(--line-strong)] bg-[var(--card)]"
                              }`}
                            >
                              {active && <Check className="h-2.5 w-2.5 stroke-[2.8]" />}
                            </span>
                            <span className="cc-mono shrink-0 rounded bg-[var(--card)] px-1 py-0.5 text-[10px] font-semibold text-[var(--muted)]">
                              {regCode}
                            </span>
                            <div className="min-w-0 flex-1">
                              <div className="truncate font-medium text-[var(--text)]" title={n.name}>
                                {formatNodeDisplayName(n.name, {
                                  hideLeadingFlagCode: true,
                                  regionCode: regCode,
                                })}
                              </div>
                              <div className="truncate text-[10px] text-[var(--muted)]">
                                {subName} · {n.protocol.toUpperCase()}
                              </div>
                            </div>
                          </div>
                          {typeof latMs === "number" && (
                            <span className="cc-mono shrink-0 text-[10.5px] font-medium text-[var(--green)]">
                              {Math.round(latMs)} ms
                            </span>
                          )}
                        </button>
                      );
                    })
                  )}
                </div>
              </div>
            )}

            {/* Option 2: Static Non-Empty Multi-Group Picker */}
            {choice === "group" && (
              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="min-w-0 flex-1 text-[11px] text-[var(--muted)]">
                    {dict.speedTest.chainGroupFilterHint}
                  </p>
                  <button
                    type="button"
                    data-testid="chain-create-relay-group-toggle"
                    disabled={busy || creatingRelayGroup}
                    onClick={handleToggleCreateRelayGroup}
                    className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border px-2.5 py-1 text-[11px] font-semibold transition-colors disabled:opacity-50 ${
                      showCreateRelayGroup
                        ? "border-[var(--line-strong)] bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:text-[var(--text)]"
                        : "border-[var(--accent)]/50 bg-[var(--accent-soft)] text-[var(--accent)] hover:bg-[var(--accent)] hover:text-[var(--accent-ink)]"
                    }`}
                  >
                    {showCreateRelayGroup ? (
                      <>
                        <X className="h-3 w-3 shrink-0" />
                        <span>收起建组</span>
                      </>
                    ) : (
                      <>
                        <Plus className="h-3 w-3 shrink-0" />
                        <span>一键新建前置池</span>
                      </>
                    )}
                  </button>
                </div>

                {showCreateRelayGroup && (
                  <div
                    data-testid="chain-create-relay-group-panel"
                    className="space-y-2.5 rounded-xl border border-[var(--accent)]/45 bg-[var(--bg-elevated)] p-3"
                  >
                    <div className="space-y-1">
                      <label className="block text-[11px] font-medium text-[var(--text-secondary)]">
                        前置池名称 <span className="text-[var(--red)]">*</span>
                      </label>
                      <input
                        type="text"
                        disabled={busy || creatingRelayGroup}
                        value={createGroupName}
                        onChange={(e) => {
                          setCreateGroupName(e.target.value);
                          if (createGroupError) setCreateGroupError(null);
                        }}
                        onKeyDown={(ev) => {
                          if (ev.key === "Enter") {
                            ev.preventDefault();
                            void handleCreateRelayGroup();
                          }
                        }}
                        placeholder="例如：香港TCP链式前置池"
                        data-testid="chain-create-relay-name-input"
                        className="w-full rounded-lg border border-[var(--line)] bg-[var(--card)] px-2.5 py-1.5 text-xs text-[var(--text)] outline-none focus:border-[var(--accent)] disabled:opacity-60"
                      />
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      <div className="relative min-w-[130px] flex-1">
                        <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--muted)]" />
                        <input
                          type="text"
                          disabled={busy || creatingRelayGroup}
                          value={createGroupSearch}
                          onChange={(e) => setCreateGroupSearch(e.target.value)}
                          onKeyDown={(ev) => {
                            if (ev.key === "Enter") {
                              ev.preventDefault();
                            }
                          }}
                          placeholder="搜索要加入的前置节点..."
                          data-testid="chain-create-relay-search-input"
                          className="w-full rounded-lg border border-[var(--line)] bg-[var(--card)] py-1.5 pl-8 pr-7 text-xs text-[var(--text)] outline-none focus:border-[var(--accent)]"
                        />
                        {createGroupSearch && (
                          <button
                            type="button"
                            onClick={() => setCreateGroupSearch("")}
                            className="absolute right-2 top-1/2 -translate-y-1/2 text-[var(--muted)] hover:text-[var(--text)]"
                            aria-label="清空搜索"
                          >
                            <X className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </div>
                      <button
                        type="button"
                        data-testid="chain-create-relay-tcp-only-toggle"
                        disabled={busy || creatingRelayGroup}
                        onClick={() => setCreateGroupOnlyTcp((v) => !v)}
                        title="过滤 Hysteria / Hysteria2 / TUIC / WireGuard 等纯 UDP 协议"
                        className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border px-2 py-1.5 text-[11px] font-medium transition-colors disabled:opacity-50 ${
                          createGroupOnlyTcp
                            ? "border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]"
                            : "border-[var(--line)] bg-[var(--card)] text-[var(--text-secondary)] hover:border-[var(--accent)] hover:text-[var(--text)]"
                        }`}
                      >
                        {createGroupOnlyTcp && <Check className="h-3 w-3 shrink-0" />}
                        <span>仅看 TCP</span>
                      </button>
                      {hasCrossOceanTarget && (
                        <span className="shrink-0 whitespace-nowrap rounded-full border border-[var(--accent)]/35 bg-[var(--accent-soft)] px-2 py-0.5 text-[10px] font-medium text-[var(--accent)]">
                          跨洋推荐 TCP
                        </span>
                      )}
                    </div>

                    <div className="max-h-40 space-y-1 overflow-y-auto rounded-lg border border-[var(--line)] bg-[var(--card)]/75 p-1.5">
                      {filteredCreateGroupNodes.length === 0 ? (
                        <div className="px-2.5 py-4 text-center text-[11px] text-[var(--muted)]">
                          {dict.speedTest.chainNoMatchNodes}
                        </div>
                      ) : (
                        filteredCreateGroupNodes.map((n) => {
                          const checked = createGroupMemberIds.includes(n.id);
                          const regCode = resolveNodeRegionCode(n);
                          const subName = subNameById.get(n.sub_id) ?? n.sub_id;
                          const latMs = probes[n.id]?.ok ? probes[n.id]?.latency_ms : null;
                          return (
                            <button
                              key={n.id}
                              type="button"
                              disabled={busy || creatingRelayGroup}
                              onClick={() => toggleCreateGroupMember(n.id)}
                              className={`flex w-full items-center justify-between gap-2 rounded-lg border px-2 py-1.5 text-left text-xs transition-colors ${
                                checked
                                  ? "border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--text)]"
                                  : "border-transparent bg-transparent text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text)]"
                              }`}
                            >
                              <div className="flex min-w-0 flex-1 items-center gap-2">
                                <span
                                  className={`inline-flex h-4 w-4 shrink-0 items-center justify-center rounded border ${
                                    checked
                                      ? "border-[var(--accent)] bg-[var(--accent)] text-[var(--accent-ink)]"
                                      : "border-[var(--line-strong)] bg-[var(--card)]"
                                  }`}
                                >
                                  {checked && <Check className="h-2.5 w-2.5 stroke-[2.8]" />}
                                </span>
                                <span className="cc-mono shrink-0 rounded bg-[var(--bg-elevated)] px-1 py-0.5 text-[10px] font-semibold text-[var(--muted)]">
                                  {regCode}
                                </span>
                                <div className="min-w-0 flex-1">
                                  <div className="truncate font-medium text-[var(--text)]" title={n.name}>
                                    {n.name}
                                  </div>
                                  <div className="truncate text-[10px] text-[var(--muted)]">
                                    {subName} · {n.protocol.toUpperCase()}
                                  </div>
                                </div>
                              </div>
                              {typeof latMs === "number" && (
                                <span className="cc-mono shrink-0 text-[10.5px] font-medium text-[var(--green)]">
                                  {Math.round(latMs)} ms
                                </span>
                              )}
                            </button>
                          );
                        })
                      )}
                    </div>

                    {createGroupError && (
                      <div className="flex items-start gap-1.5 rounded-lg border border-[var(--red)]/45 bg-[var(--red-soft)] px-2.5 py-1.5 text-[11px] text-[var(--red)]">
                        <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                        <span>{createGroupError}</span>
                      </div>
                    )}

                    <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
                      <span className="text-[10.5px] text-[var(--muted)]">
                        已选{" "}
                        <span className="cc-mono font-semibold text-[var(--text)]">
                          {createGroupMemberIds.length}
                        </span>{" "}
                        个（推荐 2+ 个跨商家节点）
                      </span>
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          disabled={creatingRelayGroup}
                          onClick={() => {
                            setShowCreateRelayGroup(false);
                            setCreateGroupError(null);
                          }}
                          className="rounded-lg border border-[var(--line)] bg-[var(--card)] px-2.5 py-1 text-[11px] font-medium text-[var(--text-secondary)] hover:text-[var(--text)] disabled:opacity-50"
                        >
                          {dict.common.cancel}
                        </button>
                        <button
                          type="button"
                          data-testid="chain-create-relay-submit-btn"
                          disabled={
                            busy ||
                            creatingRelayGroup ||
                            !createGroupName.trim() ||
                            createGroupMemberIds.length === 0
                          }
                          onClick={() => void handleCreateRelayGroup()}
                          className="inline-flex items-center gap-1 rounded-lg bg-[var(--accent)] px-3 py-1 text-[11px] font-semibold text-[var(--accent-ink)] transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-50"
                        >
                          {creatingRelayGroup ? (
                            <Loader2 className="h-3 w-3 animate-spin" />
                          ) : (
                            <Plus className="h-3 w-3" />
                          )}
                          <span>{creatingRelayGroup ? "创建中..." : "创建并选中"}</span>
                        </button>
                      </div>
                    </div>
                  </div>
                )}

                <div className="max-h-52 space-y-1 overflow-y-auto rounded-xl border border-[var(--line)] bg-[var(--bg-elevated)]/65 p-1.5">
                  {eligibleRelayGroups.length === 0 ? (
                    <div className="px-3 py-6 text-center text-[11px] leading-relaxed text-[var(--muted)]">
                      {dict.speedTest.chainNoStaticGroups}
                    </div>
                  ) : (
                    eligibleRelayGroups.map(({ group, enabledCount, activeName, sharedCount }) => {
                      const active = selectedRelayGroupId === group.id;
                      const displayName = formatGroupDisplayName(group.name);
                      return (
                        <button
                          key={group.id}
                          type="button"
                          disabled={busy || creatingRelayGroup}
                          onClick={() => {
                            setSelectedRelayGroupId(group.id);
                            setLocalError(null);
                          }}
                          className={`flex w-full items-center justify-between gap-2 rounded-lg border px-2.5 py-2 text-left text-xs transition-colors ${
                            active
                              ? "border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--text)]"
                              : "border-transparent bg-transparent text-[var(--text-secondary)] hover:bg-[var(--card)] hover:text-[var(--text)]"
                          }`}
                        >
                          <div className="flex min-w-0 flex-1 items-center gap-2">
                            <span
                              className={`inline-flex h-4 w-4 shrink-0 items-center justify-center rounded-full border ${
                                active
                                  ? "border-[var(--accent)] bg-[var(--accent)] text-[var(--accent-ink)]"
                                  : "border-[var(--line-strong)] bg-[var(--card)]"
                              }`}
                            >
                              {active && <Check className="h-2.5 w-2.5 stroke-[2.8]" />}
                            </span>
                            <div className="min-w-0 flex-1">
                              <div className="truncate font-medium text-[var(--text)]">
                                {displayName}
                              </div>
                              {activeName && (
                                <div
                                  title={activeName}
                                  className="truncate text-[10px] text-[var(--muted)]"
                                >
                                  当前在用：{formatNodeDisplayName(activeName)}
                                </div>
                              )}
                            </div>
                          </div>
                          <div className="flex shrink-0 items-center gap-1.5">
                            {sharedCount > 0 && (
                              <span
                                data-testid="chain-group-shared-badge"
                                className="whitespace-nowrap rounded-full border border-[var(--sky)]/35 bg-[var(--sky-soft)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--sky)]"
                              >
                                被 {sharedCount} 个落地共享
                              </span>
                            )}
                            <span className="cc-mono shrink-0 rounded-full bg-[var(--card)] px-2 py-0.5 text-[10px] text-[var(--muted)]">
                              {enabledCount} 节点
                            </span>
                          </div>
                        </button>
                      );
                    })
                  )}
                </div>

                {selectedRelayGroupSharedCount > 0 && !showCreateRelayGroup && (
                  <div
                    data-testid="chain-group-shared-notice"
                    className="flex items-start gap-2 rounded-xl border border-[var(--sky)]/35 bg-[var(--sky-soft)]/55 px-3 py-2 text-[11px] leading-relaxed text-[var(--text-secondary)]"
                  >
                    <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--sky)]" />
                    <span>
                      该前置组已被 {selectedRelayGroupSharedCount} 个落地节点共享：切换该组前置将共享生效，故障归因会自动保护同组健康落地不断流。
                    </span>
                  </div>
                )}
              </div>
            )}

            {/* Option 3: Clear / No Relay Notice */}
            {choice === "clear" && (
              <div className="rounded-xl border border-[var(--line)] bg-[var(--bg-elevated)]/75 px-3.5 py-3 text-xs leading-relaxed text-[var(--text-secondary)]">
                {mode === "clone"
                  ? "副本将先不绑定前置接力，创建后可随时在「节点与测速」列表中点击「设置前置接力」补充。"
                  : legacyTargetsInfo.length > 0
                    ? "清除前置接力后，将同步移除配置原文中的旧式 dialer-proxy 并标记为直连；所选节点恢复普通直连，并在开启国内 443 提速时照常按智能规则参与提速。"
                    : "清除前置接力后，所选节点将恢复普通直连，并在开启国内 443 提速时照常按智能规则参与提速。"}
              </div>
            )}

            {/* Optional: Also Add Cloned Node to Multi-Groups */}
            {mode === "clone" && effectiveGroups.length > 0 && (
              <div className="space-y-1.5">
                <span className="block text-[11px] font-medium text-[var(--text-secondary)]">
                  {dict.speedTest.chainCloneGroupsLabel}
                </span>
                <div className="flex flex-wrap gap-1.5">
                  {effectiveGroups.map((grp) => {
                    const isSelfRelayGroup =
                      choice === "group" && selectedRelayGroupId === grp.id;
                    const checked = addToGroupIds.includes(grp.id);
                    return (
                      <button
                        key={grp.id}
                        type="button"
                        disabled={busy || isSelfRelayGroup}
                        onClick={() => toggleJoinGroup(grp.id)}
                        title={
                          isSelfRelayGroup
                            ? "不可加入自身所选前置组（防闭环）"
                            : formatGroupDisplayName(grp.name)
                        }
                        className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-[11px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-45 ${
                          checked
                            ? "border-[var(--green)]/60 bg-[var(--green-soft)] text-[var(--green)]"
                            : "border-[var(--line)] bg-[var(--card)] text-[var(--text-secondary)] hover:border-[var(--accent)] hover:text-[var(--text)]"
                        }`}
                      >
                        {checked && <Check className="h-3 w-3 shrink-0" />}
                        <span className="max-w-[160px] truncate">
                          {formatGroupDisplayName(grp.name)}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            )}
          </div>

          {protocolAdvisory && (
            <div
              data-testid="chain-protocol-advisory"
              className="mx-5 mb-2 flex items-start gap-2 rounded-xl border border-[var(--amber)]/45 bg-[var(--amber-soft)] px-3 py-2 text-xs leading-relaxed text-[var(--amber)]"
            >
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{protocolAdvisory}</span>
            </div>
          )}

          {displayError && (
            <div className="mx-5 mb-2 flex items-start gap-2 rounded-xl border border-[var(--red)]/45 bg-[var(--red-soft)] px-3 py-2 text-xs text-[var(--red)]">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{displayError}</span>
            </div>
          )}

          {/* Footer */}
          <div className="flex items-center justify-end gap-2 border-t border-[var(--line)] px-5 py-3.5">
            <button
              type="button"
              disabled={busy || creatingRelayGroup}
              onClick={onClose}
              className="rounded-xl border border-[var(--line)] bg-[var(--bg-elevated)] px-3.5 py-2 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text)] disabled:opacity-50"
            >
              {dict.common.cancel}
            </button>
            <button
              type="submit"
              data-testid="chain-proxy-submit-btn"
              disabled={isSubmitDisabled}
              className="inline-flex items-center gap-1.5 rounded-xl bg-[var(--accent)] px-4 py-2 text-xs font-semibold text-[var(--accent-ink)] transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {busy ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : mode === "clone" ? (
                <Copy className="h-3.5 w-3.5" />
              ) : choice === "clear" ? (
                <Link2Off className="h-3.5 w-3.5" />
              ) : (
                <Link2 className="h-3.5 w-3.5" />
              )}
              <span>
                {busy
                  ? dict.speedTest.chainSaving
                  : mode === "clone"
                    ? dict.speedTest.chainSubmitClone
                    : choice === "clear"
                      ? dict.speedTest.chainSubmitClear
                      : dict.speedTest.chainSubmitSave}
              </span>
            </button>
          </div>
        </form>
      </div>
    </div>,
    document.body
  );
}

export interface RenameCloneNodeModalProps {
  node: ProxyNode | null;
  dict: ReturnType<typeof useUiDict>;
  busy: boolean;
  error: string | null;
  onClose: () => void;
  onConfirm: (nodeId: string, newName: string) => Promise<void>;
}

export function RenameCloneNodeModal({
  node,
  dict,
  busy,
  error,
  onClose,
  onConfirm,
}: RenameCloneNodeModalProps) {
  const [name, setName] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);

  useEffect(() => {
    if (!node) return;
    setName(node.name);
    setLocalError(null);
  }, [node]);

  useEffect(() => {
    if (!node) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape" && !busy) onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [node, busy, onClose]);

  if (!node || typeof document === "undefined") return null;

  const displayError = localError ?? error;

  const handleSubmit = async (ev: FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    if (busy) return;
    const trimmed = name.trim();
    if (!trimmed) {
      setLocalError("请输入新的副本名称");
      return;
    }
    setLocalError(null);
    await onConfirm(node.id, trimmed);
  };

  return createPortal(
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 p-4 backdrop-blur-[2px]"
      onClick={() => {
        if (!busy) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={dict.speedTest.renameCloneTitle}
        data-testid="rename-clone-modal"
        onClick={(e) => e.stopPropagation()}
        className="cc-surface w-full max-w-md rounded-2xl border border-[var(--line-strong)] p-5 shadow-2xl"
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-[var(--accent-soft)] text-[var(--accent)]">
              <Pencil className="h-4 w-4" />
            </span>
            <h3 className="text-sm font-semibold text-[var(--text)]">
              {dict.speedTest.renameCloneTitle}
            </h3>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={onClose}
            aria-label={dict.common.cancel}
            className="rounded-lg p-1 text-[var(--muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text)]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="mt-4 space-y-3">
          <input
            type="text"
            autoFocus
            disabled={busy}
            value={name}
            onChange={(e) => {
              setName(e.target.value);
              if (localError) setLocalError(null);
            }}
            placeholder={dict.speedTest.renameClonePlaceholder}
            className="w-full rounded-xl border border-[var(--line)] bg-[var(--card)] px-3 py-2 text-xs text-[var(--text)] outline-none focus:border-[var(--accent)]"
          />
          {displayError && (
            <div className="flex items-start gap-2 rounded-xl border border-[var(--red)]/45 bg-[var(--red-soft)] px-3 py-2 text-xs text-[var(--red)]">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{displayError}</span>
            </div>
          )}
          <div className="flex justify-end gap-2 pt-1">
            <button
              type="button"
              disabled={busy}
              onClick={onClose}
              className="rounded-xl border border-[var(--line)] bg-[var(--bg-elevated)] px-3.5 py-2 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text)]"
            >
              {dict.common.cancel}
            </button>
            <button
              type="submit"
              disabled={busy || !name.trim()}
              className="inline-flex items-center gap-1.5 rounded-xl bg-[var(--accent)] px-4 py-2 text-xs font-semibold text-[var(--accent-ink)] hover:opacity-90 disabled:opacity-50"
            >
              {busy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              <span>{busy ? dict.speedTest.chainSaving : dict.common.save}</span>
            </button>
          </div>
        </form>
      </div>
    </div>,
    document.body
  );
}

export interface DeleteCloneNodeModalProps {
  node: ProxyNode | null;
  dict: ReturnType<typeof useUiDict>;
  busy: boolean;
  onClose: () => void;
  onConfirm: (nodeId: string) => Promise<void>;
}

export function DeleteCloneNodeModal({
  node,
  dict,
  busy,
  onClose,
  onConfirm,
}: DeleteCloneNodeModalProps) {
  useEffect(() => {
    if (!node) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape" && !busy) onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [node, busy, onClose]);

  if (!node || typeof document === "undefined") return null;

  return createPortal(
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 p-4 backdrop-blur-[2px]"
      onClick={() => {
        if (!busy) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={dict.speedTest.deleteCloneConfirmTitle}
        data-testid="delete-clone-modal"
        onClick={(e) => e.stopPropagation()}
        className="cc-surface w-full max-w-md rounded-2xl border border-[var(--line-strong)] p-5 shadow-2xl"
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <span className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-[var(--red-soft)] text-[var(--red)]">
              <AlertTriangle className="h-4 w-4" />
            </span>
            <div className="min-w-0">
              <h3 className="text-sm font-semibold text-[var(--text)]">
                {dict.speedTest.deleteCloneConfirmTitle}
              </h3>
              <p
                title={node.name}
                className="mt-1 text-xs leading-relaxed text-[var(--text-secondary)]"
              >
                {formatI18nTemplate(dict.speedTest.deleteCloneConfirmDesc, {
                  name: formatNodeDisplayName(node.name),
                })}
              </p>
            </div>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={onClose}
            aria-label={dict.common.cancel}
            className="rounded-lg p-1 text-[var(--muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text)]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="mt-5 flex justify-end gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={onClose}
            className="rounded-xl border border-[var(--line)] bg-[var(--bg-elevated)] px-3.5 py-2 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text)]"
          >
            {dict.common.cancel}
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void onConfirm(node.id)}
            className="inline-flex items-center gap-1.5 rounded-xl bg-[var(--red)] px-4 py-2 text-xs font-semibold text-[var(--accent-ink)] hover:opacity-90 disabled:opacity-55"
          >
            {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Trash2 className="h-3.5 w-3.5" />}
            <span>{dict.speedTest.menuDeleteClone}</span>
          </button>
        </div>
      </div>
    </div>,
    document.body
  );
}
