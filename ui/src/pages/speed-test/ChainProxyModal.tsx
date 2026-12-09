import {
  AlertTriangle,
  Check,
  Copy,
  Layers,
  Link2,
  Link2Off,
  Loader2,
  Pencil,
  Search,
  Server,
  Trash2,
  X,
} from "lucide-react";
import { type FormEvent, useEffect, useMemo, useState } from "react";
import { createPortal } from "react-dom";
import type {
  ChainDialerTarget,
  MultiGroup,
  ProbeSnapshot,
  ProxyNode,
} from "../../api/tauri";
import { formatI18nTemplate, type useUiDict } from "../../i18n";
import { getRegionLabel, resolveNodeRegionCode } from "../../utils/regions";
import { formatGroupDisplayName } from "../../utils/releaseUrl";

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
  if (!node || !node.chain_dialer) {
    return { depth: 0, hitsBlockedOrCycle: false };
  }
  visited.add(nodeId);
  const nextIds =
    node.chain_dialer.kind === "node"
      ? [node.chain_dialer.node_id]
      : (groupById.get(node.chain_dialer.group_id)?.member_node_ids ?? []).filter(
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
  const [cloneName, setCloneName] = useState<string>("");
  const [addToGroupIds, setAddToGroupIds] = useState<string[]>([]);
  const [localError, setLocalError] = useState<string | null>(null);

  const primaryNode = targetNodes[0] ?? null;
  const targetIdSet = useMemo(
    () => new Set(targetNodes.map((n) => n.id)),
    [targetNodes]
  );

  const nodeById = useMemo(() => {
    const map = new Map<string, ProxyNode>();
    for (const n of allNodes) map.set(n.id, n);
    return map;
  }, [allNodes]);

  const groupById = useMemo(() => {
    const map = new Map<string, MultiGroup>();
    for (const g of groups) map.set(g.id, g);
    return map;
  }, [groups]);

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
      if (!n.enabled || !n.chain_dialer) continue;
      if (n.chain_dialer.kind === "node") {
        addEdge(n.chain_dialer.node_id, n.id);
      } else {
        const grp = groupById.get(n.chain_dialer.group_id);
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
  }, [mode, allNodes, groupById, targetNodes]);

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
    return groups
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
        };
      })
      .filter(
        (item): item is { group: MultiGroup; enabledCount: number; activeName: string | null } =>
          item !== null
      );
  }, [groups, mode, targetIdSet, nodeById, groupById, maxUpstreamDepth]);

  const filteredRelayNodes = useMemo(() => {
    const q = nodeSearch.trim().toLowerCase();
    if (!q) return eligibleRelayNodes;
    return eligibleRelayNodes.filter((n) => {
      const regCode = resolveNodeRegionCode(n);
      const regLabel = getRegionLabel(regCode);
      const subName = subNameById.get(n.sub_id) ?? "";
      return `${n.name} ${regCode} ${regLabel} ${subName} ${n.protocol}`.toLowerCase().includes(q);
    });
  }, [eligibleRelayNodes, nodeSearch, subNameById]);

  // Hydrate initial state whenever the modal opens
  useEffect(() => {
    if (!open) return;
    setNodeSearch("");
    setLocalError(null);
    setAddToGroupIds([]);

    const existing = targetNodes.length === 1 ? (targetNodes[0]?.chain_dialer ?? null) : null;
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

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape" && !busy) {
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, busy, onClose]);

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

  const handleSubmit = async (ev: FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    if (busy) return;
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
    (choice === "node" && !selectedRelayNodeId) ||
    (choice === "group" && !selectedRelayGroupId) ||
    (mode === "clone" && !cloneName.trim());

  const title =
    mode === "clone" ? dict.speedTest.chainModalCloneTitle : dict.speedTest.chainModalBindTitle;
  const subtitle =
    mode === "clone"
      ? dict.speedTest.chainModalCloneDesc
      : targetNodes.length === 1 && primaryNode
        ? formatI18nTemplate(dict.speedTest.chainModalBindDescSingle, { name: primaryNode.name })
        : formatI18nTemplate(dict.speedTest.chainModalBindDescBatch, { count: targetNodes.length });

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
            disabled={busy}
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

            {/* 3-Way Mode Selector */}
            <div className="grid grid-cols-3 gap-1.5 rounded-xl border border-[var(--line)] bg-[var(--bg-elevated)] p-1">
              <button
                type="button"
                data-testid="chain-mode-node"
                disabled={busy}
                onClick={() => {
                  setChoice("node");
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
                <div className="relative">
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
              </div>
            )}

            {/* Option 2: Static Non-Empty Multi-Group Picker */}
            {choice === "group" && (
              <div className="space-y-2">
                <p className="text-[11px] text-[var(--muted)]">
                  {dict.speedTest.chainGroupFilterHint}
                </p>
                <div className="max-h-52 space-y-1 overflow-y-auto rounded-xl border border-[var(--line)] bg-[var(--bg-elevated)]/65 p-1.5">
                  {eligibleRelayGroups.length === 0 ? (
                    <div className="px-3 py-6 text-center text-[11px] leading-relaxed text-[var(--muted)]">
                      {dict.speedTest.chainNoStaticGroups}
                    </div>
                  ) : (
                    eligibleRelayGroups.map(({ group, enabledCount, activeName }) => {
                      const active = selectedRelayGroupId === group.id;
                      const displayName = formatGroupDisplayName(group.name);
                      return (
                        <button
                          key={group.id}
                          type="button"
                          disabled={busy}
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
                                <div className="truncate text-[10px] text-[var(--muted)]">
                                  当前在用：{activeName}
                                </div>
                              )}
                            </div>
                          </div>
                          <span className="cc-mono shrink-0 rounded-full bg-[var(--card)] px-2 py-0.5 text-[10px] text-[var(--muted)]">
                            {enabledCount} 节点
                          </span>
                        </button>
                      );
                    })
                  )}
                </div>
              </div>
            )}

            {/* Option 3: Clear / No Relay Notice */}
            {choice === "clear" && (
              <div className="rounded-xl border border-[var(--line)] bg-[var(--bg-elevated)]/75 px-3.5 py-3 text-xs leading-relaxed text-[var(--text-secondary)]">
                {mode === "clone"
                  ? "副本将先不绑定前置接力，创建后可随时在「节点与测速」列表中点击「设置前置接力」补充。"
                  : "清除前置接力后，所选节点将恢复普通直连，并在开启国内 443 提速时照常按智能规则参与提速。"}
              </div>
            )}

            {/* Optional: Also Add Cloned Node to Multi-Groups */}
            {mode === "clone" && groups.length > 0 && (
              <div className="space-y-1.5">
                <span className="block text-[11px] font-medium text-[var(--text-secondary)]">
                  {dict.speedTest.chainCloneGroupsLabel}
                </span>
                <div className="flex flex-wrap gap-1.5">
                  {groups.map((grp) => {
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
              disabled={busy}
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
              <p className="mt-1 text-xs leading-relaxed text-[var(--text-secondary)]">
                {formatI18nTemplate(dict.speedTest.deleteCloneConfirmDesc, { name: node.name })}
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
