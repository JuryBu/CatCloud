import { Check, Layers, Plus, RefreshCw } from "lucide-react";
import {
  type JSX,
  type MouseEvent as ReactMouseEvent,
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { createPortal } from "react-dom";
import {
  type MultiGroup,
  type ProxyNode,
  catcloudApi,
  formatErrorMessage,
} from "../api/tauri";
import { normalizeUiLanguage, useUiDict } from "../i18n";
import { appActions, appStore, useAppSelector } from "../store/appStore";
import { collectReferencedFrontGroupIds } from "../utils/groupRole";
import { formatNodeDisplayName } from "../utils/regions";
import { formatGroupDisplayName } from "../utils/releaseUrl";
import {
  TITLE_BAR_SAFE_TOP_PX,
  isAnchorVisibleInScrollHierarchy,
} from "../utils/viewportVisibility";

interface PopoverPosition {
  left: number;
  width: number;
  maxHeight: number;
  placement: "bottom" | "top";
  top?: number;
  bottom?: number;
}

const POPOVER_MAX_HEIGHT = 296;
const POPOVER_WIDTH = 256;
const POPOVER_GAP = 6;
const VIEWPORT_PADDING = 8;
const TOP_PADDING = 44; // Reserve clearance for 36px frameless TitleBar + 8px gap

/* ============================================================================
 * Per-Group 650ms Coalesced Debouncer & Optimistic Mutation Coordinator
 * Shared by both GroupMembershipPopover and MultiGroupPage so rapid edits
 * (e.g. 8 adds/removes in 20ms) apply 0ms optimistic UI updates while
 * collapsing into a single `updateMultiGroupMembers` RPC per group:
 *   - Identical final member set vs. last confirmed baseline => 0 RPCs;
 *   - Edits arriving while an RPC is in-flight => queued and coalesced into
 *     one follow-up RPC after the in-flight call settles (no lost edits,
 *     no stale out-of-order overwrite);
 *   - Window `beforeunload` & exported `flushPendingGroupMemberUpdates`
 *     immediately flush pending edits so closing the window never drops work.
 * ============================================================================ */

export const GROUP_MEMBERS_DEBOUNCE_MS = 650;

export function dedupeMemberIds(ids: readonly string[]): string[] {
  return Array.from(new Set(ids));
}

export function areMemberSetsEqual(a: readonly string[], b: readonly string[]): boolean {
  const setA = new Set(a);
  const setB = new Set(b);
  if (setA.size !== setB.size) return false;
  for (const id of setA) {
    if (!setB.has(id)) return false;
  }
  return true;
}

export function clipFallbackIdsToMembers(
  memberIds: readonly string[],
  fallbackIds: readonly string[] | null | undefined
): string[] {
  if (!fallbackIds || fallbackIds.length === 0 || memberIds.length === 0) return [];
  const memberSet = new Set(memberIds);
  const seen = new Set<string>();
  const out: string[] = [];
  for (const id of fallbackIds) {
    if (memberSet.has(id) && !seen.has(id)) {
      seen.add(id);
      out.push(id);
    }
  }
  return out;
}

export interface GroupMembersUpdateOptions {
  immediate?: boolean;
  confirmedBaselineIds?: string[];
  onSuccess?: (saved: MultiGroup, meta: { coalescedCount: number }) => void;
  onError?: (err: unknown, rollbackIds: string[]) => void;
  onSettled?: () => void;
  onOptimisticSync?: (
    groupId: string,
    optimisticIds: string[],
    optimisticFallbackIds?: string[]
  ) => void;
  onAuthoritativeSync?: (saved: MultiGroup, preserveOptimisticMembers: boolean) => void;
  onRollbackSync?: (
    groupId: string,
    rollbackIds: string[],
    rollbackFallbackIds?: string[]
  ) => void;
}

export interface GroupMembersBatcherDeps {
  debounceMs?: number;
  getStoreGroupMembers: (groupId: string) => string[] | null;
  getStoreGroupFallbackMembers?: (groupId: string) => string[] | null;
  applyOptimisticMembers: (
    groupId: string,
    nextIds: string[],
    restoredFallbackIds?: string[]
  ) => void;
  applyAuthoritativeGroup: (saved: MultiGroup, preserveOptimisticMembers: boolean) => void;
  updateMultiGroupMembers: (groupId: string, memberNodeIds: string[]) => Promise<MultiGroup>;
}

interface GroupMembersBatchEntry {
  confirmedIds: string[];
  confirmedFallbackIds: string[];
  latestIds: string[];
  hasPending: boolean;
  timer: ReturnType<typeof setTimeout> | null;
  inFlight: boolean;
  flushRequested: boolean;
  intentVersion: number;
  pendingOpsCount: number;
  waiters: Array<(ok: boolean) => void>;
  idleWaiters: Array<() => void>;
  onSettledCallbacks: Array<() => void>;
  onSuccess?: (saved: MultiGroup, meta: { coalescedCount: number }) => void;
  onError?: (err: unknown, rollbackIds: string[]) => void;
  authoritativeSyncListeners: Set<(saved: MultiGroup, preserveOptimisticMembers: boolean) => void>;
  rollbackSyncListeners: Set<
    (groupId: string, rollbackIds: string[], rollbackFallbackIds?: string[]) => void
  >;
}

export interface GroupMembersBatcher {
  schedule: (
    groupId: string,
    nextMemberIds: string[],
    options?: GroupMembersUpdateOptions
  ) => Promise<boolean>;
  flush: (groupId?: string) => Promise<void>;
  cancel: (groupId: string) => void;
  getPendingIds: (groupId: string) => string[] | null;
  hasPending: (groupId?: string) => boolean;
}

export function createGroupMembersBatcher(deps: GroupMembersBatcherDeps): GroupMembersBatcher {
  const debounceMs = deps.debounceMs ?? GROUP_MEMBERS_DEBOUNCE_MS;
  const entries = new Map<string, GroupMembersBatchEntry>();

  const finishEntryIfIdle = (groupId: string, entry: GroupMembersBatchEntry): void => {
    if (entries.get(groupId) !== entry) return;
    if (!entry.inFlight && !entry.hasPending && entry.timer === null) {
      const idle = entry.idleWaiters.splice(0);
      entries.delete(groupId);
      for (const resolveIdle of idle) resolveIdle();
    }
  };

  const pump = async (groupId: string): Promise<void> => {
    const entry = entries.get(groupId);
    if (!entry) return;
    if (entry.inFlight) return;
    if (!entry.hasPending) {
      entry.flushRequested = false;
      finishEntryIfIdle(groupId, entry);
      return;
    }
    if (entry.timer !== null && !entry.flushRequested) {
      return;
    }

    if (entry.timer !== null) {
      clearTimeout(entry.timer);
      entry.timer = null;
    }
    entry.flushRequested = false;

    // Skip RPC completely when coalesced edits return to the exact server-confirmed set
    if (areMemberSetsEqual(entry.latestIds, entry.confirmedIds)) {
      const alignedIds = [...entry.confirmedIds];
      const alignedFallbackIds = [...entry.confirmedFallbackIds];
      const waiters = entry.waiters.splice(0);
      const settled = entry.onSettledCallbacks.splice(0);
      const rollbackListeners = Array.from(entry.rollbackSyncListeners);
      entry.hasPending = false;
      entry.pendingOpsCount = 0;
      entry.latestIds = alignedIds;
      entry.onSuccess = undefined;
      entry.onError = undefined;
      entry.authoritativeSyncListeners.clear();
      entry.rollbackSyncListeners.clear();

      deps.applyOptimisticMembers(groupId, alignedIds, alignedFallbackIds);
      for (const cb of rollbackListeners) cb(groupId, alignedIds, alignedFallbackIds);
      for (const fn of settled) fn();
      for (const resolveWaiter of waiters) resolveWaiter(true);
      finishEntryIfIdle(groupId, entry);
      return;
    }

    entry.inFlight = true;
    entry.hasPending = false;
    const targetIds = [...entry.latestIds];
    const dispatchedVersion = entry.intentVersion;
    const coalescedCount = Math.max(1, entry.pendingOpsCount);
    entry.pendingOpsCount = 0;

    const batchWaiters = entry.waiters.splice(0);
    const batchSettled = entry.onSettledCallbacks.splice(0);
    const batchOnSuccess = entry.onSuccess;
    const batchOnError = entry.onError;
    const batchAuthListeners = Array.from(entry.authoritativeSyncListeners);
    const batchRollbackListeners = Array.from(entry.rollbackSyncListeners);
    entry.onSuccess = undefined;
    entry.onError = undefined;
    entry.authoritativeSyncListeners.clear();
    entry.rollbackSyncListeners.clear();

    try {
      const saved = await deps.updateMultiGroupMembers(groupId, targetIds);
      if (entries.get(groupId) !== entry) {
        for (const resolveWaiter of batchWaiters) resolveWaiter(true);
        return;
      }

      entry.confirmedIds = dedupeMemberIds(saved.member_node_ids);
      entry.confirmedFallbackIds = clipFallbackIdsToMembers(
        entry.confirmedIds,
        saved.fallback_member_node_ids
      );
      const hasNewerIntent = entry.intentVersion !== dispatchedVersion || entry.hasPending;
      if (!hasNewerIntent) {
        entry.latestIds = [...entry.confirmedIds];
        deps.applyAuthoritativeGroup(saved, false);
        for (const cb of batchAuthListeners) cb(saved, false);
        batchOnSuccess?.(saved, { coalescedCount });
      } else {
        // Newer edits landed during in-flight RPC: preserve optimistic member list while
        // still accepting non-conflicting server metadata (e.g. active_node_id).
        deps.applyAuthoritativeGroup(saved, true);
        for (const cb of batchAuthListeners) cb(saved, true);
      }
      for (const resolveWaiter of batchWaiters) resolveWaiter(true);
    } catch (err) {
      if (entries.get(groupId) !== entry) {
        for (const resolveWaiter of batchWaiters) resolveWaiter(false);
        return;
      }

      const hasNewerIntent = entry.intentVersion !== dispatchedVersion || entry.hasPending;
      if (!hasNewerIntent) {
        const rollbackIds = [...entry.confirmedIds];
        const rollbackFallbackIds = [...entry.confirmedFallbackIds];
        entry.latestIds = rollbackIds;
        deps.applyOptimisticMembers(groupId, rollbackIds, rollbackFallbackIds);
        for (const cb of batchRollbackListeners) cb(groupId, rollbackIds, rollbackFallbackIds);
        batchOnError?.(err, rollbackIds);
      }
      for (const resolveWaiter of batchWaiters) resolveWaiter(false);
    } finally {
      entry.inFlight = false;
      for (const fn of batchSettled) fn();
      if (entries.get(groupId) === entry) {
        if (entry.hasPending && (entry.timer === null || entry.flushRequested)) {
          void pump(groupId);
        } else {
          finishEntryIfIdle(groupId, entry);
        }
      }
    }
  };

  const schedule = (
    groupId: string,
    nextMemberIds: string[],
    options?: GroupMembersUpdateOptions
  ): Promise<boolean> => {
    let entry = entries.get(groupId);
    if (!entry) {
      const baseline =
        options?.confirmedBaselineIds ?? deps.getStoreGroupMembers(groupId) ?? [];
      const baselineIds = dedupeMemberIds(baseline);
      const baselineFallbacks = clipFallbackIdsToMembers(
        baselineIds,
        deps.getStoreGroupFallbackMembers?.(groupId) ?? []
      );
      entry = {
        confirmedIds: baselineIds,
        confirmedFallbackIds: baselineFallbacks,
        latestIds: [...baselineIds],
        hasPending: false,
        timer: null,
        inFlight: false,
        flushRequested: false,
        intentVersion: 0,
        pendingOpsCount: 0,
        waiters: [],
        idleWaiters: [],
        onSettledCallbacks: [],
        authoritativeSyncListeners: new Set(),
        rollbackSyncListeners: new Set(),
      };
      entries.set(groupId, entry);
    }

    const uniqueNext = dedupeMemberIds(nextMemberIds);
    entry.latestIds = uniqueNext;
    entry.hasPending = true;
    entry.intentVersion += 1;
    entry.pendingOpsCount += 1;

    if (options?.onSuccess) entry.onSuccess = options.onSuccess;
    if (options?.onError) entry.onError = options.onError;
    if (options?.onSettled) entry.onSettledCallbacks.push(options.onSettled);
    if (options?.onAuthoritativeSync) {
      entry.authoritativeSyncListeners.add(options.onAuthoritativeSync);
    }
    if (options?.onRollbackSync) {
      entry.rollbackSyncListeners.add(options.onRollbackSync);
    }

    // Immediate 0ms optimistic UI update: merge confirmed fallback baseline with current store
    // fallbacks before clipping to `uniqueNext` so removing and re-adding a fallback member inside
    // the 650ms debounce window restores its fallback role immediately without visual flicker or
    // empty-fallback overwrite.
    const currentStoreFallbacks = deps.getStoreGroupFallbackMembers?.(groupId) ?? [];
    const optimisticFallbackIds = clipFallbackIdsToMembers(uniqueNext, [
      ...entry.confirmedFallbackIds,
      ...currentStoreFallbacks,
    ]);
    deps.applyOptimisticMembers(groupId, [...uniqueNext], optimisticFallbackIds);
    options?.onOptimisticSync?.(groupId, [...uniqueNext], optimisticFallbackIds);

    if (entry.timer !== null) {
      clearTimeout(entry.timer);
      entry.timer = null;
    }

    const resultPromise = new Promise<boolean>((resolve) => {
      entry!.waiters.push(resolve);
    });

    if (options?.immediate) {
      entry.flushRequested = true;
      void pump(groupId);
    } else {
      entry.timer = setTimeout(() => {
        if (entries.get(groupId) === entry) {
          entry.timer = null;
          void pump(groupId);
        }
      }, debounceMs);
    }

    return resultPromise;
  };

  const flush = async (groupId?: string): Promise<void> => {
    const targetIds = groupId ? [groupId] : Array.from(entries.keys());
    await Promise.all(
      targetIds.map(async (gid) => {
        const entry = entries.get(gid);
        if (!entry) return;
        if (entry.timer !== null) {
          clearTimeout(entry.timer);
          entry.timer = null;
        }
        entry.flushRequested = true;
        if (!entry.inFlight) {
          void pump(gid);
        }
        const active = entries.get(gid);
        if (active) {
          await new Promise<void>((resolve) => {
            active.idleWaiters.push(resolve);
          });
        }
      })
    );
  };

  const cancel = (groupId: string): void => {
    const entry = entries.get(groupId);
    if (!entry) return;
    if (entry.timer !== null) {
      clearTimeout(entry.timer);
      entry.timer = null;
    }
    entries.delete(groupId);
    const settled = entry.onSettledCallbacks.splice(0);
    const waiters = entry.waiters.splice(0);
    const idle = entry.idleWaiters.splice(0);
    for (const fn of settled) fn();
    for (const resolveWaiter of waiters) resolveWaiter(false);
    for (const resolveIdle of idle) resolveIdle();
  };

  const getPendingIds = (groupId: string): string[] | null => {
    const entry = entries.get(groupId);
    if (!entry || (!entry.hasPending && !entry.inFlight)) return null;
    return [...entry.latestIds];
  };

  const hasPending = (groupId?: string): boolean => {
    if (groupId !== undefined) {
      const entry = entries.get(groupId);
      return Boolean(entry && (entry.hasPending || entry.inFlight));
    }
    for (const entry of entries.values()) {
      if (entry.hasPending || entry.inFlight) return true;
    }
    return false;
  };

  return { schedule, flush, cancel, getPendingIds, hasPending };
}

const defaultGroupMembersBatcher = createGroupMembersBatcher({
  debounceMs: GROUP_MEMBERS_DEBOUNCE_MS,
  getStoreGroupMembers: (groupId) => {
    const grp = appStore.getState().groups.find((g) => g.id === groupId);
    return grp ? grp.member_node_ids : null;
  },
  getStoreGroupFallbackMembers: (groupId) => {
    const grp = appStore.getState().groups.find((g) => g.id === groupId);
    return grp ? (grp.fallback_member_node_ids ?? []) : null;
  },
  applyOptimisticMembers: (groupId, nextIds, restoredFallbackIds) => {
    appActions.syncGroups(
      appStore.getState().groups.map((g) =>
        g.id === groupId
          ? {
              ...g,
              member_node_ids: [...nextIds],
              fallback_member_node_ids:
                restoredFallbackIds !== undefined
                  ? clipFallbackIdsToMembers(nextIds, restoredFallbackIds)
                  : clipFallbackIdsToMembers(nextIds, g.fallback_member_node_ids),
            }
          : g
      )
    );
  },
  applyAuthoritativeGroup: (saved, preserveOptimisticMembers) => {
    appActions.syncGroups(
      appStore.getState().groups.map((g) =>
        g.id === saved.id
          ? preserveOptimisticMembers
            ? {
                ...saved,
                member_node_ids: g.member_node_ids,
                fallback_member_node_ids: clipFallbackIdsToMembers(
                  g.member_node_ids,
                  saved.fallback_member_node_ids
                ),
              }
            : saved
          : g
      )
    );
  },
  updateMultiGroupMembers: (groupId, memberNodeIds) =>
    catcloudApi.updateMultiGroupMembers(groupId, memberNodeIds),
});

export function scheduleGroupMembersUpdate(
  groupId: string,
  nextMemberIds: string[],
  options?: GroupMembersUpdateOptions
): Promise<boolean> {
  return defaultGroupMembersBatcher.schedule(groupId, nextMemberIds, options);
}

export function flushPendingGroupMemberUpdates(groupId?: string): Promise<void> {
  return defaultGroupMembersBatcher.flush(groupId);
}

export function cancelPendingGroupMemberUpdates(groupId: string): void {
  defaultGroupMembersBatcher.cancel(groupId);
}

export function getPendingGroupMemberIds(groupId: string): string[] | null {
  return defaultGroupMembersBatcher.getPendingIds(groupId);
}

const flushAllOnBeforeUnload = (): void => {
  void flushPendingGroupMemberUpdates();
};

if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
  window.addEventListener("beforeunload", flushAllOnBeforeUnload);
}

export function enqueueGroupMembershipToggle(
  groupId: string,
  node: ProxyNode,
  desiredInGroup: boolean,
  formatGroupName: (name: string) => string,
  onSettled?: () => void
): Promise<boolean> {
  const storeState = appStore.getState();
  const currentGroup = storeState.groups.find((g) => g.id === groupId);
  if (!currentGroup) {
    onSettled?.();
    return Promise.resolve(false);
  }

  const currentMembers =
    getPendingGroupMemberIds(groupId) ?? currentGroup.member_node_ids;
  const wasActiveNode =
    !desiredInGroup &&
    (currentGroup.active_node_id === node.id ||
      (storeState.runtime.route_mode !== "single" &&
        storeState.runtime.active_group_id === groupId &&
        storeState.runtime.active_node_id === node.id));

  const nextMembers = desiredInGroup
    ? dedupeMemberIds([...currentMembers, node.id])
    : currentMembers.filter((id) => id !== node.id);

  const groupDisplayName = formatGroupName(currentGroup.name);
  const nodeDisplayName = formatNodeDisplayName(node.name);

  return scheduleGroupMembersUpdate(groupId, nextMembers, {
    onSettled,
    onSuccess: (updated, { coalescedCount }) => {
      if (coalescedCount > 1) {
        appActions.showToast(
          `已更新「${groupDisplayName}」成员（共 ${updated.member_node_ids.length} 个节点）`,
          "ok"
        );
      } else if (desiredInGroup) {
        appActions.showToast(`已将「${nodeDisplayName}」加入「${groupDisplayName}」`, "ok");
      } else if (wasActiveNode) {
        appActions.showToast(
          updated.member_node_ids.length > 0
            ? `已将当前在用节点「${nodeDisplayName}」移出「${groupDisplayName}」，多选组将自动切换至其它可用节点`
            : `已将当前在用节点「${nodeDisplayName}」移出「${groupDisplayName}」，该组现已无可用节点，请及时补充节点`,
          "info",
          3800
        );
      } else {
        appActions.showToast(`已将「${nodeDisplayName}」移出「${groupDisplayName}」`, "info");
      }
    },
    onError: (err) => {
      appActions.showToast(
        `${desiredInGroup ? "加入" : "移出"}「${groupDisplayName}」失败：${formatErrorMessage(err)}`,
        "warn"
      );
    },
  });
}

export interface GroupMembershipPopoverProps {
  node: ProxyNode;
  variant?: "icon" | "pill";
  formatGroupName?: (name: string) => string;
  className?: string;
}

export function GroupMembershipPopover({
  node,
  variant = "icon",
  formatGroupName = formatGroupDisplayName,
  className = "",
}: GroupMembershipPopoverProps): JSX.Element | null {
  const groups = useAppSelector((s) => s.groups);
  const nodes = useAppSelector((s) => s.nodes);
  const runtime = useAppSelector((s) => s.runtime);
  const activeNav = useAppSelector((s) => s.activeNav);
  const workspaceTab = useAppSelector((s) => s.sessionDrafts.nodesWorkspace.tab);
  const uiLang = normalizeUiLanguage(
    useAppSelector((s) => s.config.personalization.ui_language)
  );
  const dict = useUiDict(uiLang);
  const popoverId = useId();

  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const popoverRef = useRef<HTMLDivElement | null>(null);
  const mountedRef = useRef(true);

  const [open, setOpen] = useState(false);
  const [popoverPos, setPopoverPos] = useState<PopoverPosition | null>(null);
  const [pendingGroupCounts, setPendingGroupCounts] = useState<
    Record<string, number>
  >({});
  const [confirmRemoveGroupId, setConfirmRemoveGroupId] = useState<string | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const joinedGroups = useMemo(
    () => groups.filter((g) => g.member_node_ids.includes(node.id)),
    [groups, node.id]
  );

  const joinedGroupIdSet = useMemo(
    () => new Set(joinedGroups.map((g) => g.id)),
    [joinedGroups]
  );

  const referencedFrontIds = useMemo(
    () => collectReferencedFrontGroupIds(nodes),
    [nodes]
  );

  const isTriggerHidden = useCallback((): boolean => {
    const trigger = triggerRef.current;
    if (!trigger || !trigger.isConnected) return true;
    if (trigger.offsetParent === null) return true;
    return !isAnchorVisibleInScrollHierarchy(trigger, TITLE_BAR_SAFE_TOP_PX);
  }, []);

  const computePosition = useCallback((): PopoverPosition | null => {
    const trigger = triggerRef.current;
    if (!trigger || !trigger.isConnected || typeof window === "undefined") return null;
    if (trigger.offsetParent === null) return null;

    // Close automatically when trigger hides or scrolls outside any clipping ancestor / under TitleBar
    if (!isAnchorVisibleInScrollHierarchy(trigger, TITLE_BAR_SAFE_TOP_PX)) {
      return null;
    }

    const rect = trigger.getBoundingClientRect();
    const vw = window.innerWidth;
    const vh = window.innerHeight;

    const width = Math.min(POPOVER_WIDTH, Math.max(196, vw - VIEWPORT_PADDING * 2));
    const estimatedHeight = Math.min(
      POPOVER_MAX_HEIGHT,
      Math.max(84, groups.length * 42 + 44)
    );

    const spaceBelow = Math.max(0, vh - rect.bottom - POPOVER_GAP - VIEWPORT_PADDING);
    const spaceAbove = Math.max(0, rect.top - POPOVER_GAP - TOP_PADDING);
    const shouldOpenUpward = spaceBelow < estimatedHeight && spaceAbove > spaceBelow;
    const maxViewportSpan = Math.max(72, vh - TOP_PADDING - VIEWPORT_PADDING);

    // Right-align to trigger button so row actions stay visually anchored
    let left = rect.right - width;
    if (left < VIEWPORT_PADDING) {
      left = VIEWPORT_PADDING;
    }
    if (left + width > vw - VIEWPORT_PADDING) {
      left = Math.max(VIEWPORT_PADDING, vw - VIEWPORT_PADDING - width);
    }

    if (shouldOpenUpward) {
      const maxHeight = Math.min(
        maxViewportSpan,
        Math.min(POPOVER_MAX_HEIGHT, Math.max(88, spaceAbove))
      );
      const rawBottom = vh - rect.top + POPOVER_GAP;
      const bottom = Math.max(
        VIEWPORT_PADDING,
        Math.min(rawBottom, vh - TOP_PADDING - maxHeight)
      );
      return {
        left,
        width,
        maxHeight,
        placement: "top",
        bottom,
      };
    }

    const maxHeight = Math.min(
      maxViewportSpan,
      Math.min(POPOVER_MAX_HEIGHT, Math.max(88, spaceBelow))
    );
    const rawTop = rect.bottom + POPOVER_GAP;
    const top = Math.max(
      TOP_PADDING,
      Math.min(rawTop, vh - VIEWPORT_PADDING - maxHeight)
    );
    return {
      left,
      width,
      maxHeight,
      placement: "bottom",
      top,
    };
  }, [groups.length]);

  const closePopover = useCallback((restoreFocus = false) => {
    setOpen(false);
    setConfirmRemoveGroupId(null);
    if (restoreFocus) {
      triggerRef.current?.focus();
    }
  }, []);

  const openPopover = useCallback(() => {
    const pos = computePosition();
    if (!pos) return;
    setPopoverPos(pos);
    setOpen(true);
  }, [computePosition]);

  // Close if all groups were deleted while open
  useEffect(() => {
    if (open && groups.length === 0) {
      setOpen(false);
    }
  }, [open, groups.length]);

  // Close when switching routes or workspace tabs hides the trigger element (e.g. CSS `hidden` keep-alive)
  useEffect(() => {
    if (!open) return;
    if (isTriggerHidden()) {
      setOpen(false);
    }
  }, [open, activeNav, workspaceTab, isTriggerHidden]);

  // Keep horizontal alignment clamped after actual render
  useLayoutEffect(() => {
    if (!open || !popoverPos || !popoverRef.current || typeof window === "undefined") {
      return;
    }
    const menuRect = popoverRef.current.getBoundingClientRect();
    const vw = window.innerWidth;
    if (menuRect.right > vw - VIEWPORT_PADDING) {
      const clampedLeft = Math.max(
        VIEWPORT_PADDING,
        vw - VIEWPORT_PADDING - menuRect.width
      );
      if (Math.abs(clampedLeft - popoverPos.left) > 1) {
        setPopoverPos((prev) => (prev ? { ...prev, left: clampedLeft } : prev));
      }
    }
  }, [open, popoverPos]);

  // Outside click, Escape, scroll/resize repositioning, visibility/tab hide & window blur close
  useEffect(() => {
    if (!open) return;

    if (isTriggerHidden()) {
      setOpen(false);
      return;
    }

    const handlePointerDown = (ev: MouseEvent) => {
      const target = ev.target as Node | null;
      if (!target) return;
      if (triggerRef.current?.contains(target)) return;
      if (popoverRef.current?.contains(target)) return;
      closePopover(false);
    };

    const handleKeyDown = (ev: globalThis.KeyboardEvent) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        ev.stopPropagation();
        closePopover(true);
      }
    };

    const handleScrollOrResize = (ev: Event) => {
      if (ev.type === "scroll") {
        const target = ev.target as Node | null;
        if (target && popoverRef.current?.contains(target)) {
          return;
        }
      }
      if (isTriggerHidden()) {
        setOpen(false);
        return;
      }
      const nextPos = computePosition();
      if (!nextPos) {
        closePopover(false);
      } else {
        setPopoverPos(nextPos);
      }
    };

    const handleWindowBlur = () => {
      closePopover(false);
    };

    const handleVisibilityChange = () => {
      if (document.visibilityState !== "visible" || isTriggerHidden()) {
        setOpen(false);
      }
    };

    const triggerEl = triggerRef.current;
    const resizeObserver =
      triggerEl && typeof ResizeObserver !== "undefined"
        ? new ResizeObserver(() => {
            if (isTriggerHidden()) {
              setOpen(false);
            }
          })
        : null;
    if (triggerEl && resizeObserver) {
      resizeObserver.observe(triggerEl);
    }

    const intersectionObserver =
      triggerEl && typeof IntersectionObserver !== "undefined"
        ? new IntersectionObserver((entries) => {
            const entry = entries[0];
            if (!entry || !entry.isIntersecting || isTriggerHidden()) {
              setOpen(false);
            }
          })
        : null;
    if (triggerEl && intersectionObserver) {
      intersectionObserver.observe(triggerEl);
    }

    document.addEventListener("mousedown", handlePointerDown, true);
    document.addEventListener("keydown", handleKeyDown, true);
    document.addEventListener("visibilitychange", handleVisibilityChange);
    window.addEventListener("resize", handleScrollOrResize);
    window.addEventListener("scroll", handleScrollOrResize, true);
    window.addEventListener("blur", handleWindowBlur);
    return () => {
      resizeObserver?.disconnect();
      intersectionObserver?.disconnect();
      document.removeEventListener("mousedown", handlePointerDown, true);
      document.removeEventListener("keydown", handleKeyDown, true);
      document.removeEventListener("visibilitychange", handleVisibilityChange);
      window.removeEventListener("resize", handleScrollOrResize);
      window.removeEventListener("scroll", handleScrollOrResize, true);
      window.removeEventListener("blur", handleWindowBlur);
    };
  }, [closePopover, computePosition, isTriggerHidden, open]);

  if (groups.length === 0) {
    return null;
  }

  const joinedCount = joinedGroups.length;
  const isJoinedAny = joinedCount > 0;
  const nodeDisplayName = formatNodeDisplayName(node.name);

  const triggerTitle = isJoinedAny
    ? `所属多选组（${joinedCount}）：${joinedGroups
        .map((g) => formatGroupName(g.name))
        .join("、")}（点击勾选或移出）`
    : `将「${nodeDisplayName}」加入多选组（点击任选组别）`;

  const triggerAriaLabel = isJoinedAny
    ? `管理「${nodeDisplayName}」所属多选组（已在 ${joinedCount} 个组）`
    : `将「${nodeDisplayName}」加入多选组`;

  const stopRowBubble = (ev: ReactMouseEvent<HTMLElement>) => {
    ev.stopPropagation();
  };

  const commitToggleGroup = (group: MultiGroup, desiredInGroup: boolean) => {
    setConfirmRemoveGroupId(null);
    setPendingGroupCounts((prev) => ({
      ...prev,
      [group.id]: (prev[group.id] ?? 0) + 1,
    }));

    enqueueGroupMembershipToggle(
      group.id,
      node,
      desiredInGroup,
      formatGroupName,
      () => {
        if (!mountedRef.current) return;
        setPendingGroupCounts((prev) => {
          const nextCount = (prev[group.id] ?? 1) - 1;
          if (nextCount <= 0) {
            const copy = { ...prev };
            delete copy[group.id];
            return copy;
          }
          return { ...prev, [group.id]: nextCount };
        });
      }
    );
  };

  const handleToggleGroup = (group: MultiGroup) => {
    const currentlyJoined = joinedGroupIdSet.has(group.id);
    const desiredInGroup = !currentlyJoined;
    const isActiveNodeHere =
      currentlyJoined &&
      (group.active_node_id === node.id ||
        (runtime.route_mode !== "single" &&
          runtime.active_group_id === group.id &&
          runtime.active_node_id === node.id));

    if (!desiredInGroup && isActiveNodeHere) {
      setConfirmRemoveGroupId((prev) => (prev === group.id ? null : group.id));
      return;
    }

    commitToggleGroup(group, desiredInGroup);
  };

  return (
    <span
      className={`relative inline-flex shrink-0 ${variant === "icon" ? "pr-1 pt-1" : ""} ${className}`}
      onMouseDown={stopRowBubble}
      onClick={stopRowBubble}
    >
      <button
        ref={triggerRef}
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? popoverId : undefined}
        aria-label={triggerAriaLabel}
        title={triggerTitle}
        onMouseDown={(ev) => {
          ev.stopPropagation();
        }}
        onClick={(ev) => {
          ev.stopPropagation();
          if (open) {
            closePopover(false);
          } else {
            openPopover();
          }
        }}
        className={
          variant === "pill"
            ? `inline-flex shrink-0 cursor-pointer items-center gap-1 whitespace-nowrap rounded-lg border px-2 py-1 text-[11px] font-medium transition-colors ${
                open
                  ? "border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)] ring-1 ring-[var(--accent)]/30"
                  : isJoinedAny
                    ? "border-[var(--green)]/55 bg-[var(--green-soft)] text-[var(--green)] hover:opacity-85"
                    : "border-[var(--line-strong)] bg-[var(--bg-elevated)] text-[var(--text)] hover:border-[var(--accent)] hover:text-[var(--accent)]"
              }`
            : `relative inline-flex shrink-0 cursor-pointer items-center justify-center rounded-lg border p-1 transition-colors ${
                open
                  ? "border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)] ring-1 ring-[var(--accent)]/30"
                  : isJoinedAny
                    ? "border-[var(--green)]/50 bg-[var(--green-soft)] text-[var(--green)] hover:border-[var(--green)]"
                    : "border-[var(--line)] bg-[var(--bg-elevated)] text-[var(--muted)] hover:border-[var(--accent)] hover:text-[var(--accent)]"
              }`
        }
      >
        {isJoinedAny ? (
          <Check className="h-3 w-3 shrink-0" aria-hidden="true" />
        ) : (
          <Plus className="h-3 w-3 shrink-0" aria-hidden="true" />
        )}
        {variant === "pill" ? (
          <span>
            {joinedCount >= 2
              ? `已在 ${joinedCount} 组`
              : joinedCount === 1
                ? "已在组"
                : "加组"}
          </span>
        ) : (
          joinedCount >= 2 && (
            <span
              className="pointer-events-none absolute -right-1 -top-1 inline-flex h-3.5 min-w-[14px] items-center justify-center rounded-full bg-[var(--green)] px-1 cc-mono text-[9px] font-bold leading-none text-[var(--accent-ink)] shadow-xs"
              aria-hidden="true"
            >
              {joinedCount}
            </span>
          )
        )}
      </button>

      {open &&
        popoverPos &&
        typeof document !== "undefined" &&
        createPortal(
          <div
            ref={popoverRef}
            id={popoverId}
            role="menu"
            aria-label={`选择「${nodeDisplayName}」所属多选组`}
            onMouseDown={(ev) => {
              ev.stopPropagation();
            }}
            onClick={(ev) => {
              ev.stopPropagation();
            }}
            className="fixed z-[9999] flex flex-col overflow-hidden rounded-xl border border-[var(--line-strong)] bg-[var(--surface)] text-[var(--text)]"
            style={{
              left: `${popoverPos.left}px`,
              top: popoverPos.placement === "bottom" ? `${popoverPos.top}px` : undefined,
              bottom: popoverPos.placement === "top" ? `${popoverPos.bottom}px` : undefined,
              width: `${popoverPos.width}px`,
              maxHeight: `${popoverPos.maxHeight}px`,
              boxShadow: "var(--shadow-popover)",
            }}
          >
            {/* Compact Header */}
            <div className="flex items-center justify-between gap-2 border-b border-[var(--line)] bg-[var(--bg-elevated)]/70 px-2.5 py-2">
              <div className="flex min-w-0 items-center gap-1.5">
                <Layers className="h-3.5 w-3.5 shrink-0 text-[var(--accent)]" />
                <span className="truncate text-[11px] font-semibold text-[var(--text)]">
                  加入 / 移出多选组
                </span>
              </div>
              <span className="cc-mono shrink-0 rounded-full bg-[var(--card)] px-1.5 py-0.5 text-[10px] text-[var(--muted)]">
                {joinedCount}/{groups.length}
              </span>
            </div>

            {/* Group Checklist */}
            <div className="min-h-0 flex-1 space-y-0.5 overflow-y-auto overscroll-contain p-1">
              {groups.map((group) => {
                const checked = joinedGroupIdSet.has(group.id);
                const isRunningGroup =
                  runtime.route_mode !== "single" &&
                  runtime.active_group_id === group.id;
                const isActiveNodeHere =
                  checked &&
                  (group.active_node_id === node.id ||
                    (isRunningGroup && runtime.active_node_id === node.id));
                const isConfirmingRemove = checked && confirmRemoveGroupId === group.id;
                const isPending = (pendingGroupCounts[group.id] ?? 0) > 0;
                const displayName = formatGroupName(group.name);

                return (
                  <div key={group.id} className="space-y-1">
                    <button
                      type="button"
                      role="menuitemcheckbox"
                      aria-checked={checked}
                      onMouseDown={(ev) => {
                        ev.preventDefault();
                        ev.stopPropagation();
                      }}
                      onClick={(ev) => {
                        ev.stopPropagation();
                        handleToggleGroup(group);
                      }}
                      className={`flex w-full cursor-pointer items-center justify-between gap-2 rounded-lg px-2 py-1.5 text-left text-xs transition-colors ${
                        checked
                          ? "bg-[var(--green-soft)]/70 text-[var(--text)] hover:bg-[var(--green-soft)]"
                          : "text-[var(--text)] hover:bg-[var(--card-hover)]"
                      }`}
                    >
                      <div className="flex min-w-0 flex-1 items-center gap-2">
                        <span
                          className={`inline-flex h-4 w-4 shrink-0 items-center justify-center rounded border transition-colors ${
                            checked
                              ? "border-[var(--green)] bg-[var(--green)] text-[var(--accent-ink)]"
                              : "border-[var(--line-strong)] bg-[var(--bg-elevated)]"
                          }`}
                          aria-hidden="true"
                        >
                          {checked && <Check className="h-3 w-3 stroke-[2.5]" />}
                        </span>
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-1">
                            <span
                              className={`truncate text-xs ${
                                checked ? "font-semibold text-[var(--text)]" : "font-medium"
                              }`}
                              title={group.name}
                            >
                              {displayName}
                            </span>
                            {isRunningGroup && (
                              <span className="shrink-0 whitespace-nowrap rounded-full bg-[var(--accent-soft)] px-1.5 py-0.2 text-[9.5px] font-semibold text-[var(--accent)]">
                                当前运行
                              </span>
                            )}
                            {group.independent_routing && (
                              <span
                                title={
                                  runtime.route_mode === "single"
                                    ? dict.groups.indepPopoverSingleModeTip
                                    : dict.groups.indepPopoverGroupModeTip
                                }
                                className="shrink-0 whitespace-nowrap rounded-full bg-[var(--amber-soft)] px-1.5 py-0.2 text-[9.5px] font-semibold text-[var(--amber)]"
                              >
                                {dict.groups.indepBadge}
                              </span>
                            )}
                            {referencedFrontIds.has(group.id) && (
                              <span
                                title="链式前置池（被链式落地节点引用）"
                                className="shrink-0 whitespace-nowrap rounded-full bg-[var(--sky-soft)] px-1.5 py-0.2 text-[9.5px] font-semibold text-[var(--sky)]"
                              >
                                前置池
                              </span>
                            )}
                          </div>
                          {isActiveNodeHere && (
                            <div className="mt-0.5 text-[10px] text-[var(--amber)]">
                              {dict.groups.activeRemoveConfirmTip}
                            </div>
                          )}
                        </div>
                      </div>

                      <span className="inline-flex shrink-0 items-center gap-1 cc-mono text-[10px] text-[var(--muted)]">
                        {isPending && (
                          <RefreshCw className="h-2.5 w-2.5 animate-spin text-[var(--accent)]" />
                        )}
                        <span>{group.member_node_ids.length} 节点</span>
                      </span>
                    </button>

                    {isConfirmingRemove && (
                      <div
                        className="rounded-lg border border-[var(--amber)]/50 bg-[var(--amber-soft)] px-2.5 py-2 text-[10.5px]"
                        onMouseDown={(ev) => ev.stopPropagation()}
                        onClick={(ev) => ev.stopPropagation()}
                      >
                        <p className="leading-snug text-[var(--text)]">
                          {dict.groups.removeActiveProtectedHint}
                        </p>
                        <div className="mt-1.5 flex items-center justify-end gap-1.5">
                          <button
                            type="button"
                            onClick={(ev) => {
                              ev.stopPropagation();
                              setConfirmRemoveGroupId(null);
                            }}
                            className="rounded-md border border-[var(--line)] bg-[var(--card)] px-2 py-0.5 text-[10px] font-medium text-[var(--text-secondary)] hover:text-[var(--text)]"
                          >
                            {dict.common.cancel}
                          </button>
                          <button
                            type="button"
                            onClick={(ev) => {
                              ev.stopPropagation();
                              commitToggleGroup(group, false);
                            }}
                            className="rounded-md bg-[var(--amber)] px-2 py-0.5 text-[10px] font-semibold text-[var(--accent-ink)] hover:opacity-90"
                          >
                            {dict.common.confirm}
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>,
          document.body
        )}
    </span>
  );
}
