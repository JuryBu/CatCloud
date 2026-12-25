import type { CoreRuntimeInfo, MultiGroup, ProxyNode } from "../api/types";
import {
  type ChainDialerGroupRef,
  type ChainDialerNodeRef,
  getEffectiveChainDialerTarget,
} from "./subscriptionAvailability.ts";

export type FrontRefNodeInput = Pick<ProxyNode, "chain_dialer"> & {
  id?: string;
  name?: string | null;
  sub_id?: string | null;
  enabled?: boolean;
  raw_config?: unknown;
};

export interface FrontGroupReferenceIndex<TNode extends FrontRefNodeInput = FrontRefNodeInput> {
  /** Group IDs referenced as chain front pools by any landing node (enabled OR disabled), including structured `chain_dialer` and unambiguous legacy `dialer-proxy`. */
  configuredIds: Set<string>;
  /** Group IDs referenced as chain front pools by currently enabled landing nodes (`enabled !== false`). */
  enabledIds: Set<string>;
  /** Landing nodes (enabled OR disabled) referencing each front group ID. */
  configuredLandingsByGroupId: Map<string, TNode[]>;
  /** Currently enabled landing nodes (`enabled !== false`) referencing each front group ID. */
  enabledLandingsByGroupId: Map<string, TNode[]>;
}

/**
 * Unified chain front-pool reference index shared across HomePage, RulesTab,
 * MultiGroupPage, and GroupSidebarList.
 *
 * Clearly distinguishes `configuredIds` (all landings including disabled ones)
 * from `enabledIds` (currently enabled landings), and resolves both structured
 * `chain_dialer` and unambiguous legacy `raw_config["dialer-proxy"]` targets
 * whenever `allGroups` is supplied.
 */
export function buildFrontGroupReferenceIndex<TNode extends FrontRefNodeInput>(
  nodes: ReadonlyArray<TNode>,
  allGroups?: ReadonlyArray<ChainDialerGroupRef>
): FrontGroupReferenceIndex<TNode> {
  const configuredIds = new Set<string>();
  const enabledIds = new Set<string>();
  const configuredLandingsByGroupId = new Map<string, TNode[]>();
  const enabledLandingsByGroupId = new Map<string, TNode[]>();

  let nodesById: Map<string, ChainDialerNodeRef> | null = null;
  let groupsById: Map<string, ChainDialerGroupRef> | null = null;
  if (allGroups && allGroups.length > 0) {
    nodesById = new Map<string, ChainDialerNodeRef>();
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      const id = n.id?.trim() || `__node_${i}`;
      nodesById.set(id, {
        id,
        enabled: n.enabled !== false,
        sub_id: n.sub_id,
        name: n.name,
        chain_dialer: n.chain_dialer,
        raw_config: n.raw_config,
      });
    }
    groupsById = new Map<string, ChainDialerGroupRef>();
    for (const g of allGroups) {
      groupsById.set(g.id, g);
    }
  }

  for (let i = 0; i < nodes.length; i++) {
    const n = nodes[i];
    let gid = "";
    const dialer = n.chain_dialer;
    if (dialer && dialer.kind === "group") {
      gid = dialer.group_id?.trim() ?? "";
    } else if (!dialer && nodesById && groupsById) {
      const ownerId = n.id?.trim() || `__node_${i}`;
      const effective = getEffectiveChainDialerTarget(
        {
          id: ownerId,
          sub_id: n.sub_id,
          name: n.name,
          chain_dialer: n.chain_dialer,
          raw_config: n.raw_config,
        },
        nodesById,
        groupsById
      );
      if (effective?.kind === "group") {
        gid = effective.group_id?.trim() ?? "";
      }
    }

    if (!gid) continue;

    configuredIds.add(gid);
    const configuredList = configuredLandingsByGroupId.get(gid);
    if (configuredList) {
      configuredList.push(n);
    } else {
      configuredLandingsByGroupId.set(gid, [n]);
    }

    if (n.enabled !== false) {
      enabledIds.add(gid);
      const enabledList = enabledLandingsByGroupId.get(gid);
      if (enabledList) {
        enabledList.push(n);
      } else {
        enabledLandingsByGroupId.set(gid, [n]);
      }
    }
  }

  return {
    configuredIds,
    enabledIds,
    configuredLandingsByGroupId,
    enabledLandingsByGroupId,
  };
}

/**
 * Collect group IDs that are referenced as a chain dialer front pool by any landing node
 * (including disabled landings and unambiguous legacy `dialer-proxy` references when
 * `allGroups` is provided).
 */
export function collectReferencedFrontGroupIds(
  nodes: ReadonlyArray<FrontRefNodeInput>,
  allGroups?: ReadonlyArray<ChainDialerGroupRef>
): Set<string> {
  return buildFrontGroupReferenceIndex(nodes, allGroups).configuredIds;
}

export interface PureChainRelayOptions {
  /**
   * Optional set of raw group names already targeted by external business routing
   * rules or enabled presets; groups in this set serve a dual business role and
   * must not be classified as pure chain-relay pools.
   */
  businessTargetGroupNames?: ReadonlySet<string>;
}

/**
 * Determine whether `group` is a pure chain-relay front pool using one unified
 * definition across HomePage, RulesTab, MultiGroupPage, and GroupSidebarList:
 * - referenced as a front pool by at least one landing node (structured `chain_dialer`
 *   or unambiguous legacy `dialer-proxy`, including disabled landings)
 * - NOT the currently active primary route group
 * - NOT marked `independent_routing`
 * - NOT referenced as another group's `fallback_pool_id`
 * - has no non-empty business `match_rules`
 * - NOT already targeted by external business rules/presets when provided
 */
export function isPureChainRelayGroup(
  group: MultiGroup,
  allGroups: ReadonlyArray<MultiGroup>,
  nodes: ReadonlyArray<FrontRefNodeInput>,
  runtimeActiveGroupId?: string | null,
  referencedFrontIds?: ReadonlySet<string>,
  options?: PureChainRelayOptions
): boolean {
  const frontIds = referencedFrontIds ?? collectReferencedFrontGroupIds(nodes, allGroups);
  if (!frontIds.has(group.id)) return false;
  if (runtimeActiveGroupId && runtimeActiveGroupId === group.id) return false;
  if (group.independent_routing) return false;
  if (allGroups.some((other) => other.id !== group.id && other.fallback_pool_id === group.id)) {
    return false;
  }
  const hasBusinessRules = group.match_rules.some((r) => r.trim().length > 0);
  if (hasBusinessRules) return false;
  const trimmedName = group.name.trim();
  if (trimmedName && options?.businessTargetGroupNames?.has(trimmedName)) {
    return false;
  }
  return true;
}

/**
 * Return the authoritative active primary group for `runtime`.
 * - Returns `null` in single-node mode (never falls back to `groups[0]`).
 * - Returns `null` if `runtime.active_group_id` is empty or does not exist in `groups`
 *   so callers never silently target an unrelated group (`groups[0]`).
 */
export function resolveAuthoritativeActiveGroup(
  groups: ReadonlyArray<MultiGroup>,
  runtime: { route_mode?: CoreRuntimeInfo["route_mode"]; active_group_id?: string | null } | null | undefined
): MultiGroup | null {
  if (!runtime || runtime.route_mode === "single") return null;
  const activeId = runtime.active_group_id?.trim();
  if (!activeId) return null;
  return groups.find((g) => g.id === activeId) ?? null;
}

/**
 * Pick a sensible default business group ONLY for display/suggestion fallbacks
 * (never to fabricate an authoritative runtime active group).
 * Excludes pure chain-relay front groups and avoids preferring `independent_routing`
 * groups when a regular primary business group exists.
 */
export function pickSuggestedBusinessGroup(
  groups: ReadonlyArray<MultiGroup>,
  nodes: ReadonlyArray<FrontRefNodeInput>,
  preferredGroupId?: string | null
): MultiGroup | null {
  if (groups.length === 0) return null;
  const frontIds = collectReferencedFrontGroupIds(nodes, groups);

  const isEligibleBusiness = (g: MultiGroup, allowIndependent: boolean): boolean => {
    if (isPureChainRelayGroup(g, groups, nodes, preferredGroupId, frontIds)) {
      return false;
    }
    if (!allowIndependent && g.independent_routing) {
      return false;
    }
    return true;
  };

  if (preferredGroupId) {
    const preferred = groups.find((g) => g.id === preferredGroupId);
    if (preferred && isEligibleBusiness(preferred, true)) {
      return preferred;
    }
  }

  return (
    groups.find((g) => isEligibleBusiness(g, false)) ??
    groups.find((g) => isEligibleBusiness(g, true)) ??
    null
  );
}

/**
 * Resolve the currently selected exit node ID shared between HomePage and PreAccelPage.
 * Never fabricates a "current node" from the first group member when nothing is selected.
 */
export function resolveSelectedPrimaryNodeId(
  runtime:
    | {
        route_mode?: CoreRuntimeInfo["route_mode"];
        active_group_id?: string | null;
        active_node_id?: string | null;
      }
    | null
    | undefined,
  groups: ReadonlyArray<MultiGroup>
): string | null {
  if (!runtime) return null;
  const rtNodeId = runtime.active_node_id?.trim();
  if (rtNodeId) return rtNodeId;
  if (runtime.route_mode === "group") {
    const activeGroup = resolveAuthoritativeActiveGroup(groups, runtime);
    const groupNodeId = activeGroup?.active_node_id?.trim();
    if (groupNodeId) return groupNodeId;
  }
  return null;
}
