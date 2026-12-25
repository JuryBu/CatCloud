// @ts-expect-error Node 24 built-in test runner
import test from "node:test";
// @ts-expect-error Node 24 built-in strict assert
import assert from "node:assert/strict";

import type { MultiGroup, ProxyNode } from "../api/types";
import {
  buildFrontGroupReferenceIndex,
  collectReferencedFrontGroupIds,
  isPureChainRelayGroup,
  pickSuggestedBusinessGroup,
  resolveAuthoritativeActiveGroup,
  resolveSelectedPrimaryNodeId,
} from "./groupRole.ts";

function makeGroup(overrides: Partial<MultiGroup> = {}): MultiGroup {
  return {
    id: "grp-1",
    name: "Group 1",
    mode: "select",
    member_node_ids: ["n1", "n2"],
    active_node_id: "n1",
    match_rules: [],
    independent_routing: false,
    ...overrides,
  } as MultiGroup;
}

function makeNode(id: string, frontGroupId?: string): Pick<ProxyNode, "chain_dialer"> & { id: string } {
  return {
    id,
    chain_dialer: frontGroupId ? { kind: "group", group_id: frontGroupId } : null,
  } as Pick<ProxyNode, "chain_dialer"> & { id: string };
}

test("isPureChainRelayGroup excludes groups with business rules, independent routing, fallback target, or active primary role", () => {
  const pureFront = makeGroup({ id: "grp-front", name: "HK Front", match_rules: [] });
  const dualRoleBusiness = makeGroup({
    id: "grp-dual",
    name: "TW Main",
    match_rules: ["DOMAIN-SUFFIX,google.com"],
  });
  const independent = makeGroup({
    id: "grp-bolivia",
    name: "Bolivia",
    independent_routing: true,
  });
  const fallbackPool = makeGroup({ id: "grp-fallback", name: "Fallback" });
  const consumer = makeGroup({ id: "grp-main", fallback_pool_id: "grp-fallback" });
  const all = [pureFront, dualRoleBusiness, independent, fallbackPool, consumer];
  const nodes = [
    makeNode("n-landing-1", "grp-front"),
    makeNode("n-landing-2", "grp-dual"),
    makeNode("n-landing-3", "grp-bolivia"),
    makeNode("n-landing-4", "grp-fallback"),
  ];

  assert.equal(isPureChainRelayGroup(pureFront, all, nodes, "grp-main"), true);
  assert.equal(isPureChainRelayGroup(pureFront, all, nodes, "grp-front"), false);
  assert.equal(isPureChainRelayGroup(dualRoleBusiness, all, nodes, "grp-main"), false);
  assert.equal(isPureChainRelayGroup(independent, all, nodes, "grp-main"), false);
  assert.equal(isPureChainRelayGroup(fallbackPool, all, nodes, "grp-main"), false);
});

test("resolveAuthoritativeActiveGroup returns null in single mode or when active_group_id mismatches", () => {
  const groups = [makeGroup({ id: "grp-bo", independent_routing: true }), makeGroup({ id: "grp-tw" })];
  assert.equal(
    resolveAuthoritativeActiveGroup(groups, { route_mode: "single", active_group_id: "grp-tw" }),
    null
  );
  assert.equal(
    resolveAuthoritativeActiveGroup(groups, { route_mode: "group", active_group_id: null }),
    null
  );
  assert.equal(
    resolveAuthoritativeActiveGroup(groups, { route_mode: "group", active_group_id: "grp-deleted" }),
    null
  );
  assert.equal(
    resolveAuthoritativeActiveGroup(groups, { route_mode: "group", active_group_id: "grp-tw" })?.id,
    "grp-tw"
  );
});

test("pickSuggestedBusinessGroup skips pure front and prefers non-independent primary group", () => {
  const pureFront = makeGroup({ id: "grp-front", name: "Front" });
  const ind = makeGroup({ id: "grp-bo", name: "BO", independent_routing: true });
  const main = makeGroup({ id: "grp-tw", name: "TW" });
  const nodes = [makeNode("n-landing", "grp-front")];

  assert.equal(pickSuggestedBusinessGroup([pureFront, ind, main], nodes, null)?.id, "grp-tw");
  assert.equal(pickSuggestedBusinessGroup([pureFront, ind], nodes, null)?.id, "grp-bo");
  assert.equal(pickSuggestedBusinessGroup([pureFront], nodes, null), null);
});

test("resolveSelectedPrimaryNodeId never fabricates a node from member_node_ids[0] when unselected", () => {
  const groups = [makeGroup({ id: "grp-tw", member_node_ids: ["n1", "n2"], active_node_id: null })];
  assert.equal(
    resolveSelectedPrimaryNodeId(
      { route_mode: "group", active_group_id: "grp-tw", active_node_id: null },
      groups
    ),
    null
  );
  const groupsSelected = [makeGroup({ id: "grp-tw", member_node_ids: ["n1", "n2"], active_node_id: "n2" })];
  assert.equal(
    resolveSelectedPrimaryNodeId(
      { route_mode: "group", active_group_id: "grp-tw", active_node_id: null },
      groupsSelected
    ),
    "n2"
  );
});

test("buildFrontGroupReferenceIndex unifies disabled landings and legacy dialer-proxy resolution", () => {
  const frontByDisabled = makeGroup({ id: "grp-front-disabled", name: "HK Disabled Front" });
  const frontByLegacy = makeGroup({ id: "grp-front-legacy", name: "JP Legacy Front" });
  const main = makeGroup({ id: "grp-main", name: "TW Main" });
  const all = [frontByDisabled, frontByLegacy, main];

  const nodes = [
    {
      id: "n-disabled-landing",
      name: "Disabled Landing",
      enabled: false,
      chain_dialer: { kind: "group" as const, group_id: "grp-front-disabled" },
    },
    {
      id: "n-legacy-landing",
      name: "Legacy Landing",
      enabled: true,
      chain_dialer: null,
      raw_config: { "dialer-proxy": "JP Legacy Front" },
    },
  ];

  const idx = buildFrontGroupReferenceIndex(nodes, all);
  assert.equal(idx.configuredIds.has("grp-front-disabled"), true);
  assert.equal(idx.enabledIds.has("grp-front-disabled"), false);
  assert.equal(idx.configuredLandingsByGroupId.get("grp-front-disabled")?.length, 1);
  assert.equal(idx.enabledLandingsByGroupId.get("grp-front-disabled"), undefined);

  assert.equal(idx.configuredIds.has("grp-front-legacy"), true);
  assert.equal(idx.enabledIds.has("grp-front-legacy"), true);

  const collected = collectReferencedFrontGroupIds(nodes, all);
  assert.equal(collected.has("grp-front-disabled"), true);
  assert.equal(collected.has("grp-front-legacy"), true);

  // Unified classification across pages: both disabled-landing front and legacy dialer-proxy front are pure chain relays
  assert.equal(isPureChainRelayGroup(frontByDisabled, all, nodes, "grp-main"), true);
  assert.equal(isPureChainRelayGroup(frontByLegacy, all, nodes, "grp-main"), true);
  // Suggested business group skips both pure front pools
  assert.equal(pickSuggestedBusinessGroup(all, nodes, null)?.id, "grp-main");
  // External business routing target overrides pure-relay classification
  assert.equal(
    isPureChainRelayGroup(frontByLegacy, all, nodes, "grp-main", collected, {
      businessTargetGroupNames: new Set(["JP Legacy Front"]),
    }),
    false
  );
});
