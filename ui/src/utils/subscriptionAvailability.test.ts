// @ts-expect-error Node 24 built-in test runner (no @types/node in frontend tsconfig)
import { describe, it } from "node:test";
// @ts-expect-error Node 24 built-in strict assert
import assert from "node:assert/strict";

import type { MultiGroup, ProxyNode, SubscriptionRecord } from "../api/types";
import {
  buildUnavailableSubMap,
  describeLegacyDialerStatus,
  getEffectiveChainDialerTarget,
  getSubscriptionAvailability,
  hasEffectiveChainDialer,
  isChainDialerBroken,
  parseRfc3339TimestampMs,
  resolveChainFrontSubAvailability,
  resolveEffectiveNodeSubAvailability,
  resolveLegacyDialerTarget,
} from "./subscriptionAvailability.ts";

function makeSub(overrides: Partial<SubscriptionRecord> = {}): SubscriptionRecord {
  return {
    id: "sub-1",
    name: "Test Sub",
    kind: "url",
    url_or_cmd: "https://example.invalid/sub",
    refresh_interval_sec: 21600,
    traffic_used_bytes: 50,
    traffic_total_bytes: 100,
    expires_at: "2027-06-01T00:00:00Z",
    traffic_error: null,
    last_ok_at: null,
    last_error: null,
    enabled: true,
    ...overrides,
  };
}

function makeNode(overrides: Partial<ProxyNode> = {}): ProxyNode {
  return {
    id: "node-1",
    sub_id: "sub-1",
    name: "JP-01",
    protocol: "vless",
    server: "jp01.example.invalid",
    port: 443,
    region_code: "JP",
    multiplier: 1,
    is_443_native: true,
    preaccel_override: null,
    chain_dialer: null,
    tags: [],
    enabled: true,
    ...overrides,
  };
}

function makeGroup(overrides: Partial<MultiGroup> = {}): MultiGroup {
  return {
    id: "grp-front",
    name: "Front Pool",
    mode: "sticky_best",
    match_rules: [],
    member_node_ids: [],
    dynamic_filter: null,
    primary_probe_id: null,
    hard_gates: [],
    formula_expr: "up_mbps",
    fallback_policy: "degrade_best_warn",
    fallback_pool_id: null,
    escalated_since: null,
    recover_probe_interval_sec: 120,
    switch_mode: "force_close_old",
    cooldown_sec: 60,
    hysteresis_pct: 20,
    active_node_id: null,
    ...overrides,
  };
}

describe("subscriptionAvailability", () => {
  const NOW = Date.parse("2026-12-12T12:00:00Z");

  it("returns healthy for normal quota/expiry and never false-positives when total <= 0", () => {
    assert.equal(getSubscriptionAvailability(makeSub(), NOW), "healthy");

    // Unlimited / unprovided quota (total === 0) with non-zero used must NEVER be marked exhausted
    assert.equal(
      getSubscriptionAvailability(
        makeSub({ traffic_total_bytes: 0, traffic_used_bytes: 999_999, expires_at: null }),
        NOW
      ),
      "healthy"
    );
    assert.equal(
      getSubscriptionAvailability(
        makeSub({ traffic_total_bytes: -10, traffic_used_bytes: 100, expires_at: null }),
        NOW
      ),
      "healthy"
    );
    assert.equal(
      getSubscriptionAvailability(
        makeSub({ traffic_total_bytes: Number.NaN, traffic_used_bytes: 100, expires_at: null }),
        NOW
      ),
      "healthy"
    );
  });

  it("marks exhausted when total > 0 and used >= total, and immediately recovers to healthy on reset", () => {
    const exactFull = makeSub({ traffic_total_bytes: 1000, traffic_used_bytes: 1000 });
    assert.equal(getSubscriptionAvailability(exactFull, NOW), "exhausted");

    const overQuota = makeSub({ traffic_total_bytes: 1000, traffic_used_bytes: 1250 });
    assert.equal(getSubscriptionAvailability(overQuota, NOW), "exhausted");

    // Reset traffic (used=0) immediately restores to healthy
    const resetSub = makeSub({ traffic_total_bytes: 1000, traffic_used_bytes: 0 });
    assert.equal(getSubscriptionAvailability(resetSub, NOW), "healthy");
  });

  it("marks expired only on valid finite timestamps <= nowMs, prioritizes expired over exhausted, and ignores malformed expires_at or traffic_error", () => {
    // Expired at exact boundary and strictly past
    assert.equal(
      getSubscriptionAvailability(makeSub({ expires_at: "2026-12-12T12:00:00Z" }), NOW),
      "expired"
    );
    assert.equal(
      getSubscriptionAvailability(makeSub({ expires_at: "2026-12-01T00:00:00Z" }), NOW),
      "expired"
    );

    // Expired takes priority over exhausted when both conditions hold
    assert.equal(
      getSubscriptionAvailability(
        makeSub({
          expires_at: "2026-12-01T00:00:00Z",
          traffic_total_bytes: 100,
          traffic_used_bytes: 100,
        }),
        NOW
      ),
      "expired"
    );

    // Malformed / empty expires_at must NEVER false-positive as expired
    for (const badExpires of [null, "", "   ", "invalid-date", "永久有效", "N/A"]) {
      assert.equal(
        getSubscriptionAvailability(makeSub({ expires_at: badExpires }), NOW),
        "healthy"
      );
    }

    // traffic_error alone must NEVER mark subscription unavailable
    assert.equal(
      getSubscriptionAvailability(
        makeSub({
          traffic_used_bytes: 10,
          traffic_total_bytes: 100,
          traffic_error: "HTTP 502 Bad Gateway",
        }),
        NOW
      ),
      "healthy"
    );
  });

  it("buildUnavailableSubMap includes only exhausted and expired subscriptions", () => {
    const subs = [
      makeSub({ id: "sub-ok", traffic_used_bytes: 10, traffic_total_bytes: 100 }),
      makeSub({ id: "sub-no-quota", traffic_used_bytes: 500, traffic_total_bytes: 0 }),
      makeSub({ id: "sub-exhausted", traffic_used_bytes: 200, traffic_total_bytes: 200 }),
      makeSub({
        id: "sub-expired",
        traffic_used_bytes: 0,
        traffic_total_bytes: 500,
        expires_at: "2026-01-01T00:00:00Z",
      }),
      makeSub({
        id: "sub-both",
        traffic_used_bytes: 500,
        traffic_total_bytes: 500,
        expires_at: "2026-01-01T00:00:00Z",
      }),
    ];

    const map = buildUnavailableSubMap(subs, NOW);
    assert.equal(map.size, 3);
    assert.equal(map.has("sub-ok"), false);
    assert.equal(map.has("sub-no-quota"), false);
    assert.equal(map.get("sub-exhausted"), "exhausted");
    assert.equal(map.get("sub-expired"), "expired");
    assert.equal(map.get("sub-both"), "expired");
  });

  it("isChainDialerBroken detects missing/disabled/self-loop front nodes and empty/disabled relay groups accurately", () => {
    const frontEnabled = makeNode({ id: "front-ok", enabled: true });
    const frontDisabled = makeNode({ id: "front-off", enabled: false });
    const landingNoChain = makeNode({ id: "landing-plain", chain_dialer: null });
    const landingOkNode = makeNode({
      id: "landing-ok-node",
      chain_dialer: { kind: "node", node_id: "front-ok" },
    });
    const landingMissingNode = makeNode({
      id: "landing-missing-node",
      chain_dialer: { kind: "node", node_id: "front-deleted" },
    });
    const landingDisabledNode = makeNode({
      id: "landing-disabled-node",
      chain_dialer: { kind: "node", node_id: "front-off" },
    });
    const landingSelfLoop = makeNode({
      id: "landing-self",
      chain_dialer: { kind: "node", node_id: "landing-self" },
    });

    const grpOk = makeGroup({
      id: "grp-ok",
      member_node_ids: ["front-off", "landing-ok-grp", "front-ok"],
    });
    const grpAllDisabled = makeGroup({
      id: "grp-all-off",
      member_node_ids: ["front-off", "front-deleted"],
    });
    const grpOnlySelf = makeGroup({
      id: "grp-only-self",
      member_node_ids: ["landing-self-grp"],
    });
    const grpEmpty = makeGroup({ id: "grp-empty", member_node_ids: [] });

    const landingOkGrp = makeNode({
      id: "landing-ok-grp",
      chain_dialer: { kind: "group", group_id: "grp-ok" },
    });
    const landingMissingGrp = makeNode({
      id: "landing-missing-grp",
      chain_dialer: { kind: "group", group_id: "grp-gone" },
    });
    const landingAllOffGrp = makeNode({
      id: "landing-all-off-grp",
      chain_dialer: { kind: "group", group_id: "grp-all-off" },
    });
    const landingSelfGrp = makeNode({
      id: "landing-self-grp",
      chain_dialer: { kind: "group", group_id: "grp-only-self" },
    });
    const landingEmptyGrp = makeNode({
      id: "landing-empty-grp",
      chain_dialer: { kind: "group", group_id: "grp-empty" },
    });

    const nodesById = new Map<string, ProxyNode>(
      [
        frontEnabled,
        frontDisabled,
        landingNoChain,
        landingOkNode,
        landingMissingNode,
        landingDisabledNode,
        landingSelfLoop,
        landingOkGrp,
        landingMissingGrp,
        landingAllOffGrp,
        landingSelfGrp,
        landingEmptyGrp,
      ].map((n) => [n.id, n])
    );
    const groupsById = new Map<string, MultiGroup>(
      [grpOk, grpAllDisabled, grpOnlySelf, grpEmpty].map((g) => [g.id, g])
    );

    assert.equal(isChainDialerBroken(landingNoChain, nodesById, groupsById), false);
    assert.equal(isChainDialerBroken(landingOkNode, nodesById, groupsById), false);
    assert.equal(isChainDialerBroken(landingMissingNode, nodesById, groupsById), true);
    assert.equal(isChainDialerBroken(landingDisabledNode, nodesById, groupsById), true);
    assert.equal(isChainDialerBroken(landingSelfLoop, nodesById, groupsById), true);

    assert.equal(isChainDialerBroken(landingOkGrp, nodesById, groupsById), false);
    assert.equal(isChainDialerBroken(landingMissingGrp, nodesById, groupsById), true);
    assert.equal(isChainDialerBroken(landingAllOffGrp, nodesById, groupsById), true);
    assert.equal(isChainDialerBroken(landingSelfGrp, nodesById, groupsById), true);
    assert.equal(isChainDialerBroken(landingEmptyGrp, nodesById, groupsById), true);
  });

  it("enforces strict RFC3339 expires_at validation (rejects date-only and timezone-less strings, accepts T/t/space and Z/z/±HH:MM)", () => {
    // Date-only, timezone-less, non-RFC3339 offset, and invalid calendar dates must NEVER mark expired
    const nonRfc3339Strings = [
      "2020-01-01",
      "2026-12-12",
      "2026-12-12T00:00:00",
      "2026-12-12 00:00:00",
      "2026-12-12T00:00:00+0800",
      "2026-02-30T00:00:00Z",
      "2026/12/01 00:00:00Z",
    ];
    for (const raw of nonRfc3339Strings) {
      assert.equal(parseRfc3339TimestampMs(raw), null, `should reject non-RFC3339: ${raw}`);
      assert.equal(
        getSubscriptionAvailability(makeSub({ expires_at: raw }), NOW),
        "healthy",
        `must not false-positive expired for: ${raw}`
      );
    }

    // Valid RFC3339 variants: lowercase t/z, space separator, ±HH:MM offsets, fractional seconds
    assert.equal(
      getSubscriptionAvailability(makeSub({ expires_at: "2026-12-12t12:00:00z" }), NOW),
      "expired"
    );
    assert.equal(
      getSubscriptionAvailability(makeSub({ expires_at: "2026-12-12 20:00:00+08:00" }), NOW),
      "expired"
    );
    assert.equal(
      getSubscriptionAvailability(makeSub({ expires_at: "2026-12-12 20:00:01+08:00" }), NOW),
      "healthy"
    );
    assert.equal(
      getSubscriptionAvailability(makeSub({ expires_at: "2026-12-12T04:00:00.123456-08:00" }), NOW),
      "healthy"
    );
    assert.equal(
      getSubscriptionAvailability(makeSub({ expires_at: "2026-12-12T03:59:59.999999-08:00" }), NOW),
      "expired"
    );
  });

  it("isChainDialerBroken detects circuit_open relay groups, trims member IDs, and guards 2-hop cycles", () => {
    const frontHealthy = makeNode({ id: "front-ok", enabled: true });
    const cycleA = makeNode({
      id: "cycle-a",
      enabled: true,
      chain_dialer: { kind: "node", node_id: "cycle-b" },
    });
    const cycleB = makeNode({
      id: "cycle-b",
      enabled: true,
      chain_dialer: { kind: "node", node_id: " cycle-a " },
    });
    const chainLinear = makeNode({
      id: "linear-landing",
      enabled: true,
      chain_dialer: { kind: "node", node_id: "linear-mid" },
    });
    const chainLinearMid = makeNode({
      id: "linear-mid",
      enabled: true,
      chain_dialer: { kind: "node", node_id: "front-ok" },
    });

    const grpCircuitOpen = makeGroup({
      id: "grp-circuit-open",
      state: "circuit_open",
      member_node_ids: ["front-ok"],
    });
    const grpTrimmedMember = makeGroup({
      id: "grp-trimmed",
      state: "healthy",
      member_node_ids: ["  front-ok  "],
    });

    const landingCircuitOpen = makeNode({
      id: "landing-circuit-open",
      chain_dialer: { kind: "group", group_id: "grp-circuit-open" },
    });
    const landingTrimmed = makeNode({
      id: "landing-trimmed",
      chain_dialer: { kind: "group", group_id: "grp-trimmed" },
    });

    const nodesById = new Map<string, ProxyNode>(
      [
        frontHealthy,
        cycleA,
        cycleB,
        chainLinear,
        chainLinearMid,
        landingCircuitOpen,
        landingTrimmed,
      ].map((n) => [n.id, n])
    );
    const groupsById = new Map<string, MultiGroup>(
      [grpCircuitOpen, grpTrimmedMember].map((g) => [g.id, g])
    );

    assert.equal(isChainDialerBroken(cycleA, nodesById, groupsById), true);
    assert.equal(isChainDialerBroken(cycleB, nodesById, groupsById), true);
    assert.equal(isChainDialerBroken(chainLinear, nodesById, groupsById), false);
    assert.equal(isChainDialerBroken(landingCircuitOpen, nodesById, groupsById), true);
    assert.equal(isChainDialerBroken(landingTrimmed, nodesById, groupsById), false);
  });

  it("resolveEffectiveNodeSubAvailability propagates single front node and all-unavailable front group while respecting healthy backups", () => {
    const unavailableSubMap = buildUnavailableSubMap(
      [
        makeSub({ id: "sub-ok", traffic_used_bytes: 10, traffic_total_bytes: 100 }),
        makeSub({ id: "sub-exhausted", traffic_used_bytes: 100, traffic_total_bytes: 100 }),
        makeSub({
          id: "sub-expired",
          traffic_used_bytes: 10,
          traffic_total_bytes: 100,
          expires_at: "2026-01-01T00:00:00Z",
        }),
      ],
      NOW
    );

    const frontOk = makeNode({ id: "front-ok", sub_id: "sub-ok", enabled: true });
    const frontOkDisabled = makeNode({ id: "front-ok-off", sub_id: "sub-ok", enabled: false });
    const frontExhausted = makeNode({ id: "front-exh", sub_id: "sub-exhausted", enabled: true });
    const frontExhaustedDisabled = makeNode({
      id: "front-exh-off",
      sub_id: "sub-exhausted",
      enabled: false,
    });
    const frontExpired = makeNode({ id: "front-exp", sub_id: "sub-expired", enabled: true });

    const landingOwnExpired = makeNode({
      id: "landing-own-exp",
      sub_id: "sub-expired",
      chain_dialer: { kind: "node", node_id: "front-ok" },
    });
    const landingViaExhaustedNode = makeNode({
      id: "landing-via-exh-node",
      sub_id: "sub-ok",
      chain_dialer: { kind: "node", node_id: "front-exh" },
    });
    const landingViaDisabledExhNode = makeNode({
      id: "landing-via-disabled-node",
      sub_id: "sub-ok",
      chain_dialer: { kind: "node", node_id: "front-exh-off" },
    });

    const grpMixedHealthyBackup = makeGroup({
      id: "grp-mixed-healthy",
      member_node_ids: ["front-exh", "front-exp", "front-ok"],
    });
    const grpAllExhausted = makeGroup({
      id: "grp-all-exh",
      member_node_ids: ["front-exh", "front-ok-off", "landing-via-all-exh-grp"],
    });
    const grpExhAndExp = makeGroup({
      id: "grp-exh-exp",
      member_node_ids: ["front-exh", "front-exp"],
    });
    const grpEmpty = makeGroup({
      id: "grp-empty",
      member_node_ids: [],
    });

    const landingViaMixedGrp = makeNode({
      id: "landing-via-mixed-grp",
      sub_id: "sub-ok",
      chain_dialer: { kind: "group", group_id: "grp-mixed-healthy" },
    });
    const landingViaAllExhGrp = makeNode({
      id: "landing-via-all-exh-grp",
      sub_id: "sub-ok",
      chain_dialer: { kind: "group", group_id: "grp-all-exh" },
    });
    const landingViaExhAndExpGrp = makeNode({
      id: "landing-via-exh-exp-grp",
      sub_id: "sub-ok",
      chain_dialer: { kind: "group", group_id: "grp-exh-exp" },
    });
    const landingViaEmptyGrp = makeNode({
      id: "landing-via-empty-grp",
      sub_id: "sub-ok",
      chain_dialer: { kind: "group", group_id: "grp-empty" },
    });

    const nodesById = new Map<string, ProxyNode>(
      [
        frontOk,
        frontOkDisabled,
        frontExhausted,
        frontExhaustedDisabled,
        frontExpired,
        landingOwnExpired,
        landingViaExhaustedNode,
        landingViaDisabledExhNode,
        landingViaMixedGrp,
        landingViaAllExhGrp,
        landingViaExhAndExpGrp,
        landingViaEmptyGrp,
      ].map((n) => [n.id, n])
    );
    const groupsById = new Map<string, MultiGroup>(
      [grpMixedHealthyBackup, grpAllExhausted, grpExhAndExp, grpEmpty].map((g) => [g.id, g])
    );

    // Own subscription unavailability always wins
    assert.equal(
      resolveEffectiveNodeSubAvailability(landingOwnExpired, unavailableSubMap, nodesById, groupsById),
      "expired"
    );
    assert.equal(
      resolveChainFrontSubAvailability(landingOwnExpired, unavailableSubMap, nodesById, groupsById),
      null
    );

    // Single front node exhausted propagates; disabled front node stays null (broken-chain handles it)
    assert.equal(
      resolveEffectiveNodeSubAvailability(
        landingViaExhaustedNode,
        unavailableSubMap,
        nodesById,
        groupsById
      ),
      "exhausted"
    );
    assert.equal(
      resolveEffectiveNodeSubAvailability(
        landingViaDisabledExhNode,
        unavailableSubMap,
        nodesById,
        groupsById
      ),
      null
    );

    // Cross-provider front pool with at least one healthy enabled backup is NOT blocked
    assert.equal(
      resolveEffectiveNodeSubAvailability(landingViaMixedGrp, unavailableSubMap, nodesById, groupsById),
      null
    );

    // All enabled non-self members exhausted -> propagates "exhausted" (disabled healthy & self ignored)
    assert.equal(
      resolveEffectiveNodeSubAvailability(
        landingViaAllExhGrp,
        unavailableSubMap,
        nodesById,
        groupsById
      ),
      "exhausted"
    );

    // Mixed exhausted + expired front pool with zero healthy members -> "expired" takes precedence
    assert.equal(
      resolveEffectiveNodeSubAvailability(
        landingViaExhAndExpGrp,
        unavailableSubMap,
        nodesById,
        groupsById
      ),
      "expired"
    );

    // Empty front group returns null (handled by broken chain)
    assert.equal(
      resolveEffectiveNodeSubAvailability(landingViaEmptyGrp, unavailableSubMap, nodesById, groupsById),
      null
    );
  });

  it("resolveLegacyDialerTarget aligns with ChainResolutionIndex (same-sub priority, cross-sub unique, ambiguity, disabled, missing, self-loop, and group issues)", () => {
    const frontSub1 = makeNode({
      id: "front-sub1",
      sub_id: "sub-1",
      name: "HK-Relay",
      server: "198.51.100.11",
      enabled: true,
    });
    const frontSub2 = makeNode({
      id: "front-sub2",
      sub_id: "sub-2",
      name: "HK-Relay",
      server: "198.51.100.12",
      enabled: true,
    });
    const frontUniqueGlobal = makeNode({
      id: "front-global-only",
      sub_id: "sub-9",
      name: "SG-Unique",
      server: "203.0.113.10",
      enabled: true,
    });
    const frontDisabledGlobal = makeNode({
      id: "front-disabled-only",
      sub_id: "sub-9",
      name: "TW-Disabled",
      server: "203.0.113.11",
      enabled: false,
    });
    const landingSameSub = makeNode({
      id: "land-sub1",
      sub_id: "sub-1",
      name: "US-Landing-1",
      server: "198.51.100.51",
      raw_config: { "dialer-proxy": "HK-Relay" },
    });
    const landingCrossSubAmbiguous = makeNode({
      id: "land-sub3",
      sub_id: "sub-3",
      name: "US-Landing-3",
      server: "198.51.100.53",
      raw_config: { "dialer-proxy": "HK-Relay" },
    });
    const landingCrossSubUnique = makeNode({
      id: "land-cross-ok",
      sub_id: "sub-3",
      name: "US-Landing-Cross",
      server: "198.51.100.54",
      raw_config: { dialer_proxy: "SG-Unique" },
    });
    const landingDisabledTarget = makeNode({
      id: "land-disabled-target",
      sub_id: "sub-3",
      name: "US-Landing-Off",
      server: "198.51.100.55",
      raw_config: { "dialer-proxy": "TW-Disabled" },
    });
    const landingMissingTarget = makeNode({
      id: "land-missing-target",
      sub_id: "sub-3",
      name: "US-Landing-Missing",
      server: "198.51.100.56",
      raw_config: { "dialer-proxy": "Does-Not-Exist" },
    });
    const landingRejectTarget = makeNode({
      id: "land-reject-target",
      sub_id: "sub-3",
      name: "US-Landing-Reject",
      server: "198.51.100.57",
      raw_config: { "dialer-proxy": "REJECT" },
    });
    const landingSelfName = makeNode({
      id: "land-self-name",
      sub_id: "sub-1",
      name: "SelfHop",
      server: "198.51.100.58",
      raw_config: { "dialer-proxy": "SelfHop" },
    });

    const grpHealthy = makeGroup({
      id: "grp-relay-ok",
      name: "Front-Pool-OK",
      member_node_ids: ["front-global-only"],
      state: "healthy",
    });
    const grpCircuitOpen = makeGroup({
      id: "grp-relay-open",
      name: "Front-Pool-Open",
      member_node_ids: ["front-global-only"],
      state: "circuit_open",
    });
    const grpEmpty = makeGroup({
      id: "grp-relay-empty",
      name: "Front-Pool-Empty",
      member_node_ids: [],
    });
    const grpCollision = makeGroup({
      id: "grp-collision",
      name: "SG-Unique",
      member_node_ids: ["front-sub1"],
    });

    const landingGroupOk = makeNode({
      id: "land-grp-ok",
      sub_id: "sub-3",
      name: "US-Via-Group-OK",
      server: "203.0.113.60",
      raw_config: { "dialer-proxy": "Front-Pool-OK" },
    });
    const landingGroupOpen = makeNode({
      id: "land-grp-open",
      sub_id: "sub-3",
      name: "US-Via-Group-Open",
      server: "203.0.113.61",
      raw_config: { "dialer-proxy": "Front-Pool-Open" },
    });
    const landingGroupEmpty = makeNode({
      id: "land-grp-empty",
      sub_id: "sub-3",
      name: "US-Via-Group-Empty",
      server: "203.0.113.62",
      raw_config: { "dialer-proxy": "Front-Pool-Empty" },
    });

    const allNodes = [
      frontSub1,
      frontSub2,
      frontUniqueGlobal,
      frontDisabledGlobal,
      landingSameSub,
      landingCrossSubAmbiguous,
      landingCrossSubUnique,
      landingDisabledTarget,
      landingMissingTarget,
      landingRejectTarget,
      landingSelfName,
      landingGroupOk,
      landingGroupOpen,
      landingGroupEmpty,
    ];
    const baseGroups = [grpHealthy, grpCircuitOpen, grpEmpty];
    const nodesById = new Map(allNodes.map((n) => [n.id, n]));
    const groupsById = new Map(baseGroups.map((g) => [g.id, g]));

    // 1. Same-sub unique enabled node wins over duplicate in another subscription
    const resSameSub = resolveLegacyDialerTarget(landingSameSub, allNodes, baseGroups);
    assert.equal(resSameSub?.status, "resolved_node");
    if (resSameSub?.status === "resolved_node") {
      assert.equal(resSameSub.nodeId, "front-sub1");
    }
    assert.equal(isChainDialerBroken(landingSameSub, nodesById, groupsById), false);
    assert.equal(describeLegacyDialerStatus(resSameSub!).isBroken, false);

    // 2. Cross-sub duplicate nodes -> ambiguous & broken
    const resAmbig = resolveLegacyDialerTarget(landingCrossSubAmbiguous, allNodes, baseGroups);
    assert.equal(resAmbig?.status, "ambiguous");
    assert.equal(isChainDialerBroken(landingCrossSubAmbiguous, nodesById, groupsById), true);
    assert.equal(describeLegacyDialerStatus(resAmbig!).isBroken, true);

    // 3. Same-sub disabled node must NOT silently jump to another subscription's enabled node
    const nodesWithDisabledSameSub = allNodes.map((n) =>
      n.id === "front-sub1" ? { ...n, enabled: false } : n
    );
    const resSameSubDisabled = resolveLegacyDialerTarget(
      landingSameSub,
      nodesWithDisabledSameSub,
      baseGroups
    );
    assert.equal(resSameSubDisabled?.status, "disabled");
    assert.equal(
      isChainDialerBroken(
        landingSameSub,
        new Map(nodesWithDisabledSameSub.map((n) => [n.id, n])),
        groupsById
      ),
      true
    );

    // 4. Cross-sub unique enabled node (via underscore alias `dialer_proxy`) resolves cleanly
    const resCrossOk = resolveLegacyDialerTarget(landingCrossSubUnique, allNodes, baseGroups);
    assert.equal(resCrossOk?.status, "resolved_node");
    if (resCrossOk?.status === "resolved_node") {
      assert.equal(resCrossOk.nodeId, "front-global-only");
    }
    assert.equal(isChainDialerBroken(landingCrossSubUnique, nodesById, groupsById), false);

    // 5. Node + Group name collision -> ambiguous & broken
    const groupsWithCollision = [...baseGroups, grpCollision];
    const resNodeGroupCollision = resolveLegacyDialerTarget(
      landingCrossSubUnique,
      allNodes,
      groupsWithCollision
    );
    assert.equal(resNodeGroupCollision?.status, "ambiguous");
    assert.equal(
      isChainDialerBroken(
        landingCrossSubUnique,
        nodesById,
        new Map(groupsWithCollision.map((g) => [g.id, g]))
      ),
      true
    );

    // 6. Same-sub unique node colliding with a same-named multi-group -> ambiguous & broken
    const grpCollideSameSub = makeGroup({
      id: "grp-collide-hk",
      name: "HK-Relay",
      member_node_ids: ["front-global-only"],
    });
    const resSameSubGroupCollide = resolveLegacyDialerTarget(landingSameSub, allNodes, [
      ...baseGroups,
      grpCollideSameSub,
    ]);
    assert.equal(resSameSubGroupCollide?.status, "ambiguous");

    // 7. Global disabled node -> disabled & broken
    const resDisabled = resolveLegacyDialerTarget(landingDisabledTarget, allNodes, baseGroups);
    assert.equal(resDisabled?.status, "disabled");
    assert.equal(isChainDialerBroken(landingDisabledTarget, nodesById, groupsById), true);

    // 8. Missing target & built-in REJECT -> missing & broken
    const resMissing = resolveLegacyDialerTarget(landingMissingTarget, allNodes, baseGroups);
    assert.equal(resMissing?.status, "missing");
    assert.equal(isChainDialerBroken(landingMissingTarget, nodesById, groupsById), true);
    const resReject = resolveLegacyDialerTarget(landingRejectTarget, allNodes, baseGroups);
    assert.equal(resReject?.status, "missing");
    assert.equal(isChainDialerBroken(landingRejectTarget, nodesById, groupsById), true);

    // 9. Self-name reference -> self_reference & broken
    const resSelf = resolveLegacyDialerTarget(landingSelfName, allNodes, baseGroups);
    assert.equal(resSelf?.status, "self_reference");
    assert.equal(isChainDialerBroken(landingSelfName, nodesById, groupsById), true);

    // 10. Group resolution: healthy vs circuit_open vs empty
    const resGrpOk = resolveLegacyDialerTarget(landingGroupOk, allNodes, baseGroups);
    assert.equal(resGrpOk?.status, "resolved_group");
    if (resGrpOk?.status === "resolved_group") {
      assert.equal(resGrpOk.groupId, "grp-relay-ok");
      assert.equal(resGrpOk.groupIssue, null);
    }
    assert.equal(isChainDialerBroken(landingGroupOk, nodesById, groupsById), false);

    const resGrpOpen = resolveLegacyDialerTarget(landingGroupOpen, allNodes, baseGroups);
    assert.equal(resGrpOpen?.status, "resolved_group");
    if (resGrpOpen?.status === "resolved_group") {
      assert.equal(resGrpOpen.groupIssue, "circuit_open");
    }
    assert.equal(isChainDialerBroken(landingGroupOpen, nodesById, groupsById), true);
    assert.equal(describeLegacyDialerStatus(resGrpOpen!).isBroken, true);

    const resGrpEmpty = resolveLegacyDialerTarget(landingGroupEmpty, allNodes, baseGroups);
    assert.equal(resGrpEmpty?.status, "resolved_group");
    if (resGrpEmpty?.status === "resolved_group") {
      assert.equal(resGrpEmpty.groupIssue, "empty");
    }
    assert.equal(isChainDialerBroken(landingGroupEmpty, nodesById, groupsById), true);
    assert.equal(describeLegacyDialerStatus(resGrpEmpty!).isBroken, true);
  });

  it("legacy dialer-proxy propagates front subscription unavailability, respects structured chain_dialer precedence, detects 2-hop legacy cycles, and ignores DIRECT / preaccel built-ins", () => {
    const unavailableSubMap = buildUnavailableSubMap(
      [
        makeSub({ id: "sub-ok", traffic_used_bytes: 10, traffic_total_bytes: 100 }),
        makeSub({ id: "sub-exhausted", traffic_used_bytes: 100, traffic_total_bytes: 100 }),
        makeSub({
          id: "sub-expired",
          traffic_used_bytes: 10,
          traffic_total_bytes: 100,
          expires_at: "2026-01-01T00:00:00Z",
        }),
      ],
      NOW
    );

    const frontHealthy = makeNode({
      id: "front-ok",
      sub_id: "sub-ok",
      name: "Front-OK",
      server: "198.51.100.70",
      enabled: true,
    });
    const frontExh = makeNode({
      id: "front-exh",
      sub_id: "sub-exhausted",
      name: "Front-Exhausted",
      server: "198.51.100.71",
      enabled: true,
    });
    const frontExp = makeNode({
      id: "front-exp",
      sub_id: "sub-expired",
      name: "Front-Expired",
      server: "198.51.100.72",
      enabled: true,
    });
    const legacyViaExhNode = makeNode({
      id: "legacy-via-exh",
      sub_id: "sub-ok",
      name: "Landing-Legacy-Exh",
      server: "203.0.113.71",
      raw_config: { "dialer-proxy": "Front-Exhausted" },
    });
    const legacyViaExhGroup = makeNode({
      id: "legacy-via-exp-grp",
      sub_id: "sub-ok",
      name: "Landing-Legacy-Grp",
      server: "203.0.113.72",
      raw_config: { "dialer-proxy": "Pool-All-Unavailable" },
    });
    const structuredWinsOverBadLegacy = makeNode({
      id: "structured-wins",
      sub_id: "sub-ok",
      name: "Structured-Wins",
      server: "203.0.113.73",
      chain_dialer: { kind: "node", node_id: "front-ok" },
      raw_config: { "dialer-proxy": "NonExistent-Legacy-Name" },
    });
    const cycleNodeA = makeNode({
      id: "legacy-cycle-a",
      sub_id: "sub-ok",
      name: "Cycle-A",
      server: "203.0.113.74",
      chain_dialer: { kind: "node", node_id: "legacy-cycle-b" },
    });
    const cycleNodeB = makeNode({
      id: "legacy-cycle-b",
      sub_id: "sub-ok",
      name: "Cycle-B",
      server: "203.0.113.75",
      raw_config: { "dialer-proxy": "Cycle-A" },
    });

    const grpAllUnavailable = makeGroup({
      id: "grp-all-unavail",
      name: "Pool-All-Unavailable",
      member_node_ids: ["front-exh", "front-exp"],
    });

    const allNodes = [
      frontHealthy,
      frontExh,
      frontExp,
      legacyViaExhNode,
      legacyViaExhGroup,
      structuredWinsOverBadLegacy,
      cycleNodeA,
      cycleNodeB,
    ];
    const groups = [grpAllUnavailable];
    const nodesById = new Map(allNodes.map((n) => [n.id, n]));
    const groupsById = new Map(groups.map((g) => [g.id, g]));

    // Legacy resolved front node / group propagates subscription unavailability
    assert.equal(
      resolveChainFrontSubAvailability(legacyViaExhNode, unavailableSubMap, nodesById, groupsById),
      "exhausted"
    );
    assert.equal(
      resolveEffectiveNodeSubAvailability(legacyViaExhNode, unavailableSubMap, nodesById, groupsById),
      "exhausted"
    );
    assert.equal(
      resolveChainFrontSubAvailability(legacyViaExhGroup, unavailableSubMap, nodesById, groupsById),
      "expired"
    );
    assert.equal(
      resolveEffectiveNodeSubAvailability(legacyViaExhGroup, unavailableSubMap, nodesById, groupsById),
      "expired"
    );

    // Structured `chain_dialer` strictly takes precedence over legacy raw_config
    assert.equal(resolveLegacyDialerTarget(structuredWinsOverBadLegacy, allNodes, groups), null);
    assert.equal(isChainDialerBroken(structuredWinsOverBadLegacy, nodesById, groupsById), false);
    assert.deepEqual(
      getEffectiveChainDialerTarget(structuredWinsOverBadLegacy, nodesById, groupsById),
      { kind: "node", node_id: "front-ok" }
    );

    // 2-hop cycle crossing a legacy dialer-proxy edge is caught as broken on both ends
    assert.equal(isChainDialerBroken(cycleNodeA, nodesById, groupsById), true);
    assert.equal(isChainDialerBroken(cycleNodeB, nodesById, groupsById), true);

    // DIRECT & CatCloud pre-acceleration built-in targets must NEVER be misclassified as legacy chains
    const nonLegacyTargets = [
      "DIRECT",
      "direct",
      "⚡ 国内预加速入口",
      "🔄 预加速自动双活",
      "⚖️ 预加速多云均衡",
      "🎯 预加速亲和 · 阿里云443",
    ];
    for (const target of nonLegacyTargets) {
      const plain = makeNode({
        id: `plain-${target}`,
        sub_id: "sub-ok",
        name: `Plain-${target}`,
        server: "198.51.100.99",
        raw_config: { "dialer-proxy": target, dialer_proxy: "Front-Exhausted" },
      });
      assert.equal(
        resolveLegacyDialerTarget(plain, allNodes, groups),
        null,
        `must ignore built-in target: ${target}`
      );
      assert.equal(hasEffectiveChainDialer(plain), false);
      assert.equal(isChainDialerBroken(plain, nodesById, groupsById), false);
      assert.equal(
        resolveChainFrontSubAvailability(plain, unavailableSubMap, nodesById, groupsById),
        null
      );
    }

    // Unique multi-group alongside 2+ same-named nodes resolves unambiguously to the group (aligned
    // with backend ChainResolutionIndex & Mihomo group-first deduplication), whereas 1 node + 1 group
    // or 2 duplicate groups remain ambiguous.
    const dupShared1 = makeNode({ id: "s1", sub_id: "sub-x", name: "SharedPool", enabled: true });
    const dupShared2 = makeNode({ id: "s2", sub_id: "sub-x", name: "SharedPool", enabled: true });
    const uniqGroup = makeGroup({ id: "g-shared", name: "SharedPool", member_node_ids: ["s1"] });
    const landShared = makeNode({
      id: "l-shared",
      sub_id: "sub-x",
      name: "Land-Shared",
      raw_config: { "dialer-proxy": "SharedPool" },
    });
    const resUniqueGrp = resolveLegacyDialerTarget(
      landShared,
      [dupShared1, dupShared2, landShared],
      [uniqGroup]
    );
    assert.equal(resUniqueGrp?.status, "resolved_group");
    if (resUniqueGrp?.status === "resolved_group") {
      assert.equal(resUniqueGrp.groupId, "g-shared");
    }

    const dupGroup2 = makeGroup({ id: "g-shared-2", name: "SharedPool", member_node_ids: ["s2"] });
    const resDupGrps = resolveLegacyDialerTarget(
      landShared,
      [dupShared1, dupShared2, landShared],
      [uniqGroup, dupGroup2]
    );
    assert.equal(resDupGrps?.status, "ambiguous");
  });
});
