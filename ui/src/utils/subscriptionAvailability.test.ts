// @ts-expect-error Node 24 built-in test runner (no @types/node in frontend tsconfig)
import { describe, it } from "node:test";
// @ts-expect-error Node 24 built-in strict assert
import assert from "node:assert/strict";

import type { MultiGroup, ProxyNode, SubscriptionRecord } from "../api/types";
import {
  buildUnavailableSubMap,
  getSubscriptionAvailability,
  isChainDialerBroken,
  parseRfc3339TimestampMs,
  resolveChainFrontSubAvailability,
  resolveEffectiveNodeSubAvailability,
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
});
