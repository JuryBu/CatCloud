// @ts-expect-error Node 24 built-in test runner (no @types/node in frontend tsconfig)
import { describe, it } from "node:test";
// @ts-expect-error Node 24 built-in strict assert
import assert from "node:assert/strict";

import type { ProbeSnapshot, ProxyNode } from "../../api/types.ts";
import { resolveNodePreAccelDisposition } from "../../utils/nodePreAccelDisposition.ts";
import {
  DEFAULT_NODE_METRIC_FILTER,
  nodeMatchesMetricCriteria,
} from "./nodeMetricFilter.ts";

function makeNode(partial: Partial<ProxyNode> = {}): ProxyNode {
  return {
    id: "n1",
    sub_id: "sub1",
    name: "TW Node",
    protocol: "anytls",
    server: "example.invalid",
    port: 11881,
    region_code: "TW",
    multiplier: 1,
    is_443_native: false,
    preaccel_eligible: true,
    preaccel_override: null,
    tags: [],
    enabled: true,
    ...partial,
  };
}

function makeCleanAll4Snap(partial: Partial<ProbeSnapshot> = {}): ProbeSnapshot {
  return {
    node_id: "n1",
    tested_at: "2026-12-01T13:00:00Z",
    ok: true,
    latency_ms: 88,
    jitter_ms: 2.1,
    loss_pct: 0,
    up_mbps: 12.5,
    down_mbps: 35.0,
    cf_loc: "TW",
    yt_gl: "TW",
    google_clean: true,
    google_risk_mismatch: false,
    keepalive_60s_ok: true,
    ip_clean: true,
    ip_risk_level: "clean",
    ip_asn: "AS3462 HiNet",
    ip_risk_flags: null,
    unlocked_sites: {
      gemini: true,
      chatgpt: true,
      claude: true,
      windsurf: true,
    },
    per_probe_up_mbps: {},
    per_probe_down_mbps: {},
    per_probe_ping_ms: {},
    per_probe_ok: {
      builtin_latency: true,
      builtin_upload: true,
      builtin_download: true,
      builtin_unlock_gemini: true,
      builtin_unlock_chatgpt: true,
      builtin_unlock_claude: true,
      builtin_unlock_windsurf: true,
    },
    per_probe_detail: {
      builtin_unlock_gemini: "semantic_gemini: unlocked=true, reason=ok_clean",
      builtin_unlock_chatgpt: "semantic_chatgpt: unlocked=true, reason=ok_clean",
      builtin_unlock_claude: "semantic_claude: unlocked=true, reason=ok_clean",
      builtin_unlock_windsurf: "semantic_windsurf: unlocked=true, reason=ok_clean",
    },
    ...partial,
  };
}

describe("Multi-group pro metric filter & preaccel disposition", () => {
  const preaccelCtx = { enabled: true, skip443Native: true, hasEnabledRelay: true };

  it("matches all4_clean + noRegionMismatch + upload/download/latency thresholds accurately", () => {
    const node = makeNode();
    const cleanSnap = makeCleanAll4Snap();
    const dcSnap = makeCleanAll4Snap({ ip_clean: false, ip_risk_level: "datacenter" });
    const mismatchSnap = makeCleanAll4Snap({ google_risk_mismatch: true });
    const slowUpSnap = makeCleanAll4Snap({ up_mbps: 2.0 });

    const strictCriteria = {
      ...DEFAULT_NODE_METRIC_FILTER,
      googleClean: true,
      noRegionMismatch: true,
      aiTier: "all4_clean" as const,
      preaccelFilter: "relayed_only" as const,
      minUpMbps: 5,
      minDownMbps: 20,
      maxLatencyMs: 150,
    };

    assert.equal(nodeMatchesMetricCriteria(node, cleanSnap, undefined, strictCriteria, preaccelCtx), true);
    assert.equal(nodeMatchesMetricCriteria(node, dcSnap, undefined, strictCriteria, preaccelCtx), false);
    assert.equal(nodeMatchesMetricCriteria(node, mismatchSnap, undefined, strictCriteria, preaccelCtx), false);
    assert.equal(nodeMatchesMetricCriteria(node, slowUpSnap, undefined, strictCriteria, preaccelCtx), false);

    // Datacenter node still matches `all4_unlocked`
    const unlockedCriteria = { ...strictCriteria, aiTier: "all4_unlocked" as const };
    assert.equal(nodeMatchesMetricCriteria(node, dcSnap, undefined, unlockedCriteria, preaccelCtx), true);
  });

  it("distinguishes relayed, overseas-443 auto-accelerated, domestic-443 skipped, and bare UDP nodes honestly", () => {
    const relayed = makeNode({ protocol: "anytls", port: 11881, is_443_native: false });
    const overseas443 = makeNode({
      protocol: "vless",
      port: 443,
      is_443_native: true,
      entry_is_cn: false,
    });
    const domestic443 = makeNode({
      protocol: "anytls",
      port: 443,
      is_443_native: true,
      entry_is_cn: true,
    });
    const bareUdp = makeNode({ protocol: "hysteria2", port: 22881, is_443_native: false });

    assert.equal(resolveNodePreAccelDisposition(relayed, true, true, true).kind, "active_relayed");
    assert.equal(resolveNodePreAccelDisposition(overseas443, true, true, true).kind, "active_relayed");
    assert.equal(resolveNodePreAccelDisposition(domestic443, true, true, true).kind, "skipped_443_native");
    assert.equal(resolveNodePreAccelDisposition(domestic443, true, false, true).kind, "active_relayed");
    assert.equal(resolveNodePreAccelDisposition(bareUdp, true, true, true).kind, "skipped_udp_only");

    // Preaccel filter `exclude_bare_udp` blocks non-443 Hysteria2 while keeping relayed and native-443 TCP
    const noBareUdp = { ...DEFAULT_NODE_METRIC_FILTER, preaccelFilter: "exclude_bare_udp" as const };
    const snap = makeCleanAll4Snap();
    assert.equal(nodeMatchesMetricCriteria(bareUdp, snap, undefined, noBareUdp, preaccelCtx), false);
    assert.equal(nodeMatchesMetricCriteria(relayed, snap, undefined, noBareUdp, preaccelCtx), true);
    assert.equal(nodeMatchesMetricCriteria(overseas443, snap, undefined, noBareUdp, preaccelCtx), true);
    assert.equal(nodeMatchesMetricCriteria(domestic443, snap, undefined, noBareUdp, preaccelCtx), true);
  });
});
