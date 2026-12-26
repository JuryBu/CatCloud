// @ts-expect-error Node 24 built-in strict assert
import assert from "node:assert/strict";
// @ts-expect-error Node 24 built-in test runner (no @types/node in frontend tsconfig)
import test from "node:test";
import type { ProbeSnapshot, ProxyNode } from "../api/tauri";
import {
  defaultQuickNodeSortDir,
  getNodeInstabilityBadgeInfo,
  sortQuickPickerNodes,
} from "./quickNodeSort.ts";

function makeNode(id: string, name: string): ProxyNode {
  return {
    id,
    name,
    protocol: "trojan",
    server: "example.com",
    port: 443,
    region_code: "TW",
    sub_id: "sub-1",
    enabled: true,
  } as ProxyNode;
}

function makeSnap(partial: Partial<ProbeSnapshot>): ProbeSnapshot {
  return {
    node_id: "n",
    ok: true,
    latency_ms: 150,
    ...partial,
  } as ProbeSnapshot;
}

test("defaultQuickNodeSortDir chooses natural defaults for each sort key", () => {
  assert.equal(defaultQuickNodeSortDir("recommended"), "desc");
  assert.equal(defaultQuickNodeSortDir("latency"), "asc");
  assert.equal(defaultQuickNodeSortDir("down"), "desc");
  assert.equal(defaultQuickNodeSortDir("up"), "desc");
  assert.equal(defaultQuickNodeSortDir("name"), "asc");
});

test("sortQuickPickerNodes supports recommended, latency, download, upload, and name in both directions", () => {
  const nodes = [
    makeNode("n1", "台湾 04 [Home] | 2x [A]"),
    makeNode("n2", "台湾 02 [A]"),
    makeNode("n3", "纯净住宅家宽5"),
    makeNode("n4", "台湾 03 HiNet"),
    makeNode("n5", "未测节点"),
  ];

  const probes: Record<string, ProbeSnapshot> = {
    n1: makeSnap({
      node_id: "n1",
      latency_ms: 149,
      down_mbps: 20.7,
      up_mbps: 6.2,
      google_clean: true,
      unlocked_sites: { gemini: true, claude: true },
    }),
    n2: makeSnap({
      node_id: "n2",
      latency_ms: 120,
      down_mbps: 33.5,
      up_mbps: 12.0,
      google_clean: true,
      unlocked_sites: { gemini: true },
    }),
    n3: makeSnap({
      node_id: "n3",
      latency_ms: 115,
      google_clean: false,
      unlocked_sites: { claude: true },
    }),
    n4: makeSnap({
      node_id: "n4",
      latency_ms: 145,
      down_mbps: 23.0,
      up_mbps: 9.6,
      google_clean: true,
      unlocked_sites: { gemini: true, claude: true, chatgpt: true },
    }),
  };

  // Recommended desc: pins current node first, then prefers clean + more AI unlocks over dirty node.
  const recDesc = sortQuickPickerNodes({
    nodes,
    probes,
    currentNodeId: "n1",
    sortKey: "recommended",
    sortDir: "desc",
  }).map((n) => n.id);
  assert.deepEqual(recDesc, ["n1", "n4", "n2", "n3", "n5"]);

  // Latency asc: strictly by measured latency ascending, untested sinks to bottom.
  const latAsc = sortQuickPickerNodes({
    nodes,
    probes,
    currentNodeId: "n1",
    sortKey: "latency",
    sortDir: "asc",
  }).map((n) => n.id);
  assert.deepEqual(latAsc, ["n3", "n2", "n4", "n1", "n5"]);

  // Latency desc: measured latencies reversed, untested still at bottom.
  const latDesc = sortQuickPickerNodes({
    nodes,
    probes,
    currentNodeId: "n1",
    sortKey: "latency",
    sortDir: "desc",
  }).map((n) => n.id);
  assert.deepEqual(latDesc, ["n1", "n4", "n2", "n3", "n5"]);

  // Download desc / asc: nodes without bandwidth sink to bottom.
  const downDesc = sortQuickPickerNodes({
    nodes,
    probes,
    currentNodeId: "n1",
    sortKey: "down",
    sortDir: "desc",
  }).map((n) => n.id);
  assert.deepEqual(downDesc.slice(0, 3), ["n2", "n4", "n1"]);
  assert.equal(downDesc[4], "n5");

  const downAsc = sortQuickPickerNodes({
    nodes,
    probes,
    currentNodeId: "n1",
    sortKey: "down",
    sortDir: "asc",
  }).map((n) => n.id);
  assert.deepEqual(downAsc.slice(0, 3), ["n1", "n4", "n2"]);

  // Upload desc
  const upDesc = sortQuickPickerNodes({
    nodes,
    probes,
    currentNodeId: "n1",
    sortKey: "up",
    sortDir: "desc",
  }).map((n) => n.id);
  assert.deepEqual(upDesc.slice(0, 3), ["n2", "n4", "n1"]);

  // Name asc vs desc reverses order strictly.
  const nameAsc = sortQuickPickerNodes({
    nodes,
    probes,
    currentNodeId: "n1",
    sortKey: "name",
    sortDir: "asc",
  }).map((n) => n.id);
  const nameDesc = sortQuickPickerNodes({
    nodes,
    probes,
    currentNodeId: "n1",
    sortKey: "name",
    sortDir: "desc",
  }).map((n) => n.id);
  assert.deepEqual(nameDesc, [...nameAsc].reverse());
});

test("sortQuickPickerNodes gently demotes unstable observation-tier nodes behind stable nodes while preserving Google purity redline", () => {
  const nodes = [
    makeNode("stable", "稳态节点"),
    makeNode("storm6h", "近期风暴节点"),
    makeNode("flaky2", "多次失稳节点"),
    makeNode("once", "单次失稳节点"),
    makeNode("dirty", "送中节点"),
  ];

  const probes: Record<string, ProbeSnapshot> = {
    stable: makeSnap({
      node_id: "stable",
      latency_ms: 140,
      google_clean: true,
      unlocked_sites: { gemini: true },
    }),
    storm6h: makeSnap({
      node_id: "storm6h",
      latency_ms: 60,
      google_clean: true,
      unlocked_sites: { gemini: true, claude: true, chatgpt: true, windsurf: true },
      recent_instability_count: 1,
      recent_storm_count: 1,
      recent_6h_storm_count: 1,
      last_instability_at: "2026-12-06T12:00:00Z",
    }),
    flaky2: makeSnap({
      node_id: "flaky2",
      latency_ms: 80,
      google_clean: true,
      unlocked_sites: { gemini: true, claude: true, chatgpt: true },
      recent_instability_count: 2,
      recent_storm_count: 0,
      recent_6h_storm_count: 0,
    }),
    once: makeSnap({
      node_id: "once",
      latency_ms: 90,
      google_clean: true,
      unlocked_sites: { gemini: true, claude: true },
      recent_instability_count: 1,
      recent_storm_count: 0,
      recent_6h_storm_count: 0,
    }),
    dirty: makeSnap({
      node_id: "dirty",
      latency_ms: 50,
      google_clean: false,
      unlocked_sites: { gemini: true, claude: true, chatgpt: true, windsurf: true },
    }),
  };

  const ordered = sortQuickPickerNodes({
    nodes,
    probes,
    currentNodeId: "",
    sortKey: "recommended",
    sortDir: "desc",
  }).map((n) => n.id);

  // Stable tier (once + stable) MUST come before unstable observation tier (storm6h + flaky2),
  // and clean unstable nodes STILL stay ahead of Google-dirty node.
  assert.deepEqual(ordered, ["once", "stable", "storm6h", "flaky2", "dirty"]);

  // Badge helper formatting semantics
  assert.equal(getNodeInstabilityBadgeInfo(probes.stable), null);
  assert.deepEqual(getNodeInstabilityBadgeInfo(probes.storm6h), {
    kind: "storm",
    count: 1,
    instabilityCount: 1,
    stormCount: 1,
    storm6hCount: 1,
    lastInstabilityAt: "2026-12-06T12:00:00Z",
  });
  assert.deepEqual(getNodeInstabilityBadgeInfo(probes.flaky2), {
    kind: "instability",
    count: 2,
    instabilityCount: 2,
    stormCount: 0,
    storm6hCount: 0,
    lastInstabilityAt: null,
  });
});

test("untested synthetic instability snapshot ranks behind untested clean node and ahead of real failed probe", () => {
  const nodes = [
    makeNode("real-failed", "A-实测失败节点"),
    makeNode("untested-storm", "B-未测风暴节点"),
    makeNode("untested-clean", "C-未测干净节点"),
    makeNode("real-ok", "D-实测健康节点"),
  ];

  const probes: Record<string, ProbeSnapshot | undefined> = {
    "real-ok": makeSnap({
      node_id: "real-ok",
      tested_at: "2026-12-06T12:00:00Z",
      ok: true,
      latency_ms: 95,
      google_clean: true,
    }),
    // Pure runtime-instability synthetic snapshot from backend (`ok: false, tested_at: ""`, empty probe maps)
    "untested-storm": {
      node_id: "untested-storm",
      tested_at: "",
      ok: false,
      latency_ms: null,
      jitter_ms: null,
      loss_pct: null,
      up_mbps: null,
      down_mbps: null,
      cf_loc: null,
      yt_gl: null,
      google_clean: null,
      google_risk_mismatch: false,
      keepalive_60s_ok: null,
      unlocked_sites: {},
      per_probe_ok: {},
      per_probe_up_mbps: {},
      per_probe_down_mbps: {},
      per_probe_ping_ms: {},
      recent_instability_count: 1,
      recent_storm_count: 1,
      recent_6h_storm_count: 1,
      last_instability_at: "2026-12-06T12:30:00Z",
    },
    "untested-clean": undefined,
    "real-failed": makeSnap({
      node_id: "real-failed",
      tested_at: "2026-12-06T12:00:00Z",
      ok: false,
      latency_ms: null,
      per_probe_ok: { builtin_latency: false },
    }),
  };

  const ordered = sortQuickPickerNodes({
    nodes,
    probes,
    currentNodeId: "",
    sortKey: "recommended",
    sortDir: "desc",
  }).map((n) => n.id);

  // Clean untested node MUST rank ahead of synthetic-instability untested storm node
  // (previously broken because googleCleanTier gave synthetic snap 2 > undefined's 1),
  // while synthetic untested storm node stays ahead of a genuinely probe-failed node.
  assert.deepEqual(ordered, ["real-ok", "untested-clean", "untested-storm", "real-failed"]);
});

test("sortQuickPickerNodes never rewards 13-day-old stale AI green badges over freshly verified nodes", () => {
  const nowMs = Date.parse("2026-12-17T04:00:00Z");
  const oldTs = "2026-12-04T04:00:00Z";
  const freshTs = "2026-12-17T03:58:00Z";
  const nodes = [
    makeNode("stale-four", "四标旧绿"),
    makeNode("fresh-one", "单标新绿"),
  ];
  const probes: Record<string, ProbeSnapshot> = {
    "stale-four": makeSnap({
      node_id: "stale-four",
      latency_ms: 200,
      google_clean: true,
      unlocked_sites: { gemini: true, chatgpt: true, claude: true, windsurf: true },
      per_probe_tested_at: {
        builtin_latency: freshTs,
        builtin_google_cn: freshTs,
        builtin_unlock_gemini: oldTs,
        builtin_unlock_chatgpt: oldTs,
        builtin_unlock_claude: oldTs,
        builtin_unlock_windsurf: oldTs,
      },
    }),
    "fresh-one": makeSnap({
      node_id: "fresh-one",
      latency_ms: 20,
      google_clean: true,
      unlocked_sites: { chatgpt: true },
      per_probe_tested_at: {
        builtin_latency: freshTs,
        builtin_google_cn: freshTs,
        builtin_unlock_chatgpt: freshTs,
      },
    }),
  };
  const ordered = sortQuickPickerNodes({
    nodes,
    probes,
    currentNodeId: "",
    sortKey: "recommended",
    sortDir: "desc",
    nowMs,
  }).map((n) => n.id);
  assert.deepEqual(ordered, ["fresh-one", "stale-four"]);
});

test("recommended sort ranks fully clean nodes ahead of lower-latency Gemini web /sorry CAPTCHA nodes", () => {
  const nowMs = Date.parse("2026-12-27T01:00:00Z");
  const freshTs = "2026-12-27T00:55:00Z";
  const nodes = [
    makeNode("captcha-fast", "HiNet 低延迟验证"),
    makeNode("clean-slower", "全绿直连"),
  ];
  const probes: Record<string, ProbeSnapshot> = {
    "captcha-fast": makeSnap({
      node_id: "captcha-fast",
      latency_ms: 40,
      google_clean: true,
      yt_gl: "TW",
      cf_loc: "TW",
      ip_risk_level: "clean",
      unlocked_sites: { gemini: false, chatgpt: true, claude: true, windsurf: true },
      per_probe_detail: {
        builtin_unlock_gemini:
          "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=true, yt_gl=TW, cf_loc=TW, ip_risk=clean, flags=[], asn=AS3462",
      },
      per_probe_tested_at: {
        builtin_latency: freshTs,
        builtin_google_cn: freshTs,
        builtin_unlock_gemini: freshTs,
        builtin_unlock_chatgpt: freshTs,
        builtin_unlock_claude: freshTs,
        builtin_unlock_windsurf: freshTs,
      },
    }),
    "clean-slower": makeSnap({
      node_id: "clean-slower",
      latency_ms: 120,
      google_clean: true,
      yt_gl: "TW",
      cf_loc: "TW",
      ip_risk_level: "clean",
      unlocked_sites: { gemini: true, chatgpt: true, claude: true, windsurf: true },
      per_probe_tested_at: {
        builtin_latency: freshTs,
        builtin_google_cn: freshTs,
        builtin_unlock_gemini: freshTs,
        builtin_unlock_chatgpt: freshTs,
        builtin_unlock_claude: freshTs,
        builtin_unlock_windsurf: freshTs,
      },
    }),
  };
  const ordered = sortQuickPickerNodes({
    nodes,
    probes,
    currentNodeId: "",
    sortKey: "recommended",
    sortDir: "desc",
    nowMs,
  }).map((n) => n.id);
  assert.deepEqual(ordered, ["clean-slower", "captcha-fast"]);
});
