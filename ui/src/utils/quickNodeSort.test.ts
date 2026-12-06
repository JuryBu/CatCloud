// @ts-expect-error Node 24 built-in strict assert
import assert from "node:assert/strict";
// @ts-expect-error Node 24 built-in test runner (no @types/node in frontend tsconfig)
import test from "node:test";
import type { ProbeSnapshot, ProxyNode } from "../api/tauri";
import {
  defaultQuickNodeSortDir,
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
