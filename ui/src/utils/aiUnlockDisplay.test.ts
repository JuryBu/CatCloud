// @ts-expect-error Node 24 built-in strict assert
import assert from "node:assert/strict";
// @ts-expect-error Node 24 built-in test runner (no @types/node in frontend tsconfig)
import { describe, it } from "node:test";
import type { ProbeSnapshot } from "../api/types.ts";
import { getNodeAiBadgeDisplays } from "./aiUnlockDisplay.ts";

function makeSnap(patch: Partial<ProbeSnapshot> = {}): ProbeSnapshot {
  return {
    node_id: "node-test-1",
    tested_at: "2026-11-30T06:00:00Z",
    ok: true,
    latency_ms: 88,
    jitter_ms: 4,
    loss_pct: 0,
    up_mbps: 18,
    down_mbps: 80,
    cf_loc: "TW",
    yt_gl: "TW",
    google_clean: true,
    google_risk_mismatch: false,
    keepalive_60s_ok: true,
    ip_clean: true,
    ip_risk_level: "clean",
    ip_asn: "AS3462 Hinet",
    ip_risk_flags: "",
    unlocked_sites: {
      gemini: true,
      chatgpt: true,
      claude: true,
      windsurf: true,
    },
    per_probe_ok: {
      builtin_unlock_gemini: true,
      builtin_unlock_chatgpt: true,
      builtin_unlock_claude: true,
      builtin_unlock_windsurf: true,
    },
    per_probe_ping_ms: {},
    per_probe_up_mbps: {},
    per_probe_down_mbps: {},
    per_probe_detail: {
      builtin_unlock_gemini: "semantic_gemini: unlocked=true, reason=ok_clean",
      builtin_unlock_chatgpt: "semantic_chatgpt: unlocked=true, reason=ok_clean",
      builtin_unlock_claude: "semantic_claude: unlocked=true, reason=ok_clean",
      builtin_unlock_windsurf: "semantic_windsurf: unlocked=true, reason=ok_clean",
    },
    ...patch,
  };
}

describe("aiUnlockDisplay - 4-state real software badges", () => {
  it("shows all four badges green on a clean residential node", () => {
    const badges = getNodeAiBadgeDisplays(makeSnap());
    assert.deepEqual(
      badges.map((b) => ({ id: b.id, tone: b.tone, label: b.label, unlocked: b.unlocked })),
      [
        { id: "gemini", tone: "green", label: "Gemini", unlocked: true },
        { id: "chatgpt", tone: "green", label: "ChatGPT", unlocked: true },
        { id: "claude", tone: "green", label: "Claude", unlocked: true },
        { id: "windsurf", tone: "green", label: "Windsurf", unlocked: true },
      ]
    );
  });

  it("forces Gemini red even if legacy cache has gemini=true when google_clean is false, and keeps other measured sites distinct from untested", () => {
    const snap = makeSnap({
      google_clean: false,
      yt_gl: "HK",
      cf_loc: "HK",
      unlocked_sites: {
        gemini: true, // stale legacy false-green cache
        chatgpt: false,
        claude: false,
        windsurf: false,
      },
      per_probe_ok: {
        builtin_unlock_gemini: true,
        builtin_unlock_chatgpt: false,
        builtin_unlock_claude: false,
        builtin_unlock_windsurf: false,
      },
    });
    const badges = getNodeAiBadgeDisplays(snap);
    assert.deepEqual(
      badges.map((b) => ({ id: b.id, tone: b.tone, label: b.label, unlocked: b.unlocked })),
      [
        { id: "gemini", tone: "red", label: "Gemini·受限", unlocked: false },
        { id: "chatgpt", tone: "red", label: "GPT·受限", unlocked: false },
        { id: "claude", tone: "red", label: "Claude·受限", unlocked: false },
        { id: "windsurf", tone: "red", label: "WSF·受限", unlocked: false },
      ]
    );
  });

  it("blocks all four badges with red risk state on high-risk proxy IPs", () => {
    const snap = makeSnap({
      ip_clean: false,
      ip_risk_level: "proxy_risk",
      ip_risk_flags: "proxy,datacenter",
      unlocked_sites: {
        gemini: false,
        chatgpt: false,
        claude: false,
        windsurf: false,
      },
    });
    const badges = getNodeAiBadgeDisplays(snap);
    assert.deepEqual(
      badges.map((b) => ({ id: b.id, tone: b.tone, label: b.label, unlocked: b.unlocked })),
      [
        { id: "gemini", tone: "red", label: "Gemini·风控", unlocked: false },
        { id: "chatgpt", tone: "red", label: "GPT·风控", unlocked: false },
        { id: "claude", tone: "red", label: "Claude·风控", unlocked: false },
        { id: "windsurf", tone: "red", label: "WSF·风控", unlocked: false },
      ]
    );
  });

  it("marks datacenter IPs amber so users can spot Claude Code & Devin IDC risk", () => {
    const snap = makeSnap({
      ip_clean: false,
      ip_risk_level: "datacenter",
      ip_risk_flags: "datacenter",
    });
    const badges = getNodeAiBadgeDisplays(snap);
    assert.deepEqual(
      badges.map((b) => ({ id: b.id, tone: b.tone, label: b.label, unlocked: b.unlocked })),
      [
        { id: "gemini", tone: "amber", label: "Gemini·机房", unlocked: true },
        { id: "chatgpt", tone: "amber", label: "GPT·机房", unlocked: true },
        { id: "claude", tone: "amber", label: "Claude·机房", unlocked: true },
        { id: "windsurf", tone: "amber", label: "WSF·机房", unlocked: true },
      ]
    );
  });

  it("keeps genuinely untested sites muted", () => {
    const snap = makeSnap({
      google_clean: null,
      ip_clean: null,
      ip_risk_level: null,
      unlocked_sites: {},
      per_probe_ok: {},
      per_probe_detail: {},
    });
    const badges = getNodeAiBadgeDisplays(snap);
    assert.ok(badges.every((b) => b.tone === "muted" && !b.measured && !b.unlocked));
  });
});
