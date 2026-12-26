// @ts-expect-error Node 24 built-in strict assert
import assert from "node:assert/strict";
// @ts-expect-error Node 24 built-in test runner (no @types/node in frontend tsconfig)
import { describe, it } from "node:test";
import type { ProbeSnapshot } from "../api/types.ts";
import {
  L1_UNLOCK_STALE_MS,
  countVerifiedAiUnlocks,
  formatGoogleRegionTooltip,
  getGooglePurityState,
  getNodeAiBadgeDisplays,
  hasVerifiedAiUnlock,
} from "./aiUnlockDisplay.ts";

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

  it("downgrades >24h cached Google & AI green badges to muted stale even after a fresh latency test", () => {
    const nowMs = Date.parse("2026-12-17T04:00:00Z");
    const staleTs = "2026-12-04T04:00:00Z"; // 13 days ago
    const freshLatencyTs = "2026-12-17T03:58:00Z"; // 2 minutes ago
    const snap = makeSnap({
      tested_at: freshLatencyTs,
      per_probe_tested_at: {
        builtin_latency: freshLatencyTs,
        builtin_google_cn: staleTs,
        builtin_unlock_gemini: staleTs,
        builtin_unlock_chatgpt: staleTs,
        builtin_unlock_claude: staleTs,
        builtin_unlock_windsurf: staleTs,
      },
    });
    const purity = getGooglePurityState(snap, nowMs);
    assert.equal(purity.state, "stale_clean");
    assert.ok((purity.staleAgeMs ?? 0) >= 13 * L1_UNLOCK_STALE_MS);
    assert.match(formatGoogleRegionTooltip(snap, "TW", nowMs), /13 天前.*已超 24 小时/);

    const badges = getNodeAiBadgeDisplays(snap, nowMs);
    assert.deepEqual(
      badges.map((b) => ({
        id: b.id,
        tone: b.tone,
        state: b.state,
        label: b.label,
        unlocked: b.unlocked,
        stale: b.stale,
      })),
      [
        { id: "gemini", tone: "muted", state: "stale", label: "Gemini·旧", unlocked: false, stale: true },
        { id: "chatgpt", tone: "muted", state: "stale", label: "GPT·旧", unlocked: false, stale: true },
        { id: "claude", tone: "muted", state: "stale", label: "Claude·旧", unlocked: false, stale: true },
        { id: "windsurf", tone: "muted", state: "stale", label: "WSF·旧", unlocked: false, stale: true },
      ]
    );
    assert.equal(hasVerifiedAiUnlock(snap, nowMs), false);
  });

  it("respects exact 24h boundary: 23h59m stays green while 24h01m becomes stale", () => {
    const baseTs = Date.parse("2026-12-16T00:00:00Z");
    const snap = makeSnap({
      per_probe_tested_at: {
        builtin_google_cn: "2026-12-16T00:00:00Z",
        builtin_unlock_gemini: "2026-12-16T00:00:00Z",
        builtin_unlock_chatgpt: "2026-12-16T00:00:00Z",
        builtin_unlock_claude: "2026-12-16T00:00:00Z",
        builtin_unlock_windsurf: "2026-12-16T00:00:00Z",
      },
    });
    const justFresh = baseTs + L1_UNLOCK_STALE_MS - 60_000;
    const justStale = baseTs + L1_UNLOCK_STALE_MS + 60_000;
    assert.equal(getGooglePurityState(snap, justFresh).state, "clean");
    assert.equal(getNodeAiBadgeDisplays(snap, justFresh)[0].tone, "green");
    assert.equal(getGooglePurityState(snap, justStale).state, "stale_clean");
    assert.equal(getNodeAiBadgeDisplays(snap, justStale)[0].state, "stale");
  });

  it("suppresses Gemini green to amber flaky warning when recent_google_dirty_count > 0", () => {
    const nowMs = Date.parse("2026-12-17T04:00:00Z");
    const snap = makeSnap({
      google_clean: true,
      recent_google_dirty_count: 3,
      last_google_dirty_at: "2026-12-17T03:09:06Z",
      per_probe_tested_at: {
        builtin_google_cn: "2026-12-17T03:55:00Z",
        builtin_unlock_gemini: "2026-12-17T03:55:00Z",
      },
    });
    assert.equal(getGooglePurityState(snap, nowMs).state, "flaky");
    const gemini = getNodeAiBadgeDisplays(snap, nowMs).find((b) => b.id === "gemini")!;
    assert.equal(gemini.tone, "amber");
    assert.equal(gemini.state, "flaky");
    assert.equal(gemini.label, "Gemini·偶送中");
    assert.equal(gemini.unlocked, false);
    assert.match(gemini.tooltip, /API LOCATION/);
  });

  it("never whitewashes stale blocked or proxy_risk badges into muted stale", () => {
    const nowMs = Date.parse("2026-12-17T04:00:00Z");
    const oldTs = "2026-12-01T00:00:00Z";
    const blockedSnap = makeSnap({
      google_clean: false,
      unlocked_sites: { gemini: false, chatgpt: false, claude: false, windsurf: false },
      per_probe_tested_at: {
        builtin_google_cn: oldTs,
        builtin_unlock_gemini: oldTs,
        builtin_unlock_chatgpt: oldTs,
        builtin_unlock_claude: oldTs,
        builtin_unlock_windsurf: oldTs,
      },
    });
    assert.equal(getGooglePurityState(blockedSnap, nowMs).state, "cn");
    assert.ok(getNodeAiBadgeDisplays(blockedSnap, nowMs).every((b) => b.tone === "red" && b.state === "blocked"));
  });

  it("treats invalid, future (>5m), NaN now, or L0-only missing-key maps as stale instead of fresh", () => {
    const nowMs = Date.parse("2026-12-17T04:00:00Z");
    const invalidTsSnap = makeSnap({
      google_clean: true,
      unlocked_sites: { gemini: true, chatgpt: true, claude: true, windsurf: true },
      per_probe_tested_at: {
        builtin_google_cn: "not-a-timestamp",
        builtin_unlock_gemini: "not-a-timestamp",
        builtin_unlock_chatgpt: "2026-12-19T04:00:00Z", // 2 days in the future
        builtin_unlock_claude: "2026-12-17T03:58:00Z",
        builtin_unlock_windsurf: "2026-12-18T00:00:00Z", // future
      },
    });
    assert.equal(getGooglePurityState(invalidTsSnap, nowMs).state, "stale_clean");
    const badges = getNodeAiBadgeDisplays(invalidTsSnap, nowMs);
    assert.equal(badges.find((b) => b.id === "gemini")?.state, "stale");
    assert.equal(badges.find((b) => b.id === "chatgpt")?.state, "stale");
    assert.equal(badges.find((b) => b.id === "claude")?.state, "clean");
    assert.equal(badges.find((b) => b.id === "windsurf")?.state, "stale");

    // Populated map with only fresh L0 latency lacks L1 timestamp proof -> stale
    const l0OnlyMapSnap = makeSnap({
      google_clean: true,
      unlocked_sites: { gemini: true, chatgpt: true, claude: true, windsurf: true },
      per_probe_tested_at: {
        builtin_latency: "2026-12-17T03:59:00Z",
      },
    });
    assert.equal(getGooglePurityState(l0OnlyMapSnap, nowMs).state, "stale_clean");
    assert.equal(countVerifiedAiUnlocks(l0OnlyMapSnap, nowMs), 0);
    assert.equal(getGooglePurityState(l0OnlyMapSnap, Number.NaN).state, "stale_clean");
  });

  it("still marks flaky and suppresses Gemini green when google_clean is null but recent_google_dirty_count > 0", () => {
    const nowMs = Date.parse("2026-12-17T04:00:00Z");
    const snap = makeSnap({
      google_clean: null,
      recent_google_dirty_count: 2,
      unlocked_sites: { gemini: true, chatgpt: true, claude: true, windsurf: true },
      per_probe_tested_at: {
        builtin_unlock_gemini: "2026-12-17T03:58:00Z",
        builtin_unlock_chatgpt: "2026-12-17T03:58:00Z",
        builtin_unlock_claude: "2026-12-17T03:58:00Z",
        builtin_unlock_windsurf: "2026-12-17T03:58:00Z",
      },
    });
    assert.equal(getGooglePurityState(snap, nowMs).state, "flaky");
    const gemini = getNodeAiBadgeDisplays(snap, nowMs).find((b) => b.id === "gemini")!;
    assert.equal(gemini.state, "flaky");
    assert.equal(gemini.unlocked, false);
    assert.equal(countVerifiedAiUnlocks(snap, nowMs), 3);
  });

  it("requires every claimed positive L1 probe timestamp in a non-empty per_probe_tested_at map", () => {
    const nowMs = Date.parse("2026-12-17T04:00:00Z");
    const freshTs = "2026-12-17T03:58:00Z";
    const missingGoogleTs = makeSnap({
      google_clean: true,
      unlocked_sites: { gemini: true },
      per_probe_tested_at: {
        builtin_unlock_gemini: freshTs,
      },
    });
    assert.equal(getGooglePurityState(missingGoogleTs, nowMs).state, "stale_clean");
    assert.equal(
      getNodeAiBadgeDisplays(missingGoogleTs, nowMs).find((b) => b.id === "gemini")?.state,
      "stale"
    );

    const missingGeminiTs = makeSnap({
      google_clean: true,
      unlocked_sites: { gemini: true },
      per_probe_tested_at: {
        builtin_google_cn: freshTs,
      },
    });
    assert.equal(getGooglePurityState(missingGeminiTs, nowMs).state, "clean");
    assert.equal(
      getNodeAiBadgeDisplays(missingGeminiTs, nowMs).find((b) => b.id === "gemini")?.state,
      "stale"
    );
  });

  it("renders Gemini web-only /sorry CAPTCHA as soft amber advisory while rejecting hard blocks and asn injection", () => {
    const nowMs = Date.parse("2026-12-27T01:00:00Z");
    const freshTs = "2026-12-27T00:55:00Z";
    const sorryDetail =
      "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=true, yt_gl=TW, cf_loc=TW, ip_risk=clean, flags=[], asn=AS3462";

    const sorrySnap = makeSnap({
      google_clean: true,
      yt_gl: "TW",
      cf_loc: "TW",
      ip_risk_level: "clean",
      unlocked_sites: { gemini: false, chatgpt: true, claude: true, windsurf: true },
      per_probe_detail: { builtin_unlock_gemini: sorryDetail },
      per_probe_tested_at: {
        builtin_google_cn: freshTs,
        builtin_unlock_gemini: freshTs,
      },
    });
    const badge = getNodeAiBadgeDisplays(sorrySnap, nowMs).find((b) => b.id === "gemini");
    assert.equal(badge?.tone, "amber");
    assert.equal(badge?.label, "Gemini·验证");
    assert.equal(badge?.unlocked, true);

    // Hard region_unsupported / body=true / HTTP 403 / untrusted asn injection / missing unlocked MUST remain red blocked.
    for (const hardDetail of [
      "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=region_unsupported, cloudcode=ok(status=401), google_clean=true",
      "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=403,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=true",
      "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=true), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=true",
      "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=ok(status=200,eligible), cloudcode=blocked(status=403), google_clean=true, yt_gl=TW, cf_loc=TW, ip_risk=clean, flags=[], asn=AS9999, app_redirect_kind=sorry_captcha, cloudcode=ok(status=401)",
      "semantic_gemini: reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=true",
      "代理连接超时，无法完成检测",
    ]) {
      const hardSnap = makeSnap({
        google_clean: true,
        yt_gl: "TW",
        cf_loc: "TW",
        ip_risk_level: "clean",
        unlocked_sites: { gemini: false },
        per_probe_detail: { builtin_unlock_gemini: hardDetail },
        per_probe_tested_at: {
          builtin_google_cn: freshTs,
          builtin_unlock_gemini: freshTs,
        },
      });
      const hardBadge = getNodeAiBadgeDisplays(hardSnap, nowMs).find((b) => b.id === "gemini");
      assert.equal(hardBadge?.tone, "red", `must stay red for ${hardDetail}`);
      assert.equal(hardBadge?.unlocked, false, `must stay locked for ${hardDetail}`);
    }
  });
});
