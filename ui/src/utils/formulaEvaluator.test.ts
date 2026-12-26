// @ts-expect-error Node 24 built-in test runner (no @types/node in frontend tsconfig)
import { describe, it } from "node:test";
// @ts-expect-error Node 24 built-in strict assert
import assert from "node:assert/strict";

import type { ProbeSnapshot, ProxyNode } from "../api/types.ts";
import {
  FORMULA_CHEAP_FIRST,
  FORMULA_COST_EFFECTIVE,
  FORMULA_MAX_PERF,
  FORMULA_WSF_CLEAN,
  assessNodeAgainstGates,
  buildEvalContextForNode,
  checkHardGate,
  detectFormulaPreset,
  evaluateFormulaSafely,
  lookupSiteUnlockedRaw,
  tokenizeFormula,
  type EvalContext,
} from "./formulaEvaluator.ts";

function makeNode(overrides: Partial<ProxyNode> = {}): ProxyNode {
  return {
    id: "node-1",
    sub_id: "sub-1",
    name: "JP-Tokyo-01 · 1x",
    protocol: "vless",
    server: "203.0.113.10",
    port: 443,
    region_code: "JP",
    multiplier: 1.0,
    is_443_native: true,
    preaccel_override: null,
    tags: [],
    enabled: true,
    ...overrides,
  };
}

function makeSnap(overrides: Partial<ProbeSnapshot> = {}): ProbeSnapshot {
  return {
    node_id: "node-1",
    tested_at: "2026-11-28T08:00:00Z",
    ok: true,
    latency_ms: 80,
    jitter_ms: 4,
    loss_pct: 0,
    up_mbps: 20,
    down_mbps: 160,
    cf_loc: "NRT",
    yt_gl: "JP",
    google_clean: true,
    google_risk_mismatch: false,
    keepalive_60s_ok: true,
    ip_clean: true,
    ip_risk_level: "clean",
    ip_asn: "AS15169 Example ISP",
    ip_risk_flags: null,
    unlocked_sites: {
      chatgpt: true,
      gemini: true,
      claude: true,
      windsurf: true,
    },
    per_probe_ok: {
      builtin_latency: true,
      builtin_unlock_windsurf: true,
    },
    per_probe_up_mbps: { antigravity: 24.5 },
    per_probe_down_mbps: { dl: 190 },
    per_probe_ping_ms: { chatgpt: 92 },
    per_probe_detail: {
      builtin_unlock_windsurf: "semantic_windsurf(status=415, ip_risk=clean)",
    },
    per_probe_tested_at: { builtin_latency: "2026-11-28T08:00:00Z" },
    ...overrides,
  };
}

describe("formulaEvaluator - tokenizer & AST evaluation", () => {
  it("tokenizes valid expressions and rejects malformed operators, quotes, and numbers", () => {
    const ok = tokenizeFormula('up_mbps * 35 + site_unlocked("gemini") == 1 && !false');
    assert.equal(ok.error, null);
    assert.ok(ok.tokens.length > 0);

    assert.notEqual(tokenizeFormula("a = 1").error, null);
    assert.notEqual(tokenizeFormula("a & b").error, null);
    assert.notEqual(tokenizeFormula("a | b").error, null);
    assert.notEqual(tokenizeFormula('site_unlocked("unclosed').error, null);
    assert.notEqual(tokenizeFormula("12.").error, null);
    assert.notEqual(tokenizeFormula("up_mbps $ 2").error, null);
  });

  it("evaluates arithmetic precedence, unary ops, safe divide-by-zero, logic, and builtins", () => {
    const ctx: EvalContext = buildEvalContextForNode(makeNode(), makeSnap());

    assert.equal(evaluateFormulaSafely("2 + 3 * 4", ctx).value, 14);
    assert.equal(evaluateFormulaSafely("(2 + 3) * 4", ctx).value, 20);
    assert.equal(evaluateFormulaSafely("-5 + 12", ctx).value, 7);
    assert.equal(evaluateFormulaSafely("!0 && !false && true", ctx).value, 1);
    assert.equal(evaluateFormulaSafely("10 / 0", ctx).value, 0);
    assert.equal(evaluateFormulaSafely("min(down_mbps, 100)", ctx).value, 100);
    assert.equal(evaluateFormulaSafely("max(multiplier, 0.25)", ctx).value, 1);
    assert.equal(evaluateFormulaSafely("abs(-42.5)", ctx).value, 42.5);
    // clamp handles swapped bounds cleanly
    assert.equal(evaluateFormulaSafely("clamp(250, 200, 10)", ctx).value, 200);
    assert.equal(evaluateFormulaSafely("clamp(-5, 200, 10)", ctx).value, 10);
    assert.equal(evaluateFormulaSafely("if(ping_ms < 100, 1000, 0)", ctx).value, 1000);
    assert.equal(evaluateFormulaSafely("if(ping_ms > 100, 1000, 50)", ctx).value, 50);

    // Preset formulas compute exact expected scores
    const costRes = evaluateFormulaSafely(FORMULA_COST_EFFECTIVE, ctx);
    assert.equal(costRes.ok, true);
    // (20*35 + 160*0.25 - 80*0.08 - 4*0.15) / 1 = 700 + 40 - 6.4 - 0.6 = 733
    assert.ok(Math.abs(costRes.value - 733) < 1e-6);

    const wsfRes = evaluateFormulaSafely(FORMULA_WSF_CLEAN, ctx);
    assert.equal(wsfRes.ok, true);
    assert.ok(Math.abs(wsfRes.value - 853) < 1e-6);

    const perfRes = evaluateFormulaSafely(FORMULA_MAX_PERF, ctx);
    assert.equal(perfRes.ok, true);
    // 20*45 + 160*0.35 - 80*0.1 = 900 + 56 - 8 = 948
    assert.ok(Math.abs(perfRes.value - 948) < 1e-6);

    // Cheap-first preset detection & latency-only monotonicity (0.2x > 1x > 3x, zero negative inversion)
    assert.equal(detectFormulaPreset(FORMULA_CHEAP_FIRST), "cheap_first");
    assert.equal(detectFormulaPreset(FORMULA_COST_EFFECTIVE), "cost_effective");
    assert.equal(detectFormulaPreset(FORMULA_MAX_PERF), "max_perf");
    assert.equal(detectFormulaPreset("up_mbps * 10"), "custom");

    const latencyOnlySnap = makeSnap({
      latency_ms: 120,
      jitter_ms: 5,
      up_mbps: null,
      down_mbps: null,
      per_probe_up_mbps: {},
      per_probe_down_mbps: {},
    });
    const cheap02 = evaluateFormulaSafely(
      FORMULA_CHEAP_FIRST,
      buildEvalContextForNode(makeNode({ multiplier: 0.2 }), latencyOnlySnap)
    );
    const cheap10 = evaluateFormulaSafely(
      FORMULA_CHEAP_FIRST,
      buildEvalContextForNode(makeNode({ multiplier: 1.0 }), latencyOnlySnap)
    );
    const cheap30 = evaluateFormulaSafely(
      FORMULA_CHEAP_FIRST,
      buildEvalContextForNode(makeNode({ multiplier: 3.0 }), latencyOnlySnap)
    );
    assert.equal(cheap02.ok && cheap10.ok && cheap30.ok, true);
    assert.ok(cheap02.value > cheap10.value && cheap10.value > cheap30.value);
  });

  it("handles probe/site addressing with aliases and safe fallback values", () => {
    const ctx = buildEvalContextForNode(
      makeNode(),
      makeSnap({
        unlocked_sites: { google_ai: true, ChatGPT: false },
      })
    );

    assert.equal(evaluateFormulaSafely('probe_up("antigravity")', ctx).value, 24.5);
    assert.equal(evaluateFormulaSafely('probe_up("missing")', ctx).value, 20);
    assert.equal(evaluateFormulaSafely('probe_down("dl")', ctx).value, 190);
    assert.equal(evaluateFormulaSafely('probe_ping("chatgpt")', ctx).value, 92);
    assert.equal(evaluateFormulaSafely('probe_ping("missing")', ctx).value, 80);
    assert.equal(evaluateFormulaSafely('probe_ok("builtin_unlock_windsurf")', ctx).value, 1);
    assert.equal(evaluateFormulaSafely('probe_ok("unknown")', ctx).value, 0);

    // Gemini / google_ai / gemini_aistudio aliases & case-insensitivity
    assert.equal(lookupSiteUnlockedRaw(ctx.unlockedSites, "gemini"), true);
    assert.equal(lookupSiteUnlockedRaw(ctx.unlockedSites, "gemini_aistudio"), true);
    assert.equal(lookupSiteUnlockedRaw(ctx.unlockedSites, "chatgpt"), false);
    assert.equal(lookupSiteUnlockedRaw(ctx.unlockedSites, "claude"), null);
    assert.equal(evaluateFormulaSafely('site_unlocked("gemini")', ctx).value, 1);
    assert.equal(evaluateFormulaSafely('site_unlocked("chatgpt")', ctx).value, 0);
  });

  it("returns structured errors on empty, unknown vars, bad arity, and trailing tokens", () => {
    const ctx = buildEvalContextForNode(makeNode(), makeSnap());
    assert.equal(evaluateFormulaSafely("   ", ctx).ok, false);
    assert.equal(evaluateFormulaSafely("unknown_metric + 1", ctx).ok, false);
    assert.equal(evaluateFormulaSafely("min(1)", ctx).ok, false);
    assert.equal(evaluateFormulaSafely('probe_up("")', ctx).ok, false);
    assert.equal(evaluateFormulaSafely("(1 + 2", ctx).ok, false);
    assert.equal(evaluateFormulaSafely("1 + 2 3", ctx).ok, false);
  });

  it("applies 9999 penalty when latency_ms is null/invalid in buildEvalContextForNode", () => {
    const ctx = buildEvalContextForNode(makeNode({ multiplier: 0 }), undefined);
    assert.equal(ctx.vars.ping_ms, 9999);
    assert.equal(ctx.vars.latency_ms, 9999);
    assert.equal(ctx.vars.loss_pct, 100);
    assert.equal(ctx.vars.ip_clean, 0);
    assert.equal(ctx.vars.multiplier, 0);
  });
});

describe("formulaEvaluator - hard gates & neutral untested semantics", () => {
  it("never marks untested snapshots or untested individual metrics as failed", () => {
    const node = makeNode();
    // Undefined snapshot
    assert.deepEqual(assessNodeAgainstGates(node, undefined, ["google_clean == 1", "ip_clean == 1"]), {
      hasMeasuredFailure: false,
      failedReasons: [],
      allMeasuredAndPassed: false,
    });

    // Measured ping, but google_clean / keepalive_60s_ok / ip_clean / sites are untested
    const untestedSnap = makeSnap({
      google_clean: null,
      keepalive_60s_ok: null,
      ip_clean: null,
      ip_risk_level: null,
      unlocked_sites: {},
      per_probe_ok: { builtin_latency: true },
      per_probe_detail: {},
    });
    const res = assessNodeAgainstGates(node, untestedSnap, [
      "google_clean == 1",
      "keepalive_ok == 1",
      "ip_clean == 1",
      'site_unlocked("chatgpt") == 1',
      'site_unlocked("windsurf") == 1',
    ]);
    assert.equal(res.hasMeasuredFailure, false);
    assert.deepEqual(res.failedReasons, []);
    assert.equal(res.allMeasuredAndPassed, false);
  });

  it("distinguishes ip_clean proxy_risk vs datacenter and Windsurf legacy/proxy_risk/blocked", () => {
    const node = makeNode();

    // Legacy windsurf probe result (no semantic_windsurf tag, no IP risk data) => neutrally allowed as legacy_retest
    const legacyWsSnap = makeSnap({
      ip_clean: null,
      ip_risk_level: null,
      unlocked_sites: { windsurf: true },
      per_probe_ok: { builtin_unlock_windsurf: true },
      per_probe_detail: { builtin_unlock_windsurf: "site=windsurf,status=200" },
    });
    const legacyRes = assessNodeAgainstGates(node, legacyWsSnap, ['site_unlocked("windsurf") == 1']);
    assert.equal(legacyRes.hasMeasuredFailure, false);
    assert.equal(legacyRes.allMeasuredAndPassed, false);

    // Proxy-risk IP fails both ip_clean and windsurf with distinct risk messages
    const riskSnap = makeSnap({
      ip_clean: false,
      ip_risk_level: "proxy_risk",
      unlocked_sites: { windsurf: false },
      per_probe_ok: { builtin_unlock_windsurf: false },
      per_probe_detail: {
        builtin_unlock_windsurf: "semantic_windsurf(status=415, ip_risk=proxy_risk)",
      },
    });
    const riskRes = assessNodeAgainstGates(node, riskSnap, [
      "ip_clean == 1",
      'site_unlocked("windsurf") == 1',
    ]);
    assert.equal(riskRes.hasMeasuredFailure, true);
    assert.deepEqual(riskRes.failedReasons, ["出口 IP 高危代理风控", "Windsurf 出口代理风控"]);

    // Non-residential datacenter IP (not proxy_risk)
    const dcSnap = makeSnap({
      ip_clean: false,
      ip_risk_level: "datacenter",
      unlocked_sites: { windsurf: false },
      per_probe_ok: { builtin_unlock_windsurf: false },
      per_probe_detail: {
        builtin_unlock_windsurf: "semantic_windsurf(status=403, ip_risk=datacenter)",
      },
    });
    const dcRes = assessNodeAgainstGates(node, dcSnap, [
      "ip_clean == 1",
      'site_unlocked("windsurf") == 1',
    ]);
    assert.deepEqual(dcRes.failedReasons, ["非纯净住宅 IP", "Windsurf 未解锁"]);
  });

  it("neutrally allows untested keepalive_ok & ip_clean in compound custom gates while enforcing measured checks", () => {
    const node = makeNode();
    const snap = makeSnap({
      latency_ms: 95,
      keepalive_60s_ok: null,
      ip_clean: null,
    });

    // Both keepalive_ok and ip_clean untested => neutrally treated as 1 in compound gate; ping_ms < 150 passes
    const passRes = assessNodeAgainstGates(node, snap, [
      "keepalive_ok == 1 && ip_clean == 1 && ping_ms < 150",
    ]);
    assert.equal(passRes.hasMeasuredFailure, false);
    assert.equal(passRes.allMeasuredAndPassed, true);

    // Measured ping_ms fails even though keepalive_ok & ip_clean are untested
    const failRes = assessNodeAgainstGates(node, snap, [
      "keepalive_ok == 1 && ip_clean == 1 && ping_ms < 50",
    ]);
    assert.equal(failRes.hasMeasuredFailure, true);
    assert.deepEqual(failRes.failedReasons, ["keepalive_ok == 1 && ip_clean == 1 && ping_ms < 50"]);

    // Direct checkHardGate helper
    const ctx = buildEvalContextForNode(node, makeSnap());
    assert.equal(checkHardGate("google_clean == 1 && ip_clean == 1", ctx), true);
    assert.equal(checkHardGate("ping_ms < 50", ctx), false);
  });

  it("reports allMeasuredAndPassed === true when every hard gate is measured and passes", () => {
    const nowMs = Date.parse("2026-12-17T04:00:00Z");
    const freshTs = "2026-12-17T03:58:00Z";
    const freshSnap = makeSnap({
      tested_at: freshTs,
      per_probe_tested_at: {
        builtin_latency: freshTs,
        builtin_google_cn: freshTs,
        builtin_unlock_chatgpt: freshTs,
        builtin_unlock_gemini: freshTs,
        builtin_unlock_claude: freshTs,
        builtin_unlock_windsurf: freshTs,
      },
    });
    const res = assessNodeAgainstGates(
      makeNode(),
      freshSnap,
      [
        "google_clean == 1",
        "keepalive_ok == 1",
        "ip_clean == 1",
        'site_unlocked("chatgpt") == 1',
        'site_unlocked("gemini") == 1',
        'site_unlocked("windsurf") == 1',
      ],
      nowMs
    );
    assert.deepEqual(res, {
      hasMeasuredFailure: false,
      failedReasons: [],
      allMeasuredAndPassed: true,
    });
  });

  it("treats >24h stale Windsurf/Google/AI green snapshots as pending retest instead of false red failures or fresh pass", () => {
    const nowMs = Date.parse("2026-12-17T04:00:00Z");
    const oldTs = "2026-12-04T04:00:00Z";
    const freshTs = "2026-12-17T03:58:00Z";
    const staleSnap = makeSnap({
      tested_at: freshTs,
      per_probe_tested_at: {
        builtin_latency: freshTs,
        builtin_google_cn: oldTs,
        builtin_unlock_chatgpt: oldTs,
        builtin_unlock_gemini: oldTs,
        builtin_unlock_claude: oldTs,
        builtin_unlock_windsurf: oldTs,
      },
    });
    const res = assessNodeAgainstGates(
      makeNode(),
      staleSnap,
      [
        "google_clean == 1",
        'site_unlocked("gemini") == 1',
        'site_unlocked("chatgpt") == 1',
        'site_unlocked("windsurf") == 1',
      ],
      nowMs
    );
    assert.equal(res.hasMeasuredFailure, false);
    assert.deepEqual(res.failedReasons, []);
    assert.equal(res.allMeasuredAndPassed, false);
  });

  it("fails AI site_unlocked gates when proxy_risk or Google CN cascade blocks an otherwise true site flag", () => {
    const nowMs = Date.parse("2026-12-17T04:00:00Z");
    const freshTs = "2026-12-17T03:58:00Z";
    const proxyRiskSnap = makeSnap({
      tested_at: freshTs,
      ip_risk_level: "proxy_risk",
      ip_clean: false,
      unlocked_sites: { gemini: true, chatgpt: true, claude: true },
      per_probe_tested_at: {
        builtin_google_cn: freshTs,
        builtin_unlock_gemini: freshTs,
        builtin_unlock_chatgpt: freshTs,
        builtin_unlock_claude: freshTs,
      },
    });
    const riskRes = assessNodeAgainstGates(
      makeNode(),
      proxyRiskSnap,
      ['site_unlocked("gemini") == 1', 'site_unlocked("chatgpt") == 1'],
      nowMs
    );
    assert.equal(riskRes.hasMeasuredFailure, true);
    assert.equal(riskRes.allMeasuredAndPassed, false);
    assert.ok(riskRes.failedReasons.some((r) => r.includes("出口代理风控")));

    const googleCnSnap = makeSnap({
      tested_at: freshTs,
      google_clean: false,
      cf_loc: "CN",
      unlocked_sites: { gemini: true },
      per_probe_tested_at: {
        builtin_google_cn: freshTs,
        builtin_unlock_gemini: freshTs,
      },
    });
    const cnRes = assessNodeAgainstGates(
      makeNode(),
      googleCnSnap,
      ['site_unlocked("gemini") == 1', 'site_unlocked("google_ai") == 1'],
      nowMs
    );
    assert.equal(cnRes.hasMeasuredFailure, true);
    assert.equal(cnRes.allMeasuredAndPassed, false);
    assert.equal(cnRes.failedReasons.length, 2);

    const aliasRiskRes = assessNodeAgainstGates(
      makeNode(),
      proxyRiskSnap,
      ['site_unlocked("gemini_aistudio") == 1'],
      nowMs
    );
    assert.equal(aliasRiskRes.hasMeasuredFailure, true);
    assert.equal(aliasRiskRes.allMeasuredAndPassed, false);
    assert.ok(aliasRiskRes.failedReasons.some((r) => r.includes("出口代理风控")));

    // Parenthesized / compound expressions must match simple gate branches (no bypass).
    const compoundCnRes = assessNodeAgainstGates(
      makeNode(),
      googleCnSnap,
      ['(site_unlocked("google_ai") == 1) && ok == 1', 'site_unlocked("gemini") == 1 && ok == 1'],
      nowMs
    );
    assert.equal(compoundCnRes.hasMeasuredFailure, true);
    assert.equal(compoundCnRes.allMeasuredAndPassed, false);
    assert.equal(compoundCnRes.failedReasons.length, 2);

    const oldTs = "2026-12-04T04:00:00Z";
    const staleCompoundSnap = makeSnap({
      tested_at: freshTs,
      per_probe_tested_at: {
        builtin_latency: freshTs,
        builtin_google_cn: oldTs,
        builtin_unlock_gemini: oldTs,
      },
    });
    const staleCompoundRes = assessNodeAgainstGates(
      makeNode(),
      staleCompoundSnap,
      ['(site_unlocked("gemini") == 1) && ok == 1'],
      nowMs
    );
    assert.equal(staleCompoundRes.hasMeasuredFailure, false);
    assert.equal(staleCompoundRes.allMeasuredAndPassed, false);
  });

  it("treats pure runtime-instability synthetic snapshots as untested in assessNodeAgainstGates and buildEvalContextForNode", () => {
    const node = makeNode();
    const syntheticStormSnap: ProbeSnapshot = {
      node_id: "node-1",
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
      ip_clean: null,
      ip_risk_level: null,
      ip_asn: null,
      ip_risk_flags: null,
      unlocked_sites: {},
      per_probe_ok: {},
      per_probe_up_mbps: {},
      per_probe_down_mbps: {},
      per_probe_ping_ms: {},
      per_probe_detail: {},
      per_probe_tested_at: {},
      recent_instability_count: 1,
      recent_storm_count: 1,
      recent_6h_storm_count: 1,
      last_instability_at: "2026-12-06T12:00:00Z",
    };

    // Even strict custom/compound gates (ping_ms < 150, up_mbps >= 5) must NOT falsely flag red.
    const gateRes = assessNodeAgainstGates(node, syntheticStormSnap, [
      "google_clean == 1",
      "ping_ms < 150",
      "up_mbps >= 5",
      'site_unlocked("gemini") == 1',
    ]);
    assert.deepEqual(gateRes, {
      hasMeasuredFailure: false,
      failedReasons: [],
      allMeasuredAndPassed: false,
    });

    // Eval context matches `undefined` snapshot identically.
    assert.deepEqual(
      buildEvalContextForNode(node, syntheticStormSnap),
      buildEvalContextForNode(node, undefined)
    );
  });

  it("passes site_unlocked(\"gemini\") == 1 for web-only /sorry CAPTCHA while failing genuine region blocks", () => {
    const nowMs = Date.parse("2026-12-27T01:00:00Z");
    const freshTs = "2026-12-27T00:55:00Z";
    const node = makeNode();
    const sorrySnap = makeSnap({
      tested_at: freshTs,
      google_clean: true,
      yt_gl: "TW",
      cf_loc: "TW",
      ip_risk_level: "clean",
      unlocked_sites: { gemini: false, chatgpt: true, claude: true },
      per_probe_detail: {
        builtin_unlock_gemini:
          "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=true, yt_gl=TW, cf_loc=TW, ip_risk=clean, flags=[], asn=AS3462",
      },
      per_probe_tested_at: {
        builtin_google_cn: freshTs,
        builtin_unlock_gemini: freshTs,
        builtin_unlock_chatgpt: freshTs,
        builtin_unlock_claude: freshTs,
      },
    });

    const sorryGate = assessNodeAgainstGates(
      node,
      sorrySnap,
      ["google_clean == 1", 'site_unlocked("gemini") == 1', '(site_unlocked("gemini") == 1) && ok == 1'],
      nowMs
    );
    assert.equal(sorryGate.hasMeasuredFailure, false);
    assert.equal(sorryGate.allMeasuredAndPassed, true);

    const regionSnap = makeSnap({
      ...sorrySnap,
      per_probe_detail: {
        builtin_unlock_gemini:
          "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=region_unsupported, cloudcode=ok(status=401), google_clean=true, yt_gl=TW, cf_loc=TW, ip_risk=clean",
      },
    });
    const regionGate = assessNodeAgainstGates(
      node,
      regionSnap,
      ['site_unlocked("gemini") == 1'],
      nowMs
    );
    assert.equal(regionGate.hasMeasuredFailure, true);
    assert.equal(regionGate.allMeasuredAndPassed, false);
  });
});

describe("formulaEvaluator - cheap_first preset alignment", () => {
  it("detects presets and prevents both latency-only and high-upload cross-multiplier inversions", () => {
    assert.equal(detectFormulaPreset(FORMULA_CHEAP_FIRST), "cheap_first");
    assert.equal(detectFormulaPreset(FORMULA_COST_EFFECTIVE), "cost_effective");
    assert.equal(detectFormulaPreset(FORMULA_MAX_PERF), "max_perf");
    assert.equal(detectFormulaPreset("up_mbps * 10"), "custom");

    // 1. Latency-only nodes (`up=0, down=0, ping=120`) must still rank 0.2x > 1.0x > 3.0x.
    const latSnap = makeSnap({ up_mbps: null, down_mbps: null, latency_ms: 120, jitter_ms: 5 });
    const s02 = evaluateFormulaSafely(
      FORMULA_CHEAP_FIRST,
      buildEvalContextForNode(makeNode({ multiplier: 0.2 }), latSnap)
    );
    const s10 = evaluateFormulaSafely(
      FORMULA_CHEAP_FIRST,
      buildEvalContextForNode(makeNode({ multiplier: 1.0 }), latSnap)
    );
    const s30 = evaluateFormulaSafely(
      FORMULA_CHEAP_FIRST,
      buildEvalContextForNode(makeNode({ multiplier: 3.0 }), latSnap)
    );
    assert.equal(s02.ok && s10.ok && s30.ok, true);
    assert.ok(s02.value > s10.value && s10.value > s30.value);

    // 2. High-upload expensive node must NOT invert a healthy cheaper node.
    const cheapHealthy = evaluateFormulaSafely(
      FORMULA_CHEAP_FIRST,
      buildEvalContextForNode(
        makeNode({ multiplier: 0.5 }),
        makeSnap({ up_mbps: 8, down_mbps: 40, latency_ms: 80, jitter_ms: 5 })
      )
    );
    const expensiveFast = evaluateFormulaSafely(
      FORMULA_CHEAP_FIRST,
      buildEvalContextForNode(
        makeNode({ multiplier: 1.0 }),
        makeSnap({ up_mbps: 100, down_mbps: 200, latency_ms: 20, jitter_ms: 1 })
      )
    );
    const oneHealthy = evaluateFormulaSafely(
      FORMULA_CHEAP_FIRST,
      buildEvalContextForNode(
        makeNode({ multiplier: 1.0 }),
        makeSnap({ up_mbps: 8, down_mbps: 40, latency_ms: 80, jitter_ms: 5 })
      )
    );
    const twoFast = evaluateFormulaSafely(
      FORMULA_CHEAP_FIRST,
      buildEvalContextForNode(
        makeNode({ multiplier: 2.0 }),
        makeSnap({ up_mbps: 80, down_mbps: 200, latency_ms: 30, jitter_ms: 1 })
      )
    );
    assert.ok(cheapHealthy.value > expensiveFast.value);
    assert.ok(oneHealthy.value > twoFast.value);

    // 3. Zero / negative multipliers stay finite.
    for (const mult of [0, -1]) {
      const res = evaluateFormulaSafely(
        FORMULA_CHEAP_FIRST,
        buildEvalContextForNode(makeNode({ multiplier: mult }), makeSnap())
      );
      assert.equal(res.ok, true);
      assert.equal(Number.isFinite(res.value), true);
    }
  });
});
