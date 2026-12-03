// @ts-expect-error Node 24 built-in strict assert
import assert from "node:assert/strict";
// @ts-expect-error Node 24 built-in test runner (no @types/node in frontend tsconfig)
import test from "node:test";
import {
  getNextPreAccelOverrideCycle,
  resolveNodePreAccelDisposition,
} from "./nodePreAccelDisposition.ts";

test("overseas direct 443 node automatically receives domestic pre-acceleration under skip443Native", () => {
  const overseas443 = {
    protocol: "vless",
    port: 443,
    is_443_native: true,
    entry_is_cn: false,
    preaccel_eligible: true,
    preaccel_override: null,
  };
  const disp = resolveNodePreAccelDisposition(overseas443, true, true, true);
  assert.equal(disp.kind, "active_relayed");
  assert.equal(disp.shortTag, "已提速");
  assert.equal(disp.canAccelerate, true);
  assert.equal(disp.overrideToggleable, true);
  assert.match(disp.detailText, /海外直连入口/);
});

test("unclassified 443 node conservatively receives pre-acceleration rather than over-skipping", () => {
  const unknown443 = {
    protocol: "anytls",
    port: 443,
    is_443_native: true,
    entry_is_cn: null,
    preaccel_eligible: true,
    preaccel_override: null,
  };
  const disp = resolveNodePreAccelDisposition(unknown443, true, true, true);
  assert.equal(disp.kind, "active_relayed");
  assert.equal(disp.shortTag, "已提速");
});

test("verified China Mainland entry 443 node is smartly skipped under skip443Native and can be forced on", () => {
  const cn443 = {
    protocol: "vless",
    port: 443,
    is_443_native: true,
    entry_is_cn: true,
    preaccel_eligible: true,
    preaccel_override: null,
  };
  const disp = resolveNodePreAccelDisposition(cn443, true, true, true);
  assert.equal(disp.kind, "skipped_443_native");
  assert.equal(disp.shortTag, "国内443直连");
  assert.equal(disp.overrideToggleable, true);

  const cycle = getNextPreAccelOverrideCycle(cn443, true);
  assert.equal(cycle?.nextMode, "force_on");

  const forced = resolveNodePreAccelDisposition(
    { ...cn443, preaccel_override: true },
    true,
    true,
    true
  );
  assert.equal(forced.kind, "active_relayed");
  assert.equal(forced.shortTag, "强提速");
  assert.equal(getNextPreAccelOverrideCycle({ ...cn443, preaccel_override: true }, true)?.nextMode, "inherit");

  // When global skip443Native is turned off, even domestic 443 wraps unless overridden.
  const noSkip = resolveNodePreAccelDisposition(cn443, true, false, true);
  assert.equal(noSkip.kind, "active_relayed");
});

test("pure UDP protocols are clearly marked non-acceleratable and non-toggleable by default", () => {
  const hy2 = {
    protocol: "hysteria2",
    port: 443,
    is_443_native: true,
    entry_is_cn: false,
    preaccel_eligible: true,
    preaccel_override: null,
  };
  const disp = resolveNodePreAccelDisposition(hy2, true, true, true);
  assert.equal(disp.kind, "skipped_udp_only");
  assert.equal(disp.tone, "amber");
  assert.equal(disp.shortTag, "纯UDP·不加速");
  assert.equal(disp.canAccelerate, false);
  assert.equal(disp.overrideToggleable, false);
  assert.equal(getNextPreAccelOverrideCycle(hy2, true), null);
});

test("force_off override cleanly disables pre-acceleration and toggles back to inherit", () => {
  const forcedOff = {
    protocol: "anytls",
    port: 20443,
    is_443_native: false,
    entry_is_cn: null,
    preaccel_eligible: true,
    preaccel_override: false,
  };
  const disp = resolveNodePreAccelDisposition(forcedOff, true, true, true);
  assert.equal(disp.kind, "skipped_override");
  assert.equal(disp.shortTag, "已关提速");
  assert.equal(disp.overrideToggleable, true);
  assert.equal(getNextPreAccelOverrideCycle(forcedOff, true)?.nextMode, "inherit");
});

test("non-443 domestic/optimized entry node is smartly skipped and can be forced on", () => {
  const cnNon443 = {
    protocol: "ss",
    port: 12022,
    is_443_native: false,
    entry_is_cn: true,
    preaccel_eligible: true,
    preaccel_override: null,
  };
  const disp = resolveNodePreAccelDisposition(cnNon443, true, true, true);
  assert.equal(disp.kind, "skipped_domestic_entry");
  assert.equal(disp.shortTag, "国内入口直连");
  assert.equal(disp.tone, "accent");
  assert.equal(disp.overrideToggleable, true);

  // Non-443 domestic entry auto-skip still applies even when skip443Native is disabled.
  const dispSkip443Off = resolveNodePreAccelDisposition(cnNon443, true, false, true);
  assert.equal(dispSkip443Off.kind, "skipped_domestic_entry");

  const cycle = getNextPreAccelOverrideCycle(cnNon443, true);
  assert.equal(cycle?.nextMode, "force_on");

  const forced = resolveNodePreAccelDisposition(
    { ...cnNon443, preaccel_override: true },
    true,
    true,
    true
  );
  assert.equal(forced.kind, "active_relayed");
  assert.equal(forced.shortTag, "强提速");
});
