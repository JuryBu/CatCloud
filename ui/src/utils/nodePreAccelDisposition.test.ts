// @ts-expect-error Node 24 built-in strict assert
import assert from "node:assert/strict";
// @ts-expect-error Node 24 built-in test runner (no @types/node in frontend tsconfig)
import test from "node:test";
import {
  formatCompactNodeName,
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

test("non-443 GeoIP domestic entry stays pre-accelerated; only probe-verified direct fallback skips", () => {
  const geoOnlyCnNon443 = {
    protocol: "trojan",
    port: 47203,
    is_443_native: false,
    entry_is_cn: true,
    entry_direct_verified: false,
    preaccel_eligible: true,
    preaccel_override: null,
  };
  const dispGeoOnly = resolveNodePreAccelDisposition(geoOnlyCnNon443, true, true, true);
  assert.equal(dispGeoOnly.kind, "active_relayed");
  assert.equal(dispGeoOnly.shortTag, "已提速");
  assert.equal(getNextPreAccelOverrideCycle(geoOnlyCnNon443, true)?.nextMode, "force_off");

  const directVerifiedNon443 = {
    ...geoOnlyCnNon443,
    entry_direct_verified: true,
  };
  const disp = resolveNodePreAccelDisposition(directVerifiedNon443, true, true, true);
  assert.equal(disp.kind, "skipped_domestic_entry");
  assert.equal(disp.shortTag, "国内入口直连");
  assert.equal(disp.tone, "accent");
  assert.equal(disp.overrideToggleable, true);

  // Probe-verified direct fallback still applies even when skip443Native is disabled.
  const dispSkip443Off = resolveNodePreAccelDisposition(directVerifiedNon443, true, false, true);
  assert.equal(dispSkip443Off.kind, "skipped_domestic_entry");

  const cycle = getNextPreAccelOverrideCycle(directVerifiedNon443, true);
  assert.equal(cycle?.nextMode, "force_on");

  const forced = resolveNodePreAccelDisposition(
    { ...directVerifiedNon443, preaccel_override: true },
    true,
    true,
    true
  );
  assert.equal(forced.kind, "active_relayed");
  assert.equal(forced.shortTag, "强提速");
});

test("formatCompactNodeName preserves distinguishing tail suffixes via grapheme-safe width-aware middle ellipsis", () => {
  assert.equal(formatCompactNodeName("🇹🇼台湾03|HiNet家宽", 30), "🇹🇼台湾03|HiNet家宽");
  const a = formatCompactNodeName("🇨🇳 台湾 04 [Home] | 2x", 19);
  const b = formatCompactNodeName("🇨🇳 台湾 04 [Home] | 2x [A]", 19);
  assert.ok(a.includes("…"));
  assert.ok(b.includes("…"));
  assert.ok(b.endsWith("| 2x [A]"), `expected tail preserved, got: ${b}`);
  assert.notEqual(a, b);
  // Grapheme safety: flag emojis must never be split into half regional indicator code points.
  assert.ok(a.startsWith("🇨🇳"), `flag emoji split in head: ${a}`);
  assert.ok(b.startsWith("🇨🇳"), `flag emoji split in head: ${b}`);
  // Wide CJK names must compact early so CSS right-truncate cannot swallow the suffix.
  const wide = formatCompactNodeName("🇨🇳 台湾高速直连纯净住宅家庭宽带专线节点 | 2x [A]", 26);
  assert.ok(wide.includes("…"));
  assert.ok(wide.endsWith("| 2x [A]"), `wide CJK lost suffix: ${wide}`);
});
