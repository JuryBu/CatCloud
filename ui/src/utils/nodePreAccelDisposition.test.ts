// @ts-expect-error Node 24 built-in strict assert
import assert from "node:assert/strict";
// @ts-expect-error Node 24 built-in test runner (no @types/node in frontend tsconfig)
import test from "node:test";
import {
  formatCompactNodeName,
  getLegacyRawDialerProxy,
  getNextPreAccelOverrideCycle,
  isIpv6OnlyNode,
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

test("per-host relay affinity overrides entry_direct_verified when relay is enabled and falls back cleanly when disabled", () => {
  const affinityNode = {
    protocol: "trojan",
    port: 47203,
    is_443_native: false,
    entry_is_cn: true,
    entry_direct_verified: true,
    preaccel_eligible: true,
    preaccel_override: null,
    affinity_relay_ids: ["relay-cmcc", "relay-ali"],
  };

  const enabledPool = [
    { id: "relay-tx", name: "腾讯云广州443", enabled: true, priority: 1 },
    { id: "relay-cmcc", name: "移动云苏州443专线", enabled: true, priority: 2 },
    { id: "relay-ali", name: "阿里云杭州443", enabled: false, priority: 3 },
  ];

  // Active enabled affinity overrides bare direct-verified state
  const dispAffinity = resolveNodePreAccelDisposition(
    affinityNode,
    true,
    true,
    true,
    enabledPool
  );
  assert.equal(dispAffinity.kind, "active_relayed");
  assert.equal(dispAffinity.tone, "green");
  assert.equal(dispAffinity.affinityRelayId, "relay-cmcc");
  assert.equal(dispAffinity.affinityRelayName, "移动云苏州443专线");
  assert.ok(dispAffinity.shortTag.startsWith("专线·"), `got ${dispAffinity.shortTag}`);
  assert.match(dispAffinity.detailText, /移动云苏州443专线/);
  assert.equal(dispAffinity.overrideToggleable, true);

  // Override cycle perceives active affinity -> next click disables preaccel (`force_off`)
  const cycleAffinity = getNextPreAccelOverrideCycle(affinityNode, true, enabledPool);
  assert.equal(cycleAffinity?.nextMode, "force_off");

  // When all bound affinity relays are disabled, cleanly falls back to bare direct state
  const disabledAffinityPool = [
    { id: "relay-tx", name: "腾讯云广州443", enabled: true, priority: 1 },
    { id: "relay-cmcc", name: "移动云苏州443专线", enabled: false, priority: 2 },
    { id: "relay-ali", name: "阿里云杭州443", enabled: false, priority: 3 },
  ];
  const dispFallback = resolveNodePreAccelDisposition(
    affinityNode,
    true,
    true,
    true,
    disabledAffinityPool
  );
  assert.equal(dispFallback.kind, "skipped_domestic_entry");
  assert.equal(dispFallback.affinityRelayId, undefined);
  assert.equal(dispFallback.affinityRelayName, undefined);
  assert.equal(dispFallback.shortTag, "国内入口直连");

  const cycleFallback = getNextPreAccelOverrideCycle(affinityNode, true, disabledAffinityPool);
  assert.equal(cycleFallback?.nextMode, "force_on");

  // Backward compatibility: omitting 5th param behaves identically to pre-Stage-39
  const dispLegacy = resolveNodePreAccelDisposition(affinityNode, true, true, true);
  assert.equal(dispLegacy.kind, "skipped_domestic_entry");
});

test("affinity resolution filters IPv4-only relays for IPv6-only nodes, prefers healthy over degraded relays, and reflects affinity under force_on", () => {
  // 1. IPv6-only classification aligns with Rust (no false positives on dual-stack HK-01-IPv6)
  assert.equal(isIpv6OnlyNode({ server: "2001:db8::1", name: "JP-01" }), true);
  assert.equal(isIpv6OnlyNode({ server: "v6.edge.example.com", name: "JP-01" }), true);
  assert.equal(isIpv6OnlyNode({ server: "edge.example.com", name: "日本 纯IPv6 专线" }), true);
  assert.equal(isIpv6OnlyNode({ server: "hk01.example.com", name: "HK-01-IPv6" }), false);

  const ipv6OnlyNode = {
    name: "JP Pure IPv6",
    server: "2001:db8:cafe::1",
    protocol: "vless",
    port: 8443,
    is_443_native: false,
    entry_is_cn: false,
    entry_direct_verified: true,
    preaccel_eligible: true,
    preaccel_override: null,
    affinity_relay_ids: ["relay-v4", "relay-v6"],
  };
  const v4OnlyPool = [
    { id: "relay-v4", name: "腾讯IPv4中转", enabled: true, priority: 1, supports_ipv6: false },
    { id: "relay-v6", name: "阿里IPv6中转", enabled: true, priority: 2, supports_ipv6: true },
  ];

  // IPv6-only node skips `relay-v4` (supports_ipv6=false) and binds `relay-v6`
  const dispV6 = resolveNodePreAccelDisposition(ipv6OnlyNode, true, true, true, v4OnlyPool);
  assert.equal(dispV6.kind, "active_relayed");
  assert.equal(dispV6.affinityRelayId, "relay-v6");
  assert.equal(dispV6.affinityRelayName, "阿里IPv6中转");

  // If no matching affinity relay supports IPv6, IPv6-only node does not bind IPv4-only relay
  const dispNoV6 = resolveNodePreAccelDisposition(
    { ...ipv6OnlyNode, affinity_relay_ids: ["relay-v4"] },
    true,
    true,
    true,
    v4OnlyPool
  );
  assert.equal(dispNoV6.kind, "skipped_domestic_entry");
  assert.equal(dispNoV6.affinityRelayId, undefined);

  // 2. Healthy (non-degraded) affinity relay takes precedence over degraded higher-priority relay
  const multiAffinityNode = {
    name: "TW-01",
    server: "entry.example.com",
    protocol: "trojan",
    port: 8443,
    is_443_native: false,
    entry_direct_verified: true,
    preaccel_eligible: true,
    preaccel_override: null,
    affinity_relay_ids: ["relay-dead", "relay-slow", "relay-healthy-2", "relay-healthy-1"],
  };
  const mixedHealthPool = [
    { id: "relay-dead", name: "故障零速中转", enabled: true, priority: 1, last_up_mbps: 0, last_down_mbps: 0 },
    { id: "relay-slow", name: "限速劣化中转", enabled: true, priority: 2, last_up_mbps: 1.5, last_down_mbps: 1.2 },
    { id: "relay-healthy-2", name: "移动云备线", enabled: true, priority: 4, last_up_mbps: 25, last_down_mbps: 80 },
    { id: "relay-healthy-1", name: "联通云优选", enabled: true, priority: 3, last_up_mbps: 20, last_down_mbps: 75 },
  ];
  const dispHealthy = resolveNodePreAccelDisposition(
    multiAffinityNode,
    true,
    true,
    true,
    mixedHealthPool
  );
  assert.equal(dispHealthy.kind, "active_relayed");
  assert.equal(dispHealthy.affinityRelayId, "relay-healthy-1");
  assert.equal(dispHealthy.affinityRelayName, "联通云优选");

  // 3. `preaccel_override === true` with active affinity relay reflects the affinity relay truthfully
  const dispForcedAff = resolveNodePreAccelDisposition(
    { ...multiAffinityNode, preaccel_override: true },
    true,
    true,
    true,
    mixedHealthPool
  );
  assert.equal(dispForcedAff.kind, "active_relayed");
  assert.equal(dispForcedAff.affinityRelayId, "relay-healthy-1");
  assert.equal(dispForcedAff.affinityRelayName, "联通云优选");
  assert.equal(dispForcedAff.badgeText, "强提速 · 联通云优选");
  assert.ok(dispForcedAff.shortTag.startsWith("强提速·"), `got ${dispForcedAff.shortTag}`);
  assert.match(dispForcedAff.detailText, /联通云优选/);
});

test("chained landing nodes skip direct domestic pre-acceleration even when preaccel_override is true", () => {
  const chainedByNode = {
    protocol: "vless",
    port: 443,
    is_443_native: true,
    entry_is_cn: false,
    preaccel_eligible: true,
    preaccel_override: true,
    chain_dialer: { kind: "node" as const, node_id: "node-hk-relay" },
  };
  const dispNode = resolveNodePreAccelDisposition(chainedByNode, true, true, true);
  assert.equal(dispNode.kind, "skipped_chained");
  assert.equal(dispNode.shortTag, "");
  assert.equal(dispNode.canAccelerate, false);
  assert.equal(dispNode.overrideToggleable, false);
  assert.equal(getNextPreAccelOverrideCycle(chainedByNode, true), null);

  const chainedByGroup = {
    protocol: "trojan",
    port: 8443,
    is_443_native: false,
    entry_is_cn: false,
    preaccel_eligible: true,
    preaccel_override: null,
    chain_dialer: { kind: "group" as const, group_id: "grp-hk-relays" },
  };
  const dispGroup = resolveNodePreAccelDisposition(chainedByGroup, true, true, true);
  assert.equal(dispGroup.kind, "skipped_chained");
  assert.equal(dispGroup.shortTag, "");
  assert.equal(dispGroup.canAccelerate, false);
  assert.equal(dispGroup.overrideToggleable, false);
  assert.equal(getNextPreAccelOverrideCycle(chainedByGroup, true), null);

  // When preaccel is globally disabled, still reports disabled cleanly
  const dispOff = resolveNodePreAccelDisposition(chainedByNode, false, true, true);
  assert.equal(dispOff.kind, "disabled");
});

test("legacy raw_config dialer-proxy nodes also skip direct domestic pre-acceleration", () => {
  const legacyHyphen = {
    protocol: "ss",
    port: 8443,
    is_443_native: false,
    preaccel_eligible: true,
    preaccel_override: null,
    chain_dialer: null,
    raw_config: { "dialer-proxy": "FrontHop-VLESS" },
  };
  assert.equal(getLegacyRawDialerProxy(legacyHyphen), "FrontHop-VLESS");
  const disp = resolveNodePreAccelDisposition(legacyHyphen, true, true, true);
  assert.equal(disp.kind, "skipped_chained");
  assert.equal(disp.canAccelerate, false);
  assert.equal(disp.overrideToggleable, false);
  assert.equal(getNextPreAccelOverrideCycle(legacyHyphen, true), null);

  const legacyUnderscore = {
    ...legacyHyphen,
    raw_config: { dialer_proxy: "FrontGroup" },
  };
  assert.equal(getLegacyRawDialerProxy(legacyUnderscore), "FrontGroup");
  assert.equal(resolveNodePreAccelDisposition(legacyUnderscore, true, true, true).kind, "skipped_chained");

  const directRaw = {
    ...legacyHyphen,
    raw_config: { "dialer-proxy": "DIRECT" },
  };
  assert.equal(getLegacyRawDialerProxy(directRaw), null);
  assert.equal(resolveNodePreAccelDisposition(directRaw, true, true, true).kind, "active_relayed");

  // Pre-acceleration built-in targets and explicit DIRECT override stale dialer_proxy aliases
  for (const builtinTarget of [
    "direct",
    "⚡ 国内预加速入口",
    "🔄 预加速自动双活",
    "⚖️ 预加速多云均衡",
    "🎯 预加速亲和 · 腾讯云443",
  ]) {
    const builtinNode = {
      ...legacyHyphen,
      raw_config: { "dialer-proxy": builtinTarget, dialer_proxy: "Stale-Front" },
    };
    assert.equal(
      getLegacyRawDialerProxy(builtinNode),
      null,
      `should ignore preaccel/DIRECT target: ${builtinTarget}`
    );
    assert.equal(resolveNodePreAccelDisposition(builtinNode, true, true, true).kind, "active_relayed");
  }
});
