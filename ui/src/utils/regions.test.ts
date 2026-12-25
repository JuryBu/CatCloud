// @ts-expect-error Node 24 built-in test runner (no @types/node in frontend tsconfig)
import test from "node:test";
// @ts-expect-error Node 24 built-in strict assert
import assert from "node:assert/strict";

import {
  buildContinentRegionStats,
  formatNodeDisplayName,
  isCapacityGbTrafficNoticeName,
  nodeMatchesContinentAndRegion,
  resolveNodeRegionCode,
} from "./regions.ts";
import { formatGroupDisplayName } from "./releaseUrl.ts";

test("reclassifies CN-flagged Taiwan/Hong Kong/Macau nodes even when legacy DB stored CN", () => {
  const cases: ReadonlyArray<{
    name: string;
    region_code?: string | null;
    expected: string;
  }> = [
    { name: "🇨🇳 台湾 [A] | 0.5x", region_code: "CN", expected: "TW" },
    { name: "🇨🇳 台湾 [IEPL] | 5x", region_code: "CN", expected: "TW" },
    { name: "🇨🇳 台湾 04 [Home] | 2x [A]", region_code: "CN", expected: "TW" },
    { name: "🇨🇳 台湾 01", region_code: "UNK", expected: "TW" },
    { name: "🇨🇳 台中 02", region_code: "CN", expected: "TW" },
    { name: "🇨🇳 TW03 | HiNet", region_code: "CN", expected: "TW" },
    { name: "🇨🇳 香港 01 [A]", region_code: "CN", expected: "HK" },
    { name: "🇨🇳 HK-05", region_code: "CN", expected: "HK" },
    { name: "🇨🇳 澳门 01", region_code: "CN", expected: "MO" },
    { name: "🇨🇳 MO01", region_code: "CN", expected: "MO" },
    { name: "🇨🇳 上海回国 01", region_code: "CN", expected: "CN" },
    { name: "🇨🇳 上海 [Mac专用]", region_code: "CN", expected: "CN" },
    { name: "🇨🇳 广州 BGP [AT]", region_code: "CN", expected: "CN" },
    { name: "🇨🇳 深圳专线 [IT]", region_code: "UNK", expected: "CN" },
    { name: "🇹🇼 台湾 03 | HiNet家宽", region_code: "UNK", expected: "TW" },
    { name: "🇯🇵 东京 01", region_code: "UNK", expected: "JP" },
    { name: "🇬🇧 伦敦 01", region_code: "UNK", expected: "UK" },
  ];

  for (const item of cases) {
    assert.equal(
      resolveNodeRegionCode({ name: item.name, region_code: item.region_code }),
      item.expected,
      `unexpected region for ${item.name} (stored=${item.region_code})`
    );
  }
});

test("buildContinentRegionStats moves legacy CN-stored Taiwan nodes out of CN into TW", () => {
  const nodes = [
    { name: "🇨🇳 台湾 [A] | 0.5x", region_code: "CN" },
    { name: "🇨🇳 台湾 [IEPL] | 5x", region_code: "CN" },
    { name: "🇨🇳 台湾 01", region_code: "CN" },
    { name: "🇨🇳 香港 01", region_code: "CN" },
  ];

  const stats = buildContinentRegionStats(nodes);
  const cnEntry = stats.allRegions.find((r) => r.code === "CN");
  const twEntry = stats.allRegions.find((r) => r.code === "TW");
  const hkEntry = stats.allRegions.find((r) => r.code === "HK");

  assert.equal(cnEntry, undefined, "CN bucket should be empty when all nodes are TW/HK");
  assert.equal(twEntry?.count, 3);
  assert.equal(hkEntry?.count, 1);
  assert.equal(
    nodeMatchesContinentAndRegion(nodes[0], "asia", "TW"),
    true
  );
  assert.equal(
    nodeMatchesContinentAndRegion(nodes[0], "asia", "CN"),
    false
  );
});

test("isCapacityGbTrafficNoticeName flags GB traffic notices while preserving explicit UK names", () => {
  const positiveCases: readonly string[] = [
    "剩余流量：120.5 GB",
    "100GB/月",
    "剩餘流量 50GB",
    "已用流量：12.3 GB / 200 GB",
    "套餐流量 100GB",
    "10Gbps 专线",
    "剩余流量 GB 统计",
    "剩餘流量 (GB)",
    "已用流量 GB",
    "到期重置 GB",
    "套餐说明 GB",
    "官网流量 GB 计费",
  ];

  for (const name of positiveCases) {
    assert.equal(
      isCapacityGbTrafficNoticeName(name),
      true,
      `expected traffic notice match for: ${name}`
    );
  }

  const negativeCases: readonly string[] = [
    "🇬🇧 01",
    "🇬🇧 伦敦 100GB",
    "英国 01",
    "英國 100GB",
    "伦敦 01",
    "倫敦 100GB",
    "United Kingdom 100GB",
    "Britain 100GB",
    "London 10Gbps",
    "UK 01",
    "UK-100GB",
    "GBR 100GB",
    "GB-01",
    "[GB] 专线",
    "Custom-VIP-01",
    "到期时间：2026-12-31",
    "官网公告：节点维护通知",
  ];

  for (const name of negativeCases) {
    assert.equal(
      isCapacityGbTrafficNoticeName(name),
      false,
      `expected non-notice (false) for: ${name}`
    );
  }
});

test("resolveNodeRegionCode reclassifies legacy UK/GB traffic notices to UNK without hurting real UK nodes", () => {
  const cases: ReadonlyArray<{
    name: string;
    region_code?: string | null;
    expected: string;
  }> = [
    { name: "剩余流量：120.5 GB", region_code: "UK", expected: "UNK" },
    { name: "剩余流量：120.5 GB", region_code: "GB", expected: "UNK" },
    { name: "100GB/月", region_code: "UK", expected: "UNK" },
    { name: "100GB/月", region_code: "gb", expected: "UNK" },
    { name: "剩餘流量 88.2GB", region_code: "UK", expected: "UNK" },
    { name: "已用流量 GB", region_code: "UK", expected: "UNK" },
    { name: "到期重置：剩余流量 GB", region_code: "GB", expected: "UNK" },
    { name: "官网套餐 GB 计费", region_code: "UK", expected: "UNK" },
    { name: "🇬🇧 01", region_code: "UK", expected: "UK" },
    { name: "🇬🇧 01", region_code: "UNK", expected: "UK" },
    { name: "英国 01", region_code: "UK", expected: "UK" },
    { name: "英国 01", region_code: "GB", expected: "UK" },
    { name: "GB-01", region_code: "UK", expected: "UK" },
    { name: "GB-01", region_code: "GB", expected: "UK" },
    { name: "[GB] 专线", region_code: "UK", expected: "UK" },
    { name: "[GB] 专线", region_code: "GB", expected: "UK" },
    { name: "UK 01", region_code: "UK", expected: "UK" },
    { name: "UK 01 | 100GB", region_code: "UK", expected: "UK" },
    { name: "GBR-01 100GB", region_code: "UK", expected: "UK" },
    { name: "London 100GB", region_code: "UK", expected: "UK" },
    { name: "Custom-VIP-01", region_code: "UK", expected: "UK" },
    { name: "Custom-VIP-01", region_code: "GB", expected: "UK" },
  ];

  for (const item of cases) {
    assert.equal(
      resolveNodeRegionCode({ name: item.name, region_code: item.region_code }),
      item.expected,
      `unexpected region for ${item.name} (stored=${item.region_code})`
    );
  }

  const stats = buildContinentRegionStats([
    { name: "剩余流量：120.5 GB", region_code: "UK" },
    { name: "100GB/月", region_code: "GB" },
    { name: "🇬🇧 01", region_code: "UK" },
    { name: "GB-01", region_code: "GB" },
    { name: "Custom-VIP-01", region_code: "UK" },
  ]);
  const ukEntry = stats.allRegions.find((r) => r.code === "UK");
  const unkEntry = stats.allRegions.find((r) => r.code === "UNK");
  assert.equal(ukEntry?.count, 3);
  assert.equal(unkEntry?.count, 2);
});

test("formatNodeDisplayName separates degraded Unicode flag pairs without touching plain ASCII region tags", () => {
  assert.equal(formatNodeDisplayName("🇧🇴玻利维亚"), "[BO] 玻利维亚");
  assert.equal(formatNodeDisplayName("🇧🇴玻利维亚", { hideLeadingFlagCode: true }), "玻利维亚");
  // CN flag paired with Taiwan/HK/Macau corrects to real region code rather than misleading [CN]
  assert.equal(formatNodeDisplayName("🇨🇳 台湾 07 | 2x"), "[TW] 台湾 07 | 2x");
  assert.equal(formatNodeDisplayName("🇨🇳 香港 IEPL"), "[HK] 香港 IEPL");
  assert.equal(formatNodeDisplayName("🇨🇳 澳门 01"), "[MO] 澳门 01");
  assert.equal(formatNodeDisplayName("🇨🇳 上海回国 01"), "[CN] 上海回国 01");
  assert.equal(
    formatNodeDisplayName("🇨🇳 台湾 07 | 2x", { hideLeadingFlagCode: true }),
    "台湾 07 | 2x"
  );
  assert.equal(formatNodeDisplayName("🇬🇧 伦敦 01"), "[UK] 伦敦 01");
  assert.equal(formatNodeDisplayName("中转 🇭🇰 香港"), "中转 [HK] 香港");
  // Prefixed tags followed by flag matching adjacent badge regionCode strip cleanly without duplicating [XX]
  assert.equal(
    formatNodeDisplayName("[VIP] 🇧🇴玻利维亚", { hideLeadingFlagCode: true, regionCode: "BO" }),
    "[VIP] 玻利维亚"
  );
  assert.equal(
    formatNodeDisplayName("[VIP] 🇧🇴 玻利维亚", { hideLeadingFlagCode: true, regionCode: "BO" }),
    "[VIP] 玻利维亚"
  );
  assert.equal(
    formatNodeDisplayName("① 🇹🇼台湾 01", { hideLeadingFlagCode: true, regionCode: "TW" }),
    "① 台湾 01"
  );
  assert.equal(
    formatNodeDisplayName("[VIP] 🇧🇴玻利维亚", { hideLeadingFlagCode: true, regionCode: "US" }),
    "[VIP] [BO] 玻利维亚"
  );
  // Consecutive double flags, variation selector U+FE0F, and stray lone regional indicators
  assert.equal(formatNodeDisplayName("🇭🇰🇺🇸香港转美国"), "[HK] [US] 香港转美国");
  assert.equal(formatNodeDisplayName("🇬🇧\uFE0F 伦敦 01"), "[UK] 伦敦 01");
  assert.equal(formatNodeDisplayName("中转 🇭🇰\uFE0F 香港"), "中转 [HK] 香港");
  assert.equal(formatNodeDisplayName("🇧玻利维亚"), "B 玻利维亚");
  assert.equal(formatNodeDisplayName("香港🇦测试"), "香港 A 测试");
  assert.equal(formatNodeDisplayName("线路🇦\uFE0F"), "线路 A");
  // Multi-node diagnostic sentences keep CN mainland flags distinct from TW/HK flags
  assert.equal(
    formatNodeDisplayName("节点 🇨🇳上海 01 切至 🇹🇼台湾 01"),
    "节点 [CN] 上海 01 切至 [TW] 台湾 01"
  );
  assert.equal(
    formatNodeDisplayName("节点 🇨🇳台湾 01 超时，切至 🇧🇴玻利维亚"),
    "节点 [TW] 台湾 01 超时，切至 [BO] 玻利维亚"
  );
  // Plain ASCII region codes must NOT be stripped or mangled
  assert.equal(formatNodeDisplayName("BO 玻利维亚"), "BO 玻利维亚");
  assert.equal(formatNodeDisplayName("TW-01 | HiNet"), "TW-01 | HiNet");
  assert.equal(formatNodeDisplayName("BO 玻利维亚", { hideLeadingFlagCode: true }), "BO 玻利维亚");
});

test("formatNodeDisplayName deduplicates standalone matching ASCII code token after leading flag without touching plain ASCII", () => {
  assert.equal(formatNodeDisplayName("🇹🇼 TW 01"), "[TW] 01");
  assert.equal(formatNodeDisplayName("🇹🇼 tw-01 | HiNet"), "[TW] 01 | HiNet");
  assert.equal(formatNodeDisplayName("🇹🇼 TW_02"), "[TW] 02");
  assert.equal(formatNodeDisplayName("🇹🇼 TW"), "[TW]");
  assert.equal(formatNodeDisplayName("🇬🇧 GB 01"), "[UK] 01");
  assert.equal(formatNodeDisplayName("🇬🇧 UK-London"), "[UK] London");
  // Must NOT strip partial word prefixes or alphanumerically glued tokens
  assert.equal(formatNodeDisplayName("🇹🇼 TWO 01"), "[TW] TWO 01");
  assert.equal(formatNodeDisplayName("🇹🇼 TW01"), "[TW] TW01");
  // Plain ASCII names without Unicode flags remain untouched
  assert.equal(formatNodeDisplayName("TW-01"), "TW-01");
  assert.equal(formatNodeDisplayName("TW 01"), "TW 01");
});

test("formatGroupDisplayName normalizes regional-indicator flags, preserves friendly aliases, and resists Object.prototype keys", () => {
  assert.equal(formatGroupDisplayName("🇧🇴玻利维亚独立组"), "[BO] 玻利维亚独立组");
  assert.equal(formatGroupDisplayName("🇨🇳 台湾专线组"), "[TW] 台湾专线组");
  assert.equal(formatGroupDisplayName("🇹🇼 TW 专线"), "[TW] 专线");
  assert.equal(formatGroupDisplayName("流媒体与下载受控均衡"), "影音下载均衡组");
  assert.equal(formatGroupDisplayName("AI 专线"), "AI 专线");
  // Prototype property names are valid ASCII group names and must never throw TypeError
  assert.equal(formatGroupDisplayName("hasOwnProperty"), "hasOwnProperty");
  assert.equal(formatGroupDisplayName("toString"), "toString");
  assert.equal(formatGroupDisplayName("constructor"), "constructor");
  assert.equal(formatGroupDisplayName("__proto__"), "__proto__");
});
