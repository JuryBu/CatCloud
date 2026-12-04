// @ts-expect-error Node 24 built-in test runner (no @types/node in frontend tsconfig)
import test from "node:test";
// @ts-expect-error Node 24 built-in strict assert
import assert from "node:assert/strict";

import {
  buildContinentRegionStats,
  nodeMatchesContinentAndRegion,
  resolveNodeRegionCode,
} from "./regions.ts";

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
