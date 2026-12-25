// @ts-expect-error Node 22/24 built-in test runner (no @types/node in frontend tsconfig)
import { describe, it } from "node:test";
// @ts-expect-error Node 22/24 built-in strict assert
import assert from "node:assert/strict";
// @ts-expect-error Node 22/24 built-in fs (no @types/node in frontend tsconfig)
import fs from "node:fs";
// @ts-expect-error Node 22/24 built-in path (no @types/node in frontend tsconfig)
import path from "node:path";
// @ts-expect-error Node 22/24 built-in url (no @types/node in frontend tsconfig)
import { fileURLToPath } from "node:url";

import { normalizeMultiGroupMode } from "../../api/normalizers.ts";
import type { MultiGroup } from "../../api/types";
import { en } from "../../i18n/locales/en.ts";
import { ja } from "../../i18n/locales/ja.ts";
import { ru } from "../../i18n/locales/ru.ts";
import { zhCN } from "../../i18n/locales/zh-CN.ts";
import {
  GROUP_MODES,
  applyPrimaryTriggerExpr,
  applyPrimaryTriggerMeta,
  getGroupModeMeta,
  getGroupModeOptions,
  getPrimaryTriggerExpr,
  getPrimaryTriggerMeta,
  isDynamicGroupMemberPool,
  normalizeGroupForBackend,
  parseUploadTriggerInfo,
  toggleUploadTriggerExpr,
} from "./groupConfigHelpers.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DRAWER_PATH = path.resolve(__dirname, "GroupConfigDrawer.tsx");
const MULTIGROUP_PAGE_PATH = path.resolve(__dirname, "../MultiGroupPage.tsx");
const RULES_TAB_PATH = path.resolve(__dirname, "../rules-conns/RulesTab.tsx");
const POPOVER_PATH = path.resolve(__dirname, "../../components/GroupMembershipPopover.tsx");

function makeGroup(overrides: Partial<MultiGroup> = {}): MultiGroup {
  return {
    id: "grp-test",
    name: "测试分组",
    mode: "sticky_best",
    independent_routing: false,
    match_rules: [],
    member_node_ids: ["node-1"],
    dynamic_filter: null,
    primary_probe_id: null,
    hard_gates: [],
    trigger_rules: [],
    trigger_expr: null,
    formula_expr: "up_mbps",
    fallback_policy: "degrade_best_warn",
    fallback_pool_id: null,
    escalated_since: null,
    recover_probe_interval_sec: 120,
    switch_mode: "graceful_new_only",
    cooldown_sec: 60,
    hysteresis_pct: 20,
    active_node_id: "node-1",
    ...overrides,
  };
}

function collectLeafKeys(obj: Record<string, unknown>, prefix = ""): string[] {
  const keys: string[] = [];
  for (const [k, v] of Object.entries(obj)) {
    const next = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === "object" && !Array.isArray(v)) {
      keys.push(...collectLeafKeys(v as Record<string, unknown>, next));
    } else {
      keys.push(next);
    }
  }
  return keys.sort();
}

describe("groupConfigHelpers - empty-expr trigger metadata persistence (v0.3.28)", () => {
  it("persists bypass_cooldown_on_disconnect=false when expr is empty and round-trips without bouncing back", () => {
    const initial = makeGroup({ trigger_rules: [], trigger_expr: null });
    assert.deepEqual(getPrimaryTriggerMeta(initial), {
      consecutiveFailures: 2,
      bypassCooldownOnDisconnect: true,
    });

    const drafted = applyPrimaryTriggerMeta(initial, {
      consecutiveFailures: 2,
      bypassCooldownOnDisconnect: false,
    });
    assert.equal(getPrimaryTriggerExpr(drafted), "");
    assert.deepEqual(getPrimaryTriggerMeta(drafted), {
      consecutiveFailures: 2,
      bypassCooldownOnDisconnect: false,
    });

    const payload = normalizeGroupForBackend(drafted, getPrimaryTriggerMeta(drafted));
    assert.equal(payload.trigger_expr, null);
    assert.deepEqual(payload.trigger_rules, [
      {
        expr: "",
        consecutive_failures: 2,
        bypass_cooldown_on_disconnect: false,
      },
    ]);

    // Simulate page reload reading back the backend-persisted record
    const reloaded: MultiGroup = JSON.parse(JSON.stringify(payload));
    assert.equal(getPrimaryTriggerExpr(reloaded), "");
    assert.deepEqual(getPrimaryTriggerMeta(reloaded), {
      consecutiveFailures: 2,
      bypassCooldownOnDisconnect: false,
    });
  });

  it("persists modified consecutive_failures when expr is empty and round-trips cleanly", () => {
    const initial = makeGroup();
    const drafted = applyPrimaryTriggerMeta(initial, {
      consecutiveFailures: 4,
      bypassCooldownOnDisconnect: true,
    });
    const payload = normalizeGroupForBackend(drafted, getPrimaryTriggerMeta(drafted));
    assert.equal(payload.trigger_expr, null);
    assert.deepEqual(payload.trigger_rules, [
      {
        expr: "",
        consecutive_failures: 4,
        bypass_cooldown_on_disconnect: true,
      },
    ]);

    const reloaded: MultiGroup = JSON.parse(JSON.stringify(payload));
    assert.deepEqual(getPrimaryTriggerMeta(reloaded), {
      consecutiveFailures: 4,
      bypassCooldownOnDisconnect: true,
    });
  });

  it("preserves custom bypassCooldownOnDisconnect and consecutiveFailures when toggling upload trigger ON then OFF", () => {
    let group = makeGroup();
    const customMeta = {
      consecutiveFailures: 3,
      bypassCooldownOnDisconnect: false,
    };

    // 1. User disables disconnect cooldown bypass & sets consecutive failures to 3 while upload trigger is off
    group = applyPrimaryTriggerMeta(group, customMeta);
    // 2. User enables upload trigger
    group = applyPrimaryTriggerExpr(group, "up_mbps < 2.5", customMeta);
    assert.equal(getPrimaryTriggerExpr(group), "up_mbps < 2.5");
    assert.deepEqual(getPrimaryTriggerMeta(group), customMeta);

    // 3. User disables upload trigger again -> MUST NOT wipe customMeta back to [] / defaults
    group = applyPrimaryTriggerExpr(group, "", customMeta);
    assert.equal(getPrimaryTriggerExpr(group), "");
    assert.deepEqual(getPrimaryTriggerMeta(group), customMeta);

    const payload = normalizeGroupForBackend(group, getPrimaryTriggerMeta(group));
    assert.equal(payload.trigger_expr, null);
    assert.deepEqual(payload.trigger_rules, [
      {
        expr: "",
        consecutive_failures: 3,
        bypass_cooldown_on_disconnect: false,
      },
    ]);
  });

  it("collapses trigger_rules back to [] only when expr is empty, defaults are restored, and no extra rules exist", () => {
    const group = makeGroup({
      trigger_rules: [
        { expr: "", consecutive_failures: 2, bypass_cooldown_on_disconnect: false },
      ],
    });
    const restored = applyPrimaryTriggerMeta(group, {
      consecutiveFailures: 2,
      bypassCooldownOnDisconnect: true,
    });
    const payload = normalizeGroupForBackend(restored, getPrimaryTriggerMeta(restored));
    assert.deepEqual(payload.trigger_rules, []);
    assert.equal(payload.trigger_expr, null);
  });

  it("preserves trailing secondary trigger_rules without promoting rest[0] when primary expr is cleared", () => {
    const secondary = {
      expr: "latency_ms > 1500",
      consecutive_failures: 3,
      bypass_cooldown_on_disconnect: true,
    };
    const group = makeGroup({
      trigger_rules: [
        { expr: "up_mbps < 2", consecutive_failures: 2, bypass_cooldown_on_disconnect: true },
        secondary,
      ],
      trigger_expr: "up_mbps < 2",
    });

    const cleared = applyPrimaryTriggerExpr(group, "", {
      consecutiveFailures: 2,
      bypassCooldownOnDisconnect: true,
    });
    const payload = normalizeGroupForBackend(cleared, getPrimaryTriggerMeta(cleared));
    assert.equal(payload.trigger_expr, null);
    assert.deepEqual(payload.trigger_rules, [
      { expr: "", consecutive_failures: 2, bypass_cooldown_on_disconnect: true },
      secondary,
    ]);
  });

  it("wires MultiGroupPage and GroupConfigDrawer without the legacy empty-expr drop guard", () => {
    const pageSrc = fs.readFileSync(MULTIGROUP_PAGE_PATH, "utf8");
    const drawerSrc = fs.readFileSync(DRAWER_PATH, "utf8");
    assert.ok(
      pageSrc.includes("applyPrimaryTriggerMeta"),
      "MultiGroupPage must delegate updateTriggerMeta to applyPrimaryTriggerMeta"
    );
    assert.ok(
      pageSrc.includes("applyPrimaryTriggerExpr"),
      "MultiGroupPage must delegate setPrimaryTriggerExpr to applyPrimaryTriggerExpr"
    );
    assert.equal(
      pageSrc.includes("if (!expr) return g;"),
      false,
      "Legacy empty-expr early return bug must stay removed"
    );
    assert.ok(
      drawerSrc.includes("normalizeGroupForBackend") && drawerSrc.includes("getPrimaryTriggerMeta"),
      "GroupConfigDrawer must re-export trigger helper functions"
    );
  });
});

describe("groupConfigHelpers - manual mode & 4-locale i18n parity (v0.3.28)", () => {
  it("includes manual mode in GROUP_MODES and resolves localized labels across all 4 locales", () => {
    const modeIds = GROUP_MODES.map((m) => m.id);
    assert.ok(modeIds.includes("manual"), "GROUP_MODES must include manual");
    assert.deepEqual(modeIds, [
      "sticky_best",
      "manual",
      "load_balance_consistent_hash",
      "load_balance_round_robin",
      "conditional_pool",
    ]);

    for (const [lang, dict] of [
      ["zh-CN", zhCN],
      ["en", en],
      ["ja", ja],
      ["ru", ru],
    ] as const) {
      const options = getGroupModeOptions(dict);
      assert.equal(options.length, 5, `${lang} must provide 5 group modes`);
      const manualMeta = getGroupModeMeta("manual", dict);
      assert.equal(manualMeta.id, "manual");
      assert.ok(manualMeta.shortLabel.trim().length > 0, `${lang} manual shortLabel non-empty`);
      assert.notEqual(
        manualMeta.shortLabel.trim().toLowerCase(),
        "manual",
        `${lang} must not expose raw "manual" identifier`
      );
      assert.ok(manualMeta.title.trim().length > 0, `${lang} manual title non-empty`);
      assert.ok(manualMeta.desc.trim().length > 0, `${lang} manual desc non-empty`);
    }
  });

  it("normalizes MultiGroupMode including manual and falls back safely for unknown values", () => {
    assert.equal(normalizeMultiGroupMode("manual"), "manual");
    assert.equal(normalizeMultiGroupMode("  MANUAL "), "manual");
    assert.equal(normalizeMultiGroupMode("sticky_best"), "sticky_best");
    assert.equal(normalizeMultiGroupMode("conditional_pool"), "conditional_pool");
    assert.equal(
      normalizeMultiGroupMode("load_balance_consistent_hash"),
      "load_balance_consistent_hash"
    );
    assert.equal(normalizeMultiGroupMode("load_balance_round_robin"), "load_balance_round_robin");
    assert.equal(normalizeMultiGroupMode("unknown_legacy"), "sticky_best");
    assert.equal(normalizeMultiGroupMode(null), "sticky_best");
  });

  it("keeps all 4 locales strictly key-symmetric and free of legacy single-node suspension wording", () => {
    const zhKeys = collectLeafKeys(zhCN as unknown as Record<string, unknown>);
    assert.deepEqual(collectLeafKeys(en as unknown as Record<string, unknown>), zhKeys);
    assert.deepEqual(collectLeafKeys(ja as unknown as Record<string, unknown>), zhKeys);
    assert.deepEqual(collectLeafKeys(ru as unknown as Record<string, unknown>), zhKeys);

    assert.equal(
      zhCN.home.singleModeIndepActive.includes("暂挂"),
      false,
      "zh-CN must not claim independent routing is suspended in single-node mode"
    );
    assert.equal(
      en.home.singleModeIndepActive.toLowerCase().includes("paused"),
      false,
      "en must not claim independent routing is paused in single-node mode"
    );
    assert.equal(
      ja.home.singleModeIndepActive.includes("停止"),
      false,
      "ja must not claim independent routing is stopped in single-node mode"
    );
    assert.equal(
      ru.home.singleModeIndepActive.toLowerCase().includes("на паузе"),
      false,
      "ru must not claim independent routing is paused in single-node mode"
    );
  });

  it("blocks quick upload trigger toggle on compound/custom expressions to prevent wiping other clauses", () => {
    // 1. Simple empty -> toggle ON creates simple expression
    assert.deepEqual(parseUploadTriggerInfo(""), {
      enabled: false,
      threshold: 2.0,
      prefix: "up_mbps",
      isSimple: true,
    });
    assert.deepEqual(toggleUploadTriggerExpr(""), {
      changed: true,
      nextExpr: "up_mbps < 2",
      blockedByCompound: false,
    });

    // 2. Simple upload trigger -> toggle OFF clears safely
    assert.deepEqual(parseUploadTriggerInfo("up_mbps < 3.5"), {
      enabled: true,
      threshold: 3.5,
      prefix: "up_mbps",
      isSimple: true,
    });
    assert.deepEqual(toggleUploadTriggerExpr("up_mbps < 3.5"), {
      changed: true,
      nextExpr: "",
      blockedByCompound: false,
    });

    // 3. Compound expression with upload + extra clause -> MUST NOT wipe expression
    const compoundExpr = "up_mbps < 2 || latency_ms > 1500";
    assert.deepEqual(parseUploadTriggerInfo(compoundExpr), {
      enabled: true,
      threshold: 2,
      prefix: "up_mbps",
      isSimple: false,
    });
    assert.deepEqual(toggleUploadTriggerExpr(compoundExpr), {
      changed: false,
      nextExpr: compoundExpr,
      blockedByCompound: true,
    });

    // 4. Custom non-upload expression -> MUST NOT overwrite expression
    const customOnlyExpr = "latency_ms > 1500";
    assert.deepEqual(parseUploadTriggerInfo(customOnlyExpr), {
      enabled: false,
      threshold: 2.0,
      prefix: "up_mbps",
      isSimple: false,
    });
    assert.deepEqual(toggleUploadTriggerExpr(customOnlyExpr), {
      changed: false,
      nextExpr: customOnlyExpr,
      blockedByCompound: true,
    });

    // 5. Verify UI & page wiring for compound guard and i18n dictionary usage
    const drawerSrc = fs.readFileSync(DRAWER_PATH, "utf8");
    const pageSrc = fs.readFileSync(MULTIGROUP_PAGE_PATH, "utf8");
    const rulesTabSrc = fs.readFileSync(RULES_TAB_PATH, "utf8");
    const popoverSrc = fs.readFileSync(POPOVER_PATH, "utf8");
    assert.ok(
      drawerSrc.includes("disabled={!uploadTriggerInfo.isSimple}"),
      "GroupConfigDrawer must disable quick upload toggle on compound expressions"
    );
    assert.ok(
      drawerSrc.includes("dict.groups.uploadTriggerCompoundHint"),
      "GroupConfigDrawer must display localized compound expression hint"
    );
    assert.ok(
      pageSrc.includes("toggleUploadTriggerExpr"),
      "MultiGroupPage must protect quick upload toggle via toggleUploadTriggerExpr"
    );
    assert.ok(
      drawerSrc.includes("dict.groups.switchForceCloseTitle") &&
        rulesTabSrc.includes("dict.rules.indepRuleSingleModeTip") &&
        popoverSrc.includes("dict.groups.indepPopoverSingleModeTip"),
      "Newly introduced drawer/rules/popover tooltips must use 4-locale i18n keys"
    );
  });

  it("never treats manual groups with stale dynamic_filter as dynamic member pools", () => {
    assert.equal(
      isDynamicGroupMemberPool({
        mode: "manual",
        dynamic_filter: { region_codes: ["JP"] },
      }),
      false
    );
    assert.equal(
      isDynamicGroupMemberPool({
        mode: "manual",
        dynamic_filter: null,
      }),
      false
    );
    assert.equal(
      isDynamicGroupMemberPool({
        mode: "sticky_best",
        dynamic_filter: { region_codes: ["JP"] },
      }),
      true
    );
    assert.equal(
      isDynamicGroupMemberPool({
        mode: "conditional_pool",
        dynamic_filter: null,
      }),
      true
    );
    assert.equal(
      isDynamicGroupMemberPool({
        mode: "sticky_best",
        dynamic_filter: null,
      }),
      false
    );
  });
});
