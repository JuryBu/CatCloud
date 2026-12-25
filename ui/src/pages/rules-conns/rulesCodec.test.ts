// @ts-expect-error Node 22/24 built-in test runner (no @types/node in frontend tsconfig)
import { describe, it } from "node:test";
// @ts-expect-error Node 22/24 built-in strict assert
import assert from "node:assert/strict";

import type { ActiveConnectionDto, MultiGroup } from "../../api/tauri";
import {
  AI_PRESETS_TEMPLATE,
  IM_DIRECT_PROCESS_RULES,
  PREACCEL_AFFINITY_GROUP_PREFIX,
  buildGroupBoundRules,
  buildRulesOverridePayload,
  formatRuleTargetLabel,
  hydrateRulesFromConfig,
  mapDtoConnection,
  matchesPreAccelChain,
  parseRuleString,
} from "./rulesCodec.ts";

function mustExist<T>(value: T | null | undefined, message: string): T {
  assert.ok(value !== null && value !== undefined, message);
  if (value === null || value === undefined) {
    throw new Error(message);
  }
  return value;
}

describe("rulesCodec - dev-github preset hydration & legacy 4-preset zero-regression", () => {
  it("defines dev-github as the 5th independent preset with zero domain overlap against legacy AI presets", () => {
    assert.equal(AI_PRESETS_TEMPLATE.length, 5);
    assert.deepEqual(
      AI_PRESETS_TEMPLATE.map((p) => p.id),
      ["ai-openai", "ai-anthropic", "ai-gemini", "ai-windsurf", "dev-github"]
    );

    const devGithub = mustExist(
      AI_PRESETS_TEMPLATE.find((p) => p.id === "dev-github"),
      "Expected dev-github preset to exist"
    );
    assert.equal(devGithub.name, "GitHub / 开发下载");
    assert.deepEqual(devGithub.domains, [
      "github.com",
      "githubusercontent.com",
      "githubassets.com",
      "github.io",
      "github-cloud.s3.amazonaws.com",
      "ghcr.io",
      "npmjs.org",
      "pypi.org",
      "files.pythonhosted.org",
      "crates.io",
      "static.crates.io",
      "static.rust-lang.org",
    ]);

    const legacyDomains = new Set(
      AI_PRESETS_TEMPLATE.filter((p) => p.id !== "dev-github").flatMap((p) =>
        p.domains.map((d) => d.toLowerCase())
      )
    );
    for (const domain of devGithub.domains) {
      assert.equal(
        legacyDomains.has(domain.toLowerCase()),
        false,
        `dev-github domain "${domain}" must not collide with legacy AI presets`
      );
    }
  });

  it("round-trips dev-github independently without stealing consumedPrepend from ai-windsurf", () => {
    const initialPresets = AI_PRESETS_TEMPLATE.map((tpl) => {
      if (tpl.id === "ai-windsurf") {
        return { ...tpl, targetGroup: "WSF 纯净组", enabled: true };
      }
      if (tpl.id === "dev-github") {
        return { ...tpl, targetGroup: "GitHub / 开发下载加速", enabled: true };
      }
      return { ...tpl, targetGroup: "日常主力", enabled: false };
    });

    const customUserRules = [
      {
        id: "u1",
        layer: "prepend" as const,
        ruleType: "PROCESS-NAME",
        value: "QQEX.exe",
        target: "DIRECT",
        rawLine: "PROCESS-NAME,QQEX.exe,DIRECT",
      },
      {
        id: "u2",
        layer: "append" as const,
        ruleType: "GEOIP",
        value: "CN",
        target: "DIRECT",
        noResolve: true,
        rawLine: "GEOIP,CN,DIRECT,no-resolve",
      },
    ];

    const payload = buildRulesOverridePayload(initialPresets, customUserRules);
    const hydrated = hydrateRulesFromConfig(
      payload.global_prepend_rules,
      payload.global_append_rules,
      "默认回退组"
    );

    const byId = new Map(hydrated.presets.map((p) => [p.id, p]));
    assert.equal(byId.get("dev-github")?.enabled, true);
    assert.equal(byId.get("dev-github")?.targetGroup, "GitHub / 开发下载加速");
    assert.equal(byId.get("ai-windsurf")?.enabled, true);
    assert.equal(byId.get("ai-windsurf")?.targetGroup, "WSF 纯净组");
    assert.equal(byId.get("ai-openai")?.enabled, false);
    assert.equal(byId.get("ai-anthropic")?.enabled, false);
    assert.equal(byId.get("ai-gemini")?.enabled, false);

    // Preset domains must fold cleanly without leaking into userRules; custom rules stay intact
    assert.deepEqual(
      hydrated.userRules.map((r) => r.rawLine),
      ["PROCESS-NAME,QQEX.exe,DIRECT", "GEOIP,CN,DIRECT,no-resolve"]
    );
  });

  it("refuses to fold dev-github when a domain is missing or targets diverge (negative cases)", () => {
    const devGithub = mustExist(
      AI_PRESETS_TEMPLATE.find((p) => p.id === "dev-github"),
      "Expected dev-github preset"
    );

    // Negative 1: missing githubassets.com must NOT falsely fold as enabled
    const partialLines = devGithub.domains
      .filter((d) => d !== "githubassets.com")
      .map((d) => `DOMAIN-SUFFIX,${d},高速下载组`);
    const partialHydrated = hydrateRulesFromConfig(partialLines, [], "默认组");
    const partialPreset = partialHydrated.presets.find((p) => p.id === "dev-github");
    assert.equal(partialPreset?.enabled, false);
    assert.equal(partialPreset?.targetGroup, "默认组");
    assert.equal(partialHydrated.userRules.length, partialLines.length);

    // Negative 2: split target groups across domains must NOT fold or drop rules
    const mixedTargetLines = devGithub.domains.map((d, idx) =>
      `DOMAIN-SUFFIX,${d},${idx === 0 ? "DIRECT" : "高速下载组"}`
    );
    const mixedHydrated = hydrateRulesFromConfig(mixedTargetLines, [], "默认组");
    const mixedPreset = mixedHydrated.presets.find((p) => p.id === "dev-github");
    assert.equal(mixedPreset?.enabled, false);
    assert.equal(mixedHydrated.userRules.length, mixedTargetLines.length);
  });

  it("preserves 100% zero-regression upgrade hydration for legacy 4 AI presets", () => {
    const legacyExactDomains: Record<string, { target: string; domains: string[] }> = {
      "ai-openai": {
        target: "AI 专线",
        domains: ["openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"],
      },
      "ai-anthropic": {
        target: "Claude 专线",
        domains: ["anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com"],
      },
      "ai-gemini": {
        target: "Gemini 专线",
        domains: [
          "gemini.google.com",
          "aistudio.google.com",
          "generativelanguage.googleapis.com",
          "googleapis.com",
          "cloudcode-pa.googleapis.com",
          "ai.google.dev",
          "deepmind.com",
        ],
      },
      "ai-windsurf": {
        target: "WSF 纯净专用",
        domains: [
          "codeium.com",
          "codeiumdata.com",
          "windsurf.com",
          "devin.ai",
          "cognition.ai",
          "exafunction.com",
        ],
      },
    };

    // Lock legacy 4 templates' exact domain lists against accidental mutation
    for (const [id, spec] of Object.entries(legacyExactDomains)) {
      const tpl = mustExist(
        AI_PRESETS_TEMPLATE.find((p) => p.id === id),
        `Expected legacy preset ${id}`
      );
      assert.deepEqual(tpl.domains, spec.domains);
    }

    const legacyPrepend = Object.values(legacyExactDomains).flatMap((spec) =>
      spec.domains.map((d) => `DOMAIN-SUFFIX,${d},${spec.target}`)
    );

    const hydrated = hydrateRulesFromConfig(legacyPrepend, [], "兜底组");
    const byId = new Map(hydrated.presets.map((p) => [p.id, p]));

    for (const [id, spec] of Object.entries(legacyExactDomains)) {
      assert.equal(byId.get(id)?.enabled, true, `Legacy preset ${id} must remain enabled`);
      assert.equal(byId.get(id)?.targetGroup, spec.target);
    }
    assert.equal(byId.get("dev-github")?.enabled, false);
    assert.equal(byId.get("dev-github")?.targetGroup, "兜底组");
    assert.equal(hydrated.userRules.length, 0);
  });
});

describe("rulesCodec - IM_DIRECT_PROCESS_RULES includes QQEX.exe", () => {
  it("contains QQ.exe, QQEX.exe, WeChat.exe, and Weixin.exe as valid PROCESS-NAME DIRECT rules", () => {
    const processes = IM_DIRECT_PROCESS_RULES.map((item) => item.process);
    assert.equal(new Set(processes).size, processes.length, "No duplicate process entries");
    assert.ok(processes.includes("QQ.exe"));
    assert.ok(processes.includes("QQEX.exe"), "IM_DIRECT_PROCESS_RULES must include QQEX.exe");
    assert.ok(processes.includes("WeChat.exe"));
    assert.ok(processes.includes("Weixin.exe"));

    const qqex = IM_DIRECT_PROCESS_RULES.find((item) => item.process === "QQEX.exe");
    assert.equal(qqex?.line, "PROCESS-NAME,QQEX.exe,DIRECT");

    for (const entry of IM_DIRECT_PROCESS_RULES) {
      const parsed = mustExist(
        parseRuleString(entry.line, "prepend", `test-${entry.process}`),
        `Expected ${entry.line} to parse cleanly`
      );
      assert.equal(parsed.ruleType, "PROCESS-NAME");
      assert.equal(parsed.value, entry.process);
      assert.equal(parsed.target, "DIRECT");
    }
  });
});

describe("rulesCodec - matchesPreAccelChain recognizes per-host affinity groups", () => {
  it("recognizes PREACCEL_AFFINITY_GROUP_PREFIX and 预加速亲和 chains without matching regular proxy chains", () => {
    assert.equal(
      matchesPreAccelChain([`${PREACCEL_AFFINITY_GROUP_PREFIX}移动云苏州443`, "TW-01"], []),
      true
    );
    assert.equal(matchesPreAccelChain(["预加速亲和组", "JP-02"], []), true);
    assert.equal(matchesPreAccelChain(["日常主力", "JP-02"], []), false);
  });
});

function makeTestGroup(overrides: Partial<MultiGroup> & Pick<MultiGroup, "id" | "name">): MultiGroup {
  return {
    mode: "sticky_best",
    independent_routing: false,
    match_rules: [],
    member_node_ids: [],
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
    active_node_id: null,
    ...overrides,
  };
}

describe("rulesCodec - mapDtoConnection outermost business group matching (P1-4)", () => {
  it("matches the outermost business group in chains rather than an earlier front relay pool in groups[]", () => {
    // Relay pool appears BEFORE business group in store.groups
    const relayPool = makeTestGroup({ id: "grp-relay-hk", name: "香港前置池A" });
    const businessGroup = makeTestGroup({ id: "grp-biz-ai", name: "台湾/AI业务组B" });
    const dto: ActiveConnectionDto = {
      id: "conn-1",
      process: "chrome.exe",
      process_path: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
      host: "chatgpt.com",
      source_ip: "127.0.0.1",
      source_port: "54321",
      destination_ip: "198.51.100.1",
      destination_port: "443",
      network: "tcp",
      conn_type: "HTTPS",
      rule: "DOMAIN-SUFFIX",
      rule_payload: "chatgpt.com",
      chains: ["前置HK-01", "香港前置池A", "美国落地-01", "台湾/AI业务组B"],
      upload: 100,
      download: 200,
      start: new Date().toISOString(),
    };

    const mapped = mapDtoConnection(dto, [relayPool, businessGroup], [], false);
    assert.equal(mapped.groupId, "grp-biz-ai");
    assert.equal(mapped.groupName, "台湾/AI业务组B");
    assert.equal(mapped.nodeName, "美国落地-01");
  });

  it("keeps direct single-hop chain matching intact", () => {
    const primary = makeTestGroup({ id: "grp-main", name: "日常主力" });
    const dto: ActiveConnectionDto = {
      id: "conn-2",
      process: "code.exe",
      process_path: "C:\\Users\\Stardust\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe",
      host: "github.com",
      source_ip: "127.0.0.1",
      source_port: "54322",
      destination_ip: "203.0.113.4",
      destination_port: "443",
      network: "tcp",
      conn_type: "HTTPS",
      rule: "MATCH",
      rule_payload: "",
      chains: ["🇯🇵 东京 01", "日常主力"],
      upload: 50,
      download: 80,
      start: new Date().toISOString(),
    };

    const mapped = mapDtoConnection(dto, [primary], [], false);
    assert.equal(mapped.groupId, "grp-main");
    assert.equal(mapped.groupName, "日常主力");
    assert.equal(mapped.nodeName, "🇯🇵 东京 01");
  });
});

describe("rulesCodec - buildGroupBoundRules active/inactive tagging (P2-3) & target formatting (P3-3)", () => {
  const groups: MultiGroup[] = [
    makeTestGroup({
      id: "grp-primary",
      name: "日常主力",
      independent_routing: false,
      match_rules: ["DOMAIN-SUFFIX,example.com"],
    }),
    makeTestGroup({
      id: "grp-indep",
      name: "🇧🇴玻利维亚独立组",
      independent_routing: true,
      match_rules: ["DOMAIN-SUFFIX,chatgpt.com"],
    }),
    makeTestGroup({
      id: "grp-idle",
      name: "闲置备用组",
      independent_routing: false,
      match_rules: ["DOMAIN-SUFFIX,openai.com"],
    }),
  ];

  it("marks non-primary groups without independent_routing as inactive in group mode", () => {
    const rules = buildGroupBoundRules(groups, {
      routeMode: "group",
      activeGroupId: "grp-primary",
    });
    const byGroup = new Map(rules.map((r) => [r.groupId, r]));
    assert.equal(byGroup.get("grp-primary")?.inactiveReason, null);
    assert.equal(byGroup.get("grp-indep")?.inactiveReason, null);
    assert.equal(byGroup.get("grp-idle")?.inactiveReason, "未开启独立分流");
  });

  it("keeps independent_routing groups active in single-node mode while non-independent groups stay inactive", () => {
    const rules = buildGroupBoundRules(groups, {
      routeMode: "single",
      activeGroupId: "grp-primary",
    });
    const byGroup = new Map(rules.map((r) => [r.groupId, r]));
    assert.equal(byGroup.get("grp-primary")?.inactiveReason, "未开启独立分流");
    assert.equal(byGroup.get("grp-primary")?.independentRouting, false);
    assert.equal(byGroup.get("grp-indep")?.inactiveReason, null);
    assert.equal(byGroup.get("grp-indep")?.independentRouting, true);
    assert.equal(byGroup.get("grp-idle")?.inactiveReason, "未开启独立分流");
    assert.equal(byGroup.get("grp-idle")?.independentRouting, false);
  });

  it("normalizes flag emojis in formatRuleTargetLabel while preserving DIRECT/REJECT", () => {
    assert.equal(formatRuleTargetLabel("DIRECT"), "直接连接");
    assert.equal(formatRuleTargetLabel("REJECT"), "拦截阻止");
    assert.equal(formatRuleTargetLabel("🇧🇴玻利维亚独立组"), "[BO] 玻利维亚独立组");
    assert.equal(formatRuleTargetLabel("🇨🇳 台湾 07"), "[TW] 台湾 07");
  });
});
