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
import ts from "typescript";

import {
  FORMULA_MAX_PERF,
  buildEvalContextForNode,
  evaluateFormulaSafely,
} from "../../utils/formulaEvaluator.ts";
import { normalizeSingleMatchRule } from "../../utils/mihomoRuleParser.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SIDEBAR_PATH = path.resolve(__dirname, "GroupSidebarList.tsx");
const STORE_TYPES_PATH = path.resolve(__dirname, "../../store/types.ts");
const NAV_ACTIONS_PATH = path.resolve(__dirname, "../../store/actions/navActions.ts");

function mustExist<T>(value: T | null | undefined, message: string): T {
  assert.ok(value !== null && value !== undefined, message);
  if (value === null || value === undefined) {
    throw new Error(message);
  }
  return value;
}

function parseTsFile(filePath: string): { source: string; ast: ts.SourceFile } {
  const source = fs.readFileSync(filePath, "utf8");
  const scriptKind = filePath.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS;
  const ast = ts.createSourceFile(filePath, source, ts.ScriptTarget.Latest, true, scriptKind);
  return { source, ast };
}

function findVariableInitializer(ast: ts.SourceFile, name: string): ts.Expression | null {
  for (const stmt of ast.statements) {
    if (ts.isVariableStatement(stmt)) {
      for (const decl of stmt.declarationList.declarations) {
        if (ts.isIdentifier(decl.name) && decl.name.text === name && decl.initializer) {
          return decl.initializer;
        }
      }
    }
  }
  return null;
}

function extractStringArray(expr: ts.Expression): string[] {
  if (!ts.isArrayLiteralExpression(expr)) {
    throw new Error("Expected array literal expression");
  }
  return expr.elements.map((el) => {
    if (!ts.isStringLiteral(el)) {
      throw new Error(`Expected string literal, got kind=${el.kind}`);
    }
    return el.text;
  });
}

function extractUnionStringLiterals(typeNode: ts.TypeNode): string[] {
  if (!ts.isUnionTypeNode(typeNode)) {
    return [];
  }
  const values: string[] = [];
  for (const member of typeNode.types) {
    if (ts.isLiteralTypeNode(member) && ts.isStringLiteral(member.literal)) {
      values.push(member.literal.text);
    }
  }
  return values;
}

interface ParsedTemplateEntry {
  id: string;
  title: string;
  desc: string;
  mode: string;
  switchMode: string;
  independentRouting: boolean | undefined;
  formulaIdentifier: string;
  matchRuleSpreads: string[];
  matchRuleLiterals: string[];
}

function extractCreateTemplates(ast: ts.SourceFile): ParsedTemplateEntry[] {
  const init = findVariableInitializer(ast, "CREATE_TEMPLATES");
  if (!init || !ts.isArrayLiteralExpression(init)) {
    throw new Error("Expected CREATE_TEMPLATES array literal");
  }

  return init.elements.map((el) => {
    if (!ts.isObjectLiteralExpression(el)) {
      throw new Error("Expected template object literal");
    }
    const props = new Map<string, ts.Expression>();
    for (const prop of el.properties) {
      if (ts.isPropertyAssignment(prop) && ts.isIdentifier(prop.name)) {
        props.set(prop.name.text, prop.initializer);
      }
    }

    const readStr = (key: string): string => {
      const node = props.get(key);
      if (!node || !ts.isStringLiteral(node)) {
        throw new Error(`Expected string literal for "${key}"`);
      }
      return node.text;
    };

    const indepNode = props.get("independentRouting");
    let independentRouting: boolean | undefined;
    if (indepNode) {
      if (indepNode.kind === ts.SyntaxKind.TrueKeyword) independentRouting = true;
      else if (indepNode.kind === ts.SyntaxKind.FalseKeyword) independentRouting = false;
    }

    const formulaNode = props.get("formula");
    if (!formulaNode || !ts.isIdentifier(formulaNode)) {
      throw new Error("Expected identifier for formula");
    }

    const rulesNode = props.get("matchRules");
    if (!rulesNode || !ts.isArrayLiteralExpression(rulesNode)) {
      throw new Error("Expected array for matchRules");
    }
    const matchRuleSpreads: string[] = [];
    const matchRuleLiterals: string[] = [];
    for (const item of rulesNode.elements) {
      if (ts.isSpreadElement(item) && ts.isIdentifier(item.expression)) {
        matchRuleSpreads.push(item.expression.text);
      } else if (ts.isStringLiteral(item)) {
        matchRuleLiterals.push(item.text);
      }
    }

    return {
      id: readStr("id"),
      title: readStr("title"),
      desc: readStr("desc"),
      mode: readStr("mode"),
      switchMode: readStr("switchMode"),
      independentRouting,
      formulaIdentifier: formulaNode.text,
      matchRuleSpreads,
      matchRuleLiterals,
    };
  });
}

describe("GroupSidebarList - github_download template, match rules & store union sync", () => {
  const sidebar = parseTsFile(SIDEBAR_PATH);
  const storeTypes = parseTsFile(STORE_TYPES_PATH);
  const navActions = parseTsFile(NAV_ACTIONS_PATH);

  it("exports GITHUB_DOWNLOAD_MATCH_RULES containing core GitHub & developer package registries", () => {
    const init = mustExist(
      findVariableInitializer(sidebar.ast, "GITHUB_DOWNLOAD_MATCH_RULES"),
      "Expected GITHUB_DOWNLOAD_MATCH_RULES export"
    );
    const rules = extractStringArray(init);

    assert.equal(rules.length, 12);
    assert.equal(new Set(rules).size, rules.length, "Rules must be deduplicated");

    const requiredCore = [
      "DOMAIN-SUFFIX,github.com",
      "DOMAIN-SUFFIX,githubusercontent.com",
      "DOMAIN-SUFFIX,githubassets.com",
      "DOMAIN-SUFFIX,github.io",
      "DOMAIN-SUFFIX,ghcr.io",
      "DOMAIN-SUFFIX,github-cloud.s3.amazonaws.com",
      "DOMAIN-SUFFIX,npmjs.org",
      "DOMAIN-SUFFIX,pypi.org",
      "DOMAIN-SUFFIX,files.pythonhosted.org",
      "DOMAIN-SUFFIX,crates.io",
      "DOMAIN-SUFFIX,static.crates.io",
      "DOMAIN-SUFFIX,static.rust-lang.org",
    ];
    assert.deepEqual(rules, requiredCore);

    for (const rule of rules) {
      const normalized = normalizeSingleMatchRule(rule);
      assert.equal(normalized.invalid, false, `Rule "${rule}" must pass Mihomo rule validation`);
      assert.equal(normalized.rule, rule, `Rule "${rule}" must already be canonical`);
    }
  });

  it("registers github_download template between ai and download with sticky_best & independentRouting", () => {
    const templates = extractCreateTemplates(sidebar.ast);
    assert.deepEqual(
      templates.map((t) => t.id),
      ["manual", "wsf", "ai", "github_download", "download", "chain_relay"]
    );

    const gh = mustExist(
      templates.find((t) => t.id === "github_download"),
      "Expected github_download template"
    );
    assert.equal(gh.title, "GitHub / 开发下载加速");
    assert.equal(gh.desc, "独立分流大包与软件更新，优先高速节点不挤占家宽");
    assert.equal(gh.mode, "sticky_best");
    assert.equal(gh.switchMode, "graceful_new_only");
    assert.equal(gh.independentRouting, true);
    assert.equal(gh.formulaIdentifier, "FORMULA_MAX_PERF");
    assert.deepEqual(gh.matchRuleSpreads, ["GITHUB_DOWNLOAD_MATCH_RULES"]);
    assert.deepEqual(gh.matchRuleLiterals, []);

    // Verify FORMULA_MAX_PERF itself evaluates cleanly on a real node context
    const ctx = buildEvalContextForNode(
      {
        id: "n-fast",
        sub_id: "sub1",
        name: "HK Fast",
        protocol: "vless",
        server: "example.invalid",
        port: 443,
        region_code: "HK",
        multiplier: 1,
        is_443_native: true,
        preaccel_eligible: true,
        preaccel_override: null,
        tags: [],
        enabled: true,
      },
      undefined
    );
    assert.equal(evaluateFormulaSafely(FORMULA_MAX_PERF, ctx).ok, true);

    // AI template must enable independentRouting so its 12 prefilled AI match_rules actually take effect (P2-1)
    const aiTpl = mustExist(
      templates.find((t) => t.id === "ai"),
      "Expected ai template to exist"
    );
    assert.equal(aiTpl.independentRouting, true);

    // Legacy download template must preserve original load_balance_round_robin semantics
    const legacyDownload = mustExist(
      templates.find((t) => t.id === "download"),
      "Expected legacy download template to remain intact"
    );
    assert.equal(legacyDownload.title, "均衡高速");
    assert.equal(legacyDownload.mode, "load_balance_round_robin");
    assert.equal(legacyDownload.switchMode, "graceful_new_only");
    assert.notEqual(legacyDownload.independentRouting, true);
    assert.deepEqual(legacyDownload.matchRuleSpreads, []);
    assert.deepEqual(legacyDownload.matchRuleLiterals, []);
  });

  it("keeps CreateTemplateId, multiGroupCreateHint, and openMultiGroupCreate unions in strict lockstep", () => {
    const expected = ["manual", "wsf", "ai", "github_download", "download", "chain_relay"];

    let createTemplateIdMembers: string[] = [];
    for (const stmt of sidebar.ast.statements) {
      if (ts.isTypeAliasDeclaration(stmt) && stmt.name.text === "CreateTemplateId") {
        createTemplateIdMembers = extractUnionStringLiterals(stmt.type);
      }
    }
    assert.deepEqual(createTemplateIdMembers, expected);

    let storeHintMembers: string[] = [];
    for (const stmt of storeTypes.ast.statements) {
      if (ts.isInterfaceDeclaration(stmt) && stmt.name.text === "AppState") {
        for (const member of stmt.members) {
          if (
            ts.isPropertySignature(member) &&
            ts.isIdentifier(member.name) &&
            member.name.text === "multiGroupCreateHint" &&
            member.type
          ) {
            storeHintMembers = extractUnionStringLiterals(member.type);
          }
        }
      }
    }
    assert.deepEqual(storeHintMembers, expected);

    let openCreateMembers: string[] = [];
    const visitNav = (node: ts.Node): void => {
      if (
        ts.isMethodDeclaration(node) &&
        ts.isIdentifier(node.name) &&
        node.name.text === "openMultiGroupCreate" &&
        node.parameters[0]?.type
      ) {
        openCreateMembers = extractUnionStringLiterals(node.parameters[0].type);
      }
      ts.forEachChild(node, visitNav);
    };
    visitNav(navActions.ast);
    assert.deepEqual(openCreateMembers, expected);
  });

  it("wires the 3 exact i18n keys, hint auto-fill, and 920x620 overflow scroll guard", () => {
    assert.ok(sidebar.source.includes("githubDownloadTemplateTitle"));
    assert.ok(sidebar.source.includes("githubDownloadTemplateDesc"));
    assert.ok(sidebar.source.includes("githubDownloadTemplateHint"));
    assert.ok(sidebar.source.includes('multiGroupCreateHint === "github_download"'));
    assert.ok(sidebar.source.includes("max-h-[240px]"));
    assert.ok(sidebar.source.includes("overflow-y-auto"));
  });
});
