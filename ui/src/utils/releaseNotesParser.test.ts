// @ts-expect-error Node 24 built-in test runner (no @types/node in frontend tsconfig)
import { describe, it } from "node:test";
// @ts-expect-error Node 24 built-in strict assert
import assert from "node:assert/strict";

import {
  extractLeadingDownloadGuide,
  parseInlineTokens,
  parseReleaseNotesMarkdown,
} from "./releaseNotesParser.ts";

describe("releaseNotesParser", () => {
  it("parses nested bold with inline code and multiple bold spans on one line", () => {
    const tokens = parseInlineTokens(
      "**快速选包指引（请认准 `x64`，切勿误下 `arm64`）** 与 **Intel Mac**：下载 `CatCloud.dmg`"
    );
    assert.deepEqual(tokens, [
      {
        type: "bold",
        children: [
          { type: "text", text: "快速选包指引（请认准 " },
          { type: "code", text: "x64" },
          { type: "text", text: "，切勿误下 " },
          { type: "code", text: "arm64" },
          { type: "text", text: "）" },
        ],
      },
      { type: "text", text: " 与 " },
      { type: "bold", children: [{ type: "text", text: "Intel Mac" }] },
      { type: "text", text: "：下载 " },
      { type: "code", text: "CatCloud.dmg" },
    ]);
  });

  it("allows only http/https links and blocks javascript/data XSS payloads", () => {
    const tokens = parseInlineTokens(
      "查看 [官方发布页](https://github.com/JuryBu/CatCloud/releases) 与 [恶意链接](javascript:alert(1)) 及 [数据链接](data:text/html,hi)"
    );
    assert.equal(
      tokens.filter((t) => t.type === "link").length,
      1,
      "only the https link should be parsed as clickable link"
    );
    const link = tokens.find((t) => t.type === "link");
    assert.deepEqual(link, {
      type: "link",
      label: "官方发布页",
      href: "https://github.com/JuryBu/CatCloud/releases",
    });
    const combinedText = tokens
      .filter((t) => t.type === "text")
      .map((t) => t.text)
      .join("");
    assert.ok(combinedText.includes("[恶意链接](javascript:alert(1))"));
    assert.ok(combinedText.includes("[数据链接](data:text/html,hi)"));
  });

  it("parses full GitHub Release CHANGELOG section and extracts leading download guide", () => {
    const md = [
      "> **快速选包指引（大多数 Windows 电脑请认准 `x64`，切勿误下 `arm64`）**",
      "> - **普通 Windows 电脑**：优先下载 `CatCloud-0.1.7-windows-x64-setup.exe`",
      "> - **macOS（Apple Silicon）**：下载 `CatCloud-0.1.7-macos-aarch64.dmg`",
      "",
      "### 修复 Windows 一次性授权后台服务安装失败",
      "- **修复 SDDL 语法错误**：`RX` 修正为 `FRFX`。",
      "- **修复更新说明裸字符显示**：改为结构化 Markdown 渲染。",
      "",
      "1. 第一步重启更新",
      "2. 第二步开启虚拟网卡",
    ].join("\n");

    const blocks = parseReleaseNotesMarkdown(md);
    assert.equal(blocks.length, 4);
    assert.equal(blocks[0].type, "blockquote");
    assert.equal(blocks[1].type, "heading");
    assert.equal(blocks[2].type, "list");
    assert.equal(blocks[3].type, "list");

    const { guideBlock, contentBlocks } = extractLeadingDownloadGuide(blocks);
    assert.ok(guideBlock !== null, "leading download guide blockquote should be detected");
    if (!guideBlock) throw new Error("expected guideBlock");
    assert.equal(guideBlock.blocks.length, 2);
    assert.equal(guideBlock.blocks[0].type, "paragraph");
    assert.equal(guideBlock.blocks[1].type, "list");
    assert.equal(contentBlocks.length, 3);
    assert.equal(contentBlocks[0].type, "heading");
    const ulBlock = contentBlocks[1];
    assert.equal(ulBlock.type, "list");
    if (ulBlock.type !== "list") throw new Error("expected unordered list");
    assert.equal(ulBlock.ordered, false);
    const olBlock = contentBlocks[2];
    assert.equal(olBlock.type, "list");
    if (olBlock.type !== "list") throw new Error("expected ordered list");
    assert.equal(olBlock.ordered, true);
  });

  it("does not strip normal blockquotes or single-block notes", () => {
    const singleQuote = parseReleaseNotesMarkdown("> **快速选包指引**\n> - Windows x64");
    assert.equal(extractLeadingDownloadGuide(singleQuote).guideBlock, null);

    const normalNote = parseReleaseNotesMarkdown(
      "> 重要提示：请重启核心生效。\n\n### 修复列表\n- 修复问题 A"
    );
    assert.equal(extractLeadingDownloadGuide(normalNote).guideBlock, null);
    assert.equal(extractLeadingDownloadGuide(normalNote).contentBlocks.length, 3);
  });

  it("supports legacy bullet-dot lists and preserves inline backticks containing stars", () => {
    const blocks = parseReleaseNotesMarkdown(
      "• 支持 `**raw**` 保留原样\n• 新增 *斜体说明* 与正常乘号 2 * 3 * 4"
    );
    assert.equal(blocks.length, 1);
    const listBlock = blocks[0];
    assert.equal(listBlock.type, "list");
    if (listBlock.type !== "list") throw new Error("expected list");
    assert.equal(listBlock.items.length, 2);
    assert.deepEqual(listBlock.items[0], [
      { type: "text", text: "支持 " },
      { type: "code", text: "**raw**" },
      { type: "text", text: " 保留原样" },
    ]);
    assert.deepEqual(listBlock.items[1], [
      { type: "text", text: "新增 " },
      { type: "italic", children: [{ type: "text", text: "斜体说明" }] },
      { type: "text", text: " 与正常乘号 2 * 3 * 4" },
    ]);
  });
});
