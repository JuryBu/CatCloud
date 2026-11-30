/**
 * Zero-dependency, XSS-safe Markdown parser tailored for GitHub Release notes
 * and CHANGELOG sections shown in the update modal and Settings -> Updates card.
 *
 * Produces a plain structured AST so callers render native React elements
 * without ever touching innerHTML.
 */

export type InlineToken =
  | { type: "text"; text: string }
  | { type: "bold"; children: InlineToken[] }
  | { type: "italic"; children: InlineToken[] }
  | { type: "code"; text: string }
  | { type: "link"; label: string; href: string };

export type MarkdownBlock =
  | { type: "heading"; level: 1 | 2 | 3 | 4; tokens: InlineToken[] }
  | { type: "blockquote"; blocks: MarkdownBlock[] }
  | { type: "list"; ordered: boolean; items: InlineToken[][] }
  | { type: "codeblock"; lang: string; code: string }
  | { type: "hr" }
  | { type: "paragraph"; lines: InlineToken[][] };

const MAX_INLINE_DEPTH = 3;
const MAX_BLOCKQUOTE_DEPTH = 2;

function isSafeHttpUrl(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed || /\s/.test(trimmed)) return false;
  return /^https?:\/\/[^\s<>"'`]+$/i.test(trimmed);
}

/**
 * Find the matching closing delimiter (such as "**" or "*") while skipping over
 * inline backtick spans so code like "**foo `a**b` bar**" parses cleanly.
 */
function findClosingDelimiter(input: string, fromIdx: number, delim: string): number {
  let i = fromIdx;
  while (i < input.length) {
    if (input[i] === "`") {
      const nextTick = input.indexOf("`", i + 1);
      if (nextTick > i) {
        i = nextTick + 1;
        continue;
      }
    }
    if (input.startsWith(delim, i)) {
      if (delim === "*" && input.startsWith("**", i)) {
        i += 2;
        continue;
      }
      return i;
    }
    i += 1;
  }
  return -1;
}

function pushTextToken(tokens: InlineToken[], chunk: string): void {
  if (!chunk) return;
  const last = tokens[tokens.length - 1];
  if (last && last.type === "text") {
    last.text += chunk;
  } else {
    tokens.push({ type: "text", text: chunk });
  }
}

export function parseInlineTokens(input: string, depth = 0): InlineToken[] {
  const tokens: InlineToken[] = [];
  if (!input) return tokens;

  let i = 0;
  while (i < input.length) {
    const ch = input[i];

    // 1. Escaped markdown punctuation (\* \` \[ \])
    if (ch === "\\" && i + 1 < input.length && /[\\`*_{}[\]()#+\-.!>]/.test(input[i + 1])) {
      pushTextToken(tokens, input[i + 1]);
      i += 2;
      continue;
    }

    // 2. Inline code: `code`
    if (ch === "`") {
      const closeIdx = input.indexOf("`", i + 1);
      if (closeIdx > i + 1) {
        tokens.push({ type: "code", text: input.slice(i + 1, closeIdx) });
        i = closeIdx + 1;
        continue;
      }
    }

    // 3. Markdown link: [label](https://...)
    if (ch === "[") {
      const closeBracket = input.indexOf("]", i + 1);
      if (closeBracket > i + 1 && input[closeBracket + 1] === "(") {
        const closeParen = input.indexOf(")", closeBracket + 2);
        if (closeParen > closeBracket + 2) {
          const label = input.slice(i + 1, closeBracket).trim();
          const href = input.slice(closeBracket + 2, closeParen).trim();
          if (label && isSafeHttpUrl(href)) {
            tokens.push({ type: "link", label, href });
            i = closeParen + 1;
            continue;
          }
        }
      }
    }

    // 4. Bold: **...** or __...__
    if (depth < MAX_INLINE_DEPTH && (input.startsWith("**", i) || input.startsWith("__", i))) {
      const delim = input.slice(i, i + 2);
      const closeIdx = findClosingDelimiter(input, i + 2, delim);
      if (closeIdx > i + 2) {
        const inner = input.slice(i + 2, closeIdx);
        if (inner.trim().length > 0) {
          tokens.push({
            type: "bold",
            children: parseInlineTokens(inner, depth + 1),
          });
          i = closeIdx + 2;
          continue;
        }
      }
    }

    // 5. Italic: *...* (avoid matching loose multiplication spaces like "2 * 3 * 4")
    if (
      depth < MAX_INLINE_DEPTH &&
      ch === "*" &&
      !input.startsWith("**", i) &&
      i + 1 < input.length &&
      !/\s/.test(input[i + 1])
    ) {
      const closeIdx = findClosingDelimiter(input, i + 1, "*");
      if (closeIdx > i + 1 && !/\s/.test(input[closeIdx - 1])) {
        const inner = input.slice(i + 1, closeIdx);
        if (inner.trim().length > 0) {
          tokens.push({
            type: "italic",
            children: parseInlineTokens(inner, depth + 1),
          });
          i = closeIdx + 1;
          continue;
        }
      }
    }

    pushTextToken(tokens, ch);
    i += 1;
  }

  return tokens;
}

const HEADING_RE = /^\s*(#{1,6})\s+(.+?)\s*#*\s*$/;
const HR_RE = /^\s*(?:---+|\*\*\*+|___+)\s*$/;
const BLOCKQUOTE_RE = /^\s*>\s?(.*)$/;
const UNORDERED_ITEM_RE = /^\s*(?:[-*+]|•)\s+(.+)$/;
const ORDERED_ITEM_RE = /^\s*\d+\.\s+(.+)$/;
const FENCE_RE = /^\s*```([a-zA-Z0-9_-]*)\s*$/;

function isBlockStarter(line: string): boolean {
  return (
    HEADING_RE.test(line) ||
    HR_RE.test(line) ||
    BLOCKQUOTE_RE.test(line) ||
    UNORDERED_ITEM_RE.test(line) ||
    ORDERED_ITEM_RE.test(line) ||
    FENCE_RE.test(line)
  );
}

export function parseReleaseNotesMarkdown(markdown: string, depth = 0): MarkdownBlock[] {
  if (!markdown) return [];
  const normalized = markdown.replace(/\r\n?/g, "\n");
  const lines = normalized.split("\n");
  const blocks: MarkdownBlock[] = [];
  let i = 0;

  while (i < lines.length) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();

    if (!trimmed) {
      i += 1;
      continue;
    }

    // Fenced code block
    const fenceMatch = rawLine.match(FENCE_RE);
    if (fenceMatch) {
      const lang = fenceMatch[1] ?? "";
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !/^\s*```\s*$/.test(lines[i])) {
        codeLines.push(lines[i]);
        i += 1;
      }
      if (i < lines.length) i += 1; // skip closing fence
      blocks.push({ type: "codeblock", lang, code: codeLines.join("\n") });
      continue;
    }

    // Horizontal rule
    if (HR_RE.test(rawLine)) {
      blocks.push({ type: "hr" });
      i += 1;
      continue;
    }

    // Heading (# .. ####)
    const headingMatch = rawLine.match(HEADING_RE);
    if (headingMatch) {
      const rawLevel = headingMatch[1].length;
      const level = (rawLevel <= 1 ? 1 : rawLevel >= 4 ? 4 : rawLevel) as 1 | 2 | 3 | 4;
      blocks.push({
        type: "heading",
        level,
        tokens: parseInlineTokens(headingMatch[2].trim()),
      });
      i += 1;
      continue;
    }

    // Blockquote (> ...)
    if (BLOCKQUOTE_RE.test(rawLine)) {
      const quoteLines: string[] = [];
      while (i < lines.length) {
        const qm = lines[i].match(BLOCKQUOTE_RE);
        if (!qm) break;
        quoteLines.push(qm[1]);
        i += 1;
      }
      if (depth < MAX_BLOCKQUOTE_DEPTH) {
        const innerBlocks = parseReleaseNotesMarkdown(quoteLines.join("\n"), depth + 1);
        if (innerBlocks.length > 0) {
          blocks.push({ type: "blockquote", blocks: innerBlocks });
        }
      } else {
        const fallbackLines = quoteLines
          .map((l) => l.trim())
          .filter(Boolean)
          .map((l) => parseInlineTokens(l));
        if (fallbackLines.length > 0) {
          blocks.push({ type: "paragraph", lines: fallbackLines });
        }
      }
      continue;
    }

    // Unordered list (- / * / + / •)
    const ulMatch = rawLine.match(UNORDERED_ITEM_RE);
    if (ulMatch) {
      const items: InlineToken[][] = [];
      while (i < lines.length) {
        const itemMatch = lines[i].match(UNORDERED_ITEM_RE);
        if (!itemMatch) break;
        let text = itemMatch[1].trim();
        i += 1;
        while (
          i < lines.length &&
          lines[i].trim() !== "" &&
          /^\s{2,}/.test(lines[i]) &&
          !isBlockStarter(lines[i])
        ) {
          text += ` ${lines[i].trim()}`;
          i += 1;
        }
        items.push(parseInlineTokens(text));
      }
      blocks.push({ type: "list", ordered: false, items });
      continue;
    }

    // Ordered list (1. / 2. ...)
    const olMatch = rawLine.match(ORDERED_ITEM_RE);
    if (olMatch) {
      const items: InlineToken[][] = [];
      while (i < lines.length) {
        const itemMatch = lines[i].match(ORDERED_ITEM_RE);
        if (!itemMatch) break;
        let text = itemMatch[1].trim();
        i += 1;
        while (
          i < lines.length &&
          lines[i].trim() !== "" &&
          /^\s{2,}/.test(lines[i]) &&
          !isBlockStarter(lines[i])
        ) {
          text += ` ${lines[i].trim()}`;
          i += 1;
        }
        items.push(parseInlineTokens(text));
      }
      blocks.push({ type: "list", ordered: true, items });
      continue;
    }

    // Regular paragraph (group consecutive non-empty non-block lines)
    const paraLines: InlineToken[][] = [];
    while (i < lines.length && lines[i].trim() !== "" && !isBlockStarter(lines[i])) {
      paraLines.push(parseInlineTokens(lines[i].trim()));
      i += 1;
    }
    if (paraLines.length > 0) {
      blocks.push({ type: "paragraph", lines: paraLines });
    }
  }

  return blocks;
}

function flattenInlineTokensText(tokens: InlineToken[]): string {
  return tokens
    .map((t) => {
      switch (t.type) {
        case "text":
        case "code":
          return t.text;
        case "link":
          return t.label;
        case "bold":
        case "italic":
          return flattenInlineTokensText(t.children);
      }
    })
    .join("");
}

function flattenBlockText(block: MarkdownBlock): string {
  switch (block.type) {
    case "heading":
      return flattenInlineTokensText(block.tokens);
    case "blockquote":
      return block.blocks.map(flattenBlockText).join("\n");
    case "list":
      return block.items.map(flattenInlineTokensText).join("\n");
    case "codeblock":
      return block.code;
    case "hr":
      return "";
    case "paragraph":
      return block.lines.map(flattenInlineTokensText).join("\n");
  }
}

/**
 * In GitHub Release pages, we prepend a multi-line blockquote explaining which
 * installer/archive to pick for Windows x64/ARM64/macOS/Linux. Inside the
 * desktop app's auto-update modal, the right package has already been matched
 * and verified, so we can collapse that leading guide into a one-line <details>
 * toggle and surface the real release highlights immediately on first paint.
 */
export function extractLeadingDownloadGuide(blocks: MarkdownBlock[]): {
  guideBlock: Extract<MarkdownBlock, { type: "blockquote" }> | null;
  contentBlocks: MarkdownBlock[];
} {
  if (blocks.length < 2) {
    return { guideBlock: null, contentBlocks: blocks };
  }
  const first = blocks[0];
  if (first.type !== "blockquote") {
    return { guideBlock: null, contentBlocks: blocks };
  }
  const plain = flattenBlockText(first);
  const looksLikeDownloadGuide =
    /快速选包指引|选包指引|quick\s+download\s+guide|download\s+guide/i.test(plain) ||
    (/windows-x64/i.test(plain) && /macos|linux|arm64/i.test(plain));

  if (!looksLikeDownloadGuide) {
    return { guideBlock: null, contentBlocks: blocks };
  }
  return {
    guideBlock: first,
    contentBlocks: blocks.slice(1),
  };
}
