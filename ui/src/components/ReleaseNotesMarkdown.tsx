import { ChevronRight } from "lucide-react";
import { Fragment, useMemo } from "react";
import { catcloudApi } from "../api/tauri";
import {
  type InlineToken,
  type MarkdownBlock,
  extractLeadingDownloadGuide,
  parseReleaseNotesMarkdown,
} from "../utils/releaseNotesParser";

export interface ReleaseNotesMarkdownProps {
  markdown: string;
  compact?: boolean;
  collapseDownloadGuide?: boolean;
  downloadGuideLabel?: string;
}

function renderInlineTokens(
  tokens: InlineToken[],
  keyPrefix: string,
  onOpenUrl: (href: string) => void
) {
  return tokens.map((token, idx) => {
    const key = `${keyPrefix}-${idx}`;
    switch (token.type) {
      case "text":
        return <Fragment key={key}>{token.text}</Fragment>;
      case "bold":
        return (
          <strong key={key} className="font-semibold text-[var(--text)]">
            {renderInlineTokens(token.children, key, onOpenUrl)}
          </strong>
        );
      case "italic":
        return (
          <em key={key} className="italic">
            {renderInlineTokens(token.children, key, onOpenUrl)}
          </em>
        );
      case "code":
        return (
          <code
            key={key}
            className={`cc-mono mx-0.5 inline rounded-md border border-[var(--line)] bg-[var(--bg-elevated)] px-1.5 py-[1px] text-[0.9em] font-medium text-[var(--text)] ${
              token.text.length <= 24 ? "whitespace-nowrap" : "[overflow-wrap:anywhere]"
            }`}
          >
            {token.text}
          </code>
        );
      case "link":
        return (
          <button
            key={key}
            type="button"
            onClick={() => onOpenUrl(token.href)}
            title={token.href}
            className="inline cursor-pointer [overflow-wrap:anywhere] font-medium text-[var(--accent)] underline decoration-[var(--accent)]/50 underline-offset-2 transition-opacity hover:opacity-85"
          >
            {token.label}
          </button>
        );
    }
  });
}

function renderBlocks(
  blocks: MarkdownBlock[],
  keyPrefix: string,
  compact: boolean,
  onOpenUrl: (href: string) => void
) {
  return blocks.map((block, idx) => {
    const key = `${keyPrefix}-b${idx}`;
    switch (block.type) {
      case "heading": {
        const sizeCls =
          block.level <= 2
            ? compact
              ? "text-[12px] font-bold"
              : "text-[13px] font-bold"
            : compact
              ? "text-[11.5px] font-semibold"
              : "text-[12.5px] font-semibold";
        return (
          <div
            key={key}
            className={`flex items-center gap-1.5 pt-1 first:pt-0 text-[var(--text)] ${sizeCls}`}
          >
            <span
              aria-hidden="true"
              className="inline-block h-3 w-[3px] shrink-0 rounded-full bg-[var(--accent)]/80"
            />
            <span className="min-w-0 break-words">
              {renderInlineTokens(block.tokens, key, onOpenUrl)}
            </span>
          </div>
        );
      }

      case "blockquote":
        return (
          <blockquote
            key={key}
            className="space-y-1.5 rounded-r-xl border-l-2 border-[var(--accent)]/55 bg-[var(--bg-elevated)]/60 py-2 pr-2.5 pl-3 text-[var(--text-secondary)]"
          >
            {renderBlocks(block.blocks, key, compact, onOpenUrl)}
          </blockquote>
        );

      case "list": {
        const ListTag = block.ordered ? "ol" : "ul";
        return (
          <ListTag
            key={key}
            className={`space-y-1.5 ${
              block.ordered ? "list-decimal pl-4" : "list-none pl-0"
            }`}
          >
            {block.items.map((itemTokens, itemIdx) => (
              <li
                key={`${key}-li${itemIdx}`}
                className={
                  block.ordered
                    ? "break-words pl-0.5 leading-relaxed"
                    : "flex items-start gap-2 break-words leading-relaxed"
                }
              >
                {!block.ordered && (
                  <span
                    aria-hidden="true"
                    className="mt-[7px] h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--accent)]/75"
                  />
                )}
                <span className="min-w-0 flex-1 break-words">
                  {renderInlineTokens(itemTokens, `${key}-li${itemIdx}`, onOpenUrl)}
                </span>
              </li>
            ))}
          </ListTag>
        );
      }

      case "codeblock":
        return (
          <pre
            key={key}
            className="cc-mono overflow-x-auto rounded-xl border border-[var(--line)] bg-[var(--bg-elevated)] px-3 py-2 text-[11px] leading-relaxed text-[var(--text)]"
          >
            <code>{block.code}</code>
          </pre>
        );

      case "hr":
        return <hr key={key} className="my-2 border-t border-[var(--line)]" />;

      case "paragraph":
        return (
          <p key={key} className="break-words leading-relaxed">
            {block.lines.map((lineTokens, lineIdx) => (
              <Fragment key={`${key}-ln${lineIdx}`}>
                {lineIdx > 0 && <br />}
                {renderInlineTokens(lineTokens, `${key}-ln${lineIdx}`, onOpenUrl)}
              </Fragment>
            ))}
          </p>
        );
    }
  });
}

export function ReleaseNotesMarkdown({
  markdown,
  compact = false,
  collapseDownloadGuide = false,
  downloadGuideLabel,
}: ReleaseNotesMarkdownProps) {
  const { guideBlock, contentBlocks } = useMemo(() => {
    const parsed = parseReleaseNotesMarkdown(markdown);
    if (!collapseDownloadGuide) {
      return { guideBlock: null, contentBlocks: parsed };
    }
    return extractLeadingDownloadGuide(parsed);
  }, [markdown, collapseDownloadGuide]);

  const handleOpenUrl = (href: string) => {
    void catcloudApi.openExternalUrl(href).catch(() => {
      /* ignore external open errors */
    });
  };

  if (contentBlocks.length === 0 && !guideBlock) {
    return null;
  }

  return (
    <div
      className={`space-y-2.5 break-words text-[var(--text-secondary)] ${
        compact ? "text-[11px] leading-relaxed" : "text-xs leading-relaxed"
      }`}
    >
      {guideBlock && (
        <details className="group rounded-xl border border-[var(--line)] bg-[var(--bg-elevated)]/55 px-2.5 py-1.5">
          <summary className="flex cursor-pointer list-none items-center gap-1.5 text-[11px] font-medium text-[var(--muted)] select-none transition-colors hover:text-[var(--text-secondary)] [&::-webkit-details-marker]:hidden">
            <ChevronRight className="h-3.5 w-3.5 shrink-0 text-[var(--accent)] transition-transform group-open:rotate-90" />
            <span className="min-w-0 truncate">
              {downloadGuideLabel || "Manual download guide"}
            </span>
          </summary>
          <div className="mt-2 space-y-1.5 border-t border-[var(--line)]/70 pt-2 text-[11px]">
            {renderBlocks(guideBlock.blocks, "guide", true, handleOpenUrl)}
          </div>
        </details>
      )}

      {renderBlocks(contentBlocks, "body", compact, handleOpenUrl)}
    </div>
  );
}
