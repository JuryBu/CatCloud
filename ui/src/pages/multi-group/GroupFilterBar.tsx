import {
  AlertTriangle,
  ArrowUpDown,
  CheckCircle2,
  ChevronDown,
  Filter,
  Globe,
  Plus,
  Replace,
  RotateCcw,
  Search,
  ShieldCheck,
  Sparkles,
  X,
  Zap,
} from "lucide-react";
import { AppSelect } from "../../components/AppSelect";
import { ContinentRegionFilter } from "../../components/ContinentRegionFilter";
import { formatI18nTemplate, type useUiDict } from "../../i18n";
import type { ContinentId, buildContinentRegionStats } from "../../utils/regions";
import type { AiFilterTier, PreAccelNodeFilter } from "./nodeMetricFilter";

type ContinentRegionStats = ReturnType<typeof buildContinentRegionStats>;

type UiDict = ReturnType<typeof useUiDict>;

export type NodeViewMode = "all" | "members";
export type NodeSortMode = "default" | "up_desc" | "down_desc" | "latency_asc";

export interface GroupFilterBarProps {
  searchQuery: string;
  setSearchQuery: (v: string) => void;
  viewMode: NodeViewMode;
  setViewMode: (v: NodeViewMode) => void;
  effectiveMemberCount: number;
  filterGoogleClean: boolean;
  setFilterGoogleClean: (updater: (v: boolean) => boolean) => void;
  filterNoRegionMismatch: boolean;
  setFilterNoRegionMismatch: (updater: (v: boolean) => boolean) => void;
  filterAiTier: AiFilterTier;
  setFilterAiTier: (v: AiFilterTier) => void;
  filterPreaccel: PreAccelNodeFilter;
  setFilterPreaccel: (v: PreAccelNodeFilter) => void;
  minUpInput: string;
  setMinUpInput: (v: string) => void;
  minDownInput: string;
  setMinDownInput: (v: string) => void;
  maxLatencyInput: string;
  setMaxLatencyInput: (v: string) => void;
  moreFiltersOpen: boolean;
  setMoreFiltersOpen: (updater: (v: boolean) => boolean) => void;
  moreFilterActiveCount: number;
  hasAnyActiveFilter: boolean;
  onResetFilters: () => void;
  selectedSubId: string;
  setSelectedSubId: (v: string) => void;
  enabledNodesCount: number;
  providerTabs: Array<{ id: string; name: string; count: number }>;
  regionStats: ContinentRegionStats;
  filterContinent: ContinentId;
  filterRegion: string;
  onContinentChange: (c: ContinentId) => void;
  onRegionChange: (r: string) => void;
  sortMode: NodeSortMode;
  setSortMode: (v: NodeSortMode) => void;
  unjoinedInFilterCount: number;
  onAddFilteredToGroup: () => void;
  confirmReplaceWithFiltered: boolean;
  onReplaceWithFiltered: () => void;
  confirmClearMembers: boolean;
  hasProtectedActiveMember: boolean;
  onClearGroupMembers: () => void;
  onCancelClearGroupMembers: () => void;
  onConfirmClearGroupMembers: () => void;
  filteredCount: number;
  safeNodePage: number;
  totalNodePages: number;
  dict: UiDict;
}

export function GroupFilterBar({
  searchQuery,
  setSearchQuery,
  viewMode,
  setViewMode,
  effectiveMemberCount,
  filterGoogleClean,
  setFilterGoogleClean,
  filterNoRegionMismatch,
  setFilterNoRegionMismatch,
  filterAiTier,
  setFilterAiTier,
  filterPreaccel,
  setFilterPreaccel,
  minUpInput,
  setMinUpInput,
  minDownInput,
  setMinDownInput,
  maxLatencyInput,
  setMaxLatencyInput,
  moreFiltersOpen,
  setMoreFiltersOpen,
  moreFilterActiveCount,
  hasAnyActiveFilter,
  onResetFilters,
  selectedSubId,
  setSelectedSubId,
  enabledNodesCount,
  providerTabs,
  regionStats,
  filterContinent,
  filterRegion,
  onContinentChange,
  onRegionChange,
  sortMode,
  setSortMode,
  unjoinedInFilterCount,
  onAddFilteredToGroup,
  confirmReplaceWithFiltered,
  onReplaceWithFiltered,
  confirmClearMembers,
  hasProtectedActiveMember,
  onClearGroupMembers,
  onCancelClearGroupMembers,
  onConfirmClearGroupMembers,
  filteredCount,
  safeNodePage,
  totalNodePages,
  dict,
}: GroupFilterBarProps) {
  const isAll4Clean = filterAiTier === "all4_clean";
  const isAnyAi = filterAiTier === "any_ai";

  return (
    <div className="cc-card cc-glass space-y-2.5 rounded-2xl px-4 py-3">
      {/* Row 1: Search + View Mode + Quick One-Click Quality Presets + More Filters */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-[160px] flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--muted)]" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="搜索节点名、地区或来源..."
            className="h-9 w-full rounded-xl border border-[var(--line)] bg-[var(--bg-elevated)] pl-8 pr-7 text-xs text-[var(--text)] outline-none focus:border-[var(--accent)]"
          />
          {searchQuery && (
            <button
              type="button"
              onClick={() => setSearchQuery("")}
              aria-label="清空搜索"
              className="absolute right-2 top-1/2 -translate-y-1/2 text-[var(--muted)] hover:text-[var(--text)]"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>

        <div className="inline-flex shrink-0 rounded-xl border border-[var(--line)] bg-[var(--bg-elevated)] p-0.5 text-xs">
          <button
            type="button"
            onClick={() => setViewMode("all")}
            className={`whitespace-nowrap rounded-lg px-2.5 py-1 font-medium transition-colors ${
              viewMode === "all"
                ? "bg-[var(--card)] text-[var(--text)] shadow-xs"
                : "text-[var(--muted)] hover:text-[var(--text)]"
            }`}
          >
            全部节点
          </button>
          <button
            type="button"
            onClick={() => setViewMode("members")}
            className={`whitespace-nowrap rounded-lg px-2.5 py-1 font-medium transition-colors ${
              viewMode === "members"
                ? "bg-[var(--card)] text-[var(--accent)] shadow-xs"
                : "text-[var(--muted)] hover:text-[var(--text)]"
            }`}
          >
            仅看本组 ({effectiveMemberCount})
          </button>
        </div>

        <button
          type="button"
          aria-pressed={filterGoogleClean}
          onClick={() => setFilterGoogleClean((v) => !v)}
          title="仅看已测出谷歌地区正常的节点（不送中）"
          className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-xl border px-2.5 py-1.5 text-xs font-medium transition-colors ${
            filterGoogleClean
              ? "border-[var(--green)]/60 bg-[var(--green-soft)] text-[var(--green)]"
              : "border-[var(--line)] bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:border-[var(--green)]/50 hover:text-[var(--text)]"
          }`}
        >
          <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
          <span>谷歌正常</span>
        </button>

        <button
          type="button"
          aria-pressed={filterNoRegionMismatch}
          onClick={() => setFilterNoRegionMismatch((v) => !v)}
          title="仅看谷歌正常且不同站点出口地区无偏差的节点"
          className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-xl border px-2.5 py-1.5 text-xs font-medium transition-colors ${
            filterNoRegionMismatch
              ? "border-[var(--green)]/60 bg-[var(--green-soft)] text-[var(--green)]"
              : "border-[var(--line)] bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:border-[var(--green)]/50 hover:text-[var(--text)]"
          }`}
        >
          <Globe className="h-3.5 w-3.5 shrink-0" />
          <span>无地区偏移</span>
        </button>

        <button
          type="button"
          aria-pressed={isAll4Clean}
          onClick={() => setFilterAiTier(isAll4Clean ? "any" : "all4_clean")}
          title="仅看 Gemini / ChatGPT / Claude / Windsurf 四家全部纯净全绿（无风控、无机房）的住宅家宽节点"
          className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-xl border px-2.5 py-1.5 text-xs font-medium transition-colors ${
            isAll4Clean
              ? "border-[var(--green)]/65 bg-[var(--green-soft)] text-[var(--green)]"
              : "border-[var(--line)] bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:border-[var(--green)]/50 hover:text-[var(--text)]"
          }`}
        >
          <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
          <span>四家全绿</span>
        </button>

        <button
          type="button"
          aria-pressed={isAnyAi}
          onClick={() => setFilterAiTier(isAnyAi ? "any" : "any_ai")}
          title="仅看已测出支持 ChatGPT / Gemini / Claude / Windsurf 任一 AI 的节点（含机房可用）"
          className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-xl border px-2.5 py-1.5 text-xs font-medium transition-colors ${
            isAnyAi
              ? "border-[var(--accent)]/60 bg-[var(--accent-soft)] text-[var(--accent)]"
              : "border-[var(--line)] bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:border-[var(--accent)]/50 hover:text-[var(--text)]"
          }`}
        >
          <Sparkles className="h-3.5 w-3.5 shrink-0" />
          <span>AI 可用</span>
        </button>

        <button
          type="button"
          aria-expanded={moreFiltersOpen}
          onClick={() => setMoreFiltersOpen((v) => !v)}
          className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-xl border px-2.5 py-1.5 text-xs font-medium transition-colors ${
            moreFiltersOpen
              ? "border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]"
              : moreFilterActiveCount > 0
                ? "border-[var(--amber)]/60 bg-[var(--amber-soft)]/50 text-[var(--text)] hover:border-[var(--amber)]"
                : "border-[var(--line)] bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:border-[var(--accent)] hover:text-[var(--text)]"
          }`}
        >
          <Filter className="h-3.5 w-3.5 shrink-0" />
          <span>{dict.groups.moreFiltersBtn}</span>
          {moreFilterActiveCount > 0 && (
            <span className="cc-mono rounded-full border border-[var(--amber)]/50 bg-[var(--amber-soft)] px-1.5 py-0.2 text-[10px] font-semibold text-[var(--amber)]">
              {formatI18nTemplate(dict.groups.activeFiltersCount, {
                count: moreFilterActiveCount,
              })}
            </span>
          )}
          <ChevronDown
            className={`h-3.5 w-3.5 shrink-0 transition-transform ${
              moreFiltersOpen ? "rotate-180" : ""
            }`}
          />
        </button>

        {hasAnyActiveFilter && (
          <button
            type="button"
            onClick={onResetFilters}
            className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-xl border border-[var(--line)] bg-[var(--bg-elevated)] px-2.5 py-1.5 text-xs font-medium text-[var(--text-secondary)] transition-colors hover:border-[var(--accent)] hover:text-[var(--accent)]"
          >
            <RotateCcw className="h-3 w-3 shrink-0" />
            <span>{dict.groups.resetFiltersBtn}</span>
          </button>
        )}
      </div>

      {/* Collapsible Advanced Filters: Source / Region / Sort + Pro Metric Thresholds */}
      {moreFiltersOpen && (
        <div className="space-y-2.5 border-t border-[var(--line)]/60 pt-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex shrink-0 items-center gap-1.5">
              <Filter className="h-3.5 w-3.5 shrink-0 text-[var(--muted)]" />
              <AppSelect
                aria-label="按来源筛选"
                size="md"
                value={selectedSubId}
                onChange={setSelectedSubId}
                options={[
                  { value: "all", label: `全部来源 (${enabledNodesCount})` },
                  ...providerTabs.map((sub) => ({
                    value: sub.id,
                    label: `${sub.name} (${sub.count})`,
                  })),
                ]}
                className="w-[168px]"
              />
            </div>

            <ContinentRegionFilter
              variant="select"
              stats={regionStats}
              continent={filterContinent}
              region={filterRegion}
              onContinentChange={onContinentChange}
              onRegionChange={onRegionChange}
            />

            <div className="inline-flex shrink-0 items-center gap-1.5">
              <ArrowUpDown
                className={`h-3.5 w-3.5 shrink-0 ${
                  sortMode !== "default" ? "text-[var(--accent)]" : "text-[var(--muted)]"
                }`}
              />
              <AppSelect
                aria-label="节点排序方式"
                size="md"
                value={sortMode}
                onChange={(v) => setSortMode(v as NodeSortMode)}
                options={[
                  { value: "default", label: "排序：默认（在用优先）" },
                  { value: "up_desc", label: "排序：上传最快" },
                  { value: "down_desc", label: "排序：下载最快" },
                  { value: "latency_asc", label: "排序：延迟最低" },
                ]}
                className="w-[184px]"
                buttonClassName={`font-medium ${
                  sortMode !== "default" ? "border-[var(--accent)]/60" : ""
                }`}
              />
            </div>
          </div>

          {/* Pro metric thresholds row: AI tier, preaccel mode, min upload/download, max latency */}
          <div className="flex flex-wrap items-center gap-2 rounded-xl border border-[var(--line)]/70 bg-[var(--bg-elevated)]/55 px-3 py-2">
            <div className="inline-flex shrink-0 items-center gap-1.5">
              <Sparkles className="h-3.5 w-3.5 shrink-0 text-[var(--accent)]" />
              <AppSelect
                aria-label="按 AI 纯净度筛选"
                size="sm"
                value={filterAiTier}
                onChange={(v) => setFilterAiTier(v as AiFilterTier)}
                options={[
                  { value: "any", label: "AI 解锁：不限" },
                  { value: "any_ai", label: "AI 解锁：任一可用" },
                  { value: "all4_unlocked", label: "AI 解锁：四家全通（含机房）" },
                  { value: "all4_clean", label: "AI 解锁：四家全绿（纯净家宽）" },
                ]}
                className="w-[198px]"
              />
            </div>

            <div className="inline-flex shrink-0 items-center gap-1.5">
              <Zap className="h-3.5 w-3.5 shrink-0 text-[var(--green)]" />
              <AppSelect
                aria-label="按国内提速状态筛选"
                size="sm"
                value={filterPreaccel}
                onChange={(v) => setFilterPreaccel(v as PreAccelNodeFilter)}
                options={[
                  { value: "any", label: "国内提速：不限" },
                  { value: "relayed_only", label: "仅已走 443 提速" },
                  { value: "relayed_or_443", label: "已提速或原生 443" },
                  { value: "exclude_bare_udp", label: "排除裸连非 443 UDP" },
                ]}
                className="w-[164px]"
              />
            </div>

            <label className="inline-flex shrink-0 items-center gap-1 text-[11px] text-[var(--text-secondary)]">
              <span className="whitespace-nowrap">上传 ≥</span>
              <input
                type="number"
                min={0}
                step={1}
                inputMode="decimal"
                value={minUpInput}
                onChange={(e) => setMinUpInput(e.target.value)}
                placeholder="不限"
                aria-label="最低上传速率（Mbps）"
                className="cc-mono h-7 w-16 rounded-lg border border-[var(--line)] bg-[var(--card)] px-2 text-xs text-[var(--text)] outline-none focus:border-[var(--accent)]"
              />
              <span className="text-[10px] text-[var(--muted)]">Mbps</span>
            </label>

            <label className="inline-flex shrink-0 items-center gap-1 text-[11px] text-[var(--text-secondary)]">
              <span className="whitespace-nowrap">下载 ≥</span>
              <input
                type="number"
                min={0}
                step={1}
                inputMode="decimal"
                value={minDownInput}
                onChange={(e) => setMinDownInput(e.target.value)}
                placeholder="不限"
                aria-label="最低下载速率（Mbps）"
                className="cc-mono h-7 w-16 rounded-lg border border-[var(--line)] bg-[var(--card)] px-2 text-xs text-[var(--text)] outline-none focus:border-[var(--accent)]"
              />
              <span className="text-[10px] text-[var(--muted)]">Mbps</span>
            </label>

            <label className="inline-flex shrink-0 items-center gap-1 text-[11px] text-[var(--text-secondary)]">
              <span className="whitespace-nowrap">延迟 ≤</span>
              <input
                type="number"
                min={0}
                step={10}
                inputMode="numeric"
                value={maxLatencyInput}
                onChange={(e) => setMaxLatencyInput(e.target.value)}
                placeholder="不限"
                aria-label="最大延迟（ms）"
                className="cc-mono h-7 w-16 rounded-lg border border-[var(--line)] bg-[var(--card)] px-2 text-xs text-[var(--text)] outline-none focus:border-[var(--accent)]"
              />
              <span className="text-[10px] text-[var(--muted)]">ms</span>
            </label>
          </div>
        </div>
      )}

      {confirmClearMembers && hasProtectedActiveMember && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--amber)]/55 bg-[var(--amber-soft)]/75 px-3 py-2 text-xs"
        >
          <div className="flex min-w-0 flex-1 items-start gap-2 text-[var(--amber)]">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span className="leading-relaxed">{dict.groups.clearActiveProtectedConfirm}</span>
          </div>
          <div className="flex shrink-0 items-center gap-1.5">
            <button
              type="button"
              onClick={onCancelClearGroupMembers}
              className="rounded-lg border border-[var(--line)] bg-[var(--surface)] px-2.5 py-1 text-[11px] font-medium text-[var(--text-secondary)] transition-colors hover:text-[var(--text)]"
            >
              {dict.common.cancel}
            </button>
            <button
              type="button"
              onClick={onConfirmClearGroupMembers}
              className="rounded-lg bg-[var(--red)] px-2.5 py-1 text-[11px] font-semibold text-[var(--accent-ink)] transition-opacity hover:opacity-90"
            >
              {dict.groups.confirmClear}
            </button>
          </div>
        </div>
      )}

      {/* Bottom Legend + Always-Visible One-Click Batch Actions */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
        <div className="flex flex-wrap items-center gap-3">
          <span className="inline-flex items-center gap-1.5 text-[var(--text-secondary)]">
            <span className="h-3 w-3 shrink-0 rounded-[4px] bg-[var(--green)] shadow-xs" />
            <span className="font-medium">正在用</span>
          </span>
          <span className="inline-flex items-center gap-1.5 text-[var(--text-secondary)]">
            <span className="h-3 w-3 shrink-0 rounded-[4px] bg-[var(--accent)] shadow-xs" />
            <span className="font-medium">已在本组</span>
          </span>
          <span className="inline-flex items-center gap-1.5 text-[var(--muted)]">
            <span className="h-3 w-3 shrink-0 rounded-[4px] border-2 border-[var(--line-strong)] bg-[var(--card)]" />
            <span>未加入</span>
          </span>
          <span className="cc-mono text-[11px] text-[var(--muted)]">
            · 匹配 {filteredCount} 个
            {totalNodePages > 1 ? `（第 ${safeNodePage}/${totalNodePages} 页）` : ""}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {viewMode === "all" && unjoinedInFilterCount > 0 && (
            <button
              type="button"
              onClick={onAddFilteredToGroup}
              className="inline-flex items-center gap-1 whitespace-nowrap rounded-xl bg-[var(--accent)] px-2.5 py-1 text-xs font-semibold text-[var(--accent-ink)] shadow-xs transition-opacity hover:opacity-90"
              title="将当前筛选匹配且尚未入组的节点一键全部加入本组"
            >
              <Plus className="h-3.5 w-3.5 shrink-0" />
              <span>一键全加入本组 (+{unjoinedInFilterCount})</span>
            </button>
          )}

          {hasAnyActiveFilter && filteredCount > 0 && (
            <button
              type="button"
              onClick={onReplaceWithFiltered}
              className={`inline-flex items-center gap-1 whitespace-nowrap rounded-xl border px-2.5 py-1 text-xs font-medium transition-colors ${
                confirmReplaceWithFiltered
                  ? "border-[var(--amber)] bg-[var(--amber-soft)] text-[var(--amber)]"
                  : "border-[var(--line)] bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:border-[var(--accent)] hover:text-[var(--accent)]"
              }`}
              title="用当前筛选出的节点直接替换本组成员（自动保留正在使用的节点防止断流）"
            >
              <Replace className="h-3.5 w-3.5 shrink-0" />
              <span>
                {confirmReplaceWithFiltered
                  ? `再点确认仅留这 ${filteredCount} 个`
                  : `仅留筛选结果 (${filteredCount})`}
              </span>
            </button>
          )}

          {effectiveMemberCount > 0 && (
            <button
              type="button"
              onClick={onClearGroupMembers}
              className={`whitespace-nowrap rounded-xl border px-2.5 py-1 text-xs font-medium transition-colors ${
                confirmClearMembers
                  ? "border-[var(--red)] bg-[var(--red-soft)] text-[var(--red)]"
                  : "border-[var(--line)] bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:border-[var(--red)]/50 hover:text-[var(--red)]"
              }`}
            >
              {confirmClearMembers
                ? hasProtectedActiveMember
                  ? dict.groups.confirmBelowHint
                  : "再点一次确认清空"
                : "清空本组"}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
