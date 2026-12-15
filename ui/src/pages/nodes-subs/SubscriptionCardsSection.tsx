import {
  Activity,
  AlertTriangle,
  ChevronRight,
  GitMerge,
  Link2,
  Lock,
  Package,
  Pencil,
  QrCode,
  RefreshCw,
  ShieldCheck,
  Trash2,
  Upload,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import {
  LOCAL_CHAIN_CLONES_SUB_ID,
  type ProxyNode,
  type SubscriptionRecord,
  formatErrorMessage,
} from "../../api/tauri";
import type { ShareBundleTransport } from "../../components/ShareBundleModal";
import type { useUiDict } from "../../i18n";
import { appActions } from "../../store/appStore";
import { getSubscriptionAvailability } from "../../utils/subscriptionAvailability";
import {
  SUB_KIND_LABELS,
  formatExpireInfo,
  formatQuotaBytes,
  formatTimeShort,
  getSubSource,
  maskSubscriptionSource,
} from "./utils";

function normalizeSubErrorForDedup(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/^(?:刷新失败|流量同步失败|订阅拉取失败|error|failed)[:：\s]+/i, "")
    .replace(/\s+/g, " ");
}

function areSubErrorsSimilar(a: string, b: string): boolean {
  const na = normalizeSubErrorForDedup(a);
  const nb = normalizeSubErrorForDedup(b);
  if (!na || !nb) return false;
  if (na === nb) return true;
  const codeA = na.match(/http\s*(\d{3})/)?.[1];
  const codeB = nb.match(/http\s*(\d{3})/)?.[1];
  if (codeA && codeB && codeA === codeB) return true;
  const shorter = na.length <= nb.length ? na : nb;
  const longer = na.length <= nb.length ? nb : na;
  return shorter.length >= 8 && longer.includes(shorter);
}

export interface SubscriptionCardsSectionProps {
  subscriptions: SubscriptionRecord[];
  nodes: ProxyNode[];
  subNodeCountMap: Map<string, number>;
  inTauri: boolean;
  refreshingAll: boolean;
  refreshingIdSet: Set<string>;
  trafficRefreshingAll: boolean;
  trafficRefreshingSubIds: Record<string, boolean>;
  dict: ReturnType<typeof useUiDict>;
  onOpenShareImport: () => void;
  onOpenShareExport: (
    initialNodeIds?: string[],
    defaultPackName?: string,
    initialTransport?: ShareBundleTransport
  ) => void;
  onOpenMergeModal: () => void;
  onRefreshAllTraffic: () => void;
  onRefreshAllNodes: () => void;
  onRefreshSingleTraffic: (sub: SubscriptionRecord) => void;
  onRefreshSingleNodes: (sub: SubscriptionRecord, simulateFault: boolean) => void;
  onEditSub: (sub: SubscriptionRecord) => void;
  onRequestDelete: (sub: SubscriptionRecord) => void;
  onViewSubNodes?: (subId: string | null) => void;
}

export function SubscriptionCardsSection({
  subscriptions,
  nodes,
  subNodeCountMap,
  inTauri,
  refreshingAll,
  refreshingIdSet,
  trafficRefreshingAll,
  trafficRefreshingSubIds,
  dict,
  onOpenShareImport,
  onOpenShareExport,
  onOpenMergeModal,
  onRefreshAllTraffic,
  onRefreshAllNodes,
  onRefreshSingleTraffic,
  onRefreshSingleNodes,
  onEditSub,
  onRequestDelete,
  onViewSubNodes,
}: SubscriptionCardsSectionProps) {
  const isTrafficRefreshableSub = (s: SubscriptionRecord) => {
    if (s.id === LOCAL_CHAIN_CLONES_SUB_ID) return false;
    if (s.kind === "url") return true;
    const raw = (s.url_or_cmd ?? "").trim();
    return (
      s.kind === "migrated" &&
      /^https?:\/\/\S+$/i.test(raw) &&
      !/[\s\u0000-\u001f]/.test(raw)
    );
  };
  const hasUrlSub = subscriptions.some(isTrafficRefreshableSub);
  const hasExpiringSub = useMemo(
    () =>
      subscriptions.some(
        (s) =>
          s.id !== LOCAL_CHAIN_CLONES_SUB_ID &&
          typeof s.expires_at === "string" &&
          s.expires_at.trim().length > 0
      ),
    [subscriptions]
  );
  const [nowMs, setNowMs] = useState(() => Date.now());

  useEffect(() => {
    if (!hasExpiringSub || typeof window === "undefined") return;
    setNowMs(Date.now());
    let timerId: number | null = null;
    const stop = () => {
      if (timerId !== null) {
        window.clearInterval(timerId);
        timerId = null;
      }
    };
    const start = () => {
      if (timerId !== null) return;
      timerId = window.setInterval(() => setNowMs(Date.now()), 60_000);
    };
    if (typeof document === "undefined" || document.visibilityState === "visible") {
      start();
    }
    const onVisibility = () => {
      if (document.visibilityState === "visible") {
        setNowMs(Date.now());
        start();
      } else {
        stop();
      }
    };
    document?.addEventListener("visibilitychange", onVisibility);
    return () => {
      stop();
      document?.removeEventListener("visibilitychange", onVisibility);
    };
  }, [hasExpiringSub]);

  const mergeableSubCount = subscriptions.filter(
    (s) => s.id !== LOCAL_CHAIN_CLONES_SUB_ID
  ).length;
  const refreshableSubCount = subscriptions.filter(
    (s) => s.id !== LOCAL_CHAIN_CLONES_SUB_ID
  ).length;

  return (
    <section aria-label="已导入订阅卡片" className="space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2 px-0.5">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-xs font-semibold text-[var(--text)]">
            已导入订阅（{subscriptions.length}）
          </h2>
          <span className="inline-flex items-center gap-1 text-[11px] text-[var(--green)]">
            <ShieldCheck className="h-3.5 w-3.5" />
            刷新失败时自动保留原有节点
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={onOpenShareImport}
            className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-xl border border-[var(--line)] bg-[var(--bg-elevated)] px-2.5 py-1.5 text-xs font-medium text-[var(--text-secondary)] transition-colors hover:border-[var(--accent)] hover:text-[var(--text)]"
            title={dict.share.importZipTooltip}
          >
            <Package className="h-3.5 w-3.5 text-[var(--accent)]" />
            <span>{dict.common.importShareBundle} (.zip)</span>
          </button>

          <button
            type="button"
            onClick={() => onOpenShareExport(undefined, dict.share.defaultPackName)}
            className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-xl border border-[var(--line)] bg-[var(--bg-elevated)] px-2.5 py-1.5 text-xs font-medium text-[var(--text-secondary)] transition-colors hover:border-[var(--accent)] hover:text-[var(--text)]"
            title={dict.share.exportZipTooltip}
          >
            <Upload className="h-3.5 w-3.5 text-[var(--accent)]" />
            <span>{dict.common.exportShareBundle} (.zip)</span>
          </button>

          <button
            type="button"
            onClick={() => onOpenShareExport(undefined, undefined, "lan_send")}
            className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-xl border border-[var(--accent)]/45 bg-[var(--accent-soft)]/50 px-2.5 py-1.5 text-xs font-medium text-[var(--accent)] transition-colors hover:border-[var(--accent)] hover:bg-[var(--accent-soft)]"
            title={dict.sync.entryBtn}
          >
            <QrCode className="h-3.5 w-3.5" />
            <span>{dict.sync.entryBtn}</span>
          </button>

          <button
            type="button"
            disabled={mergeableSubCount < 2}
            onClick={onOpenMergeModal}
            title={
              mergeableSubCount < 2
                ? dict.nodes.mergeSubsNeedTwoTip
                : dict.nodes.mergeSubsTooltip
            }
            className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-xl border border-[var(--line)] bg-[var(--bg-elevated)] px-2.5 py-1.5 text-xs font-medium text-[var(--text-secondary)] transition-colors hover:border-[var(--accent)] hover:text-[var(--text)] disabled:cursor-not-allowed disabled:opacity-45"
          >
            <GitMerge className="h-3.5 w-3.5 text-[var(--accent)]" />
            <span>{dict.nodes.mergeSubsBtn}</span>
          </button>

          <button
            type="button"
            data-testid="subs-refresh-all-traffic-btn"
            disabled={trafficRefreshingAll || !hasUrlSub}
            onClick={onRefreshAllTraffic}
            title={dict.nodes.refreshAllTrafficBtn}
            className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-xl border border-[var(--accent)]/50 bg-[var(--accent-soft)] px-3 py-1.5 text-xs font-semibold text-[var(--accent)] transition-colors hover:bg-[var(--accent)] hover:text-[var(--accent-ink)] disabled:cursor-not-allowed disabled:opacity-50"
          >
            {trafficRefreshingAll ? (
              <RefreshCw className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Activity className="h-3.5 w-3.5" />
            )}
            <span>{dict.nodes.refreshAllTrafficBtn}</span>
          </button>

          <button
            type="button"
            data-testid="subs-refresh-all-nodes-btn"
            disabled={refreshingAll || refreshableSubCount === 0}
            onClick={onRefreshAllNodes}
            title={dict.nodes.refreshAllNodesBtn}
            className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-xl border border-[var(--line)] bg-[var(--bg-elevated)] px-3 py-1.5 text-xs font-medium text-[var(--text)] transition-colors hover:border-[var(--accent)] disabled:cursor-not-allowed disabled:opacity-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 text-[var(--accent)] ${refreshingAll ? "animate-spin" : ""}`}
            />
            <span>{dict.nodes.refreshAllNodesBtn}</span>
          </button>
        </div>
      </div>

      {subscriptions.length === 0 ? (
        <div className="cc-card cc-glass rounded-2xl px-4 py-6 text-center text-xs text-[var(--muted)]">
          还没有导入订阅来源，请先在上方任选一种方式添加节点
        </div>
      ) : (
        <div
          className={
            subscriptions.length >= 3
              ? "grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3"
              : "grid grid-cols-1 gap-3 md:grid-cols-2"
          }
        >
          {subscriptions.map((sub) => {
            const hasQuota = sub.traffic_total_bytes > 0;
            const usedBytes = Math.max(0, sub.traffic_used_bytes);
            const remainingBytes = hasQuota
              ? Math.max(0, sub.traffic_total_bytes - usedBytes)
              : 0;
            const usagePct = hasQuota
              ? Math.min(100, Math.round((usedBytes / sub.traffic_total_bytes) * 100))
              : 0;
            const barColor =
              usagePct >= 90
                ? "var(--red)"
                : usagePct >= 75
                  ? "var(--amber)"
                  : "var(--accent)";
            const expire = formatExpireInfo(sub.expires_at, nowMs);
            const nodeCount = subNodeCountMap.get(sub.id) ?? 0;
            const isLocalChainClones = sub.id === LOCAL_CHAIN_CLONES_SUB_ID;
            const availability = isLocalChainClones
              ? "healthy"
              : getSubscriptionAvailability(sub, nowMs);
            const isUrlSub = isTrafficRefreshableSub(sub);
            const isLocked = Boolean(sub.nodes_locked) || isLocalChainClones;
            const isRefreshingNodes = refreshingIdSet.has(sub.id) || refreshingAll;
            const isRefreshingTraffic =
              Boolean(trafficRefreshingSubIds[sub.id]) || trafficRefreshingAll;
            const maskedSource = maskSubscriptionSource(getSubSource(sub));

            const rawTrafficErr = sub.traffic_error?.trim() || null;
            const rawNodeErr = sub.last_error?.trim() || null;
            const trafficErrText = rawTrafficErr ? formatErrorMessage(rawTrafficErr) : null;
            const nodeErrText = rawNodeErr ? formatErrorMessage(rawNodeErr) : null;
            const errorsMerged = Boolean(
              trafficErrText &&
                nodeErrText &&
                (areSubErrorsSimilar(trafficErrText, nodeErrText) ||
                  areSubErrorsSimilar(rawTrafficErr ?? "", rawNodeErr ?? ""))
            );

            return (
              <article
                key={sub.id}
                data-testid="subscription-card"
                data-sub-id={sub.id}
                className="cc-card cc-glass flex min-w-0 flex-col justify-between rounded-2xl p-3.5"
              >
                <div>
                  {/* Card Top Header: title/badges left + max 3 compact 28x28 icon buttons right */}
                  <div className="flex items-start justify-between gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        if (onViewSubNodes) {
                          onViewSubNodes(sub.id);
                        } else {
                          appActions.openNodesWorkspace("nodes", sub.id);
                        }
                      }}
                      className="min-w-0 flex-1 text-left"
                      title="查看这个订阅下的节点"
                    >
                      <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                        <span className="min-w-0 truncate text-sm font-semibold text-[var(--text)]">
                          {sub.name}
                        </span>
                        <span className="shrink-0 rounded-full bg-[var(--bg-elevated)] px-1.5 py-0.5 text-[10px] text-[var(--muted)]">
                          {SUB_KIND_LABELS[sub.kind]}
                        </span>
                        {isLocalChainClones ? (
                          <span
                            data-testid="sub-local-chain-clones-badge"
                            title={dict.nodes.localChainClonesDesc}
                            className="inline-flex shrink-0 items-center gap-0.5 rounded-full border border-[var(--sky)]/45 bg-[var(--sky-soft)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--sky)]"
                          >
                            <Lock className="h-2.5 w-2.5 shrink-0" />
                            <span>{dict.nodes.localChainClonesBadge}</span>
                          </span>
                        ) : isLocked ? (
                          <span
                            data-testid="sub-nodes-locked-badge"
                            title={dict.nodes.nodesLockedHint}
                            className="inline-flex shrink-0 items-center gap-0.5 rounded-full border border-[var(--amber)]/45 bg-[var(--amber-soft)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--amber)]"
                          >
                            <Lock className="h-2.5 w-2.5 shrink-0" />
                            <span>{dict.nodes.nodesLockedBadge}</span>
                          </span>
                        ) : null}
                        {availability !== "healthy" && (
                          <span
                            data-testid="sub-availability-badge"
                            data-availability={availability}
                            title={
                              availability === "expired"
                                ? dict.nodes.subExpiredHint
                                : dict.nodes.subExhaustedHint
                            }
                            className={`inline-flex shrink-0 items-center gap-0.5 whitespace-nowrap rounded-full border px-1.5 py-0.5 text-[10px] font-medium ${
                              availability === "expired"
                                ? "border-[var(--red)]/40 bg-[var(--red-soft)] text-[var(--red)]"
                                : "border-[var(--amber)]/45 bg-[var(--amber-soft)] text-[var(--amber)]"
                            }`}
                          >
                            <AlertTriangle className="h-2.5 w-2.5 shrink-0" />
                            <span>
                              {availability === "expired"
                                ? dict.nodes.subExpiredBadge
                                : dict.nodes.subExhaustedBadge}
                            </span>
                          </span>
                        )}
                      </div>
                      <div className="mt-0.5 truncate cc-mono text-[11px] text-[var(--muted)]">
                        {isLocalChainClones ? "local://chain-clones" : maskedSource}
                      </div>
                    </button>

                    <div className="flex shrink-0 items-center gap-1">
                      {!isLocalChainClones && (
                        <button
                          type="button"
                          data-testid="sub-edit-btn"
                          onClick={() => onEditSub(sub)}
                          className="inline-flex h-7 w-7 items-center justify-center rounded-lg border border-[var(--line)] bg-[var(--bg-elevated)] text-[var(--muted)] transition-colors hover:border-[var(--accent)] hover:text-[var(--accent)]"
                          title={dict.nodes.editSubTitle}
                          aria-label={`${dict.nodes.editSubTitle}：${sub.name}`}
                        >
                          <Pencil className="h-3.5 w-3.5" />
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() =>
                          onOpenShareExport(
                            nodes.filter((n) => n.sub_id === sub.id).map((n) => n.id),
                            `${sub.name} 分享包`
                          )
                        }
                        className="inline-flex h-7 w-7 items-center justify-center rounded-lg border border-[var(--line)] bg-[var(--bg-elevated)] text-[var(--muted)] transition-colors hover:border-[var(--accent)] hover:text-[var(--accent)]"
                        title="导出该组节点为 .zip 分享包"
                        aria-label={`导出分组：${sub.name}`}
                      >
                        <Upload className="h-3.5 w-3.5" />
                      </button>
                      {(inTauri || subscriptions.length > 1) && (
                        <button
                          type="button"
                          onClick={() => onRequestDelete(sub)}
                          className="inline-flex h-7 w-7 items-center justify-center rounded-lg border border-[var(--line)] bg-[var(--bg-elevated)] text-[var(--muted)] transition-colors hover:border-[var(--red)] hover:text-[var(--red)]"
                          title="删除此订阅"
                          aria-label={`删除订阅：${sub.name}`}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      )}
                    </div>
                  </div>

                  {/* Traffic Progress Bar */}
                  <div className="mt-3">
                    {hasQuota ? (
                      <>
                        <div className="flex items-center justify-between gap-2 text-[11px]">
                          <span className="min-w-0 truncate text-[var(--muted)]">
                            已用{" "}
                            <span className="cc-mono text-[var(--text)]">
                              {formatQuotaBytes(usedBytes)}
                            </span>{" "}
                            / {formatQuotaBytes(sub.traffic_total_bytes)}
                          </span>
                          <span className="shrink-0 cc-mono font-medium text-[var(--text-secondary)]">
                            余 {formatQuotaBytes(remainingBytes)} ({100 - usagePct}%)
                          </span>
                        </div>
                        <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-[var(--bg-elevated)]">
                          <div
                            className="h-full rounded-full transition-all"
                            style={{
                              width: `${usagePct}%`,
                              backgroundColor: barColor,
                            }}
                          />
                        </div>
                      </>
                    ) : isLocalChainClones ? (
                      <div className="rounded-lg border border-[var(--sky)]/30 bg-[var(--sky-soft)]/45 px-2.5 py-1.5 text-[11px] leading-relaxed text-[var(--text-secondary)]">
                        {dict.nodes.localChainClonesDesc}
                      </div>
                    ) : (
                      <div className="rounded-lg bg-[var(--bg-elevated)] px-2.5 py-1.5 text-[11px] text-[var(--muted)]">
                        暂未提供流量统计 · 当前共{" "}
                        <span className="cc-mono text-[var(--text)]">{nodeCount}</span>{" "}
                        个节点
                      </div>
                    )}
                    {availability !== "healthy" && (
                      <div
                        data-testid="sub-availability-note"
                        className={`mt-1.5 min-w-0 break-words rounded-lg border px-2 py-1 text-[10px] leading-snug ${
                          availability === "expired"
                            ? "border-[var(--red)]/30 bg-[var(--red-soft)]/55 text-[var(--red)]"
                            : "border-[var(--amber)]/30 bg-[var(--amber-soft)]/55 text-[var(--amber)]"
                        }`}
                      >
                        {dict.nodes.subUnavailableAutoRecoverNote}
                      </div>
                    )}
                  </div>
                </div>

                {/* Card Bottom Meta, Deduplicated Error Notice & Action Row */}
                <div className="mt-3 space-y-1.5 border-t border-[var(--line)] pt-2.5 text-[11px]">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[var(--muted)]">到期时间</span>
                    <span
                      className="cc-mono"
                      style={{
                        color:
                          expire.tone === "danger"
                            ? "var(--red)"
                            : expire.tone === "warn"
                              ? "var(--amber)"
                              : "var(--text-secondary)",
                      }}
                    >
                      {expire.label}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-[var(--muted)]">
                      {dict.nodes.trafficSyncedLabel}
                    </span>
                    <span className="shrink-0 cc-mono text-[var(--text-secondary)]">
                      {sub.traffic_updated_at ? formatTimeShort(sub.traffic_updated_at) : "—"}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-[var(--muted)]">
                      {dict.nodes.nodesUpdatedLabel} · {nodeCount} 节点
                    </span>
                    <span className="shrink-0 cc-mono text-[var(--text-secondary)]">
                      {formatTimeShort(sub.last_ok_at)}
                    </span>
                  </div>

                  {trafficErrText && (
                    <div
                      data-testid="sub-traffic-error-bar"
                      className="flex items-start justify-between gap-2 rounded-lg border border-[var(--amber)]/35 bg-[var(--amber-soft)] px-2 py-1.5 text-[10px] leading-snug text-[var(--amber)]"
                    >
                      <div className="flex min-w-0 flex-1 items-start gap-1.5">
                        <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" />
                        <span className="min-w-0 break-words">{trafficErrText}</span>
                      </div>
                      {isUrlSub && (
                        <button
                          type="button"
                          data-testid="sub-change-url-btn"
                          onClick={() => onEditSub(sub)}
                          className="inline-flex shrink-0 items-center gap-0.5 whitespace-nowrap rounded-md border border-[var(--amber)]/45 bg-[var(--card)]/85 px-1.5 py-0.5 text-[10px] font-semibold text-[var(--amber)] transition-colors hover:bg-[var(--amber)] hover:text-[var(--accent-ink)]"
                        >
                          <Link2 className="h-2.5 w-2.5 shrink-0" />
                          <span>{dict.nodes.changeUrlBtn}</span>
                        </button>
                      )}
                    </div>
                  )}

                  {nodeErrText && !errorsMerged && (
                    <div className="flex items-start gap-1.5 rounded-lg bg-[var(--amber-soft)] px-2 py-1.5 text-[10px] leading-snug text-[var(--amber)]">
                      <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" />
                      <span className="min-w-0 break-words">{nodeErrText}</span>
                    </div>
                  )}

                  <div className="flex flex-wrap items-center gap-1.5 pt-1">
                    {isUrlSub && (
                      <button
                        type="button"
                        data-testid="sub-refresh-traffic-btn"
                        disabled={isRefreshingTraffic}
                        onClick={() => onRefreshSingleTraffic(sub)}
                        className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-[var(--line)] bg-[var(--bg-elevated)] px-2 py-1 text-[11px] font-medium text-[var(--text)] transition-colors hover:border-[var(--accent)] hover:text-[var(--accent)] disabled:cursor-not-allowed disabled:opacity-50"
                        title={dict.nodes.refreshTrafficBtn}
                      >
                        {isRefreshingTraffic ? (
                          <RefreshCw className="h-3 w-3 shrink-0 animate-spin text-[var(--accent)]" />
                        ) : (
                          <Activity className="h-3 w-3 shrink-0 text-[var(--accent)]" />
                        )}
                        <span>{dict.nodes.refreshTrafficBtn}</span>
                      </button>
                    )}

                    {!isLocalChainClones && (
                      <button
                        type="button"
                        data-testid="sub-update-nodes-btn"
                        disabled={isRefreshingNodes || isLocked}
                        onClick={() => onRefreshSingleNodes(sub, false)}
                        title={
                          isLocked
                            ? dict.nodes.nodesLockedHint
                            : "刷新节点列表（失败自动保留原有节点）"
                        }
                        className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-[var(--line)] bg-[var(--bg-elevated)] px-2 py-1 text-[11px] font-medium text-[var(--text)] transition-colors hover:border-[var(--accent)] disabled:cursor-not-allowed disabled:opacity-45"
                      >
                        {isLocked ? (
                          <Lock className="h-3 w-3 shrink-0 text-[var(--amber)]" />
                        ) : (
                          <RefreshCw
                            className={`h-3 w-3 shrink-0 ${isRefreshingNodes ? "animate-spin" : ""}`}
                          />
                        )}
                        <span>{dict.nodes.updateNodesBtn}</span>
                      </button>
                    )}

                    {onViewSubNodes && (
                      <button
                        type="button"
                        onClick={() => onViewSubNodes(sub.id)}
                        className="ml-auto inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-[var(--accent)]/40 bg-[var(--accent-soft)] px-2.5 py-1 text-[11px] font-medium text-[var(--accent)] transition-colors hover:bg-[var(--accent)] hover:text-[var(--accent-ink)]"
                      >
                        <span>查看节点（{nodeCount}）</span>
                        <ChevronRight className="h-3 w-3 shrink-0" />
                      </button>
                    )}
                  </div>
                </div>
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
}
