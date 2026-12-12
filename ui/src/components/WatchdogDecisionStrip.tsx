import { ChevronDown, ChevronUp, ShieldAlert, ShieldCheck, Sparkles } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  type ChainAttributionRecordDto,
  type ChainProbeSampleDto,
  type CoreRuntimeInfo,
  type MultiGroup,
  type PreAccelRelay,
  type ProxyNode,
  type WatchdogDecisionEventDto,
  type WatchdogDiagnosticsSnapshotDto,
  catcloudApi,
} from "../api/tauri";
import { formatGroupDisplayName } from "../utils/releaseUrl";
import {
  formatChainOutcomeLabel,
  formatSegmentSample,
} from "./ChainTopologyBar";

export interface WatchdogDecisionStripProps {
  runtime: CoreRuntimeInfo;
  nodes: ProxyNode[];
  groups: MultiGroup[];
  relays: PreAccelRelay[];
}

const RECENT_WINDOW_MS = 30 * 60 * 1000;
const REFRESH_DEBOUNCE_MS = 300;
const DEFAULT_SAMPLE: ChainProbeSampleDto = { status: "not_probed", delay_ms: null };

function formatRelativeMinutes(iso: string): string | null {
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return null;
  const diffMs = Math.max(0, Date.now() - ts);
  if (diffMs < 60_000) return "刚刚";
  const mins = Math.floor(diffMs / 60_000);
  if (mins < 60) return `${mins} 分钟前`;
  return null;
}

function isWithinRecentWindow(iso: string): boolean {
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return false;
  const diff = Date.now() - ts;
  return diff >= -60_000 && diff <= RECENT_WINDOW_MS;
}

function safeSample(raw: unknown): ChainProbeSampleDto {
  if (raw && typeof raw === "object") {
    const rec = raw as Record<string, unknown>;
    const status = typeof rec.status === "string" ? rec.status : "not_probed";
    const delay = typeof rec.delay_ms === "number" ? rec.delay_ms : null;
    return {
      status: status as ChainProbeSampleDto["status"],
      delay_ms: delay,
    };
  }
  return DEFAULT_SAMPLE;
}

function isValidAttributionRecord(item: unknown): item is ChainAttributionRecordDto {
  if (!item || typeof item !== "object") return false;
  const rec = item as Record<string, unknown>;
  if (typeof rec.sampled_at !== "string" || !isWithinRecentWindow(rec.sampled_at)) {
    return false;
  }
  const summary = rec.summary;
  if (!summary || typeof summary !== "object") return false;
  const sum = summary as Record<string, unknown>;
  return typeof sum.outcome === "string";
}

export function formatExecutedActionLabel(action: string): string {
  switch (action) {
    case "front_switched":
      return "已原地切换前置";
    case "cloud_switched":
      return "已切换国内提速中转";
    case "affinity_switched":
    case "affinity_refreshed":
      return "已切换亲和国内中转";
    case "affinity_unchanged":
      return "亲和国内中转复核后保持不变";
    case "affinity_unconfirmed":
      return "亲和国内中转切换待对账";
    case "reconcile_cloud":
      return "国内云切换读回待对账";
    case "reconcile_selection":
      return "前置组切换读回待对账";
    case "business_switched":
      return "已切换业务组备选节点";
    case "business_switch_unconfirmed":
      return "业务组切换结果待核实";
    case "switch_node":
    case "switch":
      return "已自动切优";
    case "circuit_break_reject":
      return "触发严格熔断保护";
    case "backoff_all_candidates_failed":
      return "全候选暂不可达，已进入退避复检";
    case "account_guard_switch":
      return "保号守卫已切至洁净节点";
    case "background_sustained_speed_switch":
      return "后台择优已切至更流畅节点";
    case "fresh_control_healthy":
      return "新连接探活已恢复正常";
    case "stale_inner_closed":
      return "已清理残留旧隧道并恢复";
    case "hold":
      return "保持现役线路";
    case "check_cloud":
      return "已触发国内云跨云复核";
    case "verify_backup":
      return "已触发备选核验";
    case "verified_exit_fault":
      return "已确认出口故障";
    default:
      return "已记录自动处置";
  }
}

function formatRecoveredBadge(recovered: boolean | null): {
  label: string;
  cls: string;
} {
  if (recovered === true) {
    return {
      label: "已恢复",
      cls: "border-[var(--green)]/40 bg-[var(--green-soft)] text-[var(--green)]",
    };
  }
  if (recovered === false) {
    return {
      label: "未恢复",
      cls: "border-[var(--red)]/45 bg-[var(--red-soft)] text-[var(--red)]",
    };
  }
  return {
    label: "待核实",
    cls: "border-[var(--line-strong)] bg-[var(--card)] text-[var(--muted)]",
  };
}

export function WatchdogDecisionStrip({
  runtime,
  nodes,
  groups,
  relays,
}: WatchdogDecisionStripProps) {
  const [snapshot, setSnapshot] = useState<WatchdogDiagnosticsSnapshotDto | null>(null);
  const [expanded, setExpanded] = useState(false);
  const [, setNowTick] = useState(0);
  const mountedRef = useRef(true);
  const reqSeqRef = useRef(0);
  const debounceTimerRef = useRef<number | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (debounceTimerRef.current !== null) {
        window.clearTimeout(debounceTimerRef.current);
        debounceTimerRef.current = null;
      }
    };
  }, []);

  const nodeById = useMemo(() => {
    const map = new Map<string, ProxyNode>();
    for (const n of nodes) map.set(n.id, n);
    return map;
  }, [nodes]);

  const groupById = useMemo(() => {
    const map = new Map<string, MultiGroup>();
    for (const g of groups) map.set(g.id, g);
    return map;
  }, [groups]);

  const relayById = useMemo(() => {
    const map = new Map<string, PreAccelRelay>();
    for (const r of relays) map.set(r.id, r);
    return map;
  }, [relays]);

  const fetchSnapshotNow = useCallback(async () => {
    const seq = ++reqSeqRef.current;
    try {
      const next = await catcloudApi.getWatchdogDiagnosticsSnapshot();
      if (!mountedRef.current || reqSeqRef.current !== seq) return;
      setSnapshot(next);
    } catch {
      /* read-only optional strip: fail quietly */
    }
  }, []);

  const scheduleRefresh = useCallback(() => {
    if (debounceTimerRef.current !== null) {
      window.clearTimeout(debounceTimerRef.current);
    }
    debounceTimerRef.current = window.setTimeout(() => {
      debounceTimerRef.current = null;
      void fetchSnapshotNow();
    }, REFRESH_DEBOUNCE_MS);
  }, [fetchSnapshotNow]);

  const routeSelectionGen = runtime.active_chain_topology?.version?.route_selection_gen ?? null;

  useEffect(() => {
    void fetchSnapshotNow();
  }, [
    fetchSnapshotNow,
    runtime.active_node_id,
    runtime.active_group_id,
    runtime.running,
    runtime.preaccel_relay_name,
    routeSelectionGen,
  ]);

  useEffect(() => {
    const unsubSwitch = catcloudApi.subscribeStrategySwitch(() => {
      scheduleRefresh();
    });
    const unsubGroups = catcloudApi.subscribeGroupsUpdated(() => {
      scheduleRefresh();
    });
    const unsubRelays = catcloudApi.subscribeRelaysUpdated(() => {
      scheduleRefresh();
    });
    return () => {
      unsubSwitch();
      unsubGroups();
      unsubRelays();
    };
  }, [scheduleRefresh]);

  const latestAttribution: ChainAttributionRecordDto | null = useMemo(() => {
    const list = snapshot?.chain_attributions ?? [];
    for (const item of list) {
      if (isValidAttributionRecord(item)) {
        return item;
      }
    }
    return null;
  }, [snapshot]);

  const latestWatchdogEvent: WatchdogDecisionEventDto | null = useMemo(() => {
    const list = snapshot?.watchdog_state?.recent_events ?? [];
    for (let i = list.length - 1; i >= 0; i -= 1) {
      const ev = list[i];
      if (ev && typeof ev.timestamp === "string" && isWithinRecentWindow(ev.timestamp)) {
        return ev;
      }
    }
    return null;
  }, [snapshot]);

  const hasVisibleItem = Boolean(latestAttribution || latestWatchdogEvent);
  useEffect(() => {
    if (!hasVisibleItem) return;
    let timer: number | null = null;
    const start = () => {
      if (timer !== null) return;
      timer = window.setInterval(() => setNowTick((t) => t + 1), 30_000);
    };
    const stop = () => {
      if (timer !== null) {
        window.clearInterval(timer);
        timer = null;
      }
    };
    const onVisibility = () => {
      if (document.hidden) stop();
      else {
        setNowTick((t) => t + 1);
        start();
      }
    };
    if (!document.hidden) start();
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      stop();
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [hasVisibleItem]);

  const activeAttribution =
    latestAttribution && isWithinRecentWindow(latestAttribution.sampled_at)
      ? latestAttribution
      : null;
  const activeWatchdogEvent =
    latestWatchdogEvent && isWithinRecentWindow(latestWatchdogEvent.timestamp)
      ? latestWatchdogEvent
      : null;

  if (!activeAttribution && !activeWatchdogEvent) {
    return null;
  }

  const resolveNodeName = (id: string | null | undefined): string => {
    if (!id) return "";
    return nodeById.get(id)?.name ?? "已移除节点";
  };
  const resolveGroupName = (id: string | null | undefined): string => {
    if (!id) return "";
    const g = groupById.get(id);
    return g ? formatGroupDisplayName(g.name) : "已移除多选组";
  };
  const resolveRelayName = (id: string | null | undefined): string => {
    if (!id) return "";
    return relayById.get(id)?.name ?? "国内提速中转";
  };

  const preferAttribution =
    Boolean(activeAttribution) &&
    (!activeWatchdogEvent ||
      Date.parse(activeAttribution!.sampled_at) >= Date.parse(activeWatchdogEvent.timestamp));

  if (preferAttribution && activeAttribution) {
    const { summary, action, recovered, sampled_at } = activeAttribution;
    const outcomeMeta = formatChainOutcomeLabel(summary.outcome);
    const actionLabel = formatExecutedActionLabel(action);
    const recBadge = formatRecoveredBadge(recovered ?? null);
    const relTime = formatRelativeMinutes(sampled_at);

    const containerCls =
      outcomeMeta.tone === "red"
        ? "border-[var(--red)]/45 bg-[var(--red-soft)]/35"
        : outcomeMeta.tone === "amber"
          ? "border-[var(--amber)]/45 bg-[var(--amber-soft)]/35"
          : outcomeMeta.tone === "green"
            ? "border-[var(--green)]/40 bg-[var(--green-soft)]/30"
            : "border-[var(--line)] bg-[var(--bg-elevated)]/75";

    const samples = [
      { label: "本机直连", sample: safeSample(summary.local_network), hint: "本机直连国内对照" },
      { label: "国内提速云", sample: safeSample(summary.domestic_cloud), hint: "国内 443 提速中转探测" },
      { label: "前置单跳", sample: safeSample(summary.front_path), hint: "前置跳单段双源探测" },
      { label: "现行整链", sample: safeSample(summary.control_path), hint: "整链往返耗时（非落地单段）" },
      { label: "对照整链", sample: safeSample(summary.alternate_path), hint: "替换上游后的整链耗时" },
      { label: "业务备选整链", sample: safeSample(summary.business_backup_path), hint: "业务组备选整链对照" },
      { label: "落地单段", sample: safeSample(summary.landing_segment), hint: "落地单段探测（未单独测时标未测）" },
    ];

    const switchDetailParts: string[] = [];
    if (summary.node_id) {
      switchDetailParts.push(`出口：${resolveNodeName(summary.node_id)}`);
    }
    if (summary.from_relay_id && summary.to_relay_id) {
      switchDetailParts.push(
        `前置：${resolveNodeName(summary.from_relay_id)} → ${resolveNodeName(summary.to_relay_id)}`
      );
    } else if (summary.cloud_id && summary.alternate_cloud_id) {
      switchDetailParts.push(
        `国内云：${resolveRelayName(summary.cloud_id)} → ${resolveRelayName(
          summary.alternate_cloud_id
        )}`
      );
    } else if (summary.relay_group_id) {
      switchDetailParts.push(`前置组：${resolveGroupName(summary.relay_group_id)}`);
    }

    return (
      <div
        data-testid="home-watchdog-decision-strip"
        className={`rounded-xl border px-3 py-1.5 text-[11px] transition-colors ${containerCls}`}
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <button
            type="button"
            onClick={() => setExpanded((v) => !v)}
            className="flex min-w-0 flex-1 items-center gap-1.5 text-left"
          >
            {outcomeMeta.tone === "red" ? (
              <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-[var(--red)]" />
            ) : outcomeMeta.tone === "green" ? (
              <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-[var(--green)]" />
            ) : (
              <Sparkles className="h-3.5 w-3.5 shrink-0 text-[var(--amber)]" />
            )}
            <span className="shrink-0 whitespace-nowrap font-semibold text-[var(--text)]">
              智能守护
            </span>
            {relTime && (
              <span className="shrink-0 whitespace-nowrap text-[10px] text-[var(--muted)]">
                {relTime}
              </span>
            )}
            <span className="shrink-0 whitespace-nowrap font-medium text-[var(--text)]">
              {outcomeMeta.label}
            </span>
            <span className="min-w-0 truncate text-[10.5px] text-[var(--text-secondary)]">
              · {actionLabel}
            </span>
          </button>

          <div className="flex shrink-0 items-center gap-1.5">
            <span
              className={`shrink-0 whitespace-nowrap rounded-full border px-1.5 py-[1px] text-[10px] font-semibold ${recBadge.cls}`}
            >
              {recBadge.label}
            </span>
            <button
              type="button"
              onClick={() => setExpanded((v) => !v)}
              aria-label={expanded ? "收起守护详情" : "展开守护详情"}
              className="inline-flex h-5 w-5 items-center justify-center rounded-md text-[var(--muted)] hover:bg-[var(--card)] hover:text-[var(--text)]"
            >
              {expanded ? (
                <ChevronUp className="h-3.5 w-3.5" />
              ) : (
                <ChevronDown className="h-3.5 w-3.5" />
              )}
            </button>
          </div>
        </div>

        {expanded && (
          <div className="mt-2 space-y-1.5 border-t border-[var(--line)]/70 pt-2 text-[10.5px]">
            {typeof summary.evidence_note === "string" && summary.evidence_note && (
              <div className="break-words leading-relaxed text-[var(--text-secondary)]">
                {summary.evidence_note}
              </div>
            )}
            {switchDetailParts.length > 0 && (
              <div className="flex flex-wrap gap-x-3 gap-y-1 text-[10px] text-[var(--muted)]">
                {switchDetailParts.map((part, idx) => (
                  <span key={idx} className="truncate">
                    {part}
                  </span>
                ))}
              </div>
            )}
            <div className="flex flex-wrap gap-1.5 pt-0.5">
              {samples.map((item) => {
                const fmt = formatSegmentSample(item.sample);
                return (
                  <span
                    key={item.label}
                    title={item.hint}
                    className="inline-flex items-center gap-1 rounded-md border border-[var(--line)] bg-[var(--card)] px-1.5 py-0.5 text-[10px]"
                  >
                    <span className="text-[var(--muted)]">{item.label}:</span>
                    <span
                      className={`cc-mono font-semibold ${
                        fmt.tone === "green"
                          ? "text-[var(--green)]"
                          : fmt.tone === "red"
                            ? "text-[var(--red)]"
                            : fmt.tone === "amber"
                              ? "text-[var(--amber)]"
                              : "text-[var(--muted)]"
                      }`}
                    >
                      {fmt.text}
                    </span>
                  </span>
                );
              })}
            </div>
          </div>
        )}
      </div>
    );
  }

  const ev = activeWatchdogEvent!;
  const relTime = formatRelativeMinutes(ev.timestamp);
  const transition =
    ev.from_node_name && ev.to_node_name
      ? `${ev.from_node_name} → ${ev.to_node_name}`
      : ev.to_node_name || formatGroupDisplayName(ev.group_name);
  const triggerReason = ev.trigger_reason?.trim() || "";
  const probeSummary = ev.current_probe_summary?.trim() || "";
  const hasDetails = Boolean(triggerReason || probeSummary);

  return (
    <div
      data-testid="home-watchdog-decision-strip"
      className="rounded-xl border border-[var(--line)] bg-[var(--bg-elevated)]/75 px-3 py-1.5 text-[11px]"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <button
          type="button"
          disabled={!hasDetails}
          onClick={() => hasDetails && setExpanded((v) => !v)}
          className={`flex min-w-0 flex-1 items-center gap-1.5 text-left ${
            hasDetails ? "cursor-pointer" : "cursor-default"
          }`}
        >
          <Sparkles className="h-3.5 w-3.5 shrink-0 text-[var(--accent)]" />
          <span className="shrink-0 whitespace-nowrap font-semibold text-[var(--text)]">
            智能守护
          </span>
          {relTime && (
            <span className="shrink-0 whitespace-nowrap text-[10px] text-[var(--muted)]">
              {relTime}
            </span>
          )}
          <span className="shrink-0 whitespace-nowrap text-[var(--text-secondary)]">
            {formatExecutedActionLabel(ev.action)}
          </span>
          {transition && (
            <span className="min-w-0 truncate text-[10.5px] font-medium text-[var(--text)]">
              · {transition}
            </span>
          )}
        </button>

        {hasDetails && (
          <button
            type="button"
            onClick={() => setExpanded((v) => !v)}
            aria-label={expanded ? "收起守护详情" : "展开守护详情"}
            className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-md text-[var(--muted)] hover:bg-[var(--card)] hover:text-[var(--text)]"
          >
            {expanded ? (
              <ChevronUp className="h-3.5 w-3.5" />
            ) : (
              <ChevronDown className="h-3.5 w-3.5" />
            )}
          </button>
        )}
      </div>

      {expanded && hasDetails && (
        <div className="mt-1.5 space-y-1 border-t border-[var(--line)]/70 pt-1.5 text-[10.5px] leading-relaxed text-[var(--text-secondary)]">
          {triggerReason && <div className="break-words">{triggerReason}</div>}
          {probeSummary && (
            <div className="break-words text-[10px] text-[var(--muted)]">{probeSummary}</div>
          )}
        </div>
      )}
    </div>
  );
}
