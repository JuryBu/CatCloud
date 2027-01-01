import { Activity, AlertTriangle, Check, Link2, Loader2, Play, Star } from "lucide-react";
import { type KeyboardEvent, memo, useMemo } from "react";
import type { NodeHealthHint, PreAccelRelay, ProbeSnapshot, ProxyNode } from "../../api/tauri";
import { type UiLanguage, formatI18nTemplate, type useUiDict } from "../../i18n";
import {
  type AiBadgeTone,
  formatGoogleRegionTooltip,
  getAiBadgeToneClass,
  getGooglePurityState,
  getNodeAiBadgeDisplays,
} from "../../utils/aiUnlockDisplay";
import { assessNodeAgainstGates } from "../../utils/formulaEvaluator";
import {
  type ResolvedNodeLatency,
  getLatencyTooltipKey,
  hasValidDownMbps,
  hasValidUpMbps,
  resolveNodeDisplayLatency,
} from "../../utils/latencyDisplay";
import {
  formatExactTestedAt,
  formatJitterLabel,
  formatRelativeTestedAt,
  resolveLatencyTestedAtMs,
} from "../../utils/probeMetricsDisplay";
import {
  formatNodeDisplayName,
  getRegionLabel,
  resolveNodeRegionCode,
} from "../../utils/regions";
import { getLegacyRawDialerProxy } from "../../utils/nodePreAccelDisposition";
import { resolveNodePreAccelDisposition } from "../../utils/preaccelStatus";
import { getNodeInstabilityBadgeInfo } from "../../utils/quickNodeSort";
import type { SubscriptionAvailability } from "../../utils/subscriptionAvailability";

export function formatLatencyTone(ms: number): string {
  if (ms <= 140) return "var(--green)";
  if (ms <= 300) return "var(--amber)";
  return "var(--red)";
}

export function formatMultiplierLabel(multiplier: number): string {
  if (!Number.isFinite(multiplier)) return "1x";
  return Number.isInteger(multiplier) ? `${multiplier}x` : `${Number(multiplier.toFixed(2))}x`;
}

export function extractCardAiDots(
  snap: ProbeSnapshot | undefined,
  nowMs: number = Date.now()
): Array<{
  id: string;
  label: string;
  short: string;
  tone: AiBadgeTone;
  isLegacy: boolean;
}> {
  if (!snap) return [];
  return getNodeAiBadgeDisplays(snap, nowMs)
    .filter(
      (b) =>
        b.unlocked ||
        b.state === "flaky" ||
        b.state === "stale" ||
        b.state === "proxy_risk" ||
        b.windsurfState === "legacy_retest"
    )
    .map((b) => ({
      id: b.id,
      label: b.tooltip,
      short: b.dotLabel,
      tone: b.tone,
      isLegacy: b.windsurfState === "legacy_retest" || b.state === "stale",
    }));
}

export function formatGroupLatencyTooltip(
  resolved: ResolvedNodeLatency,
  dict: ReturnType<typeof useUiDict>,
  hint?: NodeHealthHint | null,
  snap?: ProbeSnapshot | null
): string {
  const tipKey = getLatencyTooltipKey(resolved);
  const base =
    tipKey === "probeHot"
      ? dict.latency.probeHotTooltip
      : tipKey === "healthCold"
        ? dict.latency.healthColdTooltip
        : tipKey === "failed"
          ? dict.latency.failedTooltip
          : dict.latency.untestedTooltip;
  const tags: string[] = [];
  const jitterText =
    resolved.ok && resolved.source === "probe" ? formatJitterLabel(snap?.jitter_ms) : null;
  if (jitterText) tags.push(`${dict.home.jitterLabel} ${jitterText}`);
  const exactTs = formatExactTestedAt(resolveLatencyTestedAtMs(snap, hint, resolved));
  if (exactTs) tags.push(`${dict.home.testedAtLabel} ${exactTs}`);
  if (resolved.isProbation) tags.push(dict.latency.probationBadge);
  if (resolved.isDegraded) tags.push(dict.latency.degradedBadge);
  if (hint?.status === "cooldown") {
    tags.push(
      hint.cooldown_remaining_sec > 0
        ? formatI18nTemplate(dict.latency.cooldownSec, {
            sec: Math.ceil(hint.cooldown_remaining_sec),
          })
        : dict.latency.cooldownActive
    );
  }
  if (hint?.reason?.trim()) {
    tags.push(`${dict.latency.reasonPrefix}${hint.reason.trim()}`);
  }
  return tags.length > 0 ? `${base} · ${tags.join(" · ")}` : base;
}

export function handleCardKeyDown(ev: KeyboardEvent<HTMLDivElement>, onTrigger: () => void) {
  if (ev.target !== ev.currentTarget) return;
  if (ev.key === "Enter" || ev.key === " ") {
    ev.preventDefault();
    onTrigger();
  }
}

export interface GroupNodeCardProps {
  node: ProxyNode;
  snap: ProbeSnapshot | undefined;
  healthHint: NodeHealthHint | undefined;
  subName: string;
  hardGates: string[];
  isActive: boolean;
  isLiveActive: boolean;
  isChainOnlyGroup?: boolean;
  isIndependentGroup?: boolean;
  isMember: boolean;
  isFallbackMember?: boolean;
  canToggleFallback?: boolean;
  isTogglingFallback?: boolean;
  isProbing: boolean;
  isSelecting: boolean;
  isProbeEngineBusy: boolean;
  benchmarkRunning: boolean;
  preaccelEnabled?: boolean;
  skip443Native?: boolean;
  hasEnabledRelay?: boolean;
  enabledRelays?: readonly PreAccelRelay[];
  isTogglingPreAccel?: boolean;
  chainTargetLabel?: string | null;
  chainTargetTooltip?: string | null;
  chainBrokenBadgeText?: string | null;
  subAvailability?: SubscriptionAvailability;
  chainDialerBroken?: boolean;
  nowMs?: number;
  lang: UiLanguage;
  dict: ReturnType<typeof useUiDict>;
  onToggleMembership: (node: ProxyNode) => void;
  onToggleFallback?: (node: ProxyNode) => void;
  onProbeSingleNode: (node: ProxyNode) => void;
  onUseNode: (node: ProxyNode) => void;
  onTogglePreAccelOverride?: (node: ProxyNode) => void;
}

export const GroupNodeCard = memo(function GroupNodeCard({
  node,
  snap,
  healthHint,
  subName,
  hardGates,
  isActive,
  isLiveActive,
  isChainOnlyGroup = false,
  isIndependentGroup = false,
  isMember,
  isFallbackMember = false,
  canToggleFallback = false,
  isTogglingFallback = false,
  isProbing,
  isSelecting,
  isProbeEngineBusy,
  benchmarkRunning,
  preaccelEnabled = false,
  skip443Native = true,
  hasEnabledRelay = false,
  enabledRelays,
  isTogglingPreAccel = false,
  chainTargetLabel,
  chainTargetTooltip,
  chainBrokenBadgeText,
  subAvailability = "healthy",
  chainDialerBroken = false,
  nowMs,
  lang,
  dict,
  onToggleMembership,
  onToggleFallback,
  onProbeSingleNode,
  onUseNode,
  onTogglePreAccelOverride,
}: GroupNodeCardProps) {
  const resolvedLat = resolveNodeDisplayLatency(snap, healthHint);
  const latTooltip = formatGroupLatencyTooltip(resolvedLat, dict, healthHint, snap);
  const jitterLabel =
    resolvedLat.ok && resolvedLat.source === "probe"
      ? formatJitterLabel(snap?.jitter_ms)
      : null;
  const testedAtMs = resolveLatencyTestedAtMs(snap, healthHint, resolvedLat);
  const testedRelative = formatRelativeTestedAt(testedAtMs, lang, nowMs);
  const gateEval = useMemo(
    () => assessNodeAgainstGates(node, snap, hardGates, nowMs),
    [node, snap, hardGates, nowMs]
  );
  const aiDots = useMemo(() => extractCardAiDots(snap, nowMs), [snap, nowMs]);
  const preaccelDisp = useMemo(
    () =>
      preaccelEnabled && hasEnabledRelay
        ? resolveNodePreAccelDisposition(node, true, skip443Native, true, enabledRelays)
        : null,
    [node, preaccelEnabled, skip443Native, hasEnabledRelay, enabledRelays]
  );
  const instabilityBadge = getNodeInstabilityBadgeInfo(snap);
  const instabilityTooltip = instabilityBadge
    ? formatI18nTemplate(dict.home.instabilityTooltip, {
        instab: instabilityBadge.instabilityCount,
        storm: instabilityBadge.stormCount,
        storm6h: instabilityBadge.storm6hCount,
        lastAt: instabilityBadge.lastInstabilityAt
          ? formatI18nTemplate(dict.home.instabilityLastAtSuffix, {
              time: new Date(instabilityBadge.lastInstabilityAt).toLocaleString(),
            })
          : "",
      })
    : "";
  const regionCode = resolveNodeRegionCode(node);
  const displayNodeName = formatNodeDisplayName(node.name, {
    hideLeadingFlagCode: true,
    regionCode,
  });
  const isHighMult = node.multiplier > 1.05;
  const isLowMult = node.multiplier < 0.95;

  // Distinct visual framing: Live active (emerald thick border) > Group-selected (soft emerald) > Primary member (warm-gold thick border) > Fallback member (1px dashed amber border, neutral surface) > Non-member (subtle gray)
  const cardClass = isLiveActive
    ? "border-2 border-[var(--green)] bg-[var(--green-soft)] shadow-sm"
    : isActive
      ? "border-2 border-[var(--green)]/60 bg-[var(--green-soft)]/45 hover:border-[var(--green)]"
      : isMember && isFallbackMember
        ? "border border-dashed border-[var(--amber)]/55 bg-[var(--card)] hover:border-[var(--amber)]"
        : isMember
          ? "border-2 border-[var(--accent)] bg-[var(--accent-soft)] hover:shadow-xs"
          : "border border-[var(--line)] bg-[var(--card)] hover:border-[var(--line-strong)] hover:bg-[var(--card-hover)]";

  const isSecondaryGroupActive = (isChainOnlyGroup || isIndependentGroup) && isActive;
  const isCardAlreadyActive = isLiveActive || isSecondaryGroupActive;
  const handleCardUse = () => {
    if (isCardAlreadyActive || isSelecting) return;
    onUseNode(node);
  };

  return (
    <div
      role="button"
      tabIndex={0}
      data-testid="group-node-card"
      data-node-id={node.id}
      data-member={isMember ? "true" : "false"}
      data-fallback={isMember && isFallbackMember ? "true" : "false"}
      data-active={isActive ? "true" : "false"}
      onClick={handleCardUse}
      onKeyDown={(ev) => handleCardKeyDown(ev, handleCardUse)}
      title={
        isLiveActive
          ? "当前正在使用此节点"
          : isChainOnlyGroup && isActive
            ? "本前置池当前已选定此节点"
            : isIndependentGroup && isActive
              ? "本独立分流组当前已选定此节点"
              : isChainOnlyGroup
                ? "原地切换为本前置池当前节点（不改变主路由）"
                : isIndependentGroup
                  ? "原地切换为本独立分流组当前节点（不改变主路由）"
                  : dict.groups.cardClickToUseTip
      }
      className={`group relative flex flex-col justify-between gap-2.5 rounded-xl p-3 transition-all ${
        isCardAlreadyActive ? "cursor-default" : "cursor-pointer"
      } ${cardClass}`}
    >
      {/* Top row: region badge + node name + independent membership toggle corner button */}
      <div className="flex items-center justify-between gap-1.5">
        <div className="flex min-w-0 flex-1 items-center gap-1.5">
          <span
            title={getRegionLabel(regionCode)}
            className="cc-mono shrink-0 rounded-md border border-[var(--line)] bg-[var(--card)] px-1.5 py-0.5 text-[10px] font-semibold text-[var(--text-secondary)]"
          >
            {regionCode}
          </span>
          <span
            title={node.name}
            className="min-w-0 flex-1 truncate text-xs font-semibold text-[var(--text)]"
          >
            {displayNodeName}
          </span>
        </div>

        <button
          type="button"
          data-testid="group-card-member-toggle"
          onClick={(ev) => {
            ev.stopPropagation();
            onToggleMembership(node);
          }}
          onKeyDown={(ev) => ev.stopPropagation()}
          title={
            isLiveActive || isActive
              ? dict.groups.cardActiveLockedTip
              : isMember
                ? dict.groups.cardRemoveGroupTip
                : dict.groups.cardAddGroupTip
          }
          className={`inline-flex shrink-0 items-center gap-0.5 whitespace-nowrap rounded-full px-1.5 py-0.5 text-[10px] font-semibold transition-colors ${
            isLiveActive
              ? "bg-[var(--green)] text-[var(--accent-ink)]"
              : isActive
                ? "border border-[var(--green)]/50 bg-[var(--card)] text-[var(--green)]"
                : isMember
                  ? "border border-[var(--accent)]/55 bg-[var(--card)] text-[var(--accent)] hover:border-[var(--red)]/55 hover:bg-[var(--red-soft)] hover:text-[var(--red)]"
                  : "border border-[var(--accent)]/40 bg-[var(--accent-soft)]/50 font-medium text-[var(--accent)] hover:border-[var(--accent)] hover:bg-[var(--accent)] hover:text-[var(--accent-ink)]"
          }`}
        >
          {isLiveActive ? (
            <>
              <Star className="h-2.5 w-2.5 fill-current" />
              <span>正在用</span>
            </>
          ) : isActive ? (
            <>
              <Star className="h-2.5 w-2.5" />
              <span>组内选定</span>
            </>
          ) : isMember ? (
            <>
              <Check className="h-2.5 w-2.5" />
              <span>{dict.groups.cardInGroupBadge}</span>
            </>
          ) : (
            <span>{dict.groups.cardAddGroupBtn}</span>
          )}
        </button>
      </div>

      {/* Middle row: provider + multiplier + Google clean/CN & AI unlock dots */}
      <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
        <span
          title={subName}
          className="max-w-[128px] truncate rounded-md bg-[var(--bg-elevated)]/90 px-1.5 py-0.5 text-[10px] text-[var(--text-secondary)]"
        >
          {subName}
        </span>

        {(subAvailability === "exhausted" || subAvailability === "expired") && (
          <span
            data-testid="group-card-sub-unavailable-badge"
            data-sub-availability={subAvailability}
            title={
              subAvailability === "expired"
                ? dict.nodes.subExpiredHint
                : dict.nodes.subExhaustedHint
            }
            className={`shrink-0 whitespace-nowrap rounded-full border px-1.5 py-0.5 text-[10px] font-medium ${
              subAvailability === "expired"
                ? "border-[var(--red)]/35 bg-[var(--red-soft)]/75 text-[var(--red)]"
                : "border-[var(--amber)]/40 bg-[var(--amber-soft)]/75 text-[var(--amber)]"
            }`}
          >
            {subAvailability === "expired"
              ? dict.groups.cardSubExpiredBadge
              : dict.groups.cardSubExhaustedBadge}
          </span>
        )}

        {isLowMult ? (
          <span className="cc-mono rounded-md bg-[var(--green-soft)] px-1.5 py-0.5 text-[10px] font-semibold text-[var(--green)]">
            {formatMultiplierLabel(node.multiplier)}
          </span>
        ) : isHighMult ? (
          <span className="cc-mono rounded-md bg-[var(--amber-soft)] px-1.5 py-0.5 text-[10px] font-semibold text-[var(--amber)]">
            {formatMultiplierLabel(node.multiplier)}
          </span>
        ) : (
          <span className="cc-mono text-[10px] text-[var(--muted)]/80">1x</span>
        )}

        {(() => {
          const gp = getGooglePurityState(snap, nowMs);
          if (gp.state === "clean") {
            return (
              <span
                title={formatGoogleRegionTooltip(snap, regionCode, nowMs)}
                className="rounded-full bg-[var(--green-soft)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--green)]"
              >
                谷歌正常
              </span>
            );
          }
          if (gp.state === "stale_clean") {
            return (
              <span
                title={formatGoogleRegionTooltip(snap, regionCode, nowMs)}
                className="rounded-full border border-dashed border-[var(--line-strong)] bg-[var(--bg-elevated)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--muted)]"
              >
                谷歌旧标
              </span>
            );
          }
          if (gp.state === "flaky") {
            return (
              <span
                title={formatGoogleRegionTooltip(snap, regionCode, nowMs)}
                className="rounded-full bg-[var(--amber-soft)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--amber)]"
              >
                {formatI18nTemplate(dict.home.googleFlakyBadge, {
                  count: gp.recentDirtyCount,
                })}
              </span>
            );
          }
          if (gp.state === "cn") {
            return (
              <span
                title={formatGoogleRegionTooltip(snap, regionCode)}
                className="rounded-full bg-[var(--red-soft)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--red)]"
              >
                送中
              </span>
            );
          }
          return null;
        })()}
        {snap?.google_risk_mismatch && (
          <span
            className="rounded-full bg-[var(--amber-soft)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--amber)]"
            title={formatGoogleRegionTooltip(snap, regionCode)}
          >
            地区有偏差
          </span>
        )}

        {(() => {
          const legacyDialerName = getLegacyRawDialerProxy(node);
          const hasChain = Boolean(node.chain_dialer || legacyDialerName);
          if (!hasChain) return null;
          const isLegacyChain = !node.chain_dialer && Boolean(legacyDialerName);
          const isBrokenChain =
            chainDialerBroken || !chainTargetLabel || chainTargetLabel === "未解析";
          return (
            <span
              data-testid="group-card-chain-badge"
              data-chain-broken={isBrokenChain ? "true" : "false"}
              data-chain-legacy={isLegacyChain ? "true" : "false"}
              title={
                isBrokenChain
                  ? chainTargetTooltip || dict.groups.cardChainBrokenTooltip
                  : chainTargetTooltip || `链式前置：${chainTargetLabel}`
              }
              className={`inline-flex min-w-0 items-center gap-1 rounded-full border px-1.5 py-0.5 text-[10px] ${
                isBrokenChain
                  ? "max-w-full border-[var(--red)]/45 bg-[var(--red-soft)]/80 font-semibold text-[var(--red)]"
                  : "max-w-[160px] border-[var(--accent)]/40 bg-[var(--accent-soft)] font-medium text-[var(--accent)]"
              }`}
            >
              {isBrokenChain ? (
                <AlertTriangle className="h-2.5 w-2.5 shrink-0" />
              ) : (
                <Link2 className="h-2.5 w-2.5 shrink-0" />
              )}
              <span className="truncate">
                {isBrokenChain
                  ? chainBrokenBadgeText || dict.groups.cardChainBrokenBadge
                  : `链式 · ${chainTargetLabel}`}
              </span>
            </span>
          );
        })()}

        {preaccelDisp && preaccelDisp.shortTag && (
          preaccelDisp.overrideToggleable && onTogglePreAccelOverride ? (
            <button
              type="button"
              data-testid="group-card-preaccel-toggle"
              data-preaccel-kind={preaccelDisp.kind}
              disabled={isTogglingPreAccel}
              onClick={(ev) => {
                ev.stopPropagation();
                onTogglePreAccelOverride(node);
              }}
              onKeyDown={(ev) => ev.stopPropagation()}
              title={preaccelDisp.detailText}
              className={`max-w-[96px] truncate whitespace-nowrap rounded-full px-1.5 py-0.5 text-[10px] font-medium transition-opacity hover:opacity-80 disabled:opacity-50 ${
                preaccelDisp.kind === "active_relayed"
                  ? "bg-[var(--green-soft)] text-[var(--green)]"
                  : preaccelDisp.kind === "skipped_443_native" ||
                      preaccelDisp.kind === "skipped_domestic_entry"
                    ? "bg-[var(--accent-soft)] text-[var(--accent)]"
                    : "bg-[var(--bg-elevated)] text-[var(--muted)]"
              }`}
            >
              {preaccelDisp.shortTag}
            </button>
          ) : (
            <span
              data-testid="group-card-preaccel-tag"
              data-preaccel-kind={preaccelDisp.kind}
              title={preaccelDisp.detailText}
              className={`max-w-[96px] truncate whitespace-nowrap rounded-full px-1.5 py-0.5 text-[10px] font-medium ${
                preaccelDisp.kind === "active_relayed"
                  ? "bg-[var(--green-soft)] text-[var(--green)]"
                  : preaccelDisp.kind === "skipped_udp_only"
                    ? "bg-[var(--amber-soft)] text-[var(--amber)]"
                    : preaccelDisp.kind === "skipped_443_native" ||
                        preaccelDisp.kind === "skipped_domestic_entry"
                      ? "bg-[var(--accent-soft)] text-[var(--accent)]"
                      : "bg-[var(--bg-elevated)] text-[var(--muted)]"
              }`}
            >
              {preaccelDisp.shortTag}
            </span>
          )
        )}

        {instabilityBadge && (
          <span
            data-testid="group-card-instability-badge"
            title={instabilityTooltip}
            className="shrink-0 whitespace-nowrap rounded-full bg-[var(--amber-soft)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--amber)]"
          >
            {formatI18nTemplate(
              instabilityBadge.kind === "storm"
                ? dict.home.instabilityStormShortBadge
                : dict.home.instabilityShortBadge,
              { count: instabilityBadge.count }
            )}
          </span>
        )}

        {aiDots.length > 0 && (
          <span className="inline-flex items-center gap-1">
            {aiDots.map((dot) => {
              const dotColor =
                dot.tone === "green"
                  ? "bg-[var(--green)]"
                  : dot.tone === "amber"
                    ? "bg-[var(--amber)]"
                    : dot.tone === "red"
                      ? "bg-[var(--red)]"
                      : "bg-[var(--muted)]";
              const pillCls = dot.isLegacy
                ? getAiBadgeToneClass("muted", "legacy")
                : dot.tone === "green"
                  ? "bg-[var(--accent-soft)] text-[var(--accent)]"
                  : getAiBadgeToneClass(dot.tone, "soft");
              return (
                <span
                  key={dot.id}
                  title={dot.label}
                  aria-label={dot.label}
                  className={`inline-flex items-center gap-0.5 rounded px-1 py-0.5 text-[9px] font-medium ${pillCls}`}
                >
                  <span className={`h-1.5 w-1.5 rounded-full ${dotColor}`} />
                  {dot.short}
                </span>
              );
            })}
          </span>
        )}
      </div>

      {/* Bottom row: unified latency dot + ms + throughput + gate status + 2 quick actions ("测" & "用它") */}
      <div className="flex items-center justify-between gap-2 pt-0.5">
        <div className="flex min-w-0 flex-wrap items-center gap-1.5 text-[11px]">
          {resolvedLat.latencyMs !== null ? (
            <span
              title={latTooltip}
              className="cc-mono cc-tabular inline-flex items-center gap-1 font-semibold"
              style={{ color: formatLatencyTone(resolvedLat.latencyMs) }}
            >
              <span
                className="h-1.5 w-1.5 shrink-0 rounded-full"
                style={{ backgroundColor: formatLatencyTone(resolvedLat.latencyMs) }}
                aria-hidden="true"
              />
              <span>{Math.round(resolvedLat.latencyMs)} ms</span>
              {jitterLabel && (
                <span className="text-[10px] font-normal text-[var(--muted)]">{jitterLabel}</span>
              )}
            </span>
          ) : resolvedLat.state === "failed" ? (
            <span
              title={latTooltip}
              className="inline-flex items-center gap-1 rounded-md bg-[var(--red-soft)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--red)]"
            >
              <span
                className="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--red)]"
                aria-hidden="true"
              />
              <span>暂不可达</span>
            </span>
          ) : (
            <span
              title={latTooltip}
              className="inline-flex items-center gap-1 rounded-md bg-[var(--bg-elevated)] px-1.5 py-0.5 text-[10px] text-[var(--muted)]"
            >
              <span
                className="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--muted)]/55"
                aria-hidden="true"
              />
              <span>待测</span>
            </span>
          )}
          {testedRelative && (
            <span
              title={latTooltip}
              className="whitespace-nowrap text-[10px] text-[var(--muted)]/85"
            >
              {testedRelative}
            </span>
          )}
          {hasValidUpMbps(snap) && (
            <span
              title="实测上传速率（单位 Mbps，8 Mbps ≈ 1 MB/s）"
              className="cc-mono cc-tabular text-[10px] text-[var(--coral)]"
            >
              ↑{snap!.up_mbps!.toFixed(1)} Mbps
            </span>
          )}
          {hasValidDownMbps(snap) && (
            <span
              title="实测下载速率（单位 Mbps，8 Mbps ≈ 1 MB/s）"
              className="cc-mono cc-tabular text-[10px] text-[var(--sky)]"
            >
              ↓
              {snap!.down_mbps! >= 100
                ? Math.round(snap!.down_mbps!)
                : snap!.down_mbps!.toFixed(1)}{" "}
              Mbps
            </span>
          )}
          {gateEval.hasMeasuredFailure && (
            <span
              title={`实测未达标：${gateEval.failedReasons.join("、")}`}
              className="rounded-md bg-[var(--amber-soft)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--amber)]"
            >
              实测未达标
            </span>
          )}
        </div>

        <div
          className="flex shrink-0 items-center gap-1"
          onClick={(ev) => ev.stopPropagation()}
          onKeyDown={(ev) => ev.stopPropagation()}
        >
          {isMember && canToggleFallback && onToggleFallback && (
            <button
              type="button"
              data-testid="group-card-fallback-toggle"
              data-fallback={isFallbackMember ? "true" : "false"}
              disabled={isTogglingFallback}
              onClick={() => onToggleFallback(node)}
              title={
                isFallbackMember
                  ? dict.groups.cardPromotePrimaryTip
                  : dict.groups.cardSetFallbackTip
              }
              className={`inline-flex items-center gap-0.5 whitespace-nowrap rounded-lg border px-1.5 py-1 text-[10.5px] transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${
                isFallbackMember
                  ? "border-[var(--amber)]/55 bg-[var(--amber-soft)] font-semibold text-[var(--amber)] hover:border-[var(--amber)]"
                  : "border-[var(--line)] bg-[var(--card)] font-medium text-[var(--muted)] hover:border-[var(--amber)]/55 hover:text-[var(--amber)]"
              }`}
            >
              {isTogglingFallback ? (
                <Loader2 className="h-2.5 w-2.5 animate-spin" />
              ) : null}
              <span>{dict.groups.cardFallbackBtn}</span>
            </button>
          )}

          <button
            type="button"
            disabled={isProbing || isProbeEngineBusy}
            onClick={() => onProbeSingleNode(node)}
            title={
              isProbing
                ? "正在快速测速中…"
                : benchmarkRunning
                  ? "国内提速对比测速正在后台进行，完成后可测速"
                  : isProbeEngineBusy
                    ? "测速任务进行中，请等待当前测速完成"
                    : "快速测一下这个节点的延迟与解锁"
            }
            className="inline-flex items-center gap-0.5 rounded-lg border border-[var(--line)] bg-[var(--card)] px-2 py-1 text-[11px] font-medium text-[var(--text-secondary)] transition-colors hover:border-[var(--accent)] hover:text-[var(--accent)] disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isProbing ? (
              <Loader2 className="h-3 w-3 animate-spin" />
            ) : (
              <Activity className="h-3 w-3" />
            )}
            <span>测</span>
          </button>

          <button
            type="button"
            disabled={isCardAlreadyActive || isSelecting}
            onClick={() => onUseNode(node)}
            title={
              isLiveActive
                ? "当前正在使用此节点"
                : isChainOnlyGroup && isActive
                  ? "本前置池当前已选定此节点"
                  : isIndependentGroup && isActive
                    ? "本独立分流组当前已选定此节点"
                    : isChainOnlyGroup
                      ? "原地切换为本前置池当前节点（不改变主路由）"
                      : isIndependentGroup
                        ? "原地切换为本独立分流组当前节点（不改变主路由）"
                        : isActive
                          ? "启用此组并立即切换为当前使用节点"
                          : isMember
                            ? "立即切换为当前使用节点"
                            : "加入本组并立即切换为当前使用节点"
            }
            className={`inline-flex items-center gap-0.5 rounded-lg px-2 py-1 text-[11px] font-semibold transition-colors ${
              isCardAlreadyActive
                ? "border border-[var(--green)]/40 bg-[var(--card)] text-[var(--green)] opacity-85"
                : "bg-[var(--accent)] text-[var(--accent-ink)] hover:opacity-90 disabled:opacity-50"
            }`}
          >
            {isSelecting ? (
              <Loader2 className="h-3 w-3 animate-spin" />
            ) : isCardAlreadyActive ? (
              <Check className="h-3 w-3" />
            ) : (
              <Play className="h-2.5 w-2.5 fill-current" />
            )}
            <span>
              {isLiveActive ? "在用" : isSecondaryGroupActive ? "已选" : "用它"}
            </span>
          </button>
        </div>
      </div>
    </div>
  );
});
