import {
  AlertTriangle,
  ArrowRightLeft,
  Check,
  CheckCircle2,
  Copy,
  Link2,
  Loader2,
  MoreVertical,
  Pencil,
  Play,
  Rocket,
  Trash2,
  XCircle,
} from "lucide-react";
import {
  type MouseEvent as ReactMouseEvent,
  memo,
  useCallback,
  useEffect,
  useRef,
  useState,
} from "react";
import { createPortal } from "react-dom";
import {
  LOCAL_CHAIN_CLONES_SUB_ID,
  type ChainDialerTarget,
  type NodeHealthHint,
  type PreAccelRelay,
  type ProbeSnapshot,
  type ProxyNode,
} from "../../api/tauri";
import { GroupMembershipPopover } from "../../components/GroupMembershipPopover";
import { type UiLanguage, formatI18nTemplate, type useUiDict } from "../../i18n";
import {
  formatGoogleRegionTooltip,
  formatIpPurityBadge,
  getAiBadgeToneClass,
  getGooglePurityState,
  getNodeAiBadgeDisplays,
} from "../../utils/aiUnlockDisplay";
import {
  type ResolvedNodeLatency,
  getLatencyTooltipKey,
  hasValidDownMbps,
  hasValidUpMbps,
  resolveNodeDisplayLatency,
} from "../../utils/latencyDisplay";
import { formatGroupDisplayName, getLatencyColor } from "../../utils/releaseUrl";
import { formatNodeDisplayName } from "../../utils/regions";
import { getLegacyRawDialerProxy } from "../../utils/nodePreAccelDisposition";
import { resolveNodePreAccelDisposition } from "../../utils/preaccelStatus";
import { summarizeProbeFailureCompact } from "../../utils/probeMetricsDisplay";
import { hasRealProbeData } from "../../utils/probeSnapshotMerge";
import { getNodeInstabilityBadgeInfo } from "../../utils/quickNodeSort";
import type { SubscriptionAvailability } from "../../utils/subscriptionAvailability";

export interface ProbeTimestampIdSets {
  latencyIds: ReadonlySet<string>;
  speedIds: ReadonlySet<string>;
}

const NON_LATENCY_BUILTIN_PROBE_IDS = new Set([
  "builtin_google_cn",
  "builtin_upload",
  "builtin_download",
  "builtin_keepalive_60s",
]);

function isNonLatencyProbeId(pid: string): boolean {
  return NON_LATENCY_BUILTIN_PROBE_IDS.has(pid) || pid.startsWith("builtin_unlock_");
}

function resolveProbeTimestamps(
  snap: ProbeSnapshot | undefined,
  idSets: ProbeTimestampIdSets
): {
  latencyAt: string | null;
  speedAt: string | null;
  fallbackAt: string | null;
} {
  if (!snap || !hasRealProbeData(snap)) {
    return { latencyAt: null, speedAt: null, fallbackAt: null };
  }
  const trimmedTestedAt = snap.tested_at?.trim() || null;
  const map = snap.per_probe_tested_at;
  const pickNewestIso = (candidates: Array<string | undefined | null>): string | null => {
    let bestIso: string | null = null;
    let bestTs = -Infinity;
    for (const raw of candidates) {
      if (!raw) continue;
      const ts = Date.parse(raw);
      if (Number.isFinite(ts) && ts > bestTs) {
        bestTs = ts;
        bestIso = raw;
      }
    }
    return bestIso;
  };
  if (map && Object.keys(map).length > 0) {
    const latencyCandidates: string[] = [];
    const speedCandidates: string[] = [];
    for (const [pid, ts] of Object.entries(map)) {
      if (!ts) continue;
      const isLat =
        idSets.latencyIds.has(pid) ||
        (!isNonLatencyProbeId(pid) &&
          Object.prototype.hasOwnProperty.call(snap.per_probe_ping_ms ?? {}, pid));
      const isSpeed =
        idSets.speedIds.has(pid) ||
        Object.prototype.hasOwnProperty.call(snap.per_probe_up_mbps ?? {}, pid) ||
        Object.prototype.hasOwnProperty.call(snap.per_probe_down_mbps ?? {}, pid);
      if (isLat) latencyCandidates.push(ts);
      if (isSpeed) speedCandidates.push(ts);
    }
    const latencyAt = pickNewestIso(latencyCandidates);
    const speedAt = pickNewestIso(speedCandidates);
    const hasOnlyNonLatencyProbes = Object.keys(map).every((pid) => isNonLatencyProbeId(pid));
    return {
      latencyAt,
      speedAt,
      fallbackAt:
        !latencyAt && !speedAt && !hasOnlyNonLatencyProbes ? trimmedTestedAt : null,
    };
  }
  return {
    latencyAt: null,
    speedAt: null,
    fallbackAt: trimmedTestedAt,
  };
}

function formatSpeedTestLatencyTooltip(
  resolved: ResolvedNodeLatency,
  dict: ReturnType<typeof useUiDict>,
  hint?: NodeHealthHint | null,
  cooldownRemainingSec = 0,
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
  const parts: string[] = [base];
  if (resolved.isProbation) parts.push(dict.latency.probationBadge);
  if (resolved.isDegraded) parts.push(dict.latency.degradedBadge);
  if (hint?.status === "cooldown") {
    parts.push(
      cooldownRemainingSec > 0
        ? formatI18nTemplate(dict.latency.cooldownRetryHint, {
            sec: cooldownRemainingSec,
          })
        : dict.latency.cooldownHint
    );
  }
  const hintReason = hint?.reason?.trim() || "";
  if (hintReason) {
    parts.push(`${dict.latency.reasonPrefix}${hintReason}`);
  }
  if (hint?.stage?.trim()) {
    parts.push(`${dict.latency.stagePrefix}${hint.stage.trim()}`);
  }
  const rawLatencyDetail = snap?.per_probe_detail?.builtin_latency?.trim() || "";
  if (rawLatencyDetail && rawLatencyDetail !== hintReason) {
    parts.push(`${dict.speedTest.probeDetailPrefix}${rawLatencyDetail}`);
  }
  return parts.join(" · ");
}

function formatRelativeProbeTime(iso?: string | null): { short: string; full: string } | null {
  if (!iso) return null;
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return null;
  const date = new Date(ts);
  const full = date.toLocaleString();
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 45) return { short: "刚刚测过", full };
  if (diffSec < 3600) return { short: `${Math.floor(diffSec / 60)}分钟前`, full };
  if (diffSec < 86400) return { short: `${Math.floor(diffSec / 3600)}小时前`, full };
  const days = Math.floor(diffSec / 86400);
  return { short: `${days}天前`, full };
}

export interface SpeedTestRowProps {
  node: ProxyNode;
  snap: ProbeSnapshot | undefined;
  healthHint: NodeHealthHint | undefined;
  sourceName: string;
  regionCode: string;
  regionLabel: string;
  chainLabel: string | null;
  chainBadgeTooltip?: string | null;
  chainBrokenBadge?: string | null;
  chainBrokenTooltip?: string | null;
  subAvailability?: SubscriptionAvailability;
  isChainDialerBroken?: boolean;
  sameServerCount: number;
  uiLang: UiLanguage;
  isSelected: boolean;
  isActiveNode: boolean;
  isSingleMode: boolean;
  isFlashing: boolean;
  isProbingThis: boolean;
  isSwitchingThis: boolean;
  isProbeActionDisabled: boolean;
  isBlockedByBenchmark: boolean;
  preaccelEnabled?: boolean;
  skip443Native?: boolean;
  hasEnabledRelay?: boolean;
  enabledRelays?: readonly PreAccelRelay[];
  isTogglingPreAccel?: boolean;
  probeTimestampIdSets: ProbeTimestampIdSets;
  dict: ReturnType<typeof useUiDict>;
  onRowMouseDown: (e: ReactMouseEvent<HTMLTableRowElement>, nodeId: string) => void;
  onRowMouseEnter: (e: ReactMouseEvent<HTMLTableRowElement>, nodeId: string) => void;
  onRowClick: (e: ReactMouseEvent<HTMLTableRowElement>, nodeId: string) => void;
  onCheckboxClick: (e: ReactMouseEvent<HTMLInputElement>, nodeId: string) => void;
  onSwitchToNode: (node: ProxyNode) => void;
  onProbeNode: (nodeId: string, tier: "full" | "latency") => void;
  onTogglePreAccelOverride?: (node: ProxyNode) => void;
  onOpenChainModal?: (node: ProxyNode) => void;
  onOpenCloneModal?: (node: ProxyNode) => void;
  onRequestRenameNode?: (node: ProxyNode) => void;
  onRequestDeleteNode?: (node: ProxyNode) => void;
}

function areChainDialersEqual(
  a: ChainDialerTarget | null | undefined,
  b: ChainDialerTarget | null | undefined
): boolean {
  if (a === b) return true;
  if (!a || !b) return false;
  if (a.kind !== b.kind) return false;
  return a.kind === "node" && b.kind === "node"
    ? a.node_id === b.node_id
    : a.kind === "group" && b.kind === "group" && a.group_id === b.group_id;
}

function areHealthHintsEqual(
  a: NodeHealthHint | undefined,
  b: NodeHealthHint | undefined
): boolean {
  if (a === b) return true;
  if (!a || !b) return false;
  return (
    a.latency_ms === b.latency_ms &&
    a.status === b.status &&
    a.cooldown_remaining_sec === b.cooldown_remaining_sec &&
    a.reason === b.reason &&
    a.stage === b.stage &&
    a.probed_at_ms === b.probed_at_ms
  );
}

function areStringArraysEqual(
  a: readonly string[] | undefined,
  b: readonly string[] | undefined
): boolean {
  if (a === b) return true;
  if (!a || !b) return (a?.length ?? 0) === (b?.length ?? 0);
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function areSpeedTestRowPropsEqual(
  prev: SpeedTestRowProps,
  next: SpeedTestRowProps
): boolean {
  return (
    prev.node === next.node &&
    areChainDialersEqual(prev.node.chain_dialer, next.node.chain_dialer) &&
    getLegacyRawDialerProxy(prev.node) === getLegacyRawDialerProxy(next.node) &&
    areStringArraysEqual(prev.node.affinity_relay_ids, next.node.affinity_relay_ids) &&
    prev.snap === next.snap &&
    prev.snap?.ip_risk_level === next.snap?.ip_risk_level &&
    prev.snap?.ip_clean === next.snap?.ip_clean &&
    prev.snap?.per_probe_detail?.builtin_latency ===
      next.snap?.per_probe_detail?.builtin_latency &&
    prev.snap?.recent_instability_count === next.snap?.recent_instability_count &&
    prev.snap?.recent_storm_count === next.snap?.recent_storm_count &&
    prev.snap?.recent_6h_storm_count === next.snap?.recent_6h_storm_count &&
    prev.snap?.last_instability_at === next.snap?.last_instability_at &&
    areHealthHintsEqual(prev.healthHint, next.healthHint) &&
    prev.sourceName === next.sourceName &&
    prev.regionCode === next.regionCode &&
    prev.regionLabel === next.regionLabel &&
    prev.chainLabel === next.chainLabel &&
    prev.chainBadgeTooltip === next.chainBadgeTooltip &&
    prev.chainBrokenBadge === next.chainBrokenBadge &&
    prev.chainBrokenTooltip === next.chainBrokenTooltip &&
    prev.subAvailability === next.subAvailability &&
    prev.isChainDialerBroken === next.isChainDialerBroken &&
    prev.sameServerCount === next.sameServerCount &&
    prev.uiLang === next.uiLang &&
    prev.isSelected === next.isSelected &&
    prev.isActiveNode === next.isActiveNode &&
    prev.isSingleMode === next.isSingleMode &&
    prev.isFlashing === next.isFlashing &&
    prev.isProbingThis === next.isProbingThis &&
    prev.isSwitchingThis === next.isSwitchingThis &&
    prev.isProbeActionDisabled === next.isProbeActionDisabled &&
    prev.isBlockedByBenchmark === next.isBlockedByBenchmark &&
    prev.preaccelEnabled === next.preaccelEnabled &&
    prev.skip443Native === next.skip443Native &&
    prev.hasEnabledRelay === next.hasEnabledRelay &&
    prev.enabledRelays === next.enabledRelays &&
    prev.isTogglingPreAccel === next.isTogglingPreAccel &&
    prev.probeTimestampIdSets === next.probeTimestampIdSets &&
    prev.dict === next.dict &&
    prev.onRowMouseDown === next.onRowMouseDown &&
    prev.onRowMouseEnter === next.onRowMouseEnter &&
    prev.onRowClick === next.onRowClick &&
    prev.onCheckboxClick === next.onCheckboxClick &&
    prev.onSwitchToNode === next.onSwitchToNode &&
    prev.onProbeNode === next.onProbeNode &&
    prev.onTogglePreAccelOverride === next.onTogglePreAccelOverride &&
    prev.onOpenChainModal === next.onOpenChainModal &&
    prev.onOpenCloneModal === next.onOpenCloneModal &&
    prev.onRequestRenameNode === next.onRequestRenameNode &&
    prev.onRequestDeleteNode === next.onRequestDeleteNode
  );
}

interface RowMoreMenuProps {
  node: ProxyNode;
  dict: ReturnType<typeof useUiDict>;
  onOpenChainModal?: (node: ProxyNode) => void;
  onOpenCloneModal?: (node: ProxyNode) => void;
  onRequestRenameNode?: (node: ProxyNode) => void;
  onRequestDeleteNode?: (node: ProxyNode) => void;
}

function RowMoreActionsMenu({
  node,
  dict,
  onOpenChainModal,
  onOpenCloneModal,
  onRequestRenameNode,
  onRequestDeleteNode,
}: RowMoreMenuProps) {
  const [open, setOpen] = useState(false);
  const [menuPos, setMenuPos] = useState<{ left: number; top?: number; bottom?: number } | null>(
    null
  );
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const menuRef = useRef<HTMLDivElement | null>(null);
  const isLocalClone = node.sub_id === LOCAL_CHAIN_CLONES_SUB_ID;

  const computeMenuPos = useCallback(() => {
    const el = triggerRef.current;
    if (!el || !el.isConnected || typeof window === "undefined") return null;
    const rect = el.getBoundingClientRect();
    const menuWidth = 176;
    const estimatedHeight = isLocalClone ? 156 : 86;
    const pad = 8;
    const topSafe = 44;
    let left = rect.right - menuWidth;
    if (left < pad) left = pad;
    if (left + menuWidth > window.innerWidth - pad) {
      left = Math.max(pad, window.innerWidth - pad - menuWidth);
    }
    const spaceBelow = window.innerHeight - rect.bottom - 6 - pad;
    const spaceAbove = rect.top - 6 - topSafe;
    if (spaceBelow < estimatedHeight && spaceAbove > spaceBelow) {
      return { left, bottom: Math.max(pad, window.innerHeight - rect.top + 6) };
    }
    return { left, top: Math.max(topSafe, rect.bottom + 6) };
  }, [isLocalClone]);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (ev: MouseEvent) => {
      const target = ev.target as Node | null;
      if (!target) return;
      if (triggerRef.current?.contains(target) || menuRef.current?.contains(target)) return;
      setOpen(false);
    };
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        ev.stopPropagation();
        setOpen(false);
      }
    };
    const onScrollOrResize = () => {
      setOpen(false);
    };
    document.addEventListener("mousedown", onPointerDown, true);
    document.addEventListener("keydown", onKeyDown, true);
    window.addEventListener("scroll", onScrollOrResize, true);
    window.addEventListener("resize", onScrollOrResize);
    return () => {
      document.removeEventListener("mousedown", onPointerDown, true);
      document.removeEventListener("keydown", onKeyDown, true);
      window.removeEventListener("scroll", onScrollOrResize, true);
      window.removeEventListener("resize", onScrollOrResize);
    };
  }, [open]);

  return (
    <>
      <button
        ref={triggerRef}
        type="button"
        data-testid="speedtest-row-more-btn"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={`${dict.speedTest.rowMoreMenuAria}：${formatNodeDisplayName(node.name)}`}
        title={dict.speedTest.rowMoreMenuAria}
        onMouseDown={(e) => e.stopPropagation()}
        onClick={(e) => {
          e.stopPropagation();
          if (open) {
            setOpen(false);
          } else {
            const pos = computeMenuPos();
            if (pos) {
              setMenuPos(pos);
              setOpen(true);
            }
          }
        }}
        className={`inline-flex shrink-0 cursor-pointer items-center justify-center rounded-lg border p-1 transition-colors ${
          open
            ? "border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]"
            : "border-[var(--line)] bg-[var(--bg-elevated)] text-[var(--muted)] hover:border-[var(--accent)] hover:text-[var(--accent)]"
        }`}
      >
        <MoreVertical className="h-3 w-3 shrink-0" aria-hidden="true" />
      </button>

      {open &&
        menuPos &&
        typeof document !== "undefined" &&
        createPortal(
          <div
            ref={menuRef}
            role="menu"
            data-testid="speedtest-row-more-menu"
            onMouseDown={(e) => e.stopPropagation()}
            onClick={(e) => e.stopPropagation()}
            className="fixed z-[9999] w-[176px] overflow-hidden rounded-xl border border-[var(--line-strong)] bg-[var(--surface)] p-1 text-xs text-[var(--text)]"
            style={{
              left: `${menuPos.left}px`,
              top: menuPos.top !== undefined ? `${menuPos.top}px` : undefined,
              bottom: menuPos.bottom !== undefined ? `${menuPos.bottom}px` : undefined,
              boxShadow: "var(--shadow-popover)",
            }}
          >
            <button
              type="button"
              role="menuitem"
              data-testid="row-menu-set-chain"
              onClick={(e) => {
                e.stopPropagation();
                setOpen(false);
                onOpenChainModal?.(node);
              }}
              className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left text-[11.5px] font-medium text-[var(--text)] transition-colors hover:bg-[var(--card-hover)]"
            >
              <Link2 className="h-3.5 w-3.5 shrink-0 text-[var(--sky)]" />
              <span className="truncate">{dict.speedTest.menuSetChain}</span>
            </button>

            <button
              type="button"
              role="menuitem"
              data-testid="row-menu-clone-chain"
              onClick={(e) => {
                e.stopPropagation();
                setOpen(false);
                onOpenCloneModal?.(node);
              }}
              className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left text-[11.5px] font-medium text-[var(--text)] transition-colors hover:bg-[var(--card-hover)]"
            >
              <Copy className="h-3.5 w-3.5 shrink-0 text-[var(--accent)]" />
              <span className="truncate">{dict.speedTest.menuCloneChain}</span>
            </button>

            {isLocalClone && (
              <>
                <div className="my-1 border-t border-[var(--line)]" />
                <button
                  type="button"
                  role="menuitem"
                  data-testid="row-menu-rename-clone"
                  onClick={(e) => {
                    e.stopPropagation();
                    setOpen(false);
                    onRequestRenameNode?.(node);
                  }}
                  className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left text-[11.5px] font-medium text-[var(--text)] transition-colors hover:bg-[var(--card-hover)]"
                >
                  <Pencil className="h-3.5 w-3.5 shrink-0 text-[var(--muted)]" />
                  <span className="truncate">{dict.speedTest.menuRenameClone}</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  data-testid="row-menu-delete-clone"
                  onClick={(e) => {
                    e.stopPropagation();
                    setOpen(false);
                    onRequestDeleteNode?.(node);
                  }}
                  className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left text-[11.5px] font-medium text-[var(--red)] transition-colors hover:bg-[var(--red-soft)]"
                >
                  <Trash2 className="h-3.5 w-3.5 shrink-0" />
                  <span className="truncate">{dict.speedTest.menuDeleteClone}</span>
                </button>
              </>
            )}
          </div>,
          document.body
        )}
    </>
  );
}

function SpeedTestRowInner({
  node,
  snap,
  healthHint,
  sourceName,
  regionCode,
  regionLabel,
  chainLabel,
  chainBadgeTooltip = null,
  chainBrokenBadge = null,
  chainBrokenTooltip = null,
  subAvailability = "healthy",
  isChainDialerBroken = false,
  sameServerCount,
  uiLang,
  isSelected,
  isActiveNode,
  isSingleMode,
  isFlashing,
  isProbingThis,
  isSwitchingThis,
  isProbeActionDisabled,
  isBlockedByBenchmark,
  preaccelEnabled = false,
  skip443Native = true,
  hasEnabledRelay = false,
  enabledRelays,
  isTogglingPreAccel = false,
  probeTimestampIdSets,
  dict,
  onRowMouseDown,
  onRowMouseEnter,
  onRowClick,
  onCheckboxClick,
  onSwitchToNode,
  onProbeNode,
  onTogglePreAccelOverride,
  onOpenChainModal,
  onOpenCloneModal,
  onRequestRenameNode,
  onRequestDeleteNode,
}: SpeedTestRowProps) {
  const resolvedLatency = resolveNodeDisplayLatency(snap, healthHint);
  const isCooldown =
    healthHint?.status === "cooldown" && resolvedLatency.state === "failed";
  const cooldownRemainingSec = isCooldown
    ? Math.max(0, Math.ceil(healthHint?.cooldown_remaining_sec ?? 0))
    : 0;
  const effectiveLatencyMs = resolvedLatency.latencyMs;
  const effectiveLatencyOk: boolean | undefined =
    resolvedLatency.state === "failed"
      ? false
      : resolvedLatency.ok
        ? true
        : undefined;
  const aiBadges = getNodeAiBadgeDisplays(snap);
  const googlePurity = getGooglePurityState(snap);
  const hasUnlockData = Boolean(
    snap &&
      (Object.keys(snap.unlocked_sites ?? {}).length > 0 ||
        snap.per_probe_ok?.builtin_unlock_windsurf !== undefined ||
        snap.ip_risk_level != null ||
        snap.google_clean !== null)
  );
  const regionMismatch =
    Boolean(snap?.google_risk_mismatch) ||
    Boolean(
      snap?.cf_loc &&
        snap?.yt_gl &&
        snap.yt_gl.toUpperCase() !== regionCode
    );
  const isSingleActiveNode = isSingleMode && isActiveNode;
  const preaccelDisp =
    preaccelEnabled && hasEnabledRelay
      ? resolveNodePreAccelDisposition(node, true, skip443Native, true, enabledRelays)
      : null;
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
  const ipPurityBadge = formatIpPurityBadge(snap);
  const showIpPurityBadge =
    ipPurityBadge !== null &&
    (ipPurityBadge.level === "proxy_risk" || ipPurityBadge.level === "datacenter");
  const showNonCooldownFailureReason = !isCooldown && resolvedLatency.state === "failed";
  const compactFailureReason = showNonCooldownFailureReason
    ? summarizeProbeFailureCompact(snap, null, healthHint, uiLang)
    : null;
  const latTooltip = formatSpeedTestLatencyTooltip(
    resolvedLatency,
    dict,
    healthHint,
    cooldownRemainingSec,
    snap
  );
  const legacyDialerName = getLegacyRawDialerProxy(node);
  const hasChainDialer = Boolean(node.chain_dialer || legacyDialerName);
  const isLegacyChain = !node.chain_dialer && Boolean(legacyDialerName);
  const displayNodeName = formatNodeDisplayName(node.name, {
    hideLeadingFlagCode: true,
    regionCode,
  });
  const accessibleNodeName = formatNodeDisplayName(node.name);
  const formattedChainLabel = chainLabel ? formatNodeDisplayName(chainLabel) : null;
  const formattedChainBadgeTooltip = chainBadgeTooltip
    ? formatNodeDisplayName(chainBadgeTooltip)
    : null;
  const formattedChainBrokenTooltip = chainBrokenTooltip
    ? formatNodeDisplayName(chainBrokenTooltip)
    : null;

  return (
    <tr
      onMouseDown={(e) => onRowMouseDown(e, node.id)}
      onMouseEnter={(e) => onRowMouseEnter(e, node.id)}
      onClick={(e) => onRowClick(e, node.id)}
      className={`cursor-pointer transition-colors duration-500 ${
        isFlashing
          ? "bg-[var(--green-soft)]"
          : isProbingThis
            ? "bg-[var(--amber-soft)]/45 hover:bg-[var(--amber-soft)]/60"
            : isSelected
              ? "bg-[var(--accent-soft)] hover:bg-[var(--accent-soft)]"
              : "bg-[var(--card)]/40 hover:bg-[var(--card-hover)]"
      }`}
    >
      {/* Checkbox with clear accent left indicator when selected */}
      <td
        className={`w-[30px] px-1 py-2 text-center ${
          isSelected
            ? "shadow-[inset_3px_0_0_var(--accent)]"
            : isFlashing
              ? "shadow-[inset_3px_0_0_var(--green)]"
              : isProbingThis
                ? "shadow-[inset_3px_0_0_var(--amber)]"
                : ""
        }`}
      >
        <input
          type="checkbox"
          checked={isSelected}
          onChange={() => {}}
          onClick={(e) => onCheckboxClick(e, node.id)}
          aria-label={`选择节点 ${accessibleNodeName}`}
          className="h-3.5 w-3.5 cursor-pointer accent-[var(--accent)]"
        />
      </td>

      {/* Node Name */}
      <td className="w-[172px] px-1.5 py-2">
        <div className="flex min-w-0 items-center gap-1">
          <span
            className="min-w-0 flex-1 truncate font-semibold text-[var(--text)]"
            title={node.name}
          >
            {displayNodeName}
          </span>
          {isActiveNode && (
            <span className="shrink-0 whitespace-nowrap rounded-full bg-[var(--green-soft)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--green)]">
              {isSingleMode ? "单节点" : "当前"}
            </span>
          )}
          {isProbingThis && (
            <span
              className="inline-flex shrink-0 items-center gap-0.5 whitespace-nowrap rounded-full bg-[var(--amber-soft)] px-1.5 py-0.5 text-[9.5px] font-semibold text-[var(--amber)]"
              title="正在后台测速此节点"
            >
              <Loader2 className="h-2.5 w-2.5 animate-spin" />
              测速中
            </span>
          )}
          {isFlashing && !isProbingThis && (
            <span className="cc-pulse-dot shrink-0 rounded-full bg-[var(--green)] px-1.5 py-0.5 text-[9px] font-semibold text-[var(--accent-ink)]">
              新
            </span>
          )}
        </div>
        <div className="mt-0.5 flex flex-wrap items-center gap-x-1 gap-y-0.5 text-[10.5px] text-[var(--muted)]">
          <span className="truncate">{regionLabel}</span>
          <span>·</span>
          <span className="cc-tabular shrink-0">
            {node.multiplier % 1 === 0
              ? `${node.multiplier}x`
              : `${node.multiplier.toFixed(1)}x`}
          </span>
          {preaccelDisp && preaccelDisp.shortTag && (
            preaccelDisp.overrideToggleable && onTogglePreAccelOverride ? (
              <button
                type="button"
                data-testid="speedtest-row-preaccel-toggle"
                data-preaccel-kind={preaccelDisp.kind}
                disabled={isTogglingPreAccel}
                onMouseDown={(e) => e.stopPropagation()}
                onClick={(e) => {
                  e.stopPropagation();
                  onTogglePreAccelOverride(node);
                }}
                title={preaccelDisp.detailText}
                className={`max-w-[96px] shrink-0 truncate whitespace-nowrap rounded-full px-1.5 py-0.2 text-[9.5px] font-medium transition-opacity hover:opacity-80 disabled:opacity-50 ${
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
                data-testid="speedtest-row-preaccel-tag"
                data-preaccel-kind={preaccelDisp.kind}
                title={preaccelDisp.detailText}
                className={`max-w-[96px] shrink-0 truncate whitespace-nowrap rounded-full px-1.5 py-0.2 text-[9.5px] font-medium ${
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
          {hasChainDialer && (isChainDialerBroken || chainLabel) && (
            <button
              type="button"
              data-testid="speedtest-row-chain-badge"
              data-chain-broken={isChainDialerBroken ? "true" : "false"}
              data-chain-legacy={isLegacyChain ? "true" : "false"}
              onMouseDown={(e) => e.stopPropagation()}
              onClick={(e) => {
                e.stopPropagation();
                onOpenChainModal?.(node);
              }}
              title={
                isChainDialerBroken
                  ? (formattedChainBrokenTooltip || dict.speedTest.chainBrokenTooltip)
                  : (formattedChainBadgeTooltip ||
                    formatI18nTemplate(dict.speedTest.chainBadgeTooltip, {
                      target: formattedChainLabel ?? "",
                    }))
              }
              className={
                isChainDialerBroken
                  ? "max-w-[132px] shrink-0 truncate whitespace-nowrap rounded-full border border-[var(--red)]/45 bg-[var(--red-soft)] px-1.5 py-0.2 text-[9.5px] font-semibold text-[var(--red)] transition-opacity hover:opacity-85"
                  : "max-w-[116px] shrink-0 truncate whitespace-nowrap rounded-full border border-[var(--sky)]/35 bg-[var(--sky-soft)] px-1.5 py-0.2 text-[9.5px] font-medium text-[var(--sky)] transition-opacity hover:opacity-80"
              }
            >
              {isChainDialerBroken
                ? (chainBrokenBadge || dict.speedTest.chainBrokenBadge)
                : formatI18nTemplate(dict.speedTest.chainBadgePrefix, {
                    target: formattedChainLabel ?? "",
                  })}
            </button>
          )}
          {(subAvailability === "exhausted" || subAvailability === "expired") && (
            <span
              data-testid="speedtest-row-sub-unavailable-badge"
              data-sub-availability={subAvailability}
              title={
                subAvailability === "expired"
                  ? dict.nodes.subExpiredHint
                  : dict.nodes.subExhaustedHint
              }
              className={`shrink-0 whitespace-nowrap rounded-full px-1.5 py-0.2 text-[9.5px] font-medium ${
                subAvailability === "expired"
                  ? "bg-[var(--red-soft)] text-[var(--red)]"
                  : "bg-[var(--amber-soft)] text-[var(--amber)]"
              }`}
            >
              {subAvailability === "expired"
                ? dict.speedTest.subExpiredShortBadge
                : dict.speedTest.subExhaustedShortBadge}
            </span>
          )}
          {sameServerCount >= 2 && (
            <span
              data-testid="speedtest-row-same-server-badge"
              title={formatI18nTemplate(dict.speedTest.sameServerTooltip, {
                count: sameServerCount,
                host: node.server,
              })}
              className="shrink-0 whitespace-nowrap rounded-full border border-[var(--line)] bg-[var(--bg-elevated)] px-1.5 py-0.2 text-[9.5px] font-medium text-[var(--muted)]"
            >
              {formatI18nTemplate(dict.speedTest.sameServerBadge, {
                count: sameServerCount,
              })}
            </span>
          )}
          {showIpPurityBadge && ipPurityBadge && (
            <span
              data-testid="speedtest-row-ip-purity-badge"
              data-ip-risk-level={ipPurityBadge.level}
              title={ipPurityBadge.tooltip}
              className={`shrink-0 whitespace-nowrap rounded-full px-1.5 py-0.2 text-[9.5px] font-medium ${
                ipPurityBadge.level === "proxy_risk"
                  ? "bg-[var(--red-soft)] text-[var(--red)]"
                  : "bg-[var(--amber-soft)] text-[var(--amber)]"
              }`}
            >
              {ipPurityBadge.shortLabel}
            </span>
          )}
          {instabilityBadge && (
            <span
              data-testid="speedtest-row-instability-badge"
              title={instabilityTooltip}
              className="shrink-0 whitespace-nowrap rounded-full bg-[var(--amber-soft)] px-1.5 py-0.2 text-[9.5px] font-medium text-[var(--amber)]"
            >
              {formatI18nTemplate(
                instabilityBadge.kind === "storm"
                  ? dict.home.instabilityStormShortBadge
                  : dict.home.instabilityShortBadge,
                { count: instabilityBadge.count }
              )}
            </span>
          )}
          {(() => {
            const { latencyAt, speedAt, fallbackAt } =
              resolveProbeTimestamps(snap, probeTimestampIdSets);
            const latRel = formatRelativeProbeTime(latencyAt);
            const speedRel = formatRelativeProbeTime(speedAt);
            if (latRel || speedRel) {
              const tooltipLines: string[] = [];
              if (latRel) {
                tooltipLines.push(
                  `${dict.latency.testedAtLatency}: ${latRel.full}`
                );
              }
              if (speedRel) {
                tooltipLines.push(
                  `${dict.latency.testedAtSpeed}: ${speedRel.full}`
                );
              }
              const fullTitle = tooltipLines.join("\n");
              return (
                <>
                  {latRel && (
                    <>
                      <span>·</span>
                      <span
                        className="shrink-0 text-[10px] text-[var(--muted)]/90"
                        title={fullTitle}
                      >
                        {dict.latency.testedAtLatency} {latRel.short}
                      </span>
                    </>
                  )}
                  {speedRel && (
                    <>
                      <span>·</span>
                      <span
                        className="shrink-0 text-[10px] text-[var(--muted)]/90"
                        title={fullTitle}
                      >
                        {dict.latency.testedAtSpeed} {speedRel.short}
                      </span>
                    </>
                  )}
                </>
              );
            }
            const rel = formatRelativeProbeTime(fallbackAt);
            if (!rel) return null;
            return (
              <>
                <span>·</span>
                <span
                  className="shrink-0 text-[10px] text-[var(--muted)]/90"
                  title={`上次测速时间：${rel.full}`}
                >
                  {rel.short}
                </span>
              </>
            );
          })()}
        </div>
      </td>

      {/* Source */}
      <td className="w-[68px] px-1 py-2">
        <span
          className="block truncate text-[11px] font-medium text-[var(--text-secondary)]"
          title={`来源分组：${sourceName}（协议：${node.protocol.toUpperCase()}）`}
        >
          {sourceName}
        </span>
      </td>

      {/* Latency */}
      <td className="w-[80px] px-1 py-2 cc-mono cc-tabular text-[11px]">
        {resolvedLatency.state !== "untested" || hasRealProbeData(snap) || isCooldown ? (
          <div>
            <span
              className="inline-flex items-center gap-1 whitespace-nowrap font-semibold"
              style={{
                color: getLatencyColor(effectiveLatencyMs, effectiveLatencyOk),
              }}
              title={latTooltip}
            >
              <span
                className="h-1.5 w-1.5 shrink-0 rounded-full"
                style={{
                  backgroundColor: getLatencyColor(
                    effectiveLatencyMs,
                    effectiveLatencyOk
                  ),
                }}
                aria-hidden="true"
              />
              <span>
                {effectiveLatencyMs !== null
                  ? `${Math.round(effectiveLatencyMs)} ms`
                  : resolvedLatency.state === "failed"
                    ? dict.latency.timeoutShort
                    : "--"}
              </span>
            </span>
            {isCooldown && (
              <div
                className="mt-0.5 whitespace-nowrap text-[9.5px] font-medium text-[var(--amber)]"
                title={latTooltip}
              >
                {cooldownRemainingSec > 0
                  ? formatI18nTemplate(dict.latency.cooldownSec, {
                      sec: cooldownRemainingSec,
                    })
                  : dict.latency.cooldownActive}
              </div>
            )}
            {!isCooldown && compactFailureReason && (
              <div
                data-testid="speedtest-row-failure-reason"
                className="mt-0.5 truncate text-[9.5px] font-medium leading-tight text-[var(--red)]/85"
                title={latTooltip}
              >
                {compactFailureReason}
              </div>
            )}
            {snap?.keepalive_60s_ok !== null &&
              snap?.keepalive_60s_ok !== undefined && (
                <div
                  className={`mt-0.5 whitespace-nowrap text-[10px] font-medium ${
                    snap.keepalive_60s_ok
                      ? resolvedLatency.state === "failed"
                        ? "text-[var(--muted)]"
                        : "text-[var(--green)]"
                      : "text-[var(--red)]"
                  }`}
                  title={
                    snap.keepalive_60s_ok && resolvedLatency.state === "failed"
                      ? dict.speedTest.keepaliveHistoricalTooltip
                      : undefined
                  }
                >
                  {snap.keepalive_60s_ok
                    ? resolvedLatency.state === "failed"
                      ? dict.speedTest.keepaliveHistoricalOk
                      : dict.speedTest.keepaliveOk
                    : dict.speedTest.keepaliveFailed}
                </div>
              )}
          </div>
        ) : (
          <span
            className="inline-flex items-center gap-1.5 text-[var(--muted)]"
            title={latTooltip}
          >
            <span
              className="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--muted)]/55"
              aria-hidden="true"
            />
            <span>--</span>
          </span>
        )}
      </td>

      {/* Upload Speed */}
      <td
        className="w-[64px] whitespace-nowrap px-1 py-2 cc-mono cc-tabular text-[10.5px]"
        title="单位 Mbps（8 Mbps ≈ 1 MB/s）"
      >
        {hasValidUpMbps(snap) ? (
          <span className="font-semibold text-[var(--coral)]">
            {snap!.up_mbps!.toFixed(1)}
            <span className="ml-0.5 text-[9px] font-normal text-[var(--muted)]">
              Mbps
            </span>
          </span>
        ) : (
          <span className="text-[var(--muted)]">--</span>
        )}
      </td>

      {/* Download Speed */}
      <td
        className="w-[64px] whitespace-nowrap px-1 py-2 cc-mono cc-tabular text-[10.5px]"
        title="单位 Mbps（8 Mbps ≈ 1 MB/s）"
      >
        {hasValidDownMbps(snap) ? (
          <span className="font-semibold text-[var(--sky)]">
            {snap!.down_mbps! >= 100
              ? Math.round(snap!.down_mbps!)
              : snap!.down_mbps!.toFixed(1)}
            <span className="ml-0.5 text-[9px] font-normal text-[var(--muted)]">
              Mbps
            </span>
          </span>
        ) : (
          <span className="text-[var(--muted)]">--</span>
        )}
      </td>

      {/* Google Region Status */}
      <td
        className="w-[62px] whitespace-nowrap px-1 py-2"
        title={formatGoogleRegionTooltip(snap, regionCode)}
      >
        <div className="flex flex-col items-start gap-1">
          {googlePurity.state === "flaky" ? (
            <span className="inline-flex items-center gap-0.5 whitespace-nowrap rounded-full bg-[var(--amber-soft)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--amber)]">
              <AlertTriangle className="h-3 w-3 shrink-0" />
              {formatI18nTemplate(dict.home.googleFlakyShortBadge, {
                count: googlePurity.recentDirtyCount,
              })}
            </span>
          ) : googlePurity.state === "clean" ? (
            <span className="inline-flex items-center gap-0.5 whitespace-nowrap rounded-full bg-[var(--green-soft)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--green)]">
              <CheckCircle2 className="h-3 w-3 shrink-0" />
              正常
            </span>
          ) : googlePurity.state === "stale_clean" ? (
            <span
              data-testid="speedtest-google-stale-badge"
              className="inline-flex items-center gap-0.5 whitespace-nowrap rounded-full border border-dashed border-[var(--line-strong)] bg-[var(--bg-elevated)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--muted)]"
            >
              旧·正常
            </span>
          ) : googlePurity.state === "cn" ? (
            <span className="inline-flex items-center gap-0.5 whitespace-nowrap rounded-full bg-[var(--red-soft)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--red)]">
              <XCircle className="h-3 w-3 shrink-0" />
              送中
            </span>
          ) : (
            <span className="text-[11px] text-[var(--muted)]">待测</span>
          )}

          {regionMismatch && (
            <span
              className="inline-flex items-center gap-0.5 whitespace-nowrap rounded-full bg-[var(--amber-soft)] px-1 py-0.5 text-[9px] text-[var(--amber)]"
              title={formatGoogleRegionTooltip(snap, regionCode)}
            >
              <AlertTriangle className="h-2.5 w-2.5 shrink-0" />
              地区偏差
            </span>
          )}
        </div>
      </td>

      {/* AI Unlocks (2x2 compact micro-grid with 4-state real software status & per_probe_detail hover) */}
      <td className="w-[126px] px-1 py-2">
        {hasUnlockData ? (
          <div className="grid w-full grid-cols-2 gap-0.5">
            {aiBadges.map((badge) => {
              const isLegacy =
                badge.windsurfState === "legacy_retest" || badge.state === "stale";
              const isDimmed =
                !isLegacy &&
                badge.tone === "muted" &&
                !badge.unlocked;
              const toneCls = isLegacy
                ? getAiBadgeToneClass("muted", "legacy")
                : getAiBadgeToneClass(badge.tone, "soft");
              return (
                <span
                  key={badge.id}
                  data-ai-state={badge.state}
                  title={badge.tooltip}
                  className={`truncate whitespace-nowrap rounded-md px-0.5 py-0.5 text-center text-[9.5px] font-medium leading-tight ${toneCls} ${
                    isDimmed ? "opacity-55" : ""
                  }`}
                >
                  {badge.label}
                </span>
              );
            })}
          </div>
        ) : (
          <span className="text-[11px] text-[var(--muted)]">--</span>
        )}
      </td>

      {/* Row Actions: Primary Single-Node Use + Compact Full Probe + Lightweight Latency / +Group / More */}
      <td className="w-[198px] whitespace-nowrap px-1 py-2 text-right">
        <div className="inline-flex flex-nowrap items-center justify-end gap-0.5">
          <button
            type="button"
            disabled={isSingleActiveNode || isSwitchingThis}
            onClick={(e) => {
              e.stopPropagation();
              onSwitchToNode(node);
            }}
            title={
              isSingleActiveNode
                ? "当前正以单节点模式使用此节点"
                : "直接单节点使用此节点（不会修改多选组成员）"
            }
            aria-label={
              isSingleActiveNode
                ? `单节点在用中：${accessibleNodeName}`
                : `用它（单节点）：${accessibleNodeName}`
            }
            className={`inline-flex shrink-0 items-center gap-0.5 whitespace-nowrap border px-1 py-0.5 text-[10px] font-semibold transition-colors ${
              isSingleActiveNode
                ? "rounded-full border-[var(--green)]/55 bg-[var(--green-soft)] text-[var(--green)]"
                : "rounded-lg border-[var(--accent)]/60 bg-[var(--accent-soft)] text-[var(--accent)] hover:bg-[var(--accent)] hover:text-[var(--accent-ink)] disabled:cursor-not-allowed disabled:opacity-65"
            }`}
          >
            {isSingleActiveNode ? (
              <Check className="h-2.5 w-2.5 shrink-0" />
            ) : (
              <ArrowRightLeft className="h-2.5 w-2.5 shrink-0" />
            )}
            <span>
              {isSingleActiveNode
                ? "在用中"
                : isSwitchingThis
                  ? "切换"
                  : "用它"}
            </span>
          </button>

          <button
            type="button"
            disabled={isProbeActionDisabled}
            onClick={(e) => {
              e.stopPropagation();
              onProbeNode(node.id, "full");
            }}
            title={
              isBlockedByBenchmark
                ? "国内提速对比测速正在后台进行，完成后可测速"
                : "单测此节点的延迟、谷歌送中/AI 解锁与真实上下行速度，保留其它旧结果"
            }
            aria-label={`测全套：${accessibleNodeName}`}
            className="inline-flex shrink-0 items-center gap-0.5 whitespace-nowrap rounded-lg border border-[var(--sky)]/45 bg-[var(--sky-soft)] px-1 py-0.5 text-[10px] font-medium text-[var(--sky)] transition-opacity hover:opacity-85 disabled:cursor-not-allowed disabled:opacity-55"
          >
            {isProbingThis ? (
              <Loader2 className="h-2.5 w-2.5 shrink-0 animate-spin" />
            ) : (
              <Rocket className="h-2.5 w-2.5 shrink-0" />
            )}
            <span>{isProbingThis ? dict.speedTest.rowActionProbingShort : dict.speedTest.rowActionFullShort}</span>
          </button>

          <button
            type="button"
            disabled={isProbeActionDisabled}
            onClick={(e) => {
              e.stopPropagation();
              onProbeNode(node.id, "latency");
            }}
            title={
              isBlockedByBenchmark
                ? "国内提速对比测速正在后台进行，完成后可测速"
                : "只快速复测此节点延迟，不洗掉之前测好的上下行和解锁结果"
            }
            aria-label={`测延迟：${accessibleNodeName}`}
            className="inline-flex shrink-0 items-center gap-0.5 whitespace-nowrap rounded-lg border border-[var(--line)] bg-[var(--bg-elevated)] px-1 py-0.5 text-[10px] font-medium text-[var(--text-secondary)] transition-colors hover:border-[var(--accent)] hover:text-[var(--accent)] disabled:cursor-not-allowed disabled:text-[var(--muted)] disabled:opacity-65"
          >
            <Play className="h-2.5 w-2.5 shrink-0" />
            <span>{dict.speedTest.rowActionLatencyShort}</span>
          </button>

          <GroupMembershipPopover
            node={node}
            variant="icon"
            formatGroupName={formatGroupDisplayName}
            className="!pr-0.5 !pt-0.5"
          />

          <RowMoreActionsMenu
            node={node}
            dict={dict}
            onOpenChainModal={onOpenChainModal}
            onOpenCloneModal={onOpenCloneModal}
            onRequestRenameNode={onRequestRenameNode}
            onRequestDeleteNode={onRequestDeleteNode}
          />
        </div>
      </td>
    </tr>
  );
}

export const SpeedTestRow = memo(SpeedTestRowInner, areSpeedTestRowPropsEqual);
