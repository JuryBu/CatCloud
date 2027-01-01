import type {
  DynamicFilterSpec,
  FallbackPolicy,
  MultiGroup,
  MultiGroupMode,
  TriggerRule,
} from "../../api/types";
import type { TranslationDict } from "../../i18n/locales/zh-CN";
import type { DeepStringDict } from "../../i18n/types";

export interface ModeMeta {
  id: MultiGroupMode;
  title: string;
  shortLabel: string;
  desc: string;
}

export const GROUP_MODES: readonly ModeMeta[] = [
  {
    id: "sticky_best",
    title: "平时稳选最好（推荐 · 防跳 IP）",
    shortLabel: "稳选最好",
    desc: "一直稳用综合表现最好的一条线，不乱跳地区，减少网站风控。",
  },
  {
    id: "manual",
    title: "仅手动固定（不自动切换）",
    shortLabel: "仅手动固定",
    desc: "完全由你手动点选节点；智能看门狗、保号与后台体检均不会自动切换本组出口。",
  },
  {
    id: "load_balance_consistent_hash",
    title: "同网站固定、多路分摊",
    shortLabel: "同站分摊",
    desc: "同一个网站走固定线路，不同网站自动分摊到组内多条线路。",
  },
  {
    id: "load_balance_round_robin",
    title: "多线路轮流分摊（下载提速）",
    shortLabel: "轮流分摊",
    desc: "多个连接轮流走不同线路，适合并发下载和大流量拉取。",
  },
  {
    id: "conditional_pool",
    title: "按条件自动吸纳节点",
    shortLabel: "自动吸纳",
    desc: "订阅更新后，按倍率或谷歌地区条件自动把达标新节点收进本组。",
  },
];

type GroupModeDict = Pick<
  DeepStringDict<TranslationDict>["groups"],
  | "modeStickyBestTitle"
  | "modeStickyBestShort"
  | "modeStickyBestDesc"
  | "modeManualTitle"
  | "modeManualShort"
  | "modeManualDesc"
  | "modeLbHashTitle"
  | "modeLbHashShort"
  | "modeLbHashDesc"
  | "modeLbRoundRobinTitle"
  | "modeLbRoundRobinShort"
  | "modeLbRoundRobinDesc"
  | "modeConditionalPoolTitle"
  | "modeConditionalPoolShort"
  | "modeConditionalPoolDesc"
>;

export function getGroupModeOptions(dict?: { groups: GroupModeDict }): readonly ModeMeta[] {
  if (!dict) return GROUP_MODES;
  const g = dict.groups;
  return [
    {
      id: "sticky_best",
      title: g.modeStickyBestTitle,
      shortLabel: g.modeStickyBestShort,
      desc: g.modeStickyBestDesc,
    },
    {
      id: "manual",
      title: g.modeManualTitle,
      shortLabel: g.modeManualShort,
      desc: g.modeManualDesc,
    },
    {
      id: "load_balance_consistent_hash",
      title: g.modeLbHashTitle,
      shortLabel: g.modeLbHashShort,
      desc: g.modeLbHashDesc,
    },
    {
      id: "load_balance_round_robin",
      title: g.modeLbRoundRobinTitle,
      shortLabel: g.modeLbRoundRobinShort,
      desc: g.modeLbRoundRobinDesc,
    },
    {
      id: "conditional_pool",
      title: g.modeConditionalPoolTitle,
      shortLabel: g.modeConditionalPoolShort,
      desc: g.modeConditionalPoolDesc,
    },
  ];
}

export function getGroupModeMeta(
  mode: MultiGroupMode | string | null | undefined,
  dict?: { groups: GroupModeDict }
): ModeMeta {
  const options = getGroupModeOptions(dict);
  const normalized = typeof mode === "string" ? mode.trim().toLowerCase() : "";
  return options.find((m) => m.id === normalized) ?? options[0];
}

export interface FallbackMeta {
  id: FallbackPolicy;
  title: string;
  desc: string;
  tone: "amber" | "accent" | "red";
}

export const FALLBACK_POLICIES: readonly FallbackMeta[] = [
  {
    id: "degrade_best_warn",
    title: "先挑最好的顶着，提醒我（推荐）",
    desc: "即使暂时都不达标也不断网，挑相对最好的一条继续用并提醒你。",
    tone: "amber",
  },
  {
    id: "cross_pool_escalate",
    title: "临时借用备用组",
    desc: "主组撑不住时先借用下面选好的备用组，主组恢复后自动切回。",
    tone: "accent",
  },
  {
    id: "strict_circuit_break",
    title: "暂停连接，防止走错线路",
    desc: "严格防风控模式：没有符合要求的节点时宁可断开也不乱走出口。",
    tone: "red",
  },
];

export interface TriggerMeta {
  consecutiveFailures: number;
  bypassCooldownOnDisconnect: boolean;
}

function normalizeConsecutiveFailures(raw: unknown): number {
  if (typeof raw !== "number" || !Number.isFinite(raw)) return 2;
  return Math.max(1, Math.round(raw));
}

export function formatDynamicFilter(filter: MultiGroup["dynamic_filter"]): string {
  if (filter == null) return "";
  if (typeof filter === "string") return filter;
  if (typeof filter !== "object") return "";

  const spec = filter as DynamicFilterSpec;
  if (typeof spec.expr === "string" && spec.expr.trim().length > 0) {
    return spec.expr;
  }

  const parts: string[] = [];
  if (typeof spec.max_multiplier === "number" && Number.isFinite(spec.max_multiplier)) {
    parts.push(`multiplier <= ${spec.max_multiplier}`);
  }
  if (spec.require_google_clean) {
    parts.push("google_clean == 1");
  }
  if (spec.require_443_native === true) {
    parts.push("is_443_native == 1");
  } else if (spec.require_443_native === false) {
    parts.push("is_443_native == 0");
  }
  if (Array.isArray(spec.region_codes) && spec.region_codes.length > 0) {
    parts.push(`region: ${spec.region_codes.join("/")}`);
  }
  if (Array.isArray(spec.protocols) && spec.protocols.length > 0) {
    parts.push(`protocol: ${spec.protocols.join("/")}`);
  }
  if (Array.isArray(spec.sub_ids) && spec.sub_ids.length > 0) {
    parts.push(`sub: ${spec.sub_ids.join(",")}`);
  }
  return parts.join(" && ");
}

export function buildDynamicFilterUpdate(
  rawText: string,
  prev: MultiGroup["dynamic_filter"]
): DynamicFilterSpec | null {
  const trimmed = rawText.trim();
  const baseObj: DynamicFilterSpec =
    prev && typeof prev === "object" ? { ...(prev as DynamicFilterSpec) } : {};
  if (!trimmed) {
    const hasOther =
      (baseObj.sub_ids && baseObj.sub_ids.length > 0) ||
      (baseObj.region_codes && baseObj.region_codes.length > 0) ||
      (baseObj.protocols && baseObj.protocols.length > 0) ||
      baseObj.max_multiplier != null ||
      Boolean(baseObj.require_google_clean) ||
      baseObj.require_443_native != null;
    if (!hasOther) return null;
    return { ...baseObj, expr: null };
  }
  return {
    sub_ids: baseObj.sub_ids ?? [],
    region_codes: baseObj.region_codes ?? [],
    max_multiplier: baseObj.max_multiplier ?? null,
    protocols: baseObj.protocols ?? [],
    require_google_clean: baseObj.require_google_clean ?? false,
    require_443_native: baseObj.require_443_native ?? null,
    expr: rawText,
  };
}

export function getPrimaryTriggerExpr(group: MultiGroup): string {
  if (Array.isArray(group.trigger_rules) && group.trigger_rules.length > 0) {
    return group.trigger_rules[0].expr ?? "";
  }
  return group.trigger_expr ?? "";
}

export function getPrimaryTriggerMeta(group: MultiGroup): TriggerMeta {
  if (Array.isArray(group.trigger_rules) && group.trigger_rules.length > 0) {
    const first = group.trigger_rules[0];
    return {
      consecutiveFailures: normalizeConsecutiveFailures(first.consecutive_failures),
      bypassCooldownOnDisconnect: first.bypass_cooldown_on_disconnect ?? true,
    };
  }
  return {
    consecutiveFailures: 2,
    bypassCooldownOnDisconnect: true,
  };
}

export function applyPrimaryTriggerMeta(group: MultiGroup, nextMeta: TriggerMeta): MultiGroup {
  const expr = getPrimaryTriggerExpr(group);
  const rest = Array.isArray(group.trigger_rules) ? group.trigger_rules.slice(1) : [];
  const consecutive = normalizeConsecutiveFailures(nextMeta.consecutiveFailures);
  const bypass = Boolean(nextMeta.bypassCooldownOnDisconnect);
  return {
    ...group,
    trigger_rules: [
      {
        expr,
        consecutive_failures: consecutive,
        bypass_cooldown_on_disconnect: bypass,
      },
      ...rest,
    ],
  };
}

export function applyPrimaryTriggerExpr(
  group: MultiGroup,
  nextExpr: string,
  meta: TriggerMeta
): MultiGroup {
  const rest = Array.isArray(group.trigger_rules) ? group.trigger_rules.slice(1) : [];
  const trimmed = nextExpr.trim();
  const consecutive = normalizeConsecutiveFailures(meta.consecutiveFailures);
  const bypass = Boolean(meta.bypassCooldownOnDisconnect);
  const needsPrimaryRule =
    trimmed.length > 0 || !bypass || consecutive !== 2 || rest.length > 0;
  return {
    ...group,
    trigger_expr: trimmed ? nextExpr : null,
    trigger_rules: needsPrimaryRule
      ? [
          {
            expr: trimmed ? nextExpr : "",
            consecutive_failures: consecutive,
            bypass_cooldown_on_disconnect: bypass,
          },
          ...rest,
        ]
      : [],
  };
}

export function parseUploadTriggerInfo(expr: string): {
  enabled: boolean;
  threshold: number;
  prefix: string;
  isSimple: boolean;
} {
  const trimmed = expr.trim();
  if (!trimmed) {
    return { enabled: false, threshold: 2.0, prefix: "up_mbps", isSimple: true };
  }
  const simpleMatch = /^(up_mbps|probe_up\(\s*["'][^"']+["']\s*\))\s*<\s*(\d+(?:\.\d+)?)$/.exec(
    trimmed
  );
  if (simpleMatch) {
    return {
      enabled: true,
      threshold: Number(simpleMatch[2]) || 2.0,
      prefix: simpleMatch[1],
      isSimple: true,
    };
  }
  const partialMatch = /(up_mbps|probe_up\(\s*["'][^"']+["']\s*\))\s*<\s*(\d+(?:\.\d+)?)/.exec(
    trimmed
  );
  if (partialMatch) {
    return {
      enabled: true,
      threshold: Number(partialMatch[2]) || 2.0,
      prefix: partialMatch[1],
      isSimple: false,
    };
  }
  return { enabled: false, threshold: 2.0, prefix: "up_mbps", isSimple: false };
}

export function toggleUploadTriggerExpr(currentExpr: string): {
  changed: boolean;
  nextExpr: string;
  blockedByCompound: boolean;
} {
  const info = parseUploadTriggerInfo(currentExpr);
  if (!info.isSimple) {
    return {
      changed: false,
      nextExpr: currentExpr,
      blockedByCompound: true,
    };
  }
  if (info.enabled) {
    return {
      changed: true,
      nextExpr: "",
      blockedByCompound: false,
    };
  }
  const val = Number.isFinite(info.threshold) ? info.threshold : 2.0;
  return {
    changed: true,
    nextExpr: `${info.prefix} < ${val}`,
    blockedByCompound: false,
  };
}

export function isDynamicGroupMemberPool(
  group: Pick<MultiGroup, "mode" | "dynamic_filter"> | null | undefined
): boolean {
  if (!group || group.mode === "manual") {
    return false;
  }
  return group.mode === "conditional_pool" || Boolean(group.dynamic_filter);
}

export function normalizeGroupForBackend(group: MultiGroup, meta: TriggerMeta): MultiGroup {
  const expr = getPrimaryTriggerExpr(group).trim();
  const rest = Array.isArray(group.trigger_rules) ? group.trigger_rules.slice(1) : [];
  const consecutive = normalizeConsecutiveFailures(meta.consecutiveFailures);
  const bypass = Boolean(meta.bypassCooldownOnDisconnect);
  const needsPrimaryRule =
    expr.length > 0 || !bypass || consecutive !== 2 || rest.length > 0;
  const triggerRules: TriggerRule[] = needsPrimaryRule
    ? [
        {
          expr,
          consecutive_failures: consecutive,
          bypass_cooldown_on_disconnect: bypass,
        },
        ...rest,
      ]
    : [];

  let dynamicFilter: DynamicFilterSpec | null = null;
  if (typeof group.dynamic_filter === "string") {
    dynamicFilter = group.dynamic_filter.trim()
      ? {
          expr: group.dynamic_filter.trim(),
          sub_ids: [],
          region_codes: [],
          max_multiplier: null,
          protocols: [],
          require_google_clean: false,
          require_443_native: null,
        }
      : null;
  } else if (group.dynamic_filter && typeof group.dynamic_filter === "object") {
    const f = group.dynamic_filter as DynamicFilterSpec;
    dynamicFilter = {
      expr: typeof f.expr === "string" && f.expr.trim() ? f.expr.trim() : null,
      sub_ids: Array.isArray(f.sub_ids) ? f.sub_ids : [],
      region_codes: Array.isArray(f.region_codes) ? f.region_codes : [],
      max_multiplier: typeof f.max_multiplier === "number" ? f.max_multiplier : null,
      protocols: Array.isArray(f.protocols) ? f.protocols : [],
      require_google_clean: Boolean(f.require_google_clean),
      require_443_native: typeof f.require_443_native === "boolean" ? f.require_443_native : null,
    };
  }

  const memberSet = new Set(
    (Array.isArray(group.member_node_ids) ? group.member_node_ids : [])
      .map((id) => (typeof id === "string" ? id.trim() : ""))
      .filter((id) => id.length > 0)
  );
  const normalizedFallbackIds: string[] = [];
  const seenFallback = new Set<string>();
  for (const raw of Array.isArray(group.fallback_member_node_ids)
    ? group.fallback_member_node_ids
    : []) {
    if (typeof raw !== "string") continue;
    const id = raw.trim();
    if (!id || !memberSet.has(id) || seenFallback.has(id)) continue;
    seenFallback.add(id);
    normalizedFallbackIds.push(id);
  }

  return {
    ...group,
    fallback_member_node_ids: normalizedFallbackIds,
    independent_routing: Boolean(group.independent_routing),
    dynamic_filter: dynamicFilter,
    trigger_rules: triggerRules,
    trigger_expr: expr || null,
  };
}
