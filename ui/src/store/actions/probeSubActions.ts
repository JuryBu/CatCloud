import {
  type ChainDialerTarget,
  type ProbeKind,
  type ProbeRunSummary,
  type ProbeSnapshot,
  type ProxyNode,
  type RefreshAllSubTrafficResult,
  type RefreshSubTrafficResult,
  type SubscriptionRecord,
  catcloudApi,
  formatErrorMessage,
  isTauriEnv,
} from "../../api/tauri";
import { formatI18nTemplate, getUiDictSync, normalizeUiLanguage } from "../../i18n";
import {
  classifyProbeFailureReason,
  formatJitterLabel,
  formatProbeFailureCategory,
} from "../../utils/probeMetricsDisplay";
import { mergeProbeSnapshotSafe } from "../../utils/probeSnapshotMerge";
import { type StoreCore, alignConfigWithRuntimeTun, mergeIncomingAppConfig } from "../core";
import { selectIsProbeEngineBusy } from "../selectors";
import type { ProbeRunProgressState } from "../types";

const PROBE_TIER_LABELS: Record<"latency" | "unlock" | "full", string> = {
  latency: "仅快测延迟",
  unlock: "测延迟 + 送中/AI",
  full: "含上下行完整测速",
};

export function createProbeSubActions(core: StoreCore) {
  let previewProbeTimer: number | null = null;
  let previewProbeCancelled = false;
  let previewProbeFinishResolve: (() => void) | null = null;

  function clearPreviewProbeTimer(): void {
    if (previewProbeTimer !== null && typeof window !== "undefined") {
      window.clearTimeout(previewProbeTimer);
      previewProbeTimer = null;
    }
  }

  function notifyBrokenChainsIfAny(
    brokenCount?: number,
    brokenNames?: string[]
  ): void {
    const cleanNames = Array.isArray(brokenNames)
      ? Array.from(
          new Set(
            brokenNames
              .filter((name): name is string => typeof name === "string")
              .map((name) => name.trim())
              .filter(Boolean)
          )
        )
      : [];
    const rawCount = Number(brokenCount ?? 0);
    const count =
      Number.isFinite(rawCount) && rawCount > 0
        ? Math.floor(rawCount)
        : brokenCount == null
          ? cleanNames.length
          : 0;
    if (count <= 0) return;
    const lang = normalizeUiLanguage(core.getState().config.personalization.ui_language);
    const dict = getUiDictSync(lang);
    if (cleanNames.length > 0) {
      const sep = lang === "zh-CN" || lang === "ja" ? "、" : ", ";
      const previewItems = cleanNames
        .slice(0, 2)
        .map((name) => (name.length > 28 ? `${name.slice(0, 27)}…` : name));
      const hasMore = cleanNames.length > 2 || count > cleanNames.length;
      const preview = hasMore ? `${previewItems.join(sep)}…` : previewItems.join(sep);
      core.pushToast(
        formatI18nTemplate(dict.nodes.refreshBrokenChainToastWithNames, {
          count,
          names: preview,
        }),
        "warn",
        6800
      );
      return;
    }
    core.pushToast(
      formatI18nTemplate(dict.nodes.refreshBrokenChainToast, { count }),
      "warn",
      6800
    );
  }

  async function refreshSingleSubscriptionTraffic(
    subId: string,
    opts?: { silent?: boolean }
  ): Promise<RefreshSubTrafficResult | null> {
    const silent = Boolean(opts?.silent);
    return core.runInFlight(`subs:traffic:${subId}`, async () => {
      core.setState((prev) => ({
        ...prev,
        trafficRefreshingSubIds: { ...prev.trafficRefreshingSubIds, [subId]: true },
      }));

      const resolveSubName = () =>
        core.getState().subscriptions.find((item) => item.id === subId)?.name ?? "当前订阅";

      try {
        const res = await catcloudApi.refreshSubscriptionTraffic(subId);
        try {
          const latestSubs = await catcloudApi.listSubscriptions();
          core.setState((prev) => ({ ...prev, subscriptions: latestSubs }));
        } catch {
          core.setState((prev) => ({
            ...prev,
            subscriptions: prev.subscriptions.map((item) =>
              item.id === subId
                ? {
                    ...item,
                    traffic_used_bytes: res.traffic_used_bytes,
                    traffic_total_bytes: res.traffic_total_bytes,
                    expires_at: res.expires_at ?? item.expires_at,
                    traffic_updated_at: res.traffic_updated_at ?? item.traffic_updated_at,
                    traffic_error: res.traffic_error ?? null,
                  }
                : item
            ),
          }));
        }

        if (!silent) {
          if (res.traffic_error) {
            core.pushToast(
              `${resolveSubName()} 流量同步失败：${formatErrorMessage(res.traffic_error)}`,
              "warn"
            );
          } else if (res.skipped_reason) {
            core.pushToast(`${resolveSubName()} 暂不支持单独同步流量`, "info");
          } else if (res.updated) {
            core.pushToast(`${resolveSubName()} 流量已同步（未改动节点）`, "ok");
          } else {
            core.pushToast(`${resolveSubName()} 订阅服务器未返回流量统计信息`, "info");
          }
        }
        return res;
      } catch (err) {
        const errMsg = formatErrorMessage(err);
        try {
          const latestSubs = await catcloudApi.listSubscriptions();
          core.setState((prev) => ({ ...prev, subscriptions: latestSubs }));
        } catch {
          core.setState((prev) => ({
            ...prev,
            subscriptions: prev.subscriptions.map((item) =>
              item.id === subId ? { ...item, traffic_error: errMsg } : item
            ),
          }));
        }
        if (!silent) {
          core.pushToast(`${resolveSubName()} 流量同步失败：${errMsg}`, "warn");
        }
        return null;
      } finally {
        core.setState((prev) => {
          if (!(subId in prev.trafficRefreshingSubIds)) return prev;
          const nextMap = { ...prev.trafficRefreshingSubIds };
          delete nextMap[subId];
          return { ...prev, trafficRefreshingSubIds: nextMap };
        });
      }
    });
  }

  const actions = {
    setProbeProgress(patch: Partial<ProbeRunProgressState>): void {
      core.setState((prev) => ({
        ...prev,
        probeProgress: { ...prev.probeProgress, ...patch },
      }));
    },

    syncProbeDefinitions(defs: ReadonlyArray<{ id: string; kind: ProbeKind }>): void {
      core.syncKnownLatencyProbeIds(defs);
    },

    async deleteSubscription(subId: string): Promise<boolean> {
      const deleted = await catcloudApi.deleteSubscription(subId);
      if (isTauriEnv()) {
        const [subsRes, nodesRes, groupsRes, probesRes, rtRes, cfgRes] = await Promise.allSettled([
          catcloudApi.listSubscriptions(),
          catcloudApi.listNodes(),
          catcloudApi.listGroups(),
          catcloudApi.listProbeSnapshots(),
          catcloudApi.getRuntimeInfo(),
          catcloudApi.getConfig(),
        ]);
        core.setState((prev) => {
          const nextRuntime = rtRes.status === "fulfilled" ? rtRes.value : prev.runtime;
          const baseConfig =
            cfgRes.status === "fulfilled"
              ? mergeIncomingAppConfig(cfgRes.value, prev.config)
              : prev.config;
          return {
            ...prev,
            subscriptions: subsRes.status === "fulfilled" ? subsRes.value : prev.subscriptions,
            nodes: nodesRes.status === "fulfilled" ? nodesRes.value : prev.nodes,
            groups: groupsRes.status === "fulfilled" ? groupsRes.value : prev.groups,
            probes: probesRes.status === "fulfilled" ? probesRes.value : prev.probes,
            runtime: nextRuntime,
            config:
              rtRes.status === "fulfilled"
                ? alignConfigWithRuntimeTun(baseConfig, nextRuntime)
                : baseConfig,
          };
        });
      } else {
        const [subsRes, nodesRes, groupsRes, rtRes, cfgRes] = await Promise.allSettled([
          catcloudApi.listSubscriptions(),
          catcloudApi.listNodes(),
          catcloudApi.listGroups(),
          catcloudApi.getRuntimeInfo(),
          catcloudApi.getConfig(),
        ]);
        core.setState((prev) => {
          const nextNodes =
            nodesRes.status === "fulfilled"
              ? nodesRes.value
              : prev.nodes.filter((n) => n.sub_id !== subId);
          const validIds = new Set(nextNodes.map((n) => n.id));
          const nextProbes: Record<string, ProbeSnapshot> = {};
          for (const [id, snap] of Object.entries(prev.probes)) {
            if (validIds.has(id)) nextProbes[id] = snap;
          }
          const nextGroups =
            groupsRes.status === "fulfilled"
              ? groupsRes.value
              : prev.groups.map((g) => {
                  const member_node_ids = g.member_node_ids.filter((id) => validIds.has(id));
                  const active_node_id =
                    g.active_node_id && validIds.has(g.active_node_id)
                      ? g.active_node_id
                      : (member_node_ids[0] ?? null);
                  return { ...g, member_node_ids, active_node_id };
                });
          const nextRuntime = rtRes.status === "fulfilled" ? rtRes.value : prev.runtime;
          const baseConfig =
            cfgRes.status === "fulfilled"
              ? mergeIncomingAppConfig(cfgRes.value, prev.config)
              : prev.config;
          return {
            ...prev,
            subscriptions:
              subsRes.status === "fulfilled"
                ? subsRes.value
                : prev.subscriptions.filter((s) => s.id !== subId),
            nodes: nextNodes,
            groups: nextGroups,
            probes: nextProbes,
            runtime: nextRuntime,
            config:
              rtRes.status === "fulfilled"
                ? alignConfigWithRuntimeTun(baseConfig, nextRuntime)
                : baseConfig,
          };
        });
      }
      return deleted;
    },

    async runIsolatedProbesBg(params: {
      nodeIds: string[];
      probeIds: string[];
      usePreAccel?: boolean;
      lockedOrderIds?: string[];
      maxTier?: "latency" | "unlock" | "full";
      includeKeepalive?: boolean;
      sourceGroupId?: string;
    }): Promise<void> {
      const existing = core.inFlightTasks.get("probes:isolated");
      if (existing) {
        return existing as Promise<void>;
      }
      const state = core.getState();
      if (state.bgTasks.preaccel.benchmark.running) {
        core.pushToast("国内提速对比测速正在后台进行，完成后即可运行节点测速", "info");
        return;
      }
      if (selectIsProbeEngineBusy(state)) {
        core.pushToast("已有节点测速或中转测速正在进行中，请稍候", "info");
        return;
      }

      const targetNodeIds = params.nodeIds.filter((id) => id.trim().length > 0);
      if (targetNodeIds.length === 0) {
        core.pushToast("请先筛选或勾选至少一个节点后再开始测速", "warn");
        return;
      }

      const tier = params.maxTier ?? "full";
      const includeKeepalive = params.includeKeepalive ?? false;
      const sourceGroupId = params.sourceGroupId?.trim() || null;
      const nodeNameById = new Map(state.nodes.map((n) => [n.id, n.name]));
      const firstNodeName = nodeNameById.get(targetNodeIds[0]) ?? null;
      const lockedOrder =
        params.lockedOrderIds && params.lockedOrderIds.length > 0
          ? [...params.lockedOrderIds]
          : state.nodes.map((n) => n.id);

      return core.runInFlight(
        "probes:isolated",
        async () => {
          core.setProbePauseRequested(false);
          previewProbeCancelled = false;
          clearPreviewProbeTimer();
          core.setProbePendingQueue([...targetNodeIds]);

          core.setState((prev) => ({
            ...prev,
            probeProgress: {
              running: true,
              completed: 0,
              total: targetNodeIds.length,
              currentNodeName: firstNodeName,
              cancelled: false,
            },
            bgTasks: {
              ...prev.bgTasks,
              probeLocalStarting: true,
              probeIsPausing: false,
              probeActiveNodeIds: targetNodeIds.slice(0, Math.min(4, targetNodeIds.length)),
              probeLockedOrderIds: lockedOrder,
              groups: {
                ...prev.bgTasks.groups,
                probingGroupId: sourceGroupId,
              },
            },
          }));

          if (isTauriEnv()) {
            try {
              const result = await catcloudApi.runIsolatedProbes(
                targetNodeIds,
                params.probeIds,
                tier,
                includeKeepalive,
                params.usePreAccel
              );

              // Flush any buffered 100ms probe-progress batch before committing final result
              // so a delayed timer cannot clobber `running: false`.
              core.flushProbeBatch();

              const wasCancelled = Boolean(result.cancelled) || core.isProbePauseRequested();
              const finalCompleted = Math.max(
                result.probed_count,
                core.getState().probeProgress.completed
              );
              const preaccelTag = result.used_preaccel
                ? `（已走 443 提速${result.preaccel_relay_name ? `：${result.preaccel_relay_name}` : ""}）`
                : "";

              const snapVals = Object.values(result.snapshots ?? {});
              const computedSummary: ProbeRunSummary = {
                latency_ok_count:
                  result.latency_ok_count ??
                  snapVals.filter((s) => s.ok && s.latency_ms !== null).length,
                bandwidth_ok_count:
                  result.bandwidth_ok_count ??
                  snapVals.filter((s) => s.ok && s.up_mbps !== null && s.down_mbps !== null)
                    .length,
                keepalive_ok_count:
                  result.keepalive_ok_count ??
                  snapVals.filter((s) => s.keepalive_60s_ok === true).length,
                failed_count:
                  result.failed_count ?? snapVals.filter((s) => !s.ok).length,
                exec_error_count: result.exec_error_count ?? result.errors.length,
                untested_count:
                  result.untested_count ??
                  Math.max(0, (result.total_count ?? targetNodeIds.length) - finalCompleted),
              };

              core.setState((prev) => {
                let nextProbes = prev.probes;
                if (result.snapshots && Object.keys(result.snapshots).length > 0) {
                  nextProbes = { ...prev.probes };
                  const knownLatencyIds = core.getKnownLatencyProbeIds();
                  for (const [nid, incoming] of Object.entries(result.snapshots)) {
                    nextProbes[nid] = mergeProbeSnapshotSafe(prev.probes[nid], incoming, {
                      authoritative: true,
                      latencyProbeIds: knownLatencyIds,
                    });
                  }
                }
                return {
                  ...prev,
                  probes: nextProbes,
                  lastProbeSummary: computedSummary,
                  probeProgress: {
                    running: false,
                    completed: finalCompleted,
                    total: result.total_count ?? targetNodeIds.length,
                    currentNodeName: null,
                    cancelled: wasCancelled,
                  },
                  bgTasks: {
                    ...prev.bgTasks,
                    probeLocalStarting: false,
                    probeIsPausing: false,
                    probeActiveNodeIds: [],
                    probeLockedOrderIds: [],
                    groups: {
                      ...prev.bgTasks.groups,
                      probingGroupId: null,
                    },
                  },
                };
              });

              if (wasCancelled) {
                core.pushToast(
                  `已暂停测速，已测完的 ${finalCompleted} 个节点结果已全部保留`,
                  "info"
                );
              } else if (!result.core_available) {
                core.pushToast(
                  result.errors[0] ?? "测速引擎尚未就绪，请先检查内核配置",
                  "warn"
                );
              } else if (result.errors.length > 0 && result.probed_count === 0) {
                core.pushToast(`测速未能完成：${result.errors[0]}`, "warn");
              } else {
                const summaryParts = [`延迟可达 ${computedSummary.latency_ok_count}`];
                if (tier === "full" || computedSummary.bandwidth_ok_count > 0) {
                  summaryParts.push(`双向带宽通过 ${computedSummary.bandwidth_ok_count}`);
                }
                if (includeKeepalive || computedSummary.keepalive_ok_count > 0) {
                  summaryParts.push(`60 秒保活 ${computedSummary.keepalive_ok_count}`);
                }
                if (computedSummary.failed_count > 0) {
                  summaryParts.push(`失败 ${computedSummary.failed_count}`);
                }
                if (computedSummary.exec_error_count > 0) {
                  summaryParts.push(`异常 ${computedSummary.exec_error_count}`);
                }
                core.pushToast(
                  `${PROBE_TIER_LABELS[tier]}完成${preaccelTag}：${summaryParts.join(" · ")}`,
                  computedSummary.failed_count > 0 || computedSummary.exec_error_count > 0
                    ? "info"
                    : "ok",
                  5200
                );
              }
            } catch (err) {
              core.flushProbeBatch();
              core.setState((prev) => ({
                ...prev,
                probeProgress: {
                  ...prev.probeProgress,
                  running: false,
                  currentNodeName: null,
                  cancelled: core.isProbePauseRequested(),
                },
                bgTasks: {
                  ...prev.bgTasks,
                  probeLocalStarting: false,
                  probeIsPausing: false,
                  probeActiveNodeIds: [],
                  probeLockedOrderIds: [],
                  groups: {
                    ...prev.bgTasks.groups,
                    probingGroupId: null,
                  },
                },
              }));
              core.pushToast(`测速执行失败：${formatErrorMessage(err)}`, "warn");
            } finally {
              core.setProbePendingQueue([]);
              core.setProbePauseRequested(false);
            }
            return;
          }

          // Browser preview streaming simulation hosted globally (survives page switches)
          await new Promise<void>((resolve) => {
            previewProbeFinishResolve = resolve;
            const total = targetNodeIds.length;
            const finishPreview = (cancelled: boolean, completed: number) => {
              clearPreviewProbeTimer();
              previewProbeFinishResolve = null;
              core.setProbePendingQueue([]);
              core.setProbePauseRequested(false);
              core.setState((prev) => ({
                ...prev,
                probeProgress: {
                  running: false,
                  completed,
                  total,
                  currentNodeName: null,
                  cancelled,
                },
                bgTasks: {
                  ...prev.bgTasks,
                  probeLocalStarting: false,
                  probeIsPausing: false,
                  probeActiveNodeIds: [],
                  probeLockedOrderIds: [],
                  groups: {
                    ...prev.bgTasks.groups,
                    probingGroupId: null,
                  },
                },
              }));
              if (!cancelled) {
                core.pushToast(
                  `预览模式：${PROBE_TIER_LABELS[tier]}完成，已逐条更新 ${total} 个节点`,
                  "ok"
                );
              }
              resolve();
            };

            const stepNext = (index: number) => {
              if (previewProbeCancelled) {
                finishPreview(true, core.getState().probeProgress.completed);
                return;
              }
              if (index >= total) {
                finishPreview(false, total);
                return;
              }

              const nodeId = targetNodeIds[index];
              const nodeName = nodeNameById.get(nodeId) ?? nodeId;
              core.setState((prev) => ({
                ...prev,
                probeProgress: {
                  running: true,
                  completed: index,
                  total,
                  currentNodeName: nodeName,
                  cancelled: false,
                },
                bgTasks: {
                  ...prev.bgTasks,
                  probeLocalStarting: false,
                  probeActiveNodeIds: [nodeId],
                },
              }));

              previewProbeTimer = window.setTimeout(() => {
                previewProbeTimer = null;
                if (previewProbeCancelled) {
                  finishPreview(true, core.getState().probeProgress.completed);
                  return;
                }
                void catcloudApi
                  .runIsolatedProbes(
                    [nodeId],
                    params.probeIds,
                    tier,
                    includeKeepalive,
                    params.usePreAccel
                  )
                  .then((res) => {
                    if (previewProbeCancelled) {
                      finishPreview(true, core.getState().probeProgress.completed);
                      return;
                    }
                    const rawSnap = res.snapshots[nodeId];
                    if (rawSnap) {
                      const nowIso = new Date().toISOString();
                      const jitterDelta = Math.round((Math.random() - 0.5) * 14);
                      const nextLatency = rawSnap.ok
                        ? rawSnap.latency_ms !== null
                          ? Math.max(18, Math.round(rawSnap.latency_ms + jitterDelta))
                          : 78
                        : null;
                      const streamedSnap: ProbeSnapshot = {
                        ...rawSnap,
                        tested_at: nowIso,
                        latency_ms: nextLatency,
                        jitter_ms: rawSnap.ok
                          ? (rawSnap.jitter_ms ?? Number((2.2 + Math.random() * 4.5).toFixed(1)))
                          : null,
                        per_probe_tested_at: {
                          ...(rawSnap.per_probe_tested_at ?? {}),
                          builtin_latency: nowIso,
                        },
                      };
                      core.setState((prev) => ({
                        ...prev,
                        probes: {
                          ...prev.probes,
                          [nodeId]: mergeProbeSnapshotSafe(prev.probes[nodeId], streamedSnap, {
                            latencyProbeIds: core.getKnownLatencyProbeIds(),
                          }),
                        },
                        probeProgress: {
                          running: true,
                          completed: index + 1,
                          total,
                          currentNodeName: nodeName,
                          cancelled: false,
                        },
                      }));
                    }
                    stepNext(index + 1);
                  })
                  .catch(() => {
                    if (previewProbeCancelled) {
                      finishPreview(true, core.getState().probeProgress.completed);
                      return;
                    }
                    stepNext(index + 1);
                  });
              }, 120);
            };

            stepNext(0);
          });
        },
        { mascot: true }
      );
    },

    async pauseIsolatedProbesBg(): Promise<void> {
      const state = core.getState();
      if (!state.probeProgress.running && !state.bgTasks.probeLocalStarting) return;
      if (state.bgTasks.probeIsPausing) return;

      core.setProbePauseRequested(true);
      core.updateBgTasks((bg) => ({ ...bg, probeIsPausing: true }));

      if (!isTauriEnv()) {
        previewProbeCancelled = true;
        clearPreviewProbeTimer();
        try {
          await catcloudApi.cancelIsolatedProbes();
        } catch {
          /* ignore mock cancel errors */
        }
        const cur = core.getState();
        const doneCount = cur.probeProgress.completed;
        const total = cur.probeProgress.total;
        const pendingResolve = previewProbeFinishResolve;
        previewProbeFinishResolve = null;
        core.setProbePendingQueue([]);
        core.setProbePauseRequested(false);
        core.setState((prev) => ({
          ...prev,
          probeProgress: {
            running: false,
            completed: doneCount,
            total,
            currentNodeName: null,
            cancelled: true,
          },
          bgTasks: {
            ...prev.bgTasks,
            probeLocalStarting: false,
            probeIsPausing: false,
            probeActiveNodeIds: [],
            probeLockedOrderIds: [],
            groups: {
              ...prev.bgTasks.groups,
              probingGroupId: null,
            },
          },
        }));
        pendingResolve?.();
        core.pushToast(`已暂停测速，已测完的 ${doneCount} 个节点结果已全部保留`, "info");
        return;
      }

      try {
        const wasRunning = await catcloudApi.cancelIsolatedProbes();
        const ownedByStore = core.inFlightTasks.has("probes:isolated");
        if (!ownedByStore && !wasRunning) {
          core.flushProbeBatch();
          const doneCount = core.getState().probeProgress.completed;
          core.setProbePendingQueue([]);
          core.setProbePauseRequested(false);
          core.setState((prev) => ({
            ...prev,
            probeProgress: {
              ...prev.probeProgress,
              running: false,
              currentNodeName: null,
              cancelled: true,
            },
            bgTasks: {
              ...prev.bgTasks,
              probeLocalStarting: false,
              probeIsPausing: false,
              probeActiveNodeIds: [],
              probeLockedOrderIds: [],
              groups: {
                ...prev.bgTasks.groups,
                probingGroupId: null,
              },
            },
          }));
          core.pushToast(`已暂停测速，已测完的 ${doneCount} 个节点结果已全部保留`, "info");
        }
      } catch (err) {
        core.setProbePauseRequested(false);
        core.updateBgTasks((bg) => ({ ...bg, probeIsPausing: false }));
        core.pushToast(`暂停测速失败：${formatErrorMessage(err)}`, "warn");
      }
    },

    setSubsImporting(importing: boolean): void {
      core.updateBgTasks((bg) =>
        bg.subs.importing === importing ? bg : { ...bg, subs: { ...bg.subs, importing } }
      );
    },

    async runRefreshAllSubscriptions(): Promise<void> {
      if (core.getState().subscriptions.length === 0) return;
      return core.runInFlight(
        "subs:refreshAll",
        async () => {
          core.updateBgTasks((bg) => ({
            ...bg,
            subs: { ...bg.subs, refreshingAll: true },
          }));
          try {
            if (isTauriEnv()) {
              const res = await catcloudApi.refreshAllSubscriptions();
              const [subsRes, nodesRes, groupsRes, rtRes, cfgRes] = await Promise.allSettled([
                catcloudApi.listSubscriptions(),
                catcloudApi.listNodes(),
                catcloudApi.listGroups(),
                catcloudApi.getRuntimeInfo(),
                catcloudApi.getConfig(),
              ]);
              core.setState((prev) => ({
                ...prev,
                subscriptions: subsRes.status === "fulfilled" ? subsRes.value : prev.subscriptions,
                nodes: nodesRes.status === "fulfilled" ? nodesRes.value : prev.nodes,
                groups: groupsRes.status === "fulfilled" ? groupsRes.value : prev.groups,
                runtime: rtRes.status === "fulfilled" ? rtRes.value : prev.runtime,
                config:
                  cfgRes.status === "fulfilled"
                    ? mergeIncomingAppConfig(cfgRes.value, prev.config)
                    : prev.config,
              }));
              const lockedCount = res.traffic_only_locked ?? 0;
              const lockedNote =
                lockedCount > 0 ? `，${lockedCount} 个已锁节点订阅仅同步流量` : "";
              if (res.errors.length > 0) {
                core.pushToast(
                  res.refreshed === 0 && lockedCount > 0
                    ? `已为 ${lockedCount} 个已锁节点订阅同步流量，${res.errors.length} 个失败：${formatErrorMessage(res.errors[0])}`
                    : `已更新 ${res.refreshed} 个订阅（共 ${res.total_nodes} 节点${lockedNote}），${res.errors.length} 个失败：${formatErrorMessage(res.errors[0])}`,
                  "warn"
                );
              } else if (res.refreshed === 0 && lockedCount > 0) {
                core.pushToast(
                  `已为 ${lockedCount} 个已锁节点订阅同步流量（原有节点保持锁定不变）`,
                  "ok"
                );
              } else {
                core.pushToast(
                  `已更新 ${res.refreshed} 个启用订阅，共 ${res.total_nodes} 个节点${lockedNote}`,
                  "ok"
                );
              }
              notifyBrokenChainsIfAny(res.broken_chain_count, res.broken_chain_node_names);
            } else {
              await new Promise<void>((r) => window.setTimeout(r, 260));
              const res = await catcloudApi.refreshAllSubscriptions();
              const latestSubs = await catcloudApi.listSubscriptions();
              core.setState((prev) => ({ ...prev, subscriptions: latestSubs }));
              const lockedNote =
                res.traffic_only_locked && res.traffic_only_locked > 0
                  ? `（${res.traffic_only_locked} 个已锁节点订阅仅同步流量）`
                  : "";
              core.pushToast(`已更新 ${res.refreshed} 个已启用的订阅${lockedNote}`, "ok");
              notifyBrokenChainsIfAny(res.broken_chain_count, res.broken_chain_node_names);
            }
          } catch (err) {
            core.pushToast(`批量刷新订阅失败：${formatErrorMessage(err)}`, "warn");
          } finally {
            core.updateBgTasks((bg) => ({
              ...bg,
              subs: { ...bg.subs, refreshingAll: false },
            }));
          }
        },
        { mascot: "typing", celebrate: true }
      );
    },

    async runRefreshSingleSubscription(
      subId: string,
      options?: { simulateFault?: boolean }
    ): Promise<void> {
      if (core.getState().bgTasks.subs.refreshingAll) {
        core.pushToast("正在批量刷新全部订阅，请稍候", "info");
        return;
      }
      const simulateFault = Boolean(options?.simulateFault);

      return core.runInFlight(
        `subs:refresh:${subId}`,
        async () => {
          core.updateBgTasks((bg) => ({
            ...bg,
            subs: {
              ...bg.subs,
              refreshingIds: bg.subs.refreshingIds.includes(subId)
                ? bg.subs.refreshingIds
                : [...bg.subs.refreshingIds, subId],
            },
          }));

          const resolveSubName = () =>
            core.getState().subscriptions.find((item) => item.id === subId)?.name ?? "当前订阅";

          try {
            if (isTauriEnv() && !simulateFault) {
              const res = await catcloudApi.refreshSubscription(subId);
              const [subsRes, nodesRes, groupsRes, rtRes, cfgRes] = await Promise.allSettled([
                catcloudApi.listSubscriptions(),
                catcloudApi.listNodes(),
                catcloudApi.listGroups(),
                catcloudApi.getRuntimeInfo(),
                catcloudApi.getConfig(),
              ]);
              core.setState((prev) => ({
                ...prev,
                subscriptions: subsRes.status === "fulfilled" ? subsRes.value : prev.subscriptions,
                nodes: nodesRes.status === "fulfilled" ? nodesRes.value : prev.nodes,
                groups: groupsRes.status === "fulfilled" ? groupsRes.value : prev.groups,
                runtime: rtRes.status === "fulfilled" ? rtRes.value : prev.runtime,
                config:
                  cfgRes.status === "fulfilled"
                    ? mergeIncomingAppConfig(cfgRes.value, prev.config)
                    : prev.config,
              }));
              const warnNote =
                res.warnings.length > 0
                  ? `（提醒：${formatErrorMessage(res.warnings[0])}）`
                  : "";
              core.pushToast(
                `${resolveSubName()} 已刷新，当前 ${res.node_count} 个节点${warnNote}`,
                res.warnings.length > 0 ? "warn" : "ok"
              );
              notifyBrokenChainsIfAny(res.broken_chain_count, res.broken_chain_node_names);
              return;
            }

            await new Promise<void>((r) => window.setTimeout(r, 240));
            const nowIso = new Date().toISOString();
            if (simulateFault) {
              const errMsg =
                "远端返回异常或 0 个节点，已自动中止覆盖并保留现有老节点与自建规则";
              core.setState((prev) => ({
                ...prev,
                subscriptions: prev.subscriptions.map((item) =>
                  item.id === subId ? { ...item, last_error: errMsg } : item
                ),
              }));
              core.pushToast(
                `${resolveSubName()} 刷新异常（预览演练）：已自动保护老节点与自建规则`,
                "warn"
              );
            } else {
              const previewRes = await catcloudApi.refreshSubscription(subId);
              core.setState((prev) => ({
                ...prev,
                subscriptions: prev.subscriptions.map((item) =>
                  item.id === subId ? { ...item, last_ok_at: nowIso, last_error: null } : item
                ),
              }));
              core.pushToast(`${resolveSubName()} 已安全刷新`, "ok");
              notifyBrokenChainsIfAny(
                previewRes.broken_chain_count,
                previewRes.broken_chain_node_names
              );
            }
          } catch (err) {
            const errMsg = formatErrorMessage(err);
            core.setState((prev) => ({
              ...prev,
              subscriptions: prev.subscriptions.map((item) =>
                item.id === subId ? { ...item, last_error: errMsg } : item
              ),
            }));
            core.pushToast(
              `${resolveSubName()} 刷新失败（已保留现有节点）：${errMsg}`,
              "warn"
            );
          } finally {
            core.updateBgTasks((bg) => ({
              ...bg,
              subs: {
                ...bg.subs,
                refreshingIds: bg.subs.refreshingIds.filter((id) => id !== subId),
              },
            }));
          }
        },
        { mascot: "typing", celebrate: true }
      );
    },

    runRefreshSingleSubscriptionTraffic: refreshSingleSubscriptionTraffic,

    async runRefreshAllSubscriptionTraffic(opts?: {
      onlyWithQuota?: boolean;
      force?: boolean;
      minAgeSec?: number;
      silent?: boolean;
    }): Promise<RefreshAllSubTrafficResult | null> {
      if (core.getState().subscriptions.length === 0) return null;
      const silent = Boolean(opts?.silent);
      return core.runInFlight("subs:traffic:all", async () => {
        core.setState((prev) => ({ ...prev, trafficRefreshingAll: true }));
        try {
          const res = await catcloudApi.refreshAllSubscriptionTraffic({
            onlyWithQuota: opts?.onlyWithQuota,
            force: opts?.force,
            minAgeSec: opts?.minAgeSec,
          });
          if (!res.skipped_cooldown || res.succeeded > 0 || res.failed > 0) {
            try {
              const latestSubs = await catcloudApi.listSubscriptions();
              core.setState((prev) => ({ ...prev, subscriptions: latestSubs }));
            } catch {
              /* ignore transient list refresh failure; event listener will reconcile */
            }
          }
          if (!silent) {
            if (res.skipped_cooldown) {
              core.pushToast("刚刚已同步过订阅流量", "info");
            } else if (res.total === 0 && res.succeeded === 0 && res.failed === 0) {
              core.pushToast("当前没有可同步流量的 URL 订阅", "info");
            } else if (res.failed > 0) {
              core.pushToast(
                `已同步 ${res.succeeded} 个订阅流量，${res.failed} 个失败`,
                "warn"
              );
            } else {
              core.pushToast(`已同步 ${res.succeeded} 个订阅的流量信息（未改动节点）`, "ok");
            }
          }
          return res;
        } catch (err) {
          if (!silent) {
            core.pushToast(`刷新订阅流量失败：${formatErrorMessage(err)}`, "warn");
          }
          return null;
        } finally {
          core.setState((prev) => ({ ...prev, trafficRefreshingAll: false }));
        }
      });
    },

    async runUpdateSubscriptionSettings(
      subId: string,
      patch: { name?: string; url_or_cmd?: string; nodes_locked?: boolean }
    ): Promise<SubscriptionRecord> {
      const prevSub = core.getState().subscriptions.find((item) => item.id === subId);
      const prevUrl = (prevSub?.url_or_cmd ?? "").trim();
      const updated = await catcloudApi.updateSubscriptionSettings(subId, patch);

      core.setState((prev) => ({
        ...prev,
        subscriptions: prev.subscriptions.map((item) =>
          item.id === subId ? updated : item
        ),
      }));

      const nextUrl = (patch.url_or_cmd ?? "").trim();
      const urlChanged =
        patch.url_or_cmd !== undefined && nextUrl.length > 0 && nextUrl !== prevUrl;
      const kindUpgraded = prevSub !== undefined && prevSub.kind !== "url" && updated.kind === "url";
      if ((urlChanged || kindUpgraded) && updated.kind === "url") {
        if (updated.nodes_locked) {
          core.pushToast(
            kindUpgraded
              ? `已将「${updated.name}」升级为远程订阅，正在自动校验流量…`
              : `已保存「${updated.name}」，正在自动校验新链接流量…`,
            "ok"
          );
          void refreshSingleSubscriptionTraffic(subId, { silent: true });
        } else {
          core.pushToast(
            kindUpgraded
              ? `已将「${updated.name}」升级为远程订阅（保留原节点，请按需点「更新节点」或「刷流量」）`
              : `已保存「${updated.name}」新链接（未提前消耗链接，请按需点「更新节点」或「刷流量」）`,
            "ok"
          );
        }
      } else {
        core.pushToast(`已保存订阅「${updated.name}」设置`, "ok");
      }
      return updated;
    },

    async runMultiGroupNodeProbe(nodeId: string): Promise<void> {
      const taskKey = `groups:probe:${nodeId}`;
      const existing = core.inFlightTasks.get(taskKey);
      if (existing) {
        return existing as Promise<void>;
      }
      if (selectIsProbeEngineBusy(core.getState())) {
        core.pushToast("当前已有测速或对比任务正在进行，请稍候完成后再试", "info");
        return;
      }

      return core.runInFlight(
        taskKey,
        async () => {
          core.updateBgTasks((bg) => ({
            ...bg,
            probeLocalStarting: true,
            probeActiveNodeIds: bg.probeActiveNodeIds.includes(nodeId)
              ? bg.probeActiveNodeIds
              : [...bg.probeActiveNodeIds, nodeId],
            groups: {
              ...bg.groups,
              probingNodeIds: bg.groups.probingNodeIds.includes(nodeId)
                ? bg.groups.probingNodeIds
                : [...bg.groups.probingNodeIds, nodeId],
            },
          }));
          try {
            const res = await catcloudApi.runIsolatedProbes([nodeId], [], "unlock", false);
            core.flushProbeBatch();
            if (res.snapshots && Object.keys(res.snapshots).length > 0) {
              core.setState((prev) => {
                const nextProbes = { ...prev.probes };
                const knownLatencyIds = core.getKnownLatencyProbeIds();
                for (const [nid, incoming] of Object.entries(res.snapshots)) {
                  nextProbes[nid] = mergeProbeSnapshotSafe(prev.probes[nid], incoming, {
                    authoritative: isTauriEnv(),
                    latencyProbeIds: knownLatencyIds,
                  });
                }
                return { ...prev, probes: nextProbes };
              });
            }
            const nodeName = core.getState().nodes.find((n) => n.id === nodeId)?.name ?? nodeId;
            const snap = res.snapshots?.[nodeId];
            if (snap && snap.ok && snap.latency_ms !== null) {
              core.pushToast(`测速完成：${nodeName} · ${Math.round(snap.latency_ms)} ms`, "ok");
            } else if (res.errors.length > 0) {
              core.pushToast(`测速提示：${res.errors[0]}`, "warn");
            } else {
              core.pushToast(`${nodeName} 暂时连接超时，可稍后再试`, "warn");
            }
          } catch (err) {
            core.pushToast(`测速失败：${formatErrorMessage(err)}`, "warn");
          } finally {
            core.updateBgTasks((bg) => ({
              ...bg,
              probeLocalStarting: false,
              probeActiveNodeIds: bg.probeActiveNodeIds.filter((id) => id !== nodeId),
              groups: {
                ...bg.groups,
                probingNodeIds: bg.groups.probingNodeIds.filter((id) => id !== nodeId),
              },
            }));
          }
        },
        { mascot: true }
      );
    },

    async runEvaluateMultiGroup(groupId: string): Promise<void> {
      return core.runInFlight(
        "groups:eval",
        async () => {
          core.updateBgTasks((bg) => ({
            ...bg,
            groups: { ...bg.groups, evaluatingGroupId: groupId },
          }));
          try {
            const report = await catcloudApi.evaluateMultiGroup(groupId);
            core.updateBgTasks((bg) => ({
              ...bg,
              groups: {
                ...bg.groups,
                evalReports: {
                  ...bg.groups.evalReports,
                  [groupId]: report,
                },
              },
            }));
            const state = core.getState();
            const latestProbes = state.probes;
            const targetGroup = state.groups.find((g) => g.id === groupId);
            const evalIds = new Set<string>();
            for (const c of report.gate_passed) evalIds.add(c.node_id);
            for (const c of report.gate_rejected) evalIds.add(c.node_id);
            if (evalIds.size === 0 && targetGroup) {
              for (const id of targetGroup.member_node_ids) evalIds.add(id);
            }
            let untestedCnt = 0;
            for (const id of evalIds) {
              if (!latestProbes[id]) untestedCnt += 1;
            }
            core.pushToast(
              untestedCnt > 0
                ? `评估完成：候选 ${report.pool_size} 个 · 达标 ${report.healthy_candidates.length} 个（其中 ${untestedCnt} 个尚未测速）`
                : `评估完成：候选 ${report.pool_size} 个 · 达标 ${report.healthy_candidates.length} 个`,
              "ok"
            );
          } catch (err) {
            core.pushToast(`后端评估失败：${formatErrorMessage(err)}`, "warn");
          } finally {
            core.updateBgTasks((bg) => ({
              ...bg,
              groups: {
                ...bg.groups,
                evaluatingGroupId:
                  bg.groups.evaluatingGroupId === groupId ? null : bg.groups.evaluatingGroupId,
              },
            }));
          }
        },
        { mascot: "thinking", celebrate: true }
      );
    },

    async setNodesChainProxy(
      nodeIds: string[],
      chainTarget: ChainDialerTarget | null
    ): Promise<number> {
      const updated = await catcloudApi.setNodesChainProxy(nodeIds, chainTarget);
      const [nodesRes, groupsRes, rtRes] = await Promise.allSettled([
        catcloudApi.listNodes(),
        catcloudApi.listGroups(),
        catcloudApi.getRuntimeInfo(),
      ]);
      core.setState((prev) => ({
        ...prev,
        nodes: nodesRes.status === "fulfilled" ? nodesRes.value : prev.nodes,
        groups: groupsRes.status === "fulfilled" ? groupsRes.value : prev.groups,
        runtime: rtRes.status === "fulfilled" ? rtRes.value : prev.runtime,
      }));
      return updated;
    },

    async cloneNodeWithChain(params: {
      sourceNodeId: string;
      name?: string | null;
      chainTarget: ChainDialerTarget | null;
      addToGroupIds?: string[] | null;
    }): Promise<ProxyNode> {
      const created = await catcloudApi.cloneNodeWithChain(params);
      const [subsRes, nodesRes, groupsRes, rtRes] = await Promise.allSettled([
        catcloudApi.listSubscriptions(),
        catcloudApi.listNodes(),
        catcloudApi.listGroups(),
        catcloudApi.getRuntimeInfo(),
      ]);
      core.setState((prev) => ({
        ...prev,
        subscriptions: subsRes.status === "fulfilled" ? subsRes.value : prev.subscriptions,
        nodes: nodesRes.status === "fulfilled" ? nodesRes.value : prev.nodes,
        groups: groupsRes.status === "fulfilled" ? groupsRes.value : prev.groups,
        runtime: rtRes.status === "fulfilled" ? rtRes.value : prev.runtime,
      }));
      return created;
    },

    async renameNode(nodeId: string, newName: string): Promise<boolean> {
      const renamed = await catcloudApi.renameNode(nodeId, newName);
      const [nodesRes, rtRes] = await Promise.allSettled([
        catcloudApi.listNodes(),
        catcloudApi.getRuntimeInfo(),
      ]);
      core.setState((prev) => ({
        ...prev,
        nodes: nodesRes.status === "fulfilled" ? nodesRes.value : prev.nodes,
        runtime: rtRes.status === "fulfilled" ? rtRes.value : prev.runtime,
      }));
      return renamed;
    },

    async deleteNode(nodeId: string): Promise<number> {
      const removed = await catcloudApi.deleteNode(nodeId);
      const [subsRes, nodesRes, groupsRes, probesRes, rtRes] = await Promise.allSettled([
        catcloudApi.listSubscriptions(),
        catcloudApi.listNodes(),
        catcloudApi.listGroups(),
        catcloudApi.listProbeSnapshots(),
        catcloudApi.getRuntimeInfo(),
      ]);
      core.setState((prev) => ({
        ...prev,
        subscriptions: subsRes.status === "fulfilled" ? subsRes.value : prev.subscriptions,
        nodes: nodesRes.status === "fulfilled" ? nodesRes.value : prev.nodes,
        groups: groupsRes.status === "fulfilled" ? groupsRes.value : prev.groups,
        probes: probesRes.status === "fulfilled" ? probesRes.value : prev.probes,
        runtime: rtRes.status === "fulfilled" ? rtRes.value : prev.runtime,
      }));
      return removed;
    },

    async runActiveNodeLatencyProbe(nodeId: string): Promise<void> {
      const trimmedId = nodeId.trim();
      if (!trimmedId) {
        core.pushToast("当前还没有选中的出口节点", "warn");
        return;
      }
      const taskKey = "home:probeActiveNode";
      const existing = core.inFlightTasks.get(taskKey);
      if (existing) {
        return existing as Promise<void>;
      }
      if (selectIsProbeEngineBusy(core.getState())) {
        core.pushToast("当前已有测速或对比任务正在进行，请稍候完成后再试", "info");
        return;
      }

      return core.runInFlight(
        taskKey,
        async () => {
          core.updateBgTasks((bg) => ({
            ...bg,
            probeLocalStarting: true,
            home: {
              ...bg.home,
              probingActiveNode: true,
            },
          }));
          try {
            const res = await catcloudApi.runIsolatedProbes([trimmedId], [], "latency", false);
            core.flushProbeBatch();
            const knownLatencyIds = core.getKnownLatencyProbeIds();
            const rawSnap = res.snapshots?.[trimmedId];
            if (res.snapshots && Object.keys(res.snapshots).length > 0) {
              core.setState((prev) => {
                const nextProbes = { ...prev.probes };
                for (const [nid, incoming] of Object.entries(res.snapshots)) {
                  nextProbes[nid] = mergeProbeSnapshotSafe(prev.probes[nid], incoming, {
                    authoritative: isTauriEnv(),
                    latencyProbeIds: knownLatencyIds,
                  });
                }
                return { ...prev, probes: nextProbes };
              });
            }

            const afterState = core.getState();
            const lang = normalizeUiLanguage(afterState.config.personalization.ui_language);
            const nodeName =
              afterState.nodes.find((n) => n.id === trimmedId)?.name ??
              afterState.runtime.active_node_name ??
              trimmedId;
            const mergedSnap = afterState.probes[trimmedId] ?? rawSnap;
            const hint = afterState.runtime.node_health_hints?.[trimmedId];
            const testedAt =
              mergedSnap?.per_probe_tested_at?.builtin_latency ??
              mergedSnap?.tested_at ??
              new Date().toISOString();

            if (mergedSnap && mergedSnap.ok && mergedSnap.latency_ms !== null) {
              const jitterText = formatJitterLabel(mergedSnap.jitter_ms);
              core.updateBgTasks((bg) => ({
                ...bg,
                home: {
                  ...bg.home,
                  lastActiveNodeProbe: {
                    nodeId: trimmedId,
                    ok: true,
                    latencyMs: mergedSnap.latency_ms,
                    jitterMs: mergedSnap.jitter_ms,
                    testedAt,
                    failureCategory: null,
                  },
                },
              }));
              core.pushToast(
                `${nodeName}: ${Math.round(mergedSnap.latency_ms)} ms${jitterText ? ` (${jitterText})` : ""}`,
                "ok"
              );
            } else {
              const rawErr =
                !res.core_available
                  ? (res.errors[0] ?? "mihomo binary not ready")
                  : (res.errors[0] ?? null);
              const category = classifyProbeFailureReason(mergedSnap, rawErr, hint);
              const reason = formatProbeFailureCategory(category, lang);
              core.updateBgTasks((bg) => ({
                ...bg,
                home: {
                  ...bg.home,
                  lastActiveNodeProbe: {
                    nodeId: trimmedId,
                    ok: false,
                    latencyMs: null,
                    jitterMs: null,
                    testedAt,
                    failureCategory: category,
                  },
                },
              }));
              core.pushToast(`${nodeName} · ${reason}`, "warn");
            }
          } catch (err) {
            core.flushProbeBatch();
            const afterState = core.getState();
            const lang = normalizeUiLanguage(afterState.config.personalization.ui_language);
            const rawErr = formatErrorMessage(err);
            const category = classifyProbeFailureReason(
              afterState.probes[trimmedId],
              rawErr,
              afterState.runtime.node_health_hints?.[trimmedId]
            );
            const reason = formatProbeFailureCategory(category, lang);
            core.updateBgTasks((bg) => ({
              ...bg,
              home: {
                ...bg.home,
                lastActiveNodeProbe: {
                  nodeId: trimmedId,
                  ok: false,
                  latencyMs: null,
                  jitterMs: null,
                  testedAt: new Date().toISOString(),
                  failureCategory: category,
                },
              },
            }));
            core.pushToast(reason, "warn");
          } finally {
            core.updateBgTasks((bg) => ({
              ...bg,
              probeLocalStarting: false,
              home: {
                ...bg.home,
                probingActiveNode: false,
              },
            }));
          }
        },
        { mascot: "searching" }
      );
    },
  };

  return {
    actions,
    dispose(): void {
      clearPreviewProbeTimer();
      previewProbeCancelled = true;
      previewProbeFinishResolve?.();
      previewProbeFinishResolve = null;
    },
  };
}
