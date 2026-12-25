import {
  type CoreRuntimeInfo,
  type ProxyMode,
  type TunServiceStatusDto,
  catcloudApi,
  formatErrorMessage,
  isTauriEnv,
} from "../../api/tauri";
import { formatI18nTemplate, getUiDictSync, normalizeUiLanguage } from "../../i18n";
import { resolveAuthoritativeActiveGroup } from "../../utils/groupRole";
import { resolvePlatformOs } from "../../utils/platform";
import { isRealWinDivertActive } from "../../utils/preaccelStatus";
import { formatNodeDisplayName } from "../../utils/regions";
import { formatGroupDisplayName } from "../../utils/releaseUrl";
import {
  type StoreCore,
  alignConfigWithRuntimeTun,
  hasPrimaryRouteIdentityChanged,
  isRuntimeVersionRegressed,
  mergeGroupsPreservingLocalEdits,
  mergeIncomingAppConfig,
  sanitizeRuntimeTopology,
} from "../core";
import { buildPendingExitIp } from "../types";

function mergeServiceStatusIntoRuntime(
  runtime: CoreRuntimeInfo,
  svc: TunServiceStatusDto,
  serviceModeEnabled: boolean
): CoreRuntimeInfo {
  const serviceOperational = svc.can_operate_tun ?? svc.status === "running";
  const serviceActive = serviceOperational && serviceModeEnabled;
  const nextPrivilegeSource = serviceActive
    ? "service"
    : runtime.tun_privilege_source === "service"
      ? "none"
      : runtime.tun_privilege_source;
  const nextAdminReady = serviceActive
    ? true
    : runtime.tun_privilege_source === "elevated_process" ||
        runtime.tun_privilege_source === "linux_cap"
      ? runtime.tun_admin_ready
      : false;
  const nextNeedsElevation = serviceActive
    ? false
    : Boolean(runtime.tun_configured) && !nextAdminReady && !runtime.tun_enabled;
  return {
    ...runtime,
    tun_service_status: svc.status,
    tun_service_available: svc.service_available,
    tun_service_version: svc.service_version,
    service_supports_global_preaccel:
      svc.supports_global_preaccel !== undefined
        ? Boolean(svc.supports_global_preaccel) && serviceOperational
        : runtime.service_supports_global_preaccel,
    tun_privilege_source: nextPrivilegeSource,
    tun_admin_ready: nextAdminReady,
    tun_needs_elevation: nextNeedsElevation,
  };
}

export interface RefreshRuntimeOptions {
  /** Re-read once on version/identity staleness instead of backfilling an older snapshot. */
  retryOnStale?: boolean;
  /** Refuse to overwrite primary route identity when the refresh originated from a non-primary edit. */
  preservePrimaryIdentity?: boolean;
  /** Optional primary route operation epoch that must still be current when readback lands. */
  expectedRouteOpSeq?: number;
}

export function createProxyCoreActions(core: StoreCore) {
  let runtimeReadSeq = 0;

  function getDict() {
    return getUiDictSync(
      normalizeUiLanguage(core.getState().config.personalization.ui_language)
    );
  }

  function openTunAdminPrompt(reason: string | null = null): void {
    // A-P1-2: Never overwrite or reset busy while a UAC/service operation is in flight.
    if (core.getState().tunAdminPromptBusy) {
      return;
    }
    core.setState((prev) => ({
      ...prev,
      tunAdminPromptOpen: true,
      tunAdminPromptBusy: false,
      tunAdminPromptReason: reason?.trim() || null,
    }));
  }

  async function refreshRuntime(
    options?: RefreshRuntimeOptions
  ): Promise<CoreRuntimeInfo | null> {
    const fetchOnce = async (attempt: number): Promise<CoreRuntimeInfo | null> => {
      const myReadSeq = ++runtimeReadSeq;
      const startRuntimeVer = core.getDomainVersion("runtime");
      const startRouteOpSeq = core.getPrimaryRouteOpSeq();
      if (
        options?.expectedRouteOpSeq !== undefined &&
        startRouteOpSeq !== options.expectedRouteOpSeq
      ) {
        return core.getState().runtime;
      }
      try {
        const nextRuntime = await catcloudApi.getRuntimeInfo();
        const sanitizedRuntime = sanitizeRuntimeTopology(nextRuntime);
        const latestRuntime = core.getState().runtime;
        const supersededByNewerRead = myReadSeq !== runtimeReadSeq;
        const verAdvanced = core.getDomainVersion("runtime") !== startRuntimeVer;
        const opSeqAdvanced =
          core.getPrimaryRouteOpSeq() !== startRouteOpSeq ||
          (options?.expectedRouteOpSeq !== undefined &&
            core.getPrimaryRouteOpSeq() !== options.expectedRouteOpSeq);
        const versionRegressed = isRuntimeVersionRegressed(latestRuntime, sanitizedRuntime);
        const unexpectedPrimaryShift =
          Boolean(options?.preservePrimaryIdentity) &&
          hasPrimaryRouteIdentityChanged(latestRuntime, sanitizedRuntime);

        if (supersededByNewerRead) {
          return core.getState().runtime;
        }
        if (verAdvanced || opSeqAdvanced || versionRegressed || unexpectedPrimaryShift) {
          if (
            options?.retryOnStale &&
            attempt < 1 &&
            !opSeqAdvanced &&
            options.expectedRouteOpSeq === undefined
          ) {
            return fetchOnce(attempt + 1);
          }
          // Stale readback: never backfill older runtime over a newer authoritative state.
          return core.getState().runtime;
        }

        const wasRunning = latestRuntime.running;
        if (wasRunning && !sanitizedRuntime.running) {
          core.recordTrafficStopSample(true);
        } else if (!wasRunning && sanitizedRuntime.running) {
          core.resetTrafficSession(true);
        }
        core.setState((prev) => ({
          ...prev,
          config: alignConfigWithRuntimeTun(prev.config, sanitizedRuntime),
          runtime: sanitizedRuntime,
          globalPreAccel: {
            ...prev.globalPreAccel,
            running: sanitizedRuntime.global_preaccel_active ?? prev.globalPreAccel.running,
            mode: sanitizedRuntime.global_preaccel_mode ?? prev.globalPreAccel.mode,
            is_windivert_active:
              sanitizedRuntime.global_windivert_active ?? prev.globalPreAccel.is_windivert_active,
            socks_port:
              sanitizedRuntime.global_preaccel_socks_port !== undefined
                ? sanitizedRuntime.global_preaccel_socks_port
                : prev.globalPreAccel.socks_port,
            service_supports_global_preaccel:
              sanitizedRuntime.service_supports_global_preaccel !== undefined
                ? sanitizedRuntime.service_supports_global_preaccel
                : prev.globalPreAccel.service_supports_global_preaccel,
          },
        }));
        return sanitizedRuntime;
      } catch {
        return null;
      }
    };

    return fetchOnce(0);
  }

  return {
    refreshRuntime,

    async dismissAppError(): Promise<void> {
      core.setState((prev) => ({
        ...prev,
        runtime: {
          ...prev.runtime,
          last_error: null,
        },
      }));
      try {
        const nextRuntime = await catcloudApi.dismissAppError();
        core.setState((prev) => ({
          ...prev,
          runtime: nextRuntime,
        }));
      } catch {
        // Optimistic dismissal already cleared the banner in UI
      }
    },

    async selectSingleNode(nodeId: string): Promise<void> {
      const opSeq = core.nextPrimaryRouteOpSeq();
      try {
        const rt = await catcloudApi.selectSingleNode(nodeId);
        if (opSeq !== core.getPrimaryRouteOpSeq()) {
          // Superseded by a newer primary route selection/switch; never roll back store.
          return;
        }
        const matchedNode = core.getState().nodes.find((n) => n.id === nodeId);
        const nextNodeId = rt.active_node_id || nodeId;
        const nextRuntime = sanitizeRuntimeTopology({
          ...rt,
          route_mode: "single",
          active_node_id: nextNodeId,
          active_node_name: rt.active_node_name || matchedNode?.name || nodeId,
        });
        core.invalidateExitIpRequests();
        core.setState((prev) => ({
          ...prev,
          runtime: nextRuntime,
          exitIp: buildPendingExitIp(nextRuntime.running),
        }));
        core.pushToast(
          `已切换为单节点模式：${formatNodeDisplayName(nextRuntime.active_node_name)}`,
          "ok"
        );
      } catch (err) {
        if (opSeq !== core.getPrimaryRouteOpSeq()) return;
        core.pushToast(`切换单节点失败：${formatErrorMessage(err)}`, "warn");
      }
    },

    async setActiveGroup(groupId: string): Promise<void> {
      const opSeq = core.nextPrimaryRouteOpSeq();
      try {
        const rt = await catcloudApi.setActiveGroup(groupId);
        if (opSeq !== core.getPrimaryRouteOpSeq()) {
          // Superseded by a newer primary route selection/switch; never roll back store.
          return;
        }
        const nextRuntime = sanitizeRuntimeTopology({
          ...rt,
          route_mode: "group",
        });
        core.invalidateExitIpRequests();
        core.setState((prev) => ({
          ...prev,
          runtime: nextRuntime,
          exitIp: buildPendingExitIp(nextRuntime.running),
        }));
        core.pushToast(
          `已切换当前分组：${formatGroupDisplayName(nextRuntime.active_group_name)}`,
          "ok"
        );
      } catch (err) {
        if (opSeq !== core.getPrimaryRouteOpSeq()) return;
        core.pushToast(`切换分组失败：${formatErrorMessage(err)}`, "warn");
      }
    },

    async selectGroupNode(
      groupId: string,
      nodeId: string,
      closeOld = true,
      activateGroup?: boolean
    ): Promise<boolean> {
      const state = core.getState();
      const targetGroup = state.groups.find((g) => g.id === groupId);
      const isTargetCurrentPrimaryGroup =
        state.runtime.route_mode === "group" &&
        Boolean(state.runtime.active_group_id) &&
        state.runtime.active_group_id === groupId;
      const keepPrimaryUnchanged =
        activateGroup === false ||
        (activateGroup === undefined &&
          Boolean(targetGroup?.independent_routing) &&
          !isTargetCurrentPrimaryGroup);
      const groupOpSeq = core.nextGroupRouteOpSeq(groupId);
      const primaryOpSeq = keepPrimaryUnchanged ? null : core.nextPrimaryRouteOpSeq();

      try {
        const res = await catcloudApi.selectGroupNode(
          groupId,
          nodeId,
          closeOld,
          keepPrimaryUnchanged ? false : activateGroup
        );
        const resolvedGroupId = res.group_id || groupId;
        const isLatestGroupOp = groupOpSeq === core.getGroupRouteOpSeq(resolvedGroupId);

        if (keepPrimaryUnchanged) {
          // Non-primary independent group / front relay pool edit: update only this group by ID
          // and NEVER overwrite primary runtime with an ungated full `getRuntimeInfo()` readback.
          if (isLatestGroupOp) {
            core.setState((prev) => ({
              ...prev,
              groups: prev.groups.map((g) =>
                g.id === resolvedGroupId ? { ...g, active_node_id: res.active_node_id } : g
              ),
            }));
          }

          const latestState = core.getState();
          const latestRt = latestState.runtime;
          const isNowPrimaryGroup =
            latestRt.route_mode === "group" &&
            Boolean(latestRt.active_group_id) &&
            latestRt.active_group_id === resolvedGroupId;
          const activeNode = latestRt.active_node_id
            ? latestState.nodes.find((n) => n.id === latestRt.active_node_id)
            : undefined;
          const isCurrentPrimaryFrontRelay =
            latestRt.active_chain_topology?.relay_group_id === resolvedGroupId ||
            (activeNode?.chain_dialer?.kind === "group" &&
              activeNode.chain_dialer.group_id === resolvedGroupId);

          if (isNowPrimaryGroup || isCurrentPrimaryFrontRelay) {
            await refreshRuntime({
              retryOnStale: true,
              preservePrimaryIdentity: !isNowPrimaryGroup,
            });
          }

          const formattedNodeName = formatNodeDisplayName(res.active_node_name);
          const currentGroup =
            core.getState().groups.find((g) => g.id === resolvedGroupId) ?? targetGroup;
          const currentRt = core.getState().runtime;
          if (!isNowPrimaryGroup && currentGroup) {
            const formattedGroupName = formatGroupDisplayName(currentGroup.name);
            const primaryLabel =
              currentRt.route_mode === "single" ? "单节点主路由保持不变" : "主兜底组保持不变";
            const toastMsg = currentGroup.independent_routing
              ? `已将独立分流组「${formattedGroupName}」出口切至：${formattedNodeName}（${primaryLabel}）`
              : `已将前置池「${formattedGroupName}」切至：${formattedNodeName}（主路由保持不变）`;
            core.pushToast(toastMsg, "ok");
          } else {
            core.pushToast(`已切换至：${formattedNodeName}`, "ok");
          }
          return true;
        }

        const isLatestPrimaryOp =
          primaryOpSeq !== null && primaryOpSeq === core.getPrimaryRouteOpSeq();
        if (!isLatestPrimaryOp) {
          // Superseded by a newer primary route selection/switch; never touch primary runtime or exitIp.
          if (isLatestGroupOp) {
            core.setState((prev) => ({
              ...prev,
              groups: prev.groups.map((g) =>
                g.id === resolvedGroupId ? { ...g, active_node_id: res.active_node_id } : g
              ),
            }));
          }
          return true;
        }

        core.invalidateExitIpRequests();
        core.setState((prev) => {
          const prevTopo = prev.runtime.active_chain_topology;
          const nextTopo =
            prevTopo && prevTopo.node_id === res.active_node_id ? prevTopo : null;
          const matchedGroup =
            prev.groups.find((g) => g.id === resolvedGroupId) ?? targetGroup;
          return {
            ...prev,
            runtime: sanitizeRuntimeTopology({
              ...prev.runtime,
              route_mode: "group",
              active_group_id: resolvedGroupId,
              active_group_name: matchedGroup?.name ?? prev.runtime.active_group_name,
              active_node_id: res.active_node_id,
              active_node_name: res.active_node_name,
              active_node_region: res.active_node_region,
              active_node_latency_ms: res.latency_ms,
              active_node_up_mbps: res.up_mbps,
              active_chain_topology: nextTopo,
            }),
            exitIp: buildPendingExitIp(prev.runtime.running),
            groups: isLatestGroupOp
              ? prev.groups.map((g) =>
                  g.id === resolvedGroupId ? { ...g, active_node_id: res.active_node_id } : g
                )
              : prev.groups,
          };
        });

        await refreshRuntime({ expectedRouteOpSeq: primaryOpSeq });
        core.pushToast(`已切换至：${formatNodeDisplayName(res.active_node_name)}`, "ok");
        return true;
      } catch (err) {
        if (primaryOpSeq === null || primaryOpSeq === core.getPrimaryRouteOpSeq()) {
          core.pushToast(`切换节点失败：${formatErrorMessage(err)}`, "warn");
        }
        return false;
      }
    },

    async setProxyMode(mode: ProxyMode): Promise<void> {
      const opSeq = core.nextPrimaryRouteOpSeq();
      try {
        const applied = await catcloudApi.setProxyMode(mode);
        if (opSeq !== core.getPrimaryRouteOpSeq()) {
          return;
        }
        const labelMap: Record<ProxyMode, string> = {
          rule: "规则模式",
          global: "全局模式",
          direct: "直连模式",
        };
        core.invalidateExitIpRequests();
        core.setState((prev) => ({
          ...prev,
          config: { ...prev.config, proxy_mode: applied },
          runtime: sanitizeRuntimeTopology({
            ...prev.runtime,
            proxy_mode: applied,
            ...(applied === "direct"
              ? {
                  active_chain_topology: null,
                  preaccel_active: false,
                }
              : {}),
          }),
          exitIp: buildPendingExitIp(prev.runtime.running),
        }));
        core.pushToast(`已切换至${labelMap[applied]}`, "ok");
        if (applied !== "direct") {
          void refreshRuntime({ expectedRouteOpSeq: opSeq });
        }
      } catch (err) {
        if (opSeq !== core.getPrimaryRouteOpSeq()) return;
        core.pushToast(`切换代理模式失败：${formatErrorMessage(err)}`, "warn");
      }
    },

    async toggleSystemProxy(next?: boolean, silent = false): Promise<boolean> {
      const target = next ?? !core.getState().runtime.system_proxy_enabled;
      try {
        const applied = await catcloudApi.toggleSystemProxy(target);
        core.setState((prev) => ({
          ...prev,
          config: { ...prev.config, system_proxy_enabled: applied },
          runtime: { ...prev.runtime, system_proxy_enabled: applied },
        }));
        if (!silent) {
          core.pushToast(applied ? "系统代理已开启" : "系统代理已关闭", applied ? "ok" : "info");
        }
        return true;
      } catch (err) {
        core.pushToast(`切换系统代理失败：${formatErrorMessage(err)}`, "warn");
        return false;
      }
    },

    openTunAdminPrompt,

    closeTunAdminPrompt(): void {
      core.setState((prev) => {
        if (prev.tunAdminPromptBusy) return prev;
        return prev.tunAdminPromptOpen
          ? {
              ...prev,
              tunAdminPromptOpen: false,
              tunAdminPromptBusy: false,
              tunAdminPromptReason: null,
            }
          : prev;
      });
    },

    async refreshTunServiceStatus(): Promise<TunServiceStatusDto | null> {
      try {
        const svc = await catcloudApi.getTunServiceStatus();
        core.setState((prev) => ({
          ...prev,
          runtime: mergeServiceStatusIntoRuntime(
            prev.runtime,
            svc,
            Boolean(prev.config.tun_service_mode)
          ),
        }));
        return svc;
      } catch {
        return null;
      }
    },

    async installTunServiceForTun(enableTun = true): Promise<boolean> {
      if (core.getState().tunAdminPromptBusy) return false;
      core.setState((prev) => ({ ...prev, tunAdminPromptBusy: true }));
      try {
        const res = await catcloudApi.installTunService(enableTun);
        const dict = getDict();
        const mergedRuntime = res.service_status
          ? {
              ...res.runtime,
              tun_service_status: res.runtime.tun_service_status ?? res.service_status.status,
              tun_service_available:
                res.runtime.tun_service_available ?? res.service_status.service_available,
              tun_service_version:
                res.runtime.tun_service_version !== undefined
                  ? res.runtime.tun_service_version
                  : res.service_status.service_version,
              service_supports_global_preaccel:
                res.runtime.service_supports_global_preaccel !== undefined
                  ? res.runtime.service_supports_global_preaccel
                  : Boolean(res.service_status.supports_global_preaccel) &&
                    (res.service_status.can_operate_tun ?? res.service_status.status === "running"),
            }
          : res.runtime;

        if (res.cancelled) {
          core.setState((prev) => ({
            ...prev,
            runtime: mergedRuntime ?? prev.runtime,
            tunAdminPromptOpen: false,
            tunAdminPromptBusy: false,
            tunAdminPromptReason: null,
          }));
          core.pushToast(dict.tunService.installCancelledToast, "info");
          return false;
        }

        const [latestCfg, latestGlobal] = await Promise.all([
          catcloudApi.getConfig().catch(() => null),
          catcloudApi.getGlobalPreAccelStatus().catch(() => null),
        ]);

        if (res.installed && res.tun_enabled) {
          core.setState((prev) => {
            const nextCfg = latestCfg
              ? mergeIncomingAppConfig(latestCfg, prev.config)
              : prev.config;
            return {
              ...prev,
              config: alignConfigWithRuntimeTun(nextCfg, mergedRuntime),
              runtime: mergedRuntime,
              globalPreAccel: latestGlobal ?? prev.globalPreAccel,
              tunAdminPromptOpen: false,
              tunAdminPromptBusy: false,
              tunAdminPromptReason: null,
            };
          });
          core.pushToast(dict.tunService.installAndEnabledToast, "ok", 4500);
          return true;
        }

        if (res.installed && !res.tun_enabled) {
          core.setState((prev) => {
            const nextCfg = latestCfg
              ? mergeIncomingAppConfig(latestCfg, prev.config)
              : prev.config;
            return {
              ...prev,
              config: alignConfigWithRuntimeTun(nextCfg, mergedRuntime),
              runtime: mergedRuntime,
              globalPreAccel: latestGlobal ?? prev.globalPreAccel,
              tunAdminPromptOpen: false,
              tunAdminPromptBusy: false,
              tunAdminPromptReason: null,
            };
          });
          const tunErr = res.tun_error?.trim();
          if (tunErr) {
            core.pushToast(
              formatI18nTemplate(dict.tunService.installedButTunFailedToast, {
                error: tunErr,
              }),
              "warn",
              5200
            );
          } else if (!enableTun) {
            core.pushToast(dict.tunService.installedReadyToast, "ok", 4000);
          } else {
            core.pushToast(dict.tunService.installedTunPendingToast, "info", 4200);
          }
          return true;
        }

        core.setState((prev) => ({
          ...prev,
          runtime: mergedRuntime ?? prev.runtime,
          tunAdminPromptBusy: false,
        }));
        const detail =
          res.tun_error?.trim() ||
          res.service_status?.detail?.trim() ||
          dict.updateModal.unknownErrorFallback;
        core.pushToast(
          formatI18nTemplate(dict.tunService.installFailedToast, { error: detail }),
          "warn",
          4800
        );
        return false;
      } catch (err) {
        const dict = getDict();
        core.setState((prev) => ({ ...prev, tunAdminPromptBusy: false }));
        core.pushToast(
          formatI18nTemplate(dict.tunService.installFailedToast, {
            error: formatErrorMessage(err),
          }),
          "warn",
          4800
        );
        return false;
      }
    },

    async uninstallTunService(): Promise<boolean> {
      if (core.getState().tunAdminPromptBusy) return false;
      core.setState((prev) => ({ ...prev, tunAdminPromptBusy: true }));
      try {
        const res = await catcloudApi.uninstallTunService();
        const dict = getDict();
        const [latestCfg, latestGlobal] = await Promise.all([
          catcloudApi.getConfig().catch(() => null),
          catcloudApi.getGlobalPreAccelStatus().catch(() => null),
        ]);
        const mergedRuntime = res.service_status
          ? {
              ...res.runtime,
              tun_service_status: res.runtime.tun_service_status ?? res.service_status.status,
              tun_service_available:
                res.runtime.tun_service_available ?? res.service_status.service_available,
              tun_service_version:
                res.runtime.tun_service_version !== undefined
                  ? res.runtime.tun_service_version
                  : res.service_status.service_version,
              service_supports_global_preaccel:
                res.runtime.service_supports_global_preaccel !== undefined
                  ? res.runtime.service_supports_global_preaccel
                  : Boolean(res.service_status.supports_global_preaccel) &&
                    (res.service_status.can_operate_tun ?? res.service_status.status === "running"),
            }
          : res.runtime;

        core.setState((prev) => {
          const nextCfg = latestCfg
            ? mergeIncomingAppConfig(latestCfg, prev.config)
            : prev.config;
          return {
            ...prev,
            config: alignConfigWithRuntimeTun(nextCfg, mergedRuntime),
            runtime: mergedRuntime,
            globalPreAccel: latestGlobal ?? prev.globalPreAccel,
            tunAdminPromptBusy: false,
          };
        });

        if (res.cancelled) {
          core.pushToast(dict.tunService.uninstallCancelledToast, "info");
          return false;
        }
        if (res.uninstalled) {
          core.pushToast(dict.tunService.uninstallSuccessToast, "ok", 4000);
          return true;
        }
        const detail =
          res.service_status?.detail?.trim() || dict.updateModal.unknownErrorFallback;
        core.pushToast(
          formatI18nTemplate(dict.tunService.uninstallFailedToast, { error: detail }),
          "warn",
          4800
        );
        return false;
      } catch (err) {
        const dict = getDict();
        core.setState((prev) => ({ ...prev, tunAdminPromptBusy: false }));
        core.pushToast(
          formatI18nTemplate(dict.tunService.uninstallFailedToast, {
            error: formatErrorMessage(err),
          }),
          "warn",
          4800
        );
        return false;
      }
    },

    async relaunchAsAdminForTun(): Promise<boolean> {
      const state = core.getState();
      if (state.tunAdminPromptBusy) return false;
      const os = resolvePlatformOs(state.runtime.os_label);
      core.setState((prev) => ({ ...prev, tunAdminPromptBusy: true }));
      try {
        const launched = await catcloudApi.relaunchAsAdmin(true);
        if (launched) {
          if (!isTauriEnv()) {
            const [cfg, rt] = await Promise.all([
              catcloudApi.getConfig(),
              catcloudApi.getRuntimeInfo(),
            ]);
            core.setState((prev) => ({
              ...prev,
              config: cfg,
              runtime: rt,
              tunAdminPromptOpen: false,
              tunAdminPromptBusy: false,
              tunAdminPromptReason: null,
            }));
            core.pushToast("演示模式：已模拟完成提权并开启虚拟网卡", "ok");
          } else if (os === "linux") {
            const [cfgRes, rtRes] = await Promise.allSettled([
              catcloudApi.getConfig(),
              catcloudApi.getRuntimeInfo(),
            ]);
            core.setState((prev) => ({
              ...prev,
              config:
                cfgRes.status === "fulfilled"
                  ? mergeIncomingAppConfig(cfgRes.value, prev.config)
                  : prev.config,
              runtime: rtRes.status === "fulfilled" ? rtRes.value : prev.runtime,
              tunAdminPromptOpen: false,
              tunAdminPromptBusy: false,
              tunAdminPromptReason: null,
            }));
            core.pushToast("已为代理核心授予网络权限，虚拟网卡已就绪", "ok", 4000);
          } else {
            core.setState((prev) => ({
              ...prev,
              tunAdminPromptOpen: false,
              tunAdminPromptBusy: false,
              tunAdminPromptReason: null,
            }));
            core.pushToast(
              os === "macos"
                ? "已发起系统安全授权，正在开启虚拟网卡…"
                : "已拉起管理员实例，正在接管并开启虚拟网卡…",
              "ok"
            );
          }
          return true;
        }
        core.setState((prev) => ({
          ...prev,
          tunAdminPromptOpen: false,
          tunAdminPromptBusy: false,
          tunAdminPromptReason: null,
        }));
        core.pushToast("已取消系统授权，虚拟网卡未开启", "info");
        return false;
      } catch (err) {
        core.setState((prev) => ({ ...prev, tunAdminPromptBusy: false }));
        core.pushToast(
          os === "linux"
            ? `授予核心网络权限失败：${formatErrorMessage(err)}`
            : `系统授权启动失败：${formatErrorMessage(err)}`,
          "warn"
        );
        return false;
      }
    },

    async toggleTun(next?: boolean, silent = false): Promise<boolean> {
      const state = core.getState();
      const target =
        next !== undefined
          ? next
          : state.runtime.tun_needs_elevation
            ? true
            : !state.runtime.tun_enabled;
      if (target && state.runtime.tun_admin_ready === false) {
        const os = resolvePlatformOs(state.runtime.os_label);
        if (os === "windows") {
          // A-P1-2: Live-probe service status before prompting so a service installed via CLI
          // bypasses the stale cached prompt and enables TUN immediately in place.
          try {
            const svc = await catcloudApi.getTunServiceStatus();
            const serviceModeEnabled = Boolean(core.getState().config.tun_service_mode);
            const serviceOperational = svc.can_operate_tun ?? svc.status === "running";
            if (serviceOperational && serviceModeEnabled) {
              const freshRuntime = await catcloudApi.getRuntimeInfo().catch(() => null);
              core.setState((prev) => {
                const useSvc = Boolean(prev.config.tun_service_mode);
                const nextRuntime = freshRuntime
                  ? mergeServiceStatusIntoRuntime(freshRuntime, svc, useSvc)
                  : mergeServiceStatusIntoRuntime(prev.runtime, svc, useSvc);
                return {
                  ...prev,
                  config: alignConfigWithRuntimeTun(prev.config, nextRuntime),
                  runtime: nextRuntime,
                };
              });
            } else {
              core.setState((prev) => ({
                ...prev,
                runtime: mergeServiceStatusIntoRuntime(
                  prev.runtime,
                  svc,
                  Boolean(prev.config.tun_service_mode)
                ),
              }));
              openTunAdminPrompt(null);
              return false;
            }
          } catch {
            openTunAdminPrompt(null);
            return false;
          }
        } else {
          openTunAdminPrompt(null);
          return false;
        }
      }
      try {
        const applied = await catcloudApi.toggleTun(target);
        core.setState((prev) => {
          const nextConfigured = target ? applied || prev.config.tun_enabled : false;
          const nextEffective = target ? applied : false;
          const nextNeedsElevation =
            nextConfigured && !prev.runtime.tun_admin_ready && !nextEffective;
          return {
            ...prev,
            config: { ...prev.config, tun_enabled: nextConfigured },
            runtime: {
              ...prev.runtime,
              tun_enabled: nextEffective,
              tun_configured: nextConfigured,
              tun_needs_elevation: nextNeedsElevation,
            },
          };
        });
        if (!silent) {
          core.pushToast(
            target && applied ? "虚拟网卡已开启" : "虚拟网卡已关闭",
            target && applied ? "ok" : "info"
          );
        }
        return true;
      } catch (err) {
        const msg = formatErrorMessage(err);
        const adminPrefix = "NEEDS_ADMIN:";
        const adminIdx = msg.indexOf(adminPrefix);
        if (target && adminIdx >= 0) {
          const detail = msg.slice(adminIdx + adminPrefix.length).trim() || null;
          core.setState((prev) => ({
            ...prev,
            runtime: {
              ...prev.runtime,
              tun_admin_ready: false,
              tun_enabled: false,
              tun_privilege_source:
                prev.runtime.tun_privilege_source === "service"
                  ? "none"
                  : prev.runtime.tun_privilege_source,
              tun_needs_elevation: Boolean(prev.runtime.tun_configured ?? prev.config.tun_enabled),
            },
            ...(prev.tunAdminPromptBusy
              ? {}
              : {
                  tunAdminPromptOpen: true,
                  tunAdminPromptBusy: false,
                  tunAdminPromptReason: detail,
                }),
          }));
          return false;
        }
        core.pushToast(`切换虚拟网卡失败：${msg}`, "warn");
        return false;
      }
    },

    async disableAllProxyAndStopCore(): Promise<boolean> {
      core.nextPrimaryRouteOpSeq();
      try {
        const nextRt = await catcloudApi.disableAllProxyAndStopCore();
        core.recordTrafficStopSample(true);

        const nextGlobal = await catcloudApi.getGlobalPreAccelStatus().catch(() => null);
        core.setState((prev) => ({
          ...prev,
          config: {
            ...prev.config,
            system_proxy_enabled: nextRt.system_proxy_enabled,
            tun_enabled:
              typeof nextRt.tun_configured === "boolean"
                ? nextRt.tun_configured
                : prev.config.tun_enabled,
          },
          runtime: nextRt,
          globalPreAccel: nextGlobal ?? prev.globalPreAccel,
          exitIp: buildPendingExitIp(nextRt.running),
        }));

        const realWinDivert = isRealWinDivertActive(
          nextRt,
          nextGlobal ?? core.getState().globalPreAccel
        );
        core.pushToast(
          realWinDivert
            ? "已关闭猫猫代理并停止主核（全局国内提速继续运行中）"
            : "已关闭代理并停止核心，释放内存与本地端口",
          "info"
        );
        return true;
      } catch (err) {
        core.pushToast(`关闭代理并停止核心失败：${formatErrorMessage(err)}`, "warn", 4200);
        return false;
      }
    },

    async enableProxyPower(): Promise<CoreRuntimeInfo> {
      core.nextPrimaryRouteOpSeq();
      try {
        const nextRt = await catcloudApi.enableProxyPower();
        const [cfgRes, globalRes] = await Promise.allSettled([
          catcloudApi.getConfig(),
          catcloudApi.getGlobalPreAccelStatus(),
        ]);
        core.setState((prev) => {
          const baseCfg =
            cfgRes.status === "fulfilled"
              ? mergeIncomingAppConfig(cfgRes.value, prev.config)
              : {
                  ...prev.config,
                  system_proxy_enabled: nextRt.system_proxy_enabled,
                  tun_enabled:
                    typeof nextRt.tun_configured === "boolean"
                      ? nextRt.tun_configured
                      : nextRt.tun_enabled,
                };
          return {
            ...prev,
            config: alignConfigWithRuntimeTun(baseCfg, nextRt),
            runtime: nextRt,
            globalPreAccel:
              globalRes.status === "fulfilled" ? globalRes.value : prev.globalPreAccel,
            exitIp: buildPendingExitIp(nextRt.running),
          };
        });
        if (nextRt.tun_enabled && nextRt.system_proxy_enabled) {
          core.pushToast("已开启代理（虚拟网卡 + 系统代理）", "ok");
        } else if (nextRt.tun_enabled) {
          core.pushToast("已开启代理（虚拟网卡已恢复）", "ok");
        } else if (nextRt.system_proxy_enabled) {
          core.pushToast("已开启系统代理", "ok");
        }
        return nextRt;
      } catch (err) {
        core.pushToast(`开启代理失败：${formatErrorMessage(err)}`, "warn", 4200);
        throw err;
      }
    },

    async switchNextBestNode(): Promise<void> {
      const state = core.getState();
      const isSingleMode = state.runtime.route_mode === "single";
      const authoritativeGroup = isSingleMode
        ? null
        : resolveAuthoritativeActiveGroup(state.groups, state.runtime);
      if (!isSingleMode && !authoritativeGroup) {
        core.pushToast(
          state.groups.length === 0
            ? "当前暂无可用多选组，请先在「智能多选组」中创建"
            : "当前主路由分组待同步，请稍候或重新选择主分组",
          "warn"
        );
        void refreshRuntime({ retryOnStale: true });
        return;
      }

      const startGroupId = authoritativeGroup?.id ?? "";
      const targetId = isSingleMode ? "single" : startGroupId;
      const opSeq = core.nextPrimaryRouteOpSeq();
      const groupOpSeq = !isSingleMode && startGroupId ? core.nextGroupRouteOpSeq(startGroupId) : 0;
      const startGroupsVer = core.getDomainVersion("groups");

      core.setState((prev) => ({ ...prev, mascotState: "thinking" }));
      try {
        const res = await catcloudApi.switchNextBestNode(targetId);
        const latestState = core.getState();
        const latestMode = latestState.runtime.route_mode ?? "group";
        const stillSamePrimary = isSingleMode
          ? latestMode === "single"
          : latestMode !== "single" &&
            latestState.runtime.active_group_id === startGroupId;
        const isLatestOp = opSeq === core.getPrimaryRouteOpSeq();

        if (!stillSamePrimary || !isLatestOp) {
          // Cross-group / superseded slow reply: NEVER pull primary runtime or exitIp back to old route.
          core.setState((prev) => {
            const shouldPatchOldGroup =
              !isSingleMode &&
              Boolean(startGroupId) &&
              (res.group_id === startGroupId || !res.group_id) &&
              groupOpSeq === core.getGroupRouteOpSeq(startGroupId) &&
              core.getDomainVersion("groups") === startGroupsVer;
            return {
              ...prev,
              mascotState: prev.mascotState === "thinking" ? "idle" : prev.mascotState,
              groups: shouldPatchOldGroup
                ? prev.groups.map((g) =>
                    g.id === startGroupId
                      ? { ...g, active_node_id: res.active_node_id }
                      : g
                  )
                : prev.groups,
            };
          });
          return;
        }

        core.invalidateExitIpRequests();
        core.setState((prev) => {
          const prevTopo = prev.runtime.active_chain_topology;
          const nextTopo =
            prevTopo && prevTopo.node_id === res.active_node_id ? prevTopo : null;
          const resolvedGroupId = res.group_id || startGroupId;
          return {
            ...prev,
            mascotState: "complete",
            exitIp: buildPendingExitIp(prev.runtime.running),
            runtime: {
              ...prev.runtime,
              ...(isSingleMode
                ? { route_mode: "single" as const }
                : { active_group_id: resolvedGroupId }),
              active_node_id: res.active_node_id,
              active_node_name: res.active_node_name,
              active_node_region: res.active_node_region,
              active_node_latency_ms: res.latency_ms,
              active_node_up_mbps: res.up_mbps,
              active_chain_topology: nextTopo,
            },
            groups: isSingleMode
              ? prev.groups
              : prev.groups.map((g) =>
                  g.id === resolvedGroupId
                    ? { ...g, active_node_id: res.active_node_id }
                    : g
                ),
          };
        });

        void refreshRuntime({ expectedRouteOpSeq: opSeq });

        core.pushToast(
          `已秒切至 ${formatNodeDisplayName(res.active_node_name)}（清理 ${res.closed_connections} 条旧连接）`,
          "ok"
        );
        core.celebrateMascotComplete(4000);
      } catch (err) {
        if (opSeq === core.getPrimaryRouteOpSeq()) {
          core.setState((prev) => ({ ...prev, mascotState: "idle" }));
        }
        core.pushToast(`切换次优节点失败：${formatErrorMessage(err)}`, "warn");
      }
    },

    async runCoreOperation(
      op: "start" | "stop" | "restart" | "reload" | "hotswap",
      binaryPath?: string
    ): Promise<boolean> {
      if (op === "hotswap" && !binaryPath?.trim()) {
        core.pushToast("请先输入内核程序的完整路径", "warn");
        return false;
      }
      const existing = core.inFlightTasks.get("settings:coreOp");
      if (existing) {
        if (core.getState().bgTasks.settings.coreOpBusy !== op) {
          core.pushToast("已有内核操作正在执行，请稍候", "info");
        }
        return existing as Promise<boolean>;
      }
      return core.runInFlight(
        "settings:coreOp",
        async () => {
          core.patchSettingsBg({ coreOpBusy: op });
          try {
            if (op === "reload") {
              const outcome = await catcloudApi.reloadCoreConfig(false);
              const rt = await catcloudApi.getRuntimeInfo();
              core.setState((prev) => ({ ...prev, runtime: rt }));
              if (outcome.rejected || outcome.error) {
                core.pushToast(
                  `热重载未生效：${outcome.error ?? "配置校验未通过"}`,
                  "warn"
                );
                return false;
              }
              core.pushToast("配置已热重载", "ok");
              return true;
            }
            if (op === "hotswap") {
              const res = await catcloudApi.hotSwapCore(binaryPath!.trim());
              const rt = await catcloudApi.getRuntimeInfo();
              core.setState((prev) => ({ ...prev, runtime: rt }));
              const dict = getDict();
              const target = res.version ?? res.binary_path;
              if (res.ok) {
                if (rt.tun_service_status === "core_mismatch") {
                  core.pushToast(
                    formatI18nTemplate(dict.tunService.hotSwapCoreMismatchToast, {
                      target,
                    }),
                    "ok",
                    5600
                  );
                } else {
                  core.pushToast(
                    formatI18nTemplate(dict.tunService.hotSwapSuccessToast, {
                      target,
                    }),
                    "ok"
                  );
                }
              } else {
                core.pushToast(
                  formatI18nTemplate(dict.tunService.hotSwapFailedToast, {
                    error: res.message,
                  }),
                  "warn"
                );
              }
              return Boolean(res.ok);
            }
            const rt =
              op === "start"
                ? await catcloudApi.startCore()
                : op === "stop"
                  ? await catcloudApi.stopCore()
                  : await catcloudApi.restartCore();
            core.nextPrimaryRouteOpSeq();
            core.setState((prev) => ({ ...prev, runtime: rt }));
            const labels = {
              start: "内核已启动",
              stop: "内核已停止",
              restart: "内核已重启",
            };
            core.pushToast(labels[op], "ok");
            return true;
          } catch (err) {
            core.pushToast(
              op === "hotswap"
                ? formatI18nTemplate(getDict().tunService.hotSwapFailedToast, {
                    error: formatErrorMessage(err),
                  })
                : `内核操作失败：${formatErrorMessage(err)}`,
              "warn"
            );
            return false;
          } finally {
            core.patchSettingsBg({ coreOpBusy: null });
          }
        },
        { mascot: "thinking", celebrate: true }
      );
    },

    async refreshAccountGuardStatus(): Promise<void> {
      try {
        const status = await catcloudApi.getAccountGuardStatus();
        core.setState((prev) => ({ ...prev, accountGuard: status }));
      } catch {
        /* ignore transient account guard fetch errors */
      }
    },

    async runAccountGuardNow(): Promise<void> {
      if (core.getState().bgTasks.home.checkingAccountGuard) return;
      core.setState((prev) => ({
        ...prev,
        bgTasks: {
          ...prev.bgTasks,
          home: { ...prev.bgTasks.home, checkingAccountGuard: true },
        },
      }));
      try {
        const status = await catcloudApi.runAccountGuardNow();
        core.setState((prev) => ({ ...prev, accountGuard: status }));
        if (status.state === "switched") {
          core.pushToast(
            status.last_action_summary || getDict().home.accountGuardStateSwitched,
            "warn",
            5200
          );
        } else if (status.state === "risk_alert") {
          core.pushToast(
            status.last_action_summary || getDict().home.accountGuardStateRisk,
            "warn",
            5600
          );
        } else if (status.state === "protected") {
          core.pushToast(getDict().home.accountGuardVerifiedCleanToast, "ok");
        } else if (status.state === "inconclusive") {
          core.pushToast(getDict().home.accountGuardInconclusiveToast, "info");
        }
      } catch (err) {
        core.pushToast(
          formatI18nTemplate(getDict().home.accountGuardCheckFailedToast, {
            error: formatErrorMessage(err),
          }),
          "warn"
        );
      } finally {
        core.setState((prev) => ({
          ...prev,
          bgTasks: {
            ...prev.bgTasks,
            home: { ...prev.bgTasks.home, checkingAccountGuard: false },
          },
        }));
      }
    },

    async switchToCleanNode(): Promise<void> {
      if (core.getState().bgTasks.home.switchingCleanNode) return;
      const opSeq = core.nextPrimaryRouteOpSeq();
      const baselineGroups = core.getState().groups;
      const startGroupsVer = core.getDomainVersion("groups");
      core.setState((prev) => ({
        ...prev,
        bgTasks: {
          ...prev.bgTasks,
          home: { ...prev.bgTasks.home, switchingCleanNode: true },
        },
      }));
      try {
        const res = await catcloudApi.switchToCleanNode();
        const isLatestPrimaryOp = opSeq === core.getPrimaryRouteOpSeq();
        const [rt, guardStatus, groups] = await Promise.all([
          isLatestPrimaryOp ? catcloudApi.getRuntimeInfo().catch(() => null) : Promise.resolve(null),
          catcloudApi.getAccountGuardStatus().catch(() => null),
          catcloudApi.listGroups().catch(() => null),
        ]);
        const stillLatestPrimaryOp = opSeq === core.getPrimaryRouteOpSeq();
        if (stillLatestPrimaryOp) {
          core.invalidateExitIpRequests();
        }
        core.setState((prev) => {
          const nextRuntime =
            stillLatestPrimaryOp && rt && !isRuntimeVersionRegressed(prev.runtime, rt)
              ? sanitizeRuntimeTopology(rt)
              : prev.runtime;
          const nextGroups = groups
            ? core.getDomainVersion("groups") === startGroupsVer
              ? groups
              : mergeGroupsPreservingLocalEdits(baselineGroups, prev.groups, groups).merged
            : prev.groups;
          return {
            ...prev,
            runtime: nextRuntime,
            accountGuard: guardStatus ?? prev.accountGuard,
            groups: nextGroups,
            exitIp: stillLatestPrimaryOp ? buildPendingExitIp(nextRuntime.running) : prev.exitIp,
          };
        });
        core.pushToast(
          formatI18nTemplate(getDict().home.accountGuardSwitchedCleanToast, {
            node: formatNodeDisplayName(res.active_node_name),
            closed: res.closed_connections,
          }),
          "ok",
          4800
        );
      } catch (err) {
        core.pushToast(
          formatI18nTemplate(getDict().home.accountGuardSwitchCleanFailedToast, {
            error: formatErrorMessage(err),
          }),
          "warn"
        );
      } finally {
        core.setState((prev) => ({
          ...prev,
          bgTasks: {
            ...prev.bgTasks,
            home: { ...prev.bgTasks.home, switchingCleanNode: false },
          },
        }));
      }
    },

    async runBackupOperation(
      op: "export" | "import",
      fn: () => Promise<void>
    ): Promise<void> {
      const existing = core.inFlightTasks.get("settings:backupOp");
      if (existing) {
        core.pushToast("正在处理备份导入/导出，请稍候", "info");
        return existing as Promise<void>;
      }
      return core.runInFlight(
        "settings:backupOp",
        async () => {
          core.patchSettingsBg({ backupBusy: op });
          try {
            await fn();
          } finally {
            core.patchSettingsBg({ backupBusy: null });
          }
        },
        { mascot: "typing", celebrate: true }
      );
    },
  };
}
