import { AlertTriangle, Eye, EyeOff, Keyboard, Loader2, RefreshCw, Shield, Trash2, X } from "lucide-react";
import { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import {
  type AppConfig,
  type DomesticImBypassStatusDto,
  type RuntimeInfoDto,
  type TunStackMode,
  catcloudApi,
  formatErrorMessage,
} from "../../api/tauri";
import { AppSelect } from "../../components/AppSelect";
import { formatI18nTemplate, normalizeUiLanguage, useUiDict } from "../../i18n";
import { appActions, useAppSelector } from "../../store/appStore";
import type { PlatformOs } from "../../utils/platform";
import {
  isWinServiceInstalledStatus,
  isWinServiceModeSupported,
  isWinServiceRepairStatus,
  isWinServiceSyncStatus,
} from "../../utils/tunServiceDisplay";
import {
  BTN_CLS,
  Card,
  INPUT_CLS,
  NumericDraftInput,
  SegButtons,
  SwitchRow,
} from "./SettingsPrimitives";
import {
  type ExtendedSettings,
  HOTKEY_LABELS,
  LOG_LEVEL_OPTIONS,
  type LogLevel,
  TRAY_CLICK_OPTIONS,
} from "./settingsPatch";

export interface SystemTabProps {
  draft: AppConfig;
  ext: ExtendedSettings;
  runtime: RuntimeInfoDto;
  platformOs: PlatformOs;
  isWindows: boolean;
  startupPageOptions: { value: string; label: string }[];
  patchDraft: (patch: Partial<AppConfig>) => void;
  patchExt: <K extends keyof ExtendedSettings>(k: K, v: ExtendedSettings[K]) => void;
  onDnsPortChange: (nextPort: number) => void;
}

export function SystemTab({
  draft,
  ext,
  runtime,
  platformOs,
  isWindows,
  startupPageOptions,
  patchDraft,
  patchExt,
  onDnsPortChange,
}: SystemTabProps) {
  const [showSecret, setShowSecret] = useState(false);
  const [confirmUninstallOpen, setConfirmUninstallOpen] = useState(false);
  const [serviceAction, setServiceAction] = useState<"install" | "repair" | "uninstall" | null>(
    null
  );
  const [imBypassStatus, setImBypassStatus] = useState<DomesticImBypassStatusDto | null>(null);
  const [imBypassRefreshing, setImBypassRefreshing] = useState(false);
  const tunAdminPromptBusy = useAppSelector((s) => s.tunAdminPromptBusy);
  const committedServiceMode = useAppSelector((s) => Boolean(s.config.tun_service_mode));
  const uiLang = normalizeUiLanguage(draft.personalization.ui_language);
  const dict = useUiDict(uiLang);

  const serviceStatus = runtime.tun_service_status;
  const winServiceSupported = isWinServiceModeSupported(
    platformOs,
    runtime.tun_service_available,
    serviceStatus
  );
  const winServiceInstalled = isWinServiceInstalledStatus(serviceStatus);
  const showWinServiceRow =
    isWindows &&
    serviceStatus !== "unsupported" &&
    (runtime.tun_service_available !== false || winServiceInstalled);
  const draftServiceMode = Boolean(draft.tun_service_mode);
  const usingAdminFallbackWithRunningService =
    isWindows && serviceStatus === "running" && !committedServiceMode;
  const serviceBusy = tunAdminPromptBusy || serviceAction !== null;

  useEffect(() => {
    if (!isWindows) return;
    void appActions.refreshTunServiceStatus();
  }, [isWindows]);

  useEffect(() => {
    let active = true;
    void catcloudApi
      .getDomesticImBypassStatus()
      .then((res) => {
        if (active) setImBypassStatus(res);
      })
      .catch(() => {
        // Read-only status hint is best-effort and never blocks settings rendering.
      });
    return () => {
      active = false;
    };
  }, [runtime.running, runtime.tun_enabled]);

  const handleRefreshImBypass = async () => {
    if (imBypassRefreshing) return;
    setImBypassRefreshing(true);
    try {
      const res = await catcloudApi.refreshDomesticImBypassCidrs(true);
      setImBypassStatus(res);
      if (res.domains_resolved === 0) {
        appActions.showToast(
          formatI18nTemplate(dict.settings.tunImBypassRefreshEmptyToast, {
            count: String(res.cidr_count),
          }),
          "warn"
        );
      } else if (!res.applied_live && res.message) {
        appActions.showToast(res.message, "warn");
      } else {
        appActions.showToast(
          res.applied_live
            ? formatI18nTemplate(dict.settings.tunImBypassRefreshedLiveToast, {
                count: String(res.cidr_count),
              })
            : formatI18nTemplate(dict.settings.tunImBypassRefreshedToast, {
                count: String(res.cidr_count),
                added: String(res.added_count),
              }),
          "ok"
        );
      }
    } catch (err) {
      appActions.showToast(
        formatI18nTemplate(dict.settings.tunImBypassRefreshFailedToast, {
          error: formatErrorMessage(err),
        }),
        "warn"
      );
    } finally {
      setImBypassRefreshing(false);
    }
  };

  const formatImBypassUpdatedAt = (iso: string | null): string => {
    if (!iso) return "--";
    const dt = new Date(iso);
    if (Number.isNaN(dt.getTime())) return iso.slice(0, 16).replace("T", " ");
    const mm = String(dt.getMonth() + 1).padStart(2, "0");
    const dd = String(dt.getDate()).padStart(2, "0");
    const hh = String(dt.getHours()).padStart(2, "0");
    const min = String(dt.getMinutes()).padStart(2, "0");
    return `${mm}-${dd} ${hh}:${min}`;
  };

  const imBypassStatusLine = !ext.bypassDomesticImTun
    ? dict.settings.tunImBypassStatusDisabled
    : !ext.domesticDirectEnabled
      ? dict.settings.tunImBypassStatusInactive
      : imBypassStatus && imBypassStatus.enabled && !imBypassStatus.effective
        ? dict.settings.tunImBypassStatusNotEffective
        : imBypassStatus && imBypassStatus.cidr_count > 0
          ? formatI18nTemplate(dict.settings.tunImBypassStatusCached, {
              count: String(imBypassStatus.cidr_count),
              time: formatImBypassUpdatedAt(imBypassStatus.updated_at),
            })
          : dict.settings.tunImBypassStatusEmpty;

  useEffect(() => {
    if (!confirmUninstallOpen) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape" && !serviceBusy) {
        setConfirmUninstallOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [confirmUninstallOpen, serviceBusy]);

  const handleInstallOrRepairService = async (
    kind: "install" | "repair",
    enableTun: boolean
  ) => {
    if (serviceBusy) return;
    setServiceAction(kind);
    try {
      await appActions.installTunServiceForTun(enableTun);
    } finally {
      setServiceAction(null);
    }
  };

  const handleConfirmUninstallService = async () => {
    if (serviceBusy) return;
    setServiceAction("uninstall");
    try {
      const ok = await appActions.uninstallTunService();
      if (ok) {
        setConfirmUninstallOpen(false);
      }
    } finally {
      setServiceAction(null);
    }
  };

  const tunSwitchDesc = runtime.tun_needs_elevation
    ? usingAdminFallbackWithRunningService
      ? dict.tunService.modeAdminFallbackDesc
      : winServiceSupported
      ? isWinServiceSyncStatus(serviceStatus)
        ? dict.tunService.descNeedsSync
        : serviceStatus === "stopped"
          ? dict.tunService.descStopped
          : isWinServiceRepairStatus(serviceStatus)
            ? dict.tunService.descRepair
            : dict.tunService.descNeedsSetup
      : "你已勾选虚拟网卡，但当前普通权限未生效"
    : runtime.tun_admin_ready
      ? isWindows && runtime.tun_privilege_source === "service"
        ? dict.tunService.descReady
        : "已具备虚拟网卡网络权限，可接管终端和桌面软件等全部流量"
      : platformOs === "linux"
        ? "需要为代理核心授予网络权限，开启时将弹出系统授权提示（界面保持普通用户）"
        : platformOs === "macos"
          ? "需要 macOS 系统安全授权，开启时将弹出授权指引"
          : usingAdminFallbackWithRunningService
            ? dict.tunService.modeAdminFallbackDesc
            : winServiceSupported
              ? dict.tunService.descSetup
              : "需要管理员权限，开启时将弹出系统授权提示（UAC）";

  const tunSwitchBadgeText = runtime.tun_needs_elevation
    ? usingAdminFallbackWithRunningService
      ? dict.tunService.badgeAdminFallback
      : winServiceSupported
        ? isWinServiceSyncStatus(serviceStatus)
          ? dict.tunService.badgeNeedsSync
          : serviceStatus === "stopped"
            ? dict.tunService.badgeStopped
            : isWinServiceRepairStatus(serviceStatus)
              ? dict.tunService.badgeRepair
              : dict.tunService.badgeNeedsService
        : "未生效 · 需提权"
    : runtime.tun_admin_ready
      ? isWindows && runtime.tun_privilege_source === "service"
        ? dict.tunService.badgeReady
        : "权限就绪"
      : platformOs === "linux"
        ? "需授核心权限"
        : usingAdminFallbackWithRunningService
          ? dict.tunService.badgeAdminFallback
          : winServiceSupported
            ? dict.tunService.badgeNeedsSetup
            : "需授权";

  const tunBannerText =
    platformOs === "linux"
      ? "虚拟网卡未生效，需授予核心网络权限"
      : usingAdminFallbackWithRunningService
        ? dict.tunService.bannerAdminFallback
        : winServiceSupported
          ? isWinServiceSyncStatus(serviceStatus)
            ? dict.tunService.bannerNeedsSync
            : serviceStatus === "stopped"
              ? dict.tunService.bannerStopped
              : isWinServiceRepairStatus(serviceStatus)
                ? dict.tunService.bannerRepair
                : dict.tunService.bannerNeedsSetup
          : "虚拟网卡未生效，需以管理员身份重启";

  const tunBannerBtnText =
    platformOs === "linux"
      ? "授权核心权限"
      : usingAdminFallbackWithRunningService
        ? dict.tunService.bannerBtnChooseMode
        : winServiceSupported
          ? isWinServiceSyncStatus(serviceStatus)
            ? dict.tunService.bannerBtnSync
            : serviceStatus === "stopped"
              ? dict.tunService.bannerBtnStart
              : isWinServiceRepairStatus(serviceStatus)
                ? dict.tunService.bannerBtnRepair
                : dict.tunService.bannerBtnSetup
          : "以管理员重启生效";

  const repairBtnLabel = isWinServiceSyncStatus(serviceStatus)
    ? dict.tunService.btnSync
    : serviceStatus === "stopped"
      ? dict.tunService.btnStart
      : dict.tunService.btnRepair;

  const serviceRowLabel =
    serviceStatus === "running"
      ? usingAdminFallbackWithRunningService
        ? dict.tunService.rowRunningAdminFallback
        : dict.tunService.rowRunning
      : !winServiceInstalled
        ? dict.tunService.rowNotInstalled
        : isWinServiceSyncStatus(serviceStatus)
          ? dict.tunService.rowNeedsSync
          : serviceStatus === "stopped"
            ? dict.tunService.rowStopped
            : dict.tunService.rowNeedsRepair;

  const handleLaunchUwp = async () => {
    try {
      const res = await catcloudApi.launchUwpLoopback();
      appActions.showToast(
        res.message || "已检查本机应用网络放行状态",
        res.launched ? "ok" : "info"
      );
    } catch (err) {
      appActions.showToast(`查看本机应用网络放行状态失败：${formatErrorMessage(err)}`, "warn");
    }
  };

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-4 min-[1160px]:grid-cols-2">
        <Card title="系统代理与分流接管" sub="控制电脑上网流量如何经过猫猫云梯">
          <SwitchRow
            title="启用系统代理"
            desc={`将系统流量转发至本地代理端口 :${draft.mixed_port}`}
            checked={runtime.system_proxy_enabled}
            onChange={(v) => void appActions.toggleSystemProxy(v)}
          />
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-[1fr_126px]">
            <SwitchRow
              title="系统代理守护"
              desc="定期自动恢复被其他软件改掉的系统代理"
              checked={draft.proxy_guard_enabled}
              onChange={(v) => patchDraft({ proxy_guard_enabled: v })}
            />
            <label className="rounded-xl border border-[var(--line)] bg-[var(--surface)]/70 px-3 py-2 text-[11px] text-[var(--muted)]">
              检查间隔（秒）
              <NumericDraftInput
                min={5}
                max={300}
                fallback={30}
                value={draft.proxy_guard_interval_sec}
                onCommit={(nextVal) => patchDraft({ proxy_guard_interval_sec: nextVal })}
                className={`${INPUT_CLS} mt-1 cc-mono`}
              />
            </label>
          </div>
          <SwitchRow
            title="国内网站与局域网自动直连"
            desc="微信、QQ、国内网站、高校内网和局域网直连不绕代理"
            checked={ext.domesticDirectEnabled}
            onChange={(v) => patchExt("domesticDirectEnabled", v)}
          />
          <SwitchRow
            title="自动拦截 QUIC (UDP 443)"
            desc="防止 Chrome / Google / AI 走 UDP 443 经中转黑洞卡顿"
            checked={ext.blockQuicUdp443}
            onChange={(v) => patchExt("blockQuicUdp443", v)}
          />
          <div className="flex items-center justify-between gap-3 rounded-xl border border-dashed border-[var(--line)] bg-[var(--bg-elevated)]/55 px-3 py-2 opacity-75">
            <div className="min-w-0">
              <div className="flex items-center gap-2 text-xs font-medium text-[var(--muted)]">
                <span>本地 PAC 分流</span>
                <span className="rounded-md bg-[var(--card)] px-1.5 py-0.5 text-[10px] text-[var(--muted)]">
                  规划中
                </span>
              </div>
              <p className="mt-0.5 text-[11px] text-[var(--muted)]">
                本地 PAC 服务正在规划中，推荐使用规则模式或虚拟网卡
              </p>
            </div>
          </div>
          <label className="block text-[11px] text-[var(--muted)]">
            不走代理的地址（逗号分隔）
            <textarea
              rows={2}
              value={ext.bypassDomains}
              onChange={(e) => patchExt("bypassDomains", e.target.value)}
              className={`${INPUT_CLS} mt-1 cc-mono`}
            />
          </label>
        </Card>

        <Card title="虚拟网卡接管与端口设置" sub="接管全电脑软件、自定义监听端口与口令">
          <SwitchRow
            title="虚拟网卡接管"
            desc={tunSwitchDesc}
            checked={runtime.tun_enabled}
            onChange={(v) => void appActions.toggleTun(v)}
            badge={
              <span
                className="rounded-md px-1.5 py-0.5 text-[10px]"
                style={{
                  backgroundColor: runtime.tun_needs_elevation
                    ? "var(--amber-soft)"
                    : runtime.tun_admin_ready
                      ? "var(--green-soft)"
                      : "var(--amber-soft)",
                  color: runtime.tun_needs_elevation
                    ? "var(--amber)"
                    : runtime.tun_admin_ready
                      ? "var(--green)"
                      : "var(--amber)",
                }}
              >
                {tunSwitchBadgeText}
              </span>
            }
          />
          {runtime.tun_needs_elevation && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--amber)]/55 bg-[var(--amber-soft)]/70 px-3 py-2 text-xs">
              <div className="flex min-w-0 items-center gap-2 text-[var(--amber)]">
                <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                <span className="font-medium">{tunBannerText}</span>
              </div>
              <div className="flex shrink-0 items-center gap-1.5">
                <button
                  type="button"
                  disabled={serviceBusy}
                  onClick={() => void appActions.toggleTun(true)}
                  className="inline-flex items-center gap-1 rounded-lg bg-[var(--amber)] px-2.5 py-1 text-[11px] font-semibold text-[var(--accent-ink)] transition-opacity hover:opacity-90 disabled:opacity-60"
                >
                  <Shield className="h-3 w-3 shrink-0" />
                  <span>{tunBannerBtnText}</span>
                </button>
                <button
                  type="button"
                  disabled={serviceBusy}
                  onClick={() => void appActions.toggleTun(false)}
                  className="rounded-lg border border-[var(--amber)]/45 bg-[var(--surface)] px-2.5 py-1 text-[11px] font-medium text-[var(--text-secondary)] transition-colors hover:border-[var(--amber)] hover:text-[var(--text)] disabled:opacity-60"
                >
                  关闭此配置
                </button>
              </div>
            </div>
          )}
          {showWinServiceRow && (
            <div
              className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--line)] bg-[var(--surface)]/70 px-3 py-2 text-xs"
              title={
                runtime.tun_service_version
                  ? `v${runtime.tun_service_version}`
                  : undefined
              }
            >
              <div className="flex min-w-0 flex-1 items-center gap-2">
                <span
                  className="h-2 w-2 shrink-0 rounded-full"
                  style={{
                    backgroundColor:
                      serviceStatus === "running"
                        ? "var(--green)"
                        : !winServiceInstalled
                          ? "var(--muted)"
                          : "var(--amber)",
                  }}
                  aria-hidden="true"
                />
                <span className="min-w-0 truncate text-[11.5px] text-[var(--text-secondary)]">
                  {serviceRowLabel}
                </span>
              </div>
              <div className="flex shrink-0 items-center gap-1.5">
                {serviceStatus === "running" ? (
                  <button
                    type="button"
                    disabled={serviceBusy}
                    onClick={() => setConfirmUninstallOpen(true)}
                    className="inline-flex items-center gap-1 rounded-lg border border-[var(--line)] bg-[var(--bg-elevated)] px-2.5 py-1 text-[11px] font-medium text-[var(--muted)] transition-colors hover:border-[var(--red)]/55 hover:text-[var(--red)] disabled:opacity-55"
                  >
                    {serviceAction === "uninstall" && (
                      <Loader2 className="h-3 w-3 shrink-0 animate-spin" />
                    )}
                    <span>
                      {serviceAction === "uninstall"
                        ? dict.tunService.btnUninstalling
                        : dict.tunService.btnUninstall}
                    </span>
                  </button>
                ) : !winServiceInstalled ? (
                  <button
                    type="button"
                    disabled={serviceBusy}
                    onClick={() => void handleInstallOrRepairService("install", false)}
                    className="inline-flex items-center gap-1 rounded-lg border border-[var(--line)] bg-[var(--bg-elevated)] px-2.5 py-1 text-[11px] font-medium text-[var(--text)] transition-colors hover:border-[var(--accent)] hover:text-[var(--accent)] disabled:opacity-55"
                  >
                    {serviceAction === "install" && (
                      <Loader2 className="h-3 w-3 shrink-0 animate-spin" />
                    )}
                    <span>
                      {serviceAction === "install"
                        ? dict.tunService.btnInstalling
                        : dict.tunService.btnInstall}
                    </span>
                  </button>
                ) : (
                  <>
                    {runtime.tun_service_available !== false && (
                      <button
                        type="button"
                        disabled={serviceBusy}
                        onClick={() =>
                          void handleInstallOrRepairService(
                            "repair",
                            Boolean(runtime.tun_configured)
                          )
                        }
                        className="inline-flex items-center gap-1 rounded-lg bg-[var(--amber)] px-2.5 py-1 text-[11px] font-semibold text-[var(--accent-ink)] transition-opacity hover:opacity-90 disabled:opacity-60"
                      >
                        {serviceAction === "repair" && (
                          <Loader2 className="h-3 w-3 shrink-0 animate-spin" />
                        )}
                        <span>
                          {serviceAction === "repair"
                            ? dict.tunService.btnWorking
                            : repairBtnLabel}
                        </span>
                      </button>
                    )}
                    <button
                      type="button"
                      disabled={serviceBusy}
                      onClick={() => setConfirmUninstallOpen(true)}
                      className="rounded-lg border border-[var(--line)] bg-[var(--bg-elevated)] px-2 py-1 text-[11px] font-medium text-[var(--muted)] transition-colors hover:border-[var(--red)]/55 hover:text-[var(--red)] disabled:opacity-55"
                    >
                      {dict.tunService.btnUninstallShort}
                    </button>
                  </>
                )}
              </div>
            </div>
          )}
          {isWindows && winServiceInstalled && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--line)] bg-[var(--surface)]/70 px-3 py-2">
              <div className="text-xs font-medium text-[var(--text)]">
                {dict.tunService.modeLabel}
              </div>
              <SegButtons<"service" | "admin">
                value={draftServiceMode ? "service" : "admin"}
                onChange={(v) => patchDraft({ tun_service_mode: v === "service" })}
                options={[
                  ["service", dict.tunService.modeServiceOpt],
                  ["admin", dict.tunService.modeAdminOpt],
                ]}
              />
            </div>
          )}
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--line)] bg-[var(--surface)]/70 px-3 py-2">
            <div className="text-xs font-medium text-[var(--text)]">虚拟网卡接管引擎</div>
            <SegButtons<TunStackMode>
              value={draft.tun_stack_mode}
              onChange={(v) => patchDraft({ tun_stack_mode: v })}
              options={[
                ["mixed", "默认引擎（推荐）"],
                ["system", "系统内核引擎"],
                ["gvisor", "独立兼容引擎"],
              ]}
            />
          </div>
          <div className="space-y-1.5" data-testid="settings-tun-im-bypass-section">
            <div data-testid="settings-tun-im-bypass-toggle">
              <SwitchRow
                title={dict.settings.tunImBypassTitle}
                desc={dict.settings.tunImBypassDesc}
                checked={ext.bypassDomesticImTun}
                onChange={(v) => patchExt("bypassDomesticImTun", v)}
              />
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--line)] bg-[var(--surface)]/55 px-3 py-1.5 text-[11px] text-[var(--muted)]">
              <span
                className="min-w-0 flex-1 truncate"
                title={
                  imBypassStatus?.cidrs.length
                    ? imBypassStatus.cidrs.join(", ")
                    : imBypassStatusLine
                }
              >
                {imBypassStatusLine}
              </span>
              <button
                type="button"
                data-testid="settings-tun-im-bypass-refresh"
                disabled={imBypassRefreshing || !ext.bypassDomesticImTun || !ext.domesticDirectEnabled}
                onClick={() => void handleRefreshImBypass()}
                className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-[var(--line)] bg-[var(--bg-elevated)] px-2.5 py-1 text-[11px] font-medium text-[var(--text-secondary)] transition-colors hover:border-[var(--accent)] hover:text-[var(--text)] disabled:cursor-not-allowed disabled:opacity-55"
              >
                {imBypassRefreshing ? (
                  <Loader2 className="h-3 w-3 shrink-0 animate-spin" />
                ) : (
                  <RefreshCw className="h-3 w-3 shrink-0" />
                )}
                <span>
                  {imBypassRefreshing
                    ? dict.settings.tunImBypassRefreshingBtn
                    : dict.settings.tunImBypassRefreshBtn}
                </span>
              </button>
            </div>
          </div>
          <label className="block text-[11px] text-[var(--muted)]">
            <span className="font-medium text-[var(--text-secondary)]">
              {dict.settings.tunRouteExcludeTitle}
            </span>
            <p className="mt-0.5 text-[11px] leading-relaxed text-[var(--muted)]">
              {dict.settings.tunRouteExcludeDesc}
            </p>
            <textarea
              rows={2}
              spellCheck={false}
              data-testid="settings-tun-route-exclude-input"
              value={ext.tunRouteExcludeAddresses}
              onChange={(e) => patchExt("tunRouteExcludeAddresses", e.target.value)}
              placeholder={dict.settings.tunRouteExcludePlaceholder}
              className={`${INPUT_CLS} mt-1.5 cc-mono`}
            />
          </label>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            <label className="min-w-0 text-[11px] text-[var(--muted)]">
              混合端口
              <NumericDraftInput
                min={1}
                max={65535}
                fallback={17890}
                value={draft.mixed_port}
                onCommit={(nextVal) => patchDraft({ mixed_port: nextVal })}
                className={`${INPUT_CLS} mt-1 cc-mono`}
              />
            </label>
            <label className="min-w-0 text-[11px] text-[var(--muted)]">
              控制端口
              <NumericDraftInput
                min={1}
                max={65535}
                fallback={19090}
                value={draft.controller_port}
                onCommit={(nextVal) => patchDraft({ controller_port: nextVal })}
                className={`${INPUT_CLS} mt-1 cc-mono`}
              />
            </label>
            <label className="min-w-0 text-[11px] text-[var(--muted)]">
              DNS 端口
              <NumericDraftInput
                min={1}
                max={65535}
                fallback={11053}
                value={draft.dns_listen_port}
                onCommit={onDnsPortChange}
                className={`${INPUT_CLS} mt-1 cc-mono`}
              />
            </label>
          </div>
          <label className="block text-[11px] text-[var(--muted)]">
            外部控制口令（可选）
            <div className="mt-1 flex items-center gap-1.5">
              <input
                type={showSecret ? "text" : "password"}
                value={ext.controllerSecret}
                onChange={(e) => patchExt("controllerSecret", e.target.value)}
                placeholder="留空由内核自动生成，仅外部面板需要固定密码时填写"
                className={`${INPUT_CLS} cc-mono`}
              />
              <button
                type="button"
                onClick={() => setShowSecret((v) => !v)}
                className="rounded-xl border border-[var(--line)] bg-[var(--surface)] p-1.5 text-[var(--muted)] hover:border-[var(--accent)] hover:text-[var(--text)]"
                title={showSecret ? "隐藏口令" : "显示口令"}
                aria-label={showSecret ? "隐藏口令" : "显示口令"}
              >
                {showSecret ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
              </button>
            </div>
          </label>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <SwitchRow
              title="允许局域网连接"
              desc="供局域网设备共用代理"
              checked={ext.allowLan}
              onChange={(v) => patchExt("allowLan", v)}
            />
            <SwitchRow
              title="统一测速延迟"
              desc="延迟测速更贴近真实"
              checked={draft.unified_delay}
              onChange={(v) => patchDraft({ unified_delay: v })}
            />
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <div className="flex items-center gap-2 text-xs text-[var(--muted)]">
              <span>日志详细度</span>
              <AppSelect
                aria-label="内核日志详细度"
                size="sm"
                value={ext.logLevel}
                onChange={(v) => patchExt("logLevel", v as LogLevel)}
                options={LOG_LEVEL_OPTIONS.map((lv) => ({
                  value: lv.value,
                  label: lv.label,
                }))}
                className="min-w-[116px]"
                buttonClassName="rounded-lg"
              />
            </div>
            {isWindows && (
              <button type="button" onClick={() => void handleLaunchUwp()} className={BTN_CLS}>
                <Shield className="h-3.5 w-3.5" />
                <span>查看本机应用网络放行状态</span>
              </button>
            )}
          </div>
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-4 min-[1160px]:grid-cols-2">
        <Card
          title="启动与托盘行为"
          sub="管理开机启动、默认首页与关闭窗口时的驻留方式"
          action={
            <button
              type="button"
              onClick={() =>
                void catcloudApi
                  .enterWindowlessMode()
                  .then(() => appActions.showToast("已切换为无窗省内存模式", "info"))
                  .catch((err) =>
                    appActions.showToast(`进入无窗模式失败：${formatErrorMessage(err)}`, "warn")
                  )
              }
              className="text-xs font-medium text-[var(--accent)] hover:underline"
            >
              立即无窗驻留
            </button>
          }
        >
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <SwitchRow
              title="开机自启"
              desc="开机自动启动猫猫云梯"
              checked={draft.autostart_enabled}
              onChange={(v) => patchDraft({ autostart_enabled: v })}
            />
            <SwitchRow
              title="静默启动"
              desc="启动后静默藏于托盘"
              checked={draft.silent_start}
              onChange={(v) => patchDraft({ silent_start: v })}
            />
            <div className="sm:col-span-2">
              <SwitchRow
                title="关闭进无窗"
                desc="关闭主窗口时不退出，仅留托盘图标以省内存"
                checked={ext.closeToWindowless}
                onChange={(v) => patchExt("closeToWindowless", v)}
              />
            </div>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <div className="text-[11px] text-[var(--muted)]">
              <span className="block">启动默认页面</span>
              <AppSelect
                aria-label="启动默认页面"
                size="sm"
                value={ext.startupPage}
                onChange={(v) => patchExt("startupPage", v)}
                options={startupPageOptions}
                className="mt-1 w-full"
              />
            </div>
            <div className="text-[11px] text-[var(--muted)]">
              <span className="block">单击托盘图标</span>
              <AppSelect
                aria-label="单击托盘图标"
                size="sm"
                value={ext.trayClickAction}
                onChange={(v) => patchExt("trayClickAction", v)}
                options={TRAY_CLICK_OPTIONS.map((opt) => ({
                  value: opt.value,
                  label: opt.label,
                }))}
                className="mt-1 w-full"
              />
            </div>
          </div>
        </Card>

        <Card title="全局快捷键" sub="随时一键切换代理、节点或窗口，留空表示禁用">
          <div className="space-y-2">
            {Object.entries(ext.hotkeys).map(([k, val]) => (
              <label
                key={k}
                className="flex min-w-0 items-center justify-between gap-3 rounded-xl border border-[var(--line)] bg-[var(--surface)]/70 px-3 py-1.5 text-xs text-[var(--text-secondary)]"
              >
                <span
                  title={HOTKEY_LABELS[k] ?? k}
                  className="inline-flex min-w-0 flex-1 items-center gap-2 overflow-hidden"
                >
                  <Keyboard className="h-3.5 w-3.5 shrink-0 text-[var(--muted)]" />
                  <span className="min-w-0 truncate font-medium text-[var(--text)]">
                    {HOTKEY_LABELS[k] ?? k}
                  </span>
                </span>
                <input
                  value={val}
                  placeholder="未绑定"
                  onChange={(e) => patchExt("hotkeys", { ...ext.hotkeys, [k]: e.target.value })}
                  className="w-[136px] shrink-0 rounded-lg border border-[var(--line)] bg-[var(--bg-elevated)] px-2.5 py-1 text-right text-[11px] cc-mono text-[var(--text)] outline-none focus:border-[var(--accent)] sm:w-[152px]"
                />
              </label>
            ))}
          </div>
        </Card>
      </div>

      <section
        data-testid="settings-sub-traffic-card"
        className="cc-card cc-glass min-w-0 rounded-2xl p-4"
      >
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-[1fr_160px]">
          <div data-testid="settings-sub-traffic-enabled">
            <SwitchRow
              title={dict.settings.subTrafficAutoTitle}
              desc={dict.settings.subTrafficAutoDesc}
              checked={ext.subTrafficAutoRefresh}
              onChange={(v) => patchExt("subTrafficAutoRefresh", v)}
            />
          </div>
          <label
            className={`rounded-xl border border-[var(--line)] bg-[var(--surface)]/70 px-3 py-2 text-[11px] text-[var(--muted)] transition-opacity ${
              ext.subTrafficAutoRefresh ? "" : "pointer-events-none opacity-55"
            }`}
            aria-disabled={!ext.subTrafficAutoRefresh}
          >
            <span className="block truncate">{dict.settings.subTrafficIntervalLabel}</span>
            <NumericDraftInput
              min={5}
              max={1440}
              fallback={30}
              disabled={!ext.subTrafficAutoRefresh}
              value={ext.subTrafficRefreshIntervalMin}
              onCommit={(nextVal) => patchExt("subTrafficRefreshIntervalMin", nextVal)}
              className={`${INPUT_CLS} mt-1 cc-mono`}
            />
          </label>
        </div>
      </section>

      <div data-testid="settings-account-guard-card">
        <Card
          title={dict.home.accountGuardSettingsTitle}
          sub={dict.home.accountGuardSettingsSub}
        >
          <div className="grid grid-cols-1 gap-2.5 min-[1160px]:grid-cols-2">
            <div data-testid="settings-account-guard-enabled">
              <SwitchRow
                title={dict.home.accountGuardToggleTitle}
                desc={dict.home.accountGuardToggleDesc}
                checked={ext.accountGuardEnabled}
                onChange={(v) => patchExt("accountGuardEnabled", v)}
              />
            </div>
            <div
              className={`flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--line)] bg-[var(--surface)]/70 px-3 py-2 text-xs ${
                ext.accountGuardEnabled ? "" : "pointer-events-none opacity-55"
              }`}
            >
              <span className="font-medium text-[var(--text)]">
                {dict.home.accountGuardIntervalLabel}
                {![5, 10, 15, 30].includes(ext.accountGuardIntervalMin) && (
                  <span className="ml-1.5 text-[11px] font-normal text-[var(--text-secondary)]">
                    ({ext.accountGuardIntervalMin} {dict.home.accountGuardIntervalUnit})
                  </span>
                )}
              </span>
              <SegButtons
                value={String(ext.accountGuardIntervalMin)}
                onChange={(v) => patchExt("accountGuardIntervalMin", Number(v) || 10)}
                options={[5, 10, 15, 30].map(
                  (m) => [String(m), `${m} ${dict.home.accountGuardIntervalUnit}`] as const
                )}
              />
            </div>
            <div className={ext.accountGuardEnabled ? "" : "pointer-events-none opacity-55"}>
              <SwitchRow
                title={dict.home.accountGuardAutoSwitchTitle}
                desc={dict.home.accountGuardAutoSwitchDesc}
                checked={ext.accountGuardAutoSwitch}
                onChange={(v) => patchExt("accountGuardAutoSwitch", v)}
              />
            </div>
            <div className={ext.accountGuardEnabled ? "" : "pointer-events-none opacity-55"}>
              <SwitchRow
                title={dict.home.accountGuardForceCloseTitle}
                desc={dict.home.accountGuardForceCloseDesc}
                checked={ext.accountGuardForceCloseOld}
                onChange={(v) => patchExt("accountGuardForceCloseOld", v)}
              />
            </div>
            <div
              className={`min-[1160px]:col-span-2 ${
                ext.accountGuardEnabled ? "" : "pointer-events-none opacity-55"
              }`}
            >
              <SwitchRow
                title={dict.home.accountGuardPreVerifyTitle}
                desc={dict.home.accountGuardPreVerifyDesc}
                checked={ext.accountGuardPreSwitchVerify}
                onChange={(v) => patchExt("accountGuardPreSwitchVerify", v)}
              />
            </div>
          </div>
        </Card>
      </div>

      {confirmUninstallOpen &&
        typeof document !== "undefined" &&
        createPortal(
          <div
            className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 p-4 backdrop-blur-[2px]"
            onClick={() => {
              if (!serviceBusy) setConfirmUninstallOpen(false);
            }}
          >
            <div
              role="dialog"
              aria-modal="true"
              aria-label={dict.tunService.uninstallModalAria}
              onClick={(e) => e.stopPropagation()}
              className="cc-surface max-h-[calc(100vh-2rem)] w-full max-w-md overflow-y-auto rounded-2xl border border-[var(--line-strong)] p-5 shadow-2xl"
            >
              <div className="flex items-start justify-between gap-3">
                <div className="flex min-w-0 items-start gap-3">
                  <span className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-[var(--amber-soft)] text-[var(--amber)]">
                    <AlertTriangle className="h-4 w-4" />
                  </span>
                  <div className="min-w-0 flex-1">
                    <h3 className="break-words text-sm font-semibold text-[var(--text)]">
                      {dict.tunService.uninstallModalTitle}
                    </h3>
                    <p className="mt-1 break-words text-xs leading-relaxed text-[var(--text-secondary)]">
                      {dict.tunService.uninstallModalDesc}
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  disabled={serviceBusy}
                  onClick={() => setConfirmUninstallOpen(false)}
                  className="shrink-0 rounded-lg p-1 text-[var(--muted)] transition-colors hover:bg-[var(--bg-elevated)] hover:text-[var(--text)] disabled:opacity-50"
                  aria-label={dict.tunPrompt.closeModalAria}
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              <div className="mt-5 flex flex-wrap justify-end gap-2">
                <button
                  type="button"
                  disabled={serviceBusy}
                  onClick={() => setConfirmUninstallOpen(false)}
                  className="rounded-xl border border-[var(--line)] bg-[var(--bg-elevated)] px-3.5 py-2 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text)] disabled:opacity-50"
                >
                  {dict.common.cancel}
                </button>
                <button
                  type="button"
                  disabled={serviceBusy}
                  onClick={() => void handleConfirmUninstallService()}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-[var(--red)] px-4 py-2 text-xs font-semibold text-white transition-opacity hover:opacity-90 disabled:opacity-60"
                >
                  {serviceAction === "uninstall" ? (
                    <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin" />
                  ) : (
                    <Trash2 className="h-3.5 w-3.5 shrink-0" />
                  )}
                  <span>
                    {serviceAction === "uninstall"
                      ? dict.tunService.btnUninstalling
                      : dict.tunService.uninstallModalConfirm}
                  </span>
                </button>
              </div>
            </div>
          </div>,
          document.body
        )}
    </div>
  );
}
