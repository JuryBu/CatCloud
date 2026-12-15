import {
  AlertTriangle,
  Link2,
  Lock,
  Pencil,
  RefreshCw,
  RotateCcw,
  Save,
  ShieldCheck,
  Unlock,
  X,
} from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { createPortal } from "react-dom";
import { LOCAL_CHAIN_CLONES_SUB_ID, type SubscriptionRecord } from "../../api/tauri";
import { SUB_KIND_LABELS, parseClashInstallConfigUrl } from "./utils";

type SubscriptionWithLock = SubscriptionRecord & { nodes_locked?: boolean };

export interface EditSubscriptionModalProps {
  open: boolean;
  subscription: SubscriptionRecord | null;
  busy: boolean;
  error: string | null;
  onClose: () => void;
  onSave: (patch: {
    name: string;
    url_or_cmd?: string;
    nodes_locked: boolean;
  }) => Promise<void>;
}

export function EditSubscriptionModal({
  open,
  subscription,
  busy,
  error,
  onClose,
  onSave,
}: EditSubscriptionModalProps) {
  const [name, setName] = useState("");
  const [urlOrCmd, setUrlOrCmd] = useState("");
  const [nodesLocked, setNodesLocked] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);
  const [unwrappedClashHint, setUnwrappedClashHint] = useState(false);

  useEffect(() => {
    if (!open || !subscription) return;
    setName(subscription.name ?? "");
    const rawSource = (subscription.url_or_cmd ?? "").trim();
    const isHttpSource = /^https?:\/\/\S+$/i.test(rawSource) && !/[\s\u0000-\u001f]/.test(rawSource);
    setUrlOrCmd(subscription.kind === "url" || isHttpSource ? rawSource : "");
    setNodesLocked(Boolean((subscription as SubscriptionWithLock).nodes_locked));
    setLocalError(null);
    setUnwrappedClashHint(false);
  }, [open, subscription]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape" && !busy) {
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, busy, onClose]);

  if (!open || !subscription || subscription.id === LOCAL_CHAIN_CLONES_SUB_ID || typeof document === "undefined") return null;

  const isUrlSub = subscription.kind === "url";
  const canBindRemoteUrl =
    subscription.kind === "migrated" || subscription.kind === "file";
  const showUrlField = isUrlSub || canBindRemoteUrl;
  const originalUrl = (subscription.url_or_cmd ?? "").trim();
  const trimmedUrl = urlOrCmd.trim();
  const urlChanged =
    showUrlField &&
    trimmedUrl.length > 0 &&
    (trimmedUrl !== originalUrl || !isUrlSub);
  const displayError = localError ?? error;

  const handleUrlChange = (rawValue: string) => {
    const cleaned = rawValue.replace(/[\r\n]+/g, "");
    const parsedClash = parseClashInstallConfigUrl(cleaned);
    if (parsedClash) {
      setUrlOrCmd(parsedClash.url);
      setUnwrappedClashHint(true);
      setLocalError(null);
      return;
    }
    setUrlOrCmd(cleaned);
    setUnwrappedClashHint(false);
    if (localError) setLocalError(null);
  };

  const handleSubmit = async (ev: FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    if (busy) return;

    const trimmedName = name.trim();
    if (!trimmedName) {
      setLocalError("请输入订阅名称");
      return;
    }

    const patch: { name: string; url_or_cmd?: string; nodes_locked: boolean } = {
      name: trimmedName,
      nodes_locked: nodesLocked,
    };

    if (isUrlSub || (canBindRemoteUrl && trimmedUrl.length > 0)) {
      if (!trimmedUrl) {
        setLocalError("请输入订阅链接");
        return;
      }
      const parsedClash = parseClashInstallConfigUrl(trimmedUrl);
      const resolvedUrl = (parsedClash?.url ?? trimmedUrl).trim();
      if (!/^https?:\/\/\S+$/i.test(resolvedUrl) || /[\s\u0000-\u001f]/.test(resolvedUrl)) {
        setLocalError(
          "请输入有效的 http(s):// 订阅链接（不含空格）或 clash://install-config 一键订阅链接"
        );
        return;
      }
      try {
        const parsed = new URL(resolvedUrl);
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
          setLocalError("订阅链接仅支持 http:// 或 https:// 协议");
          return;
        }
      } catch {
        setLocalError("订阅链接格式无效，请检查是否完整粘贴");
        return;
      }
      if (!isUrlSub || resolvedUrl !== originalUrl) {
        patch.url_or_cmd = resolvedUrl;
      }
    }

    setLocalError(null);
    await onSave(patch);
  };

  return createPortal(
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 p-4 backdrop-blur-[2px]"
      onClick={() => {
        if (!busy) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="编辑订阅"
        onClick={(e) => e.stopPropagation()}
        className="cc-surface max-h-[calc(100vh-2rem)] w-full max-w-lg overflow-y-auto rounded-2xl border border-[var(--line-strong)] p-5 shadow-2xl"
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-[var(--accent-soft)] text-[var(--accent)]">
              <Pencil className="h-4 w-4" />
            </span>
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <h3 className="text-sm font-semibold text-[var(--text)]">编辑订阅</h3>
                <span className="shrink-0 rounded-full bg-[var(--bg-elevated)] px-2 py-0.5 text-[10px] font-medium text-[var(--muted)]">
                  {SUB_KIND_LABELS[subscription.kind]}
                </span>
              </div>
              <p className="mt-0.5 text-[11px] text-[var(--muted)]">
                {isUrlSub
                  ? "原地修改订阅名称、更换机场新链接或锁定现有节点"
                  : canBindRemoteUrl
                    ? "可修改名称、锁定节点，或补填远程链接升级为可自动刷新的远程订阅"
                    : "修改分组名称或锁定现有节点以防误覆盖"}
              </p>
            </div>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={onClose}
            aria-label="关闭编辑订阅弹窗"
            className="rounded-lg p-1 text-[var(--muted)] transition-colors hover:bg-[var(--bg-elevated)] hover:text-[var(--text)] disabled:opacity-50"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="mt-4 space-y-3.5">
          {/* 1. 订阅名称 */}
          <label className="block text-[11px] font-medium text-[var(--text-secondary)]">
            <span>
              订阅名称 <span className="text-[var(--red)]">*</span>
            </span>
            <input
              type="text"
              autoFocus
              required
              disabled={busy}
              value={name}
              onChange={(e) => {
                setName(e.target.value);
                if (localError) setLocalError(null);
              }}
              placeholder="请输入订阅或分组名称"
              aria-label="订阅名称"
              className="mt-1 w-full rounded-xl border border-[var(--line)] bg-[var(--card)] px-3 py-2 text-xs text-[var(--text)] outline-none focus:border-[var(--accent)] disabled:opacity-60"
            />
          </label>

          {/* 2. 订阅链接（URL 订阅必填；迁移/本地订阅可选补填以升级为远程订阅） */}
          {showUrlField && (
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <label
                  htmlFor="edit-sub-url-input"
                  className="inline-flex items-center gap-1.5 text-[11px] font-medium text-[var(--text-secondary)]"
                >
                  <Link2 className="h-3.5 w-3.5 text-[var(--accent)]" />
                  <span>
                    {isUrlSub ? (
                      <>
                        订阅链接 <span className="text-[var(--red)]">*</span>
                      </>
                    ) : (
                      "补充远程订阅链接（可选 · 填后可自动刷新）"
                    )}
                  </span>
                </label>
                {urlChanged && (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => {
                      setUrlOrCmd(isUrlSub ? originalUrl : "");
                      setUnwrappedClashHint(false);
                      setLocalError(null);
                    }}
                    className="inline-flex items-center gap-1 rounded-lg px-1.5 py-0.5 text-[11px] font-medium text-[var(--muted)] transition-colors hover:bg-[var(--bg-elevated)] hover:text-[var(--text)] disabled:opacity-50"
                  >
                    <RotateCcw className="h-3 w-3" />
                    <span>{isUrlSub ? "还原原链接" : "清空链接"}</span>
                  </button>
                )}
              </div>

              <textarea
                id="edit-sub-url-input"
                rows={3}
                disabled={busy}
                spellCheck={false}
                value={urlOrCmd}
                onChange={(e) => handleUrlChange(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.shiftKey) {
                    e.preventDefault();
                    e.currentTarget.form?.requestSubmit();
                  }
                }}
                placeholder={
                  isUrlSub
                    ? "https://... 或 clash://install-config?url=..."
                    : "粘贴 http(s):// 或 clash:// 订阅链接即可升级为远程订阅（留空保持不变）"
                }
                aria-label="订阅链接"
                className="w-full resize-none break-all rounded-xl border border-[var(--line)] bg-[var(--card)] px-3 py-2 cc-mono text-xs leading-relaxed text-[var(--text)] outline-none focus:border-[var(--accent)] disabled:opacity-60"
              />

              {unwrappedClashHint && (
                <div className="flex items-start gap-1.5 rounded-xl border border-[var(--green)]/40 bg-[var(--green-soft)]/50 px-2.5 py-1.5 text-[11px] text-[var(--green)]">
                  <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                  <span>已自动从 clash:// 一键订阅链接中提取真实订阅地址</span>
                </div>
              )}

              <p
                className={`text-[11px] leading-relaxed ${
                  urlChanged ? "text-[var(--accent)]" : "text-[var(--muted)]"
                }`}
              >
                {!isUrlSub
                  ? trimmedUrl
                    ? "保存后将自动把该订阅升级为「远程链接」订阅，保留原有节点与多选组，之后可直接「刷流量」或「更新节点」"
                    : "留空则保留现有迁移/本地来源不变；填入有效远程订阅链接后可升级为支持自动刷新的远程订阅"
                  : nodesLocked
                    ? "更换新链接后将保留现有节点、测速和多选组，并自动校验同步一次流量"
                    : "更换新链接后将保留现有节点、测速和多选组（不会提前消耗一次性链接；保存后请按需点「更新节点」或「刷流量」）"}
              </p>
            </div>
          )}

          {/* 3. 锁定节点（仅同步流量） */}
          <label
            className={`flex cursor-pointer items-start gap-2.5 rounded-xl border px-3 py-2.5 text-xs transition-colors ${
              nodesLocked
                ? "border-[var(--amber)]/50 bg-[var(--amber-soft)]/35"
                : "border-[var(--line)] bg-[var(--bg-elevated)]/70"
            }`}
          >
            <input
              type="checkbox"
              checked={nodesLocked}
              disabled={busy}
              onChange={(e) => setNodesLocked(e.target.checked)}
              aria-label="锁定节点（仅同步流量）"
              className="mt-0.5 h-3.5 w-3.5 shrink-0 cursor-pointer accent-[var(--accent)]"
            />
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-1.5 font-medium text-[var(--text)]">
                {nodesLocked ? (
                  <Lock className="h-3.5 w-3.5 shrink-0 text-[var(--amber)]" />
                ) : (
                  <Unlock className="h-3.5 w-3.5 shrink-0 text-[var(--muted)]" />
                )}
                <span>锁定节点（仅同步流量）</span>
              </div>
              <div className="mt-0.5 text-[11px] leading-relaxed text-[var(--muted)]">
                防止「更新节点」或批量刷新误覆盖阅后即焚 / 精选节点，仍可随时自动或手动刷流量余额
              </div>
            </div>
          </label>

          {displayError && (
            <div className="flex items-start gap-2 rounded-xl border border-[var(--red)]/45 bg-[var(--red-soft)] px-3 py-2 text-xs text-[var(--red)]">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{displayError}</span>
            </div>
          )}

          {/* 4. 底部操作按钮 */}
          <div className="flex justify-end gap-2 pt-1.5">
            <button
              type="button"
              disabled={busy}
              onClick={onClose}
              className="rounded-xl border border-[var(--line)] bg-[var(--bg-elevated)] px-3.5 py-2 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text)] disabled:opacity-50"
            >
              取消
            </button>
            <button
              type="submit"
              disabled={busy || !name.trim() || (isUrlSub && !trimmedUrl)}
              className="inline-flex items-center gap-1.5 rounded-xl bg-[var(--accent)] px-4 py-2 text-xs font-semibold text-[var(--accent-ink)] transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {busy ? (
                <RefreshCw className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Save className="h-3.5 w-3.5" />
              )}
              <span>{busy ? "正在保存…" : "保存更改"}</span>
            </button>
          </div>
        </form>
      </div>
    </div>,
    document.body
  );
}
