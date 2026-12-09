// @ts-expect-error Node 24 built-in strict assert
import assert from "node:assert/strict";
// @ts-expect-error Node 24 built-in test runner (no @types/node in frontend tsconfig)
import test from "node:test";
import type { NodeHealthHint, ProbeSnapshot } from "../api/tauri";
import { resolveNodeDisplayLatency } from "./latencyDisplay.ts";
import {
  classifyProbeFailureReason,
  formatExactTestedAt,
  formatJitterLabel,
  formatProbeFailureCategory,
  formatProbeFailureCompact,
  formatRelativeTestedAt,
  isProbeSnapshotStale,
  resolveDisplayedL1OldestTestedAtMs,
  resolveL1AccountGuardTestedAtMs,
  resolveLatencyTestedAtMs,
  summarizeProbeFailureCompact,
  summarizeProbeFailureReason,
} from "./probeMetricsDisplay.ts";

function makeSnap(patch: Partial<ProbeSnapshot> = {}): ProbeSnapshot {
  return {
    node_id: "node-1",
    tested_at: "2026-12-02T09:00:00.000Z",
    ok: true,
    latency_ms: 68,
    jitter_ms: 4.2,
    loss_pct: 0,
    up_mbps: null,
    down_mbps: null,
    cf_loc: null,
    yt_gl: null,
    google_clean: null,
    google_risk_mismatch: false,
    keepalive_60s_ok: null,
    unlocked_sites: {},
    per_probe_ok: { builtin_latency: true },
    per_probe_up_mbps: {},
    per_probe_down_mbps: {},
    per_probe_ping_ms: { builtin_latency: 68 },
    per_probe_detail: {},
    per_probe_tested_at: { builtin_latency: "2026-12-02T09:00:00.000Z" },
    ...patch,
  };
}

test("formatJitterLabel formats compact positive jitter and hides invalid/zero values", () => {
  assert.equal(formatJitterLabel(4.24), "±4.2ms");
  assert.equal(formatJitterLabel(4.0), "±4ms");
  assert.equal(formatJitterLabel(12.6), "±13ms");
  assert.equal(formatJitterLabel(0), null);
  assert.equal(formatJitterLabel(-1), null);
  assert.equal(formatJitterLabel(null), null);
  assert.equal(formatJitterLabel(undefined), null);
  assert.equal(formatJitterLabel(Number.NaN), null);
});

test("formatRelativeTestedAt covers just-now, minutes, hours, and days across all 4 languages", () => {
  const now = Date.parse("2026-12-02T10:00:00.000Z");
  assert.equal(formatRelativeTestedAt(now - 10_000, "zh-CN", now), "刚刚");
  assert.equal(formatRelativeTestedAt(now - 10_000, "en", now), "just now");
  assert.equal(formatRelativeTestedAt(now - 10_000, "ja", now), "たった今");
  assert.equal(formatRelativeTestedAt(now - 10_000, "ru", now), "только что");

  assert.equal(formatRelativeTestedAt(now - 5 * 60_000, "zh-CN", now), "5分前");
  assert.equal(formatRelativeTestedAt(now - 5 * 60_000, "en", now), "5m ago");
  assert.equal(formatRelativeTestedAt(now - 3 * 3600_000, "zh-CN", now), "3小时前");
  assert.equal(formatRelativeTestedAt(now - 3 * 3600_000, "ja", now), "3時間前");
  assert.equal(formatRelativeTestedAt(now - 2 * 86400_000, "zh-CN", now), "2天前");
  assert.equal(formatRelativeTestedAt(now - 2 * 86400_000, "ru", now), "2 дн. назад");
  assert.equal(formatRelativeTestedAt(null, "zh-CN", now), null);
});

test("resolveLatencyTestedAtMs stays strictly consistent with resolveNodeDisplayLatency source", () => {
  const snap = makeSnap({
    tested_at: "2026-12-02T08:00:00.000Z",
    per_probe_tested_at: { builtin_latency: "2026-12-02T09:00:00.000Z" },
  });
  const olderHint: NodeHealthHint = {
    status: "healthy",
    latency_ms: 70,
    cooldown_remaining_sec: 0,
    probed_at_ms: Date.parse("2026-12-02T08:30:00.000Z"),
  };
  const newerHint: NodeHealthHint = {
    status: "healthy",
    latency_ms: 72,
    cooldown_remaining_sec: 0,
    probed_at_ms: Date.parse("2026-12-02T09:10:00.000Z"),
  };
  const newerDegradedNoRttHint: NodeHealthHint = {
    status: "degraded",
    latency_ms: null,
    cooldown_remaining_sec: 0,
    probed_at_ms: Date.parse("2026-12-02T09:20:00.000Z"),
  };

  assert.equal(
    resolveLatencyTestedAtMs(snap, olderHint, resolveNodeDisplayLatency(snap, olderHint)),
    Date.parse("2026-12-02T09:00:00.000Z")
  );
  assert.equal(
    resolveLatencyTestedAtMs(snap, newerHint, resolveNodeDisplayLatency(snap, newerHint)),
    Date.parse("2026-12-02T09:10:00.000Z")
  );
  // When newer degraded hint has no RTT and display falls back to warm probe latency, keep probe ts.
  assert.equal(
    resolveLatencyTestedAtMs(
      snap,
      newerDegradedNoRttHint,
      resolveNodeDisplayLatency(snap, newerDegradedNoRttHint)
    ),
    Date.parse("2026-12-02T09:00:00.000Z")
  );
  // Untested latency (even if another non-latency probe ran) must return null so UI never shows "待测 · 2分前".
  const uploadOnlySnap = makeSnap({
    ok: true,
    latency_ms: null,
    per_probe_ok: { builtin_upload: true },
    per_probe_tested_at: { builtin_upload: "2026-12-02T09:00:00.000Z" },
  });
  assert.equal(
    resolveLatencyTestedAtMs(
      uploadOnlySnap,
      null,
      resolveNodeDisplayLatency(uploadOnlySnap, null)
    ),
    null
  );
  assert.ok(formatExactTestedAt("2026-12-02T09:00:00.000Z"));
});

test("summarizeProbeFailureReason prefers specific error categories across candidates without shadowing", () => {
  assert.equal(
    summarizeProbeFailureReason(
      makeSnap({ ok: false, per_probe_detail: { builtin_latency: "operation timed out after 5000ms" } }),
      null,
      null,
      "zh-CN"
    ),
    "连接超时"
  );
  // Benign prior detail ("HTTP 204") must not shadow a later specific watchdog timeout reason.
  const cat = classifyProbeFailureReason(
    makeSnap({ ok: true, per_probe_detail: { builtin_latency: "HTTP 204" } }),
    null,
    { status: "cooldown", latency_ms: null, cooldown_remaining_sec: 40, reason: "dial tcp: i/o timeout" }
  );
  assert.equal(cat, "timeout");
  assert.equal(formatProbeFailureCategory(cat, "en"), "Connection timed out");

  assert.equal(
    summarizeProbeFailureReason(null, "TLS handshake eof", null, "zh-CN"),
    "TLS 握手失败"
  );
  assert.equal(
    summarizeProbeFailureReason(null, "wsarecv: connection reset by peer (10054)", null, "en"),
    "Connection reset"
  );
  assert.equal(
    summarizeProbeFailureReason(null, "connect tcp 127.0.0.1:443: connection refused", null, "zh-CN"),
    "节点拒绝连接"
  );
  assert.equal(
    summarizeProbeFailureReason(
      null,
      null,
      { status: "cooldown", latency_ms: null, cooldown_remaining_sec: 40, reason: "no such host" },
      "en"
    ),
    "DNS resolution failed"
  );
  assert.equal(summarizeProbeFailureReason(null, null, null, "zh-CN"), "节点暂不可达");

  // Stage 42 additions: TLS handshake timeout, CN-blocked direct hint, and compact table labels
  assert.equal(
    classifyProbeFailureReason(
      makeSnap({ ok: false, per_probe_detail: { builtin_latency: "TLS handshake timeout after 5000ms" } })
    ),
    "tls_timeout"
  );
  assert.equal(
    summarizeProbeFailureReason(null, "tls handshake timed out", null, "zh-CN"),
    "TLS 握手超时"
  );
  assert.equal(
    summarizeProbeFailureCompact(null, "tls handshake timed out", null, "en"),
    "TLS timeout"
  );
  assert.equal(
    classifyProbeFailureReason(
      makeSnap({ ok: false, per_probe_detail: { builtin_latency: "cn_blocked: direct_blocked from mainland" } })
    ),
    "cn_blocked"
  );
  assert.equal(
    summarizeProbeFailureReason(null, "cn_blocked: direct_blocked", null, "zh-CN"),
    "疑似禁大陆直连 / 建议配前置"
  );
  assert.equal(
    summarizeProbeFailureCompact(null, "cn_blocked: direct_blocked", null, "zh-CN"),
    "禁大陆/配前置"
  );
  assert.equal(
    formatProbeFailureCompact("conn_reset", "zh-CN"),
    "连接重置"
  );
  assert.equal(
    summarizeProbeFailureReason(null, "connection reset by peer", null, "zh-CN"),
    "连接重置"
  );
});

test("resolveL1AccountGuardTestedAtMs uses min required L1 timestamp and ignores fresher L0 tested_at", () => {
  const nowMs = Date.parse("2026-12-03T12:30:00.000Z");
  const staleL1Snap = makeSnap({
    tested_at: "2026-12-03T12:29:00.000Z",
    per_probe_tested_at: {
      builtin_latency: "2026-12-03T12:29:00.000Z",
      builtin_google_cn: "2026-12-03T12:20:00.000Z",
      builtin_unlock_gemini: "2026-12-01T12:00:00.000Z",
      builtin_unlock_claude: "2026-12-03T12:20:00.000Z",
      builtin_unlock_chatgpt: "2026-12-03T12:20:00.000Z",
    },
  });
  const oldestMs = resolveL1AccountGuardTestedAtMs(staleL1Snap);
  assert.equal(oldestMs, Date.parse("2026-12-01T12:00:00.000Z"));
  assert.equal(isProbeSnapshotStale(oldestMs, nowMs, 6), true);

  const missingClaudeSnap = makeSnap({
    tested_at: "2026-12-03T12:29:00.000Z",
    per_probe_tested_at: {
      builtin_google_cn: "2026-12-03T12:25:00.000Z",
      builtin_unlock_gemini: "2026-12-03T12:25:00.000Z",
      builtin_unlock_chatgpt: "2026-12-03T12:25:00.000Z",
    },
  });
  assert.equal(resolveL1AccountGuardTestedAtMs(missingClaudeSnap), null);

  const freshAllSnap = makeSnap({
    tested_at: "2026-12-03T12:29:00.000Z",
    per_probe_tested_at: {
      builtin_google_cn: "2026-12-03T12:20:00.000Z",
      builtin_unlock_gemini: "2026-12-03T12:22:00.000Z",
      builtin_unlock_claude: "2026-12-03T12:21:00.000Z",
      builtin_unlock_chatgpt: "2026-12-03T12:23:00.000Z",
    },
  });
  const freshMs = resolveL1AccountGuardTestedAtMs(freshAllSnap);
  assert.equal(freshMs, Date.parse("2026-12-03T12:20:00.000Z"));
  assert.equal(isProbeSnapshotStale(freshMs, nowMs, 6), false);

  // Display stale helper must NOT return null and hide stale badge when a legacy snapshot
  // probed Google + Gemini 2 days ago without probing Claude yet.
  const legacyPartialStaleSnap = makeSnap({
    tested_at: "2026-12-03T12:29:00.000Z",
    per_probe_tested_at: {
      builtin_latency: "2026-12-03T12:29:00.000Z",
      builtin_google_cn: "2026-12-01T12:00:00.000Z",
      builtin_unlock_gemini: "2026-12-01T12:00:00.000Z",
    },
  });
  assert.equal(resolveL1AccountGuardTestedAtMs(legacyPartialStaleSnap), null);
  const dispMs = resolveDisplayedL1OldestTestedAtMs(legacyPartialStaleSnap);
  assert.equal(dispMs, Date.parse("2026-12-01T12:00:00.000Z"));
  assert.equal(isProbeSnapshotStale(dispMs, nowMs, 6), true);
});
