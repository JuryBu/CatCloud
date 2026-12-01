// @ts-expect-error Node 24 built-in test runner (no @types/node in frontend tsconfig)
import { describe, it } from "node:test";
// @ts-expect-error Node 24 built-in strict assert
import assert from "node:assert/strict";

import {
  TRAFFIC_AUTO_BACKFILL_COOLDOWN_MS,
  TRAFFIC_FOCUS_STALE_THRESHOLD_MS,
  TRAFFIC_GAP_BACKFILL_THRESHOLD_MS,
  canTriggerAutoTrafficBackfill,
  isTrafficSampleGap,
  isTrafficTailStaleOnFocus,
} from "./trafficGap.ts";

describe("trafficGap", () => {
  it("flags only sample gaps strictly greater than the sparkline segment break threshold", () => {
    assert.equal(isTrafficSampleGap(0, 10_000), false);
    assert.equal(isTrafficSampleGap(10_000, 10_000), false);
    assert.equal(isTrafficSampleGap(10_000, 9_500), false);
    assert.equal(
      isTrafficSampleGap(10_000, 10_000 + TRAFFIC_GAP_BACKFILL_THRESHOLD_MS),
      false
    );
    assert.equal(
      isTrafficSampleGap(10_000, 10_000 + TRAFFIC_GAP_BACKFILL_THRESHOLD_MS + 1),
      true
    );
    // Typical 35s minimize-then-restore gap missed by WebView2 visibilitychange
    assert.equal(isTrafficSampleGap(1_796_045_400_000, 1_796_045_435_000), true);
  });

  it("detects stale ring buffer tail on window focus without false triggers on live 1s stream", () => {
    const now = 1_796_045_450_000;
    assert.equal(isTrafficTailStaleOnFocus(0, now), false);
    assert.equal(isTrafficTailStaleOnFocus(now - 1_000, now), false);
    assert.equal(
      isTrafficTailStaleOnFocus(now - TRAFFIC_FOCUS_STALE_THRESHOLD_MS, now),
      false
    );
    assert.equal(
      isTrafficTailStaleOnFocus(now - TRAFFIC_FOCUS_STALE_THRESHOLD_MS - 1, now),
      true
    );
  });

  it("enforces auto-backfill cooldown to avoid redundant IPC bursts", () => {
    assert.equal(canTriggerAutoTrafficBackfill(0, 10_000), true);
    assert.equal(
      canTriggerAutoTrafficBackfill(10_000, 10_000 + TRAFFIC_AUTO_BACKFILL_COOLDOWN_MS - 1),
      false
    );
    assert.equal(
      canTriggerAutoTrafficBackfill(10_000, 10_000 + TRAFFIC_AUTO_BACKFILL_COOLDOWN_MS),
      true
    );
  });
});
