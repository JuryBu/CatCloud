/**
 * Shared helpers for detecting hidden-window traffic sparkline gaps and
 * triggering throttled backend history backfill when Windows WebView2
 * misses `visibilitychange` on window restore.
 */

export const TRAFFIC_GAP_BACKFILL_THRESHOLD_MS = 5_000;
export const TRAFFIC_FOCUS_STALE_THRESHOLD_MS = 4_000;
export const TRAFFIC_AUTO_BACKFILL_COOLDOWN_MS = 3_000;

/**
 * Returns `true` when two consecutive live traffic samples are separated by more than
 * `TRAFFIC_GAP_BACKFILL_THRESHOLD_MS` (matching `TrafficSparkline.tsx`'s segment gap threshold).
 */
export function isTrafficSampleGap(prevTimestampMs: number, nextTimestampMs: number): boolean {
  return (
    prevTimestampMs > 0 &&
    nextTimestampMs > prevTimestampMs &&
    nextTimestampMs - prevTimestampMs > TRAFFIC_GAP_BACKFILL_THRESHOLD_MS
  );
}

/**
 * Returns `true` when a newly focused window holds a stale traffic ring buffer tail
 * (> `TRAFFIC_FOCUS_STALE_THRESHOLD_MS` behind wall clock `nowMs`).
 */
export function isTrafficTailStaleOnFocus(lastSampleTsMs: number, nowMs: number): boolean {
  return (
    lastSampleTsMs > 0 &&
    nowMs > lastSampleTsMs &&
    nowMs - lastSampleTsMs > TRAFFIC_FOCUS_STALE_THRESHOLD_MS
  );
}

/**
 * Returns `true` when the auto-backfill throttle window has elapsed.
 */
export function canTriggerAutoTrafficBackfill(
  lastTriggerAtMs: number,
  nowMs: number
): boolean {
  return lastTriggerAtMs <= 0 || nowMs - lastTriggerAtMs >= TRAFFIC_AUTO_BACKFILL_COOLDOWN_MS;
}
