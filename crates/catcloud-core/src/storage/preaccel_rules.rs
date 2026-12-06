use super::Storage;
use super::helpers::{row_to_preaccel_relay, upsert_preaccel_relay_with_conn};
use crate::error::CatResult;
use crate::models::PreAccelRelay;
use rusqlite::{OptionalExtension, params};

/// Explicit zero-throughput sentinel (`0.0` Mbps) persisted when a domestic pre-acceleration relay
/// explicitly fails a live probe or speed test (`ok == false`).
///
/// Why `0.0` Mbps:
/// - Matches `generator.rs::valid_measured_throughput` (`v.is_finite() && v >= 0.0`) with zero
///   SQLite schema changes, so `is_relay_throughput_degraded`, `is_relay_degraded_in_pool`,
///   `pick_best_healthy_relay_id`, and `build_preaccel_proxy_groups` all immediately demote the
///   failed relay, and `describe_relay_degradation_reason` reports `"实测失败 (0.00 Mbps)"`.
/// - Desktop UI `hasValidSpeed(0.0)` returns `false` while `last_probe_ms = NULL` shows `"待测速"`,
///   so UI never renders ugly fake latency values (`9999 ms`) or bogus speed badges.
/// - Strictly separated from any positive measured speed, and `is_relay_failed_speed_sentinel`
///   matches `0.0..=0.005` so both `0.0` and legacy sub-0.005 sentinels clear cleanly on recovery.
pub const RELAY_FAILED_SPEED_SENTINEL_MBPS: f64 = 0.0;

/// Inclusive upper bound (Mbps) identifying a persisted failed-probe sentinel (`0.0` or legacy
/// sub-0.005 sentinels) rather than a real slow throughput measurement (`>= 0.2 Mbps` fast-fuse).
pub const RELAY_FAILED_SPEED_SENTINEL_MAX_MBPS: f64 = 0.005;

/// Return `true` when `mbps` represents the explicit failed-probe degradation sentinel.
pub fn is_relay_failed_speed_sentinel(mbps: Option<f64>) -> bool {
    mbps.is_some_and(|v| v.is_finite() && v >= 0.0 && v <= RELAY_FAILED_SPEED_SENTINEL_MAX_MBPS)
}

impl Storage {
    // -------------------------------------------------------------------------
    // 6. Domestic Pre-Acceleration Relays CRUD
    // -------------------------------------------------------------------------

    pub fn upsert_preaccel_relay(&self, relay: &PreAccelRelay) -> CatResult<()> {
        upsert_preaccel_relay_with_conn(&self.conn, relay)
    }

    pub fn get_preaccel_relay(&self, id: &str) -> CatResult<Option<PreAccelRelay>> {
        let mut stmt = self.conn.prepare_cached(
            "
            SELECT id, name, provider, region, server, port, protocol,
                   password, sni, skip_cert_verify, priority, expires_at,
                   enabled, last_probe_ms, last_mbps, last_up_mbps, last_down_mbps,
                   supports_ipv6, last_speed_ref_node, last_direct_up_mbps, last_direct_down_mbps
            FROM preaccel_relays
            WHERE id = ?1
            ",
        )?;
        stmt.query_row(params![id], row_to_preaccel_relay)
            .optional()
            .map_err(Into::into)
    }

    pub fn list_preaccel_relays(&self, enabled_only: bool) -> CatResult<Vec<PreAccelRelay>> {
        let sql = if enabled_only {
            "
            SELECT id, name, provider, region, server, port, protocol,
                   password, sni, skip_cert_verify, priority, expires_at,
                   enabled, last_probe_ms, last_mbps, last_up_mbps, last_down_mbps,
                   supports_ipv6, last_speed_ref_node, last_direct_up_mbps, last_direct_down_mbps
            FROM preaccel_relays
            WHERE enabled = 1
            ORDER BY priority ASC, id ASC
            "
        } else {
            "
            SELECT id, name, provider, region, server, port, protocol,
                   password, sni, skip_cert_verify, priority, expires_at,
                   enabled, last_probe_ms, last_mbps, last_up_mbps, last_down_mbps,
                   supports_ipv6, last_speed_ref_node, last_direct_up_mbps, last_direct_down_mbps
            FROM preaccel_relays
            ORDER BY priority ASC, id ASC
            "
        };
        let mut stmt = self.conn.prepare_cached(sql)?;
        let rows = stmt.query_map([], row_to_preaccel_relay)?;
        let mut relays = Vec::new();
        for r in rows {
            relays.push(r?);
        }
        Ok(relays)
    }

    pub fn delete_preaccel_relay(&self, id: &str) -> CatResult<bool> {
        let changed = self
            .conn
            .execute("DELETE FROM preaccel_relays WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }

    pub fn update_preaccel_probe_metrics(
        &self,
        id: &str,
        last_probe_ms: Option<f64>,
        last_mbps: Option<f64>,
    ) -> CatResult<bool> {
        let changed = self.conn.execute(
            "
            UPDATE preaccel_relays
            SET last_probe_ms = ?2,
                last_mbps = ?3
            WHERE id = ?1
            ",
            params![id, last_probe_ms, last_mbps],
        )?;
        Ok(changed > 0)
    }

    pub fn update_preaccel_speed_metrics(
        &self,
        id: &str,
        last_probe_ms: Option<f64>,
        last_up_mbps: Option<f64>,
        last_down_mbps: Option<f64>,
    ) -> CatResult<bool> {
        self.update_preaccel_speed_metrics_with_ref(
            id,
            last_probe_ms,
            last_up_mbps,
            last_down_mbps,
            None,
        )
    }

    /// Update cached RTT / throughput metrics and optionally update or clear `last_speed_ref_node`:
    /// - `None`: preserve existing `last_speed_ref_node` unchanged (e.g. RTT-only probes);
    /// - `Some(None)`: clear `last_speed_ref_node` to `NULL` (single-hop direct relay speed test);
    /// - `Some(Some(name))`: persist trimmed reference node name (empty/whitespace clears to `NULL`).
    pub fn update_preaccel_speed_metrics_with_ref(
        &self,
        id: &str,
        last_probe_ms: Option<f64>,
        last_up_mbps: Option<f64>,
        last_down_mbps: Option<f64>,
        last_speed_ref_node: Option<Option<&str>>,
    ) -> CatResult<bool> {
        self.update_preaccel_dual_speed_metrics(
            id,
            last_probe_ms,
            None,
            None,
            last_up_mbps,
            last_down_mbps,
            last_speed_ref_node,
        )
    }

    /// Update both direct-relay theoretical throughput (`last_direct_up_mbps`/`last_direct_down_mbps`)
    /// and two-hop end-to-end throughput via overseas node (`last_up_mbps`/`last_down_mbps`).
    #[allow(clippy::too_many_arguments)]
    pub fn update_preaccel_dual_speed_metrics(
        &self,
        id: &str,
        last_probe_ms: Option<f64>,
        last_direct_up_mbps: Option<f64>,
        last_direct_down_mbps: Option<f64>,
        last_up_mbps: Option<f64>,
        last_down_mbps: Option<f64>,
        last_speed_ref_node: Option<Option<&str>>,
    ) -> CatResult<bool> {
        let (update_ref_flag, ref_val): (i64, Option<&str>) = match last_speed_ref_node {
            None => (0, None),
            Some(None) => (1, None),
            Some(Some(raw)) => {
                let trimmed = raw.trim();
                (1, if trimmed.is_empty() { None } else { Some(trimmed) })
            }
        };
        let changed = self.conn.execute(
            "
            UPDATE preaccel_relays
            SET last_probe_ms = COALESCE(?2, last_probe_ms),
                last_direct_up_mbps = COALESCE(?3, last_direct_up_mbps),
                last_direct_down_mbps = COALESCE(?4, last_direct_down_mbps),
                last_up_mbps = COALESCE(?5, last_up_mbps),
                last_down_mbps = COALESCE(?6, last_down_mbps),
                last_mbps = COALESCE(?5, COALESCE(?3, last_mbps)),
                last_speed_ref_node = CASE WHEN ?7 != 0 THEN ?8 ELSE last_speed_ref_node END
            WHERE id = ?1
            ",
            params![
                id,
                last_probe_ms,
                last_direct_up_mbps,
                last_direct_down_mbps,
                last_up_mbps,
                last_down_mbps,
                update_ref_flag,
                ref_val,
            ],
        )?;
        Ok(changed > 0)
    }

    /// Record an explicit live probe/speed-test failure (`ok == false`) for a domestic relay.
    ///
    /// Overwrites (never `COALESCE`s) stale positive cached metrics so a dead relay cannot masquerade
    /// as a healthy top-priority relay on subsequent hot reloads:
    /// - `last_probe_ms` is replaced with `fresh_probe_ms` (`None` clears stale low RTT to `NULL`);
    /// - `last_direct_up_mbps`, `last_direct_down_mbps`, and `last_speed_ref_node` are cleared;
    /// - `last_mbps`, `last_up_mbps`, and `last_down_mbps` are set to
    ///   [`RELAY_FAILED_SPEED_SENTINEL_MBPS`] (`0.0` Mbps) so `generator.rs` immediately marks
    ///   the relay degraded without schema changes or fake latency numbers in UI.
    pub fn mark_preaccel_relay_probe_failed(
        &self,
        id: &str,
        fresh_probe_ms: Option<f64>,
    ) -> CatResult<bool> {
        let clean_probe_ms = fresh_probe_ms.filter(|&v| v.is_finite() && v > 0.0);
        let changed = self.conn.execute(
            "
            UPDATE preaccel_relays
            SET last_probe_ms = ?2,
                last_mbps = ?3,
                last_up_mbps = ?3,
                last_down_mbps = ?3,
                last_direct_up_mbps = NULL,
                last_direct_down_mbps = NULL,
                last_speed_ref_node = NULL
            WHERE id = ?1
            ",
            params![id, clean_probe_ms, RELAY_FAILED_SPEED_SENTINEL_MBPS],
        )?;
        Ok(changed > 0)
    }

    /// Persist a fresh positive domestic RTT measurement (`rtt_ms`) from a latency probe.
    ///
    /// When the relay previously held the explicit failed-probe sentinel (`0.0..=0.005` Mbps) and
    /// now recovers to a healthy domestic RTT (`< 120ms`), clears the sentinel back to `NULL` so a
    /// recovered relay becomes eligible again (even if the earlier failure kept a non-NULL
    /// `last_probe_ms`); genuine measured throughput values (including real slow speeds like `0.7`
    /// Mbps, well above `0.005` Mbps) are strictly preserved.
    pub fn update_preaccel_probe_rtt_recovered(&self, id: &str, rtt_ms: f64) -> CatResult<bool> {
        if !rtt_ms.is_finite() || rtt_ms <= 0.0 {
            return Ok(false);
        }
        let clear_sentinel =
            i64::from(rtt_ms < crate::preaccel::generator::RELAY_HIGH_LATENCY_DEGRADED_MS);
        let changed = self.conn.execute(
            "
            UPDATE preaccel_relays
            SET last_mbps = CASE
                    WHEN ?4 != 0
                     AND (
                         (last_up_mbps IS NOT NULL AND last_up_mbps >= 0.0 AND last_up_mbps <= ?3)
                         OR (last_down_mbps IS NOT NULL AND last_down_mbps >= 0.0 AND last_down_mbps <= ?3)
                         OR (last_mbps IS NOT NULL AND last_mbps >= 0.0 AND last_mbps <= ?3)
                     )
                    THEN NULL
                    ELSE last_mbps
                END,
                last_up_mbps = CASE
                    WHEN ?4 != 0
                     AND last_up_mbps IS NOT NULL AND last_up_mbps >= 0.0 AND last_up_mbps <= ?3
                    THEN NULL
                    ELSE last_up_mbps
                END,
                last_down_mbps = CASE
                    WHEN ?4 != 0
                     AND last_down_mbps IS NOT NULL AND last_down_mbps >= 0.0 AND last_down_mbps <= ?3
                    THEN NULL
                    ELSE last_down_mbps
                END,
                last_probe_ms = ?2
            WHERE id = ?1
            ",
            params![id, rtt_ms, RELAY_FAILED_SPEED_SENTINEL_MAX_MBPS, clear_sentinel],
        )?;
        Ok(changed > 0)
    }

    /// Replace end-to-end two-hop speed metrics (`last_up_mbps`, `last_down_mbps`, `last_mbps`)
    /// with the exact values measured in this run (clearing any direction that failed instead of
    /// retaining stale historical speeds via `COALESCE`), while optionally updating `last_probe_ms`
    /// only when a fresh direct domestic RTT is supplied.
    pub fn replace_preaccel_e2e_speed_metrics(
        &self,
        id: &str,
        last_probe_ms: Option<f64>,
        last_up_mbps: Option<f64>,
        last_down_mbps: Option<f64>,
        last_speed_ref_node: Option<Option<&str>>,
    ) -> CatResult<bool> {
        let clean_probe = last_probe_ms.filter(|&v| v.is_finite() && v > 0.0);
        let clean_up = last_up_mbps.filter(|&v| v.is_finite() && v >= 0.0);
        let clean_down = last_down_mbps.filter(|&v| v.is_finite() && v >= 0.0);
        let clean_mbps = clean_up.or(clean_down);
        let (update_ref_flag, ref_val): (i64, Option<&str>) = match last_speed_ref_node {
            None => (0, None),
            Some(None) => (1, None),
            Some(Some(raw)) => {
                let trimmed = raw.trim();
                (1, if trimmed.is_empty() { None } else { Some(trimmed) })
            }
        };
        let changed = self.conn.execute(
            "
            UPDATE preaccel_relays
            SET last_probe_ms = COALESCE(?2, last_probe_ms),
                last_up_mbps = ?3,
                last_down_mbps = ?4,
                last_mbps = ?5,
                last_speed_ref_node = CASE WHEN ?6 != 0 THEN ?7 ELSE last_speed_ref_node END
            WHERE id = ?1
            ",
            params![
                id,
                clean_probe,
                clean_up,
                clean_down,
                clean_mbps,
                update_ref_flag,
                ref_val,
            ],
        )?;
        Ok(changed > 0)
    }

    /// Selectively replace direct-relay and/or two-hop end-to-end speed metrics without `COALESCE`
    /// retaining stale speeds from earlier runs when a direction or hop failed.
    #[allow(clippy::too_many_arguments)]
    pub fn replace_preaccel_dual_speed_metrics(
        &self,
        id: &str,
        update_probe_ms: bool,
        last_probe_ms: Option<f64>,
        update_direct: bool,
        last_direct_up_mbps: Option<f64>,
        last_direct_down_mbps: Option<f64>,
        update_e2e: bool,
        last_up_mbps: Option<f64>,
        last_down_mbps: Option<f64>,
        last_speed_ref_node: Option<Option<&str>>,
    ) -> CatResult<bool> {
        let clean_probe = last_probe_ms.filter(|&v| v.is_finite() && v > 0.0);
        let clean_direct_up = last_direct_up_mbps.filter(|&v| v.is_finite() && v >= 0.0);
        let clean_direct_down = last_direct_down_mbps.filter(|&v| v.is_finite() && v >= 0.0);
        let clean_up = last_up_mbps.filter(|&v| v.is_finite() && v >= 0.0);
        let clean_down = last_down_mbps.filter(|&v| v.is_finite() && v >= 0.0);
        let e2e_mbps = clean_up.or(clean_down);
        let (update_ref_flag, ref_val): (i64, Option<&str>) = match last_speed_ref_node {
            None => (0, None),
            Some(None) => (1, None),
            Some(Some(raw)) => {
                let trimmed = raw.trim();
                (1, if trimmed.is_empty() { None } else { Some(trimmed) })
            }
        };
        let changed = self.conn.execute(
            "
            UPDATE preaccel_relays
            SET last_probe_ms = CASE WHEN ?2 != 0 THEN ?3 ELSE last_probe_ms END,
                last_direct_up_mbps = CASE WHEN ?4 != 0 THEN ?5 ELSE last_direct_up_mbps END,
                last_direct_down_mbps = CASE WHEN ?4 != 0 THEN ?6 ELSE last_direct_down_mbps END,
                last_up_mbps = CASE WHEN ?7 != 0 THEN ?8 ELSE last_up_mbps END,
                last_down_mbps = CASE WHEN ?7 != 0 THEN ?9 ELSE last_down_mbps END,
                last_mbps = CASE
                    WHEN ?7 != 0 THEN ?10
                    ELSE last_mbps
                END,
                last_speed_ref_node = CASE WHEN ?11 != 0 THEN ?12 ELSE last_speed_ref_node END
            WHERE id = ?1
            ",
            params![
                id,
                i64::from(update_probe_ms),
                clean_probe,
                i64::from(update_direct),
                clean_direct_up,
                clean_direct_down,
                i64::from(update_e2e),
                clean_up,
                clean_down,
                e2e_mbps,
                update_ref_flag,
                ref_val,
            ],
        )?;
        Ok(changed > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{PreAccelConfig, PreAccelDispatchStrategy};
    use crate::preaccel::generator::{
        build_preaccel_compile_plan, describe_relay_degradation_reason, is_relay_degraded_in_pool,
        is_relay_throughput_degraded, pick_best_healthy_relay_id,
    };
    use serde_yaml_ng::Value;

    fn sample_relay(id: &str, name: &str, server: &str, priority: i32) -> PreAccelRelay {
        PreAccelRelay {
            id: id.to_string(),
            name: name.to_string(),
            provider: "aliyun".to_string(),
            region: "CN-HZ".to_string(),
            server: server.to_string(),
            port: 443,
            protocol: "anytls".to_string(),
            password: "relay-password".to_string(),
            sni: None,
            skip_cert_verify: true,
            priority,
            expires_at: None,
            enabled: true,
            last_probe_ms: None,
            last_mbps: None,
            last_up_mbps: None,
            last_down_mbps: None,
            last_direct_up_mbps: None,
            last_direct_down_mbps: None,
            last_speed_ref_node: None,
            supports_ipv6: false,
        }
    }

    #[test]
    fn mark_preaccel_relay_probe_failed_clears_stale_healthy_cache_and_demotes_relay_in_generator() {
        let storage = Storage::open_in_memory().expect("open in-memory storage");

        let mut hz_stale = sample_relay("r-hz", "Ali-HZ-AnyTLS", "203.0.113.10", 10);
        hz_stale.last_probe_ms = Some(19.1);
        hz_stale.last_mbps = Some(31.73);
        hz_stale.last_up_mbps = Some(31.73);
        hz_stale.last_down_mbps = Some(57.23);
        hz_stale.last_direct_up_mbps = Some(52.0);
        hz_stale.last_direct_down_mbps = Some(88.0);
        hz_stale.last_speed_ref_node = Some("TW-01".to_string());

        // Backup relay has no prior probe metrics yet (untested healthy peer).
        let sh_backup = sample_relay("r-sh", "Ali-SH-AnyTLS", "198.51.100.20", 20);

        storage.upsert_preaccel_relay(&hz_stale).unwrap();
        storage.upsert_preaccel_relay(&sh_backup).unwrap();

        // Explicit probe/speed failure MUST purge stale 19.1ms / 31.73 / 57.23 Mbps metrics.
        assert!(
            storage
                .mark_preaccel_relay_probe_failed("r-hz", None)
                .unwrap()
        );

        let hz_after = storage.get_preaccel_relay("r-hz").unwrap().unwrap();
        assert_eq!(hz_after.last_probe_ms, None);
        assert_eq!(hz_after.last_direct_up_mbps, None);
        assert_eq!(hz_after.last_direct_down_mbps, None);
        assert_eq!(hz_after.last_speed_ref_node, None);
        assert_eq!(hz_after.last_mbps, Some(RELAY_FAILED_SPEED_SENTINEL_MBPS));
        assert_eq!(hz_after.last_up_mbps, Some(RELAY_FAILED_SPEED_SENTINEL_MBPS));
        assert_eq!(
            hz_after.last_down_mbps,
            Some(RELAY_FAILED_SPEED_SENTINEL_MBPS)
        );
        assert!(is_relay_failed_speed_sentinel(hz_after.last_up_mbps));

        let pool = storage.list_preaccel_relays(true).unwrap();
        assert!(is_relay_throughput_degraded(&hz_after));
        assert!(is_relay_degraded_in_pool(&hz_after, &pool));
        assert!(
            describe_relay_degradation_reason(&hz_after, &pool)
                .is_some_and(|reason| reason.contains("实测失败 (0.00 Mbps)"))
        );
        assert_eq!(
            pick_best_healthy_relay_id(&pool, Some("r-hz")).as_deref(),
            Some("r-sh"),
            "failed primary relay must never remain sticky over a healthy backup"
        );

        // Compiling Mihomo fallback pool must place healthy backup first and demote dead HZ relay.
        let mut cfg = PreAccelConfig::default();
        cfg.enabled = true;
        cfg.auto_failover = true;
        cfg.active_relay_id = Some("r-hz".to_string());
        cfg.dispatch_strategy = PreAccelDispatchStrategy::Fallback;
        let plan = build_preaccel_compile_plan(&cfg, &pool, &[]).expect("compile plan");
        let fb_proxies: Vec<&str> = plan.proxy_groups[1]["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(fb_proxies, vec!["Ali-SH-AnyTLS", "Ali-HZ-AnyTLS", "DIRECT"]);
    }

    #[test]
    fn update_preaccel_probe_rtt_recovered_clears_sentinel_only_and_preserves_real_speeds() {
        let storage = Storage::open_in_memory().expect("open in-memory storage");

        let r_recovered = sample_relay("r-rec", "Recovered-Relay", "203.0.113.11", 10);
        let mut r_slow = sample_relay("r-slow", "Slow-Relay", "203.0.113.12", 20);
        r_slow.last_probe_ms = Some(19.1);
        r_slow.last_up_mbps = Some(0.7);
        r_slow.last_down_mbps = Some(1.2);
        r_slow.last_mbps = Some(0.7);

        let mut r_fast = sample_relay("r-fast", "Fast-Relay", "203.0.113.13", 30);
        r_fast.last_probe_ms = Some(22.0);
        r_fast.last_up_mbps = Some(35.0);
        r_fast.last_down_mbps = Some(62.0);
        r_fast.last_mbps = Some(35.0);

        storage.upsert_preaccel_relay(&r_recovered).unwrap();
        storage.upsert_preaccel_relay(&r_slow).unwrap();
        storage.upsert_preaccel_relay(&r_fast).unwrap();

        // Mark `r-rec` failed, then verify recovering RTT clears the failure sentinel cleanly.
        storage
            .mark_preaccel_relay_probe_failed("r-rec", None)
            .unwrap();
        assert!(is_relay_throughput_degraded(
            &storage.get_preaccel_relay("r-rec").unwrap().unwrap()
        ));
        storage
            .update_preaccel_probe_rtt_recovered("r-rec", 19.5)
            .unwrap();
        let rec_after = storage.get_preaccel_relay("r-rec").unwrap().unwrap();
        assert_eq!(rec_after.last_probe_ms, Some(19.5));
        assert_eq!(rec_after.last_up_mbps, None);
        assert_eq!(rec_after.last_down_mbps, None);
        assert_eq!(rec_after.last_mbps, None);
        assert!(!is_relay_throughput_degraded(&rec_after));

        // Genuine slow speed (`0.7 / 1.2 Mbps`) MUST NOT be erased by a healthy RTT ping.
        storage
            .update_preaccel_probe_rtt_recovered("r-slow", 18.8)
            .unwrap();
        let slow_after = storage.get_preaccel_relay("r-slow").unwrap().unwrap();
        assert_eq!(slow_after.last_probe_ms, Some(18.8));
        assert_eq!(slow_after.last_up_mbps, Some(0.7));
        assert_eq!(slow_after.last_down_mbps, Some(1.2));
        assert!(is_relay_throughput_degraded(&slow_after));

        // Healthy speeds MUST be preserved on RTT refresh.
        storage
            .update_preaccel_probe_rtt_recovered("r-fast", 20.4)
            .unwrap();
        let fast_after = storage.get_preaccel_relay("r-fast").unwrap().unwrap();
        assert_eq!(fast_after.last_probe_ms, Some(20.4));
        assert_eq!(fast_after.last_up_mbps, Some(35.0));
        assert_eq!(fast_after.last_down_mbps, Some(62.0));
    }

    #[test]
    fn replace_preaccel_e2e_and_dual_speed_metrics_clear_stale_failed_directions() {
        let storage = Storage::open_in_memory().expect("open in-memory storage");

        let mut relay = sample_relay("r-partial", "Partial-Relay", "203.0.113.14", 10);
        relay.last_probe_ms = Some(19.1);
        relay.last_up_mbps = Some(31.73);
        relay.last_down_mbps = Some(57.23);
        relay.last_mbps = Some(31.73);
        relay.last_direct_up_mbps = Some(50.0);
        relay.last_direct_down_mbps = Some(90.0);
        relay.last_speed_ref_node = Some("Old-Node".to_string());
        storage.upsert_preaccel_relay(&relay).unwrap();

        // E2E run where upload passed (24.5 Mbps) but download timed out (None):
        // stale 57.23 Mbps download MUST be cleared, while domestic direct RTT stays intact.
        storage
            .replace_preaccel_e2e_speed_metrics(
                "r-partial",
                None,
                Some(24.5),
                None,
                Some(Some("JP-02")),
            )
            .unwrap();
        let after_e2e = storage.get_preaccel_relay("r-partial").unwrap().unwrap();
        assert_eq!(after_e2e.last_probe_ms, Some(19.1));
        assert_eq!(after_e2e.last_up_mbps, Some(24.5));
        assert_eq!(after_e2e.last_down_mbps, None);
        assert_eq!(after_e2e.last_mbps, Some(24.5));
        assert_eq!(after_e2e.last_speed_ref_node.as_deref(), Some("JP-02"));

        // Dual speed run where direct passed (45/80) but two-hop failed -> sentinel replaces e2e.
        storage
            .replace_preaccel_dual_speed_metrics(
                "r-partial",
                true,
                Some(20.0),
                true,
                Some(45.0),
                Some(80.0),
                true,
                Some(RELAY_FAILED_SPEED_SENTINEL_MBPS),
                Some(RELAY_FAILED_SPEED_SENTINEL_MBPS),
                Some(None),
            )
            .unwrap();
        let after_dual = storage.get_preaccel_relay("r-partial").unwrap().unwrap();
        assert_eq!(after_dual.last_probe_ms, Some(20.0));
        assert_eq!(after_dual.last_direct_up_mbps, Some(45.0));
        assert_eq!(after_dual.last_direct_down_mbps, Some(80.0));
        assert_eq!(
            after_dual.last_up_mbps,
            Some(RELAY_FAILED_SPEED_SENTINEL_MBPS)
        );
        assert_eq!(
            after_dual.last_down_mbps,
            Some(RELAY_FAILED_SPEED_SENTINEL_MBPS)
        );
        assert_eq!(after_dual.last_speed_ref_node, None);
        assert!(is_relay_throughput_degraded(&after_dual));
    }
}
