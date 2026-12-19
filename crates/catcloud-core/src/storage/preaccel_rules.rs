use super::Storage;
use super::helpers::{
    normalize_server_host_key, row_to_preaccel_relay, upsert_preaccel_relay_with_conn,
};
use crate::error::{CatError, CatResult};
use crate::models::{HostRelayAffinity, PreAccelRelay};
use rusqlite::{OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

/// Complete dial-affecting identity of a domestic pre-acceleration relay (protocol, host, port,
/// authentication, TLS SNI, certificate verification, and IPv6 capability).
///
/// Used both for single-SQL conditional persistence (so concurrent credential/TLS edits on the
/// same host:port are never polluted by in-flight probes) and for secret-free SHA-256 dial
/// fingerprints in memory/diagnostics (raw credentials are NEVER emitted into fingerprints/logs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreAccelRelayDialIdentity {
    pub protocol: String,
    pub server: String,
    pub port: u16,
    pub password: String,
    pub sni: String,
    pub skip_cert_verify: bool,
    pub supports_ipv6: bool,
}

impl PreAccelRelayDialIdentity {
    pub fn from_relay(relay: &PreAccelRelay) -> Self {
        Self {
            protocol: relay.protocol.trim().to_ascii_lowercase(),
            server: relay.server.trim().to_ascii_lowercase(),
            port: relay.port,
            password: relay.password.clone(),
            sni: relay.sni.as_deref().unwrap_or("").trim().to_string(),
            skip_cert_verify: relay.skip_cert_verify,
            supports_ipv6: relay.supports_ipv6,
        }
    }

    /// Secret-free deterministic fingerprint covering both endpoint and auth/TLS dial fields.
    pub fn fingerprint(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.protocol.as_bytes());
        hasher.update(b"\x00");
        hasher.update(self.server.as_bytes());
        hasher.update(b"\x00");
        hasher.update(self.port.to_le_bytes());
        hasher.update(b"\x00");
        hasher.update(self.password.as_bytes());
        hasher.update(b"\x00");
        hasher.update(self.sni.as_bytes());
        hasher.update(b"\x00");
        hasher.update([u8::from(self.skip_cert_verify), u8::from(self.supports_ipv6)]);
        let digest = hasher.finalize();
        // Hash server hostname/IP along with credentials & TLS fields so no raw custom relay
        // domain or IP is ever leaked when fingerprints appear in route keys or diagnostics.
        let dial_hash = hex::encode(&digest[..12]);
        format!("{}:{}:{dial_hash}", self.protocol, self.port)
    }
}

/// Normalize a proxy node or relay server host string for per-host relay affinity lookups.
pub fn normalize_affinity_host_key(raw: &str) -> String {
    normalize_server_host_key(raw)
}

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

    /// Atomically mark a relay probe failed ONLY when its 7-column dial identity matches
    /// `expected` (covering both enabled and disabled relays for manual latency probes so an edit
    /// during probing can NEVER poison the newly configured endpoint).
    pub fn mark_preaccel_relay_probe_failed_if_dial_identity_matches(
        &self,
        id: &str,
        expected: &PreAccelRelayDialIdentity,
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
              AND lower(trim(protocol)) = ?4
              AND lower(trim(server)) = ?5
              AND port = ?6
              AND password = ?7
              AND COALESCE(trim(sni), '') = ?8
              AND skip_cert_verify = ?9
              AND supports_ipv6 = ?10
            ",
            params![
                id,
                clean_probe_ms,
                RELAY_FAILED_SPEED_SENTINEL_MBPS,
                expected.protocol,
                expected.server,
                i64::from(expected.port),
                expected.password,
                expected.sni,
                i64::from(expected.skip_cert_verify),
                i64::from(expected.supports_ipv6),
            ],
        )?;
        Ok(changed > 0)
    }

    /// Atomically persist a fresh positive domestic RTT (`rtt_ms`) ONLY when the relay's 7-column
    /// dial identity still matches `expected`, clearing any prior `0.0..=0.005` failed sentinel
    /// when `rtt_ms < RELAY_HIGH_LATENCY_DEGRADED_MS`.
    /// Returns `Ok((updated, cleared_sentinel))` so callers advance throughput vs RTT row versions
    /// accurately without spurious conflicts on healthy RTT-only refreshes.
    pub fn update_preaccel_probe_rtt_recovered_if_endpoint_matches(
        &self,
        id: &str,
        expected: &PreAccelRelayDialIdentity,
        rtt_ms: f64,
    ) -> CatResult<(bool, bool)> {
        if !rtt_ms.is_finite() || rtt_ms <= 0.0 {
            return Ok((false, false));
        }
        let clear_sentinel =
            i64::from(rtt_ms < crate::preaccel::generator::RELAY_HIGH_LATENCY_DEGRADED_MS);
        let had_sentinel = self
            .get_preaccel_relay(id)?
            .filter(|row| PreAccelRelayDialIdentity::from_relay(row) == *expected)
            .is_some_and(|row| {
                row.last_up_mbps
                    .is_some_and(|v| v >= 0.0 && v <= RELAY_FAILED_SPEED_SENTINEL_MAX_MBPS)
                    || row
                        .last_down_mbps
                        .is_some_and(|v| v >= 0.0 && v <= RELAY_FAILED_SPEED_SENTINEL_MAX_MBPS)
                    || row
                        .last_mbps
                        .is_some_and(|v| v >= 0.0 && v <= RELAY_FAILED_SPEED_SENTINEL_MAX_MBPS)
            });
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
              AND lower(trim(protocol)) = ?5
              AND lower(trim(server)) = ?6
              AND port = ?7
              AND password = ?8
              AND COALESCE(trim(sni), '') = ?9
              AND skip_cert_verify = ?10
              AND supports_ipv6 = ?11
            ",
            params![
                id,
                rtt_ms,
                RELAY_FAILED_SPEED_SENTINEL_MAX_MBPS,
                clear_sentinel,
                expected.protocol,
                expected.server,
                i64::from(expected.port),
                expected.password,
                expected.sni,
                i64::from(expected.skip_cert_verify),
                i64::from(expected.supports_ipv6),
            ],
        )?;
        let updated = changed > 0;
        Ok((updated, updated && clear_sentinel != 0 && had_sentinel))
    }

    /// Persist a fresh positive domestic RTT (`last_probe_ms`) WITHOUT clearing any existing
    /// failed-throughput sentinel (`0.0 Mbps`). Used when an end-to-end relay check was aborted
    /// due to an unhealthy overseas reference node so previously proven dead relays are NEVER
    /// whitewashed back into the healthy pool.
    pub fn update_preaccel_probe_rtt_only(&self, id: &str, rtt_ms: f64) -> CatResult<bool> {
        if !rtt_ms.is_finite() || rtt_ms <= 0.0 {
            return Ok(false);
        }
        let changed = self.conn.execute(
            "UPDATE preaccel_relays SET last_probe_ms = ?2 WHERE id = ?1",
            params![id, rtt_ms],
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
        // Preserve explicit 0.0 failed-direction sentinels in legacy `last_mbps` so a one-way
        // dead relay (e.g. upload=0.0, download=8.0) is never masked, and NEVER backfill legacy
        // `last_mbps` (which readers treat as upload fallback) from `clean_down` when `clean_up`
        // is `None`.
        let clean_mbps = if clean_up.is_some_and(|v| v <= RELAY_FAILED_SPEED_SENTINEL_MAX_MBPS)
            || clean_down.is_some_and(|v| v <= RELAY_FAILED_SPEED_SENTINEL_MAX_MBPS)
        {
            Some(RELAY_FAILED_SPEED_SENTINEL_MBPS)
        } else {
            clean_up
        };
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

    /// Atomically replace end-to-end speed metrics ONLY if the relay row still exists, remains
    /// enabled, and matches the exact dial identity (endpoint + auth/TLS/IPv6 fields) observed
    /// during probing (prevents concurrent credential/TLS/endpoint edits from being polluted by
    /// stale measurements).
    #[allow(clippy::too_many_arguments)]
    pub fn replace_preaccel_e2e_speed_metrics_if_endpoint_matches(
        &self,
        id: &str,
        expected: &PreAccelRelayDialIdentity,
        last_probe_ms: Option<f64>,
        last_up_mbps: Option<f64>,
        last_down_mbps: Option<f64>,
        last_speed_ref_node: Option<Option<&str>>,
    ) -> CatResult<bool> {
        let clean_probe = last_probe_ms.filter(|&v| v.is_finite() && v > 0.0);
        let clean_up = last_up_mbps.filter(|&v| v.is_finite() && v >= 0.0);
        let clean_down = last_down_mbps.filter(|&v| v.is_finite() && v >= 0.0);
        let clean_mbps = if clean_up.is_some_and(|v| v <= RELAY_FAILED_SPEED_SENTINEL_MAX_MBPS)
            || clean_down.is_some_and(|v| v <= RELAY_FAILED_SPEED_SENTINEL_MAX_MBPS)
        {
            Some(RELAY_FAILED_SPEED_SENTINEL_MBPS)
        } else {
            clean_up
        };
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
              AND enabled = 1
              AND lower(trim(protocol)) = ?8
              AND lower(trim(server)) = ?9
              AND port = ?10
              AND password = ?11
              AND COALESCE(trim(sni), '') = ?12
              AND skip_cert_verify = ?13
              AND supports_ipv6 = ?14
            ",
            params![
                id,
                clean_probe,
                clean_up,
                clean_down,
                clean_mbps,
                update_ref_flag,
                ref_val,
                expected.protocol,
                expected.server,
                i64::from(expected.port),
                expected.password,
                expected.sni,
                i64::from(expected.skip_cert_verify),
                i64::from(expected.supports_ipv6),
            ],
        )?;
        Ok(changed > 0)
    }

    /// Atomically mark a relay failed ONLY if it is still enabled on the exact sampled dial
    /// identity, clearing stale direct throughput & reference-node columns to match
    /// `mark_preaccel_relay_probe_failed`.
    pub fn mark_preaccel_relay_probe_failed_if_endpoint_matches(
        &self,
        id: &str,
        expected: &PreAccelRelayDialIdentity,
        last_probe_ms: Option<f64>,
    ) -> CatResult<bool> {
        let clean_probe = last_probe_ms.filter(|&v| v.is_finite() && v > 0.0);
        let changed = self.conn.execute(
            "
            UPDATE preaccel_relays
            SET last_probe_ms = ?2,
                last_up_mbps = 0.0,
                last_down_mbps = 0.0,
                last_mbps = 0.0,
                last_direct_up_mbps = NULL,
                last_direct_down_mbps = NULL,
                last_speed_ref_node = NULL
            WHERE id = ?1
              AND enabled = 1
              AND lower(trim(protocol)) = ?3
              AND lower(trim(server)) = ?4
              AND port = ?5
              AND password = ?6
              AND COALESCE(trim(sni), '') = ?7
              AND skip_cert_verify = ?8
              AND supports_ipv6 = ?9
            ",
            params![
                id,
                clean_probe,
                expected.protocol,
                expected.server,
                i64::from(expected.port),
                expected.password,
                expected.sni,
                i64::from(expected.skip_cert_verify),
                i64::from(expected.supports_ipv6),
            ],
        )?;
        Ok(changed > 0)
    }

    /// Atomically update direct RTT ONLY if the relay is still enabled on the exact sampled dial
    /// identity.
    pub fn update_preaccel_probe_rtt_only_if_endpoint_matches(
        &self,
        id: &str,
        expected: &PreAccelRelayDialIdentity,
        last_probe_ms: f64,
    ) -> CatResult<bool> {
        let clean_probe = if last_probe_ms.is_finite() && last_probe_ms > 0.0 {
            last_probe_ms
        } else {
            return Ok(false);
        };
        let changed = self.conn.execute(
            "
            UPDATE preaccel_relays
            SET last_probe_ms = ?2
            WHERE id = ?1
              AND enabled = 1
              AND lower(trim(protocol)) = ?3
              AND lower(trim(server)) = ?4
              AND port = ?5
              AND password = ?6
              AND COALESCE(trim(sni), '') = ?7
              AND skip_cert_verify = ?8
              AND supports_ipv6 = ?9
            ",
            params![
                id,
                clean_probe,
                expected.protocol,
                expected.server,
                i64::from(expected.port),
                expected.password,
                expected.sni,
                i64::from(expected.skip_cert_verify),
                i64::from(expected.supports_ipv6),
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
        let any_e2e_failed = clean_up
            .is_some_and(|v| v <= RELAY_FAILED_SPEED_SENTINEL_MAX_MBPS)
            || clean_down.is_some_and(|v| v <= RELAY_FAILED_SPEED_SENTINEL_MAX_MBPS);
        // Mirror `replace_preaccel_e2e_speed_metrics`: preserve 0.0 failed sentinel if either
        // direction failed, and otherwise mirror ONLY measured upload (`clean_up`) — NEVER fall
        // back to `clean_down` so a healthy download can never fabricate an E2E upload baseline.
        let e2e_mbps = if any_e2e_failed {
            Some(RELAY_FAILED_SPEED_SENTINEL_MBPS)
        } else {
            clean_up
        };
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

    /// Snapshot current `(id, priority)` pairs for every relay so callers can atomically roll back
    /// priority changes if a subsequent L2 hot reload is rejected.
    pub fn list_preaccel_relay_priorities(&self) -> CatResult<Vec<(String, i32)>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT id, priority FROM preaccel_relays ORDER BY priority ASC, id ASC")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i32>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Atomically restore a previously captured `(id, priority)` snapshot inside a transaction.
    pub fn restore_preaccel_relay_priorities_atomic(&self, snapshot: &[(String, i32)]) -> CatResult<()> {
        if snapshot.is_empty() {
            return Ok(());
        }
        let tx = self.conn.unchecked_transaction()?;
        {
            let mut stmt = tx.prepare("UPDATE preaccel_relays SET priority = ?2 WHERE id = ?1")?;
            for (id, prio) in snapshot {
                stmt.execute(params![id, prio])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Atomically rewrite `priority = 1..=N` in a single SQLite transaction according to `ordered_ids`.
    ///
    /// Existing relays present in `ordered_ids` are assigned `1..=k` in deduplicated order; any
    /// remaining relays not listed in `ordered_ids` follow in their previous `(priority ASC, id ASC)`
    /// order so callers can pass either a full or partial ordering safely.
    pub fn reorder_preaccel_relays_atomic(
        &self,
        ordered_ids: &[String],
    ) -> CatResult<Vec<PreAccelRelay>> {
        let existing = self.list_preaccel_relays(false)?;
        if existing.is_empty() {
            return Ok(Vec::new());
        }
        let existing_set: HashSet<&str> = existing.iter().map(|r| r.id.as_str()).collect();
        let mut final_order: Vec<String> = Vec::with_capacity(existing.len());
        let mut seen: HashSet<String> = HashSet::with_capacity(existing.len());

        for raw in ordered_ids {
            let trimmed = raw.trim();
            if !trimmed.is_empty()
                && existing_set.contains(trimmed)
                && seen.insert(trimmed.to_string())
            {
                final_order.push(trimmed.to_string());
            }
        }
        for relay in &existing {
            if seen.insert(relay.id.clone()) {
                final_order.push(relay.id.clone());
            }
        }

        let tx = self.conn.unchecked_transaction()?;
        {
            let mut stmt = tx.prepare("UPDATE preaccel_relays SET priority = ?2 WHERE id = ?1")?;
            for (idx, id) in final_order.iter().enumerate() {
                let prio = (idx as i32).saturating_add(1);
                stmt.execute(params![id, prio])?;
            }
        }
        tx.commit()?;
        self.list_preaccel_relays(false)
    }

    /// Atomically promote `relay_id` to `priority = 1`, shifting all other relays down to `2..=N`.
    /// Rejects missing IDs instead of silently preserving existing priorities.
    pub fn promote_preaccel_relay_to_top_atomic(
        &self,
        relay_id: &str,
    ) -> CatResult<Vec<PreAccelRelay>> {
        let trimmed = relay_id.trim();
        if trimmed.is_empty() {
            return Err(CatError::Validation("relay_id cannot be empty".into()));
        }
        if self.get_preaccel_relay(trimmed)?.is_none() {
            return Err(CatError::NotFound(format!(
                "preaccel relay `{trimmed}` not found"
            )));
        }
        let ordered = [trimmed.to_string()];
        self.reorder_preaccel_relays_atomic(&ordered)
    }

    // -------------------------------------------------------------------------
    // 6b. Per-Host Pre-Acceleration Relay Affinity CRUD
    // -------------------------------------------------------------------------

    /// Load all persisted per-host relay affinity records keyed by normalized `host_key`.
    pub fn list_host_relay_affinities(&self) -> CatResult<HashMap<String, HostRelayAffinity>> {
        let mut stmt = self.conn.prepare_cached(
            "
            SELECT host_key, relay_ids_json, tested_relay_hosts_json, updated_at
            FROM host_relay_affinity
            ORDER BY host_key ASC
            ",
        )?;
        let rows = stmt.query_map([], |row| {
            let host_key: String = row.get(0)?;
            let relay_ids_json: String = row.get(1)?;
            let tested_hosts_json: String = row.get(2)?;
            let updated_at: String = row.get(3)?;
            let relay_ids: Vec<String> = serde_json::from_str(&relay_ids_json).unwrap_or_default();
            let tested_relay_hosts: Vec<String> =
                serde_json::from_str(&tested_hosts_json).unwrap_or_default();
            Ok(HostRelayAffinity {
                host_key,
                relay_ids,
                tested_relay_hosts,
                updated_at,
            })
        })?;
        let mut map = HashMap::new();
        for row in rows {
            let rec = row?;
            if !rec.host_key.is_empty() {
                map.insert(rec.host_key.clone(), rec);
            }
        }
        Ok(map)
    }

    /// Fetch the persisted per-host relay affinity record for a single server host.
    pub fn get_host_relay_affinity(&self, host: &str) -> CatResult<Option<HostRelayAffinity>> {
        let key = normalize_affinity_host_key(host);
        if key.is_empty() {
            return Ok(None);
        }
        let mut stmt = self.conn.prepare_cached(
            "
            SELECT host_key, relay_ids_json, tested_relay_hosts_json, updated_at
            FROM host_relay_affinity
            WHERE host_key = ?1
            ",
        )?;
        stmt.query_row(params![key], |row| {
            let host_key: String = row.get(0)?;
            let relay_ids_json: String = row.get(1)?;
            let tested_hosts_json: String = row.get(2)?;
            let updated_at: String = row.get(3)?;
            let relay_ids: Vec<String> = serde_json::from_str(&relay_ids_json).unwrap_or_default();
            let tested_relay_hosts: Vec<String> =
                serde_json::from_str(&tested_hosts_json).unwrap_or_default();
            Ok(HostRelayAffinity {
                host_key,
                relay_ids,
                tested_relay_hosts,
                updated_at,
            })
        })
        .optional()
        .map_err(Into::into)
    }

    /// Insert or update the persisted relay affinity record for `host`.
    pub fn upsert_host_relay_affinity(
        &self,
        host: &str,
        relay_ids: &[String],
        tested_relay_hosts: &[String],
    ) -> CatResult<HostRelayAffinity> {
        let key = normalize_affinity_host_key(host);
        if key.is_empty() {
            return Err(CatError::Validation("host_key cannot be empty".into()));
        }

        let mut clean_relays: Vec<String> = Vec::with_capacity(relay_ids.len());
        let mut seen_relays: HashSet<String> = HashSet::new();
        for id in relay_ids {
            let trimmed = id.trim();
            if !trimmed.is_empty() && seen_relays.insert(trimmed.to_string()) {
                clean_relays.push(trimmed.to_string());
            }
        }

        let mut clean_tested: Vec<String> = Vec::with_capacity(tested_relay_hosts.len());
        let mut seen_tested: HashSet<String> = HashSet::new();
        for h in tested_relay_hosts {
            let norm = normalize_affinity_host_key(h);
            if !norm.is_empty() && seen_tested.insert(norm.clone()) {
                clean_tested.push(norm);
            }
        }

        let updated_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let relay_ids_json = serde_json::to_string(&clean_relays)?;
        let tested_hosts_json = serde_json::to_string(&clean_tested)?;
        self.conn.execute(
            "
            INSERT INTO host_relay_affinity (
                host_key, relay_ids_json, tested_relay_hosts_json, updated_at
            ) VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT(host_key) DO UPDATE SET
                relay_ids_json = excluded.relay_ids_json,
                tested_relay_hosts_json = excluded.tested_relay_hosts_json,
                updated_at = excluded.updated_at
            ",
            params![key, relay_ids_json, tested_hosts_json, updated_at],
        )?;
        Ok(HostRelayAffinity {
            host_key: key,
            relay_ids: clean_relays,
            tested_relay_hosts: clean_tested,
            updated_at,
        })
    }

    /// Delete the persisted affinity record for `host`.
    pub fn delete_host_relay_affinity(&self, host: &str) -> CatResult<bool> {
        let key = normalize_affinity_host_key(host);
        if key.is_empty() {
            return Ok(false);
        }
        let changed = self.conn.execute(
            "DELETE FROM host_relay_affinity WHERE host_key = ?1",
            params![key],
        )?;
        Ok(changed > 0)
    }

    /// Remove `relay_id` from every `host_relay_affinity` row (called when a relay is deleted or
    /// its server/port/protocol endpoint changes). Preserves `tested_relay_hosts` history.
    pub fn prune_relay_id_from_affinities(&self, relay_id: &str) -> CatResult<usize> {
        self.prune_relay_endpoint_from_affinities(relay_id, None)
    }

    /// Remove `relay_id` from every `host_relay_affinity` row and optionally drop `drop_tested_host`
    /// from `tested_relay_hosts` on rows whose remaining `relay_ids` no longer cover that physical
    /// host (e.g. after editing a relay's port/protocol on the same IP so the UI can re-offer probe).
    pub fn prune_relay_endpoint_from_affinities(
        &self,
        relay_id: &str,
        drop_tested_host: Option<&str>,
    ) -> CatResult<usize> {
        let target = relay_id.trim();
        let drop_host_norm = drop_tested_host
            .map(normalize_affinity_host_key)
            .filter(|h| !h.is_empty());
        if target.is_empty() && drop_host_norm.is_none() {
            return Ok(0);
        }
        let existing = self.list_host_relay_affinities()?;
        if existing.is_empty() {
            return Ok(0);
        }
        let mut updates: Vec<(String, Vec<String>, Vec<String>)> = Vec::new();
        for (host_key, rec) in existing {
            let had_relay = !target.is_empty() && rec.relay_ids.iter().any(|id| id == target);
            let remaining_relays: Vec<String> = if had_relay {
                rec.relay_ids
                    .into_iter()
                    .filter(|id| id != target)
                    .collect()
            } else {
                rec.relay_ids
            };
            let had_tested_host = drop_host_norm.as_deref().is_some_and(|dh| {
                remaining_relays.is_empty()
                    && rec
                        .tested_relay_hosts
                        .iter()
                        .any(|h| normalize_affinity_host_key(h) == dh)
            });
            let remaining_tested: Vec<String> = if had_tested_host {
                let dh = drop_host_norm.as_deref().unwrap_or("");
                rec.tested_relay_hosts
                    .into_iter()
                    .filter(|h| normalize_affinity_host_key(h) != dh)
                    .collect()
            } else {
                rec.tested_relay_hosts
            };
            if had_relay || had_tested_host {
                updates.push((host_key, remaining_relays, remaining_tested));
            }
        }
        if updates.is_empty() {
            return Ok(0);
        }
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let tx = self.conn.unchecked_transaction()?;
        {
            let mut stmt = tx.prepare(
                "
                UPDATE host_relay_affinity
                SET relay_ids_json = ?2,
                    tested_relay_hosts_json = ?3,
                    updated_at = ?4
                WHERE host_key = ?1
                ",
            )?;
            for (host_key, remaining_relays, remaining_tested) in &updates {
                let r_json = serde_json::to_string(remaining_relays)?;
                let t_json = serde_json::to_string(remaining_tested)?;
                stmt.execute(params![host_key, r_json, t_json, now])?;
            }
        }
        tx.commit()?;
        Ok(updates.len())
    }

    /// List deduplicated normalized server host keys for all enabled non-UDP nodes currently marked
    /// as probe-verified direct fallback (`entry_is_cn = 2`).
    pub fn list_direct_verified_node_hosts(&self) -> CatResult<Vec<String>> {
        let mut stmt = self.conn.prepare_cached(
            "
            SELECT DISTINCT server, protocol
            FROM nodes
            WHERE enabled != 0
              AND entry_is_cn = 2
              AND TRIM(server) != ''
            ",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut seen = HashSet::new();
        let mut hosts = Vec::new();
        for row in rows {
            let (server, proto) = row?;
            if matches!(
                proto.trim().to_ascii_lowercase().as_str(),
                "hysteria2" | "hy2" | "hysteria" | "tuic" | "wireguard"
            ) {
                continue;
            }
            let norm = normalize_affinity_host_key(&server);
            if !norm.is_empty() && seen.insert(norm.clone()) {
                hosts.push(norm);
            }
        }
        hosts.sort();
        Ok(hosts)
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

        // Download-only E2E write (`up=None, down=Some(17.5)`) MUST NOT backfill legacy `last_mbps`
        // from download, preventing readers from fabricating a fake 17.5 Mbps upload baseline.
        let r_down_only = sample_relay("r-down-only", "Down-Only", "203.0.113.19", 10);
        storage.upsert_preaccel_relay(&r_down_only).unwrap();
        let ident = PreAccelRelayDialIdentity::from_relay(&r_down_only);
        assert!(
            storage
                .replace_preaccel_e2e_speed_metrics_if_endpoint_matches(
                    "r-down-only",
                    &ident,
                    Some(20.0),
                    None,
                    Some(17.5),
                    Some(Some("TW-05")),
                )
                .unwrap()
        );
        let after_down_only = storage.get_preaccel_relay("r-down-only").unwrap().unwrap();
        assert_eq!(after_down_only.last_up_mbps, None);
        assert_eq!(after_down_only.last_down_mbps, Some(17.5));
        assert_eq!(after_down_only.last_mbps, None);
    }

    #[test]
    fn host_relay_affinity_crud_prune_and_atomic_relay_reorder_roundtrip() {
        use crate::models::{ProxyNode, SubscriptionKind, SubscriptionRecord};
        use crate::preaccel::generator::list_direct_hosts_eligible_for_relay_reprobe;

        let storage = Storage::open_in_memory().expect("in-memory storage");
        storage
            .upsert_subscription(&SubscriptionRecord {
                id: "sub-aff".to_string(),
                name: "Aff Sub".to_string(),
                kind: SubscriptionKind::Url,
                url_or_cmd: "https://example.invalid/sub".to_string(),
                enabled: true,
                ..Default::default()
            })
            .unwrap();
        let mut node = ProxyNode {
            id: "n-tag-1".to_string(),
            sub_id: "sub-aff".to_string(),
            name: "TAG-TW-01".to_string(),
            protocol: "ss".to_string(),
            server: "198.51.100.170".to_string(),
            port: 10086,
            enabled: true,
            entry_is_cn: Some(true),
            entry_direct_verified: true,
            ..Default::default()
        };
        storage.upsert_node(&node).unwrap();

        let r_ali = sample_relay("r-ali", "Ali-SH", "203.0.113.10", 10);
        let r_cm = sample_relay("r-cm", "CMCC-NJ", "198.51.100.20", 20);
        let r_cu = sample_relay("r-cu", "CU-SH", "192.0.2.30", 30);
        storage.upsert_preaccel_relay(&r_ali).unwrap();
        storage.upsert_preaccel_relay(&r_cm).unwrap();
        storage.upsert_preaccel_relay(&r_cu).unwrap();

        // Atomic reorder + promote + restore rollback.
        let snap = storage.list_preaccel_relay_priorities().unwrap();
        let reordered = storage
            .reorder_preaccel_relays_atomic(&["r-cm".to_string(), "r-ali".to_string()])
            .unwrap();
        let ids_reordered: Vec<&str> = reordered.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids_reordered, vec!["r-cm", "r-ali", "r-cu"]);
        assert_eq!(reordered[0].priority, 1);
        assert_eq!(reordered[1].priority, 2);
        assert_eq!(reordered[2].priority, 3);

        let promoted = storage.promote_preaccel_relay_to_top_atomic("r-cu").unwrap();
        assert_eq!(promoted[0].id, "r-cu");
        assert_eq!(promoted[0].priority, 1);

        storage.restore_preaccel_relay_priorities_atomic(&snap).unwrap();
        let restored = storage.list_preaccel_relays(false).unwrap();
        assert_eq!(restored[0].id, "r-ali");
        assert_eq!(restored[0].priority, 10);

        // Host affinity upsert, auto-hydration onto `list_nodes`/`list_node_summaries`/`get_node`,
        // eligibility check before & after adding a new physical host relay, and prune.
        storage
            .upsert_host_relay_affinity(
                "198.51.100.170.",
                &[],
                &["203.0.113.10".to_string()],
            )
            .unwrap();
        let direct_hosts = storage.list_direct_verified_node_hosts().unwrap();
        assert_eq!(direct_hosts, vec!["198.51.100.170"]);
        let affs = storage.list_host_relay_affinities().unwrap();
        let eligible = list_direct_hosts_eligible_for_relay_reprobe(
            &direct_hosts,
            &affs,
            &[r_ali.clone(), r_cm.clone()],
        );
        assert_eq!(eligible, vec!["198.51.100.170"]);

        // Once CMCC relay succeeds, affinity attaches and eligibility clears.
        storage
            .upsert_host_relay_affinity(
                "198.51.100.170",
                &["r-cm".to_string()],
                &["203.0.113.10".to_string(), "198.51.100.20".to_string()],
            )
            .unwrap();
        node = storage.get_node("n-tag-1").unwrap().unwrap();
        assert_eq!(node.affinity_relay_ids, vec!["r-cm"]);
        let summaries = storage.list_node_summaries().unwrap();
        assert_eq!(summaries[0].affinity_relay_ids, vec!["r-cm"]);
        let affs2 = storage.list_host_relay_affinities().unwrap();
        assert!(
            list_direct_hosts_eligible_for_relay_reprobe(
                &direct_hosts,
                &affs2,
                &[r_ali.clone(), r_cm.clone()],
            )
            .is_empty()
        );

        // Pruning `r-cm` clears relay_ids while keeping tested_relay_hosts intact.
        assert_eq!(storage.prune_relay_id_from_affinities("r-cm").unwrap(), 1);
        let after_prune = storage
            .get_host_relay_affinity("198.51.100.170")
            .unwrap()
            .unwrap();
        assert!(after_prune.relay_ids.is_empty());
        assert_eq!(after_prune.tested_relay_hosts.len(), 2);
    }

    #[test]
    fn dial_identity_conditional_sql_blocks_credential_tls_mutation_and_clears_direct_cols_on_fail() {
        let storage = Storage::open_in_memory().expect("open mem db");
        let mut relay = PreAccelRelay {
            id: "r-dial-1".to_string(),
            name: "Relay-SH".to_string(),
            provider: "Aliyun".to_string(),
            region: "SH".to_string(),
            server: "198.51.100.55".to_string(),
            port: 443,
            protocol: "anytls".to_string(),
            password: "initial-secret-token".to_string(),
            sni: Some("edge-a.example.invalid".to_string()),
            skip_cert_verify: false,
            priority: 1,
            expires_at: None,
            enabled: true,
            last_probe_ms: Some(18.0),
            last_mbps: Some(25.0),
            last_up_mbps: Some(25.0),
            last_down_mbps: Some(20.0),
            supports_ipv6: false,
            last_speed_ref_node: Some("TW-Ref-Old".to_string()),
            last_direct_up_mbps: Some(30.0),
            last_direct_down_mbps: Some(28.0),
        };
        storage.upsert_preaccel_relay(&relay).unwrap();
        let sampled_ident = PreAccelRelayDialIdentity::from_relay(&relay);
        let fp1 = sampled_ident.fingerprint();
        assert!(
            !fp1.contains("initial-secret-token"),
            "dial fingerprint must NEVER expose raw credentials"
        );
        assert!(
            !fp1.contains("198.51.100.55"),
            "dial fingerprint must NEVER expose raw server host/IP into logs or route keys"
        );

        // Concurrent credential rotation on the exact same (protocol, server, port):
        relay.password = "rotated-secret-token".to_string();
        storage.upsert_preaccel_relay(&relay).unwrap();
        let rotated_ident = PreAccelRelayDialIdentity::from_relay(&relay);
        assert_ne!(fp1, rotated_ident.fingerprint());

        // Stale measurement sampled under old password MUST be rejected atomically!
        let stale_ok = storage
            .replace_preaccel_e2e_speed_metrics_if_endpoint_matches(
                &relay.id,
                &sampled_ident,
                Some(22.0),
                Some(1.0),
                Some(0.5),
                Some(Some("TW-Ref-Stale")),
            )
            .unwrap();
        assert!(
            !stale_ok,
            "same host:port with rotated password must reject stale E2E persistence"
        );

        // Matching rotated dial identity marking failed MUST succeed AND clear stale direct
        // throughput & reference-node columns (matching `mark_preaccel_relay_probe_failed`).
        let failed_ok = storage
            .mark_preaccel_relay_probe_failed_if_endpoint_matches(
                &relay.id,
                &rotated_ident,
                Some(15.0),
            )
            .unwrap();
        assert!(failed_ok);
        let after = storage.get_preaccel_relay(&relay.id).unwrap().unwrap();
        assert_eq!(after.last_up_mbps, Some(0.0));
        assert_eq!(after.last_down_mbps, Some(0.0));
        assert_eq!(after.last_mbps, Some(0.0));
        assert_eq!(after.last_direct_up_mbps, None);
        assert_eq!(after.last_direct_down_mbps, None);
        assert_eq!(after.last_speed_ref_node, None);

        // `replace_preaccel_dual_speed_metrics` must NEVER copy healthy download into `last_mbps`
        // when E2E upload is missing, and must write 0.0 sentinel when E2E download fails.
        storage
            .replace_preaccel_dual_speed_metrics(
                &relay.id,
                true,
                Some(20.0),
                false,
                None,
                None,
                true,
                None,
                Some(17.5),
                Some(Some("TW-Ref")),
            )
            .unwrap();
        let after_down_only = storage.get_preaccel_relay(&relay.id).unwrap().unwrap();
        assert_eq!(after_down_only.last_up_mbps, None);
        assert_eq!(after_down_only.last_down_mbps, Some(17.5));
        assert_eq!(
            after_down_only.last_mbps, None,
            "dual writer must NEVER fabricate E2E upload via last_mbps from clean_down"
        );

        storage
            .replace_preaccel_dual_speed_metrics(
                &relay.id,
                false,
                None,
                false,
                None,
                None,
                true,
                Some(18.0),
                Some(0.0),
                None,
            )
            .unwrap();
        let after_down_zero = storage.get_preaccel_relay(&relay.id).unwrap().unwrap();
        assert_eq!(after_down_zero.last_mbps, Some(0.0));

        // R7 regressions (D2 + P2-H):
        // 1. `update_preaccel_probe_rtt_recovered_if_endpoint_matches` distinguishes actual
        //    sentinel clearance (`cleared_sentinel=true`) from healthy RTT-only refresh
        //    (`cleared_sentinel=false`), and atomically rejects stale dial identities.
        let (stale_rtt_ok, stale_cleared) = storage
            .update_preaccel_probe_rtt_recovered_if_endpoint_matches(&relay.id, &sampled_ident, 18.0)
            .unwrap();
        assert!(!stale_rtt_ok && !stale_cleared);

        let (rec_ok, rec_cleared) = storage
            .update_preaccel_probe_rtt_recovered_if_endpoint_matches(&relay.id, &rotated_ident, 24.5)
            .unwrap();
        assert!(
            rec_ok && rec_cleared,
            "recovering a 0.0-sentinel row with <120ms RTT must report cleared_sentinel=true"
        );
        let after_rec = storage.get_preaccel_relay(&relay.id).unwrap().unwrap();
        assert_eq!(after_rec.last_probe_ms, Some(24.5));
        assert_eq!(after_rec.last_down_mbps, None);
        assert_eq!(after_rec.last_mbps, None);

        // Subsequent healthy RTT-only refresh on a clean row MUST report `cleared_sentinel=false`!
        let (clean_ok, clean_cleared) = storage
            .update_preaccel_probe_rtt_recovered_if_endpoint_matches(&relay.id, &rotated_ident, 21.0)
            .unwrap();
        assert!(
            clean_ok && !clean_cleared,
            "healthy RTT-only refresh without 0.0 sentinel must report cleared_sentinel=false"
        );

        // 2. `mark_preaccel_relay_probe_failed_if_dial_identity_matches` rejects edited endpoints
        //    even for disabled relays, while succeeding for matching disabled relays.
        relay.enabled = false;
        storage.upsert_preaccel_relay(&relay).unwrap();
        assert!(
            !storage
                .mark_preaccel_relay_probe_failed_if_dial_identity_matches(
                    &relay.id,
                    &sampled_ident,
                    None
                )
                .unwrap(),
            "old dial identity MUST NOT poison an edited disabled relay"
        );
        assert!(
            storage
                .mark_preaccel_relay_probe_failed_if_dial_identity_matches(
                    &relay.id,
                    &rotated_ident,
                    None
                )
                .unwrap(),
            "matching dial identity on disabled relay must commit failed sentinel"
        );
        let after_disabled_fail = storage.get_preaccel_relay(&relay.id).unwrap().unwrap();
        assert_eq!(after_disabled_fail.last_probe_ms, None);
        assert_eq!(after_disabled_fail.last_mbps, Some(0.0));
    }
}
