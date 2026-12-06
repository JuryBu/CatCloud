use super::Storage;
use super::helpers::{row_to_preaccel_relay, upsert_preaccel_relay_with_conn};
use crate::error::CatResult;
use crate::models::PreAccelRelay;
use rusqlite::{OptionalExtension, params};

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
}
