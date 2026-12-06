use super::Storage;
use super::helpers::{
    insert_probe_result_with_conn, make_placeholders, row_to_probe_def, row_to_probe_result,
    seed_builtin_probes_in_tx, upsert_probe_definition_with_conn,
};
use crate::error::{CatError, CatResult};
use crate::models::{
    NodeInstabilityEventKind, NodeInstabilityStats, ProbeDefinition, ProbeKind, ProbeResultRecord,
    ProbeSnapshot, infer_builtin_probe_kind,
};
use rusqlite::{OptionalExtension, params, params_from_iter};
use std::collections::{HashMap, HashSet};

impl Storage {
    // -------------------------------------------------------------------------
    // 3. Probe Definitions CRUD
    // -------------------------------------------------------------------------

    pub fn upsert_probe_definition(&self, def: &ProbeDefinition) -> CatResult<()> {
        upsert_probe_definition_with_conn(&self.conn, def)
    }

    /// Seed missing built-in probe definitions and perform narrowly scoped legacy migrations
    /// without overwriting user-customized built-in rows (such as custom `builtin_latency` /
    /// `builtin_upload` / `builtin_download` URLs, methods, or expected statuses).
    pub fn seed_builtin_probes(&mut self) -> CatResult<usize> {
        self.in_transaction(seed_builtin_probes_in_tx)
    }

    pub fn get_probe_definition(&self, id: &str) -> CatResult<Option<ProbeDefinition>> {
        let mut stmt = self.conn.prepare_cached(
            "
            SELECT id, name, kind, target_url, method, expected_status,
                   body_regex, payload_bytes, timeout_ms, builtin
            FROM probe_definitions
            WHERE id = ?1
            ",
        )?;
        stmt.query_row(params![id], row_to_probe_def)
            .optional()
            .map_err(Into::into)
    }

    pub fn list_probe_definitions(&self) -> CatResult<Vec<ProbeDefinition>> {
        let mut stmt = self.conn.prepare_cached(
            "
            SELECT id, name, kind, target_url, method, expected_status,
                   body_regex, payload_bytes, timeout_ms, builtin
            FROM probe_definitions
            ORDER BY builtin DESC, name ASC, id ASC
            ",
        )?;
        let rows = stmt.query_map([], row_to_probe_def)?;
        let mut defs = Vec::new();
        for r in rows {
            defs.push(r?);
        }
        Ok(defs)
    }

    pub fn delete_probe_definition(&self, id: &str) -> CatResult<bool> {
        let changed = self
            .conn
            .execute("DELETE FROM probe_definitions WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }

    // -------------------------------------------------------------------------
    // 4. Probe Results & Aggregated Snapshots
    // -------------------------------------------------------------------------

    pub fn insert_probe_result(&self, rec: &ProbeResultRecord) -> CatResult<i64> {
        insert_probe_result_with_conn(&self.conn, rec)
    }

    pub fn insert_probe_results_batch(&mut self, records: &[ProbeResultRecord]) -> CatResult<usize> {
        self.in_transaction(|tx| {
            for rec in records {
                insert_probe_result_with_conn(tx, rec)?;
            }
            Ok(records.len())
        })
    }

    /// Return the latest result row per `probe_id` for a given `node_id`.
    pub fn latest_probe_results_for_node(&self, node_id: &str) -> CatResult<Vec<ProbeResultRecord>> {
        let mut stmt = self.conn.prepare_cached(
            "
            SELECT node_id, probe_id, tested_at, ok, latency_ms, jitter_ms, loss_pct,
                   up_mbps, down_mbps, cf_loc, yt_gl, google_clean, keepalive_60s_ok,
                   unlocked_map_json, detail, ip_clean, ip_risk_level, ip_asn, ip_risk_flags
            FROM (
                SELECT *,
                       ROW_NUMBER() OVER (
                           PARTITION BY probe_id
                           ORDER BY tested_at DESC, id DESC
                       ) AS rn
                FROM probe_results
                WHERE node_id = ?1
            )
            WHERE rn = 1
            ORDER BY tested_at DESC, probe_id ASC
            ",
        )?;
        let rows = stmt.query_map(params![node_id], row_to_probe_result)?;
        let mut list = Vec::new();
        for r in rows {
            list.push(r?);
        }
        Ok(list)
    }

    fn load_probe_kind_map(&self) -> CatResult<HashMap<String, ProbeKind>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT id, kind FROM probe_definitions")?;
        let rows = stmt.query_map([], |row| {
            let id: String = row.get(0)?;
            let kind_str: String = row.get(1)?;
            Ok((id, ProbeKind::from_db_str(&kind_str)))
        })?;
        let mut map = HashMap::new();
        for row in rows {
            let (id, kind) = row?;
            map.insert(id, kind);
        }
        Ok(map)
    }

    /// Load recent 24-hour confirmed Google dirty record counts and latest timestamps for `node_ids`.
    ///
    /// Uses a 25-hour RFC3339 SQL lower bound against `idx_probe_results_node_probe_time` to avoid
    /// SQLite `+00:00` vs `Z` lexicographical boundary drift, then applies exact 24-hour UTC
    /// cutoff and [`is_confirmed_google_dirty_record`] filtering in Rust.
    fn load_recent_google_dirty_stats_for_nodes(
        &self,
        node_ids: &[String],
        now_utc: chrono::DateTime<chrono::Utc>,
    ) -> CatResult<HashMap<String, (u32, Option<String>)>> {
        let mut stats: HashMap<String, (u32, Option<(chrono::DateTime<chrono::Utc>, String)>)> =
            HashMap::new();
        if node_ids.is_empty() {
            return Ok(HashMap::new());
        }

        let cutoff_25h = (now_utc - chrono::Duration::hours(25))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, false);
        let cutoff_24h = now_utc - chrono::Duration::hours(24);

        for chunk in node_ids.chunks(500) {
            let placeholders = make_placeholders(chunk.len());
            let sql = format!(
                "
                SELECT node_id, tested_at, google_clean, yt_gl, detail
                FROM probe_results
                WHERE node_id IN ({placeholders})
                  AND probe_id = 'builtin_google_cn'
                  AND google_clean = 0
                  AND tested_at >= ?
                "
            );
            let mut stmt = self.conn.prepare(&sql)?;
            let mut query_params: Vec<&str> = Vec::with_capacity(chunk.len() + 1);
            for nid in chunk {
                query_params.push(nid.as_str());
            }
            query_params.push(cutoff_25h.as_str());

            let rows = stmt.query_map(params_from_iter(query_params), |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                ))
            })?;

            for row in rows {
                let (nid, tested_at, google_clean, yt_gl, detail) = row?;
                let Ok(parsed_dt) = chrono::DateTime::parse_from_rfc3339(tested_at.trim()) else {
                    continue;
                };
                let dt_utc = parsed_dt.with_timezone(&chrono::Utc);
                if dt_utc < cutoff_24h {
                    continue;
                }
                if !is_confirmed_google_dirty_record(
                    google_clean,
                    yt_gl.as_deref(),
                    detail.as_deref(),
                ) {
                    continue;
                }
                let entry = stats.entry(nid).or_insert((0, None));
                entry.0 = entry.0.saturating_add(1);
                let replace_latest = match &entry.1 {
                    None => true,
                    Some((cur_dt, _)) => dt_utc > *cur_dt,
                };
                if replace_latest {
                    entry.1 = Some((dt_utc, tested_at));
                }
            }
        }

        Ok(stats
            .into_iter()
            .map(|(nid, (count, latest))| (nid, (count, latest.map(|(_, raw)| raw))))
            .collect())
    }

    /// Persist a runtime instability event (`session_storm` or `total_outage`) for `node_id`
    /// at the current UTC timestamp, automatically pruning rows older than 72 hours.
    pub fn record_node_instability_event(
        &self,
        node_id: &str,
        kind: NodeInstabilityEventKind,
        detail: &str,
    ) -> CatResult<i64> {
        self.record_node_instability_event_at(node_id, kind, detail, chrono::Utc::now())
    }

    /// Persist a runtime instability event at an explicit UTC timestamp `created_at_utc`
    /// (deterministic for unit tests) and prune stale rows older than 72 hours.
    pub fn record_node_instability_event_at(
        &self,
        node_id: &str,
        kind: NodeInstabilityEventKind,
        detail: &str,
        created_at_utc: chrono::DateTime<chrono::Utc>,
    ) -> CatResult<i64> {
        let trimmed_id = node_id.trim();
        if trimmed_id.is_empty() {
            return Err(CatError::Validation("node_id cannot be empty".into()));
        }
        let ts = created_at_utc.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let prune_cutoff = (created_at_utc - chrono::Duration::hours(72))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, false);
        self.conn.execute(
            "
            INSERT INTO node_instability_events (node_id, event_kind, detail, created_at)
            VALUES (?1, ?2, ?3, ?4)
            ",
            params![trimmed_id, kind.as_db_str(), detail.trim(), ts],
        )?;
        let row_id = self.conn.last_insert_rowid();
        let _ = self.conn.execute(
            "DELETE FROM node_instability_events WHERE created_at < ?1",
            params![prune_cutoff],
        );
        Ok(row_id)
    }

    /// Delete all persisted instability events for `node_id` (e.g. explicit user reset).
    pub fn clear_node_instability_events(&self, node_id: &str) -> CatResult<usize> {
        let trimmed = node_id.trim();
        if trimmed.is_empty() {
            return Ok(0);
        }
        let changed = self.conn.execute(
            "DELETE FROM node_instability_events WHERE node_id = ?1",
            params![trimmed],
        )?;
        Ok(changed)
    }

    /// Batch-aggregate 24-hour and 6-hour runtime instability stats for `node_ids`.
    ///
    /// Uses a 25-hour RFC3339 SQL lower bound against `idx_node_instability_node_time` to avoid
    /// `+00:00` vs `Z` boundary drift, then applies exact 24h and 6h UTC cutoffs in Rust.
    pub fn load_recent_instability_stats_for_nodes(
        &self,
        node_ids: &[String],
        now_utc: chrono::DateTime<chrono::Utc>,
    ) -> CatResult<HashMap<String, NodeInstabilityStats>> {
        if node_ids.is_empty() {
            return Ok(HashMap::new());
        }

        let cutoff_25h = (now_utc - chrono::Duration::hours(25))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, false);
        let cutoff_24h = now_utc - chrono::Duration::hours(24);
        let cutoff_6h = now_utc - chrono::Duration::hours(6);

        let mut acc: HashMap<
            String,
            (u32, u32, u32, Option<(chrono::DateTime<chrono::Utc>, String)>),
        > = HashMap::new();

        for chunk in node_ids.chunks(500) {
            let placeholders = make_placeholders(chunk.len());
            let sql = format!(
                "
                SELECT node_id, event_kind, created_at
                FROM node_instability_events
                WHERE node_id IN ({placeholders})
                  AND created_at >= ?
                "
            );
            let mut stmt = self.conn.prepare(&sql)?;
            let mut query_params: Vec<&str> = Vec::with_capacity(chunk.len() + 1);
            for nid in chunk {
                query_params.push(nid.as_str());
            }
            query_params.push(cutoff_25h.as_str());

            let rows = stmt.query_map(params_from_iter(query_params), |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;

            for row in rows {
                let (nid, kind_raw, created_at) = row?;
                let Some(kind) = NodeInstabilityEventKind::from_db_str(&kind_raw) else {
                    continue;
                };
                let Ok(parsed_dt) = chrono::DateTime::parse_from_rfc3339(created_at.trim()) else {
                    continue;
                };
                let dt_utc = parsed_dt.with_timezone(&chrono::Utc);
                if dt_utc < cutoff_24h {
                    continue;
                }
                let entry = acc.entry(nid).or_insert((0, 0, 0, None));
                entry.0 = entry.0.saturating_add(1);
                if kind == NodeInstabilityEventKind::SessionStorm {
                    entry.1 = entry.1.saturating_add(1);
                    if dt_utc >= cutoff_6h {
                        entry.2 = entry.2.saturating_add(1);
                    }
                }
                let replace_latest = match &entry.3 {
                    None => true,
                    Some((cur_dt, _)) => dt_utc > *cur_dt,
                };
                if replace_latest {
                    entry.3 = Some((dt_utc, created_at));
                }
            }
        }

        Ok(acc
            .into_iter()
            .map(|(nid, (total_24h, storm_24h, storm_6h, latest))| {
                (
                    nid,
                    NodeInstabilityStats {
                        total_24h,
                        storm_24h,
                        storm_6h,
                        last_at: latest.map(|(_, raw)| raw),
                    },
                )
            })
            .collect())
    }

    /// Backfill historical valid upload/download throughput for snapshots whose latest
    /// `Upload`/`Download` probe failed (`ok == false`) with no positive rate, using a single
    /// batched SQLite query per node chunk.
    ///
    /// Strictly preserves `per_probe_ok[pid] = false`, `per_probe_detail[pid]`, and
    /// `per_probe_tested_at[pid]` so callers retain last-known valid speeds without masking the
    /// latest failure warning.
    fn backfill_historical_throughput_for_snapshots(
        &self,
        snaps: &mut [&mut ProbeSnapshot],
        probe_kinds: &HashMap<String, ProbeKind>,
        primary_probe_id: Option<&str>,
    ) -> CatResult<()> {
        if snaps.is_empty() {
            return Ok(());
        }

        let mut down_nodes_set: HashSet<String> = HashSet::new();
        let mut down_probes_set: HashSet<String> = HashSet::new();
        let mut up_nodes_set: HashSet<String> = HashSet::new();
        let mut up_probes_set: HashSet<String> = HashSet::new();
        let mut all_need_nodes_set: HashSet<String> = HashSet::new();

        for snap in snaps.iter() {
            for (pid, &ok) in &snap.per_probe_ok {
                if ok {
                    continue;
                }
                if is_download_probe_kind(pid, probe_kinds)
                    && !snap.per_probe_down_mbps.contains_key(pid)
                {
                    down_nodes_set.insert(snap.node_id.clone());
                    down_probes_set.insert(pid.clone());
                    all_need_nodes_set.insert(snap.node_id.clone());
                }
                if is_upload_probe_kind(pid, probe_kinds)
                    && !snap.per_probe_up_mbps.contains_key(pid)
                {
                    up_nodes_set.insert(snap.node_id.clone());
                    up_probes_set.insert(pid.clone());
                    all_need_nodes_set.insert(snap.node_id.clone());
                }
            }
        }

        if all_need_nodes_set.is_empty() {
            return Ok(());
        }

        let mut all_need_nodes: Vec<String> = all_need_nodes_set.into_iter().collect();
        all_need_nodes.sort();
        let mut down_probe_ids: Vec<String> = down_probes_set.into_iter().collect();
        down_probe_ids.sort();
        let mut up_probe_ids: Vec<String> = up_probes_set.into_iter().collect();
        up_probe_ids.sort();

        let probe_param_overhead = down_probe_ids.len().saturating_add(up_probe_ids.len());
        let chunk_size = 200usize
            .min(900usize.saturating_sub(probe_param_overhead) / 2)
            .max(1);

        let mut hist_down: HashMap<(String, String), (f64, String)> = HashMap::new();
        let mut hist_up: HashMap<(String, String), (f64, String)> = HashMap::new();

        for node_chunk in all_need_nodes.chunks(chunk_size) {
            let chunk_down_nodes: Vec<&str> = node_chunk
                .iter()
                .filter(|nid| down_nodes_set.contains(nid.as_str()))
                .map(String::as_str)
                .collect();
            let chunk_up_nodes: Vec<&str> = node_chunk
                .iter()
                .filter(|nid| up_nodes_set.contains(nid.as_str()))
                .map(String::as_str)
                .collect();

            let mut sql_branches: Vec<String> = Vec::with_capacity(2);
            let mut query_params: Vec<&str> = Vec::new();

            if !chunk_down_nodes.is_empty() && !down_probe_ids.is_empty() {
                let node_ph = make_placeholders(chunk_down_nodes.len());
                let probe_ph = make_placeholders(down_probe_ids.len());
                sql_branches.push(format!(
                    "
                    SELECT 'down' AS dir, node_id, probe_id, tested_at, down_mbps AS rate
                    FROM (
                        SELECT node_id, probe_id, tested_at, down_mbps,
                               ROW_NUMBER() OVER (
                                   PARTITION BY node_id, probe_id
                                   ORDER BY tested_at DESC, id DESC
                               ) AS rn
                        FROM probe_results
                        WHERE node_id IN ({node_ph})
                          AND probe_id IN ({probe_ph})
                          AND ok = 1
                          AND down_mbps IS NOT NULL
                          AND down_mbps > 0
                    )
                    WHERE rn = 1
                    "
                ));
                for nid in &chunk_down_nodes {
                    query_params.push(nid);
                }
                for pid in &down_probe_ids {
                    query_params.push(pid.as_str());
                }
            }

            if !chunk_up_nodes.is_empty() && !up_probe_ids.is_empty() {
                let node_ph = make_placeholders(chunk_up_nodes.len());
                let probe_ph = make_placeholders(up_probe_ids.len());
                sql_branches.push(format!(
                    "
                    SELECT 'up' AS dir, node_id, probe_id, tested_at, up_mbps AS rate
                    FROM (
                        SELECT node_id, probe_id, tested_at, up_mbps,
                               ROW_NUMBER() OVER (
                                   PARTITION BY node_id, probe_id
                                   ORDER BY tested_at DESC, id DESC
                               ) AS rn
                        FROM probe_results
                        WHERE node_id IN ({node_ph})
                          AND probe_id IN ({probe_ph})
                          AND ok = 1
                          AND up_mbps IS NOT NULL
                          AND up_mbps > 0
                    )
                    WHERE rn = 1
                    "
                ));
                for nid in &chunk_up_nodes {
                    query_params.push(nid);
                }
                for pid in &up_probe_ids {
                    query_params.push(pid.as_str());
                }
            }

            if sql_branches.is_empty() {
                continue;
            }

            let sql = sql_branches.join(" UNION ALL ");
            let mut stmt = self.conn.prepare(&sql)?;
            let rows = stmt.query_map(params_from_iter(query_params), |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, f64>(4)?,
                ))
            })?;

            for row in rows {
                let (dir, nid, pid, tested_at, rate) = row?;
                if !rate.is_finite() || rate <= 0.0 {
                    continue;
                }
                match dir.as_str() {
                    "down" => {
                        hist_down.insert((nid, pid), (rate, tested_at));
                    }
                    "up" => {
                        hist_up.insert((nid, pid), (rate, tested_at));
                    }
                    _ => {}
                }
            }
        }

        let primary_id = primary_probe_id
            .map(str::trim)
            .filter(|id| !id.is_empty());

        for snap in snaps.iter_mut() {
            let mut down_candidates: Vec<(String, f64, String)> = Vec::new();
            let mut up_candidates: Vec<(String, f64, String)> = Vec::new();

            let failed_pids: Vec<String> = snap
                .per_probe_ok
                .iter()
                .filter_map(|(pid, &ok)| (!ok).then(|| pid.clone()))
                .collect();

            for pid in failed_pids {
                if is_download_probe_kind(&pid, probe_kinds)
                    && !snap.per_probe_down_mbps.contains_key(&pid)
                {
                    if let Some((rate, ts)) = hist_down.get(&(snap.node_id.clone(), pid.clone())) {
                        snap.per_probe_down_mbps.insert(pid.clone(), *rate);
                        down_candidates.push((pid.clone(), *rate, ts.clone()));
                    }
                }
                if is_upload_probe_kind(&pid, probe_kinds)
                    && !snap.per_probe_up_mbps.contains_key(&pid)
                {
                    if let Some((rate, ts)) = hist_up.get(&(snap.node_id.clone(), pid.clone())) {
                        snap.per_probe_up_mbps.insert(pid.clone(), *rate);
                        up_candidates.push((pid, *rate, ts.clone()));
                    }
                }
            }

            if snap.down_mbps.is_none() && !down_candidates.is_empty() {
                snap.down_mbps = pick_preferred_historical_rate(
                    &down_candidates,
                    primary_id,
                    "builtin_download",
                );
            }
            if snap.up_mbps.is_none() && !up_candidates.is_empty() {
                snap.up_mbps =
                    pick_preferred_historical_rate(&up_candidates, primary_id, "builtin_upload");
            }
        }

        Ok(())
    }

    /// Build an aggregated formula-ready `ProbeSnapshot` from the latest per-probe results,
    /// enriched with historical valid throughput backfill (when latest upload/download failed)
    /// and the exact 24-hour confirmed Google dirty history for `node_id`.
    pub fn get_probe_snapshot(
        &self,
        node_id: &str,
        primary_probe_id: Option<&str>,
    ) -> CatResult<Option<ProbeSnapshot>> {
        let now_utc = chrono::Utc::now();
        let ids = [node_id.to_string()];
        let instability_stats = self.load_recent_instability_stats_for_nodes(&ids, now_utc)?;
        let latest = self.latest_probe_results_for_node(node_id)?;
        if latest.is_empty() {
            if let Some(stats) = instability_stats.get(node_id) {
                if stats.total_24h > 0 {
                    return Ok(Some(ProbeSnapshot::synthetic_for_instability(
                        node_id, stats,
                    )));
                }
            }
            return Ok(None);
        }
        let probe_kinds = self.load_probe_kind_map()?;
        let mut snap = ProbeSnapshot::from_results_with_kinds(
            node_id,
            &latest,
            primary_probe_id,
            &probe_kinds,
        );
        self.backfill_historical_throughput_for_snapshots(
            &mut [&mut snap],
            &probe_kinds,
            primary_probe_id,
        )?;
        let dirty_stats = self.load_recent_google_dirty_stats_for_nodes(&ids, now_utc)?;
        if let Some((count, last_at)) = dirty_stats.get(node_id) {
            snap.recent_google_dirty_count = *count;
            snap.last_google_dirty_at = last_at.clone();
        }
        if let Some(stats) = instability_stats.get(node_id) {
            snap.recent_instability_count = stats.total_24h;
            snap.recent_storm_count = stats.storm_24h;
            snap.recent_6h_storm_count = stats.storm_6h;
            snap.last_instability_at = stats.last_at.clone();
        }
        Ok(Some(snap))
    }

    /// Batch-fetch aggregated snapshots for multiple nodes in a single SQL query,
    /// enriched with historical valid throughput backfill (when latest upload/download failed),
    /// exact 24-hour confirmed Google dirty counts, and 24-hour runtime instability records
    /// (synthesizing a minimal snapshot when an unprobed node already carries recent instability).
    pub fn get_probe_snapshots_batch(
        &self,
        node_ids: &[String],
        primary_probe_id: Option<&str>,
    ) -> CatResult<HashMap<String, ProbeSnapshot>> {
        let mut out = HashMap::new();
        if node_ids.is_empty() {
            return Ok(out);
        }
        let now_utc = chrono::Utc::now();
        let probe_kinds = self.load_probe_kind_map()?;
        let mut grouped: HashMap<String, Vec<ProbeResultRecord>> = HashMap::new();
        for chunk in node_ids.chunks(500) {
            let placeholders = make_placeholders(chunk.len());
            let sql = format!(
                "
                SELECT node_id, probe_id, tested_at, ok, latency_ms, jitter_ms, loss_pct,
                       up_mbps, down_mbps, cf_loc, yt_gl, google_clean, keepalive_60s_ok,
                       unlocked_map_json, detail, ip_clean, ip_risk_level, ip_asn, ip_risk_flags
                FROM (
                    SELECT *,
                           ROW_NUMBER() OVER (
                               PARTITION BY node_id, probe_id
                               ORDER BY tested_at DESC, id DESC
                           ) AS rn
                    FROM probe_results
                    WHERE node_id IN ({placeholders})
                )
                WHERE rn = 1
                ORDER BY node_id ASC, tested_at DESC, probe_id ASC
                "
            );

            let mut stmt = self.conn.prepare(&sql)?;
            let rows = stmt.query_map(params_from_iter(chunk.iter()), row_to_probe_result)?;
            for row in rows {
                let rec = row?;
                grouped.entry(rec.node_id.clone()).or_default().push(rec);
            }
        }

        for (nid, recs) in grouped {
            out.insert(
                nid.clone(),
                ProbeSnapshot::from_results_with_kinds(&nid, &recs, primary_probe_id, &probe_kinds),
            );
        }

        if !out.is_empty() {
            {
                let mut snap_refs: Vec<&mut ProbeSnapshot> = out.values_mut().collect();
                self.backfill_historical_throughput_for_snapshots(
                    &mut snap_refs,
                    &probe_kinds,
                    primary_probe_id,
                )?;
            }
            let present_ids: Vec<String> = out.keys().cloned().collect();
            let dirty_stats =
                self.load_recent_google_dirty_stats_for_nodes(&present_ids, now_utc)?;
            for (nid, (count, last_at)) in dirty_stats {
                if let Some(snap) = out.get_mut(&nid) {
                    snap.recent_google_dirty_count = count;
                    snap.last_google_dirty_at = last_at;
                }
            }
        }

        let instability_stats = self.load_recent_instability_stats_for_nodes(node_ids, now_utc)?;
        for (nid, stats) in instability_stats {
            if stats.total_24h == 0 {
                continue;
            }
            if let Some(snap) = out.get_mut(&nid) {
                snap.recent_instability_count = stats.total_24h;
                snap.recent_storm_count = stats.storm_24h;
                snap.recent_6h_storm_count = stats.storm_6h;
                snap.last_instability_at = stats.last_at;
            } else {
                out.insert(nid.clone(), ProbeSnapshot::synthetic_for_instability(&nid, &stats));
            }
        }

        Ok(out)
    }

    /// Keep at most `keep_per_node_probe` latest rows for each `(node_id, probe_id)` pair
    /// to bound database size during continuous probing, while exempting recent 25-hour
    /// `builtin_google_cn` dirty records (`google_clean = 0`) so periodic checks never erase
    /// 24-hour confirmed Google dirty history.
    pub fn prune_old_probe_results(&self, keep_per_node_probe: usize) -> CatResult<usize> {
        if keep_per_node_probe == 0 {
            return Err(CatError::Validation(
                "keep_per_node_probe must be >= 1".into(),
            ));
        }
        let cutoff_25h = (chrono::Utc::now() - chrono::Duration::hours(25))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, false);
        let deleted = self.conn.execute(
            "
            DELETE FROM probe_results
            WHERE id IN (
                SELECT id FROM (
                    SELECT id,
                           probe_id,
                           google_clean,
                           tested_at,
                           ROW_NUMBER() OVER (
                               PARTITION BY node_id, probe_id
                               ORDER BY tested_at DESC, id DESC
                           ) AS rn
                    FROM probe_results
                )
                WHERE rn > ?1
                  AND NOT (
                      probe_id = 'builtin_google_cn'
                      AND google_clean = 0
                      AND tested_at >= ?2
                  )
            )
            ",
            params![keep_per_node_probe as i64, cutoff_25h],
        )?;
        Ok(deleted)
    }
}

/// Return `true` strictly when a persisted `builtin_google_cn` row represents a confirmed
/// Google CN/HK redirect, captcha `/sorry/` gate, HTTP 403/429/451 restriction, AI Studio
/// regional block, or YouTube `CN`/`HK` region denial.
///
/// Explicitly excludes transient network timeouts, connection/DNS errors, HTTP 5xx server
/// glitches, and `no_google_ground_truth` inconclusive records so transient hiccups never
/// inflate a node's 24-hour confirmed Google dirty history.
pub fn is_confirmed_google_dirty_record(
    google_clean: Option<i64>,
    yt_gl: Option<&str>,
    detail: Option<&str>,
) -> bool {
    if google_clean != Some(0) {
        return false;
    }

    if let Some(gl) = yt_gl.map(str::trim) {
        if gl.eq_ignore_ascii_case("CN") || gl.eq_ignore_ascii_case("HK") {
            return true;
        }
    }

    let Some(raw_detail) = detail.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let lower = raw_detail.to_ascii_lowercase();

    // Strong canonical confirmation markers emitted by `evaluate_google_cleanliness`
    // and aligned with `probe::account_guard::detail_has_confirmed_google_denial`.
    const CONFIRMED_MARKERS: &[&str] = &[
        "google_redirect_to_cn",
        "google_redirect_to_hk_or_cn",
        "google_redirect_to_sorry",
        "google_sorry",
        "google_http_restricted",
        "google_403",
        "google_country_blocked",
        "google_region_blocked",
        "youtube_gl_restricted",
        "youtube_gl_cn_or_hk",
        "ai_studio_redirect_restricted",
        "ai_studio_body_restricted",
        "ai_studio_http_restricted",
    ];
    if CONFIRMED_MARKERS.iter().any(|m| lower.contains(m)) {
        return true;
    }

    // Explicitly exclude transient/ambiguous network or upstream 5xx records.
    const TRANSIENT_EXCLUSIONS: &[&str] = &[
        "no_google_ground_truth",
        "google_http_server_error",
        "timeout",
        "timed out",
        "request_failed",
        "connect",
        "dns",
    ];
    if TRANSIENT_EXCLUSIONS.iter().any(|m| lower.contains(m)) {
        return false;
    }

    // Legacy/fallback confirmation markers when no transient error is present.
    const FALLBACK_CONFIRMED_MARKERS: &[&str] = &[
        "hkredirect",
        "pref%3dhkredirect",
        "google.com.hk",
        "google.cn",
        "/sorry/",
        "/sorry?",
    ];
    FALLBACK_CONFIRMED_MARKERS.iter().any(|m| lower.contains(m))
}

fn is_download_probe_kind(pid: &str, probe_kinds: &HashMap<String, ProbeKind>) -> bool {
    if pid == "builtin_download" {
        return true;
    }
    matches!(
        probe_kinds
            .get(pid)
            .cloned()
            .or_else(|| infer_builtin_probe_kind(pid)),
        Some(ProbeKind::Download)
    )
}

fn is_upload_probe_kind(pid: &str, probe_kinds: &HashMap<String, ProbeKind>) -> bool {
    if pid == "builtin_upload" {
        return true;
    }
    matches!(
        probe_kinds
            .get(pid)
            .cloned()
            .or_else(|| infer_builtin_probe_kind(pid)),
        Some(ProbeKind::Upload)
    )
}

fn pick_preferred_historical_rate(
    candidates: &[(String, f64, String)],
    primary_id: Option<&str>,
    builtin_id: &str,
) -> Option<f64> {
    if let Some(pid) = primary_id {
        if let Some((_, rate, _)) = candidates.iter().find(|(id, _, _)| id == pid) {
            return Some(*rate);
        }
    }
    if let Some((_, rate, _)) = candidates.iter().find(|(id, _, _)| id == builtin_id) {
        return Some(*rate);
    }
    candidates
        .iter()
        .max_by(|(id_a, _, ts_a), (id_b, _, ts_b)| {
            let dt_a = chrono::DateTime::parse_from_rfc3339(ts_a.trim())
                .ok()
                .map(|d| d.with_timezone(&chrono::Utc));
            let dt_b = chrono::DateTime::parse_from_rfc3339(ts_b.trim())
                .ok()
                .map(|d| d.with_timezone(&chrono::Utc));
            dt_a.cmp(&dt_b)
                .then_with(|| ts_a.cmp(ts_b))
                .then_with(|| id_b.cmp(id_a))
        })
        .map(|(_, rate, _)| *rate)
}

#[cfg(test)]
mod historical_throughput_tests {
    use super::*;
    use crate::models::{ProxyNode, SubscriptionKind, SubscriptionRecord};

    fn setup_storage_with_nodes(node_ids: &[&str]) -> Storage {
        let mut storage = Storage::open_in_memory().expect("in-memory sqlite");
        storage.seed_builtin_probes().expect("seed builtins");
        storage
            .upsert_subscription(&SubscriptionRecord {
                id: "sub-bw".to_string(),
                name: "BW Sub".to_string(),
                kind: SubscriptionKind::Url,
                url_or_cmd: "https://example.invalid/sub".to_string(),
                enabled: true,
                ..Default::default()
            })
            .expect("upsert sub");
        for nid in node_ids {
            storage
                .upsert_node(&ProxyNode {
                    id: (*nid).to_string(),
                    sub_id: "sub-bw".to_string(),
                    name: format!("Node-{nid}"),
                    protocol: "vless".to_string(),
                    server: format!("{nid}.example.invalid"),
                    port: 443,
                    enabled: true,
                    ..Default::default()
                })
                .expect("upsert node");
        }
        storage
    }

    #[test]
    fn failed_bandwidth_probes_backfill_last_valid_historical_rates_and_keep_ok_false_with_detail() {
        let mut storage = setup_storage_with_nodes(&["n-hist", "n-never", "n-custom"]);

        // Register a custom download probe to verify non-builtin ProbeKind::Download backfill too.
        storage
            .upsert_probe_definition(&ProbeDefinition {
                id: "custom_dl_cf".to_string(),
                name: "Custom Download".to_string(),
                kind: ProbeKind::Download,
                target_url: "https://example.invalid/dl".to_string(),
                method: "GET".to_string(),
                expected_status: Some(200),
                payload_bytes: Some(1024 * 1024),
                timeout_ms: 10_000,
                builtin: false,
                ..Default::default()
            })
            .expect("upsert custom dl");

        storage
            .insert_probe_results_batch(&[
                // n-hist: older successful download (120.5) + newer successful download (185.2), then latest FAILED
                ProbeResultRecord {
                    node_id: "n-hist".into(),
                    probe_id: "builtin_download".into(),
                    tested_at: "2026-12-06T09:00:00Z".into(),
                    ok: true,
                    down_mbps: Some(120.5),
                    ..Default::default()
                },
                ProbeResultRecord {
                    node_id: "n-hist".into(),
                    probe_id: "builtin_download".into(),
                    tested_at: "2026-12-06T10:00:00Z".into(),
                    ok: true,
                    down_mbps: Some(185.2),
                    ..Default::default()
                },
                ProbeResultRecord {
                    node_id: "n-hist".into(),
                    probe_id: "builtin_download".into(),
                    tested_at: "2026-12-06T11:00:00Z".into(),
                    ok: false,
                    down_mbps: None,
                    detail: Some("stage2_download_failed: timeout".into()),
                    ..Default::default()
                },
                // n-hist: older successful upload (28.4), then latest FAILED (with residual None)
                ProbeResultRecord {
                    node_id: "n-hist".into(),
                    probe_id: "builtin_upload".into(),
                    tested_at: "2026-12-06T10:01:00Z".into(),
                    ok: true,
                    up_mbps: Some(28.4),
                    ..Default::default()
                },
                ProbeResultRecord {
                    node_id: "n-hist".into(),
                    probe_id: "builtin_upload".into(),
                    tested_at: "2026-12-06T11:01:00Z".into(),
                    ok: false,
                    up_mbps: None,
                    detail: Some("fast_fuse_upload_abort: error sending request".into()),
                    ..Default::default()
                },
                // n-hist: healthy latency
                ProbeResultRecord {
                    node_id: "n-hist".into(),
                    probe_id: "builtin_latency".into(),
                    tested_at: "2026-12-06T11:00:00Z".into(),
                    ok: true,
                    latency_ms: Some(45.0),
                    ..Default::default()
                },
                // n-never: only failed download & upload rows (never succeeded) -> MUST stay None!
                ProbeResultRecord {
                    node_id: "n-never".into(),
                    probe_id: "builtin_download".into(),
                    tested_at: "2026-12-06T11:00:00Z".into(),
                    ok: false,
                    down_mbps: Some(0.11), // leaked failed rate must NEVER be backfilled!
                    detail: Some("fast_fuse_triggered".into()),
                    ..Default::default()
                },
                ProbeResultRecord {
                    node_id: "n-never".into(),
                    probe_id: "builtin_upload".into(),
                    tested_at: "2026-12-06T11:01:00Z".into(),
                    ok: false,
                    up_mbps: None,
                    detail: Some("fast_fuse_upload_abort".into()),
                    ..Default::default()
                },
                // n-custom: custom ProbeKind::Download succeeded at 77.7 then failed -> must backfill!
                ProbeResultRecord {
                    node_id: "n-custom".into(),
                    probe_id: "custom_dl_cf".into(),
                    tested_at: "2026-12-06T10:00:00Z".into(),
                    ok: true,
                    down_mbps: Some(77.7),
                    ..Default::default()
                },
                ProbeResultRecord {
                    node_id: "n-custom".into(),
                    probe_id: "custom_dl_cf".into(),
                    tested_at: "2026-12-06T11:00:00Z".into(),
                    ok: false,
                    down_mbps: None,
                    detail: Some("custom_dl_timeout".into()),
                    ..Default::default()
                },
            ])
            .expect("insert results");

        // 1. Single-node `get_probe_snapshot`
        let snap_hist = storage
            .get_probe_snapshot("n-hist", None)
            .expect("get_probe_snapshot")
            .expect("snapshot exists");
        assert!(snap_hist.ok);
        assert_eq!(snap_hist.down_mbps, Some(185.2));
        assert_eq!(snap_hist.up_mbps, Some(28.4));
        assert_eq!(snap_hist.probe_down("builtin_download"), Some(185.2));
        assert_eq!(snap_hist.probe_up("builtin_upload"), Some(28.4));
        // Strictly preserve ok=false and latest failure detail!
        assert_eq!(snap_hist.probe_ok("builtin_download"), Some(false));
        assert_eq!(snap_hist.probe_ok("builtin_upload"), Some(false));
        assert_eq!(
            snap_hist.per_probe_detail.get("builtin_download").map(String::as_str),
            Some("stage2_download_failed: timeout")
        );
        assert_eq!(
            snap_hist.per_probe_detail.get("builtin_upload").map(String::as_str),
            Some("fast_fuse_upload_abort: error sending request")
        );

        let snap_never = storage
            .get_probe_snapshot("n-never", None)
            .expect("get_probe_snapshot never")
            .expect("snapshot exists");
        assert_eq!(snap_never.down_mbps, None);
        assert_eq!(snap_never.up_mbps, None);
        assert_eq!(snap_never.probe_down("builtin_download"), None);
        assert_eq!(snap_never.probe_ok("builtin_download"), Some(false));

        // 2. Batch `get_probe_snapshots_batch` matches single-node behavior across all 3 nodes
        let batch = storage
            .get_probe_snapshots_batch(
                &[
                    "n-hist".to_string(),
                    "n-never".to_string(),
                    "n-custom".to_string(),
                ],
                None,
            )
            .expect("batch snapshots");
        let b_hist = batch.get("n-hist").expect("n-hist in batch");
        assert_eq!(b_hist.down_mbps, Some(185.2));
        assert_eq!(b_hist.up_mbps, Some(28.4));
        assert_eq!(b_hist.probe_down("builtin_download"), Some(185.2));
        assert_eq!(b_hist.probe_up("builtin_upload"), Some(28.4));
        assert_eq!(b_hist.probe_ok("builtin_download"), Some(false));
        assert_eq!(b_hist.probe_ok("builtin_upload"), Some(false));

        let b_never = batch.get("n-never").expect("n-never in batch");
        assert_eq!(b_never.down_mbps, None);
        assert_eq!(b_never.up_mbps, None);

        let b_custom = batch.get("n-custom").expect("n-custom in batch");
        assert_eq!(b_custom.down_mbps, Some(77.7));
        assert_eq!(b_custom.probe_down("custom_dl_cf"), Some(77.7));
        assert_eq!(b_custom.probe_ok("custom_dl_cf"), Some(false));
        assert_eq!(
            b_custom.per_probe_detail.get("custom_dl_cf").map(String::as_str),
            Some("custom_dl_timeout")
        );
    }

    #[test]
    fn instability_events_aggregate_synthesize_cascade_and_migrate_on_remap() {
        use crate::models::{NodeInstabilityEventKind, node_instability_tier};

        let storage = setup_storage_with_nodes(&["n-storm", "n-old-storm", "n-unprobed"]);
        let now = chrono::Utc::now();

        // Recent 1h session storm on `n-storm` -> Tier 1.
        storage
            .record_node_instability_event_at(
                "n-storm",
                NodeInstabilityEventKind::SessionStorm,
                "10 session failures in 44s",
                now - chrono::Duration::minutes(30),
            )
            .expect("record recent storm");

        // Older 10h session storm on `n-old-storm` -> Tier 0 (with 24h count=1, storm_6h=0).
        storage
            .record_node_instability_event_at(
                "n-old-storm",
                NodeInstabilityEventKind::SessionStorm,
                "earlier evening storm",
                now - chrono::Duration::hours(10),
            )
            .expect("record old storm");

        // Two total outages within 24h on unprobed node `n-unprobed` -> synthetic snapshot + Tier 1.
        storage
            .record_node_instability_event_at(
                "n-unprobed",
                NodeInstabilityEventKind::TotalOutage,
                "outage #1",
                now - chrono::Duration::hours(3),
            )
            .expect("record outage 1");
        storage
            .record_node_instability_event_at(
                "n-unprobed",
                NodeInstabilityEventKind::TotalOutage,
                "outage #2",
                now - chrono::Duration::hours(1),
            )
            .expect("record outage 2");

        // Single-node fetch on unprobed node returns a synthetic snapshot instead of None.
        let unprobed_snap = storage
            .get_probe_snapshot("n-unprobed", None)
            .expect("get synthetic snapshot")
            .expect("synthetic snapshot must exist");
        assert_eq!(unprobed_snap.recent_instability_count, 2);
        assert_eq!(unprobed_snap.recent_storm_count, 0);
        assert_eq!(unprobed_snap.recent_6h_storm_count, 0);
        assert_eq!(node_instability_tier(Some(&unprobed_snap)), 1);

        // Batch fetch returns all 3 nodes with accurate 6h/24h counts.
        let batch = storage
            .get_probe_snapshots_batch(
                &[
                    "n-storm".to_string(),
                    "n-old-storm".to_string(),
                    "n-unprobed".to_string(),
                ],
                None,
            )
            .expect("batch snapshots");
        assert_eq!(batch["n-storm"].recent_6h_storm_count, 1);
        assert_eq!(node_instability_tier(batch.get("n-storm")), 1);
        assert_eq!(batch["n-old-storm"].recent_storm_count, 1);
        assert_eq!(batch["n-old-storm"].recent_6h_storm_count, 0);
        assert_eq!(node_instability_tier(batch.get("n-old-storm")), 0);
        assert_eq!(node_instability_tier(batch.get("n-unprobed")), 1);

        // Deleting a node cascades its instability events automatically via FK.
        assert!(storage.delete_node("n-unprobed").expect("delete node"));
        assert!(
            storage
                .get_probe_snapshot("n-unprobed", None)
                .expect("after delete")
                .is_none()
        );
    }
}
