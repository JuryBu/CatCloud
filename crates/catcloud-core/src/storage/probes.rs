use super::Storage;
use super::helpers::{
    insert_probe_result_with_conn, make_placeholders, row_to_probe_def, row_to_probe_result,
    seed_builtin_probes_in_tx, upsert_probe_definition_with_conn,
};
use crate::error::{CatError, CatResult};
use crate::models::{ProbeDefinition, ProbeKind, ProbeResultRecord, ProbeSnapshot};
use rusqlite::{OptionalExtension, params, params_from_iter};
use std::collections::HashMap;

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

    /// Build an aggregated formula-ready `ProbeSnapshot` from the latest per-probe results,
    /// enriched with the exact 24-hour confirmed Google dirty history for `node_id`.
    pub fn get_probe_snapshot(
        &self,
        node_id: &str,
        primary_probe_id: Option<&str>,
    ) -> CatResult<Option<ProbeSnapshot>> {
        let latest = self.latest_probe_results_for_node(node_id)?;
        if latest.is_empty() {
            return Ok(None);
        }
        let probe_kinds = self.load_probe_kind_map()?;
        let mut snap = ProbeSnapshot::from_results_with_kinds(
            node_id,
            &latest,
            primary_probe_id,
            &probe_kinds,
        );
        let ids = [node_id.to_string()];
        let dirty_stats =
            self.load_recent_google_dirty_stats_for_nodes(&ids, chrono::Utc::now())?;
        if let Some((count, last_at)) = dirty_stats.get(node_id) {
            snap.recent_google_dirty_count = *count;
            snap.last_google_dirty_at = last_at.clone();
        }
        Ok(Some(snap))
    }

    /// Batch-fetch aggregated snapshots for multiple nodes in a single SQL query,
    /// enriched with exact 24-hour confirmed Google dirty counts and latest timestamps.
    pub fn get_probe_snapshots_batch(
        &self,
        node_ids: &[String],
        primary_probe_id: Option<&str>,
    ) -> CatResult<HashMap<String, ProbeSnapshot>> {
        let mut out = HashMap::new();
        if node_ids.is_empty() {
            return Ok(out);
        }
        let probe_kinds = self.load_probe_kind_map()?;
        let placeholders = make_placeholders(node_ids.len());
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
        let rows = stmt.query_map(params_from_iter(node_ids.iter()), row_to_probe_result)?;
        let mut grouped: HashMap<String, Vec<ProbeResultRecord>> = HashMap::new();
        for row in rows {
            let rec = row?;
            grouped.entry(rec.node_id.clone()).or_default().push(rec);
        }

        for (nid, recs) in grouped {
            out.insert(
                nid.clone(),
                ProbeSnapshot::from_results_with_kinds(&nid, &recs, primary_probe_id, &probe_kinds),
            );
        }

        if !out.is_empty() {
            let present_ids: Vec<String> = out.keys().cloned().collect();
            let dirty_stats =
                self.load_recent_google_dirty_stats_for_nodes(&present_ids, chrono::Utc::now())?;
            for (nid, (count, last_at)) in dirty_stats {
                if let Some(snap) = out.get_mut(&nid) {
                    snap.recent_google_dirty_count = count;
                    snap.last_google_dirty_at = last_at;
                }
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
