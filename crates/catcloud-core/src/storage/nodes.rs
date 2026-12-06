use super::Storage;
use super::helpers::{
    bool_to_int, load_all_node_ids_in_tx, make_placeholders, normalize_server_host_key,
    remap_multi_groups_in_tx, row_to_node, row_to_node_summary, upsert_node_with_conn,
};
use crate::error::{CatError, CatResult};
use crate::models::{NodeFilter, NodeSummary, ProxyNode};
use crate::subscription::parser::{contains_ascii_token, detect_region_code};
use rusqlite::{OptionalExtension, params, params_from_iter};
use std::collections::{HashMap, HashSet};

impl Storage {
    // -------------------------------------------------------------------------
    // 2. Proxy Nodes CRUD & Multi-Dimensional Filtering
    // -------------------------------------------------------------------------

    pub fn upsert_node(&self, node: &ProxyNode) -> CatResult<()> {
        upsert_node_with_conn(&self.conn, node)
    }

    /// Atomically upsert a batch of proxy nodes inside a single transaction.
    pub fn upsert_nodes_batch(&mut self, nodes: &[ProxyNode]) -> CatResult<usize> {
        self.in_transaction(|tx| {
            for node in nodes {
                upsert_node_with_conn(tx, node)?;
            }
            Ok(nodes.len())
        })
    }

    /// Atomically sync nodes belonging to `sub_id` while protecting user groups and probe history:
    /// - Rejects empty node sets (prevents broken upstream 200/0-node refreshes from wiping data).
    /// - Rejects mismatched `sub_id` entries and rolls back the entire transaction on any error.
    /// - Updates surviving node IDs in place (preserving existing `probe_results` and overrides).
    /// - Removes only nodes of `sub_id` that disappeared from the new feed.
    pub fn replace_subscription_nodes(
        &mut self,
        sub_id: &str,
        new_nodes: &[ProxyNode],
    ) -> CatResult<usize> {
        if new_nodes.is_empty() {
            return Err(CatError::Validation(
                "refusing to replace subscription nodes with an empty node list".into(),
            ));
        }
        for node in new_nodes {
            if node.sub_id != sub_id {
                return Err(CatError::Validation(format!(
                    "node `{}` belongs to sub_id `{}` instead of `{}`",
                    node.id, node.sub_id, sub_id
                )));
            }
        }

        let incoming_ids: HashSet<&str> = new_nodes.iter().map(|n| n.id.as_str()).collect();

        self.in_transaction(|tx| {
            let mut existing_ids = Vec::new();
            {
                let mut stmt = tx.prepare("SELECT id FROM nodes WHERE sub_id = ?1")?;
                let rows = stmt.query_map(params![sub_id], |r| r.get::<_, String>(0))?;
                for r in rows {
                    existing_ids.push(r?);
                }
            }

            let mut removed_ids: HashSet<String> = HashSet::new();
            for old_id in existing_ids {
                if !incoming_ids.contains(old_id.as_str()) {
                    tx.execute("DELETE FROM nodes WHERE id = ?1", params![old_id])?;
                    removed_ids.insert(old_id);
                }
            }

            for node in new_nodes {
                upsert_node_with_conn(tx, node)?;
            }

            if !removed_ids.is_empty() {
                let live_node_ids = load_all_node_ids_in_tx(tx)?;
                let empty_remap = HashMap::new();
                remap_multi_groups_in_tx(
                    tx,
                    &empty_remap,
                    &removed_ids,
                    None,
                    None,
                    Some(&live_node_ids),
                )?;
            }

            Ok(new_nodes.len())
        })
    }

    pub fn get_node(&self, id: &str) -> CatResult<Option<ProxyNode>> {
        let mut stmt = self.conn.prepare_cached(
            "
            SELECT id, sub_id, name, protocol, server, port, raw_json,
                   region_code, multiplier, is_443_native, preaccel_eligible,
                   preaccel_override, tags_json, enabled, entry_is_cn
            FROM nodes
            WHERE id = ?1
            ",
        )?;
        let mut node_opt = stmt.query_row(params![id], row_to_node).optional()?;
        if let Some(ref mut node) = node_opt {
            if let Some(aff) = self.get_host_relay_affinity(&node.server)? {
                node.affinity_relay_ids = aff.relay_ids;
            }
        }
        Ok(node_opt)
    }

    pub fn list_nodes(&self) -> CatResult<Vec<ProxyNode>> {
        self.query_nodes(&NodeFilter::default())
    }

    /// Lightweight node projection skipping full `raw_json` / `tags_json` deserialization.
    ///
    /// Extracts only `json_extract(raw_json, '$.ip-version')` (guarded by `json_valid`) and falls
    /// back to `json_extract(raw_json, '$.server')` only when the `server` column is blank,
    /// preserving the exact ordering of [`Self::list_nodes`].
    pub fn list_node_summaries(&self) -> CatResult<Vec<NodeSummary>> {
        let mut stmt = self.conn.prepare_cached(
            "
            SELECT id, sub_id, name, protocol,
                   CASE
                       WHEN TRIM(server) != '' THEN server
                       WHEN json_valid(raw_json) AND typeof(json_extract(raw_json, '$.server')) = 'text'
                           THEN json_extract(raw_json, '$.server')
                       ELSE server
                   END AS server,
                   port, region_code, multiplier, is_443_native, preaccel_eligible,
                   preaccel_override, enabled,
                   CASE
                       WHEN json_valid(raw_json) AND typeof(json_extract(raw_json, '$.ip-version')) = 'text'
                           THEN json_extract(raw_json, '$.ip-version')
                       ELSE NULL
                   END AS raw_ip_version,
                   entry_is_cn
            FROM nodes
            ORDER BY sub_id ASC, region_code ASC, multiplier ASC, name ASC
            ",
        )?;
        let rows = stmt.query_map([], row_to_node_summary)?;
        let mut summaries = Vec::new();
        for row in rows {
            summaries.push(row?);
        }
        if !summaries.is_empty() {
            let affinities = self.list_host_relay_affinities()?;
            if !affinities.is_empty() {
                for summary in &mut summaries {
                    let key = normalize_server_host_key(&summary.server);
                    if let Some(aff) = affinities.get(&key) {
                        summary.affinity_relay_ids = aff.relay_ids.clone();
                    }
                }
            }
        }
        Ok(summaries)
    }

    /// Collect deduplicated normalized server hosts for enabled non-UDP nodes (both native `:443`
    /// and non-`:443`) needing domestic/overseas entry-IP classification.
    ///
    /// Preserves the historical method name for compatibility; rows already marked as
    /// probe-verified direct-preferred (`entry_is_cn = 2`) are skipped unless their `server`
    /// changes so GeoDB refreshes never clobber broadcast-IP domestic transit verdicts.
    pub fn list_443_servers_needing_geo(&self, include_known: bool) -> CatResult<Vec<String>> {
        let sql = if include_known {
            "SELECT DISTINCT server, protocol FROM nodes WHERE enabled != 0 AND TRIM(server) != '' AND (entry_is_cn IS NULL OR entry_is_cn != 2)"
        } else {
            "SELECT DISTINCT server, protocol FROM nodes WHERE enabled != 0 AND entry_is_cn IS NULL AND TRIM(server) != ''"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut seen: HashSet<String> = HashSet::new();
        let mut servers: Vec<String> = Vec::new();
        for row in rows {
            let (server, proto) = row?;
            if matches!(
                proto.trim().to_ascii_lowercase().as_str(),
                "hysteria2" | "hy2" | "hysteria" | "tuic" | "wireguard"
            ) {
                continue;
            }
            let norm = normalize_server_host_key(&server);
            if !norm.is_empty() && seen.insert(norm.clone()) {
                servers.push(norm);
            }
        }
        Ok(servers)
    }

    /// Persist GeoIP `entry_is_cn` classification results (`0` = overseas, `1` = China Mainland)
    /// for all non-UDP nodes grouped by normalized lowercase `server` host.
    ///
    /// Never overwrites `entry_is_cn = 2` (probe-verified direct-preferred domestic transit) so
    /// GeoDB refreshes cannot regress broadcast-IP domestic entry hosts back to `0`.
    /// Returns the number of rows whose `entry_is_cn` value actually changed.
    pub fn update_nodes_entry_is_cn_by_server(
        &self,
        host_is_cn: &HashMap<String, bool>,
    ) -> CatResult<usize> {
        if host_is_cn.is_empty() {
            return Ok(0);
        }
        let tx = self.conn.unchecked_transaction()?;
        let mut changed_total = 0usize;
        {
            let mut stmt = tx.prepare(
                "
                UPDATE nodes
                SET entry_is_cn = ?1,
                    updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE LOWER(TRIM(protocol)) NOT IN ('hysteria2', 'hy2', 'hysteria', 'tuic', 'wireguard')
                  AND LOWER(RTRIM(RTRIM(LTRIM(TRIM(server), '['), ']'), '.')) = ?2
                  AND (entry_is_cn IS NULL OR (entry_is_cn != 2 AND entry_is_cn != ?1))
                ",
            )?;
            for (host, &is_cn) in host_is_cn {
                let norm = normalize_server_host_key(host);
                if norm.is_empty() {
                    continue;
                }
                let val = bool_to_int(is_cn);
                changed_total += stmt.execute(params![val, norm])?;
            }
        }
        tx.commit()?;
        Ok(changed_total)
    }

    /// Persist probe-verified direct-preferred status (`entry_is_cn = 2`, mapped to `Some(true)` on
    /// read) for normalized server hosts whose relay-wrapped probes failed while direct low-RTT
    /// probes succeeded (such as domestic-broadcasted European IP transit entries).
    pub fn mark_nodes_entry_direct_by_server(&self, hosts: &[String]) -> CatResult<usize> {
        if hosts.is_empty() {
            return Ok(0);
        }
        let tx = self.conn.unchecked_transaction()?;
        let mut changed_total = 0usize;
        {
            let mut stmt = tx.prepare(
                "
                UPDATE nodes
                SET entry_is_cn = 2,
                    updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE LOWER(TRIM(protocol)) NOT IN ('hysteria2', 'hy2', 'hysteria', 'tuic', 'wireguard')
                  AND LOWER(RTRIM(RTRIM(LTRIM(TRIM(server), '['), ']'), '.')) = ?1
                  AND (entry_is_cn IS NULL OR entry_is_cn != 2)
                ",
            )?;
            let mut seen = HashSet::new();
            for host in hosts {
                let norm = normalize_server_host_key(host);
                if !norm.is_empty() && seen.insert(norm.clone()) {
                    changed_total += stmt.execute(params![norm])?;
                }
            }
        }
        tx.commit()?;
        Ok(changed_total)
    }

    /// Return all stored node IDs via a covering primary-key index scan without touching `raw_json`.
    pub fn list_node_ids(&self) -> CatResult<Vec<String>> {
        let mut stmt = self.conn.prepare_cached("SELECT id FROM nodes ORDER BY id ASC")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut ids = Vec::new();
        for row in rows {
            ids.push(row?);
        }
        Ok(ids)
    }

    /// Return `true` if at least one enabled node exists (short-circuit `EXISTS` query).
    pub fn has_enabled_nodes(&self) -> CatResult<bool> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT EXISTS(SELECT 1 FROM nodes WHERE enabled != 0)")?;
        let exists: i64 = stmt.query_row([], |row| row.get(0))?;
        Ok(exists != 0)
    }

    /// Fetch only the display name of `node_id` without reading or deserializing `raw_json`.
    pub fn get_node_name(&self, node_id: &str) -> CatResult<Option<String>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT name FROM nodes WHERE id = ?1")?;
        stmt.query_row(params![node_id], |row| row.get(0))
            .optional()
            .map_err(Into::into)
    }

    pub fn delete_node(&self, id: &str) -> CatResult<bool> {
        let tx = self.conn.unchecked_transaction()?;
        let changed = tx.execute("DELETE FROM nodes WHERE id = ?1", params![id])?;
        if changed > 0 {
            let empty_remap: HashMap<String, String> = HashMap::new();
            let mut removed_ids: HashSet<String> = HashSet::with_capacity(1);
            removed_ids.insert(id.to_string());
            let live_node_ids = load_all_node_ids_in_tx(&tx)?;
            remap_multi_groups_in_tx(
                &tx,
                &empty_remap,
                &removed_ids,
                None,
                None,
                Some(&live_node_ids),
            )?;
        }
        tx.commit()?;
        Ok(changed > 0)
    }

    /// Repair legacy node rows that were previously stored as `CN` solely because their display
    /// Repair legacy misclassified region codes in place on startup:
    /// 1. `region_code = 'CN'` nodes whose name carried `🇨🇳` ahead of an explicit subregion/country
    ///    (e.g. `🇨🇳 台湾 01`, `🇨🇳 香港 02`, `🇨🇳 澳门 01`).
    /// 2. `region_code IN ('UK', 'GB')` traffic-notice nodes whose name only carried a capacity unit
    ///    `GB` token (e.g. `剩余流量：120 GB`, `套餐：100GB/月`), while strictly preserving manually
    ///    tagged `UK` nodes without a `GB` token and true UK nodes (`🇬🇧`, `GB-01`, `[GB]`, `UK`).
    ///
    /// Fast no-op (`0` writes) when no rows need correction.
    pub fn repair_misclassified_cn_region_codes(&self) -> CatResult<usize> {
        let cn_candidates: Vec<(String, String)> = {
            let mut stmt = self.conn.prepare_cached(
                "SELECT id, name FROM nodes WHERE UPPER(region_code) = 'CN'",
            )?;
            let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
            let mut list = Vec::new();
            for row in rows {
                list.push(row?);
            }
            list
        };
        let uk_candidates: Vec<(String, String)> = {
            let mut stmt = self.conn.prepare_cached(
                "SELECT id, name FROM nodes WHERE UPPER(region_code) IN ('UK', 'GB')",
            )?;
            let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
            let mut list = Vec::new();
            for row in rows {
                list.push(row?);
            }
            list
        };

        let mut updates: Vec<(String, String)> = Vec::new();
        for (id, name) in cn_candidates {
            let inferred = detect_region_code(&name);
            if inferred != "CN" && inferred != "UNK" {
                updates.push((id, inferred));
            }
        }
        for (id, name) in uk_candidates {
            let upper = name.to_ascii_uppercase();
            let inferred = detect_region_code(&name);
            if contains_ascii_token(&upper, "GB") && inferred != "UK" && inferred != "GB" {
                updates.push((id, inferred));
            }
        }
        if updates.is_empty() {
            return Ok(0);
        }

        let tx = self.conn.unchecked_transaction()?;
        {
            let mut stmt = tx.prepare(
                "UPDATE nodes
                 SET region_code = ?1,
                     updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                 WHERE id = ?2",
            )?;
            for (id, new_code) in &updates {
                stmt.execute(params![new_code, id])?;
            }
        }
        tx.commit()?;
        Ok(updates.len())
    }

    /// Multi-dimensional node query supporting subscription source, region, multiplier bounds,
    /// protocol, native 443 flag, Google cleanliness, 60s keep-alive, unlocked sites, tags, and keyword.
    pub fn query_nodes(&self, filter: &NodeFilter) -> CatResult<Vec<ProxyNode>> {
        let mut sql = String::from(
            "SELECT n.id, n.sub_id, n.name, n.protocol, n.server, n.port, n.raw_json,
                    n.region_code, n.multiplier, n.is_443_native, n.preaccel_eligible,
                    n.preaccel_override, n.tags_json, n.enabled, n.entry_is_cn
             FROM nodes n
             WHERE 1 = 1",
        );
        let mut values: Vec<rusqlite::types::Value> = Vec::new();

        if let Some(sub_ids) = &filter.sub_ids {
            if !sub_ids.is_empty() {
                let placeholders = make_placeholders(sub_ids.len());
                sql.push_str(&format!(" AND n.sub_id IN ({placeholders})"));
                for id in sub_ids {
                    values.push(rusqlite::types::Value::Text(id.clone()));
                }
            }
        }

        if let Some(regions) = &filter.region_codes {
            if !regions.is_empty() {
                let placeholders = make_placeholders(regions.len());
                sql.push_str(&format!(" AND UPPER(n.region_code) IN ({placeholders})"));
                for reg in regions {
                    values.push(rusqlite::types::Value::Text(reg.trim().to_ascii_uppercase()));
                }
            }
        }

        if let Some(max_mult) = filter.max_multiplier {
            sql.push_str(" AND n.multiplier <= ?");
            values.push(rusqlite::types::Value::Real(max_mult));
        }

        if let Some(min_mult) = filter.min_multiplier {
            sql.push_str(" AND n.multiplier >= ?");
            values.push(rusqlite::types::Value::Real(min_mult));
        }

        if let Some(protocols) = &filter.protocols {
            if !protocols.is_empty() {
                let placeholders = make_placeholders(protocols.len());
                sql.push_str(&format!(" AND LOWER(n.protocol) IN ({placeholders})"));
                for proto in protocols {
                    values.push(rusqlite::types::Value::Text(
                        proto.trim().to_ascii_lowercase(),
                    ));
                }
            }
        }

        if let Some(is_443) = filter.is_443_native {
            sql.push_str(" AND n.is_443_native = ?");
            values.push(rusqlite::types::Value::Integer(bool_to_int(is_443)));
        }

        if let Some(enabled) = filter.enabled_only {
            sql.push_str(" AND n.enabled = ?");
            values.push(rusqlite::types::Value::Integer(bool_to_int(enabled)));
        }

        if filter.google_clean_only {
            sql.push_str(
                " AND (
                    SELECT pr.google_clean
                    FROM probe_results pr
                    WHERE pr.node_id = n.id AND pr.google_clean IS NOT NULL
                    ORDER BY pr.tested_at DESC, pr.id DESC
                    LIMIT 1
                ) = 1",
            );
        }

        if filter.keepalive_60s_ok_only {
            sql.push_str(
                " AND (
                    SELECT pr.keepalive_60s_ok
                    FROM probe_results pr
                    WHERE pr.node_id = n.id AND pr.keepalive_60s_ok IS NOT NULL
                    ORDER BY pr.tested_at DESC, pr.id DESC
                    LIMIT 1
                ) = 1",
            );
        }

        if let Some(kw) = &filter.keyword {
            let trimmed = kw.trim();
            if !trimmed.is_empty() {
                let pattern = format!("%{}%", trimmed.to_ascii_lowercase());
                sql.push_str(
                    " AND (LOWER(n.name) LIKE ? OR LOWER(n.server) LIKE ? OR LOWER(n.tags_json) LIKE ?)",
                );
                values.push(rusqlite::types::Value::Text(pattern.clone()));
                values.push(rusqlite::types::Value::Text(pattern.clone()));
                values.push(rusqlite::types::Value::Text(pattern));
            }
        }

        sql.push_str(" ORDER BY n.sub_id ASC, n.region_code ASC, n.multiplier ASC, n.name ASC");

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(values.iter()), row_to_node)?;
        let mut nodes = Vec::new();
        for row in rows {
            nodes.push(row?);
        }

        // Apply post-SQL exact JSON tag matching if requested
        if let Some(required_tags) = &filter.tags {
            let req_lower: Vec<String> = required_tags
                .iter()
                .map(|t| t.trim().to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .collect();
            if !req_lower.is_empty() {
                nodes.retain(|node| {
                    let node_tags: HashSet<String> = node
                        .tags
                        .iter()
                        .map(|t| t.trim().to_ascii_lowercase())
                        .collect();
                    req_lower.iter().all(|req| node_tags.contains(req))
                });
            }
        }

        // Apply unlocked site filter using latest per-probe results
        if let Some(site) = &filter.unlocked_site {
            let target = site.trim().to_ascii_lowercase();
            if !target.is_empty() && !nodes.is_empty() {
                let ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
                let snaps = self.get_probe_snapshots_batch(&ids, None)?;
                nodes.retain(|node| {
                    snaps.get(&node.id).is_some_and(|snap| {
                        snap.unlocked_sites
                            .iter()
                            .any(|(k, v)| *v && k.eq_ignore_ascii_case(&target))
                    })
                });
            }
        }

        if !nodes.is_empty() {
            let affinities = self.list_host_relay_affinities()?;
            if !affinities.is_empty() {
                for node in &mut nodes {
                    let key = normalize_server_host_key(&node.server);
                    if let Some(aff) = affinities.get(&key) {
                        node.affinity_relay_ids = aff.relay_ids.clone();
                    }
                }
            }
        }

        Ok(nodes)
    }
}
