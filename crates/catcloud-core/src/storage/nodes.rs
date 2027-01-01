use super::{
    ChainDialerRollbackSnapshot, LegacyChainBackfillReport, ReplaceSubscriptionNodesReport, Storage,
};
use super::helpers::{
    MULTI_GROUPS_SELECT_COLUMNS, backfill_legacy_chain_dialers_in_tx, bool_to_int,
    clear_dangling_chain_dialers_detailed_in_tx, load_all_multi_groups_in_tx,
    load_all_node_ids_in_tx, load_all_nodes_in_tx, load_cleared_chain_dialer_ids_for_sub_in_tx,
    load_locked_ordinary_sub_ids_in_tx, load_nodes_for_subscription_in_tx, make_placeholders,
    mark_chain_dialer_cleared_in_tx, normalize_server_host_key,
    reconcile_chain_dialer_on_node_changes_detailed_in_tx,
    reconcile_chain_dialer_on_node_changes_in_tx, remap_multi_groups_in_tx, row_to_multi_group,
    row_to_node, row_to_node_summary, upsert_multi_group_with_conn, upsert_node_with_conn,
    validate_remapped_chain_nodes_in_tx,
};
use crate::error::{CatError, CatResult};
use crate::models::{
    CHAIN_DIALER_CLEARED_SENTINEL, ChainDialerTarget, MultiGroup, NodeFilter, NodeSummary,
    ProxyNode, extract_legacy_raw_dialer_proxy, strip_raw_dialer_proxy_keys,
    validate_chain_topology,
};
use crate::subscription::parser::{
    contains_ascii_token, detect_region_code, node_dedup_fingerprint,
};
use rusqlite::{OptionalExtension, params, params_from_iter};
use std::collections::{HashMap, HashSet};

impl Storage {
    // -------------------------------------------------------------------------
    // 2. Proxy Nodes CRUD & Multi-Dimensional Filtering
    // -------------------------------------------------------------------------

    pub fn upsert_node(&self, node: &ProxyNode) -> CatResult<()> {
        upsert_node_with_conn(&self.conn, node)
    }

    /// Atomically upsert a batch of proxy nodes inside a nestable SQLite `SAVEPOINT` and backfill
    /// any unambiguous legacy `raw_config["dialer-proxy"]` / `dialer_proxy` bindings strictly for
    /// the nodes written in this batch (never mutating unrelated pre-existing subscriptions).
    pub fn upsert_nodes_batch(&mut self, nodes: &[ProxyNode]) -> CatResult<usize> {
        self.with_savepoint("upsert_nodes_batch", |tx| {
            let mut batch_ids: HashSet<String> = HashSet::with_capacity(nodes.len());
            for node in nodes {
                upsert_node_with_conn(tx, node)?;
                batch_ids.insert(node.id.clone());
            }
            if !batch_ids.is_empty() {
                let _ = backfill_legacy_chain_dialers_in_tx(tx, Some(&batch_ids))?;
            }
            Ok(nodes.len())
        })
    }

    /// Nestable-savepoint variant of [`Self::backfill_legacy_chain_dialers`] callable via `&self`
    /// (including inside [`Self::run_atomic_import_transaction`]).
    pub fn backfill_legacy_chain_dialers_scoped(
        &self,
        only_node_ids: Option<&HashSet<String>>,
    ) -> CatResult<LegacyChainBackfillReport> {
        self.with_savepoint("backfill_legacy_chain", |tx| {
            backfill_legacy_chain_dialers_in_tx(tx, only_node_ids)
        })
    }

    /// Run a transactional backfill pass converting eligible legacy `raw_config["dialer-proxy"]`
    /// / `dialer_proxy` references into structured `nodes.chain_dialer_target` bindings.
    pub fn backfill_legacy_chain_dialers(
        &mut self,
        only_node_ids: Option<&HashSet<String>>,
    ) -> CatResult<LegacyChainBackfillReport> {
        self.backfill_legacy_chain_dialers_scoped(only_node_ids)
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
        self.replace_subscription_nodes_with_chain_policy(sub_id, new_nodes, false)
            .map(|r| r.node_count)
    }

    /// Policy-aware variant of [`Self::replace_subscription_nodes`].
    ///
    /// When `preserve_broken_chain_refs` is `true` (used by live subscription refreshes), surviving
    /// chain landing nodes referencing a disappeared single-node upstream (`node:<old_id>`) retain
    /// their `chain_dialer_target` instead of silently downgrading to direct connections, and their
    /// IDs are returned in [`ReplaceSubscriptionNodesReport::preserved_broken_chain_landing_ids`].
    pub fn replace_subscription_nodes_with_chain_policy(
        &mut self,
        sub_id: &str,
        new_nodes: &[ProxyNode],
        preserve_broken_chain_refs: bool,
    ) -> CatResult<ReplaceSubscriptionNodesReport> {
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
        let incoming_fps: Vec<String> = new_nodes.iter().map(node_dedup_fingerprint).collect();

        self.with_savepoint("replace_sub_nodes", |tx| {
            let existing_nodes = load_nodes_for_subscription_in_tx(tx, sub_id)?;
            let cleared_old_ids = load_cleared_chain_dialer_ids_for_sub_in_tx(tx, sub_id)?;
            let mut cleared_old_fps: HashSet<String> = HashSet::new();
            let mut existing_by_id: HashMap<&str, &ProxyNode> =
                HashMap::with_capacity(existing_nodes.len());
            let mut existing_by_fp: HashMap<String, Vec<&ProxyNode>> = HashMap::new();
            for old in &existing_nodes {
                existing_by_id.insert(old.id.as_str(), old);
                let old_fp = node_dedup_fingerprint(old);
                if cleared_old_ids.contains(&old.id) {
                    cleared_old_fps.insert(old_fp.clone());
                }
                existing_by_fp.entry(old_fp).or_default().push(old);
            }

            let mut incoming_fp_to_id: HashMap<String, String> =
                HashMap::with_capacity(new_nodes.len());
            for (idx, node) in new_nodes.iter().enumerate() {
                let fp = &incoming_fps[idx];
                let entry = incoming_fp_to_id.entry(fp.clone());
                match entry {
                    std::collections::hash_map::Entry::Vacant(vac) => {
                        vac.insert(node.id.clone());
                    }
                    std::collections::hash_map::Entry::Occupied(mut occ) => {
                        if existing_by_id.contains_key(node.id.as_str())
                            && !existing_by_id.contains_key(occ.get().as_str())
                        {
                            occ.insert(node.id.clone());
                        }
                    }
                }
            }

            let mut id_remap: HashMap<String, String> = HashMap::new();
            let mut removed_ids: HashSet<String> = HashSet::new();
            for old in &existing_nodes {
                if !incoming_ids.contains(old.id.as_str()) {
                    let old_fp = node_dedup_fingerprint(old);
                    if let Some(new_id) = incoming_fp_to_id.get(&old_fp) {
                        if new_id != &old.id {
                            id_remap.insert(old.id.clone(), new_id.clone());
                        }
                    } else {
                        removed_ids.insert(old.id.clone());
                    }
                    tx.execute("DELETE FROM nodes WHERE id = ?1", params![old.id])?;
                }
            }

            let mut written_ids: HashSet<String> = HashSet::with_capacity(new_nodes.len());
            let mut inherited_fp_ids: HashSet<String> = HashSet::new();
            for (idx, incoming) in new_nodes.iter().enumerate() {
                let mut node = incoming.clone();
                let mut preserve_explicit_clear = false;
                if node.chain_dialer.is_none() {
                    if let Some(prev) = existing_by_id.get(node.id.as_str()) {
                        node.chain_dialer = prev.chain_dialer.clone();
                        if node.chain_dialer.is_none() && cleared_old_ids.contains(&node.id) {
                            preserve_explicit_clear = true;
                        }
                    } else if let Some(candidates) = existing_by_fp.get(&incoming_fps[idx]) {
                        if let Some(found) = candidates
                            .iter()
                            .filter(|prev| !incoming_ids.contains(prev.id.as_str()))
                            .find_map(|prev| prev.chain_dialer.as_ref())
                        {
                            node.chain_dialer = Some(found.clone());
                            inherited_fp_ids.insert(node.id.clone());
                        } else if cleared_old_fps.contains(&incoming_fps[idx]) {
                            preserve_explicit_clear = true;
                        }
                    }
                }
                if matches!(
                    node.chain_dialer,
                    Some(ChainDialerTarget::Node { ref node_id }) if node_id == &node.id
                ) {
                    node.chain_dialer = None;
                    strip_raw_dialer_proxy_keys(&mut node.raw_config);
                }
                if node.chain_dialer.is_some() || preserve_explicit_clear {
                    strip_raw_dialer_proxy_keys(&mut node.raw_config);
                }
                upsert_node_with_conn(tx, &node)?;
                written_ids.insert(node.id.clone());
                if preserve_explicit_clear {
                    mark_chain_dialer_cleared_in_tx(tx, &node.id)?;
                }
            }

            let mut preserved_broken_chain_landing_ids = Vec::new();
            let mut backfill_warnings: Vec<String> = Vec::new();
            let mut seen_warnings: HashSet<String> = HashSet::new();
            let mut push_unique_warnings = |items: Vec<String>| {
                for w in items {
                    if seen_warnings.insert(w.clone()) {
                        backfill_warnings.push(w);
                    }
                }
            };
            let mut touched_chain_node_ids: HashSet<String> = inherited_fp_ids;
            if !id_remap.is_empty() || !removed_ids.is_empty() {
                let reconcile = reconcile_chain_dialer_on_node_changes_detailed_in_tx(
                    tx,
                    &id_remap,
                    &removed_ids,
                    preserve_broken_chain_refs,
                )?;
                preserved_broken_chain_landing_ids = reconcile.preserved_broken_landings;
                touched_chain_node_ids.extend(reconcile.rewritten_node_ids);
                push_unique_warnings(reconcile.warnings);
                let live_node_ids = load_all_node_ids_in_tx(tx)?;
                remap_multi_groups_in_tx(
                    tx,
                    &id_remap,
                    &removed_ids,
                    None,
                    None,
                    Some(&live_node_ids),
                )?;
            }
            if !touched_chain_node_ids.is_empty() {
                validate_remapped_chain_nodes_in_tx(tx, &touched_chain_node_ids)?;
            }
            let (_, dangling_warnings) =
                clear_dangling_chain_dialers_detailed_in_tx(tx, preserve_broken_chain_refs)?;
            push_unique_warnings(dangling_warnings);
            let backfill = if written_ids.is_empty() {
                LegacyChainBackfillReport::default()
            } else {
                backfill_legacy_chain_dialers_in_tx(tx, Some(&written_ids))?
            };
            push_unique_warnings(backfill.warnings);

            Ok(ReplaceSubscriptionNodesReport {
                node_count: new_nodes.len(),
                preserved_broken_chain_landing_ids,
                backfill_warnings,
            })
        })
    }

    pub fn get_node(&self, id: &str) -> CatResult<Option<ProxyNode>> {
        let mut stmt = self.conn.prepare_cached(
            "
            SELECT id, sub_id, name, protocol, server, port, raw_json,
                   region_code, multiplier, is_443_native, preaccel_eligible,
                   preaccel_override, tags_json, enabled, entry_is_cn, chain_dialer_target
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
            r#"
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
                   entry_is_cn,
                   chain_dialer_target,
                   CASE
                       WHEN (chain_dialer_target IS NULL
                             OR (chain_dialer_target NOT LIKE 'node:%'
                                 AND chain_dialer_target NOT LIKE 'group:%'
                                 AND TRIM(chain_dialer_target) != 'none'))
                            AND json_valid(raw_json)
                            AND typeof(json_extract(raw_json, '$."dialer-proxy"')) = 'text'
                            AND TRIM(json_extract(raw_json, '$."dialer-proxy"')) != ''
                           THEN TRIM(json_extract(raw_json, '$."dialer-proxy"'))
                       WHEN (chain_dialer_target IS NULL
                             OR (chain_dialer_target NOT LIKE 'node:%'
                                 AND chain_dialer_target NOT LIKE 'group:%'
                                 AND TRIM(chain_dialer_target) != 'none'))
                            AND json_valid(raw_json)
                            AND typeof(json_extract(raw_json, '$.dialer_proxy')) = 'text'
                            AND TRIM(json_extract(raw_json, '$.dialer_proxy')) != ''
                           THEN TRIM(json_extract(raw_json, '$.dialer_proxy'))
                       ELSE NULL
                   END AS legacy_dialer_proxy
            FROM nodes
            ORDER BY sub_id ASC, region_code ASC, multiplier ASC, name ASC
            "#,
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
        self.with_savepoint("update_entry_is_cn", |tx| {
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
            Ok(changed_total)
        })
    }

    /// Persist probe-verified direct-preferred status (`entry_is_cn = 2`, mapped to `Some(true)` on
    /// read) for normalized server hosts whose relay-wrapped probes failed while direct low-RTT
    /// probes succeeded (such as domestic-broadcasted European IP transit entries).
    pub fn mark_nodes_entry_direct_by_server(&self, hosts: &[String]) -> CatResult<usize> {
        if hosts.is_empty() {
            return Ok(0);
        }
        self.with_savepoint("mark_entry_direct", |tx| {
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
            Ok(changed_total)
        })
    }

    /// Atomically delete any persisted `host_relay_affinity` row matching `host_key` and clear
    /// probe-verified direct status (`entry_is_cn = 2`) back to `NULL` for non-UDP nodes on the
    /// same normalized server host so GeoIP classification can re-populate cleanly.
    ///
    /// Strictly leaves GeoIP-classified rows (`entry_is_cn = 1` or `0`) untouched.
    /// Returns `(affinity_deleted, nodes_cleared_count)`.
    pub fn unlock_host_affinity_and_clear_direct_verified(
        &self,
        host_key: &str,
    ) -> CatResult<(bool, usize)> {
        let norm = normalize_server_host_key(host_key);
        if norm.is_empty() {
            return Ok((false, 0));
        }
        self.with_savepoint("unlock_host_affinity_clear_direct", |tx| {
            let aff_deleted = tx.execute(
                "DELETE FROM host_relay_affinity WHERE host_key = ?1",
                params![&norm],
            )?;
            let nodes_cleared = tx.execute(
                "
                UPDATE nodes
                SET entry_is_cn = NULL,
                    updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE LOWER(TRIM(protocol)) NOT IN ('hysteria2', 'hy2', 'hysteria', 'tuic', 'wireguard')
                  AND LOWER(RTRIM(RTRIM(LTRIM(TRIM(server), '['), ']'), '.')) = ?1
                  AND entry_is_cn = 2
                ",
                params![&norm],
            )?;
            Ok((aff_deleted > 0, nodes_cleared))
        })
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

    /// Atomically update `chain_dialer_target` for a batch of nodes in a single SQLite transaction,
    /// returning full rollback snapshots (covering both `chain_dialer_target` and `raw_json`) so
    /// failed live reloads can atomically restore even unbackfilled legacy `dialer-proxy` nodes.
    ///
    /// Both setting (`Some(target)`) and clearing (`None`) strip any legacy `"dialer-proxy"` /
    /// `"dialer_proxy"` keys from `raw_json` so stale keys can never resurrect after later edits
    /// or deletions. Clearing a node that previously carried a chain binding (structured or legacy)
    /// persists [`CHAIN_DIALER_CLEARED_SENTINEL`] (`"none"`) so future subscription refreshes honor
    /// the user's explicit unbind.
    pub fn set_nodes_chain_dialer_batch_with_rollback(
        &self,
        updates: &[(String, Option<ChainDialerTarget>)],
    ) -> CatResult<Vec<ChainDialerRollbackSnapshot>> {
        if updates.is_empty() {
            return Ok(Vec::new());
        }
        self.with_savepoint("set_chain_dialer_batch", |tx| {
            let mut previous: Vec<ChainDialerRollbackSnapshot> = Vec::with_capacity(updates.len());
            let mut recorded_ids: HashSet<String> = HashSet::with_capacity(updates.len());
            {
                let mut select_stmt =
                    tx.prepare("SELECT chain_dialer_target, raw_json FROM nodes WHERE id = ?1")?;
                let mut update_target_stmt = tx.prepare(
                    "
                    UPDATE nodes
                    SET chain_dialer_target = ?2,
                        updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                    WHERE id = ?1
                    ",
                )?;
                let mut update_target_and_raw_stmt = tx.prepare(
                    "
                    UPDATE nodes
                    SET chain_dialer_target = ?2,
                        raw_json = ?3,
                        updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                    WHERE id = ?1
                    ",
                )?;
                for (raw_node_id, new_target) in updates {
                    let node_id = raw_node_id.trim();
                    if node_id.is_empty() {
                        continue;
                    }
                    let validated_new_db: Option<String> = match new_target {
                        Some(target) => {
                            if !target.is_valid() {
                                return Err(CatError::Validation("前置接力目标 ID 不能为空".into()));
                            }
                            Some(target.to_db_str())
                        }
                        None => None,
                    };
                    let existing_row: Option<(Option<String>, String)> = select_stmt
                        .query_row(params![node_id], |row| {
                            Ok((row.get::<_, Option<String>>(0)?, row.get::<_, String>(1)?))
                        })
                        .optional()?;
                    let Some((old_raw_target, old_raw_json)) = existing_row else {
                        continue;
                    };
                    if recorded_ids.insert(node_id.to_string()) {
                        previous.push(ChainDialerRollbackSnapshot {
                            node_id: node_id.to_string(),
                            prev_chain_dialer_raw: old_raw_target.clone(),
                            prev_raw_json: old_raw_json.clone(),
                        });
                    }

                    let mut stripped_raw_json: Option<String> = None;
                    let mut had_legacy_raw = false;
                    if old_raw_json.contains("dialer-proxy") || old_raw_json.contains("dialer_proxy")
                    {
                        if let Ok(mut parsed_raw) =
                            serde_json::from_str::<serde_json::Value>(&old_raw_json)
                        {
                            had_legacy_raw = extract_legacy_raw_dialer_proxy(&parsed_raw).is_some();
                            if strip_raw_dialer_proxy_keys(&mut parsed_raw) {
                                stripped_raw_json = Some(serde_json::to_string(&parsed_raw)?);
                            }
                        }
                    }

                    let final_db_val: Option<String> = match validated_new_db {
                        Some(val) => Some(val),
                        None => {
                            let had_structured = old_raw_target
                                .as_deref()
                                .and_then(ChainDialerTarget::from_db_str)
                                .is_some();
                            let was_already_cleared = old_raw_target.as_deref().map(str::trim)
                                == Some(CHAIN_DIALER_CLEARED_SENTINEL);
                            if had_structured || had_legacy_raw || was_already_cleared {
                                Some(CHAIN_DIALER_CLEARED_SENTINEL.to_string())
                            } else {
                                None
                            }
                        }
                    };

                    if let Some(ref next_raw) = stripped_raw_json {
                        update_target_and_raw_stmt
                            .execute(params![node_id, final_db_val, next_raw])?;
                    } else {
                        update_target_stmt.execute(params![node_id, final_db_val])?;
                    }
                }
            }
            Ok(previous)
        })
    }

    /// Atomically restore `chain_dialer_target` and `raw_json` snapshots returned by
    /// [`Self::set_nodes_chain_dialer_batch_with_rollback`].
    ///
    /// Re-checks current ordinary subscription locks inside the savepoint (excluding the managed
    /// `LOCAL_CHAIN_CLONES_SUB_ID` bucket): if a node's subscription became locked before rollback,
    /// that row is skipped with 0 `UPDATE` (preserving its binding, `raw_json`, and `updated_at`)
    /// and a warning is logged.
    pub fn restore_nodes_chain_dialer_snapshots(
        &self,
        snapshots: &[ChainDialerRollbackSnapshot],
    ) -> CatResult<usize> {
        if snapshots.is_empty() {
            return Ok(0);
        }
        self.with_savepoint("restore_chain_dialer", |tx| {
            restore_nodes_chain_dialer_snapshots_in_tx(tx, snapshots)
        })
    }

    /// Backward-compatible wrapper around [`Self::set_nodes_chain_dialer_batch_with_rollback`]
    /// returning `(node_id, previous_structured_target)` pairs.
    pub fn set_nodes_chain_dialer_batch(
        &self,
        updates: &[(String, Option<ChainDialerTarget>)],
    ) -> CatResult<Vec<(String, Option<ChainDialerTarget>)>> {
        let snapshots = self.set_nodes_chain_dialer_batch_with_rollback(updates)?;
        Ok(snapshots
            .into_iter()
            .map(|snap| {
                let target = snap
                    .prev_chain_dialer_raw
                    .as_deref()
                    .and_then(ChainDialerTarget::from_db_str);
                (snap.node_id, target)
            })
            .collect())
    }

    /// Snapshot all mutable (non-locked-ordinary-subscription) nodes currently referencing
    /// `group_id` as their `chain_dialer` target (used prior to `delete_multi_group` so bindings
    /// can be restored atomically if reload fails without replaying mutations onto locked rows).
    pub fn list_chain_referencers_for_group(
        &self,
        group_id: &str,
    ) -> CatResult<Vec<(String, Option<ChainDialerTarget>)>> {
        let trimmed = group_id.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        let locked_sub_ids = load_locked_ordinary_sub_ids_in_tx(&self.conn)?;
        let target = ChainDialerTarget::Group {
            group_id: trimmed.to_string(),
        };
        let target_db = target.to_db_str();
        let mut stmt = self.conn.prepare_cached(
            "SELECT id, sub_id FROM nodes WHERE chain_dialer_target = ?1 ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![target_db], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut referencers = Vec::new();
        for row in rows {
            let (node_id, sub_id) = row?;
            if locked_sub_ids.contains(&sub_id) {
                continue;
            }
            referencers.push((node_id, Some(target.clone())));
        }
        Ok(referencers)
    }

    /// Rename a single node in place while keeping `raw_json.name` synchronized.
    pub fn rename_node(&self, node_id: &str, new_name: &str) -> CatResult<bool> {
        let id = node_id.trim();
        if id.is_empty() {
            return Err(CatError::Validation("节点 ID 不能为空".into()));
        }
        let trimmed_name = new_name.trim();
        if trimmed_name.is_empty() {
            return Err(CatError::Validation("节点名称不能为空".into()));
        }

        self.with_savepoint("rename_node", |tx| {
            let existing_raw_json: Option<String> = tx
                .query_row(
                    "SELECT raw_json FROM nodes WHERE id = ?1",
                    params![id],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(raw_json_str) = existing_raw_json else {
                return Ok(false);
            };

            let mut raw_val: serde_json::Value =
                serde_json::from_str(&raw_json_str).unwrap_or_else(|_| serde_json::json!({}));
            if let serde_json::Value::Object(ref mut map) = raw_val {
                map.insert(
                    "name".to_string(),
                    serde_json::Value::String(trimmed_name.to_string()),
                );
            }
            let updated_raw_json = serde_json::to_string(&raw_val)?;
            let changed = tx.execute(
                "
                UPDATE nodes
                SET name = ?2,
                    raw_json = ?3,
                    updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE id = ?1
                ",
                params![id, trimmed_name, updated_raw_json],
            )?;
            Ok(changed > 0)
        })
    }

    fn delete_node_internal(
        &self,
        node_id: &str,
    ) -> CatResult<(bool, Vec<ChainDialerRollbackSnapshot>)> {
        self.with_savepoint("delete_node", |tx| {
            let mut affected: Vec<ChainDialerRollbackSnapshot> = Vec::new();
            let target = ChainDialerTarget::Node {
                node_id: node_id.trim().to_string(),
            };
            if target.is_valid() {
                let locked_sub_ids = load_locked_ordinary_sub_ids_in_tx(tx)?;
                let target_db = target.to_db_str();
                let mut stmt = tx.prepare(
                    "SELECT id, sub_id, chain_dialer_target, raw_json FROM nodes WHERE chain_dialer_target = ?1 AND id != ?2 ORDER BY id ASC",
                )?;
                let rows = stmt.query_map(params![target_db, node_id], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                })?;
                for row in rows {
                    let (ref_id, sub_id, prev_chain_dialer_raw, prev_raw_json) = row?;
                    if locked_sub_ids.contains(&sub_id) {
                        continue;
                    }
                    affected.push(ChainDialerRollbackSnapshot {
                        node_id: ref_id,
                        prev_chain_dialer_raw,
                        prev_raw_json,
                    });
                }
            }

            let changed = tx.execute("DELETE FROM nodes WHERE id = ?1", params![node_id])?;
            if changed > 0 {
                let empty_remap: HashMap<String, String> = HashMap::new();
                let mut removed_ids: HashSet<String> = HashSet::with_capacity(1);
                removed_ids.insert(node_id.to_string());
                reconcile_chain_dialer_on_node_changes_in_tx(tx, &empty_remap, &removed_ids)?;
                let live_node_ids = load_all_node_ids_in_tx(tx)?;
                remap_multi_groups_in_tx(
                    tx,
                    &empty_remap,
                    &removed_ids,
                    None,
                    None,
                    Some(&live_node_ids),
                )?;
            } else {
                affected.clear();
            }
            Ok((changed > 0, affected))
        })
    }

    /// Delete a node atomically and return full rollback snapshots of affected mutable nodes
    /// (covering both `chain_dialer_target` and `raw_json`).
    pub fn delete_node_with_chain_cleanup_snapshots(
        &self,
        node_id: &str,
    ) -> CatResult<Vec<ChainDialerRollbackSnapshot>> {
        self.delete_node_internal(node_id)
            .map(|(_, affected)| affected)
    }

    /// Atomically compensate a failed local-clone node deletion inside a single savepoint:
    /// restores the node, conditionally re-inserts its membership into surviving affected groups,
    /// restores chain dialer snapshots while skipping currently locked ordinary subscriptions
    /// (0 UPDATE), and validates the full resulting chain topology before committing.
    pub fn rollback_delete_node_checked(
        &self,
        old_node: &ProxyNode,
        prev_affected_groups: &[MultiGroup],
        affected_chain_snapshots: &[ChainDialerRollbackSnapshot],
    ) -> CatResult<()> {
        self.with_savepoint("rollback_delete_node", |tx| {
            upsert_node_with_conn(tx, old_node)?;
            {
                let get_group_sql =
                    format!("SELECT {MULTI_GROUPS_SELECT_COLUMNS} FROM multi_groups WHERE id = ?1");
                let mut get_group_stmt = tx.prepare(&get_group_sql)?;
                for prev_group in prev_affected_groups {
                    let current: Option<MultiGroup> = get_group_stmt
                        .query_row(params![&prev_group.id], row_to_multi_group)
                        .optional()?;
                    let Some(mut current_group) = current else {
                        continue;
                    };
                    let mut changed = false;
                    if prev_group.member_node_ids.iter().any(|m| m == &old_node.id)
                        && !current_group
                            .member_node_ids
                            .iter()
                            .any(|m| m == &old_node.id)
                    {
                        let orig_idx = prev_group
                            .member_node_ids
                            .iter()
                            .position(|m| m == &old_node.id)
                            .unwrap_or(current_group.member_node_ids.len());
                        let insert_at = orig_idx.min(current_group.member_node_ids.len());
                        current_group
                            .member_node_ids
                            .insert(insert_at, old_node.id.clone());
                        changed = true;
                    }
                    if prev_group.is_fallback_member(&old_node.id)
                        && !current_group.is_fallback_member(&old_node.id)
                        && current_group
                            .member_node_ids
                            .iter()
                            .any(|m| m == &old_node.id)
                    {
                        current_group
                            .fallback_member_node_ids
                            .push(old_node.id.clone());
                        changed = true;
                    }
                    if prev_group.active_node_id.as_deref() == Some(old_node.id.as_str())
                        && current_group.active_node_id.is_none()
                    {
                        current_group.active_node_id = Some(old_node.id.clone());
                        changed = true;
                    }
                    if changed {
                        upsert_multi_group_with_conn(tx, &current_group)?;
                    }
                }
            }
            let _ = restore_nodes_chain_dialer_snapshots_in_tx(tx, affected_chain_snapshots)?;
            let all_nodes = load_all_nodes_in_tx(tx)?;
            let all_groups = load_all_multi_groups_in_tx(tx)?;
            validate_chain_topology(&all_nodes, &all_groups).map_err(CatError::Validation)?;
            Ok(())
        })
    }

    /// Delete a node atomically, clearing any `chain_dialer_target` references to it and removing
    /// it from all multi-group `member_node_ids` / `active_node_id`, returning the previous chain
    /// bindings of affected surviving nodes for rollback.
    pub fn delete_node_with_chain_cleanup(
        &self,
        node_id: &str,
    ) -> CatResult<Vec<(String, Option<ChainDialerTarget>)>> {
        self.delete_node_with_chain_cleanup_snapshots(node_id)
            .map(|snapshots| {
                snapshots
                    .into_iter()
                    .map(|snap| {
                        let target = snap
                            .prev_chain_dialer_raw
                            .as_deref()
                            .and_then(ChainDialerTarget::from_db_str);
                        (snap.node_id, target)
                    })
                    .collect()
            })
    }

    pub fn delete_node(&self, id: &str) -> CatResult<bool> {
        self.delete_node_internal(id).map(|(deleted, _)| deleted)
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

        self.with_savepoint("repair_cn_region", |tx| {
            let mut stmt = tx.prepare(
                "UPDATE nodes
                 SET region_code = ?1,
                     updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                 WHERE id = ?2",
            )?;
            for (id, new_code) in &updates {
                stmt.execute(params![new_code, id])?;
            }
            Ok(updates.len())
        })
    }

    /// Multi-dimensional node query supporting subscription source, region, multiplier bounds,
    /// protocol, native 443 flag, Google cleanliness, 60s keep-alive, unlocked sites, tags, and keyword.
    pub fn query_nodes(&self, filter: &NodeFilter) -> CatResult<Vec<ProxyNode>> {
        let mut sql = String::from(
            "SELECT n.id, n.sub_id, n.name, n.protocol, n.server, n.port, n.raw_json,
                    n.region_code, n.multiplier, n.is_443_native, n.preaccel_eligible,
                    n.preaccel_override, n.tags_json, n.enabled, n.entry_is_cn,
                    n.chain_dialer_target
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
                        snap.effective_unlocked_sites()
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

pub(super) fn restore_nodes_chain_dialer_snapshots_in_tx(
    tx: &rusqlite::Connection,
    snapshots: &[ChainDialerRollbackSnapshot],
) -> CatResult<usize> {
    if snapshots.is_empty() {
        return Ok(0);
    }
    let locked_sub_ids = load_locked_ordinary_sub_ids_in_tx(tx)?;
    let mut restored = 0usize;
    let mut select_sub_stmt = tx.prepare("SELECT sub_id FROM nodes WHERE id = ?1")?;
    let mut stmt = tx.prepare(
        "
        UPDATE nodes
        SET chain_dialer_target = ?2,
            raw_json = ?3,
            updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
        WHERE id = ?1
        ",
    )?;
    for snap in snapshots {
        let cur_sub_id: Option<String> = select_sub_stmt
            .query_row(params![snap.node_id], |row| row.get::<_, String>(0))
            .optional()?;
        let Some(cur_sub_id) = cur_sub_id else {
            continue;
        };
        if locked_sub_ids.contains(&cur_sub_id) {
            tracing::warn!(
                node_id = %snap.node_id,
                sub_id = %cur_sub_id,
                "补偿恢复链式前置快照时检测到普通订阅已锁定，已跳过该节点（0 UPDATE 保持锁定行只读）"
            );
            continue;
        }
        restored += stmt.execute(params![
            snap.node_id,
            snap.prev_chain_dialer_raw,
            snap.prev_raw_json
        ])?;
    }
    Ok(restored)
}
