use super::helpers::{
    allocate_unique_node_id, backfill_legacy_chain_dialers_in_tx, bool_to_int,
    clear_dangling_chain_dialers_with_policy_in_tx, load_all_node_ids_in_tx,
    load_cleared_chain_dialer_ids_for_sub_in_tx, load_foreign_node_ids_in_tx,
    load_node_ids_for_subscription_in_tx, load_nodes_for_subscription_in_tx,
    mark_chain_dialer_cleared_in_tx, migrate_newer_probe_results_in_tx, normalize_server_host_key,
    pick_earlier_expiry, reconcile_chain_dialer_on_node_changes_in_tx, remap_multi_groups_in_tx,
    row_to_subscription, strip_raw_dialer_proxy_in_tx, upsert_node_with_conn,
};
use super::{
    MergeSubscriptionsResult, MergeTrafficPolicy, Storage, SubscriptionNodesUpdateResult,
    SubscriptionUpdateMode,
};
use crate::error::{CatError, CatResult};
use crate::models::{
    ChainDialerTarget, LOCAL_CHAIN_CLONES_SUB_ID, LOCAL_CHAIN_CLONES_SUB_NAME,
    LOCAL_CHAIN_CLONES_SUB_URL, ProxyNode, SubscriptionKind, SubscriptionRecord,
    strip_raw_dialer_proxy_keys,
};
use crate::subscription::parser::node_dedup_fingerprint;
use rusqlite::{OptionalExtension, params};
use std::collections::{HashMap, HashSet};
use url::Url;

/// Return `true` if `raw` is a well-formed `http://` or `https://` remote subscription URL
/// with a non-empty host and no whitespace or control characters.
pub fn is_valid_http_subscription_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let Ok(parsed) = Url::parse(trimmed) else {
        return false;
    };
    matches!(parsed.scheme(), "http" | "https")
        && parsed
            .host_str()
            .map(str::trim)
            .is_some_and(|h| !h.is_empty())
}

impl Storage {
    // -------------------------------------------------------------------------
    // 1. Subscriptions CRUD
    // -------------------------------------------------------------------------

    pub fn upsert_subscription(&self, sub: &SubscriptionRecord) -> CatResult<()> {
        if sub.id.trim().is_empty() {
            return Err(CatError::Validation("subscription id cannot be empty".into()));
        }
        self.conn.execute(
            "
            INSERT INTO subscriptions (
                id, name, kind, url_or_cmd, refresh_interval_sec,
                traffic_used, traffic_total, expires_at, etag,
                last_ok_at, last_error, enabled,
                traffic_updated_at, traffic_error, nodes_locked, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                kind = excluded.kind,
                url_or_cmd = excluded.url_or_cmd,
                refresh_interval_sec = excluded.refresh_interval_sec,
                traffic_used = excluded.traffic_used,
                traffic_total = excluded.traffic_total,
                expires_at = excluded.expires_at,
                etag = excluded.etag,
                last_ok_at = excluded.last_ok_at,
                last_error = excluded.last_error,
                enabled = excluded.enabled,
                traffic_updated_at = excluded.traffic_updated_at,
                traffic_error = excluded.traffic_error,
                nodes_locked = excluded.nodes_locked,
                updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
            ",
            params![
                sub.id,
                sub.name,
                sub.kind.as_str(),
                sub.url_or_cmd,
                sub.refresh_interval_sec as i64,
                sub.traffic_used_bytes as i64,
                sub.traffic_total_bytes as i64,
                sub.expires_at,
                sub.etag,
                sub.last_ok_at,
                sub.last_error,
                bool_to_int(sub.enabled),
                sub.traffic_updated_at,
                sub.traffic_error,
                bool_to_int(sub.nodes_locked),
            ],
        )?;
        Ok(())
    }

    pub fn get_subscription(&self, id: &str) -> CatResult<Option<SubscriptionRecord>> {
        let mut stmt = self.conn.prepare_cached(
            "
            SELECT id, name, kind, url_or_cmd, refresh_interval_sec,
                   traffic_used, traffic_total, expires_at, etag,
                   last_ok_at, last_error, enabled,
                   traffic_updated_at, traffic_error, nodes_locked
            FROM subscriptions
            WHERE id = ?1
            ",
        )?;
        stmt.query_row(params![id], row_to_subscription)
            .optional()
            .map_err(Into::into)
    }

    pub fn list_subscriptions(&self) -> CatResult<Vec<SubscriptionRecord>> {
        let mut stmt = self.conn.prepare_cached(
            "
            SELECT id, name, kind, url_or_cmd, refresh_interval_sec,
                   traffic_used, traffic_total, expires_at, etag,
                   last_ok_at, last_error, enabled,
                   traffic_updated_at, traffic_error, nodes_locked
            FROM subscriptions
            ORDER BY name ASC, id ASC
            ",
        )?;
        let rows = stmt.query_map([], row_to_subscription)?;
        let mut list = Vec::new();
        for row in rows {
            list.push(row?);
        }
        Ok(list)
    }

    /// Idempotently create or reuse the dedicated locked local subscription that stores
    /// user-cloned chained proxy nodes so upstream refreshes/dedup never overwrite them.
    pub fn ensure_local_chain_clones_subscription(&self) -> CatResult<SubscriptionRecord> {
        if let Some(mut existing) = self.get_subscription(LOCAL_CHAIN_CLONES_SUB_ID)? {
            let needs_repair = existing.kind != SubscriptionKind::Migrated
                || existing.url_or_cmd != LOCAL_CHAIN_CLONES_SUB_URL
                || !existing.nodes_locked
                || !existing.enabled
                || existing.name.trim().is_empty();
            if needs_repair {
                if existing.name.trim().is_empty() {
                    existing.name = LOCAL_CHAIN_CLONES_SUB_NAME.to_string();
                }
                existing.kind = SubscriptionKind::Migrated;
                existing.url_or_cmd = LOCAL_CHAIN_CLONES_SUB_URL.to_string();
                existing.nodes_locked = true;
                existing.enabled = true;
                self.upsert_subscription(&existing)?;
            }
            return Ok(existing);
        }

        let record = SubscriptionRecord {
            id: LOCAL_CHAIN_CLONES_SUB_ID.to_string(),
            name: LOCAL_CHAIN_CLONES_SUB_NAME.to_string(),
            kind: SubscriptionKind::Migrated,
            url_or_cmd: LOCAL_CHAIN_CLONES_SUB_URL.to_string(),
            refresh_interval_sec: 0,
            enabled: true,
            nodes_locked: true,
            ..Default::default()
        };
        self.upsert_subscription(&record)?;
        Ok(record)
    }

    pub fn delete_subscription(&self, id: &str) -> CatResult<bool> {
        let tx = self.conn.unchecked_transaction()?;
        let sub_node_ids = load_node_ids_for_subscription_in_tx(&tx, id)?;
        let changed = tx.execute("DELETE FROM subscriptions WHERE id = ?1", params![id])?;
        if changed > 0 {
            let empty_remap = HashMap::new();
            if !sub_node_ids.is_empty() {
                reconcile_chain_dialer_on_node_changes_in_tx(&tx, &empty_remap, &sub_node_ids)?;
            }
            let live_node_ids = load_all_node_ids_in_tx(&tx)?;
            remap_multi_groups_in_tx(
                &tx,
                &empty_remap,
                &sub_node_ids,
                None,
                Some(id),
                Some(&live_node_ids),
            )?;
        }
        tx.commit()?;
        Ok(changed > 0)
    }

    /// Rename an existing subscription in place without touching its nodes, probe results,
    /// or multi-group memberships.
    pub fn rename_subscription(&self, sub_id: &str, new_name: &str) -> CatResult<SubscriptionRecord> {
        let id = sub_id.trim();
        if id.is_empty() {
            return Err(CatError::Validation("订阅 ID 不能为空".into()));
        }
        let trimmed_name = new_name.trim();
        if trimmed_name.is_empty() {
            return Err(CatError::Validation("订阅名称不能为空".into()));
        }

        let changed = self.conn.execute(
            "
            UPDATE subscriptions
            SET name = ?2,
                updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
            WHERE id = ?1
            ",
            params![id, trimmed_name],
        )?;
        if changed == 0 {
            return Err(CatError::NotFound(format!("未找到订阅：{id}")));
        }

        self.get_subscription(id)?
            .ok_or_else(|| CatError::NotFound(format!("未找到订阅：{id}")))
    }

    /// Atomically update an existing subscription's nodes using either `ReplaceLatest` or
    /// `MergeDedup`, preserving probe history and multi-group references across ID reuse and
    /// deduplication remaps.
    ///
    /// - Rejects empty `incoming_nodes` immediately without mutating any table.
    /// - `ReplaceLatest`: matches incoming nodes to existing ones by exact `id` first, then by
    ///   `node_dedup_fingerprint` so surviving nodes keep their original ID, `probe_results`,
    ///   and `multi_groups` memberships; remaps duplicate vanished nodes and removes stale ones.
    /// - `MergeDedup`: keeps every existing node and ID intact, updates matching fingerprint
    ///   nodes in place (preserving original ID and `probe_results`), and inserts only new
    ///   fingerprints.
    pub fn update_subscription_nodes_with_mode(
        &self,
        target_sub_id: &str,
        incoming_nodes: &[ProxyNode],
        mode: SubscriptionUpdateMode,
    ) -> CatResult<SubscriptionNodesUpdateResult> {
        let sub_id = target_sub_id.trim();
        if sub_id.is_empty() {
            return Err(CatError::Validation("目标订阅 ID 不能为空".into()));
        }
        if incoming_nodes.is_empty() {
            return Err(CatError::Validation(
                "新节点列表为空，已取消更新以保留原有节点数据".into(),
            ));
        }

        let tx = self.conn.unchecked_transaction()?;

        let locked: Option<i64> = tx
            .query_row(
                "SELECT nodes_locked FROM subscriptions WHERE id = ?1",
                params![sub_id],
                |r| r.get(0),
            )
            .optional()?;
        match locked {
            None => return Err(CatError::NotFound(format!("未找到目标订阅：{sub_id}"))),
            Some(v) if v != 0 => {
                return Err(CatError::Validation(
                    "目标订阅已锁定节点，已阻止覆盖或合并写入节点，请先在编辑订阅中取消锁定后再操作"
                        .into(),
                ));
            }
            Some(_) => {}
        }

        let existing_nodes = load_nodes_for_subscription_in_tx(&tx, sub_id)?;
        let cleared_old_ids = load_cleared_chain_dialer_ids_for_sub_in_tx(&tx, sub_id)?;
        let foreign_ids = load_foreign_node_ids_in_tx(&tx, sub_id)?;

        // Preserve probe-verified direct-entry hosts (`entry_is_cn = 2`) across subscription
        // refreshes even when node IDs are replaced or reallocated, without downgrading `2 -> 1`.
        let mut existing_direct_hosts: HashSet<String> = HashSet::new();
        {
            let mut stmt = tx.prepare(
                "SELECT DISTINCT LOWER(RTRIM(RTRIM(LTRIM(TRIM(server), '['), ']'), '.'))
                 FROM nodes
                 WHERE sub_id = ?1 AND entry_is_cn = 2 AND TRIM(server) <> ''",
            )?;
            let rows = stmt.query_map(params![sub_id], |row| row.get::<_, String>(0))?;
            for r in rows {
                if let Ok(h) = r {
                    if !h.is_empty() {
                        existing_direct_hosts.insert(h);
                    }
                }
            }
        }

        let mut existing_by_id: HashMap<String, &ProxyNode> =
            HashMap::with_capacity(existing_nodes.len());
        let mut existing_by_fp: HashMap<String, Vec<String>> = HashMap::new();
        for node in &existing_nodes {
            existing_by_id.insert(node.id.clone(), node);
            let fp = node_dedup_fingerprint(node);
            existing_by_fp.entry(fp).or_default().push(node.id.clone());
        }

        let incoming_fps: Vec<String> = incoming_nodes.iter().map(node_dedup_fingerprint).collect();

        let result = match mode {
            SubscriptionUpdateMode::ReplaceLatest => {
                let mut assignments: Vec<Option<String>> = vec![None; incoming_nodes.len()];
                let mut claimed_old_ids: HashSet<String> = HashSet::new();
                let mut accepted_fps: HashSet<String> = HashSet::new();
                let mut fp_to_kept_id: HashMap<String, String> = HashMap::new();
                let mut occupied_ids: HashSet<String> = foreign_ids;
                for node in &existing_nodes {
                    occupied_ids.insert(node.id.clone());
                }

                // Pass 1: exact node ID reuse.
                for (idx, incoming) in incoming_nodes.iter().enumerate() {
                    let fp = &incoming_fps[idx];
                    if accepted_fps.contains(fp) {
                        continue;
                    }
                    let cid = incoming.id.trim();
                    if !cid.is_empty()
                        && existing_by_id.contains_key(cid)
                        && claimed_old_ids.insert(cid.to_string())
                    {
                        assignments[idx] = Some(cid.to_string());
                        accepted_fps.insert(fp.clone());
                        fp_to_kept_id.insert(fp.clone(), cid.to_string());
                    }
                }

                // Pass 2: physical fingerprint reuse of unclaimed existing node IDs.
                for (idx, _incoming) in incoming_nodes.iter().enumerate() {
                    if assignments[idx].is_some() {
                        continue;
                    }
                    let fp = &incoming_fps[idx];
                    if accepted_fps.contains(fp) {
                        continue;
                    }
                    if let Some(old_candidates) = existing_by_fp.get(fp) {
                        if let Some(reused_id) = old_candidates
                            .iter()
                            .find(|oid| !claimed_old_ids.contains(oid.as_str()))
                            .cloned()
                        {
                            claimed_old_ids.insert(reused_id.clone());
                            assignments[idx] = Some(reused_id.clone());
                            accepted_fps.insert(fp.clone());
                            fp_to_kept_id.insert(fp.clone(), reused_id);
                        }
                    }
                }

                // Pass 3: allocate collision-free IDs for genuinely new incoming nodes.
                let mut added_count = 0usize;
                for (idx, incoming) in incoming_nodes.iter().enumerate() {
                    if assignments[idx].is_some() {
                        continue;
                    }
                    let fp = &incoming_fps[idx];
                    if accepted_fps.contains(fp) {
                        continue;
                    }
                    let raw_id = incoming.id.trim();
                    let new_id = if !raw_id.is_empty() && occupied_ids.insert(raw_id.to_string()) {
                        raw_id.to_string()
                    } else {
                        allocate_unique_node_id(sub_id, fp, &mut occupied_ids)
                    };
                    assignments[idx] = Some(new_id.clone());
                    accepted_fps.insert(fp.clone());
                    fp_to_kept_id.insert(fp.clone(), new_id);
                    added_count += 1;
                }

                let kept_count = claimed_old_ids.len();

                // Handle vanished existing nodes: migrate newer probe_results if another surviving
                // node holds the same physical fingerprint, record id_remap, and delete vanished rows.
                let mut id_remap: HashMap<String, String> = HashMap::new();
                let mut removed_unmapped_ids: HashSet<String> = HashSet::new();
                let mut inherited_chain_by_kept_id: HashMap<String, ChainDialerTarget> =
                    HashMap::new();
                let mut replaced_count = 0usize;

                for old in &existing_nodes {
                    if claimed_old_ids.contains(&old.id) {
                        continue;
                    }
                    replaced_count += 1;
                    let old_fp = node_dedup_fingerprint(old);
                    if let Some(kept_id) = fp_to_kept_id.get(&old_fp) {
                        if kept_id != &old.id {
                            if !existing_by_id.contains_key(kept_id) {
                                if let Some(ref old_chain) = old.chain_dialer {
                                    if !matches!(
                                        old_chain,
                                        ChainDialerTarget::Node { node_id }
                                            if node_id == kept_id || node_id == &old.id
                                    ) {
                                        inherited_chain_by_kept_id
                                            .entry(kept_id.clone())
                                            .or_insert_with(|| old_chain.clone());
                                    }
                                }
                            }
                            migrate_newer_probe_results_in_tx(&tx, &old.id, kept_id)?;
                            id_remap.insert(old.id.clone(), kept_id.clone());
                        }
                    } else {
                        removed_unmapped_ids.insert(old.id.clone());
                    }
                    tx.execute("DELETE FROM nodes WHERE id = ?1", params![old.id])?;
                }

                // Upsert all surviving and newly added nodes (preserving per-node preaccel_override,
                // chain_dialer, explicit user clear sentinel, and SQL-level `entry_is_cn`).
                let mut cleared_old_fps: HashSet<String> = HashSet::new();
                for old in &existing_nodes {
                    if cleared_old_ids.contains(&old.id) {
                        cleared_old_fps.insert(node_dedup_fingerprint(old));
                    }
                }
                for (idx, incoming) in incoming_nodes.iter().enumerate() {
                    let Some(assigned_id) = assignments[idx].as_ref() else {
                        continue;
                    };
                    let mut node = incoming.clone();
                    node.id = assigned_id.clone();
                    node.sub_id = sub_id.to_string();
                    let mut preserve_explicit_clear = false;
                    if node.preaccel_override.is_none() {
                        if let Some(prev) = existing_by_id.get(assigned_id) {
                            node.preaccel_override = prev.preaccel_override;
                        }
                    }
                    if node.chain_dialer.is_none() {
                        if let Some(prev) = existing_by_id.get(assigned_id) {
                            node.chain_dialer = prev.chain_dialer.clone();
                            if node.chain_dialer.is_none() && cleared_old_ids.contains(assigned_id)
                            {
                                preserve_explicit_clear = true;
                            }
                        } else if let Some(inherited) = inherited_chain_by_kept_id.get(assigned_id)
                        {
                            node.chain_dialer = Some(inherited.clone());
                        } else if cleared_old_fps.contains(&incoming_fps[idx]) {
                            preserve_explicit_clear = true;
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
                    upsert_node_with_conn(&tx, &node)?;
                    if preserve_explicit_clear {
                        mark_chain_dialer_cleared_in_tx(&tx, &node.id)?;
                    }
                    if !existing_direct_hosts.is_empty() && !node.is_udp_only_transport() {
                        let norm_srv = normalize_server_host_key(&node.server);
                        if existing_direct_hosts.contains(&norm_srv) {
                            tx.execute(
                                "UPDATE nodes SET entry_is_cn = 2 WHERE id = ?1",
                                params![node.id],
                            )?;
                        }
                    }
                }

                if !id_remap.is_empty() || !removed_unmapped_ids.is_empty() {
                    reconcile_chain_dialer_on_node_changes_in_tx(
                        &tx,
                        &id_remap,
                        &removed_unmapped_ids,
                    )?;
                    remap_multi_groups_in_tx(
                        &tx,
                        &id_remap,
                        &removed_unmapped_ids,
                        None,
                        None,
                        None,
                    )?;
                }
                clear_dangling_chain_dialers_with_policy_in_tx(&tx, true)?;
                let backfill = backfill_legacy_chain_dialers_in_tx(&tx, None)?;

                let total_count = kept_count + added_count;
                SubscriptionNodesUpdateResult {
                    sub_id: sub_id.to_string(),
                    kept_count,
                    added_count,
                    replaced_count,
                    total_count,
                    id_remap,
                    backfill_warnings: backfill.warnings,
                }
            }
            SubscriptionUpdateMode::MergeDedup => {
                let mut occupied_ids: HashSet<String> = foreign_ids;
                for node in &existing_nodes {
                    occupied_ids.insert(node.id.clone());
                }

                let mut updated_old_ids: HashSet<String> = HashSet::new();
                let mut inserted_fps: HashSet<String> = HashSet::new();
                let mut matched_indices: HashSet<usize> = HashSet::new();
                let mut added_count = 0usize;

                // Pass 1: exact existing ID updates in place (preserve original ID & probe history).
                for (idx, incoming) in incoming_nodes.iter().enumerate() {
                    let cid = incoming.id.trim();
                    if !cid.is_empty() && existing_by_id.contains_key(cid) {
                        let mut node = incoming.clone();
                        node.id = cid.to_string();
                        node.sub_id = sub_id.to_string();
                        let mut preserve_explicit_clear = false;
                        if node.preaccel_override.is_none() {
                            if let Some(prev) = existing_by_id.get(cid) {
                                node.preaccel_override = prev.preaccel_override;
                            }
                        }
                        if node.chain_dialer.is_none() {
                            if let Some(prev) = existing_by_id.get(cid) {
                                node.chain_dialer = prev.chain_dialer.clone();
                            }
                            if node.chain_dialer.is_none() && cleared_old_ids.contains(cid) {
                                preserve_explicit_clear = true;
                            }
                        }
                        if node.chain_dialer.is_some() || preserve_explicit_clear {
                            strip_raw_dialer_proxy_keys(&mut node.raw_config);
                        }
                        upsert_node_with_conn(&tx, &node)?;
                        if preserve_explicit_clear {
                            mark_chain_dialer_cleared_in_tx(&tx, &node.id)?;
                        }
                        if !existing_direct_hosts.is_empty() && !node.is_udp_only_transport() {
                            let norm_srv = normalize_server_host_key(&node.server);
                            if existing_direct_hosts.contains(&norm_srv) {
                                tx.execute(
                                    "UPDATE nodes SET entry_is_cn = 2 WHERE id = ?1",
                                    params![node.id],
                                )?;
                            }
                        }
                        updated_old_ids.insert(cid.to_string());
                        matched_indices.insert(idx);
                    }
                }

                // Pass 2: fingerprint match updates existing node in place; unseen fingerprints insert.
                for (idx, incoming) in incoming_nodes.iter().enumerate() {
                    if matched_indices.contains(&idx) {
                        continue;
                    }
                    let fp = &incoming_fps[idx];
                    if let Some(old_candidates) = existing_by_fp.get(fp) {
                        let target_old_id = old_candidates
                            .iter()
                            .find(|oid| !updated_old_ids.contains(oid.as_str()))
                            .or_else(|| old_candidates.first())
                            .cloned();
                        if let Some(old_id) = target_old_id {
                            let mut node = incoming.clone();
                            node.id = old_id.clone();
                            node.sub_id = sub_id.to_string();
                            let mut preserve_explicit_clear = false;
                            if node.preaccel_override.is_none() {
                                if let Some(prev) = existing_by_id.get(&old_id) {
                                    node.preaccel_override = prev.preaccel_override;
                                }
                            }
                            if node.chain_dialer.is_none() {
                                if let Some(prev) = existing_by_id.get(&old_id) {
                                    node.chain_dialer = prev.chain_dialer.clone();
                                }
                                if node.chain_dialer.is_none() && cleared_old_ids.contains(&old_id)
                                {
                                    preserve_explicit_clear = true;
                                }
                            }
                            if node.chain_dialer.is_some() || preserve_explicit_clear {
                                strip_raw_dialer_proxy_keys(&mut node.raw_config);
                            }
                            upsert_node_with_conn(&tx, &node)?;
                            if preserve_explicit_clear {
                                mark_chain_dialer_cleared_in_tx(&tx, &node.id)?;
                            }
                            if !existing_direct_hosts.is_empty() && !node.is_udp_only_transport() {
                                let norm_srv = normalize_server_host_key(&node.server);
                                if existing_direct_hosts.contains(&norm_srv) {
                                    tx.execute(
                                        "UPDATE nodes SET entry_is_cn = 2 WHERE id = ?1",
                                        params![node.id],
                                    )?;
                                }
                            }
                            updated_old_ids.insert(old_id);
                            continue;
                        }
                    }

                    if !inserted_fps.insert(fp.clone()) {
                        continue;
                    }

                    let raw_id = incoming.id.trim();
                    let new_id = if !raw_id.is_empty() && occupied_ids.insert(raw_id.to_string()) {
                        raw_id.to_string()
                    } else {
                        allocate_unique_node_id(sub_id, fp, &mut occupied_ids)
                    };
                    let mut node = incoming.clone();
                    node.id = new_id;
                    node.sub_id = sub_id.to_string();
                    if node.chain_dialer.is_some() {
                        strip_raw_dialer_proxy_keys(&mut node.raw_config);
                    }
                    upsert_node_with_conn(&tx, &node)?;
                    if !existing_direct_hosts.is_empty() && !node.is_udp_only_transport() {
                        let norm_srv = normalize_server_host_key(&node.server);
                        if existing_direct_hosts.contains(&norm_srv) {
                            tx.execute(
                                "UPDATE nodes SET entry_is_cn = 2 WHERE id = ?1",
                                params![node.id],
                            )?;
                        }
                    }
                    added_count += 1;
                }

                let backfill = backfill_legacy_chain_dialers_in_tx(&tx, None)?;

                let replaced_count = updated_old_ids.len();
                let kept_count = existing_nodes.len().saturating_sub(replaced_count);
                let total_count = existing_nodes.len() + added_count;
                SubscriptionNodesUpdateResult {
                    sub_id: sub_id.to_string(),
                    kept_count,
                    added_count,
                    replaced_count,
                    total_count,
                    id_remap: HashMap::new(),
                    backfill_warnings: backfill.warnings,
                }
            }
        };

        tx.execute(
            "UPDATE subscriptions SET updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id = ?1",
            params![sub_id],
        )?;
        tx.commit()?;
        Ok(result)
    }

    /// Atomically merge `source_sub_id` into `target_sub_id` in a single SQLite transaction
    /// with zero accidental cascade deletion:
    /// 1. Verify both subscriptions exist and differ.
    /// 2. Identify duplicate source nodes by `node_dedup_fingerprint` when `deduplicate` is true.
    /// 3. Move non-duplicate source nodes in place (`UPDATE nodes SET sub_id = ?target WHERE id = ?id`)
    ///    so their IDs, `probe_results`, and `multi_groups` references remain intact.
    /// 4. For each deduplicated source node `S_dup -> T_keep`, migrate newer `probe_results` rows
    ///    (replacing only when `T_keep` has no record for that probe or `S_dup.tested_at` is newer),
    ///    delete `S_dup`, and remap every `multi_groups` entry (`member_node_ids` deduplicated,
    ///    `active_node_id`, and `dynamic_filter.sub_ids` rewriting `source_sub_id -> target_sub_id`).
    /// 5. Optionally rename `target_sub_id` and/or convert its `kind` to `migrated`.
    /// 6. Finally `DELETE FROM subscriptions WHERE id = ?source_sub_id`.
    pub fn merge_subscriptions(
        &self,
        source_sub_id: &str,
        target_sub_id: &str,
        new_target_name: Option<&str>,
        deduplicate: bool,
        convert_target_to_migrated: bool,
    ) -> CatResult<MergeSubscriptionsResult> {
        self.merge_subscriptions_with_policy(
            source_sub_id,
            target_sub_id,
            new_target_name,
            deduplicate,
            convert_target_to_migrated,
            MergeTrafficPolicy::KeepTarget,
        )
    }

    pub fn merge_subscriptions_with_policy(
        &self,
        source_sub_id: &str,
        target_sub_id: &str,
        new_target_name: Option<&str>,
        deduplicate: bool,
        convert_target_to_migrated: bool,
        traffic_policy: MergeTrafficPolicy,
    ) -> CatResult<MergeSubscriptionsResult> {
        let src_id = source_sub_id.trim();
        let tgt_id = target_sub_id.trim();
        if src_id.is_empty() || tgt_id.is_empty() {
            return Err(CatError::Validation("源订阅和目标订阅 ID 均不能为空".into()));
        }
        if src_id == tgt_id {
            return Err(CatError::Validation("不能将订阅合并到自身".into()));
        }
        let validated_name = match new_target_name {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(CatError::Validation("合并后的目标订阅名称不能为空".into()));
                }
                Some(trimmed.to_string())
            }
            None => None,
        };

        let tx = self.conn.unchecked_transaction()?;

        // Step 1: Verify both subscriptions exist and snapshot their traffic/expiry/lock metadata
        // before deleting the source subscription.
        #[allow(clippy::type_complexity)]
        let load_meta = |id: &str| -> CatResult<
            Option<(u64, u64, Option<String>, Option<String>, Option<String>, bool)>,
        > {
            tx.query_row(
                "SELECT traffic_used, traffic_total, expires_at, traffic_updated_at, traffic_error, nodes_locked
                 FROM subscriptions WHERE id = ?1",
                params![id],
                |r| {
                    let used: i64 = r.get(0)?;
                    let total: i64 = r.get(1)?;
                    let exp: Option<String> = r.get(2)?;
                    let updated_at: Option<String> = r.get(3)?;
                    let err: Option<String> = r.get(4)?;
                    let locked: i64 = r.get(5)?;
                    Ok((
                        used.max(0) as u64,
                        total.max(0) as u64,
                        exp,
                        updated_at,
                        err,
                        locked != 0,
                    ))
                },
            )
            .optional()
            .map_err(Into::into)
        };
        let (src_used, src_total, src_expires, src_traffic_updated_at, src_traffic_error, src_locked) =
            load_meta(src_id)?
                .ok_or_else(|| CatError::NotFound(format!("未找到源订阅：{src_id}")))?;
        let (tgt_used, tgt_total, tgt_expires, tgt_traffic_updated_at, _tgt_traffic_error, tgt_locked) =
            load_meta(tgt_id)?
                .ok_or_else(|| CatError::NotFound(format!("未找到目标订阅：{tgt_id}")))?;
        if src_locked {
            return Err(CatError::Validation(
                "源订阅已锁定节点，无法合并或移除，请先在编辑订阅中取消锁定后再合并".into(),
            ));
        }
        if tgt_locked {
            return Err(CatError::Validation(
                "目标订阅已锁定节点，无法合并写入节点，请先在编辑订阅中取消锁定后再合并".into(),
            ));
        }

        // Step 2: Load nodes and compute physical fingerprints for deduplication.
        let target_nodes = load_nodes_for_subscription_in_tx(&tx, tgt_id)?;
        let source_nodes = load_nodes_for_subscription_in_tx(&tx, src_id)?;

        let mut kept_has_chain: HashMap<String, bool> =
            HashMap::with_capacity(target_nodes.len() + source_nodes.len());
        let mut target_fp_to_id: HashMap<String, String> =
            HashMap::with_capacity(target_nodes.len());
        for node in &target_nodes {
            kept_has_chain.insert(node.id.clone(), node.chain_dialer.is_some());
            let fp = node_dedup_fingerprint(node);
            target_fp_to_id.entry(fp).or_insert_with(|| node.id.clone());
        }
        let mut source_chain_by_id: HashMap<String, ChainDialerTarget> = HashMap::new();
        for node in &source_nodes {
            kept_has_chain.insert(node.id.clone(), node.chain_dialer.is_some());
            if let Some(ref chain) = node.chain_dialer {
                source_chain_by_id.insert(node.id.clone(), chain.clone());
            }
        }

        let mut nodes_to_move: Vec<String> = Vec::new();
        let mut dup_pairs: Vec<(String, String)> = Vec::new();
        let mut id_remap: HashMap<String, String> = HashMap::new();

        for s_node in &source_nodes {
            if deduplicate {
                let fp = node_dedup_fingerprint(s_node);
                if let Some(t_keep_id) = target_fp_to_id.get(&fp) {
                    dup_pairs.push((s_node.id.clone(), t_keep_id.clone()));
                    id_remap.insert(s_node.id.clone(), t_keep_id.clone());
                } else {
                    target_fp_to_id.insert(fp, s_node.id.clone());
                    nodes_to_move.push(s_node.id.clone());
                }
            } else {
                nodes_to_move.push(s_node.id.clone());
            }
        }

        // Step 3: Move non-duplicate source nodes in place (preserving ID and probe_results).
        for move_id in &nodes_to_move {
            tx.execute(
                "
                UPDATE nodes
                SET sub_id = ?1,
                    updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE id = ?2
                ",
                params![tgt_id, move_id],
            )?;
        }

        // Step 4: Inherit chain_dialer onto kept target if missing, migrate newer probe_results
        // from S_dup -> T_keep, remove S_dup, reconcile chain_dialer_target references, and remap
        // all multi_groups (member_node_ids, active_node_id, dynamic_filter.sub_ids).
        for (s_dup_id, t_keep_id) in &dup_pairs {
            if !kept_has_chain.get(t_keep_id).copied().unwrap_or(false) {
                if let Some(dup_chain) = source_chain_by_id.get(s_dup_id) {
                    let would_self_loop = matches!(
                        dup_chain,
                        ChainDialerTarget::Node { node_id }
                            if node_id == t_keep_id || node_id == s_dup_id
                    );
                    if !would_self_loop && dup_chain.is_valid() {
                        let updated = tx.execute(
                            "
                            UPDATE nodes
                            SET chain_dialer_target = ?2,
                                updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                            WHERE id = ?1 AND chain_dialer_target IS NULL
                            ",
                            params![t_keep_id, dup_chain.to_db_str()],
                        )?;
                        if updated > 0 {
                            let _ = strip_raw_dialer_proxy_in_tx(&tx, std::slice::from_ref(t_keep_id))?;
                        }
                        kept_has_chain.insert(t_keep_id.clone(), true);
                    }
                }
            }
            migrate_newer_probe_results_in_tx(&tx, s_dup_id, t_keep_id)?;
            tx.execute("DELETE FROM nodes WHERE id = ?1", params![s_dup_id])?;
        }
        let empty_removed: HashSet<String> = HashSet::new();
        if !id_remap.is_empty() {
            reconcile_chain_dialer_on_node_changes_in_tx(&tx, &id_remap, &empty_removed)?;
        }
        remap_multi_groups_in_tx(
            &tx,
            &id_remap,
            &empty_removed,
            Some((src_id, tgt_id)),
            None,
            None,
        )?;
        let _ = backfill_legacy_chain_dialers_in_tx(&tx, None)?;

        // Step 5: Optional target rename and/or kind conversion to `migrated`.
        if let Some(ref new_name) = validated_name {
            tx.execute(
                "
                UPDATE subscriptions
                SET name = ?2,
                    updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE id = ?1
                ",
                params![tgt_id, new_name],
            )?;
        }
        if convert_target_to_migrated {
            tx.execute(
                "
                UPDATE subscriptions
                SET kind = ?2,
                    updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE id = ?1
                ",
                params![tgt_id, SubscriptionKind::Migrated.as_str()],
            )?;
        }

        // Step 5b: Reconcile traffic statistics and expiry date according to user-selected policy.
        match traffic_policy {
            MergeTrafficPolicy::KeepTarget => {}
            MergeTrafficPolicy::KeepSource => {
                tx.execute(
                    "
                    UPDATE subscriptions
                    SET traffic_used = ?2,
                        traffic_total = ?3,
                        expires_at = ?4,
                        traffic_updated_at = ?5,
                        traffic_error = ?6,
                        updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                    WHERE id = ?1
                    ",
                    params![
                        tgt_id,
                        src_used as i64,
                        src_total as i64,
                        src_expires,
                        src_traffic_updated_at,
                        src_traffic_error,
                    ],
                )?;
            }
            MergeTrafficPolicy::SumTraffic => {
                let merged_used = tgt_used.saturating_add(src_used);
                let merged_total = tgt_total.saturating_add(src_total);
                let merged_expires = pick_earlier_expiry(tgt_expires.as_deref(), src_expires.as_deref());
                let merged_updated_at = match (tgt_traffic_updated_at.as_deref(), src_traffic_updated_at.as_deref()) {
                    (Some(a), Some(b)) => Some(if a >= b { a } else { b }),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                };
                tx.execute(
                    "
                    UPDATE subscriptions
                    SET traffic_used = ?2,
                        traffic_total = ?3,
                        expires_at = ?4,
                        traffic_updated_at = ?5,
                        traffic_error = NULL,
                        updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                    WHERE id = ?1
                    ",
                    params![
                        tgt_id,
                        merged_used as i64,
                        merged_total as i64,
                        merged_expires,
                        merged_updated_at,
                    ],
                )?;
            }
            MergeTrafficPolicy::Clear => {
                tx.execute(
                    "
                    UPDATE subscriptions
                    SET traffic_used = 0,
                        traffic_total = 0,
                        expires_at = NULL,
                        traffic_updated_at = NULL,
                        traffic_error = NULL,
                        updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                    WHERE id = ?1
                    ",
                    params![tgt_id],
                )?;
            }
        }

        // Step 6: Delete now-empty source subscription (zero unintended cascade deletes).
        tx.execute("DELETE FROM subscriptions WHERE id = ?1", params![src_id])?;

        let total_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM nodes WHERE sub_id = ?1",
            params![tgt_id],
            |r| r.get(0),
        )?;

        tx.commit()?;

        Ok(MergeSubscriptionsResult {
            target_sub_id: tgt_id.to_string(),
            source_sub_id: src_id.to_string(),
            moved_count: nodes_to_move.len(),
            deduplicated_count: dup_pairs.len(),
            total_count: total_count.max(0) as usize,
            id_remap,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_subscription_refresh_status(
        &self,
        id: &str,
        last_ok_at: Option<&str>,
        etag: Option<&str>,
        last_error: Option<&str>,
        traffic_used_bytes: Option<u64>,
        traffic_total_bytes: Option<u64>,
        expires_at: Option<&str>,
    ) -> CatResult<bool> {
        let changed = self.conn.execute(
            "
            UPDATE subscriptions
            SET last_ok_at = COALESCE(?2, last_ok_at),
                etag = COALESCE(?3, etag),
                last_error = ?4,
                traffic_used = COALESCE(?5, traffic_used),
                traffic_total = COALESCE(?6, traffic_total),
                expires_at = COALESCE(?7, expires_at),
                updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
            WHERE id = ?1
            ",
            params![
                id,
                last_ok_at,
                etag,
                last_error,
                traffic_used_bytes.map(|v| v as i64),
                traffic_total_bytes.map(|v| v as i64),
                expires_at,
            ],
        )?;
        Ok(changed > 0)
    }

    /// Extended refresh-status update supporting explicit `expires_at` clearing (`Some(None)`),
    /// conditional `traffic_updated_at` recording, and clearing `traffic_error` when fresh
    /// `Subscription-Userinfo` headers were obtained during a full node refresh.
    #[allow(clippy::too_many_arguments)]
    pub fn update_subscription_refresh_status_with_traffic(
        &self,
        id: &str,
        last_ok_at: Option<&str>,
        etag: Option<&str>,
        last_error: Option<&str>,
        traffic_used_bytes: Option<u64>,
        traffic_total_bytes: Option<u64>,
        expires_at: Option<Option<&str>>,
        traffic_updated_at: Option<&str>,
        clear_traffic_error: bool,
    ) -> CatResult<bool> {
        let (update_expires, expires_val) = match expires_at {
            Some(v) => (1i64, v),
            None => (0i64, None),
        };
        let changed = self.conn.execute(
            "
            UPDATE subscriptions
            SET last_ok_at = COALESCE(?2, last_ok_at),
                etag = COALESCE(?3, etag),
                last_error = ?4,
                traffic_used = COALESCE(?5, traffic_used),
                traffic_total = COALESCE(?6, traffic_total),
                expires_at = CASE WHEN ?7 = 1 THEN ?8 ELSE expires_at END,
                traffic_updated_at = COALESCE(?9, traffic_updated_at),
                traffic_error = CASE WHEN ?10 = 1 THEN NULL ELSE traffic_error END,
                updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
            WHERE id = ?1
            ",
            params![
                id,
                last_ok_at,
                etag,
                last_error,
                traffic_used_bytes.map(|v| v as i64),
                traffic_total_bytes.map(|v| v as i64),
                update_expires,
                expires_val,
                traffic_updated_at,
                bool_to_int(clear_traffic_error),
            ],
        )?;
        Ok(changed > 0)
    }

    /// Update ONLY traffic statistics and traffic sync status for a subscription without touching
    /// any proxy nodes, `last_ok_at`, `last_error`, or `etag`.
    ///
    /// When `expected_url` is `Some(url)`, guards the update with `AND url_or_cmd = ?` so an
    /// in-flight probe from an old URL cannot overwrite metadata after the user replaced the URL.
    /// `expires_at = None` preserves the current expiry, `Some(None)` clears it to `NULL`, and
    /// `Some(Some(val))` replaces it with `val`.
    #[allow(clippy::too_many_arguments)]
    pub fn update_subscription_traffic_only(
        &self,
        id: &str,
        expected_url: Option<&str>,
        traffic_used_bytes: Option<u64>,
        traffic_total_bytes: Option<u64>,
        expires_at: Option<Option<&str>>,
        traffic_updated_at: Option<&str>,
        traffic_error: Option<&str>,
    ) -> CatResult<bool> {
        let (update_expires, expires_val) = match expires_at {
            Some(v) => (1i64, v),
            None => (0i64, None),
        };
        let changed = match expected_url {
            Some(url) => self.conn.execute(
                "
                UPDATE subscriptions
                SET traffic_used = COALESCE(?3, traffic_used),
                    traffic_total = COALESCE(?4, traffic_total),
                    expires_at = CASE WHEN ?5 = 1 THEN ?6 ELSE expires_at END,
                    traffic_updated_at = COALESCE(?7, traffic_updated_at),
                    traffic_error = ?8,
                    updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE id = ?1 AND url_or_cmd = ?2
                ",
                params![
                    id,
                    url,
                    traffic_used_bytes.map(|v| v as i64),
                    traffic_total_bytes.map(|v| v as i64),
                    update_expires,
                    expires_val,
                    traffic_updated_at,
                    traffic_error,
                ],
            )?,
            None => self.conn.execute(
                "
                UPDATE subscriptions
                SET traffic_used = COALESCE(?2, traffic_used),
                    traffic_total = COALESCE(?3, traffic_total),
                    expires_at = CASE WHEN ?4 = 1 THEN ?5 ELSE expires_at END,
                    traffic_updated_at = COALESCE(?6, traffic_updated_at),
                    traffic_error = ?7,
                    updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE id = ?1
                ",
                params![
                    id,
                    traffic_used_bytes.map(|v| v as i64),
                    traffic_total_bytes.map(|v| v as i64),
                    update_expires,
                    expires_val,
                    traffic_updated_at,
                    traffic_error,
                ],
            )?,
        };
        Ok(changed > 0)
    }

    /// Update editable settings of an existing subscription (`name`, `url_or_cmd`, `nodes_locked`)
    /// in place without touching its nodes, probe results, or multi-group memberships.
    ///
    /// When `url_or_cmd` changes—or when a `migrated` / `file` subscription is updated with
    /// a valid `http://` or `https://` URL and upgraded to `kind = url`—automatically clears
    /// stale `etag`, `last_error`, and `traffic_error`, returning `(updated_record, url_changed)`.
    /// `process_adapter` subscriptions are intentionally never promoted to `url`.
    pub fn update_subscription_settings(
        &self,
        sub_id: &str,
        name: Option<&str>,
        url_or_cmd: Option<&str>,
        nodes_locked: Option<bool>,
    ) -> CatResult<(SubscriptionRecord, bool)> {
        let id = sub_id.trim();
        if id.is_empty() {
            return Err(CatError::Validation("订阅 ID 不能为空".into()));
        }
        let existing = self
            .get_subscription(id)?
            .ok_or_else(|| CatError::NotFound(format!("未找到订阅：{id}")))?;

        if id == LOCAL_CHAIN_CLONES_SUB_ID {
            if nodes_locked == Some(false) {
                return Err(CatError::Validation(
                    "「链式节点副本」为本地托管订阅，不允许取消节点锁定".into(),
                ));
            }
            if let Some(raw) = url_or_cmd
                && raw.trim() != LOCAL_CHAIN_CLONES_SUB_URL
            {
                return Err(CatError::Validation(
                    "「链式节点副本」为本地托管订阅，不允许修改来源地址".into(),
                ));
            }
        }

        let next_name = match name {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(CatError::Validation("订阅名称不能为空".into()));
                }
                trimmed.to_string()
            }
            None => existing.name.clone(),
        };

        let next_url = match url_or_cmd {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(CatError::Validation("订阅链接或来源路径不能为空".into()));
                }
                trimmed.to_string()
            }
            None => existing.url_or_cmd.clone(),
        };

        let url_changed = next_url != existing.url_or_cmd;
        let next_locked = nodes_locked.unwrap_or(existing.nodes_locked);
        let should_upgrade_to_url = id != LOCAL_CHAIN_CLONES_SUB_ID
            && matches!(existing.kind, SubscriptionKind::Migrated | SubscriptionKind::File)
            && url_or_cmd.is_some()
            && is_valid_http_subscription_url(&next_url);
        let next_kind = if should_upgrade_to_url {
            SubscriptionKind::Url
        } else {
            existing.kind.clone()
        };
        let kind_upgraded = next_kind != existing.kind;

        if url_changed || kind_upgraded {
            self.conn.execute(
                "
                UPDATE subscriptions
                SET name = ?2,
                    kind = ?3,
                    url_or_cmd = ?4,
                    nodes_locked = ?5,
                    etag = NULL,
                    last_error = NULL,
                    traffic_updated_at = NULL,
                    traffic_error = NULL,
                    updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE id = ?1
                ",
                params![
                    id,
                    next_name,
                    next_kind.as_str(),
                    next_url,
                    bool_to_int(next_locked)
                ],
            )?;
        } else {
            self.conn.execute(
                "
                UPDATE subscriptions
                SET name = ?2,
                    nodes_locked = ?3,
                    updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE id = ?1
                ",
                params![id, next_name, bool_to_int(next_locked)],
            )?;
        }

        let updated = self
            .get_subscription(id)?
            .ok_or_else(|| CatError::NotFound(format!("未找到订阅：{id}")))?;
        Ok((updated, url_changed))
    }

    /// Auto-heal legacy `migrated` subscriptions whose `url_or_cmd` was already populated with
    /// a valid `http(s)://` URL by an earlier version before `kind` auto-promotion existed.
    pub fn promote_migrated_subscription_to_url_if_http(
        &self,
        sub_id: &str,
    ) -> CatResult<Option<SubscriptionRecord>> {
        let id = sub_id.trim();
        if id.is_empty() || id == LOCAL_CHAIN_CLONES_SUB_ID {
            return Ok(None);
        }
        let Some(existing) = self.get_subscription(id)? else {
            return Ok(None);
        };
        if existing.kind != SubscriptionKind::Migrated
            || !is_valid_http_subscription_url(&existing.url_or_cmd)
        {
            return Ok(None);
        }
        let trimmed_url = existing.url_or_cmd.trim().to_string();
        self.conn.execute(
            "
            UPDATE subscriptions
            SET kind = ?2,
                url_or_cmd = ?3,
                etag = NULL,
                last_error = NULL,
                traffic_updated_at = NULL,
                traffic_error = NULL,
                updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
            WHERE id = ?1
            ",
            params![id, SubscriptionKind::Url.as_str(), trimmed_url],
        )?;
        self.get_subscription(id)
    }
}
