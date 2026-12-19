use super::helpers::{
    allocate_unique_node_id, backfill_legacy_chain_dialers_in_tx,
    backfill_legacy_chain_dialers_with_readonly_in_tx, bool_to_int,
    clear_dangling_chain_dialers_detailed_with_readonly_in_tx, load_all_node_ids_in_tx,
    load_cleared_chain_dialer_ids_for_sub_in_tx, load_foreign_node_ids_in_tx,
    load_node_ids_for_subscription_in_tx, load_nodes_for_subscription_in_tx,
    mark_chain_dialer_cleared_in_tx, migrate_newer_probe_results_in_tx, normalize_server_host_key,
    pick_earlier_expiry, reconcile_chain_dialer_on_node_changes_detailed_in_tx,
    reconcile_chain_dialer_on_node_changes_detailed_with_readonly_in_tx,
    reconcile_chain_dialer_on_node_changes_in_tx, remap_multi_groups_in_tx, row_to_subscription,
    strip_raw_dialer_proxy_in_tx, upsert_node_with_conn, validate_remapped_chain_nodes_in_tx,
};
use super::{
    LegacyChainBackfillReport, MergeSubscriptionsResult, MergeTrafficPolicy, Storage,
    SubscriptionNodesUpdateResult, SubscriptionUpdateMode,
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

fn push_unique_warnings(
    dst: &mut Vec<String>,
    seen: &mut HashSet<String>,
    items: Vec<String>,
) {
    for w in items {
        if seen.insert(w.clone()) {
            dst.push(w);
        }
    }
}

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
        self.with_savepoint("delete_subscription", |tx| {
            let sub_node_ids = load_node_ids_for_subscription_in_tx(tx, id)?;
            let changed = tx.execute("DELETE FROM subscriptions WHERE id = ?1", params![id])?;
            if changed > 0 {
                let empty_remap = HashMap::new();
                if !sub_node_ids.is_empty() {
                    reconcile_chain_dialer_on_node_changes_in_tx(tx, &empty_remap, &sub_node_ids)?;
                }
                let live_node_ids = load_all_node_ids_in_tx(tx)?;
                remap_multi_groups_in_tx(
                    tx,
                    &empty_remap,
                    &sub_node_ids,
                    None,
                    Some(id),
                    Some(&live_node_ids),
                )?;
            }
            Ok(changed > 0)
        })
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
        self.update_subscription_nodes_with_mode_preserving(
            target_sub_id,
            incoming_nodes,
            mode,
            &HashSet::new(),
        )
    }

    /// Variant of [`Self::update_subscription_nodes_with_mode`] that preserves a caller-specified
    /// set of existing node IDs in `sub_id` (e.g. local variants already claimed by another
    /// partition of the same atomic import) so neither `ReplaceLatest` deletion/group-remapping
    /// nor `MergeDedup` in-place updates disturb those rows.
    pub fn update_subscription_nodes_with_mode_preserving(
        &self,
        sub_id: &str,
        incoming: &[ProxyNode],
        mode: SubscriptionUpdateMode,
        preserved_existing_ids: &HashSet<String>,
    ) -> CatResult<SubscriptionNodesUpdateResult> {
        self.update_subscription_nodes_with_mode_preserving_and_readonly(
            sub_id,
            incoming,
            mode,
            preserved_existing_ids,
            &HashSet::new(),
        )
    }

    /// Variant of [`Self::update_subscription_nodes_with_mode_preserving`] that additionally
    /// protects `protected_readonly_ids` with hard read-only guarantees across node preservation
    /// (`preserved_existing_ids ∪ protected_readonly_ids`) and every post-write maintenance pass
    /// (`reconcile`, `clear_dangling`, `backfill`, and `strip_raw_dialer_proxy`): zero `UPDATE`,
    /// zero `chain_dialer_target` rewrite, zero `raw_json` strip, and zero `updated_at` bump.
    pub fn update_subscription_nodes_with_mode_preserving_and_readonly(
        &self,
        sub_id: &str,
        incoming: &[ProxyNode],
        mode: SubscriptionUpdateMode,
        preserved_existing_ids: &HashSet<String>,
        protected_readonly_ids: &HashSet<String>,
    ) -> CatResult<SubscriptionNodesUpdateResult> {
        let sub_id = sub_id.trim();
        let incoming_nodes = incoming;
        if sub_id.is_empty() {
            return Err(CatError::Validation("目标订阅 ID 不能为空".into()));
        }
        if incoming_nodes.is_empty() {
            return Err(CatError::Validation(
                "新节点列表为空，已取消更新以保留原有节点数据".into(),
            ));
        }

        let preserved_ids: HashSet<&str> = preserved_existing_ids
            .iter()
            .chain(protected_readonly_ids.iter())
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let readonly_opt = (!protected_readonly_ids.is_empty()).then_some(protected_readonly_ids);

        self.with_savepoint("update_sub_nodes", |tx| {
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

            let existing_nodes = load_nodes_for_subscription_in_tx(tx, sub_id)?;
            let cleared_old_ids = load_cleared_chain_dialer_ids_for_sub_in_tx(tx, sub_id)?;
            let foreign_ids = load_foreign_node_ids_in_tx(tx, sub_id)?;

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
                            && !preserved_ids.contains(cid)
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
                                .find(|oid| {
                                    !claimed_old_ids.contains(oid.as_str())
                                        && !preserved_ids.contains(oid.as_str())
                                })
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

                    let preserved_existing_count = existing_nodes
                        .iter()
                        .filter(|old| {
                            preserved_ids.contains(old.id.as_str())
                                && !claimed_old_ids.contains(&old.id)
                        })
                        .count();
                    let kept_count = claimed_old_ids.len() + preserved_existing_count;

                    // Handle vanished existing nodes: migrate newer probe_results if another surviving
                    // node holds the same physical fingerprint, record id_remap, and delete vanished rows.
                    // Preserved existing IDs remain untouched in place and are excluded from deletion/remapping.
                    let mut id_remap: HashMap<String, String> = HashMap::new();
                    let mut removed_unmapped_ids: HashSet<String> = HashSet::new();
                    let mut inherited_chain_by_kept_id: HashMap<String, ChainDialerTarget> =
                        HashMap::new();
                    let mut replaced_count = 0usize;

                    for old in &existing_nodes {
                        if claimed_old_ids.contains(&old.id)
                            || preserved_ids.contains(old.id.as_str())
                        {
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
                                migrate_newer_probe_results_in_tx(tx, &old.id, kept_id)?;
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
                        if !preserved_ids.contains(old.id.as_str())
                            && cleared_old_ids.contains(&old.id)
                        {
                            cleared_old_fps.insert(node_dedup_fingerprint(old));
                        }
                    }
                    let mut written_node_ids_by_incoming_id: HashMap<String, String> = HashMap::new();
                    let mut written_local_id_set: HashSet<String> = HashSet::new();
                    let mut written_local_ids: Vec<String> = Vec::new();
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
                        upsert_node_with_conn(tx, &node)?;
                        if written_local_id_set.insert(node.id.clone()) {
                            written_local_ids.push(node.id.clone());
                        }
                        let incoming_id = incoming.id.trim();
                        if !incoming_id.is_empty() {
                            written_node_ids_by_incoming_id
                                .insert(incoming_id.to_string(), assigned_id.clone());
                        }
                        if preserve_explicit_clear {
                            mark_chain_dialer_cleared_in_tx(tx, &node.id)?;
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

                    let mut backfill_warnings: Vec<String> = Vec::new();
                    let mut seen_warnings: HashSet<String> = HashSet::new();
                    let mut touched_chain_node_ids: HashSet<String> =
                        inherited_chain_by_kept_id.keys().cloned().collect();
                    if !id_remap.is_empty() || !removed_unmapped_ids.is_empty() {
                        let reconcile =
                            reconcile_chain_dialer_on_node_changes_detailed_with_readonly_in_tx(
                                tx,
                                &id_remap,
                                &removed_unmapped_ids,
                                false,
                                readonly_opt,
                            )?;
                        touched_chain_node_ids.extend(reconcile.rewritten_node_ids);
                        push_unique_warnings(
                            &mut backfill_warnings,
                            &mut seen_warnings,
                            reconcile.warnings,
                        );
                        remap_multi_groups_in_tx(
                            tx,
                            &id_remap,
                            &removed_unmapped_ids,
                            None,
                            None,
                            None,
                        )?;
                    }
                    if !touched_chain_node_ids.is_empty() {
                        validate_remapped_chain_nodes_in_tx(tx, &touched_chain_node_ids)?;
                    }
                    let (_, dangling_warnings) =
                        clear_dangling_chain_dialers_detailed_with_readonly_in_tx(
                            tx,
                            true,
                            readonly_opt,
                        )?;
                    push_unique_warnings(
                        &mut backfill_warnings,
                        &mut seen_warnings,
                        dangling_warnings,
                    );
                    let backfill = if written_local_id_set.is_empty() {
                        LegacyChainBackfillReport::default()
                    } else {
                        backfill_legacy_chain_dialers_with_readonly_in_tx(
                            tx,
                            Some(&written_local_id_set),
                            readonly_opt,
                        )?
                    };
                    push_unique_warnings(
                        &mut backfill_warnings,
                        &mut seen_warnings,
                        backfill.warnings,
                    );

                    let total_count = kept_count + added_count;
                    SubscriptionNodesUpdateResult {
                        sub_id: sub_id.to_string(),
                        kept_count,
                        added_count,
                        replaced_count,
                        total_count,
                        id_remap,
                        written_node_ids_by_incoming_id,
                        written_local_ids,
                        backfill_warnings,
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
                    let mut written_node_ids_by_incoming_id: HashMap<String, String> = HashMap::new();
                    let mut written_local_id_set: HashSet<String> = HashSet::new();
                    let mut written_local_ids: Vec<String> = Vec::new();
                    let mut added_count = 0usize;

                    // Pass 1: exact existing ID updates in place (preserve original ID & probe history).
                    for (idx, incoming) in incoming_nodes.iter().enumerate() {
                        let cid = incoming.id.trim();
                        if !cid.is_empty()
                            && !preserved_ids.contains(cid)
                            && existing_by_id.contains_key(cid)
                        {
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
                            upsert_node_with_conn(tx, &node)?;
                            if written_local_id_set.insert(node.id.clone()) {
                                written_local_ids.push(node.id.clone());
                            }
                            written_node_ids_by_incoming_id.insert(cid.to_string(), cid.to_string());
                            if preserve_explicit_clear {
                                mark_chain_dialer_cleared_in_tx(tx, &node.id)?;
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
                                .filter(|oid| !preserved_ids.contains(oid.as_str()))
                                .find(|oid| !updated_old_ids.contains(oid.as_str()))
                                .or_else(|| {
                                    old_candidates
                                        .iter()
                                        .find(|oid| !preserved_ids.contains(oid.as_str()))
                                })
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
                                upsert_node_with_conn(tx, &node)?;
                                if written_local_id_set.insert(node.id.clone()) {
                                    written_local_ids.push(node.id.clone());
                                }
                                let raw_id = incoming.id.trim();
                                if !raw_id.is_empty() {
                                    written_node_ids_by_incoming_id
                                        .insert(raw_id.to_string(), old_id.clone());
                                }
                                if preserve_explicit_clear {
                                    mark_chain_dialer_cleared_in_tx(tx, &node.id)?;
                                }
                                if !existing_direct_hosts.is_empty() && !node.is_udp_only_transport()
                                {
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
                        upsert_node_with_conn(tx, &node)?;
                        if written_local_id_set.insert(node.id.clone()) {
                            written_local_ids.push(node.id.clone());
                        }
                        if !raw_id.is_empty() {
                            written_node_ids_by_incoming_id
                                .insert(raw_id.to_string(), node.id.clone());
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
                        added_count += 1;
                    }

                    let backfill = if written_local_id_set.is_empty() {
                        LegacyChainBackfillReport::default()
                    } else {
                        backfill_legacy_chain_dialers_with_readonly_in_tx(
                            tx,
                            Some(&written_local_id_set),
                            readonly_opt,
                        )?
                    };

                    let mut backfill_warnings: Vec<String> = Vec::new();
                    let mut seen_warnings: HashSet<String> = HashSet::new();
                    push_unique_warnings(
                        &mut backfill_warnings,
                        &mut seen_warnings,
                        backfill.warnings,
                    );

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
                        written_node_ids_by_incoming_id,
                        written_local_ids,
                        backfill_warnings,
                    }
                }
            };

            tx.execute(
                "UPDATE subscriptions SET updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id = ?1",
                params![sub_id],
            )?;
            Ok(result)
        })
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

        self.with_savepoint("merge_subscriptions", |tx| {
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
            let target_nodes = load_nodes_for_subscription_in_tx(tx, tgt_id)?;
            let source_nodes = load_nodes_for_subscription_in_tx(tx, src_id)?;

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
            let mut updated_kept_ids: HashSet<String> = HashSet::new();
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
                                updated_kept_ids.insert(t_keep_id.clone());
                                let _ = strip_raw_dialer_proxy_in_tx(tx, std::slice::from_ref(t_keep_id))?;
                            }
                            kept_has_chain.insert(t_keep_id.clone(), true);
                        }
                    }
                }
                migrate_newer_probe_results_in_tx(tx, s_dup_id, t_keep_id)?;
                tx.execute("DELETE FROM nodes WHERE id = ?1", params![s_dup_id])?;
            }
            let empty_removed: HashSet<String> = HashSet::new();
            let mut touched_chain_node_ids: HashSet<String> = updated_kept_ids.clone();
            if !id_remap.is_empty() {
                let reconcile = reconcile_chain_dialer_on_node_changes_detailed_in_tx(
                    tx,
                    &id_remap,
                    &empty_removed,
                    false,
                )?;
                touched_chain_node_ids.extend(reconcile.rewritten_node_ids);
            }
            remap_multi_groups_in_tx(
                tx,
                &id_remap,
                &empty_removed,
                Some((src_id, tgt_id)),
                None,
                None,
            )?;
            if !touched_chain_node_ids.is_empty() {
                validate_remapped_chain_nodes_in_tx(tx, &touched_chain_node_ids)?;
            }
            let mut written_ids: HashSet<String> =
                HashSet::with_capacity(nodes_to_move.len() + updated_kept_ids.len());
            for move_id in &nodes_to_move {
                written_ids.insert(move_id.clone());
            }
            written_ids.extend(updated_kept_ids);
            if !written_ids.is_empty() {
                let _ = backfill_legacy_chain_dialers_in_tx(tx, Some(&written_ids))?;
            }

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

            Ok(MergeSubscriptionsResult {
                target_sub_id: tgt_id.to_string(),
                source_sub_id: src_id.to_string(),
                moved_count: nodes_to_move.len(),
                deduplicated_count: dup_pairs.len(),
                total_count: total_count.max(0) as usize,
                id_remap,
            })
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

#[cfg(test)]
mod r7_tests {
    use super::*;
    use crate::models::{MultiGroup, MultiGroupMode, validate_group_chain_safety};
    use serde_json::json;

    fn make_test_sub(id: &str, name: &str, nodes_locked: bool) -> SubscriptionRecord {
        SubscriptionRecord {
            id: id.to_string(),
            name: name.to_string(),
            kind: SubscriptionKind::Url,
            url_or_cmd: format!("https://example.invalid/{id}"),
            refresh_interval_sec: 3600,
            enabled: true,
            nodes_locked,
            ..Default::default()
        }
    }

    fn make_test_node(id: &str, sub_id: &str, name: &str, server: &str) -> ProxyNode {
        ProxyNode {
            id: id.to_string(),
            sub_id: sub_id.to_string(),
            name: name.to_string(),
            protocol: "vless".to_string(),
            server: server.to_string(),
            port: 443,
            raw_config: json!({
                "name": name,
                "type": "vless",
                "server": server,
                "port": 443,
                "uuid": format!("00000000-0000-4000-8000-{:012x}", id.len() as u64 + server.len() as u64),
            }),
            region_code: "HK".to_string(),
            multiplier: 1.0,
            is_443_native: true,
            preaccel_eligible: true,
            enabled: true,
            ..Default::default()
        }
    }

    fn read_node_row_snapshot(
        storage: &Storage,
        node_id: &str,
    ) -> (String, Option<String>, String, String) {
        storage
            .connection()
            .query_row(
                "SELECT id, chain_dialer_target, raw_json, updated_at FROM nodes WHERE id = ?1",
                params![node_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .expect("node row must exist")
    }

    #[test]
    fn replace_latest_preserves_locked_ordinary_sub_node_and_maintains_local_chain_clone() {
        let storage = Storage::open_in_memory().expect("open in-memory storage");
        storage
            .upsert_subscription(&make_test_sub("sub-unlocked", "UnlockedSub", false))
            .unwrap();
        storage
            .upsert_subscription(&make_test_sub("sub-locked", "LockedSub", true))
            .unwrap();
        storage.ensure_local_chain_clones_subscription().unwrap();

        let front_drop = make_test_node("front-1", "sub-unlocked", "Front-1", "198.51.100.1");
        let front_keep = make_test_node("front-keep", "sub-unlocked", "Front-Keep", "198.51.100.2");
        storage.upsert_node(&front_drop).unwrap();
        storage.upsert_node(&front_keep).unwrap();

        // Locked ordinary subscription landing node pointing to `front-1` (will be deleted).
        let mut locked_land = make_test_node("locked_land", "sub-locked", "Locked-Land", "203.0.113.10");
        locked_land.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "front-1".to_string(),
        });
        locked_land.raw_config["dialer-proxy"] = json!("Front-1");
        storage.upsert_node(&locked_land).unwrap();

        // Unrelated locked ordinary subscription node pointing to surviving `front-keep`.
        let mut locked_unrelated =
            make_test_node("locked_unrelated", "sub-locked", "Locked-Unrelated", "203.0.113.11");
        locked_unrelated.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "front-keep".to_string(),
        });
        storage.upsert_node(&locked_unrelated).unwrap();

        // Dedicated local chain-clones bucket node pointing to `front-1` (explicit exception: still maintained).
        let mut clone_land = make_test_node(
            "clone_land",
            LOCAL_CHAIN_CLONES_SUB_ID,
            "Clone-Land",
            "203.0.113.12",
        );
        clone_land.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "front-1".to_string(),
        });
        clone_land.raw_config["dialer-proxy"] = json!("Front-1");
        storage.upsert_node(&clone_land).unwrap();

        // Pin historical timestamps so any unexpected SQL `UPDATE` is deterministically caught.
        let pinned_ts = "2026-01-01T00:00:00.000Z";
        storage
            .connection()
            .execute(
                "UPDATE nodes SET updated_at = ?1 WHERE id IN ('locked_land', 'locked_unrelated')",
                params![pinned_ts],
            )
            .unwrap();

        let locked_land_before = read_node_row_snapshot(&storage, "locked_land");
        let locked_unrelated_before = read_node_row_snapshot(&storage, "locked_unrelated");

        // Run ReplaceLatest on `sub-unlocked`, removing `front-1` and keeping only `front-keep`.
        let front_keep_next =
            make_test_node("front-keep", "sub-unlocked", "Front-Keep-v2", "198.51.100.2");
        let res = storage
            .update_subscription_nodes_with_mode(
                "sub-unlocked",
                &[front_keep_next],
                SubscriptionUpdateMode::ReplaceLatest,
            )
            .expect("ReplaceLatest on unlocked subscription");

        // 1. Locked ordinary node MUST remain 100% untouched (id, chain_dialer, raw_json, updated_at).
        let locked_land_after = read_node_row_snapshot(&storage, "locked_land");
        assert_eq!(
            locked_land_after, locked_land_before,
            "locked ordinary subscription row must never be implicitly mutated across tables"
        );
        assert_eq!(
            storage.get_node("locked_land").unwrap().unwrap().chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: "front-1".to_string(),
            })
        );

        // 2. Unrelated locked ordinary row MUST remain untouched and produce no spurious warning.
        let locked_unrelated_after = read_node_row_snapshot(&storage, "locked_unrelated");
        assert_eq!(locked_unrelated_after, locked_unrelated_before);

        // 3. Clear Chinese warning emitted for `locked_land` without leaking `locked_unrelated`.
        assert!(
            res.backfill_warnings
                .iter()
                .any(|w| w.contains("Locked-Land") && w.contains("front-1") && w.contains("锁定")),
            "expected Chinese lock-preservation warning, got: {:?}",
            res.backfill_warnings
        );
        assert!(
            !res.backfill_warnings
                .iter()
                .any(|w| w.contains("Locked-Unrelated")),
            "unrelated locked node must not emit spurious warning: {:?}",
            res.backfill_warnings
        );

        // 4. Dedicated local chain-clones bucket remains an explicit exception and cleans up normally.
        let clone_after = storage.get_node("clone_land").unwrap().unwrap();
        assert_eq!(
            clone_after.chain_dialer, None,
            "LOCAL_CHAIN_CLONES_SUB_ID clone node should still be maintained on upstream removal"
        );
        assert_eq!(clone_after.legacy_raw_dialer_proxy(), None);
    }

    #[test]
    fn scoped_legacy_backfill_strips_cycle_and_self_ref_in_sim_without_cascade_killing_valid_branch() {
        let storage = Storage::open_in_memory().expect("open in-memory storage");
        storage
            .upsert_subscription(&make_test_sub("sub-scoped", "ScopedSub", false))
            .unwrap();

        // Batch contains:
        // - `n1 <-> n2` legacy cycle (`n1` rejected and stripped in `sim_nodes` so `n2 -> n1` and `n3 -> n2` stay valid)
        // - `n3 -> n2` valid branch (must NOT be cascade-killed by stale `sim_nodes` dialer key on `n1`)
        // - `n4_self -> n4_self` SelfReference (must be stripped in both `sim_nodes` and DB)
        // - `n5_after_self -> n4_self` valid node depending on stripped `n4_self`
        let mut n1 = make_test_node("n1", "sub-scoped", "Node1", "198.51.100.11");
        n1.raw_config["dialer-proxy"] = json!("Node2");
        let mut n2 = make_test_node("n2", "sub-scoped", "Node2", "198.51.100.12");
        n2.raw_config["dialer-proxy"] = json!("Node1");
        let mut n3 = make_test_node("n3", "sub-scoped", "Node3", "198.51.100.13");
        n3.raw_config["dialer-proxy"] = json!("Node2");
        let mut n4_self = make_test_node("n4_self", "sub-scoped", "SelfNode", "198.51.100.14");
        n4_self.raw_config["dialer-proxy"] = json!("SelfNode");
        let mut n5_after_self =
            make_test_node("n5_after_self", "sub-scoped", "AfterSelf", "198.51.100.15");
        n5_after_self.raw_config["dialer-proxy"] = json!("SelfNode");

        let res = storage
            .update_subscription_nodes_with_mode(
                "sub-scoped",
                &[n1, n2, n3, n4_self, n5_after_self],
                SubscriptionUpdateMode::ReplaceLatest,
            )
            .expect("scoped ReplaceLatest with legacy dialer-proxy");

        let db_n1 = storage.get_node("n1").unwrap().unwrap();
        let db_n2 = storage.get_node("n2").unwrap().unwrap();
        let db_n3 = storage.get_node("n3").unwrap().unwrap();
        let db_n4 = storage.get_node("n4_self").unwrap().unwrap();
        let db_n5 = storage.get_node("n5_after_self").unwrap().unwrap();

        // Cycle starter `n1` is rejected and its legacy key is stripped.
        assert_eq!(db_n1.chain_dialer, None);
        assert_eq!(db_n1.legacy_raw_dialer_proxy(), None);

        // Once `n1`'s legacy key is stripped in `sim_nodes`, `n2 -> n1` and `n3 -> n2` succeed cleanly!
        assert_eq!(
            db_n2.chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: "n1".to_string(),
            })
        );
        assert_eq!(db_n2.legacy_raw_dialer_proxy(), None);
        assert_eq!(
            db_n3.chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: "n2".to_string(),
            }),
            "valid branch n3 -> n2 must not be cascade-killed after n1 is stripped in sim_nodes"
        );
        assert_eq!(db_n3.legacy_raw_dialer_proxy(), None);

        // SelfReference `n4_self` is symmetrically stripped in both DB and `sim_nodes`.
        assert_eq!(db_n4.chain_dialer, None);
        assert_eq!(db_n4.legacy_raw_dialer_proxy(), None);
        assert_eq!(
            db_n5.chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: "n4_self".to_string(),
            }),
            "valid node referencing stripped SelfReference node must not be cascade-killed"
        );
        assert_eq!(db_n5.legacy_raw_dialer_proxy(), None);

        assert!(
            res.backfill_warnings.iter().any(|w| w.contains("Node1")),
            "expected warning for rejected cyclic Node1: {:?}",
            res.backfill_warnings
        );
        assert!(
            res.backfill_warnings.iter().any(|w| w.contains("SelfNode")),
            "expected warning for stripped SelfReference SelfNode: {:?}",
            res.backfill_warnings
        );

        // Also confirm dynamic-pool active_node_id cycle guard (`landing-1 -> front-pool -fallback-> dyn-pool -> landing-1`).
        let front = make_test_node("front-1", "sub-scoped", "Front", "198.51.100.90");
        let mut landing = make_test_node("landing-1", "sub-scoped", "Landing", "198.51.100.91");
        landing.chain_dialer = Some(ChainDialerTarget::Group {
            group_id: "front-pool".to_string(),
        });
        let front_pool = MultiGroup {
            id: "front-pool".to_string(),
            name: "FrontPool".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["front-1".to_string()],
            active_node_id: Some("front-1".to_string()),
            fallback_pool_id: Some("dyn-pool".to_string()),
            ..Default::default()
        };
        let mut dyn_pool = MultiGroup {
            id: "dyn-pool".to_string(),
            name: "DynPool".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: Vec::new(),
            active_node_id: Some("front-1".to_string()),
            ..Default::default()
        };
        let nodes = vec![front, landing];
        let groups = vec![front_pool, dyn_pool.clone()];
        assert!(validate_group_chain_safety(&nodes, &groups, &dyn_pool).is_ok());
        dyn_pool.active_node_id = Some("landing-1".to_string());
        assert!(
            validate_group_chain_safety(&nodes, &groups, &dyn_pool).is_err(),
            "dynamic pool active_node_id closing fallback cycle must be rejected"
        );
    }

    #[test]
    fn delete_multi_group_and_backfill_preserve_locked_ordinary_subscription_nodes() {
        let storage = Storage::open_in_memory().expect("open in-memory storage");
        storage
            .upsert_subscription(&make_test_sub("sub-unlocked", "UnlockedSub", false))
            .unwrap();
        storage
            .upsert_subscription(&make_test_sub("sub-locked", "LockedSub", true))
            .unwrap();
        storage.ensure_local_chain_clones_subscription().unwrap();

        let front = make_test_node("front-1", "sub-unlocked", "Front-1", "198.51.100.21");
        let mut unlocked_legacy = make_test_node(
            "unlocked-legacy",
            "sub-unlocked",
            "Unlocked-Legacy",
            "198.51.100.22",
        );
        unlocked_legacy.raw_config["dialer-proxy"] = json!("Front-1");

        // Protected readonly row inside unlocked sub referencing a doomed upstream + a deleted group.
        let mut readonly_land = make_test_node(
            "readonly-land",
            "sub-unlocked",
            "Readonly-Land",
            "198.51.100.23",
        );
        readonly_land.chain_dialer = Some(ChainDialerTarget::Group {
            group_id: "g-missing-readonly".to_string(),
        });
        readonly_land.raw_config["dialer-proxy"] = json!("GhostGroup");

        storage.upsert_node(&front).unwrap();
        storage.upsert_node(&unlocked_legacy).unwrap();
        storage.upsert_node(&readonly_land).unwrap();

        let relay_group = MultiGroup {
            id: "g-relay".to_string(),
            name: "RelayPool".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["front-1".to_string()],
            active_node_id: Some("front-1".to_string()),
            ..Default::default()
        };
        storage
            .upsert_multi_group_with_backfill_scope(&relay_group, Some(&HashSet::new()))
            .unwrap();

        // Locked ordinary subscription nodes: one referencing `g-relay`, one carrying legacy dialer-proxy.
        let mut locked_grp_ref = make_test_node(
            "locked-grp-ref",
            "sub-locked",
            "Locked-GrpRef",
            "203.0.113.31",
        );
        locked_grp_ref.chain_dialer = Some(ChainDialerTarget::Group {
            group_id: "g-relay".to_string(),
        });
        locked_grp_ref.raw_config["dialer-proxy"] = json!("RelayPool");

        let mut locked_legacy = make_test_node(
            "locked-legacy",
            "sub-locked",
            "Locked-Legacy",
            "203.0.113.32",
        );
        locked_legacy.raw_config["dialer-proxy"] = json!("Front-1");
        storage.upsert_node(&locked_grp_ref).unwrap();
        storage.upsert_node(&locked_legacy).unwrap();

        // Dedicated local chain-clones bucket nodes: explicit exception, still maintained normally.
        let mut clone_grp_ref = make_test_node(
            "clone-grp-ref",
            LOCAL_CHAIN_CLONES_SUB_ID,
            "Clone-GrpRef",
            "203.0.113.41",
        );
        clone_grp_ref.chain_dialer = Some(ChainDialerTarget::Group {
            group_id: "g-relay".to_string(),
        });
        clone_grp_ref.raw_config["dialer-proxy"] = json!("RelayPool");

        let mut clone_legacy = make_test_node(
            "clone-legacy",
            LOCAL_CHAIN_CLONES_SUB_ID,
            "Clone-Legacy",
            "203.0.113.42",
        );
        clone_legacy.raw_config["dialer-proxy"] = json!("Front-1");
        storage.upsert_node(&clone_grp_ref).unwrap();
        storage.upsert_node(&clone_legacy).unwrap();

        let pinned_ts = "2026-01-01T00:00:00.000Z";
        storage
            .connection()
            .execute(
                "UPDATE nodes SET updated_at = ?1 WHERE id IN ('locked-grp-ref', 'locked-legacy', 'readonly-land')",
                params![pinned_ts],
            )
            .unwrap();
        let locked_grp_before = read_node_row_snapshot(&storage, "locked-grp-ref");
        let locked_legacy_before = read_node_row_snapshot(&storage, "locked-legacy");
        let readonly_before = read_node_row_snapshot(&storage, "readonly-land");

        // 1. `list_chain_referencers_for_group` excludes locked ordinary sub rows and keeps local clones.
        let refs = storage.list_chain_referencers_for_group("g-relay").unwrap();
        assert_eq!(
            refs,
            vec![(
                "clone-grp-ref".to_string(),
                Some(ChainDialerTarget::Group {
                    group_id: "g-relay".to_string(),
                }),
            )]
        );

        // 2. `delete_multi_group` preserves locked ordinary sub node verbatim while cleaning clone bucket.
        assert!(storage.delete_multi_group("g-relay").unwrap());
        assert_eq!(
            read_node_row_snapshot(&storage, "locked-grp-ref"),
            locked_grp_before,
            "delete_multi_group must never mutate locked ordinary subscription rows"
        );
        let clone_grp_after = storage.get_node("clone-grp-ref").unwrap().unwrap();
        assert_eq!(clone_grp_after.chain_dialer, None);
        assert_eq!(clone_grp_after.legacy_raw_dialer_proxy(), None);

        // 3. Both scoped and full-DB `backfill_legacy_chain_dialers` skip locked ordinary sub nodes
        //    while maintaining dedicated local chain clones and unlocked subscriptions normally.
        let scoped = HashSet::from(["locked-legacy".to_string(), "clone-legacy".to_string()]);
        let scoped_rep = storage
            .backfill_legacy_chain_dialers_scoped(Some(&scoped))
            .unwrap();
        assert_eq!(scoped_rep.backfilled_count, 1);
        assert_eq!(
            read_node_row_snapshot(&storage, "locked-legacy"),
            locked_legacy_before,
            "scoped backfill must never mutate locked ordinary subscription rows"
        );
        let clone_legacy_after = storage.get_node("clone-legacy").unwrap().unwrap();
        assert_eq!(
            clone_legacy_after.chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: "front-1".to_string(),
            })
        );
        assert_eq!(clone_legacy_after.legacy_raw_dialer_proxy(), None);

        let full_rep = storage.backfill_legacy_chain_dialers_scoped(None).unwrap();
        assert_eq!(full_rep.backfilled_count, 1);
        assert_eq!(
            read_node_row_snapshot(&storage, "locked-legacy"),
            locked_legacy_before,
            "full-DB backfill must never mutate locked ordinary subscription rows"
        );
        let unlocked_legacy_after = storage.get_node("unlocked-legacy").unwrap().unwrap();
        assert_eq!(
            unlocked_legacy_after.chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: "front-1".to_string(),
            })
        );
        assert_eq!(unlocked_legacy_after.legacy_raw_dialer_proxy(), None);

        // 4. `update_subscription_nodes_with_mode_preserving_and_readonly` protects `readonly-land`
        //    verbatim across reconcile/clear_dangling/backfill and surfaces dangling warnings.
        let front_v2 = make_test_node("front-1", "sub-unlocked", "Front-1-v2", "198.51.100.21");
        let readonly_set = HashSet::from(["readonly-land".to_string()]);
        let upd = storage
            .update_subscription_nodes_with_mode_preserving_and_readonly(
                "sub-unlocked",
                &[front_v2],
                SubscriptionUpdateMode::ReplaceLatest,
                &HashSet::new(),
                &readonly_set,
            )
            .expect("ReplaceLatest with readonly protection");
        assert_eq!(
            read_node_row_snapshot(&storage, "readonly-land"),
            readonly_before,
            "protected_readonly_ids row must remain 100% untouched across maintenance writes"
        );
        assert_eq!(
            read_node_row_snapshot(&storage, "locked-grp-ref"),
            locked_grp_before,
            "locked ordinary row with dangling group must remain 100% untouched"
        );
        assert!(
            upd.backfill_warnings
                .iter()
                .any(|w| w.contains("Readonly-Land") && w.contains("只读保护")),
            "expected readonly dangling warning in backfill_warnings, got: {:?}",
            upd.backfill_warnings
        );
        assert!(
            upd.backfill_warnings
                .iter()
                .any(|w| w.contains("Locked-GrpRef") && w.contains("锁定")),
            "expected locked dangling group warning in backfill_warnings, got: {:?}",
            upd.backfill_warnings
        );
    }

    #[test]
    fn restore_nodes_chain_dialer_snapshots_skips_newly_locked_ordinary_subscription() {
        let storage = Storage::open_in_memory().expect("open in-memory storage");
        storage
            .upsert_subscription(&make_test_sub("sub-will-lock", "WillLockSub", false))
            .unwrap();
        storage
            .upsert_subscription(&make_test_sub("sub-unlocked", "UnlockedSub", false))
            .unwrap();
        storage.ensure_local_chain_clones_subscription().unwrap();

        let front = make_test_node("front-1", "sub-unlocked", "Front-1", "198.51.100.51");
        let mut will_lock =
            make_test_node("n-will-lock", "sub-will-lock", "WillLock-Land", "203.0.113.51");
        will_lock.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "front-1".to_string(),
        });
        will_lock.raw_config["dialer-proxy"] = json!("Front-1");

        let mut unlocked =
            make_test_node("n-unlocked", "sub-unlocked", "Unlocked-Land", "203.0.113.52");
        unlocked.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "front-1".to_string(),
        });
        unlocked.raw_config["dialer-proxy"] = json!("Front-1");

        let mut clone_node = make_test_node(
            "n-clone",
            LOCAL_CHAIN_CLONES_SUB_ID,
            "Clone-Land",
            "203.0.113.53",
        );
        clone_node.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "front-1".to_string(),
        });
        clone_node.raw_config["dialer-proxy"] = json!("Front-1");

        for n in [&front, &will_lock, &unlocked, &clone_node] {
            storage.upsert_node(n).unwrap();
        }

        // Capture rollback snapshots while `sub-will-lock` is still unlocked.
        let snapshots = storage
            .set_nodes_chain_dialer_batch_with_rollback(&[
                ("n-will-lock".to_string(), None),
                ("n-unlocked".to_string(), None),
                ("n-clone".to_string(), None),
            ])
            .expect("forward batch write should capture snapshots");
        assert_eq!(snapshots.len(), 3);
        assert_eq!(storage.get_node("n-will-lock").unwrap().unwrap().chain_dialer, None);
        assert_eq!(storage.get_node("n-unlocked").unwrap().unwrap().chain_dialer, None);
        assert_eq!(storage.get_node("n-clone").unwrap().unwrap().chain_dialer, None);

        // User locks `sub-will-lock` before compensation runs, and we pin its `updated_at`.
        storage
            .update_subscription_settings("sub-will-lock", None, None, Some(true))
            .expect("lock ordinary subscription before rollback");
        let pinned_ts = "2026-01-01T00:00:00.000Z";
        storage
            .connection()
            .execute(
                "UPDATE nodes SET updated_at = ?1 WHERE id = 'n-will-lock'",
                params![pinned_ts],
            )
            .unwrap();
        let locked_before = read_node_row_snapshot(&storage, "n-will-lock");

        // Compensation rollback must skip newly locked ordinary row (0 UPDATE) while restoring
        // unlocked ordinary rows and the managed local chain-clones bucket normally.
        let restored = storage
            .restore_nodes_chain_dialer_snapshots(&snapshots)
            .expect("restore snapshots with live lock re-check");
        assert_eq!(
            restored, 2,
            "only unlocked ordinary row and local chain-clone row should be restored"
        );
        assert_eq!(
            read_node_row_snapshot(&storage, "n-will-lock"),
            locked_before,
            "newly locked ordinary subscription row must remain 100% untouched (binding/raw_json/updated_at)"
        );

        let unlocked_after = storage.get_node("n-unlocked").unwrap().unwrap();
        assert_eq!(
            unlocked_after.chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: "front-1".to_string(),
            })
        );
        assert_eq!(
            unlocked_after
                .raw_config
                .get("dialer-proxy")
                .and_then(|v| v.as_str()),
            Some("Front-1")
        );

        let clone_after = storage.get_node("n-clone").unwrap().unwrap();
        assert_eq!(
            clone_after.chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: "front-1".to_string(),
            })
        );
        assert_eq!(
            clone_after
                .raw_config
                .get("dialer-proxy")
                .and_then(|v| v.as_str()),
            Some("Front-1")
        );
    }

    #[test]
    fn rollback_delete_multi_group_checked_skips_newly_locked_row_and_rejects_cyclic_replay() {
        let storage = Storage::open_in_memory().expect("open in-memory storage");
        storage
            .upsert_subscription(&make_test_sub("sub-lock", "LockSub", false))
            .unwrap();
        storage
            .upsert_subscription(&make_test_sub("sub-open", "OpenSub", false))
            .unwrap();

        let front = make_test_node("n-front", "sub-open", "Front-1", "198.51.100.81");
        let mut land_locked =
            make_test_node("n-land-lock", "sub-lock", "Land-Lock", "203.0.113.81");
        land_locked.chain_dialer = Some(ChainDialerTarget::Group {
            group_id: "g-relay".to_string(),
        });
        let mut land_open = make_test_node("n-land-open", "sub-open", "Land-Open", "203.0.113.82");
        land_open.chain_dialer = Some(ChainDialerTarget::Group {
            group_id: "g-relay".to_string(),
        });
        for n in [&front, &land_locked, &land_open] {
            storage.upsert_node(n).unwrap();
        }
        let relay_group = MultiGroup {
            id: "g-relay".to_string(),
            name: "Relay-Pool".to_string(),
            member_node_ids: vec!["n-front".to_string()],
            ..Default::default()
        };
        let caller_group = MultiGroup {
            id: "g-caller".to_string(),
            name: "Caller-Pool".to_string(),
            member_node_ids: vec!["n-land-open".to_string()],
            fallback_pool_id: Some("g-relay".to_string()),
            ..Default::default()
        };
        storage.upsert_multi_group(&relay_group).unwrap();
        storage.upsert_multi_group(&caller_group).unwrap();

        let (deleted, snapshots) = storage
            .delete_multi_group_with_rollback_snapshots("g-relay")
            .unwrap();
        assert!(deleted);
        assert_eq!(snapshots.len(), 2);

        // Lock `sub-lock` before compensation runs and pin `updated_at`.
        storage
            .update_subscription_settings("sub-lock", None, None, Some(true))
            .unwrap();
        storage
            .connection()
            .execute(
                "UPDATE nodes SET updated_at = '2026-01-01T00:00:00.000Z' WHERE id = 'n-land-lock'",
                [],
            )
            .unwrap();
        let locked_before = read_node_row_snapshot(&storage, "n-land-lock");

        storage
            .rollback_delete_multi_group_checked(
                "g-relay",
                Some(&relay_group),
                &snapshots,
                &["g-caller".to_string()],
            )
            .expect("valid compensation should succeed");
        assert_eq!(
            read_node_row_snapshot(&storage, "n-land-lock"),
            locked_before,
            "newly locked ordinary row must stay untouched (0 UPDATE)"
        );
        assert_eq!(
            storage.get_node("n-land-open").unwrap().unwrap().chain_dialer,
            Some(ChainDialerTarget::Group {
                group_id: "g-relay".to_string()
            })
        );
        assert_eq!(
            storage
                .get_multi_group("g-caller")
                .unwrap()
                .unwrap()
                .fallback_pool_id
                .as_deref(),
            Some("g-relay")
        );

        // Now delete again, concurrently wire `n-front -> node:n-land-open` so replaying
        // `n-land-open -> group:g-relay` would close a cycle, and verify atomic rejection.
        let (deleted2, snapshots2) = storage
            .delete_multi_group_with_rollback_snapshots("g-relay")
            .unwrap();
        assert!(deleted2);
        storage
            .set_nodes_chain_dialer_batch(&[(
                "n-front".to_string(),
                Some(ChainDialerTarget::Node {
                    node_id: "n-land-open".to_string(),
                }),
            )])
            .unwrap();

        let err = storage
            .rollback_delete_multi_group_checked(
                "g-relay",
                Some(&relay_group),
                &snapshots2,
                &["g-caller".to_string()],
            )
            .expect_err("cyclic compensation replay must be rejected atomically");
        assert!(
            err.to_string().contains("循环") || err.to_string().contains("cycle"),
            "unexpected error: {err}"
        );
        // Savepoint must have rolled back completely: neither group nor fallback nor node edge left half-restored.
        assert!(storage.get_multi_group("g-relay").unwrap().is_none());
        assert_eq!(
            storage
                .get_multi_group("g-caller")
                .unwrap()
                .unwrap()
                .fallback_pool_id,
            None
        );
        assert_eq!(storage.get_node("n-land-open").unwrap().unwrap().chain_dialer, None);
    }

    #[test]
    fn merge_subscriptions_rolls_back_when_reconcile_redirect_closes_node_cycle() {
        let storage = Storage::open_in_memory().expect("open in-memory storage");
        storage
            .upsert_subscription(&make_test_sub("sub-src", "SourceSub", false))
            .unwrap();
        storage
            .upsert_subscription(&make_test_sub("sub-tgt", "TargetSub", false))
            .unwrap();

        // Legal 2-hop chain before merge: `t-keep -> s-land -> s-dup`, where `t-keep` and `s-dup`
        // share the same physical dedup fingerprint (`198.51.100.91:443`, same UUID).
        let mut t_keep = make_test_node("t-keep", "sub-tgt", "Keep-A", "198.51.100.91");
        t_keep.raw_config["uuid"] = json!("00000000-0000-4000-8000-000000000091");
        t_keep.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "s-land".to_string(),
        });

        let mut s_land = make_test_node("s-land", "sub-src", "Land-B", "203.0.113.91");
        s_land.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "s-dup".to_string(),
        });

        let mut s_dup = make_test_node("s-dup", "sub-src", "Dup-A", "198.51.100.91");
        s_dup.raw_config["uuid"] = json!("00000000-0000-4000-8000-000000000091");

        for n in [&t_keep, &s_land, &s_dup] {
            storage.upsert_node(n).unwrap();
        }

        let err = storage
            .merge_subscriptions_with_policy(
                "sub-src",
                "sub-tgt",
                None,
                true,
                false,
                MergeTrafficPolicy::KeepTarget,
            )
            .expect_err("reconcile redirect closing `t-keep <-> s-land` must roll back");
        assert!(
            err.to_string().contains("循环") || err.to_string().contains("cycle"),
            "unexpected error: {err}"
        );
        // Savepoint rollback must leave source subscription and all three nodes intact.
        assert!(storage.get_subscription("sub-src").unwrap().is_some());
        assert!(storage.get_node("s-dup").unwrap().is_some());
        assert_eq!(
            storage.get_node("s-land").unwrap().unwrap().chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: "s-dup".to_string()
            })
        );
    }

    #[test]
    fn merge_subscriptions_rolls_back_when_dedup_chain_inheritance_closes_group_cycle() {
        let storage = Storage::open_in_memory().expect("open in-memory storage");
        storage
            .upsert_subscription(&make_test_sub("sub-src", "SourceSub", false))
            .unwrap();
        storage
            .upsert_subscription(&make_test_sub("sub-tgt", "TargetSub", false))
            .unwrap();

        // Legal 1-hop chain before merge: `s-dup -> group:g-front -> [t-keep]`.
        let mut t_keep = make_test_node("t-keep", "sub-tgt", "Keep-Front", "198.51.100.92");
        t_keep.raw_config["uuid"] = json!("00000000-0000-4000-8000-000000000092");

        let mut s_dup = make_test_node("s-dup", "sub-src", "Dup-Front", "198.51.100.92");
        s_dup.raw_config["uuid"] = json!("00000000-0000-4000-8000-000000000092");
        s_dup.chain_dialer = Some(ChainDialerTarget::Group {
            group_id: "g-front".to_string(),
        });

        for n in [&t_keep, &s_dup] {
            storage.upsert_node(n).unwrap();
        }
        storage
            .upsert_multi_group(&MultiGroup {
                id: "g-front".to_string(),
                name: "Front-Pool".to_string(),
                member_node_ids: vec!["t-keep".to_string()],
                ..Default::default()
            })
            .unwrap();

        let err = storage
            .merge_subscriptions_with_policy(
                "sub-src",
                "sub-tgt",
                None,
                true,
                false,
                MergeTrafficPolicy::KeepTarget,
            )
            .expect_err("inheriting `group:g-front` onto its own member `t-keep` must roll back");
        assert!(
            err.to_string().contains("循环") || err.to_string().contains("cycle"),
            "unexpected error: {err}"
        );
        assert!(storage.get_subscription("sub-src").unwrap().is_some());
        assert_eq!(storage.get_node("t-keep").unwrap().unwrap().chain_dialer, None);
        assert_eq!(
            storage.get_node("s-dup").unwrap().unwrap().chain_dialer,
            Some(ChainDialerTarget::Group {
                group_id: "g-front".to_string()
            })
        );
    }

    #[test]
    fn merge_subscriptions_rolls_back_when_active_remap_closes_chain_cycle() {
        let storage = Storage::open_in_memory().expect("open in-memory storage");
        storage
            .upsert_subscription(&make_test_sub("sub-src", "SourceSub", false))
            .unwrap();
        storage
            .upsert_subscription(&make_test_sub("sub-tgt", "TargetSub", false))
            .unwrap();

        let front_ok = make_test_node("front-ok", "sub-tgt", "Front-OK", "198.51.100.70");

        // `t-keep` (in target sub) and `s-dup` (in source sub) share the exact same physical
        // dedup fingerprint, while `t-keep` depends on `g-front` as its chain dialer.
        let shared_uuid = "00000000-0000-4000-8000-000000000077";
        let mut t_keep = make_test_node("t-keep", "sub-tgt", "Target-Shared", "203.0.113.77");
        t_keep.raw_config["uuid"] = json!(shared_uuid);
        t_keep.chain_dialer = Some(ChainDialerTarget::Group {
            group_id: "g-front".to_string(),
        });

        let mut s_dup = make_test_node("s-dup", "sub-src", "Source-Shared", "203.0.113.77");
        s_dup.raw_config["uuid"] = json!(shared_uuid);
        assert_eq!(
            node_dedup_fingerprint(&s_dup),
            node_dedup_fingerprint(&t_keep),
            "test fixture requires identical physical fingerprint for dedup remap"
        );

        let s_unique = make_test_node("s-unique", "sub-src", "Source-Unique", "198.51.100.78");
        for n in [&front_ok, &t_keep, &s_dup, &s_unique] {
            storage.upsert_node(n).unwrap();
        }

        // Acyclic before merge: `t-keep -> g-front -fallback-> g-dyn -> s-dup` (direct).
        // Merging `sub-src` into `sub-tgt` remaps `g-dyn.active_node_id` from `s-dup` -> `t-keep`,
        // closing the cross-layer cycle `t-keep -> g-front -fallback-> g-dyn -> t-keep`.
        let g_front = MultiGroup {
            id: "g-front".to_string(),
            name: "FrontPool".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["front-ok".to_string()],
            active_node_id: Some("front-ok".to_string()),
            fallback_pool_id: Some("g-dyn".to_string()),
            ..Default::default()
        };
        let g_dyn = MultiGroup {
            id: "g-dyn".to_string(),
            name: "DynFallbackPool".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: Vec::new(),
            active_node_id: Some("s-dup".to_string()),
            ..Default::default()
        };
        storage
            .upsert_multi_group_checked_with_backfill_scope(&g_dyn, Some(&HashSet::new()))
            .expect("pre-merge g-dyn must be valid");
        storage
            .upsert_multi_group_checked_with_backfill_scope(&g_front, Some(&HashSet::new()))
            .expect("pre-merge g-front must be valid");

        let err = storage
            .merge_subscriptions_with_policy(
                "sub-src",
                "sub-tgt",
                Some("ShouldNotApply"),
                true,
                false,
                MergeTrafficPolicy::KeepTarget,
            )
            .expect_err("merge remapping active_node_id into a chain cycle must fail and roll back");
        assert!(
            err.to_string().contains("循环依赖"),
            "expected chain cycle validation error, got: {err}"
        );

        // Entire SAVEPOINT must roll back atomically: subscriptions, node ownership, memberships,
        // and active selections all stay 100% intact.
        let src_sub = storage
            .get_subscription("sub-src")
            .unwrap()
            .expect("source subscription must remain after rollback");
        assert_eq!(src_sub.name, "SourceSub");
        let tgt_sub = storage
            .get_subscription("sub-tgt")
            .unwrap()
            .expect("target subscription must remain after rollback");
        assert_eq!(tgt_sub.name, "TargetSub");

        assert_eq!(
            storage.get_node("s-dup").unwrap().expect("s-dup preserved").sub_id,
            "sub-src"
        );
        assert_eq!(
            storage
                .get_node("s-unique")
                .unwrap()
                .expect("s-unique ownership rolled back")
                .sub_id,
            "sub-src"
        );
        let t_keep_after = storage.get_node("t-keep").unwrap().expect("t-keep preserved");
        assert_eq!(t_keep_after.sub_id, "sub-tgt");
        assert_eq!(
            t_keep_after.chain_dialer,
            Some(ChainDialerTarget::Group {
                group_id: "g-front".to_string(),
            })
        );

        let g_dyn_after = storage.get_multi_group("g-dyn").unwrap().unwrap();
        assert_eq!(g_dyn_after.member_node_ids, Vec::<String>::new());
        assert_eq!(g_dyn_after.active_node_id.as_deref(), Some("s-dup"));

        let g_front_after = storage.get_multi_group("g-front").unwrap().unwrap();
        assert_eq!(g_front_after.member_node_ids, vec!["front-ok".to_string()]);
        assert_eq!(g_front_after.active_node_id.as_deref(), Some("front-ok"));
        assert_eq!(g_front_after.fallback_pool_id.as_deref(), Some("g-dyn"));
    }
}
