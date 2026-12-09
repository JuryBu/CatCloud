use super::Storage;
use super::helpers::{row_to_multi_group, upsert_multi_group_with_conn};
use crate::error::CatResult;
use crate::models::{
    ChainDialerTarget, MultiGroup, MultiGroupMode, MultiGroupState, ProxyNode,
    pick_smart_default_node_id,
};
use rusqlite::{OptionalExtension, params};
use std::collections::HashSet;

impl Storage {
    // -------------------------------------------------------------------------
    // 5. Multi-Groups CRUD & Runtime State Persistence
    // -------------------------------------------------------------------------

    pub fn upsert_multi_group(&self, group: &MultiGroup) -> CatResult<()> {
        upsert_multi_group_with_conn(&self.conn, group)
    }

    pub fn get_multi_group(&self, id: &str) -> CatResult<Option<MultiGroup>> {
        let mut stmt = self.conn.prepare_cached(
            "
            SELECT id, name, mode, match_rules_json, member_node_ids_json,
                   dynamic_filter_json, primary_probe_id, hard_gates_json,
                   trigger_rules_json, formula_expr, fallback_policy, fallback_pool_id,
                   escalated_since, recover_probe_interval_sec, switch_mode,
                   cooldown_sec, hysteresis_pct, active_node_id, state,
                   independent_routing
            FROM multi_groups
            WHERE id = ?1
            ",
        )?;
        stmt.query_row(params![id], row_to_multi_group)
            .optional()
            .map_err(Into::into)
    }

    pub fn list_multi_groups(&self) -> CatResult<Vec<MultiGroup>> {
        let mut stmt = self.conn.prepare_cached(
            "
            SELECT id, name, mode, match_rules_json, member_node_ids_json,
                   dynamic_filter_json, primary_probe_id, hard_gates_json,
                   trigger_rules_json, formula_expr, fallback_policy, fallback_pool_id,
                   escalated_since, recover_probe_interval_sec, switch_mode,
                   cooldown_sec, hysteresis_pct, active_node_id, state,
                   independent_routing
            FROM multi_groups
            ORDER BY name ASC, id ASC
            ",
        )?;
        let rows = stmt.query_map([], row_to_multi_group)?;
        let mut groups = Vec::new();
        for r in rows {
            groups.push(r?);
        }
        Ok(groups)
    }

    pub fn delete_multi_group(&self, id: &str) -> CatResult<bool> {
        let tx = self.conn.unchecked_transaction()?;
        let changed = tx.execute("DELETE FROM multi_groups WHERE id = ?1", params![id])?;
        if changed > 0 {
            tx.execute(
                "UPDATE multi_groups SET fallback_pool_id = NULL WHERE fallback_pool_id = ?1",
                params![id],
            )?;
            let group_target = ChainDialerTarget::Group {
                group_id: id.to_string(),
            }
            .to_db_str();
            tx.execute(
                "
                UPDATE nodes
                SET chain_dialer_target = NULL,
                    updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE chain_dialer_target = ?1
                ",
                params![group_target],
            )?;
        }
        tx.commit()?;
        Ok(changed > 0)
    }

    /// Update only runtime selection, health state, and cross-pool escalation timestamp.
    pub fn update_multi_group_runtime(
        &self,
        id: &str,
        active_node_id: Option<&str>,
        state: &MultiGroupState,
        escalated_since: Option<&str>,
    ) -> CatResult<bool> {
        let changed = self.conn.execute(
            "
            UPDATE multi_groups
            SET active_node_id = ?2,
                state = ?3,
                escalated_since = ?4
            WHERE id = ?1
            ",
            params![id, active_node_id, state.as_str(), escalated_since],
        )?;
        Ok(changed > 0)
    }

    /// Ensure at least one usable default multi-group exists when enabled nodes are present.
    /// - If no groups exist at all, creates a fresh "默认路线" group containing all enabled nodes.
    /// - If groups exist, never touches them when any group uses `dynamic_filter` or any static
    ///   group still has >= 1 valid enabled member.
    /// - When all existing groups are static and empty (0 valid enabled members), prefers refilling
    ///   a clean static empty group (no custom `match_rules`, `!independent_routing`, no
    ///   `dynamic_filter`, prioritizing names containing "默认路线" or "Default"); only creates a
    ///   new "默认路线" group if every existing empty group has custom rules or independent routing.
    pub fn ensure_default_group_if_empty(&self) -> CatResult<Option<String>> {
        let enabled_nodes: Vec<ProxyNode> = self
            .list_nodes()?
            .into_iter()
            .filter(|n| n.enabled)
            .collect();
        if enabled_nodes.is_empty() {
            return Ok(None);
        }

        let groups = self.list_multi_groups()?;
        let member_node_ids: Vec<String> = enabled_nodes.iter().map(|n| n.id.clone()).collect();
        let enabled_id_set: HashSet<&str> = enabled_nodes.iter().map(|n| n.id.as_str()).collect();
        let snaps = self
            .get_probe_snapshots_batch(&member_node_ids, None)
            .unwrap_or_default();
        let active_node_id = pick_smart_default_node_id(&enabled_nodes, Some(&snaps))
            .or_else(|| member_node_ids.first().cloned());

        if !groups.is_empty() {
            if groups
                .iter()
                .any(|g| g.mode == MultiGroupMode::ConditionalPool || g.dynamic_filter.is_some())
            {
                return Ok(None);
            }
            let has_usable_static_member = groups.iter().any(|g| {
                g.member_node_ids
                    .iter()
                    .any(|mid| enabled_id_set.contains(mid.as_str()))
            });
            if has_usable_static_member {
                return Ok(None);
            }

            let is_clean_static_empty = |g: &MultiGroup| {
                g.mode != MultiGroupMode::ConditionalPool
                    && g.dynamic_filter.is_none()
                    && !g.independent_routing
                    && g.match_rules.iter().all(|r| r.trim().is_empty())
            };
            let reusable_target = groups
                .iter()
                .find(|g| {
                    is_clean_static_empty(g)
                        && (g.name.contains("默认路线")
                            || g.name.to_ascii_lowercase().contains("default"))
                })
                .or_else(|| groups.iter().find(|g| is_clean_static_empty(g)));

            if let Some(existing) = reusable_target {
                let mut updated = existing.clone();
                updated.member_node_ids = member_node_ids;
                updated.active_node_id = active_node_id;
                self.upsert_multi_group(&updated)?;
                return Ok(Some(updated.id));
            }
        }

        let group = MultiGroup {
            id: format!("grp-{}", uuid::Uuid::new_v4().simple()),
            name: "默认路线".to_string(),
            mode: MultiGroupMode::StickyBest,
            hard_gates: Vec::new(),
            member_node_ids,
            active_node_id,
            ..MultiGroup::default()
        };
        self.upsert_multi_group(&group)?;
        Ok(Some(group.id))
    }
}
