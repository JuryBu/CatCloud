use super::helpers::{
    MULTI_GROUPS_SELECT_COLUMNS, backfill_legacy_chain_dialers_in_tx, load_all_multi_groups_in_tx,
    load_all_nodes_in_tx, load_locked_ordinary_sub_ids_in_tx, row_to_multi_group,
    strip_raw_dialer_proxy_in_tx, upsert_multi_group_with_conn,
};
use super::nodes::restore_nodes_chain_dialer_snapshots_in_tx;
use super::{ChainDialerRollbackSnapshot, Storage};
use crate::core_adapter::config_compiler::{
    expand_group_match_rule, extract_mihomo_rule_target,
};
use crate::error::{CatError, CatResult};
use crate::models::{
    AppConfig, ChainDialerTarget, ChainResolutionIndex, MultiGroup, MultiGroupMode,
    MultiGroupState, ProxyNode, RouteTargetMode, pick_smart_default_node_id,
    validate_chain_topology, validate_group_chain_safety,
};
use rusqlite::{OptionalExtension, params};
use std::collections::{HashMap, HashSet};

impl Storage {
    // -------------------------------------------------------------------------
    // 5. Multi-Groups CRUD & Runtime State Persistence
    // -------------------------------------------------------------------------

    pub fn upsert_multi_group(&self, group: &MultiGroup) -> CatResult<()> {
        self.upsert_multi_group_with_backfill_scope(group, None)
    }

    /// Persist a multi-group while scoping legacy `raw_config["dialer-proxy"]` backfill:
    /// - `None`: scan all eligible nodes (compatible with manual group creation).
    /// - `Some(scope)` with empty `scope`: skip legacy backfill entirely.
    /// - `Some(scope)` with non-empty `scope`: backfill only nodes within `scope`.
    pub fn upsert_multi_group_with_backfill_scope(
        &self,
        group: &MultiGroup,
        backfill_scope: Option<&HashSet<String>>,
    ) -> CatResult<()> {
        self.with_savepoint("upsert_multi_group", |tx| {
            upsert_multi_group_with_conn(tx, group)?;
            match backfill_scope {
                None => {
                    let _ = backfill_legacy_chain_dialers_in_tx(tx, None)?;
                }
                Some(scope) if !scope.is_empty() => {
                    let _ = backfill_legacy_chain_dialers_in_tx(tx, Some(scope))?;
                }
                Some(_) => {}
            }
            Ok(())
        })
    }

    /// Transactionally validate `validate_group_chain_safety` against the latest committed
    /// `nodes` and `multi_groups` inside the same savepoint BEFORE persisting `group` and
    /// running optional scoped legacy backfill.
    pub fn upsert_multi_group_checked_with_backfill_scope(
        &self,
        group: &MultiGroup,
        backfill_scope: Option<&HashSet<String>>,
    ) -> CatResult<()> {
        self.with_savepoint("upsert_multi_group_checked", |tx| {
            let all_nodes = load_all_nodes_in_tx(tx)?;
            let all_groups = load_all_multi_groups_in_tx(tx)?;
            validate_group_chain_safety(&all_nodes, &all_groups, group)
                .map_err(CatError::Validation)?;
            upsert_multi_group_with_conn(tx, group)?;
            match backfill_scope {
                None => {
                    let _ = backfill_legacy_chain_dialers_in_tx(tx, None)?;
                }
                Some(scope) if !scope.is_empty() => {
                    let _ = backfill_legacy_chain_dialers_in_tx(tx, Some(scope))?;
                }
                Some(_) => {}
            }
            Ok(())
        })
    }

    pub fn get_multi_group(&self, id: &str) -> CatResult<Option<MultiGroup>> {
        let sql = format!("SELECT {MULTI_GROUPS_SELECT_COLUMNS} FROM multi_groups WHERE id = ?1");
        let mut stmt = self.conn.prepare_cached(&sql)?;
        stmt.query_row(params![id], row_to_multi_group)
            .optional()
            .map_err(Into::into)
    }

    pub fn list_multi_groups(&self) -> CatResult<Vec<MultiGroup>> {
        let sql = format!(
            "SELECT {MULTI_GROUPS_SELECT_COLUMNS} FROM multi_groups ORDER BY name ASC, id ASC"
        );
        let mut stmt = self.conn.prepare_cached(&sql)?;
        let rows = stmt.query_map([], row_to_multi_group)?;
        let mut groups = Vec::new();
        for r in rows {
            groups.push(r?);
        }
        Ok(groups)
    }

    /// Atomically update ONLY `fallback_member_node_ids_json` for an existing multi-group inside
    /// a savepoint against the latest committed `member_node_ids` without touching or overwriting
    /// concurrent runtime columns (`active_node_id`, `state`, `escalated_since`).
    pub fn update_multi_group_fallback_members(
        &self,
        id: &str,
        fallback_node_ids: &[String],
    ) -> CatResult<Option<MultiGroup>> {
        self.with_savepoint("update_multi_group_fallback_members", |tx| {
            let select_sql =
                format!("SELECT {MULTI_GROUPS_SELECT_COLUMNS} FROM multi_groups WHERE id = ?1");
            let current: Option<MultiGroup> = tx
                .query_row(&select_sql, params![id], row_to_multi_group)
                .optional()?;
            let Some(mut group) = current else {
                return Ok(None);
            };
            group.fallback_member_node_ids = fallback_node_ids.to_vec();
            group.normalize_fallback_members();
            let fallback_json = serde_json::to_string(&group.fallback_member_node_ids)?;
            tx.execute(
                "UPDATE multi_groups SET fallback_member_node_ids_json = ?2 WHERE id = ?1",
                params![&group.id, fallback_json],
            )?;
            Ok(Some(group))
        })
    }

    pub fn delete_multi_group(&self, id: &str) -> CatResult<bool> {
        self.delete_multi_group_with_rollback_snapshots(id)
            .map(|(deleted, _)| deleted)
    }

    /// Delete a multi-group atomically and return `(deleted, affected_chain_snapshots)` capturing
    /// the pre-delete `chain_dialer_target` + `raw_json` of every unlocked node whose reference to
    /// this group was cleared.
    pub fn delete_multi_group_with_rollback_snapshots(
        &self,
        id: &str,
    ) -> CatResult<(bool, Vec<ChainDialerRollbackSnapshot>)> {
        self.with_savepoint("delete_multi_group", |tx| {
            let changed = tx.execute("DELETE FROM multi_groups WHERE id = ?1", params![id])?;
            let mut cleared_snapshots: Vec<ChainDialerRollbackSnapshot> = Vec::new();
            if changed > 0 {
                tx.execute(
                    "UPDATE multi_groups SET fallback_pool_id = NULL WHERE fallback_pool_id = ?1",
                    params![id],
                )?;
                let locked_sub_ids = load_locked_ordinary_sub_ids_in_tx(tx)?;
                let group_target = ChainDialerTarget::Group {
                    group_id: id.to_string(),
                }
                .to_db_str();
                let mut cleared_node_ids: Vec<String> = Vec::new();
                {
                    let mut stmt = tx.prepare(
                        "SELECT id, sub_id, name, chain_dialer_target, raw_json FROM nodes WHERE chain_dialer_target = ?1 ORDER BY id ASC",
                    )?;
                    let rows = stmt.query_map(params![&group_target], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, Option<String>>(3)?,
                            row.get::<_, String>(4)?,
                        ))
                    })?;
                    for row in rows {
                        let (node_id, sub_id, node_name, prev_chain_dialer_raw, prev_raw_json) =
                            row?;
                        if locked_sub_ids.contains(&sub_id) {
                            let label = if node_name.trim().is_empty() {
                                node_id.as_str()
                            } else {
                                node_name.trim()
                            };
                            tracing::warn!(
                                node_id = %node_id,
                                sub_id = %sub_id,
                                deleted_group_id = %id,
                                "已锁定订阅「{sub_id}」中的链式节点「{label}」引用的前置多选组（{id}）已被删除，已按锁定保护原样保留该节点配置（未降级为直连），请手动调整其前置绑定"
                            );
                            continue;
                        }
                        cleared_node_ids.push(node_id.clone());
                        cleared_snapshots.push(ChainDialerRollbackSnapshot {
                            node_id,
                            prev_chain_dialer_raw,
                            prev_raw_json,
                        });
                    }
                }
                if !cleared_node_ids.is_empty() {
                    {
                        let mut stmt = tx.prepare(
                            "
                            UPDATE nodes
                            SET chain_dialer_target = NULL,
                                updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                            WHERE id = ?1
                            ",
                        )?;
                        for node_id in &cleared_node_ids {
                            stmt.execute(params![node_id])?;
                        }
                    }
                    let _ = strip_raw_dialer_proxy_in_tx(tx, &cleared_node_ids)?;
                }
            }
            Ok((changed > 0, cleared_snapshots))
        })
    }

    /// Atomically compensate a failed multi-group deletion inside a single savepoint:
    /// restores the deleted group (if still absent), conditionally restores `fallback_pool_id` on
    /// surviving groups whose fallback is still unset, restores node chain snapshots while
    /// skipping currently locked ordinary subscriptions (0 UPDATE), and validates the full
    /// resulting chain topology before committing.
    pub fn rollback_delete_multi_group_checked(
        &self,
        group_id: &str,
        prev_group: Option<&MultiGroup>,
        affected_chain_snapshots: &[ChainDialerRollbackSnapshot],
        affected_fallback_group_ids: &[String],
    ) -> CatResult<()> {
        self.with_savepoint("rollback_delete_multi_group", |tx| {
            if let Some(old_group) = prev_group {
                let exists: Option<i64> = tx
                    .query_row(
                        "SELECT 1 FROM multi_groups WHERE id = ?1",
                        params![&old_group.id],
                        |row| row.get(0),
                    )
                    .optional()?;
                if exists.is_none() {
                    upsert_multi_group_with_conn(tx, old_group)?;
                }
            }
            {
                let select_sql =
                    format!("SELECT {MULTI_GROUPS_SELECT_COLUMNS} FROM multi_groups WHERE id = ?1");
                let mut get_group_stmt = tx.prepare(&select_sql)?;
                for fid in affected_fallback_group_ids {
                    let current: Option<MultiGroup> = get_group_stmt
                        .query_row(params![fid], row_to_multi_group)
                        .optional()?;
                    if let Some(mut other_group) = current {
                        if other_group.fallback_pool_id.is_none() {
                            other_group.fallback_pool_id = Some(group_id.to_string());
                            upsert_multi_group_with_conn(tx, &other_group)?;
                        }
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

    /// Update only runtime selection, health state, and cross-pool escalation timestamp.
    ///
    /// When `active_node_id` is non-empty, validates `validate_group_chain_safety` against the
    /// latest `nodes` and `multi_groups` inside the same savepoint so cross-layer cycles (such as
    /// `landing -> front-pool -fallback-> dyn-pool -> landing`) can never be persisted.
    pub fn update_multi_group_runtime(
        &self,
        id: &str,
        active_node_id: Option<&str>,
        state: &MultiGroupState,
        escalated_since: Option<&str>,
    ) -> CatResult<bool> {
        self.with_savepoint("update_multi_group_runtime", |tx| {
            if active_node_id.is_some_and(|s| !s.trim().is_empty()) {
                let all_groups = load_all_multi_groups_in_tx(tx)?;
                let Some(existing_group) = all_groups.iter().find(|g| g.id == id) else {
                    return Ok(false);
                };
                let all_nodes = load_all_nodes_in_tx(tx)?;
                let mut candidate_group = existing_group.clone();
                candidate_group.active_node_id = active_node_id.map(str::to_string);
                validate_group_chain_safety(&all_nodes, &all_groups, &candidate_group)
                    .map_err(CatError::Validation)?;
            }
            let changed = tx.execute(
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
        })
    }

    /// Find persisted relay-only groups when no effective compiled role is available.
    pub fn chain_only_group_ids(
        groups: &[MultiGroup],
        nodes: &[ProxyNode],
        config: Option<&AppConfig>,
    ) -> HashSet<String> {
        let mut relays = HashSet::new();
        for node in nodes.iter().filter(|node| node.enabled) {
            match node.chain_dialer.as_ref() {
                Some(ChainDialerTarget::Group { group_id }) => {
                    relays.insert(group_id.trim().to_owned());
                }
                None => {
                    if let Some(name) = node.legacy_raw_dialer_proxy() {
                        relays.extend(groups.iter().filter_map(|group| {
                            (group_route_name(group) == name).then(|| group.id.trim().to_owned())
                        }));
                    }
                }
                _ => {}
            }
        }
        extend_group_fallbacks(&mut relays, groups);
        if relays.is_empty() {
            return relays;
        }

        let mut route_targets = HashSet::new();
        if let Some(cfg) = config {
            if cfg.route_mode == RouteTargetMode::Group {
                if let Some(active) = cfg.active_group_id.as_deref() {
                    route_targets.insert(active.trim().to_owned());
                }
            }
            let rules = &cfg.rules_override;
            for target in rules
                .global_prepend_rules
                .iter()
                .chain(&rules.global_append_rules)
                .chain(&cfg.preaccel.campus_direct_domains)
                .filter_map(|rule| extract_mihomo_rule_target(rule))
            {
                insert_route_target(&mut route_targets, groups, target);
            }
            if let Some(yaml) = rules.inline_override_yaml.as_deref() {
                if let Ok(mut override_yaml) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(yaml)
                {
                    let _ = override_yaml.apply_merge();
                    if let Some(rules) = override_yaml.get("rules").and_then(|rules| rules.as_sequence())
                    {
                        for target in rules
                            .iter()
                            .filter_map(|rule| rule.as_str())
                            .filter_map(extract_mihomo_rule_target)
                        {
                            insert_route_target(&mut route_targets, groups, target);
                        }
                    }
                }
            }
        }
        for group in groups {
            if group.independent_routing || !relays.contains(group.id.trim()) {
                route_targets.insert(group.id.trim().to_owned());
            }
            for rule in &group.match_rules {
                for expanded in expand_group_match_rule(rule, group_route_name(group)) {
                    if let Some(target) = extract_mihomo_rule_target(&expanded) {
                        insert_route_target(&mut route_targets, groups, target);
                    }
                }
            }
        }
        extend_group_fallbacks(&mut route_targets, groups);
        relays.retain(|id| !route_targets.contains(id));
        relays
    }

    /// Ensure a usable default business group exists without refilling relay-only groups or
    /// mutating unselected legacy subscription nodes (0 legacy backfill by default).
    pub fn ensure_default_group_if_empty(&self) -> CatResult<Option<String>> {
        let empty_scope = HashSet::new();
        self.ensure_default_group_with_route_context_and_backfill_scope(
            None,
            &HashSet::new(),
            Some(&empty_scope),
        )
    }

    /// Ensure a usable default business group exists while scoping legacy
    /// `raw_config["dialer-proxy"]` backfill strictly to `backfill_scope`.
    /// Returns `Ok(true)` when a default group was created or refilled.
    pub fn ensure_default_group_if_empty_with_backfill_scope(
        &self,
        backfill_scope: Option<&HashSet<String>>,
    ) -> CatResult<bool> {
        Ok(self
            .ensure_default_group_with_route_context_and_backfill_scope(
                None,
                &HashSet::new(),
                backfill_scope,
            )?
            .is_some())
    }

    pub fn ensure_default_group_with_route_context(
        &self,
        config: Option<&AppConfig>,
        compiled_chain_only_ids: &HashSet<String>,
    ) -> CatResult<Option<String>> {
        let empty_scope = HashSet::new();
        self.ensure_default_group_with_route_context_and_backfill_scope(
            config,
            compiled_chain_only_ids,
            Some(&empty_scope),
        )
    }

    /// Ensure a usable default business group exists with full route context and explicit legacy
    /// `raw_config["dialer-proxy"]` backfill scope (`Some(&empty)` = 0 backfill, `Some(ids)` =
    /// strictly scoped backfill, `None` = full-database backfill).
    pub fn ensure_default_group_with_route_context_and_backfill_scope(
        &self,
        config: Option<&AppConfig>,
        compiled_chain_only_ids: &HashSet<String>,
        backfill_scope: Option<&HashSet<String>>,
    ) -> CatResult<Option<String>> {
        let all_nodes = self.list_nodes()?;
        let enabled_nodes: Vec<ProxyNode> = all_nodes
            .iter()
            .filter(|n| n.enabled)
            .cloned()
            .collect();
        if enabled_nodes.is_empty() {
            return Ok(None);
        }

        let groups = self.list_multi_groups()?;
        let chain_only_ids = Self::chain_only_group_ids(&groups, &enabled_nodes, config);
        let business_groups: Vec<_> = groups
            .iter()
            .filter(|group| {
                let id = group.id.trim();
                !chain_only_ids.contains(id) && !compiled_chain_only_ids.contains(id)
            })
            .collect();
        let enabled_id_set: HashSet<&str> = enabled_nodes.iter().map(|n| n.id.as_str()).collect();
        let resolve_safe_members = |guard: &DefaultGroupCycleGuard<'_>,
                                    target_group_id: &str|
         -> (Vec<String>, Option<String>) {
            let safe_nodes: Vec<ProxyNode> = enabled_nodes
                .iter()
                .filter(|n| !guard.node_reaches_group(&n.id, target_group_id))
                .cloned()
                .collect();
            let safe_ids: Vec<String> = safe_nodes.iter().map(|n| n.id.clone()).collect();
            if safe_ids.is_empty() {
                return (safe_ids, None);
            }
            let snaps = self
                .get_probe_snapshots_batch(&safe_ids, None)
                .unwrap_or_default();
            let active_id = pick_smart_default_node_id(&safe_nodes, Some(&snaps))
                .or_else(|| safe_ids.first().cloned());
            (safe_ids, active_id)
        };

        if !business_groups.is_empty() {
            if business_groups.iter().any(|g| {
                g.mode == MultiGroupMode::ConditionalPool
                    || (g.mode != MultiGroupMode::Manual && g.dynamic_filter.is_some())
            }) {
                return Ok(None);
            }
            let has_usable_static_member = business_groups.iter().any(|g| {
                g.member_node_ids
                    .iter()
                    .any(|mid| enabled_id_set.contains(mid.as_str()))
            });
            if has_usable_static_member {
                return Ok(None);
            }

            let is_clean_static_empty = |g: &MultiGroup| {
                g.mode != MultiGroupMode::ConditionalPool
                    && g.mode != MultiGroupMode::Manual
                    && g.dynamic_filter.is_none()
                    && !g.independent_routing
                    && g.match_rules.iter().all(|r| r.trim().is_empty())
            };
            let reusable_target = business_groups
                .iter()
                .copied()
                .find(|g| {
                    is_clean_static_empty(g)
                        && (g.name.contains("默认路线")
                            || g.name.to_ascii_lowercase().contains("default"))
                })
                .or_else(|| {
                    business_groups
                        .iter()
                        .copied()
                        .find(|g| is_clean_static_empty(g))
                });

            if let Some(existing) = reusable_target {
                let cycle_guard = DefaultGroupCycleGuard::new(&all_nodes, &groups);
                let (member_node_ids, active_node_id) =
                    resolve_safe_members(&cycle_guard, &existing.id);
                if !member_node_ids.is_empty() {
                    let mut updated = existing.clone();
                    updated.member_node_ids = member_node_ids;
                    updated.active_node_id = active_node_id;
                    self.upsert_multi_group_with_backfill_scope(&updated, backfill_scope)?;
                    return Ok(Some(updated.id));
                }
            }
        }

        // Pre-insert the candidate new default group `(id, name)` into a projected group namespace
        // before building `DefaultGroupCycleGuard` so any pre-existing legacy node carrying
        // `raw_config["dialer-proxy"] = "默认路线"` resolves immediately against the new group name
        // and cannot be added into the new group to form a cycle.
        let new_group_id = format!("grp-{}", uuid::Uuid::new_v4().simple());
        let mut candidate_group = MultiGroup {
            id: new_group_id.clone(),
            name: "默认路线".to_string(),
            mode: MultiGroupMode::StickyBest,
            hard_gates: Vec::new(),
            member_node_ids: Vec::new(),
            active_node_id: None,
            ..MultiGroup::default()
        };
        let mut projected_groups = Vec::with_capacity(groups.len() + 1);
        projected_groups.extend(groups.iter().cloned());
        projected_groups.push(candidate_group.clone());
        let projected_cycle_guard = DefaultGroupCycleGuard::new(&all_nodes, &projected_groups);
        let (member_node_ids, active_node_id) =
            resolve_safe_members(&projected_cycle_guard, &new_group_id);
        if member_node_ids.is_empty() {
            return Ok(None);
        }
        candidate_group.member_node_ids = member_node_ids;
        candidate_group.active_node_id = active_node_id;
        self.upsert_multi_group_with_backfill_scope(&candidate_group, backfill_scope)?;
        Ok(Some(candidate_group.id))
    }
}

struct DefaultGroupCycleGuard<'a> {
    node_chains: HashMap<&'a str, ChainDialerTarget>,
    group_members: HashMap<&'a str, Vec<&'a str>>,
    group_fallbacks: HashMap<&'a str, &'a str>,
}

impl<'a> DefaultGroupCycleGuard<'a> {
    fn new(all_nodes: &'a [ProxyNode], groups: &'a [MultiGroup]) -> Self {
        let chain_index = ChainResolutionIndex::new(all_nodes, groups);
        let mut node_chains: HashMap<&'a str, ChainDialerTarget> =
            HashMap::with_capacity(all_nodes.len());
        for node in all_nodes {
            let nid = node.id.trim();
            if nid.is_empty() {
                continue;
            }
            if let Some(target) = chain_index.resolve_effective_target(node) {
                if target.is_valid() {
                    node_chains.insert(nid, target);
                }
            }
        }

        let mut group_members: HashMap<&'a str, Vec<&'a str>> =
            HashMap::with_capacity(groups.len());
        let mut group_fallbacks: HashMap<&'a str, &'a str> =
            HashMap::with_capacity(groups.len());
        for group in groups {
            let gid = group.id.trim();
            if gid.is_empty() {
                continue;
            }
            let mut members: Vec<&'a str> =
                Vec::with_capacity(group.member_node_ids.len() + 1);
            for raw_id in &group.member_node_ids {
                let m = raw_id.trim();
                if !m.is_empty()
                    && !m.eq_ignore_ascii_case("DIRECT")
                    && !m.eq_ignore_ascii_case("REJECT")
                    && !members.contains(&m)
                {
                    members.push(m);
                }
            }
            if let Some(active_id) = group.active_node_id.as_deref() {
                let a = active_id.trim();
                if !a.is_empty()
                    && !a.eq_ignore_ascii_case("DIRECT")
                    && !a.eq_ignore_ascii_case("REJECT")
                    && !members.contains(&a)
                {
                    members.push(a);
                }
            }
            group_members.insert(gid, members);
            if let Some(fb) = group
                .fallback_pool_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                group_fallbacks.insert(gid, fb);
            }
        }

        Self {
            node_chains,
            group_members,
            group_fallbacks,
        }
    }

    fn stored_group_key(&self, gid: &str) -> Option<&'a str> {
        self.group_members
            .get_key_value(gid)
            .map(|(&k, _)| k)
            .or_else(|| self.group_fallbacks.get_key_value(gid).map(|(&k, _)| k))
    }

    fn node_reaches_group(&self, start_node_id: &str, target_group_id: &str) -> bool {
        let start = start_node_id.trim();
        let target = target_group_id.trim();
        if start.is_empty() || target.is_empty() {
            return false;
        }
        #[derive(Clone, Copy)]
        enum Vertex<'b> {
            Node(&'b str),
            Group(&'b str),
        }

        let Some((&canonical_start, _)) = self.node_chains.get_key_value(start) else {
            return false;
        };
        let mut visited_nodes: HashSet<&str> = HashSet::new();
        let mut visited_groups: HashSet<&str> = HashSet::new();
        let mut stack: Vec<Vertex<'_>> = Vec::new();
        visited_nodes.insert(canonical_start);
        stack.push(Vertex::Node(canonical_start));

        while let Some(curr) = stack.pop() {
            match curr {
                Vertex::Node(nid) => {
                    if let Some(edge) = self.node_chains.get(nid) {
                        match edge {
                            ChainDialerTarget::Node { node_id } => {
                                let next_nid = node_id.trim();
                                if let Some((&canonical_n, _)) =
                                    self.node_chains.get_key_value(next_nid)
                                {
                                    if visited_nodes.insert(canonical_n) {
                                        stack.push(Vertex::Node(canonical_n));
                                    }
                                }
                            }
                            ChainDialerTarget::Group { group_id } => {
                                let next_gid = group_id.trim();
                                if next_gid == target {
                                    return true;
                                }
                                if let Some(canonical_g) = self.stored_group_key(next_gid) {
                                    if visited_groups.insert(canonical_g) {
                                        stack.push(Vertex::Group(canonical_g));
                                    }
                                }
                            }
                        }
                    }
                }
                Vertex::Group(gid) => {
                    if let Some(members) = self.group_members.get(gid) {
                        for &m in members {
                            if let Some((&canonical_n, _)) = self.node_chains.get_key_value(m) {
                                if visited_nodes.insert(canonical_n) {
                                    stack.push(Vertex::Node(canonical_n));
                                }
                            }
                        }
                    }
                    if let Some(&fb) = self.group_fallbacks.get(gid) {
                        if fb == target {
                            return true;
                        }
                        if let Some(canonical_g) = self.stored_group_key(fb) {
                            if visited_groups.insert(canonical_g) {
                                stack.push(Vertex::Group(canonical_g));
                            }
                        }
                    }
                }
            }
        }
        false
    }
}

fn group_route_name(group: &MultiGroup) -> &str {
    let name = group.name.trim();
    if name.is_empty() { group.id.trim() } else { name }
}

fn insert_route_target(targets: &mut HashSet<String>, groups: &[MultiGroup], name: &str) {
    targets.extend(groups.iter().filter_map(|group| {
        (group_route_name(group) == name).then(|| group.id.trim().to_owned())
    }));
}

fn extend_group_fallbacks(ids: &mut HashSet<String>, groups: &[MultiGroup]) {
    let mut pending: Vec<_> = ids.iter().cloned().collect();
    while let Some(id) = pending.pop() {
        if let Some(fallback) = groups
            .iter()
            .find(|group| group.id.trim() == id)
            .and_then(|group| group.fallback_pool_id.as_deref())
            .map(str::trim)
            .filter(|id| !id.is_empty())
        {
            if ids.insert(fallback.to_owned()) {
                pending.push(fallback.to_owned());
            }
        }
    }
}

#[cfg(test)]
mod stage46_tests {
    use super::*;
    use crate::models::SubscriptionRecord;

    fn relay_group() -> MultiGroup {
        MultiGroup {
            id: "front".to_owned(),
            name: "默认路线 Front".to_owned(),
            ..Default::default()
        }
    }

    fn landing_node() -> ProxyNode {
        ProxyNode {
            id: "landing".to_owned(),
            sub_id: "fixture".to_owned(),
            name: "Landing".to_owned(),
            protocol: "trojan".to_owned(),
            server: "landing.example.invalid".to_owned(),
            port: 443,
            enabled: true,
            chain_dialer: Some(ChainDialerTarget::Group {
                group_id: "front".to_owned(),
            }),
            ..Default::default()
        }
    }

    #[test]
    fn automatic_default_group_does_not_refill_an_empty_relay_pool() {
        let db = Storage::open_in_memory().unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "fixture".to_owned(),
            name: "Fixture".to_owned(),
            ..Default::default()
        })
        .unwrap();
        let front = relay_group();
        db.upsert_multi_group(&front).unwrap();
        db.upsert_node(&landing_node()).unwrap();

        let business_id = db.ensure_default_group_if_empty().unwrap().unwrap();
        assert_ne!(business_id, front.id);
        let front_after = db.get_multi_group(&front.id).unwrap().unwrap();
        assert!(front_after.member_node_ids.is_empty());
        assert!(front_after.active_node_id.is_none());
        assert_eq!(
            db.get_multi_group(&business_id).unwrap().unwrap().member_node_ids,
            vec!["landing".to_owned()]
        );
    }

    #[test]
    fn offline_lookup_preserves_a_relay_group_with_an_explicit_business_route() {
        let front = relay_group();
        let landing = landing_node();
        assert_eq!(
            Storage::chain_only_group_ids(std::slice::from_ref(&front), std::slice::from_ref(&landing), None),
            HashSet::from([front.id.clone()])
        );
        let mut config = AppConfig::default();
        config.rules_override.global_prepend_rules =
            vec![format!("DOMAIN,service.example.invalid,{}", front.name)];
        assert!(Storage::chain_only_group_ids(&[front], &[landing], Some(&config)).is_empty());
    }

    #[test]
    fn automatic_default_group_refill_excludes_nodes_forming_cross_layer_fallback_cycle() {
        let db = Storage::open_in_memory().unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "fixture".to_owned(),
            name: "Fixture".to_owned(),
            ..Default::default()
        })
        .unwrap();

        let default_empty = MultiGroup {
            id: "grp-default".to_owned(),
            name: "默认路线".to_owned(),
            ..Default::default()
        };
        let mut front = relay_group();
        front.fallback_pool_id = Some(default_empty.id.clone());
        let plain_front_node = ProxyNode {
            id: "front-node".to_owned(),
            sub_id: "fixture".to_owned(),
            name: "HK Front".to_owned(),
            protocol: "trojan".to_owned(),
            server: "front.example.invalid".to_owned(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        db.upsert_multi_group(&default_empty).unwrap();
        db.upsert_multi_group(&front).unwrap();
        db.upsert_node(&plain_front_node).unwrap();
        db.upsert_node(&landing_node()).unwrap();

        let mut config = AppConfig::default();
        config.route_mode = RouteTargetMode::Group;
        config.active_group_id = Some(default_empty.id.clone());
        let refilled_id = db
            .ensure_default_group_with_route_context(Some(&config), &HashSet::new())
            .unwrap()
            .unwrap();
        assert_eq!(refilled_id, default_empty.id);
        let refilled = db.get_multi_group(&default_empty.id).unwrap().unwrap();
        assert_eq!(refilled.member_node_ids, vec!["front-node".to_owned()]);
        assert_eq!(refilled.active_node_id.as_deref(), Some("front-node"));
    }

    #[test]
    fn scoped_sub_update_strips_cyclic_legacy_dialer_and_new_default_group_projects_namespace() {
        use crate::storage::SubscriptionUpdateMode;

        // Part 1: Ordinary subscription update carrying a legacy raw_config["dialer-proxy"] that
        // closes a cross-layer fallback cycle must leave `chain_dialer == None` AND strip the live
        // raw dialer-proxy key so `ChainResolutionIndex::resolve_effective_target` returns `None`.
        let db = Storage::open_in_memory().unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-cyc".to_owned(),
            name: "CycleSub".to_owned(),
            ..Default::default()
        })
        .unwrap();
        let front = ProxyNode {
            id: "n-front".to_owned(),
            sub_id: "sub-cyc".to_owned(),
            name: "Front".to_owned(),
            protocol: "trojan".to_owned(),
            server: "front.example.invalid".to_owned(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let land_plain = ProxyNode {
            id: "n-land".to_owned(),
            sub_id: "sub-cyc".to_owned(),
            name: "Land".to_owned(),
            protocol: "trojan".to_owned(),
            server: "land.example.invalid".to_owned(),
            port: 8443,
            enabled: true,
            ..Default::default()
        };
        let preserved_clone = ProxyNode {
            id: "n-preserved".to_owned(),
            sub_id: "sub-cyc".to_owned(),
            name: "PreservedLocal".to_owned(),
            protocol: "trojan".to_owned(),
            server: "preserved.example.invalid".to_owned(),
            port: 9443,
            enabled: true,
            ..Default::default()
        };
        let stale_drop = ProxyNode {
            id: "n-stale".to_owned(),
            sub_id: "sub-cyc".to_owned(),
            name: "StaleDrop".to_owned(),
            protocol: "trojan".to_owned(),
            server: "stale.example.invalid".to_owned(),
            port: 9444,
            enabled: true,
            ..Default::default()
        };
        db.upsert_node(&front).unwrap();
        db.upsert_node(&land_plain).unwrap();
        db.upsert_node(&preserved_clone).unwrap();
        db.upsert_node(&stale_drop).unwrap();

        let biz_group = MultiGroup {
            id: "g-biz".to_owned(),
            name: "BizPool".to_owned(),
            member_node_ids: vec![
                "n-land".to_owned(),
                "n-preserved".to_owned(),
                "n-stale".to_owned(),
            ],
            active_node_id: Some("n-land".to_owned()),
            ..Default::default()
        };
        let relay_group = MultiGroup {
            id: "g-relay".to_owned(),
            name: "RelayPool".to_owned(),
            member_node_ids: vec!["n-front".to_owned()],
            active_node_id: Some("n-front".to_owned()),
            fallback_pool_id: Some("g-biz".to_owned()),
            ..Default::default()
        };
        db.upsert_multi_group(&biz_group).unwrap();
        db.upsert_multi_group(&relay_group).unwrap();

        let mut land_cyclic = land_plain.clone();
        land_cyclic.raw_config = serde_json::json!({ "dialer-proxy": "RelayPool" });
        let preserved_set = HashSet::from(["n-preserved".to_owned()]);
        let upd = db
            .update_subscription_nodes_with_mode_preserving(
                "sub-cyc",
                &[front.clone(), land_cyclic],
                SubscriptionUpdateMode::ReplaceLatest,
                &preserved_set,
            )
            .unwrap();
        assert_eq!(
            upd.written_local_ids,
            vec!["n-front".to_owned(), "n-land".to_owned()]
        );
        assert_eq!(upd.kept_count, 3);
        assert_eq!(upd.replaced_count, 1);
        assert_eq!(upd.total_count, 3);
        assert!(
            !upd.backfill_warnings.is_empty(),
            "cyclic legacy dialer-proxy must emit a warning"
        );
        // Preserved node and its group membership stay intact while stale node is removed and
        // cyclic legacy edge is stripped.
        assert!(db.get_node("n-preserved").unwrap().is_some());
        assert!(db.get_node("n-stale").unwrap().is_none());
        let biz_after = db.get_multi_group("g-biz").unwrap().unwrap();
        assert!(biz_after.member_node_ids.iter().any(|id| id == "n-preserved"));
        assert!(!biz_after.member_node_ids.iter().any(|id| id == "n-stale"));
        let land_after = db.get_node("n-land").unwrap().unwrap();
        assert_eq!(land_after.chain_dialer, None);
        assert_eq!(land_after.legacy_raw_dialer_proxy(), None);
        let all_nodes = db.list_nodes().unwrap();
        let all_groups = db.list_multi_groups().unwrap();
        let idx = ChainResolutionIndex::new(&all_nodes, &all_groups);
        assert_eq!(
            idx.resolve_effective_target(&land_after),
            None,
            "stripped legacy dialer-proxy must leave zero live chain edges"
        );

        // Part 2: Creating a brand-new default group ("默认路线") must project `(id, name)` into
        // `DefaultGroupCycleGuard` before picking members so pre-existing legacy nodes pointing to
        // `"默认路线"` (directly or transitively) are excluded without mutating untouched old rows.
        let db2 = Storage::open_in_memory().unwrap();
        db2.upsert_subscription(&SubscriptionRecord {
            id: "sub-def".to_owned(),
            name: "DefaultNamespaceSub".to_owned(),
            ..Default::default()
        })
        .unwrap();
        let plain_hk = ProxyNode {
            id: "plain-hk".to_owned(),
            sub_id: "sub-def".to_owned(),
            name: "PlainHK".to_owned(),
            protocol: "trojan".to_owned(),
            server: "plain.example.invalid".to_owned(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let legacy_direct_ref = ProxyNode {
            id: "legacy-def".to_owned(),
            sub_id: "sub-def".to_owned(),
            name: "LegacyDefRef".to_owned(),
            protocol: "trojan".to_owned(),
            server: "legacy-def.example.invalid".to_owned(),
            port: 8443,
            enabled: true,
            raw_config: serde_json::json!({ "dialer-proxy": "默认路线" }),
            ..Default::default()
        };
        let helper_relay = MultiGroup {
            id: "g-helper".to_owned(),
            name: "HelperRelay".to_owned(),
            member_node_ids: vec!["legacy-def".to_owned()],
            active_node_id: Some("legacy-def".to_owned()),
            ..Default::default()
        };
        let indirect_ref = ProxyNode {
            id: "indirect-def".to_owned(),
            sub_id: "sub-def".to_owned(),
            name: "IndirectDefRef".to_owned(),
            protocol: "trojan".to_owned(),
            server: "indirect-def.example.invalid".to_owned(),
            port: 8443,
            enabled: true,
            chain_dialer: Some(ChainDialerTarget::Group {
                group_id: "g-helper".to_owned(),
            }),
            ..Default::default()
        };
        db2.upsert_node(&plain_hk).unwrap();
        db2.upsert_node(&legacy_direct_ref).unwrap();
        db2.upsert_multi_group_with_backfill_scope(&helper_relay, Some(&HashSet::new()))
            .unwrap();
        db2.upsert_node(&indirect_ref).unwrap();

        let new_default_id = db2.ensure_default_group_if_empty().unwrap().unwrap();
        let created = db2.get_multi_group(&new_default_id).unwrap().unwrap();
        assert_eq!(created.name, "默认路线");
        assert_eq!(created.member_node_ids, vec!["plain-hk".to_owned()]);
        assert_eq!(created.active_node_id.as_deref(), Some("plain-hk"));
        // Pre-existing untouched node retains its raw_config without unauthorized mutation.
        assert_eq!(
            db2.get_node("legacy-def")
                .unwrap()
                .unwrap()
                .legacy_raw_dialer_proxy(),
            Some("默认路线")
        );
    }

    #[test]
    fn update_multi_group_runtime_and_checked_upsert_block_dynamic_pool_fallback_cycle() {
        let db = Storage::open_in_memory().unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-dyn-cyc".to_owned(),
            name: "DynCycSub".to_owned(),
            ..Default::default()
        })
        .unwrap();

        let front = ProxyNode {
            id: "front-1".to_owned(),
            sub_id: "sub-dyn-cyc".to_owned(),
            name: "Front-1".to_owned(),
            protocol: "trojan".to_owned(),
            server: "front1.example.invalid".to_owned(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let safe_backup = ProxyNode {
            id: "safe-2".to_owned(),
            sub_id: "sub-dyn-cyc".to_owned(),
            name: "Safe-2".to_owned(),
            protocol: "trojan".to_owned(),
            server: "safe2.example.invalid".to_owned(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let landing = ProxyNode {
            id: "landing-1".to_owned(),
            sub_id: "sub-dyn-cyc".to_owned(),
            name: "Landing-1".to_owned(),
            protocol: "trojan".to_owned(),
            server: "landing1.example.invalid".to_owned(),
            port: 8443,
            enabled: true,
            chain_dialer: Some(ChainDialerTarget::Group {
                group_id: "front-pool".to_owned(),
            }),
            ..Default::default()
        };
        db.upsert_node(&front).unwrap();
        db.upsert_node(&safe_backup).unwrap();
        db.upsert_node(&landing).unwrap();

        let front_pool = MultiGroup {
            id: "front-pool".to_owned(),
            name: "FrontPool".to_owned(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["front-1".to_owned()],
            active_node_id: Some("front-1".to_owned()),
            fallback_pool_id: Some("dyn-pool".to_owned()),
            ..Default::default()
        };
        let mut dyn_pool = MultiGroup {
            id: "dyn-pool".to_owned(),
            name: "DynPool".to_owned(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: Vec::new(),
            active_node_id: Some("front-1".to_owned()),
            ..Default::default()
        };
        db.upsert_multi_group_with_backfill_scope(&front_pool, Some(&HashSet::new()))
            .unwrap();
        db.upsert_multi_group_checked_with_backfill_scope(&dyn_pool, Some(&HashSet::new()))
            .expect("initial acyclic dynamic pool upsert must succeed");

        // 1. Valid acyclic runtime switch persists cleanly.
        assert!(
            db.update_multi_group_runtime(
                "dyn-pool",
                Some("safe-2"),
                &MultiGroupState::Healthy,
                None,
            )
            .expect("valid acyclic runtime update must succeed")
        );
        assert_eq!(
            db.get_multi_group("dyn-pool")
                .unwrap()
                .unwrap()
                .active_node_id
                .as_deref(),
            Some("safe-2")
        );

        // 2. Runtime switch closing `landing-1 -> front-pool -fallback-> dyn-pool -> landing-1`
        //    must be rejected inside the transaction without mutating SQLite.
        let rt_err = db
            .update_multi_group_runtime(
                "dyn-pool",
                Some("landing-1"),
                &MultiGroupState::Healthy,
                None,
            )
            .expect_err("cyclic dynamic pool runtime update must be blocked");
        assert!(matches!(rt_err, CatError::Validation(_)));
        assert_eq!(
            db.get_multi_group("dyn-pool")
                .unwrap()
                .unwrap()
                .active_node_id
                .as_deref(),
            Some("safe-2")
        );

        // 3. Checked transactional upsert must likewise reject the cross-layer cycle and leave DB intact.
        dyn_pool.active_node_id = Some("landing-1".to_owned());
        let upsert_err = db
            .upsert_multi_group_checked_with_backfill_scope(&dyn_pool, Some(&HashSet::new()))
            .expect_err("checked upsert closing cross-layer fallback cycle must be blocked");
        assert!(matches!(upsert_err, CatError::Validation(_)));
        assert_eq!(
            db.get_multi_group("dyn-pool")
                .unwrap()
                .unwrap()
                .active_node_id
                .as_deref(),
            Some("safe-2")
        );

        // 4. Switching back to an acyclic node or clearing `active_node_id` succeeds cleanly.
        dyn_pool.active_node_id = Some("front-1".to_owned());
        db.upsert_multi_group_checked_with_backfill_scope(&dyn_pool, Some(&HashSet::new()))
            .expect("valid acyclic checked upsert must succeed");
        assert_eq!(
            db.get_multi_group("dyn-pool")
                .unwrap()
                .unwrap()
                .active_node_id
                .as_deref(),
            Some("front-1")
        );
        assert!(
            db.update_multi_group_runtime("dyn-pool", None, &MultiGroupState::Healthy, None)
                .expect("clearing active_node_id must succeed")
        );
        assert_eq!(
            db.get_multi_group("dyn-pool")
                .unwrap()
                .unwrap()
                .active_node_id,
            None
        );
    }

    #[test]
    fn ensure_default_group_never_mutates_empty_manual_group() {
        let db = Storage::open_in_memory().unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-manual-empty".to_owned(),
            name: "ManualEmptySub".to_owned(),
            ..Default::default()
        })
        .unwrap();

        let n1 = ProxyNode {
            id: "n-1".to_owned(),
            sub_id: "sub-manual-empty".to_owned(),
            name: "JP-01".to_owned(),
            protocol: "trojan".to_owned(),
            server: "jp1.example.invalid".to_owned(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let n2 = ProxyNode {
            id: "n-2".to_owned(),
            sub_id: "sub-manual-empty".to_owned(),
            name: "SG-02".to_owned(),
            protocol: "trojan".to_owned(),
            server: "sg2.example.invalid".to_owned(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        db.upsert_node(&n1).unwrap();
        db.upsert_node(&n2).unwrap();

        let empty_manual = MultiGroup {
            id: "grp-user-manual".to_owned(),
            name: "默认路线".to_owned(),
            mode: MultiGroupMode::Manual,
            member_node_ids: Vec::new(),
            active_node_id: None,
            ..Default::default()
        };
        db.upsert_multi_group_with_backfill_scope(&empty_manual, Some(&HashSet::new()))
            .unwrap();

        let ensured_id = db
            .ensure_default_group_if_empty()
            .expect("ensure_default_group_if_empty must succeed")
            .expect("should create a separate default group instead of mutating empty manual group");
        assert_ne!(
            ensured_id, "grp-user-manual",
            "must never reuse user's empty Manual group"
        );

        let untouched_manual = db
            .get_multi_group("grp-user-manual")
            .unwrap()
            .expect("empty manual group must still exist");
        assert_eq!(untouched_manual.mode, MultiGroupMode::Manual);
        assert!(
            untouched_manual.member_node_ids.is_empty(),
            "empty Manual group member_node_ids must remain untouched"
        );
        assert_eq!(
            untouched_manual.active_node_id, None,
            "empty Manual group active_node_id must remain untouched"
        );

        let created_default = db
            .get_multi_group(&ensured_id)
            .unwrap()
            .expect("newly created default group must exist");
        assert_eq!(created_default.mode, MultiGroupMode::StickyBest);
        assert_eq!(created_default.member_node_ids.len(), 2);
        assert!(created_default.active_node_id.is_some());
    }
}
