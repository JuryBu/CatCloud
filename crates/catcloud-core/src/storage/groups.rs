use super::Storage;
use super::helpers::{
    backfill_legacy_chain_dialers_in_tx, row_to_multi_group, strip_raw_dialer_proxy_in_tx,
    upsert_multi_group_with_conn,
};
use crate::core_adapter::config_compiler::{
    expand_group_match_rule, extract_mihomo_rule_target,
};
use crate::error::CatResult;
use crate::models::{
    AppConfig, ChainDialerTarget, MultiGroup, MultiGroupMode, MultiGroupState, ProxyNode,
    RouteTargetMode,
    pick_smart_default_node_id,
};
use rusqlite::{OptionalExtension, params};
use std::collections::HashSet;

impl Storage {
    // -------------------------------------------------------------------------
    // 5. Multi-Groups CRUD & Runtime State Persistence
    // -------------------------------------------------------------------------

    pub fn upsert_multi_group(&self, group: &MultiGroup) -> CatResult<()> {
        let tx = self.conn.unchecked_transaction()?;
        upsert_multi_group_with_conn(&tx, group)?;
        let _ = backfill_legacy_chain_dialers_in_tx(&tx, None)?;
        tx.commit()?;
        Ok(())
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
            let mut cleared_node_ids: Vec<String> = Vec::new();
            {
                let mut stmt = tx.prepare(
                    "SELECT id FROM nodes WHERE chain_dialer_target = ?1",
                )?;
                let rows = stmt.query_map(params![group_target], |row| row.get::<_, String>(0))?;
                for row in rows {
                    cleared_node_ids.push(row?);
                }
            }
            tx.execute(
                "
                UPDATE nodes
                SET chain_dialer_target = NULL,
                    updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE chain_dialer_target = ?1
                ",
                params![group_target],
            )?;
            if !cleared_node_ids.is_empty() {
                let _ = strip_raw_dialer_proxy_in_tx(&tx, &cleared_node_ids)?;
            }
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

    /// Ensure a usable default business group exists without refilling relay-only groups.
    pub fn ensure_default_group_if_empty(&self) -> CatResult<Option<String>> {
        self.ensure_default_group_with_route_context(None, &HashSet::new())
    }

    pub fn ensure_default_group_with_route_context(
        &self,
        config: Option<&AppConfig>,
        compiled_chain_only_ids: &HashSet<String>,
    ) -> CatResult<Option<String>> {
        let enabled_nodes: Vec<ProxyNode> = self
            .list_nodes()?
            .into_iter()
            .filter(|n| n.enabled)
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
        let member_node_ids: Vec<String> = enabled_nodes.iter().map(|n| n.id.clone()).collect();
        let enabled_id_set: HashSet<&str> = enabled_nodes.iter().map(|n| n.id.as_str()).collect();
        let snaps = self
            .get_probe_snapshots_batch(&member_node_ids, None)
            .unwrap_or_default();
        let active_node_id = pick_smart_default_node_id(&enabled_nodes, Some(&snaps))
            .or_else(|| member_node_ids.first().cloned());

        if !business_groups.is_empty() {
            if business_groups
                .iter()
                .any(|g| g.mode == MultiGroupMode::ConditionalPool || g.dynamic_filter.is_some())
            {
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
}
