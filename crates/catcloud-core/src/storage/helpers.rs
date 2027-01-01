use super::LegacyChainBackfillReport;
use crate::error::{CatError, CatResult};
use crate::models::{
    CHAIN_DIALER_CLEARED_SENTINEL, ChainDialerTarget, ChainResolutionIndex, DynamicFilterSpec,
    FallbackPolicy, LOCAL_CHAIN_CLONES_SUB_ID, LegacyDialerResolveResult, MultiGroup,
    MultiGroupMode, MultiGroupState, NodeSummary, PreAccelRelay, ProbeDefinition, ProbeKind,
    ProbeResultRecord, ProxyNode, SubscriptionKind, SubscriptionRecord, SwitchMode, TriggerRule,
    is_custom_legacy_dialer_proxy_name, strip_raw_dialer_proxy_keys,
    validate_chain_dialer_bindings,
};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

// -----------------------------------------------------------------------------
// Row Mappers & Low-Level Helpers
// -----------------------------------------------------------------------------

pub(super) fn normalize_server_host_key(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

pub(super) fn upsert_node_with_conn(conn: &Connection, node: &ProxyNode) -> CatResult<()> {
    if node.id.trim().is_empty() {
        return Err(CatError::Validation("node id cannot be empty".into()));
    }
    if node.sub_id.trim().is_empty() {
        return Err(CatError::Validation("node sub_id cannot be empty".into()));
    }
    let raw_json = serde_json::to_string(&node.raw_config)?;
    let tags_json = serde_json::to_string(&node.tags)?;
    let chain_dialer_target = node
        .chain_dialer
        .as_ref()
        .filter(|target| target.is_valid())
        .map(ChainDialerTarget::to_db_str);
    conn.execute(
        "
        INSERT INTO nodes (
            id, sub_id, name, protocol, server, port, raw_json,
            region_code, multiplier, is_443_native, preaccel_eligible,
            preaccel_override, tags_json, enabled, entry_is_cn, chain_dialer_target, updated_at
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7,
            ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
            strftime('%Y-%m-%dT%H:%M:%fZ','now')
        )
        ON CONFLICT(id) DO UPDATE SET
            sub_id = excluded.sub_id,
            name = excluded.name,
            protocol = excluded.protocol,
            server = excluded.server,
            port = excluded.port,
            raw_json = excluded.raw_json,
            region_code = excluded.region_code,
            multiplier = excluded.multiplier,
            is_443_native = excluded.is_443_native,
            preaccel_eligible = excluded.preaccel_eligible,
            preaccel_override = excluded.preaccel_override,
            tags_json = excluded.tags_json,
            enabled = excluded.enabled,
            entry_is_cn = CASE
                WHEN nodes.entry_is_cn = 2
                   AND (excluded.entry_is_cn IS NULL OR excluded.entry_is_cn = 1)
                   AND LOWER(RTRIM(RTRIM(LTRIM(TRIM(nodes.server), '['), ']'), '.'))
                     = LOWER(RTRIM(RTRIM(LTRIM(TRIM(excluded.server), '['), ']'), '.'))
                   THEN 2
                WHEN excluded.entry_is_cn IS NOT NULL THEN excluded.entry_is_cn
                WHEN LOWER(RTRIM(RTRIM(LTRIM(TRIM(nodes.server), '['), ']'), '.'))
                   = LOWER(RTRIM(RTRIM(LTRIM(TRIM(excluded.server), '['), ']'), '.'))
                   THEN nodes.entry_is_cn
                ELSE NULL
            END,
            chain_dialer_target = CASE
                WHEN excluded.chain_dialer_target IS NOT NULL THEN excluded.chain_dialer_target
                WHEN TRIM(nodes.chain_dialer_target) = 'none' THEN 'none'
                ELSE excluded.chain_dialer_target
            END,
            updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
        ",
        params![
            node.id,
            node.sub_id,
            node.name,
            node.protocol,
            node.server,
            i64::from(node.port),
            raw_json,
            node.region_code,
            node.multiplier,
            bool_to_int(node.is_443_native),
            bool_to_int(node.preaccel_eligible),
            node.preaccel_override.map(bool_to_int),
            tags_json,
            bool_to_int(node.enabled),
            if node.entry_direct_verified {
                Some(2i64)
            } else {
                node.entry_is_cn.map(bool_to_int)
            },
            chain_dialer_target,
        ],
    )?;
    Ok(())
}

pub(super) fn upsert_probe_definition_with_conn(conn: &Connection, def: &ProbeDefinition) -> CatResult<()> {
    if def.id.trim().is_empty() {
        return Err(CatError::Validation(
            "probe definition id cannot be empty".into(),
        ));
    }
    conn.execute(
        "
        INSERT INTO probe_definitions (
            id, name, kind, target_url, method, expected_status,
            body_regex, payload_bytes, timeout_ms, builtin
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
        ON CONFLICT(id) DO UPDATE SET
            name = excluded.name,
            kind = excluded.kind,
            target_url = excluded.target_url,
            method = excluded.method,
            expected_status = excluded.expected_status,
            body_regex = excluded.body_regex,
            payload_bytes = excluded.payload_bytes,
            timeout_ms = excluded.timeout_ms,
            builtin = excluded.builtin
        ",
        params![
            def.id,
            def.name,
            def.kind.as_str(),
            def.target_url,
            def.method,
            def.expected_status.map(i64::from),
            def.body_regex,
            def.payload_bytes.map(|v| v as i64),
            def.timeout_ms as i64,
            bool_to_int(def.builtin),
        ],
    )?;
    Ok(())
}

pub(super) const MULTI_GROUPS_SELECT_COLUMNS: &str = "id, name, mode, match_rules_json, member_node_ids_json,
               dynamic_filter_json, primary_probe_id, hard_gates_json,
               trigger_rules_json, formula_expr, fallback_policy, fallback_pool_id,
               escalated_since, recover_probe_interval_sec, switch_mode,
               cooldown_sec, hysteresis_pct, active_node_id, state,
               independent_routing, fallback_member_node_ids_json";

pub(super) fn upsert_multi_group_with_conn(conn: &Connection, group: &MultiGroup) -> CatResult<()> {
    if group.id.trim().is_empty() {
        return Err(CatError::Validation("multi_group id cannot be empty".into()));
    }
    let mut normalized_fallback_group = group.clone();
    normalized_fallback_group.normalize_fallback_members();
    let match_rules_json = serde_json::to_string(&group.match_rules)?;
    let member_node_ids_json = serde_json::to_string(&group.member_node_ids)?;
    let fallback_member_node_ids_json =
        serde_json::to_string(&normalized_fallback_group.fallback_member_node_ids)?;
    let dynamic_filter_json = group
        .dynamic_filter
        .as_ref()
        .map(serde_json::to_string)
        .transpose()?;
    let hard_gates_json = serde_json::to_string(&group.hard_gates)?;
    let trigger_rules_json = serde_json::to_string(&group.trigger_rules)?;

    conn.execute(
        "
        INSERT INTO multi_groups (
            id, name, mode, match_rules_json, member_node_ids_json,
            dynamic_filter_json, primary_probe_id, hard_gates_json,
            trigger_rules_json, formula_expr, fallback_policy, fallback_pool_id,
            escalated_since, recover_probe_interval_sec, switch_mode,
            cooldown_sec, hysteresis_pct, active_node_id, state,
            independent_routing, fallback_member_node_ids_json
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
            ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21
        )
        ON CONFLICT(id) DO UPDATE SET
            name = excluded.name,
            mode = excluded.mode,
            match_rules_json = excluded.match_rules_json,
            member_node_ids_json = excluded.member_node_ids_json,
            dynamic_filter_json = excluded.dynamic_filter_json,
            primary_probe_id = excluded.primary_probe_id,
            hard_gates_json = excluded.hard_gates_json,
            trigger_rules_json = excluded.trigger_rules_json,
            formula_expr = excluded.formula_expr,
            fallback_policy = excluded.fallback_policy,
            fallback_pool_id = excluded.fallback_pool_id,
            escalated_since = excluded.escalated_since,
            recover_probe_interval_sec = excluded.recover_probe_interval_sec,
            switch_mode = excluded.switch_mode,
            cooldown_sec = excluded.cooldown_sec,
            hysteresis_pct = excluded.hysteresis_pct,
            active_node_id = excluded.active_node_id,
            state = excluded.state,
            independent_routing = excluded.independent_routing,
            fallback_member_node_ids_json = excluded.fallback_member_node_ids_json
        ",
        params![
            group.id,
            group.name,
            group.mode.as_str(),
            match_rules_json,
            member_node_ids_json,
            dynamic_filter_json,
            group.primary_probe_id,
            hard_gates_json,
            trigger_rules_json,
            group.formula_expr,
            group.fallback_policy.as_str(),
            group.fallback_pool_id,
            group.escalated_since,
            group.recover_probe_interval_sec as i64,
            group.switch_mode.as_str(),
            group.cooldown_sec as i64,
            group.hysteresis_pct,
            group.active_node_id,
            group.state.as_str(),
            bool_to_int(group.independent_routing),
            fallback_member_node_ids_json,
        ],
    )?;
    Ok(())
}

pub(super) fn upsert_preaccel_relay_with_conn(conn: &Connection, relay: &PreAccelRelay) -> CatResult<()> {
    if relay.id.trim().is_empty() {
        return Err(CatError::Validation(
            "preaccel_relay id cannot be empty".into(),
        ));
    }
    let normalized_speed_ref = relay
        .last_speed_ref_node
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    conn.execute(
        "
        INSERT INTO preaccel_relays (
            id, name, provider, region, server, port, protocol,
            password, sni, skip_cert_verify, priority, expires_at,
            enabled, last_probe_ms, last_mbps, last_up_mbps, last_down_mbps,
            supports_ipv6, last_speed_ref_node, last_direct_up_mbps, last_direct_down_mbps
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)
        ON CONFLICT(id) DO UPDATE SET
            name = excluded.name,
            provider = excluded.provider,
            region = excluded.region,
            server = excluded.server,
            port = excluded.port,
            protocol = excluded.protocol,
            password = excluded.password,
            sni = excluded.sni,
            skip_cert_verify = excluded.skip_cert_verify,
            priority = excluded.priority,
            expires_at = excluded.expires_at,
            enabled = excluded.enabled,
            last_probe_ms = excluded.last_probe_ms,
            last_mbps = excluded.last_mbps,
            last_up_mbps = excluded.last_up_mbps,
            last_down_mbps = excluded.last_down_mbps,
            last_direct_up_mbps = excluded.last_direct_up_mbps,
            last_direct_down_mbps = excluded.last_direct_down_mbps,
            supports_ipv6 = excluded.supports_ipv6,
            last_speed_ref_node = CASE
                WHEN excluded.last_speed_ref_node IS NOT NULL THEN excluded.last_speed_ref_node
                WHEN lower(trim(excluded.server)) = lower(trim(preaccel_relays.server))
                 AND excluded.port = preaccel_relays.port
                 AND lower(trim(excluded.protocol)) = lower(trim(preaccel_relays.protocol))
                 AND (
                    excluded.last_up_mbps IS NOT NULL
                    OR excluded.last_down_mbps IS NOT NULL
                    OR excluded.last_mbps IS NOT NULL
                 )
                THEN preaccel_relays.last_speed_ref_node
                ELSE NULL
            END
        ",
        params![
            relay.id,
            relay.name,
            relay.provider,
            relay.region,
            relay.server,
            i64::from(relay.port),
            relay.protocol,
            relay.password,
            relay.sni,
            bool_to_int(relay.skip_cert_verify),
            relay.priority,
            relay.expires_at,
            bool_to_int(relay.enabled),
            relay.last_probe_ms,
            relay.last_mbps,
            relay.last_up_mbps,
            relay.last_down_mbps,
            bool_to_int(relay.supports_ipv6),
            normalized_speed_ref,
            relay.last_direct_up_mbps,
            relay.last_direct_down_mbps,
        ],
    )?;
    Ok(())
}

pub(super) fn delete_ids_not_in_tx(
    tx: &Transaction<'_>,
    table: &str,
    keep_ids: &HashSet<&str>,
) -> CatResult<()> {
    let mut existing_ids: Vec<String> = Vec::new();
    {
        let mut stmt = tx.prepare(&format!("SELECT id FROM {table}"))?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for row in rows {
            existing_ids.push(row?);
        }
    }
    for id in existing_ids {
        if !keep_ids.contains(id.as_str()) {
            tx.execute(&format!("DELETE FROM {table} WHERE id = ?1"), params![id])?;
        }
    }
    Ok(())
}

pub(super) fn seed_builtin_probes_in_tx(tx: &Transaction<'_>) -> CatResult<usize> {
    let builtins = ProbeDefinition::builtin_defaults();
    let mut inserted = 0usize;
    for def in &builtins {
        let changed = tx.execute(
            "
            INSERT OR IGNORE INTO probe_definitions (
                id, name, kind, target_url, method, expected_status,
                body_regex, payload_bytes, timeout_ms, builtin
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            ",
            params![
                def.id,
                def.name,
                def.kind.as_str(),
                def.target_url,
                def.method,
                def.expected_status.map(i64::from),
                def.body_regex,
                def.payload_bytes.map(|v| v as i64),
                def.timeout_ms as i64,
                bool_to_int(def.builtin),
            ],
        )?;
        if changed == 0 {
            match def.id.as_str() {
                // Narrowly migrate known historical default URLs/methods/statuses for built-in AI
                // unlock probes, never overwriting user-customized endpoints.
                "builtin_unlock_claude" => {
                    tx.execute(
                        "
                        UPDATE probe_definitions
                        SET kind = ?2,
                            expected_status = NULL,
                            target_url = ?3,
                            method = ?4
                        WHERE id = ?1
                          AND builtin = 1
                          AND (body_regex IS NULL OR TRIM(body_regex) = '')
                          AND (
                              target_url IN ('https://claude.ai/', 'https://claude.ai')
                              OR (
                                  target_url = ?3
                                  AND (kind != ?2 OR expected_status IS NOT NULL OR method != ?4)
                              )
                          )
                        ",
                        params![def.id, def.kind.as_str(), def.target_url, def.method],
                    )?;
                }
                "builtin_unlock_chatgpt" => {
                    tx.execute(
                        "
                        UPDATE probe_definitions
                        SET kind = ?2,
                            expected_status = NULL,
                            target_url = ?3,
                            method = ?4
                        WHERE id = ?1
                          AND builtin = 1
                          AND (body_regex IS NULL OR TRIM(body_regex) = '')
                          AND (
                              target_url IN (
                                  'https://chatgpt.com/',
                                  'https://chatgpt.com',
                                  'https://chat.openai.com/',
                                  'https://chat.openai.com'
                              )
                              OR (
                                  target_url = ?3
                                  AND (kind != ?2 OR expected_status IS NOT NULL OR method != ?4)
                              )
                          )
                        ",
                        params![def.id, def.kind.as_str(), def.target_url, def.method],
                    )?;
                }
                "builtin_unlock_gemini" => {
                    tx.execute(
                        "
                        UPDATE probe_definitions
                        SET kind = ?2,
                            expected_status = NULL,
                            target_url = ?3,
                            method = ?4
                        WHERE id = ?1
                          AND builtin = 1
                          AND (body_regex IS NULL OR TRIM(body_regex) = '')
                          AND (
                              target_url IN ('https://gemini.google.com/', 'https://gemini.google.com')
                              OR (
                                  target_url = ?3
                                  AND (kind != ?2 OR expected_status IS NOT NULL OR method != ?4)
                              )
                          )
                        ",
                        params![def.id, def.kind.as_str(), def.target_url, def.method],
                    )?;
                }
                // Losslessly upgrade legacy default `builtin_unlock_windsurf` definitions to the
                // semantic Codeium API + dual-source IP purity probe without clobbering user
                // customizations (`body_regex` or custom `target_url`).
                "builtin_unlock_windsurf" => {
                    tx.execute(
                        "
                        UPDATE probe_definitions
                        SET name = ?2,
                            kind = ?3,
                            expected_status = NULL,
                            target_url = ?4,
                            method = ?5,
                            timeout_ms = CASE WHEN timeout_ms < ?6 THEN ?6 ELSE timeout_ms END
                        WHERE id = ?1
                          AND builtin = 1
                          AND (body_regex IS NULL OR TRIM(body_regex) = '')
                          AND (
                              target_url IN (
                                  'https://windsurf.com',
                                  'https://windsurf.com/',
                                  'https://codeium.com',
                                  'https://codeium.com/'
                              )
                              OR (
                                  target_url = ?4
                                  AND (kind != ?3 OR expected_status IS NOT NULL OR method != ?5)
                              )
                          )
                        ",
                        params![
                            def.id,
                            def.name,
                            def.kind.as_str(),
                            def.target_url,
                            def.method,
                            def.timeout_ms as i64,
                        ],
                    )?;
                }
                // Upgrade legacy default `builtin_upload` from 512 KiB to 2 MiB so stage-2 sustained
                // upload benchmarking runs cleanly (bypassing short-burst token buckets) without
                // overwriting user-customized upload URLs or custom payload sizes.
                "builtin_upload" => {
                    if let Some(target_bytes) = def.payload_bytes {
                        tx.execute(
                            "
                            UPDATE probe_definitions
                            SET payload_bytes = ?2
                            WHERE id = ?1
                              AND builtin = 1
                              AND target_url = ?3
                              AND payload_bytes = 524288
                            ",
                            params![def.id, target_bytes as i64, def.target_url],
                        )?;
                    }
                }
                _ => {}
            }
        }
        inserted += changed;
    }
    Ok(inserted)
}

pub(super) fn pick_earlier_expiry(a: Option<&str>, b: Option<&str>) -> Option<String> {
    fn clean(v: Option<&str>) -> Option<&str> {
        v.map(str::trim).filter(|s| !s.is_empty())
    }
    match (clean(a), clean(b)) {
        (None, None) => None,
        (Some(x), None) => Some(x.to_string()),
        (None, Some(y)) => Some(y.to_string()),
        (Some(x), Some(y)) => {
            match (
                chrono::DateTime::parse_from_rfc3339(x),
                chrono::DateTime::parse_from_rfc3339(y),
            ) {
                (Ok(dx), Ok(dy)) => {
                    if dx <= dy {
                        Some(x.to_string())
                    } else {
                        Some(y.to_string())
                    }
                }
                _ => Some(if x <= y { x } else { y }.to_string()),
            }
        }
    }
}

/// Normalize parseable RFC 3339 timestamps into fixed-width UTC microsecond strings
/// (`YYYY-MM-DDTHH:MM:SS.ffffffZ`) so SQLite `ORDER BY tested_at DESC` lexicographical
/// ordering is 100% isomorphic to UTC instant ordering across mixed timezones/precisions.
pub(super) fn normalize_tested_at_for_storage(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(trimmed) {
        dt.with_timezone(&chrono::Utc)
            .to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
    } else {
        raw.to_string()
    }
}

pub(super) fn insert_probe_result_with_conn(conn: &Connection, rec: &ProbeResultRecord) -> CatResult<i64> {
    let unlocked_map_json = serde_json::to_string(&rec.unlocked_map)?;
    let normalized_tested_at = normalize_tested_at_for_storage(&rec.tested_at);
    conn.execute(
        "
        INSERT INTO probe_results (
            node_id, probe_id, tested_at, ok, latency_ms, jitter_ms, loss_pct,
            up_mbps, down_mbps, cf_loc, yt_gl, google_clean, keepalive_60s_ok,
            unlocked_map_json, detail, ip_clean, ip_risk_level, ip_asn, ip_risk_flags
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)
        ",
        params![
            rec.node_id,
            rec.probe_id,
            normalized_tested_at,
            bool_to_int(rec.ok),
            rec.latency_ms,
            rec.jitter_ms,
            rec.loss_pct,
            rec.up_mbps,
            rec.down_mbps,
            rec.cf_loc,
            rec.yt_gl,
            rec.google_clean.map(bool_to_int),
            rec.keepalive_60s_ok.map(bool_to_int),
            unlocked_map_json,
            rec.detail,
            rec.ip_clean.map(bool_to_int),
            rec.ip_risk_level,
            rec.ip_asn,
            rec.ip_risk_flags,
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

pub(super) fn row_to_subscription(row: &Row<'_>) -> rusqlite::Result<SubscriptionRecord> {
    let kind_str: String = row.get(2)?;
    let refresh_interval: i64 = row.get(4)?;
    let used: i64 = row.get(5)?;
    let total: i64 = row.get(6)?;
    let enabled: i64 = row.get(11)?;
    let traffic_updated_at: Option<String> = row.get(12)?;
    let traffic_error: Option<String> = row.get(13)?;
    let nodes_locked: i64 = row.get(14)?;
    Ok(SubscriptionRecord {
        id: row.get(0)?,
        name: row.get(1)?,
        kind: SubscriptionKind::from_db_str(&kind_str),
        url_or_cmd: row.get(3)?,
        refresh_interval_sec: refresh_interval.max(0) as u64,
        traffic_used_bytes: used.max(0) as u64,
        traffic_total_bytes: total.max(0) as u64,
        expires_at: row.get(7)?,
        etag: row.get(8)?,
        last_ok_at: row.get(9)?,
        last_error: row.get(10)?,
        enabled: enabled != 0,
        traffic_updated_at,
        traffic_error,
        nodes_locked: nodes_locked != 0,
    })
}

pub(super) fn row_to_node(row: &Row<'_>) -> rusqlite::Result<ProxyNode> {
    let port_i64: i64 = row.get(5)?;
    let raw_json_str: String = row.get(6)?;
    let raw_config: serde_json::Value =
        serde_json::from_str(&raw_json_str).unwrap_or_else(|_| serde_json::json!({}));
    let is_443: i64 = row.get(9)?;
    let preaccel_eligible: i64 = row.get(10)?;
    let preaccel_override: Option<i64> = row.get(11)?;
    let tags_str: String = row.get(12)?;
    let tags: Vec<String> = serde_json::from_str(&tags_str).unwrap_or_default();
    let enabled: i64 = row.get(13)?;
    let entry_is_cn: Option<i64> = row.get(14)?;
    let chain_dialer_raw: Option<String> = row.get(15)?;
    let chain_dialer = chain_dialer_raw
        .as_deref()
        .and_then(ChainDialerTarget::from_db_str);

    Ok(ProxyNode {
        id: row.get(0)?,
        sub_id: row.get(1)?,
        name: row.get(2)?,
        protocol: row.get(3)?,
        server: row.get(4)?,
        port: u16::try_from(port_i64).unwrap_or(0),
        raw_config,
        region_code: row.get(7)?,
        multiplier: row.get(8)?,
        is_443_native: is_443 != 0,
        entry_is_cn: entry_is_cn.map(|v| v != 0),
        entry_direct_verified: entry_is_cn == Some(2),
        preaccel_eligible: preaccel_eligible != 0,
        preaccel_override: preaccel_override.map(|v| v != 0),
        affinity_relay_ids: Vec::new(),
        chain_dialer,
        tags,
        enabled: enabled != 0,
    })
}

pub(super) fn row_to_node_summary(row: &Row<'_>) -> rusqlite::Result<NodeSummary> {
    let port_i64: i64 = row.get(5)?;
    let is_443: i64 = row.get(8)?;
    let preaccel_eligible: i64 = row.get(9)?;
    let preaccel_override: Option<i64> = row.get(10)?;
    let enabled: i64 = row.get(11)?;
    let entry_is_cn: Option<i64> = row.get(13)?;
    let chain_dialer_raw: Option<String> = row.get(14)?;
    let chain_dialer = chain_dialer_raw
        .as_deref()
        .and_then(ChainDialerTarget::from_db_str);
    let legacy_dialer_raw: Option<String> = row.get(15)?;
    let legacy_dialer_proxy = if chain_dialer.is_none() {
        legacy_dialer_raw.and_then(|raw| {
            let trimmed = raw.trim();
            is_custom_legacy_dialer_proxy_name(trimmed).then(|| trimmed.to_string())
        })
    } else {
        None
    };

    Ok(NodeSummary {
        id: row.get(0)?,
        sub_id: row.get(1)?,
        name: row.get(2)?,
        protocol: row.get(3)?,
        server: row.get(4)?,
        port: u16::try_from(port_i64).unwrap_or(0),
        region_code: row.get(6)?,
        multiplier: row.get(7)?,
        is_443_native: is_443 != 0,
        entry_is_cn: entry_is_cn.map(|v| v != 0),
        entry_direct_verified: entry_is_cn == Some(2),
        preaccel_eligible: preaccel_eligible != 0,
        preaccel_override: preaccel_override.map(|v| v != 0),
        affinity_relay_ids: Vec::new(),
        chain_dialer,
        legacy_dialer_proxy,
        enabled: enabled != 0,
        raw_ip_version: row.get(12)?,
    })
}

pub(super) fn row_to_probe_def(row: &Row<'_>) -> rusqlite::Result<ProbeDefinition> {
    let kind_str: String = row.get(2)?;
    let expected_status: Option<i64> = row.get(5)?;
    let payload_bytes: Option<i64> = row.get(7)?;
    let timeout_ms: i64 = row.get(8)?;
    let builtin: i64 = row.get(9)?;
    Ok(ProbeDefinition {
        id: row.get(0)?,
        name: row.get(1)?,
        kind: ProbeKind::from_db_str(&kind_str),
        target_url: row.get(3)?,
        method: row.get(4)?,
        expected_status: expected_status.and_then(|v| u16::try_from(v).ok()),
        body_regex: row.get(6)?,
        payload_bytes: payload_bytes.map(|v| v.max(0) as u64),
        timeout_ms: timeout_ms.max(0) as u64,
        builtin: builtin != 0,
    })
}

pub(super) fn row_to_probe_result(row: &Row<'_>) -> rusqlite::Result<ProbeResultRecord> {
    let ok: i64 = row.get(3)?;
    let google_clean: Option<i64> = row.get(11)?;
    let keepalive: Option<i64> = row.get(12)?;
    let unlocked_json: String = row.get(13)?;
    let unlocked_map: HashMap<String, bool> =
        serde_json::from_str(&unlocked_json).unwrap_or_default();
    let ip_clean: Option<i64> = row.get(15)?;

    Ok(ProbeResultRecord {
        node_id: row.get(0)?,
        probe_id: row.get(1)?,
        tested_at: row.get(2)?,
        ok: ok != 0,
        latency_ms: row.get(4)?,
        jitter_ms: row.get(5)?,
        loss_pct: row.get(6)?,
        up_mbps: row.get(7)?,
        down_mbps: row.get(8)?,
        cf_loc: row.get(9)?,
        yt_gl: row.get(10)?,
        google_clean: google_clean.map(|v| v != 0),
        keepalive_60s_ok: keepalive.map(|v| v != 0),
        unlocked_map,
        detail: row.get(14)?,
        ip_clean: ip_clean.map(|v| v != 0),
        ip_risk_level: row.get(16)?,
        ip_asn: row.get(17)?,
        ip_risk_flags: row.get(18)?,
    })
}

pub(super) fn row_to_multi_group(row: &Row<'_>) -> rusqlite::Result<MultiGroup> {
    let mode_str: String = row.get(2)?;
    let match_rules_str: String = row.get(3)?;
    let member_ids_str: String = row.get(4)?;
    let dynamic_filter_str: Option<String> = row.get(5)?;
    let hard_gates_str: String = row.get(7)?;
    let trigger_rules_str: String = row.get(8)?;
    let fallback_str: String = row.get(10)?;
    let recover_sec: i64 = row.get(13)?;
    let switch_str: String = row.get(14)?;
    let cooldown_sec: i64 = row.get(15)?;
    let state_str: String = row.get(18)?;
    let independent_routing: i64 = row.get(19)?;
    let fallback_member_ids_str: String = row.get(20)?;

    let dynamic_filter: Option<DynamicFilterSpec> = dynamic_filter_str
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok());
    let trigger_rules: Vec<TriggerRule> =
        serde_json::from_str(&trigger_rules_str).unwrap_or_default();

    let group_id: String = row.get(0)?;
    let fallback_member_node_ids: Vec<String> = if fallback_member_ids_str.trim().is_empty() {
        Vec::new()
    } else {
        match serde_json::from_str::<Vec<String>>(&fallback_member_ids_str) {
            Ok(parsed) => parsed,
            Err(err) => {
                tracing::warn!(
                    group_id = %group_id,
                    error = %err,
                    "corrupted fallback_member_node_ids_json in multi_groups; degrading to empty list"
                );
                Vec::new()
            }
        }
    };

    let mut group = MultiGroup {
        id: group_id,
        name: row.get(1)?,
        mode: MultiGroupMode::from_db_str(&mode_str),
        match_rules: serde_json::from_str(&match_rules_str).unwrap_or_default(),
        member_node_ids: serde_json::from_str(&member_ids_str).unwrap_or_default(),
        fallback_member_node_ids,
        dynamic_filter,
        primary_probe_id: row.get(6)?,
        hard_gates: serde_json::from_str(&hard_gates_str).unwrap_or_default(),
        trigger_rules,
        formula_expr: row.get(9)?,
        fallback_policy: FallbackPolicy::from_db_str(&fallback_str),
        fallback_pool_id: row.get(11)?,
        escalated_since: row.get(12)?,
        recover_probe_interval_sec: recover_sec.max(0) as u64,
        switch_mode: SwitchMode::from_db_str(&switch_str),
        cooldown_sec: cooldown_sec.max(0) as u64,
        hysteresis_pct: row.get(16)?,
        active_node_id: row.get(17)?,
        state: MultiGroupState::from_db_str(&state_str),
        independent_routing: independent_routing != 0,
    };
    group.normalize_fallback_members();
    Ok(group)
}

pub(super) fn ensure_column_exists(
    tx: &Transaction<'_>,
    table: &str,
    column: &str,
    col_def: &str,
) -> CatResult<()> {
    let mut stmt = tx.prepare(&format!("PRAGMA table_info({table});"))?;
    let mut rows = stmt.query([])?;
    let mut exists = false;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name.eq_ignore_ascii_case(column) {
            exists = true;
            break;
        }
    }
    drop(rows);
    drop(stmt);
    if !exists {
        tx.execute(
            &format!("ALTER TABLE {table} ADD COLUMN {column} {col_def};"),
            [],
        )?;
    }
    Ok(())
}

pub(super) fn row_to_preaccel_relay(row: &Row<'_>) -> rusqlite::Result<PreAccelRelay> {
    let port_i64: i64 = row.get(5)?;
    let skip_cert: i64 = row.get(9)?;
    let enabled: i64 = row.get(12)?;
    let supports_ipv6: i64 = row.get(17)?;
    Ok(PreAccelRelay {
        id: row.get(0)?,
        name: row.get(1)?,
        provider: row.get(2)?,
        region: row.get(3)?,
        server: row.get(4)?,
        port: u16::try_from(port_i64).unwrap_or(443),
        protocol: row.get(6)?,
        password: row.get(7)?,
        sni: row.get(8)?,
        skip_cert_verify: skip_cert != 0,
        priority: row.get(10)?,
        expires_at: row.get(11)?,
        enabled: enabled != 0,
        last_probe_ms: row.get(13)?,
        last_mbps: row.get(14)?,
        last_up_mbps: row.get(15)?,
        last_down_mbps: row.get(16)?,
        last_direct_up_mbps: row.get(19)?,
        last_direct_down_mbps: row.get(20)?,
        supports_ipv6: supports_ipv6 != 0,
        last_speed_ref_node: row.get(18)?,
    })
}

pub(super) fn bool_to_int(v: bool) -> i64 {
    if v { 1 } else { 0 }
}

pub(super) fn load_nodes_for_subscription_in_tx(
    tx: &Connection,
    sub_id: &str,
) -> CatResult<Vec<ProxyNode>> {
    let mut stmt = tx.prepare(
        "
        SELECT id, sub_id, name, protocol, server, port, raw_json,
               region_code, multiplier, is_443_native, preaccel_eligible,
               preaccel_override, tags_json, enabled, entry_is_cn, chain_dialer_target
        FROM nodes
        WHERE sub_id = ?1
        ORDER BY id ASC
        ",
    )?;
    let rows = stmt.query_map(params![sub_id], row_to_node)?;
    let mut nodes = Vec::new();
    for row in rows {
        nodes.push(row?);
    }
    Ok(nodes)
}

pub(super) fn load_foreign_node_ids_in_tx(
    tx: &Connection,
    sub_id: &str,
) -> CatResult<HashSet<String>> {
    let mut stmt = tx.prepare("SELECT id FROM nodes WHERE sub_id != ?1")?;
    let rows = stmt.query_map(params![sub_id], |r| r.get::<_, String>(0))?;
    let mut ids = HashSet::new();
    for row in rows {
        ids.insert(row?);
    }
    Ok(ids)
}

pub(super) fn allocate_unique_node_id(
    target_sub_id: &str,
    fingerprint: &str,
    occupied_ids: &mut HashSet<String>,
) -> String {
    let mut attempt = 0u32;
    loop {
        let mut hasher = Sha256::new();
        hasher.update(target_sub_id.as_bytes());
        hasher.update(b"\x1f");
        hasher.update(fingerprint.as_bytes());
        if attempt > 0 {
            hasher.update(b"\x1f");
            hasher.update(attempt.to_string().as_bytes());
        }
        let digest = hex::encode(hasher.finalize());
        let candidate = format!("node_{}", &digest[..16]);
        if occupied_ids.insert(candidate.clone()) {
            return candidate;
        }
        attempt = attempt.saturating_add(1);
    }
}

/// Migrate latest per-probe `probe_results` rows from `from_node_id` to `to_node_id`
/// whenever `to_node_id` lacks a result for that `probe_id` or `from_node_id`'s latest
/// `tested_at` timestamp is strictly newer.
pub(super) fn migrate_newer_probe_results_in_tx(
    tx: &Connection,
    from_node_id: &str,
    to_node_id: &str,
) -> CatResult<()> {
    if from_node_id == to_node_id {
        return Ok(());
    }

    let mut latest_from: Vec<(i64, String, String)> = Vec::new();
    {
        let mut stmt = tx.prepare(
            "
            SELECT id, probe_id, tested_at
            FROM (
                SELECT id, probe_id, tested_at,
                       ROW_NUMBER() OVER (
                           PARTITION BY probe_id
                           ORDER BY tested_at DESC, id DESC
                       ) AS rn
                FROM probe_results
                WHERE node_id = ?1
            )
            WHERE rn = 1
            ",
        )?;
        let rows = stmt.query_map(params![from_node_id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            latest_from.push(row?);
        }
    }

    for (from_row_id, probe_id, from_tested_at) in latest_from {
        let to_latest_tested_at: Option<String> = tx
            .query_row(
                "
                SELECT tested_at
                FROM probe_results
                WHERE node_id = ?1 AND probe_id = ?2
                ORDER BY tested_at DESC, id DESC
                LIMIT 1
                ",
                params![to_node_id, probe_id],
                |r| r.get(0),
            )
            .optional()?;

        let should_replace = match to_latest_tested_at.as_deref() {
            None => true,
            Some(existing_ts) => {
                normalize_tested_at_for_storage(&from_tested_at)
                    > normalize_tested_at_for_storage(existing_ts)
            }
        };
        if should_replace {
            tx.execute(
                "DELETE FROM probe_results WHERE node_id = ?1 AND probe_id = ?2",
                params![to_node_id, probe_id],
            )?;
            tx.execute(
                "UPDATE probe_results SET node_id = ?1 WHERE id = ?2",
                params![to_node_id, from_row_id],
            )?;
        }
    }

    // Preserve 24-hour runtime instability records across node ID remapping (subscription refresh /
    // deduplication / merge) before `DELETE FROM nodes` triggers `ON DELETE CASCADE`.
    let target_exists: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM nodes WHERE id = ?1)",
            params![to_node_id],
            |r| r.get::<_, i64>(0),
        )
        .map(|v| v != 0)?;
    if target_exists {
        tx.execute(
            "UPDATE node_instability_events SET node_id = ?2 WHERE node_id = ?1",
            params![from_node_id, to_node_id],
        )?;
    }

    Ok(())
}

pub(super) fn load_node_ids_for_subscription_in_tx(
    tx: &Connection,
    sub_id: &str,
) -> CatResult<HashSet<String>> {
    let mut stmt = tx.prepare("SELECT id FROM nodes WHERE sub_id = ?1")?;
    let rows = stmt.query_map(params![sub_id], |row| row.get::<_, String>(0))?;
    let mut ids = HashSet::new();
    for r in rows {
        ids.insert(r?);
    }
    Ok(ids)
}

pub(super) fn load_all_node_ids_in_tx(tx: &Connection) -> CatResult<HashSet<String>> {
    let mut stmt = tx.prepare("SELECT id FROM nodes")?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
    let mut ids = HashSet::new();
    for r in rows {
        ids.insert(r?);
    }
    Ok(ids)
}

pub(super) fn load_all_nodes_in_tx(tx: &Connection) -> CatResult<Vec<ProxyNode>> {
    let mut stmt = tx.prepare(
        "
        SELECT id, sub_id, name, protocol, server, port, raw_json,
               region_code, multiplier, is_443_native, preaccel_eligible,
               preaccel_override, tags_json, enabled, entry_is_cn, chain_dialer_target
        FROM nodes
        ORDER BY id ASC
        ",
    )?;
    let rows = stmt.query_map([], row_to_node)?;
    let mut nodes = Vec::new();
    for row in rows {
        nodes.push(row?);
    }
    Ok(nodes)
}

pub(super) fn load_all_multi_groups_in_tx(tx: &Connection) -> CatResult<Vec<MultiGroup>> {
    let sql = format!(
        "SELECT {MULTI_GROUPS_SELECT_COLUMNS} FROM multi_groups ORDER BY id ASC"
    );
    let mut stmt = tx.prepare(&sql)?;
    let rows = stmt.query_map([], row_to_multi_group)?;
    let mut groups = Vec::new();
    for row in rows {
        groups.push(row?);
    }
    Ok(groups)
}

pub(super) fn remap_multi_groups_in_tx(
    tx: &Connection,
    id_remap: &HashMap<String, String>,
    removed_unmapped_ids: &HashSet<String>,
    sub_id_replace: Option<(&str, &str)>,
    removed_sub_id: Option<&str>,
    live_node_ids: Option<&HashSet<String>>,
) -> CatResult<()> {
    let mut groups: Vec<MultiGroup> = Vec::new();
    {
        let sql = format!("SELECT {MULTI_GROUPS_SELECT_COLUMNS} FROM multi_groups");
        let mut stmt = tx.prepare(&sql)?;
        let rows = stmt.query_map([], row_to_multi_group)?;
        for r in rows {
            groups.push(r?);
        }
    }

    let mut remapped_group_ids: HashSet<String> = HashSet::new();

    for group in groups {
        let mut hit_id_remap = false;
        let mut new_members = Vec::with_capacity(group.member_node_ids.len());
        let mut seen_members: HashSet<String> = HashSet::with_capacity(group.member_node_ids.len());
        // Track resolved IDs that inherited a primary (non-fallback) seat so many-to-one
        // remaps colliding an old primary and an old fallback strictly preserve primary status.
        let mut primary_resolved_ids: HashSet<String> = HashSet::new();
        for mid in &group.member_node_ids {
            let was_fallback = group.is_fallback_member(mid);
            let resolved = if let Some(mapped) = id_remap.get(mid) {
                hit_id_remap = true;
                mapped.as_str()
            } else if removed_unmapped_ids.contains(mid) {
                continue;
            } else {
                mid.as_str()
            };
            if let Some(live) = live_node_ids {
                if !live.contains(resolved) {
                    continue;
                }
            }
            let resolved_trimmed = resolved.trim();
            if resolved_trimmed.is_empty() {
                continue;
            }
            if !was_fallback {
                primary_resolved_ids.insert(resolved_trimmed.to_string());
            }
            if seen_members.insert(resolved_trimmed.to_string()) {
                new_members.push(resolved_trimmed.to_string());
            }
        }

        let mut new_fallback_members = Vec::with_capacity(group.fallback_member_node_ids.len());
        let mut seen_fallback: HashSet<String> =
            HashSet::with_capacity(group.fallback_member_node_ids.len());
        for fid in &group.fallback_member_node_ids {
            let resolved = if let Some(mapped) = id_remap.get(fid) {
                hit_id_remap = true;
                mapped.as_str()
            } else if removed_unmapped_ids.contains(fid) {
                continue;
            } else {
                fid.as_str()
            };
            if let Some(live) = live_node_ids {
                if !live.contains(resolved) {
                    continue;
                }
            }
            let resolved_trimmed = resolved.trim();
            if resolved_trimmed.is_empty()
                || !seen_members.contains(resolved_trimmed)
                || primary_resolved_ids.contains(resolved_trimmed)
            {
                continue;
            }
            if seen_fallback.insert(resolved_trimmed.to_string()) {
                new_fallback_members.push(resolved_trimmed.to_string());
            }
        }

        let new_active = match group.active_node_id.as_deref() {
            Some(cur) => {
                let candidate = if let Some(mapped) = id_remap.get(cur) {
                    hit_id_remap = true;
                    Some(mapped.as_str())
                } else if removed_unmapped_ids.contains(cur) {
                    None
                } else {
                    Some(cur)
                };
                candidate
                    .filter(|resolved| live_node_ids.map_or(true, |live| live.contains(*resolved)))
                    .map(str::to_string)
            }
            None => None,
        };

        let mut new_dynamic_filter = group.dynamic_filter.clone();
        if let Some(df) = new_dynamic_filter.as_mut() {
            if let Some((src_sub, dst_sub)) = sub_id_replace {
                let mut updated_sub_ids = Vec::with_capacity(df.sub_ids.len());
                let mut seen_subs: HashSet<String> = HashSet::with_capacity(df.sub_ids.len());
                for sid in &df.sub_ids {
                    let resolved = if sid == src_sub { dst_sub } else { sid.as_str() };
                    if seen_subs.insert(resolved.to_string()) {
                        updated_sub_ids.push(resolved.to_string());
                    }
                }
                df.sub_ids = updated_sub_ids;
            }
            if let Some(del_sub) = removed_sub_id {
                df.sub_ids.retain(|sid| sid != del_sub);
            }
        }

        let members_or_active_changed =
            new_members != group.member_node_ids || new_active != group.active_node_id;
        let fallback_changed = new_fallback_members != group.fallback_member_node_ids;
        if members_or_active_changed
            || fallback_changed
            || new_dynamic_filter != group.dynamic_filter
        {
            let member_json = serde_json::to_string(&new_members)?;
            let fallback_json = serde_json::to_string(&new_fallback_members)?;
            let df_json = new_dynamic_filter
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?;
            tx.execute(
                "
                UPDATE multi_groups
                SET member_node_ids_json = ?2,
                    active_node_id = ?3,
                    dynamic_filter_json = ?4,
                    fallback_member_node_ids_json = ?5
                WHERE id = ?1
                ",
                params![group.id, member_json, new_active, df_json, fallback_json],
            )?;
            if hit_id_remap && members_or_active_changed {
                remapped_group_ids.insert(group.id.clone());
            }
        }
    }

    if !remapped_group_ids.is_empty() {
        let all_nodes = load_all_nodes_in_tx(tx)?;
        let all_groups = load_all_multi_groups_in_tx(tx)?;
        for grp in &all_groups {
            if remapped_group_ids.contains(&grp.id) {
                if let Err(detail) =
                    crate::models::validate_group_chain_safety(&all_nodes, &all_groups, grp)
                {
                    tracing::warn!(
                        group_id = %grp.id,
                        detail = %detail,
                        "remap_multi_groups_in_tx 终态图安全校验未通过，触发事务原子回滚"
                    );
                    return Err(CatError::Validation(format!(
                        "订阅节点合并/重映射后将导致多选组链式安全校验失败，已自动回滚本次变更：{detail}"
                    )));
                }
            }
        }
    }

    Ok(())
}

/// Load ordinary locked subscription IDs (`nodes_locked != 0`), explicitly excluding the managed
/// `LOCAL_CHAIN_CLONES_SUB_ID` local chain-clones bucket which remains eligible for automated
/// chain reference maintenance.
pub(super) fn load_locked_ordinary_sub_ids_in_tx(tx: &Connection) -> CatResult<HashSet<String>> {
    let mut stmt = tx.prepare(
        "SELECT id FROM subscriptions WHERE nodes_locked != 0 AND id != ?1",
    )?;
    let rows = stmt.query_map(params![LOCAL_CHAIN_CLONES_SUB_ID], |row| {
        row.get::<_, String>(0)
    })?;
    let mut locked_ids = HashSet::new();
    for row in rows {
        locked_ids.insert(row?);
    }
    Ok(locked_ids)
}

/// Detailed outcome returned by [`reconcile_chain_dialer_on_node_changes_detailed_in_tx`].
pub(super) struct ReconcileChainDialerOutcome {
    pub changed: usize,
    pub preserved_broken_landings: Vec<String>,
    pub rewritten_node_ids: Vec<String>,
    pub warnings: Vec<String>,
}

/// Reconcile `nodes.chain_dialer_target` references inside an active transaction after node ID
/// remapping (`old_id -> new_id`) and/or node removals (`removed_ids`) using a single-step
/// in-memory snapshot pass so chained (`A -> B, B -> C`) or swapped (`A <-> B`) remaps can never
/// double-rewrite rows:
/// - Remaps `"node:<old_id>"` to `"node:<new_id>"` in one step, clearing to `NULL` whenever the
///   target row itself has `id = new_id` (preventing `node -> self` self-loops).
/// - Clears `"node:<old_id>"` to `NULL` for every unmapped removed node ID.
/// - Strictly refuses any cross-table `UPDATE nodes` on locked ordinary subscriptions
///   (`nodes_locked != 0 AND id != LOCAL_CHAIN_CLONES_SUB_ID`), preserving those rows verbatim.
pub(super) fn reconcile_chain_dialer_on_node_changes_in_tx(
    tx: &Connection,
    id_remap: &HashMap<String, String>,
    removed_ids: &HashSet<String>,
) -> CatResult<usize> {
    reconcile_chain_dialer_on_node_changes_with_policy_in_tx(tx, id_remap, removed_ids, false)
        .map(|(changed, _)| changed)
}

/// Policy-aware variant of [`reconcile_chain_dialer_on_node_changes_in_tx`].
///
/// When `preserve_broken_node_refs` is `true`, surviving landing nodes referencing a removed
/// single-node upstream (`node:<old_id>`) keep their `chain_dialer_target` intact instead of
/// silently falling back to `NULL` (direct), and their node IDs are returned so callers can alert
/// the user to re-select a relay hop. Fingerprint remaps (`id_remap`) still auto-heal seamlessly
/// and self-loops are still cleared. Locked ordinary subscription rows are never mutated.
pub(super) fn reconcile_chain_dialer_on_node_changes_with_policy_in_tx(
    tx: &Connection,
    id_remap: &HashMap<String, String>,
    removed_ids: &HashSet<String>,
    preserve_broken_node_refs: bool,
) -> CatResult<(usize, Vec<String>)> {
    let outcome = reconcile_chain_dialer_on_node_changes_detailed_in_tx(
        tx,
        id_remap,
        removed_ids,
        preserve_broken_node_refs,
    )?;
    Ok((outcome.changed, outcome.preserved_broken_landings))
}

/// Detailed policy-aware variant of [`reconcile_chain_dialer_on_node_changes_in_tx`] that also
/// returns human-readable warnings when locked ordinary subscription nodes depend on removed or
/// remapped upstreams and were preserved verbatim instead of being implicitly rewritten.
pub(super) fn reconcile_chain_dialer_on_node_changes_detailed_in_tx(
    tx: &Connection,
    id_remap: &HashMap<String, String>,
    removed_ids: &HashSet<String>,
    preserve_broken_node_refs: bool,
) -> CatResult<ReconcileChainDialerOutcome> {
    reconcile_chain_dialer_on_node_changes_detailed_with_readonly_in_tx(
        tx,
        id_remap,
        removed_ids,
        preserve_broken_node_refs,
        None,
    )
}

/// Readonly-protected variant of [`reconcile_chain_dialer_on_node_changes_detailed_in_tx`].
///
/// Any node whose `id` is listed in `protected_readonly_ids` enjoys the exact same hard
/// read-only protection as a locked ordinary subscription row: zero `UPDATE nodes`, zero
/// `chain_dialer_target` rewrite, zero `raw_json` stripping, and zero `updated_at` bump, with a
/// clear Chinese warning emitted whenever its upstream is removed or remapped.
pub(super) fn reconcile_chain_dialer_on_node_changes_detailed_with_readonly_in_tx(
    tx: &Connection,
    id_remap: &HashMap<String, String>,
    removed_ids: &HashSet<String>,
    preserve_broken_node_refs: bool,
    protected_readonly_ids: Option<&HashSet<String>>,
) -> CatResult<ReconcileChainDialerOutcome> {
    if id_remap.is_empty() && removed_ids.is_empty() {
        return Ok(ReconcileChainDialerOutcome {
            changed: 0,
            preserved_broken_landings: Vec::new(),
            rewritten_node_ids: Vec::new(),
            warnings: Vec::new(),
        });
    }

    let normalized_remap: HashMap<&str, &str> = id_remap
        .iter()
        .filter_map(|(old_id, new_id)| {
            let old_trimmed = old_id.trim();
            let new_trimmed = new_id.trim();
            if old_trimmed.is_empty() || new_trimmed.is_empty() {
                None
            } else {
                Some((old_trimmed, new_trimmed))
            }
        })
        .collect();
    let normalized_removed: HashSet<&str> = removed_ids
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .collect();
    if normalized_remap.is_empty() && normalized_removed.is_empty() {
        return Ok(ReconcileChainDialerOutcome {
            changed: 0,
            preserved_broken_landings: Vec::new(),
            rewritten_node_ids: Vec::new(),
            warnings: Vec::new(),
        });
    }

    let locked_sub_ids = load_locked_ordinary_sub_ids_in_tx(tx)?;
    let readonly_ids: HashSet<&str> = protected_readonly_ids
        .into_iter()
        .flat_map(|set| set.iter())
        .map(String::as_str)
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .collect();

    let mut bindings: Vec<(String, String, String, String)> = Vec::new();
    {
        let mut stmt = tx.prepare(
            "SELECT id, sub_id, name, chain_dialer_target FROM nodes WHERE chain_dialer_target LIKE 'node:%'",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        for row in rows {
            bindings.push(row?);
        }
    }
    if bindings.is_empty() {
        return Ok(ReconcileChainDialerOutcome {
            changed: 0,
            preserved_broken_landings: Vec::new(),
            rewritten_node_ids: Vec::new(),
            warnings: Vec::new(),
        });
    }

    let mut updates: Vec<(String, Option<String>)> = Vec::new();
    let mut preserved_broken_landings: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    for (row_id, sub_id, node_name, raw_target) in bindings {
        let Some(raw_old_target) = raw_target.strip_prefix("node:") else {
            continue;
        };
        let old_target_id = raw_old_target.trim();
        if old_target_id.is_empty() {
            continue;
        }

        let is_locked_sub = locked_sub_ids.contains(&sub_id);
        let is_readonly_node = readonly_ids.contains(row_id.trim());
        if is_locked_sub || is_readonly_node {
            let label = if node_name.trim().is_empty() {
                row_id.as_str()
            } else {
                node_name.trim()
            };
            if normalized_removed.contains(old_target_id) {
                preserved_broken_landings.push(row_id.clone());
                let msg = if is_locked_sub {
                    format!(
                        "已锁定订阅「{sub_id}」中的链式节点「{label}」依赖的上游节点（{old_target_id}）已被移除，已按锁定保护原样保留该节点配置（未降级为直连），请手动调整其前置绑定"
                    )
                } else {
                    format!(
                        "受只读保护的链式节点「{label}」依赖的上游节点（{old_target_id}）已被移除，已按只读保护原样保留该节点配置（未降级为直连），请手动调整其前置绑定"
                    )
                };
                tracing::warn!(
                    node_id = %row_id,
                    sub_id = %sub_id,
                    removed_upstream_id = %old_target_id,
                    locked_sub = is_locked_sub,
                    readonly_protected = is_readonly_node,
                    "{msg}"
                );
                warnings.push(msg);
            } else if let Some(&new_target_id) = normalized_remap.get(old_target_id) {
                if new_target_id != old_target_id {
                    let msg = if is_locked_sub {
                        format!(
                            "已锁定订阅「{sub_id}」中的链式节点「{label}」引用的上游节点已重映射（{old_target_id} -> {new_target_id}），已按锁定保护原样保留该锁定行（未自动改写），请按需手动更新前置绑定"
                        )
                    } else {
                        format!(
                            "受只读保护的链式节点「{label}」引用的上游节点已重映射（{old_target_id} -> {new_target_id}），已按只读保护原样保留该节点原行（未自动改写），请按需手动更新前置绑定"
                        )
                    };
                    tracing::warn!(
                        node_id = %row_id,
                        sub_id = %sub_id,
                        old_upstream_id = %old_target_id,
                        new_upstream_id = %new_target_id,
                        locked_sub = is_locked_sub,
                        readonly_protected = is_readonly_node,
                        "{msg}"
                    );
                    warnings.push(msg);
                }
            }
            continue;
        }

        let next_target: Option<Option<String>> =
            if let Some(&new_target_id) = normalized_remap.get(old_target_id) {
                if new_target_id == row_id.trim() {
                    Some(None)
                } else {
                    let next_ref = format!("node:{new_target_id}");
                    if next_ref == raw_target {
                        None
                    } else {
                        Some(Some(next_ref))
                    }
                }
            } else if normalized_removed.contains(old_target_id) {
                if preserve_broken_node_refs {
                    preserved_broken_landings.push(row_id.clone());
                    None
                } else {
                    Some(None)
                }
            } else {
                None
            };

        if let Some(new_val) = next_target {
            updates.push((row_id, new_val));
        }
    }

    preserved_broken_landings.sort();
    preserved_broken_landings.dedup();

    if updates.is_empty() {
        return Ok(ReconcileChainDialerOutcome {
            changed: 0,
            preserved_broken_landings,
            rewritten_node_ids: Vec::new(),
            warnings,
        });
    }

    let mut changed = 0usize;
    let mut cleared_ids: Vec<String> = Vec::new();
    let mut rewritten_node_ids: Vec<String> = Vec::new();
    {
        let mut update_stmt = tx.prepare(
            "
            UPDATE nodes
            SET chain_dialer_target = ?1,
                updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
            WHERE id = ?2
            ",
        )?;
        for (row_id, new_val) in updates {
            if new_val.is_none() {
                cleared_ids.push(row_id.clone());
            } else {
                rewritten_node_ids.push(row_id.clone());
            }
            changed += update_stmt.execute(params![new_val, row_id])?;
        }
    }
    if !cleared_ids.is_empty() {
        let _ = strip_raw_dialer_proxy_with_readonly_in_tx(
            tx,
            &cleared_ids,
            protected_readonly_ids,
        )?;
    }

    Ok(ReconcileChainDialerOutcome {
        changed,
        preserved_broken_landings,
        rewritten_node_ids,
        warnings,
    })
}

/// Validate chain-dialer graph safety inside the active savepoint for all nodes whose
/// `chain_dialer_target` was newly rewritten (via `id_remap` reconciliation) or inherited during
/// subscription merge/replacement, rejecting newly introduced cycles or hop-limit violations
/// without rejecting unrelated pre-existing legacy rows.
pub(super) fn validate_remapped_chain_nodes_in_tx(
    tx: &Connection,
    touched_node_ids: &HashSet<String>,
) -> CatResult<()> {
    if touched_node_ids.is_empty() {
        return Ok(());
    }
    let all_nodes = load_all_nodes_in_tx(tx)?;
    let all_groups = load_all_multi_groups_in_tx(tx)?;
    for node in &all_nodes {
        if !touched_node_ids.contains(&node.id) {
            continue;
        }
        let Some(ref target) = node.chain_dialer else {
            continue;
        };
        if let Err(detail) = crate::models::validate_chain_dialer_bindings(
            &all_nodes,
            &all_groups,
            std::slice::from_ref(&node.id),
            Some(target),
        ) {
            tracing::warn!(
                node_id = %node.id,
                detail = %detail,
                "订阅节点合并/重映射后链式重定向或继承校验未通过，触发事务原子回滚"
            );
            return Err(CatError::Validation(format!(
                "订阅节点合并/重映射后将导致链式代理校验失败，已自动回滚本次变更：{detail}"
            )));
        }
    }
    Ok(())
}

/// Clear any dangling, malformed, or self-looping `nodes.chain_dialer_target` entries in place
/// inside an active transaction (references to non-existent nodes, non-existent multi-groups,
/// `node -> self`, or `node -> group -> node` direct membership loops).
#[allow(dead_code)]
pub(super) fn clear_dangling_chain_dialers_in_tx(tx: &Connection) -> CatResult<usize> {
    clear_dangling_chain_dialers_with_policy_in_tx(tx, false)
}

/// Policy-aware variant of [`clear_dangling_chain_dialers_in_tx`].
///
/// Always clears malformed targets, `node -> self` self-loops, missing groups, and
/// `node -> group -> node` membership loops on unlocked subscriptions and the dedicated
/// `LOCAL_CHAIN_CLONES_SUB_ID` bucket. Locked ordinary subscriptions are never implicitly
/// mutated across tables. When `preserve_dangling_node_refs` is `true`, dangling
/// `node:<missing_id>` targets are preserved intact so user chain intent is never silently
/// degraded to direct connections during upstream subscription refreshes.
pub(super) fn clear_dangling_chain_dialers_with_policy_in_tx(
    tx: &Connection,
    preserve_dangling_node_refs: bool,
) -> CatResult<usize> {
    clear_dangling_chain_dialers_detailed_in_tx(tx, preserve_dangling_node_refs)
        .map(|(changed, _)| changed)
}

/// Detailed variant of [`clear_dangling_chain_dialers_with_policy_in_tx`] that also returns
/// human-readable warnings for any locked ordinary subscription nodes that were preserved
/// verbatim instead of being implicitly rewritten.
pub(super) fn clear_dangling_chain_dialers_detailed_in_tx(
    tx: &Connection,
    preserve_dangling_node_refs: bool,
) -> CatResult<(usize, Vec<String>)> {
    clear_dangling_chain_dialers_detailed_with_readonly_in_tx(
        tx,
        preserve_dangling_node_refs,
        None,
    )
}

/// Readonly-protected variant of [`clear_dangling_chain_dialers_detailed_in_tx`].
///
/// Any node whose `id` is listed in `protected_readonly_ids` is preserved verbatim alongside
/// locked ordinary subscription rows (zero `UPDATE nodes`, zero `raw_json` strip, zero
/// `updated_at` bump) and surfaces a clear Chinese warning when its target is dangling/invalid.
pub(super) fn clear_dangling_chain_dialers_detailed_with_readonly_in_tx(
    tx: &Connection,
    preserve_dangling_node_refs: bool,
    protected_readonly_ids: Option<&HashSet<String>>,
) -> CatResult<(usize, Vec<String>)> {
    let locked_sub_ids = load_locked_ordinary_sub_ids_in_tx(tx)?;
    let readonly_ids: HashSet<&str> = protected_readonly_ids
        .into_iter()
        .flat_map(|set| set.iter())
        .map(String::as_str)
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .collect();

    let mut bindings: Vec<(String, String, String, String)> = Vec::new();
    {
        let mut stmt = tx.prepare(
            "SELECT id, sub_id, name, chain_dialer_target FROM nodes WHERE chain_dialer_target IS NOT NULL",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        for row in rows {
            bindings.push(row?);
        }
    }
    if bindings.is_empty() {
        return Ok((0, Vec::new()));
    }

    let mut live_node_ids: HashSet<String> = HashSet::new();
    {
        let mut stmt = tx.prepare("SELECT id FROM nodes")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        for row in rows {
            live_node_ids.insert(row?);
        }
    }

    let mut live_group_members: HashMap<String, HashSet<String>> = HashMap::new();
    {
        let mut stmt = tx.prepare("SELECT id, member_node_ids_json FROM multi_groups")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (gid, members_json) = row?;
            let members: HashSet<String> = serde_json::from_str::<Vec<String>>(&members_json)
                .unwrap_or_default()
                .into_iter()
                .map(|m| m.trim().to_string())
                .filter(|m| !m.is_empty())
                .collect();
            live_group_members.insert(gid, members);
        }
    }

    let mut to_clear: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    for (node_id, sub_id, node_name, raw_target) in bindings {
        if raw_target.trim() == CHAIN_DIALER_CLEARED_SENTINEL {
            continue;
        }
        let should_clear = match ChainDialerTarget::from_db_str(&raw_target) {
            None => true,
            Some(ChainDialerTarget::Node { node_id: target_id }) => {
                target_id == node_id
                    || (!preserve_dangling_node_refs && !live_node_ids.contains(&target_id))
            }
            Some(ChainDialerTarget::Group { group_id }) => match live_group_members.get(&group_id) {
                None => true,
                Some(members) => members.contains(&node_id),
            },
        };
        if should_clear {
            let is_locked_sub = locked_sub_ids.contains(&sub_id);
            let is_readonly_node = readonly_ids.contains(node_id.trim());
            if is_locked_sub || is_readonly_node {
                let label = if node_name.trim().is_empty() {
                    node_id.as_str()
                } else {
                    node_name.trim()
                };
                let msg = if is_locked_sub {
                    format!(
                        "已锁定订阅「{sub_id}」中的链式节点「{label}」存在失效或悬空前置绑定（{raw_target}），已按锁定保护原样保留该节点配置（未降级为直连），请手动调整"
                    )
                } else {
                    format!(
                        "受只读保护的链式节点「{label}」存在失效或悬空前置绑定（{raw_target}），已按只读保护原样保留该节点配置（未降级为直连），请手动调整"
                    )
                };
                tracing::warn!(
                    node_id = %node_id,
                    sub_id = %sub_id,
                    target = %raw_target,
                    locked_sub = is_locked_sub,
                    readonly_protected = is_readonly_node,
                    "{msg}"
                );
                warnings.push(msg);
                continue;
            }
            to_clear.push(node_id);
        }
    }

    if to_clear.is_empty() {
        return Ok((0, warnings));
    }

    let mut changed = 0usize;
    {
        let mut stmt = tx.prepare(
            "
            UPDATE nodes
            SET chain_dialer_target = NULL,
                updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
            WHERE id = ?1
            ",
        )?;
        for node_id in &to_clear {
            changed += stmt.execute(params![node_id])?;
        }
    }
    let _ = strip_raw_dialer_proxy_with_readonly_in_tx(tx, &to_clear, protected_readonly_ids)?;
    Ok((changed, warnings))
}

/// Strip legacy `"dialer-proxy"` and `"dialer_proxy"` keys from `nodes.raw_json` for the given
/// node IDs inside an active transaction, preventing zombie resurrection after structured binding
/// promotion or cleanup. Locked ordinary subscription rows are strictly skipped.
pub(super) fn strip_raw_dialer_proxy_in_tx(
    tx: &Connection,
    node_ids: &[String],
) -> CatResult<usize> {
    strip_raw_dialer_proxy_with_readonly_in_tx(tx, node_ids, None)
}

/// Readonly-protected variant of [`strip_raw_dialer_proxy_in_tx`]: strictly skips both locked
/// ordinary subscription rows and any node listed in `protected_readonly_ids` (zero `UPDATE nodes`,
/// zero `raw_json` mutation, zero `updated_at` bump).
pub(super) fn strip_raw_dialer_proxy_with_readonly_in_tx(
    tx: &Connection,
    node_ids: &[String],
    protected_readonly_ids: Option<&HashSet<String>>,
) -> CatResult<usize> {
    if node_ids.is_empty() {
        return Ok(0);
    }
    let locked_sub_ids = load_locked_ordinary_sub_ids_in_tx(tx)?;
    let readonly_ids: HashSet<&str> = protected_readonly_ids
        .into_iter()
        .flat_map(|set| set.iter())
        .map(String::as_str)
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .collect();
    let mut select_stmt = tx.prepare("SELECT sub_id, raw_json FROM nodes WHERE id = ?1")?;
    let mut update_stmt = tx.prepare(
        "
        UPDATE nodes
        SET raw_json = ?2,
            updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
        WHERE id = ?1
        ",
    )?;
    let mut seen: HashSet<&str> = HashSet::with_capacity(node_ids.len());
    let mut updated = 0usize;
    for raw_id in node_ids {
        let id = raw_id.trim();
        if id.is_empty() || !seen.insert(id) || readonly_ids.contains(id) {
            continue;
        }
        let Some((sub_id, raw_json_str)) = select_stmt
            .query_row(params![id], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .optional()?
        else {
            continue;
        };
        if locked_sub_ids.contains(&sub_id) {
            continue;
        }
        if !raw_json_str.contains("dialer-proxy") && !raw_json_str.contains("dialer_proxy") {
            continue;
        }
        if let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(&raw_json_str) {
            if strip_raw_dialer_proxy_keys(&mut parsed) {
                let next_json = serde_json::to_string(&parsed)?;
                updated += update_stmt.execute(params![id, next_json])?;
            }
        }
    }
    Ok(updated)
}

/// Load node IDs in `sub_id` whose `chain_dialer_target` carries the explicit user-clear sentinel
/// (`CHAIN_DIALER_CLEARED_SENTINEL`) so subscription refreshes preserve the user's unbind choice.
pub(super) fn load_cleared_chain_dialer_ids_for_sub_in_tx(
    tx: &Connection,
    sub_id: &str,
) -> CatResult<HashSet<String>> {
    let mut stmt = tx.prepare(
        "SELECT id FROM nodes WHERE sub_id = ?1 AND chain_dialer_target = ?2",
    )?;
    let rows = stmt.query_map(params![sub_id, CHAIN_DIALER_CLEARED_SENTINEL], |row| {
        row.get::<_, String>(0)
    })?;
    let mut ids = HashSet::new();
    for row in rows {
        ids.insert(row?);
    }
    Ok(ids)
}

/// Persist the explicit user-clear sentinel on `node_id` inside an active transaction.
pub(super) fn mark_chain_dialer_cleared_in_tx(tx: &Connection, node_id: &str) -> CatResult<()> {
    tx.execute(
        "
        UPDATE nodes
        SET chain_dialer_target = ?2,
            updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
        WHERE id = ?1
        ",
        params![node_id, CHAIN_DIALER_CLEARED_SENTINEL],
    )?;
    Ok(())
}

/// Automatically backfill structured `nodes.chain_dialer_target` from legacy
/// `raw_json["dialer-proxy"]` / `raw_json["dialer_proxy"]` inside an active SQLite transaction.
///
/// Uses an O(1) SQL pre-check to exit immediately when no unbackfilled legacy rows exist. Only
/// scans nodes where `chain_dialer_target IS NULL` (never overwriting user-bound targets, the
/// explicit `'none'` unbind sentinel, or locked ordinary subscription rows), validates cycle
/// freedom & hop depth <= 2, and strips migrated `dialer-proxy` / `dialer_proxy` keys from
/// `raw_json` so subsequent edits/deletes can never resurrect stale upstream targets.
pub(super) fn backfill_legacy_chain_dialers_in_tx(
    tx: &Connection,
    only_node_ids: Option<&HashSet<String>>,
) -> CatResult<LegacyChainBackfillReport> {
    backfill_legacy_chain_dialers_with_readonly_in_tx(tx, only_node_ids, None)
}

/// Readonly-protected variant of [`backfill_legacy_chain_dialers_in_tx`] that strictly skips both
/// locked ordinary subscription rows (excluding `LOCAL_CHAIN_CLONES_SUB_ID`) and any node listed
/// in `protected_readonly_ids`.
pub(super) fn backfill_legacy_chain_dialers_with_readonly_in_tx(
    tx: &Connection,
    only_node_ids: Option<&HashSet<String>>,
    protected_readonly_ids: Option<&HashSet<String>>,
) -> CatResult<LegacyChainBackfillReport> {
    if let Some(ids) = only_node_ids {
        if ids.is_empty() {
            return Ok(LegacyChainBackfillReport::default());
        }
    }

    // Fast O(1) pre-check: skip full scan when no NULL-target node mentions dialer-proxy keys.
    let has_any_candidate: bool = tx
        .query_row(
            "
            SELECT EXISTS(
                SELECT 1 FROM nodes
                WHERE chain_dialer_target IS NULL
                  AND (instr(raw_json, 'dialer-proxy') > 0 OR instr(raw_json, 'dialer_proxy') > 0)
                LIMIT 1
            )
            ",
            [],
            |row| row.get::<_, i64>(0),
        )?
        != 0;
    if !has_any_candidate {
        return Ok(LegacyChainBackfillReport::default());
    }

    let locked_sub_ids = load_locked_ordinary_sub_ids_in_tx(tx)?;
    let readonly_ids: HashSet<&str> = protected_readonly_ids
        .into_iter()
        .flat_map(|set| set.iter())
        .map(String::as_str)
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .collect();

    let mut all_nodes: Vec<ProxyNode> = Vec::new();
    let mut cleared_sentinel_ids: HashSet<String> = HashSet::new();
    {
        let mut stmt = tx.prepare(
            "
            SELECT id, sub_id, name, protocol, server, port, raw_json,
                   region_code, multiplier, is_443_native, preaccel_eligible,
                   preaccel_override, tags_json, enabled, entry_is_cn, chain_dialer_target
            FROM nodes
            ORDER BY id ASC
            ",
        )?;
        let rows = stmt.query_map([], |row| {
            let raw_target: Option<String> = row.get(15)?;
            let node = row_to_node(row)?;
            Ok((node, raw_target))
        })?;
        for row in rows {
            let (node, raw_target) = row?;
            if raw_target.as_deref().map(str::trim) == Some(CHAIN_DIALER_CLEARED_SENTINEL) {
                cleared_sentinel_ids.insert(node.id.clone());
            }
            all_nodes.push(node);
        }
    }
    if all_nodes.is_empty() {
        return Ok(LegacyChainBackfillReport::default());
    }

    let candidate_indices: Vec<usize> = all_nodes
        .iter()
        .enumerate()
        .filter_map(|(idx, node)| {
            if node.chain_dialer.is_some()
                || cleared_sentinel_ids.contains(&node.id)
                || locked_sub_ids.contains(&node.sub_id)
                || readonly_ids.contains(node.id.trim())
            {
                return None;
            }
            if let Some(filter_ids) = only_node_ids {
                if !filter_ids.contains(&node.id) {
                    return None;
                }
            }
            node.legacy_raw_dialer_proxy().map(|_| idx)
        })
        .collect();
    if candidate_indices.is_empty() {
        return Ok(LegacyChainBackfillReport::default());
    }

    let all_groups = load_all_multi_groups_in_tx(tx)?;

    let index = ChainResolutionIndex::new(&all_nodes, &all_groups);
    let mut sim_nodes = all_nodes.clone();
    let mut accepted_updates: Vec<(String, String)> = Vec::new();
    let mut rejected_strip_ids: Vec<String> = Vec::new();
    let mut report = LegacyChainBackfillReport::default();

    for idx in candidate_indices {
        let node = &all_nodes[idx];
        let Some(raw_target) = node.legacy_raw_dialer_proxy() else {
            continue;
        };
        let label = if node.name.trim().is_empty() {
            node.id.as_str()
        } else {
            node.name.trim()
        };

        let resolved_target =
            match index.resolve_legacy_name(&node.id, &node.sub_id, &node.name, raw_target) {
                LegacyDialerResolveResult::Resolved(target) => target,
                LegacyDialerResolveResult::SelfReference => {
                    let msg = if only_node_ids.is_some() {
                        rejected_strip_ids.push(node.id.clone());
                        strip_raw_dialer_proxy_keys(&mut sim_nodes[idx].raw_config);
                        format!(
                            "旧式链式节点「{label}」的 dialer-proxy「{raw_target}」指向自身，已拦截并清理该违规旧式声明"
                        )
                    } else {
                        format!(
                            "旧式链式节点「{label}」的 dialer-proxy「{raw_target}」指向自身，已跳过自动回填"
                        )
                    };
                    tracing::warn!(node_id = %node.id, raw_target = %raw_target, "{msg}");
                    report.warnings.push(msg);
                    continue;
                }
                LegacyDialerResolveResult::Ambiguous { reason } => {
                    let msg = format!(
                        "旧式链式节点「{label}」的 dialer-proxy「{raw_target}」无法唯一回填：{reason}"
                    );
                    tracing::warn!(node_id = %node.id, raw_target = %raw_target, reason = %reason, "{msg}");
                    report.warnings.push(msg);
                    continue;
                }
                LegacyDialerResolveResult::NotFound => {
                    let msg = format!(
                        "旧式链式节点「{label}」的 dialer-proxy「{raw_target}」未找到匹配的启用前置节点或多选组，已跳过自动回填"
                    );
                    tracing::warn!(node_id = %node.id, raw_target = %raw_target, "{msg}");
                    report.warnings.push(msg);
                    continue;
                }
            };

        if let Err(err) = validate_chain_dialer_bindings(
            &sim_nodes,
            &all_groups,
            std::slice::from_ref(&node.id),
            Some(&resolved_target),
        ) {
            let msg = if only_node_ids.is_some() {
                rejected_strip_ids.push(node.id.clone());
                strip_raw_dialer_proxy_keys(&mut sim_nodes[idx].raw_config);
                format!(
                    "旧式链式节点「{label}」的 dialer-proxy「{raw_target}」未通过链路安全校验，已拦截并清理该违规旧式声明：{err}"
                )
            } else {
                format!(
                    "旧式链式节点「{label}」的 dialer-proxy「{raw_target}」未通过链路安全校验，已跳过自动回填：{err}"
                )
            };
            tracing::warn!(node_id = %node.id, raw_target = %raw_target, error = %err, "{msg}");
            report.warnings.push(msg);
            continue;
        }

        sim_nodes[idx].chain_dialer = Some(resolved_target.clone());
        strip_raw_dialer_proxy_keys(&mut sim_nodes[idx].raw_config);
        accepted_updates.push((node.id.clone(), resolved_target.to_db_str()));
    }

    if !accepted_updates.is_empty() {
        let mut backfilled_ids: Vec<String> = Vec::with_capacity(accepted_updates.len());
        {
            let mut stmt = tx.prepare(
                "
                UPDATE nodes
                SET chain_dialer_target = ?1,
                    updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE id = ?2 AND chain_dialer_target IS NULL
                ",
            )?;
            for (node_id, target_db) in &accepted_updates {
                let updated = stmt.execute(params![target_db, node_id])?;
                if updated > 0 {
                    report.backfilled_count += updated;
                    backfilled_ids.push(node_id.clone());
                }
            }
        }
        // Strip migrated raw_json dialer-proxy keys so structured chain_dialer_target becomes the
        // sole source of truth and later rebind/delete actions can never resurrect stale keys.
        let _ = strip_raw_dialer_proxy_with_readonly_in_tx(
            tx,
            &backfilled_ids,
            protected_readonly_ids,
        )?;
        tracing::info!(
            backfilled = report.backfilled_count,
            warnings = report.warnings.len(),
            "backfilled legacy raw_config dialer-proxy entries into nodes.chain_dialer_target"
        );
    }

    if !rejected_strip_ids.is_empty() {
        // For explicitly scoped writes (subscription updates, refreshes, merges, or imports),
        // strip rejected unsafe legacy `dialer-proxy` / `dialer_proxy` keys in the same
        // transaction so no live cyclic/over-depth edge remains resolvable from `raw_json`.
        let stripped = strip_raw_dialer_proxy_with_readonly_in_tx(
            tx,
            &rejected_strip_ids,
            protected_readonly_ids,
        )?;
        tracing::warn!(
            stripped_count = stripped,
            rejected_candidates = rejected_strip_ids.len(),
            "stripped unsafe legacy raw_json dialer-proxy keys for scoped nodes rejected by chain safety validation"
        );
    }

    Ok(report)
}

pub(super) fn make_placeholders(count: usize) -> String {
    let mut s = String::with_capacity(count * 2);
    for idx in 0..count {
        if idx > 0 {
            s.push(',');
        }
        s.push('?');
    }
    s
}
