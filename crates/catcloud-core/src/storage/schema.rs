use super::helpers::{
    backfill_legacy_chain_dialers_in_tx, clear_dangling_chain_dialers_with_policy_in_tx,
    delete_ids_not_in_tx, ensure_column_exists, seed_builtin_probes_in_tx,
    upsert_multi_group_with_conn, upsert_preaccel_relay_with_conn,
    upsert_probe_definition_with_conn,
};
use super::{BackupDbSnapshot, CURRENT_SCHEMA_VERSION, Storage};
use crate::error::CatResult;
use crate::models::{HostRelayAffinity, MultiGroup, PreAccelRelay, ProbeDefinition};
use std::collections::HashSet;

impl Storage {
    /// Idempotent schema migration across all 6 core tables.
    pub(super) fn migrate(&mut self) -> CatResult<()> {
        let current = self.schema_version()?;
        if current >= CURRENT_SCHEMA_VERSION {
            return Ok(());
        }

        self.in_transaction(|tx| {
            if current < 1 {
                tx.execute_batch(SCHEMA_V1_SQL)?;
            }
            if current < 2 {
                ensure_column_exists(
                    tx,
                    "multi_groups",
                    "independent_routing",
                    "INTEGER NOT NULL DEFAULT 0",
                )?;
            }
            if current < 3 {
                tx.execute_batch(
                    "
                    CREATE TABLE IF NOT EXISTS preaccel_relays (
                        id TEXT PRIMARY KEY NOT NULL,
                        name TEXT NOT NULL,
                        provider TEXT NOT NULL DEFAULT '',
                        region TEXT NOT NULL DEFAULT '',
                        server TEXT NOT NULL,
                        port INTEGER NOT NULL DEFAULT 443,
                        protocol TEXT NOT NULL,
                        password TEXT NOT NULL DEFAULT '',
                        sni TEXT,
                        skip_cert_verify INTEGER NOT NULL DEFAULT 1,
                        priority INTEGER NOT NULL DEFAULT 100,
                        expires_at TEXT,
                        enabled INTEGER NOT NULL DEFAULT 1,
                        last_probe_ms REAL,
                        last_mbps REAL,
                        last_up_mbps REAL,
                        last_down_mbps REAL,
                        supports_ipv6 INTEGER NOT NULL DEFAULT 0,
                        last_speed_ref_node TEXT
                    );
                    ",
                )?;
                ensure_column_exists(tx, "preaccel_relays", "last_up_mbps", "REAL")?;
                ensure_column_exists(tx, "preaccel_relays", "last_down_mbps", "REAL")?;
            }
            if current < 4 {
                ensure_column_exists(
                    tx,
                    "preaccel_relays",
                    "supports_ipv6",
                    "INTEGER NOT NULL DEFAULT 0",
                )?;
            }
            if current < 5 {
                tx.execute_batch(
                    "
                    CREATE TABLE IF NOT EXISTS probe_results (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        node_id TEXT NOT NULL,
                        probe_id TEXT NOT NULL,
                        tested_at TEXT NOT NULL,
                        ok INTEGER NOT NULL DEFAULT 0,
                        latency_ms REAL,
                        jitter_ms REAL,
                        loss_pct REAL,
                        up_mbps REAL,
                        down_mbps REAL,
                        cf_loc TEXT,
                        yt_gl TEXT,
                        google_clean INTEGER,
                        keepalive_60s_ok INTEGER,
                        unlocked_map_json TEXT NOT NULL DEFAULT '{}',
                        detail TEXT,
                        ip_clean INTEGER,
                        ip_risk_level TEXT,
                        ip_asn TEXT,
                        ip_risk_flags TEXT,
                        FOREIGN KEY (node_id) REFERENCES nodes(id) ON DELETE CASCADE,
                        FOREIGN KEY (probe_id) REFERENCES probe_definitions(id) ON DELETE CASCADE
                    );
                    ",
                )?;
                ensure_column_exists(tx, "probe_results", "ip_clean", "INTEGER")?;
                ensure_column_exists(tx, "probe_results", "ip_risk_level", "TEXT")?;
                ensure_column_exists(tx, "probe_results", "ip_asn", "TEXT")?;
                ensure_column_exists(tx, "probe_results", "ip_risk_flags", "TEXT")?;
            }
            if current < 6 {
                tx.execute_batch(
                    "
                    CREATE TABLE IF NOT EXISTS preaccel_relays (
                        id TEXT PRIMARY KEY NOT NULL,
                        name TEXT NOT NULL,
                        provider TEXT NOT NULL DEFAULT '',
                        region TEXT NOT NULL DEFAULT '',
                        server TEXT NOT NULL,
                        port INTEGER NOT NULL DEFAULT 443,
                        protocol TEXT NOT NULL,
                        password TEXT NOT NULL DEFAULT '',
                        sni TEXT,
                        skip_cert_verify INTEGER NOT NULL DEFAULT 1,
                        priority INTEGER NOT NULL DEFAULT 100,
                        expires_at TEXT,
                        enabled INTEGER NOT NULL DEFAULT 1,
                        last_probe_ms REAL,
                        last_mbps REAL,
                        last_up_mbps REAL,
                        last_down_mbps REAL,
                        supports_ipv6 INTEGER NOT NULL DEFAULT 0,
                        last_speed_ref_node TEXT
                    );
                    ",
                )?;
                ensure_column_exists(
                    tx,
                    "preaccel_relays",
                    "supports_ipv6",
                    "INTEGER NOT NULL DEFAULT 0",
                )?;
                ensure_column_exists(tx, "preaccel_relays", "last_speed_ref_node", "TEXT")?;
            }
            if current < 7 {
                ensure_column_exists(tx, "preaccel_relays", "last_direct_up_mbps", "REAL")?;
                ensure_column_exists(tx, "preaccel_relays", "last_direct_down_mbps", "REAL")?;
            }
            if current < 8 {
                tx.execute_batch(
                    "
                    CREATE TABLE IF NOT EXISTS nodes (
                        id TEXT PRIMARY KEY NOT NULL,
                        sub_id TEXT NOT NULL,
                        name TEXT NOT NULL,
                        protocol TEXT NOT NULL,
                        server TEXT NOT NULL,
                        port INTEGER NOT NULL,
                        raw_json TEXT NOT NULL,
                        region_code TEXT NOT NULL DEFAULT 'UNK',
                        multiplier REAL NOT NULL DEFAULT 1.0,
                        is_443_native INTEGER NOT NULL DEFAULT 0,
                        entry_is_cn INTEGER,
                        preaccel_eligible INTEGER NOT NULL DEFAULT 1,
                        preaccel_override INTEGER,
                        tags_json TEXT NOT NULL DEFAULT '[]',
                        enabled INTEGER NOT NULL DEFAULT 1,
                        updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                    );
                    ",
                )?;
                ensure_column_exists(tx, "nodes", "entry_is_cn", "INTEGER")?;
            }
            if current < 9 {
                tx.execute_batch(
                    "
                    CREATE TABLE IF NOT EXISTS subscriptions (
                        id TEXT PRIMARY KEY NOT NULL,
                        name TEXT NOT NULL,
                        kind TEXT NOT NULL,
                        url_or_cmd TEXT NOT NULL,
                        refresh_interval_sec INTEGER NOT NULL DEFAULT 3600,
                        traffic_used INTEGER NOT NULL DEFAULT 0,
                        traffic_total INTEGER NOT NULL DEFAULT 0,
                        expires_at TEXT,
                        etag TEXT,
                        last_ok_at TEXT,
                        last_error TEXT,
                        enabled INTEGER NOT NULL DEFAULT 1,
                        traffic_updated_at TEXT,
                        traffic_error TEXT,
                        nodes_locked INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                        updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                    );
                    ",
                )?;
                ensure_column_exists(tx, "subscriptions", "traffic_updated_at", "TEXT")?;
                ensure_column_exists(tx, "subscriptions", "traffic_error", "TEXT")?;
                ensure_column_exists(
                    tx,
                    "subscriptions",
                    "nodes_locked",
                    "INTEGER NOT NULL DEFAULT 0",
                )?;
            }
            if current < 10 {
                tx.execute_batch(
                    "
                    CREATE TABLE IF NOT EXISTS host_relay_affinity (
                        host_key TEXT PRIMARY KEY NOT NULL,
                        relay_ids_json TEXT NOT NULL DEFAULT '[]',
                        tested_relay_hosts_json TEXT NOT NULL DEFAULT '[]',
                        updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                    );
                    CREATE TABLE IF NOT EXISTS node_instability_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        node_id TEXT NOT NULL,
                        event_kind TEXT NOT NULL,
                        detail TEXT NOT NULL DEFAULT '',
                        created_at TEXT NOT NULL,
                        FOREIGN KEY (node_id) REFERENCES nodes(id) ON DELETE CASCADE
                    );
                    CREATE INDEX IF NOT EXISTS idx_node_instability_node_time
                        ON node_instability_events(node_id, created_at);
                    ",
                )?;
            }
            if current < 11 {
                ensure_column_exists(tx, "nodes", "chain_dialer_target", "TEXT")?;
            }
            // Ensure v13 `multi_groups.fallback_member_node_ids_json` exists BEFORE v12 legacy
            // chain backfill runs `load_all_multi_groups_in_tx`, so skip-version upgrades
            // (e.g. v2..v5 or v11 -> v13) never fail with `no such table` or `no such column`.
            if current < 13 {
                tx.execute_batch(
                    "
                    CREATE TABLE IF NOT EXISTS multi_groups (
                        id TEXT PRIMARY KEY NOT NULL,
                        name TEXT NOT NULL,
                        mode TEXT NOT NULL,
                        match_rules_json TEXT NOT NULL DEFAULT '[]',
                        member_node_ids_json TEXT NOT NULL DEFAULT '[]',
                        dynamic_filter_json TEXT,
                        primary_probe_id TEXT,
                        hard_gates_json TEXT NOT NULL DEFAULT '[]',
                        trigger_rules_json TEXT NOT NULL DEFAULT '[]',
                        formula_expr TEXT NOT NULL,
                        fallback_policy TEXT NOT NULL,
                        fallback_pool_id TEXT,
                        escalated_since TEXT,
                        recover_probe_interval_sec INTEGER NOT NULL DEFAULT 120,
                        switch_mode TEXT NOT NULL,
                        cooldown_sec INTEGER NOT NULL DEFAULT 60,
                        hysteresis_pct REAL NOT NULL DEFAULT 20.0,
                        active_node_id TEXT,
                        state TEXT NOT NULL DEFAULT 'idle',
                        independent_routing INTEGER NOT NULL DEFAULT 0,
                        fallback_member_node_ids_json TEXT NOT NULL DEFAULT '[]'
                    );
                    ",
                )?;
                ensure_column_exists(
                    tx,
                    "multi_groups",
                    "fallback_member_node_ids_json",
                    "TEXT NOT NULL DEFAULT '[]'",
                )?;
            }
            if current < 12 {
                let _ = backfill_legacy_chain_dialers_in_tx(tx, None)?;
            }
            tx.pragma_update(None, "user_version", CURRENT_SCHEMA_VERSION as i64)?;
            Ok(())
        })
    }

    // -------------------------------------------------------------------------
    // 7. Atomic Backup Snapshot & Transactional Restore / Rollback
    // -------------------------------------------------------------------------

    /// Capture a consistent snapshot of `multi_groups`, `preaccel_relays`, and
    /// `probe_definitions` before mutating SQLite during backup restore.
    pub fn capture_backup_db_snapshot(&self) -> CatResult<BackupDbSnapshot> {
        let mut host_affinities: Vec<HostRelayAffinity> = self
            .list_host_relay_affinities()?
            .into_values()
            .collect();
        host_affinities.sort_by(|a, b| a.host_key.cmp(&b.host_key));
        Ok(BackupDbSnapshot {
            groups: self.list_multi_groups()?,
            relays: self.list_preaccel_relays(false)?,
            probes: self.list_probe_definitions()?,
            host_affinities,
        })
    }

    pub fn apply_backup_entities_atomic(
        &mut self,
        groups: &[MultiGroup],
        relays: &[PreAccelRelay],
        probes: &[ProbeDefinition],
        replace_all: bool,
    ) -> CatResult<()> {
        self.apply_backup_entities_atomic_with_affinities(
            groups,
            relays,
            probes,
            None,
            replace_all,
        )
    }

    pub fn apply_backup_entities_atomic_with_affinities(
        &mut self,
        groups: &[MultiGroup],
        relays: &[PreAccelRelay],
        probes: &[ProbeDefinition],
        host_affinities: Option<&[HostRelayAffinity]>,
        replace_all: bool,
    ) -> CatResult<()> {
        self.in_transaction(|tx| {
            for group in groups {
                upsert_multi_group_with_conn(tx, group)?;
            }
            for relay in relays {
                upsert_preaccel_relay_with_conn(tx, relay)?;
            }
            for probe in probes {
                upsert_probe_definition_with_conn(tx, probe)?;
            }

            let keep_relays: HashSet<&str> = relays.iter().map(|r| r.id.as_str()).collect();
            if replace_all {
                let keep_groups: HashSet<&str> = groups.iter().map(|g| g.id.as_str()).collect();
                let keep_probes: HashSet<&str> = probes.iter().map(|p| p.id.as_str()).collect();

                delete_ids_not_in_tx(tx, "multi_groups", &keep_groups)?;
                delete_ids_not_in_tx(tx, "preaccel_relays", &keep_relays)?;
                delete_ids_not_in_tx(tx, "probe_definitions", &keep_probes)?;
            } else if !probes.is_empty() {
                seed_builtin_probes_in_tx(tx)?;
            }

            if let Some(affinities) = host_affinities {
                if replace_all {
                    tx.execute("DELETE FROM host_relay_affinity", [])?;
                }
                for aff in affinities {
                    let norm_host =
                        crate::storage::preaccel_rules::normalize_affinity_host_key(&aff.host_key);
                    if norm_host.is_empty() {
                        continue;
                    }
                    let filtered_ids: Vec<String> = aff
                        .relay_ids
                        .iter()
                        .map(|s| s.trim().to_string())
                        .filter(|id| {
                            !id.is_empty() && (!replace_all || keep_relays.contains(id.as_str()))
                        })
                        .collect();
                    let relay_ids_json = serde_json::to_string(&filtered_ids)?;
                    let tested_json = serde_json::to_string(&aff.tested_relay_hosts)?;
                    let updated_at = if aff.updated_at.trim().is_empty() {
                        chrono::Utc::now().to_rfc3339()
                    } else {
                        aff.updated_at.clone()
                    };
                    tx.execute(
                        "
                        INSERT INTO host_relay_affinity (host_key, relay_ids_json, tested_relay_hosts_json, updated_at)
                        VALUES (?1, ?2, ?3, ?4)
                        ON CONFLICT(host_key) DO UPDATE SET
                            relay_ids_json = excluded.relay_ids_json,
                            tested_relay_hosts_json = excluded.tested_relay_hosts_json,
                            updated_at = excluded.updated_at
                        ",
                        rusqlite::params![norm_host, relay_ids_json, tested_json, updated_at],
                    )?;
                }
            } else if replace_all {
                // Prune dangling relay IDs from existing host_relay_affinity rows when restoring
                // a legacy snapshot that predates `host_affinities`.
                let mut stmt = tx.prepare(
                    "SELECT host_key, relay_ids_json, tested_relay_hosts_json, updated_at FROM host_relay_affinity",
                )?;
                let existing: Vec<(String, String, String, String)> = stmt
                    .query_map([], |row| {
                        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                drop(stmt);
                for (host_key, relay_ids_json, _tested_json, _updated_at) in existing {
                    let old_ids: Vec<String> =
                        serde_json::from_str(&relay_ids_json).unwrap_or_default();
                    let next_ids: Vec<String> = old_ids
                        .iter()
                        .filter(|id| keep_relays.contains(id.as_str()))
                        .cloned()
                        .collect();
                    if next_ids.len() != old_ids.len() {
                        let next_json = serde_json::to_string(&next_ids)?;
                        tx.execute(
                            "UPDATE host_relay_affinity SET relay_ids_json = ?2 WHERE host_key = ?1",
                            rusqlite::params![host_key, next_json],
                        )?;
                    }
                }
            }

            clear_dangling_chain_dialers_with_policy_in_tx(tx, true)?;
            let _ = backfill_legacy_chain_dialers_in_tx(tx, None)?;
            Ok(())
        })
    }
}

// -----------------------------------------------------------------------------
// Schema DDL
// -----------------------------------------------------------------------------

const SCHEMA_V1_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS subscriptions (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    url_or_cmd TEXT NOT NULL,
    refresh_interval_sec INTEGER NOT NULL DEFAULT 3600,
    traffic_used INTEGER NOT NULL DEFAULT 0,
    traffic_total INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT,
    etag TEXT,
    last_ok_at TEXT,
    last_error TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    traffic_updated_at TEXT,
    traffic_error TEXT,
    nodes_locked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS nodes (
    id TEXT PRIMARY KEY NOT NULL,
    sub_id TEXT NOT NULL,
    name TEXT NOT NULL,
    protocol TEXT NOT NULL,
    server TEXT NOT NULL,
    port INTEGER NOT NULL,
    raw_json TEXT NOT NULL,
    region_code TEXT NOT NULL DEFAULT 'UNK',
    multiplier REAL NOT NULL DEFAULT 1.0,
    is_443_native INTEGER NOT NULL DEFAULT 0,
    entry_is_cn INTEGER,
    preaccel_eligible INTEGER NOT NULL DEFAULT 1,
    preaccel_override INTEGER,
    chain_dialer_target TEXT,
    tags_json TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    FOREIGN KEY (sub_id) REFERENCES subscriptions(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_nodes_sub_id ON nodes(sub_id);
CREATE INDEX IF NOT EXISTS idx_nodes_region ON nodes(region_code);
CREATE INDEX IF NOT EXISTS idx_nodes_protocol ON nodes(protocol);
CREATE INDEX IF NOT EXISTS idx_nodes_multiplier ON nodes(multiplier);
CREATE INDEX IF NOT EXISTS idx_nodes_443 ON nodes(is_443_native);

CREATE TABLE IF NOT EXISTS probe_definitions (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    target_url TEXT NOT NULL,
    method TEXT NOT NULL DEFAULT 'GET',
    expected_status INTEGER,
    body_regex TEXT,
    payload_bytes INTEGER,
    timeout_ms INTEGER NOT NULL DEFAULT 8000,
    builtin INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS probe_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id TEXT NOT NULL,
    probe_id TEXT NOT NULL,
    tested_at TEXT NOT NULL,
    ok INTEGER NOT NULL DEFAULT 0,
    latency_ms REAL,
    jitter_ms REAL,
    loss_pct REAL,
    up_mbps REAL,
    down_mbps REAL,
    cf_loc TEXT,
    yt_gl TEXT,
    google_clean INTEGER,
    keepalive_60s_ok INTEGER,
    unlocked_map_json TEXT NOT NULL DEFAULT '{}',
    detail TEXT,
    ip_clean INTEGER,
    ip_risk_level TEXT,
    ip_asn TEXT,
    ip_risk_flags TEXT,
    FOREIGN KEY (node_id) REFERENCES nodes(id) ON DELETE CASCADE,
    FOREIGN KEY (probe_id) REFERENCES probe_definitions(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_probe_results_node_probe_time
    ON probe_results(node_id, probe_id, tested_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_probe_results_node_time
    ON probe_results(node_id, tested_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS multi_groups (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    mode TEXT NOT NULL,
    match_rules_json TEXT NOT NULL DEFAULT '[]',
    member_node_ids_json TEXT NOT NULL DEFAULT '[]',
    dynamic_filter_json TEXT,
    primary_probe_id TEXT,
    hard_gates_json TEXT NOT NULL DEFAULT '[]',
    trigger_rules_json TEXT NOT NULL DEFAULT '[]',
    formula_expr TEXT NOT NULL,
    fallback_policy TEXT NOT NULL,
    fallback_pool_id TEXT,
    escalated_since TEXT,
    recover_probe_interval_sec INTEGER NOT NULL DEFAULT 120,
    switch_mode TEXT NOT NULL,
    cooldown_sec INTEGER NOT NULL DEFAULT 60,
    hysteresis_pct REAL NOT NULL DEFAULT 20.0,
    active_node_id TEXT,
    state TEXT NOT NULL DEFAULT 'idle',
    independent_routing INTEGER NOT NULL DEFAULT 0,
    fallback_member_node_ids_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS preaccel_relays (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT '',
    region TEXT NOT NULL DEFAULT '',
    server TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 443,
    protocol TEXT NOT NULL,
    password TEXT NOT NULL DEFAULT '',
    sni TEXT,
    skip_cert_verify INTEGER NOT NULL DEFAULT 1,
    priority INTEGER NOT NULL DEFAULT 100,
    expires_at TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_probe_ms REAL,
    last_mbps REAL,
    last_up_mbps REAL,
    last_down_mbps REAL,
    supports_ipv6 INTEGER NOT NULL DEFAULT 0,
    last_speed_ref_node TEXT
);
CREATE INDEX IF NOT EXISTS idx_preaccel_priority ON preaccel_relays(enabled, priority ASC);
"#;
