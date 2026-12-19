use crate::error::{CatError, CatResult};
use crate::models::{HostRelayAffinity, MultiGroup, PreAccelRelay, ProbeDefinition};
use rusqlite::{Connection, Transaction};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static SAVEPOINT_SEQ: AtomicU64 = AtomicU64::new(1);

struct SavepointGuard<'a> {
    conn: &'a Connection,
    name: String,
    committed: bool,
}

impl<'a> SavepointGuard<'a> {
    fn enter(conn: &'a Connection, raw_name: &str) -> CatResult<Self> {
        let seq = SAVEPOINT_SEQ.fetch_add(1, Ordering::Relaxed);
        let sanitized: String = raw_name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
            .take(32)
            .collect();
        let name = if sanitized.is_empty() {
            format!("catcloud_sp_{seq}")
        } else {
            format!("catcloud_sp_{sanitized}_{seq}")
        };
        conn.execute_batch(&format!("SAVEPOINT {name};"))?;
        Ok(Self {
            conn,
            name,
            committed: false,
        })
    }

    fn commit(mut self) -> CatResult<()> {
        match self
            .conn
            .execute_batch(&format!("RELEASE SAVEPOINT {};", self.name))
        {
            Ok(()) => {
                self.committed = true;
                Ok(())
            }
            Err(err) => {
                let _ = self.conn.execute_batch(&format!(
                    "ROLLBACK TO SAVEPOINT {0}; RELEASE SAVEPOINT {0};",
                    self.name
                ));
                self.committed = true;
                Err(err.into())
            }
        }
    }
}

impl Drop for SavepointGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.conn.execute_batch(&format!(
                "ROLLBACK TO SAVEPOINT {0}; RELEASE SAVEPOINT {0};",
                self.name
            ));
        }
    }
}

mod groups;
mod helpers;
mod nodes;
mod preaccel_rules;
mod probes;
mod schema;
mod subscriptions;
#[cfg(test)]
mod tests;

pub use preaccel_rules::{
    PreAccelRelayDialIdentity, RELAY_FAILED_SPEED_SENTINEL_MAX_MBPS,
    RELAY_FAILED_SPEED_SENTINEL_MBPS, is_relay_failed_speed_sentinel, normalize_affinity_host_key,
};
pub use probes::is_confirmed_google_dirty_record;
pub use subscriptions::is_valid_http_subscription_url;

/// Current SQLite schema version tracked via `PRAGMA user_version`.
pub const CURRENT_SCHEMA_VERSION: u32 = 12;

/// Summary returned by automatic legacy `raw_config["dialer-proxy"]` backfill routines.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LegacyChainBackfillReport {
    /// Number of nodes whose `chain_dialer_target` was newly populated from legacy `raw_config`.
    pub backfilled_count: usize,
    /// Human-readable warnings for ambiguous, missing, self-referencing, or cyclic legacy targets.
    pub warnings: Vec<String>,
}

/// Summary returned by `Storage::replace_subscription_nodes_with_chain_policy`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReplaceSubscriptionNodesReport {
    /// Number of incoming nodes saved for the refreshed subscription.
    pub node_count: usize,
    /// Surviving chain landing node IDs whose `node:<old_id>` upstream relay disappeared during
    /// subscription refresh and had their chain intent preserved (not silently cleared to direct).
    pub preserved_broken_chain_landing_ids: Vec<String>,
    /// Non-fatal warnings emitted when legacy `raw_config["dialer-proxy"]` entries could not be
    /// unambiguously backfilled (ambiguous names, missing targets, self-references, or cycles).
    #[serde(default)]
    pub backfill_warnings: Vec<String>,
}

/// Complete rollback snapshot for one node's chain proxy binding and `raw_json` payload.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainDialerRollbackSnapshot {
    pub node_id: String,
    pub prev_chain_dialer_raw: Option<String>,
    pub prev_raw_json: String,
}

/// Strategy used by `Storage::update_subscription_nodes_with_mode` when updating an existing
/// subscription group with newly fetched, captured, or imported nodes.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionUpdateMode {
    /// Keep only nodes present in the incoming payload while reusing existing node IDs
    /// (first by exact `id`, then by `node_dedup_fingerprint`) to preserve probe history
    /// and multi-group references.
    ReplaceLatest,
    /// Preserve all existing nodes and their IDs, updating in-place any matching fingerprint
    /// nodes and inserting only truly new fingerprints.
    MergeDedup,
}

/// Summary returned by `Storage::update_subscription_nodes_with_mode`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubscriptionNodesUpdateResult {
    pub sub_id: String,
    pub kept_count: usize,
    pub added_count: usize,
    pub replaced_count: usize,
    pub total_count: usize,
    pub id_remap: HashMap<String, String>,
    #[serde(default)]
    pub written_node_ids_by_incoming_id: HashMap<String, String>,
    #[serde(default)]
    pub written_local_ids: Vec<String>,
    #[serde(default)]
    pub backfill_warnings: Vec<String>,
}

/// Strategy for reconciling subscription traffic quota and expiry metadata when merging two
/// subscription groups (`source` into `target`).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MergeTrafficPolicy {
    /// Preserve the target subscription's existing traffic usage, total quota, and expiry date.
    #[default]
    KeepTarget,
    /// Adopt the source subscription's traffic usage, total quota, and expiry date onto the target.
    KeepSource,
    /// Sum both subscriptions' traffic usage and total quota, picking the earlier expiry date.
    SumTraffic,
    /// Clear traffic usage, total quota, and expiry date on the merged subscription.
    Clear,
}

impl MergeTrafficPolicy {
    pub fn parse_opt(raw: Option<&str>) -> CatResult<Self> {
        let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(Self::KeepTarget);
        };
        match trimmed.to_ascii_lowercase().as_str() {
            "keep_target" => Ok(Self::KeepTarget),
            "keep_source" => Ok(Self::KeepSource),
            "sum_traffic" => Ok(Self::SumTraffic),
            "clear" => Ok(Self::Clear),
            other => Err(CatError::Validation(format!(
                "无效的合并流量统计策略：{other}（支持 keep_target / keep_source / sum_traffic / clear）"
            ))),
        }
    }
}

/// Summary returned by `Storage::merge_subscriptions`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MergeSubscriptionsResult {
    pub target_sub_id: String,
    pub source_sub_id: String,
    pub moved_count: usize,
    pub deduplicated_count: usize,
    pub total_count: usize,
    pub id_remap: HashMap<String, String>,
}

/// Consistent snapshot of backup-managed SQLite entities (`multi_groups`, `preaccel_relays`,
/// `probe_definitions`, and `host_relay_affinity`) used for atomic backup restore and rollback.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct BackupDbSnapshot {
    pub groups: Vec<MultiGroup>,
    pub relays: Vec<PreAccelRelay>,
    pub probes: Vec<ProbeDefinition>,
    #[serde(default)]
    pub host_affinities: Vec<HostRelayAffinity>,
}

/// SQLite persistence layer backed by bundled `rusqlite` in WAL mode.
pub struct Storage {
    conn: Connection,
}

impl Storage {
    /// Open (or create) an on-disk SQLite database, apply required PRAGMAs, and run migrations.
    pub fn open(path: &Path) -> CatResult<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        let mut storage = Self { conn };
        storage.configure_pragmas()?;
        storage.migrate()?;
        let _ = storage.repair_misclassified_cn_region_codes();
        Ok(storage)
    }

    /// Open an isolated in-memory SQLite database (primarily for tests and ephemeral dry-runs).
    pub fn open_in_memory() -> CatResult<Self> {
        let conn = Connection::open_in_memory()?;
        let mut storage = Self { conn };
        storage.configure_pragmas()?;
        storage.migrate()?;
        let _ = storage.repair_misclassified_cn_region_codes();
        Ok(storage)
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    pub fn connection_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }

    fn configure_pragmas(&self) -> CatResult<()> {
        self.conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;
            PRAGMA temp_store = MEMORY;
            PRAGMA cache_size = -1024;
            PRAGMA mmap_size = 0;
            PRAGMA wal_autocheckpoint = 200;
            ",
        )?;
        self.conn.set_prepared_statement_cache_capacity(24);
        Ok(())
    }

    /// Release cached prepared statements, run a passive WAL checkpoint, and shrink SQLite
    /// page-cache memory back to the OS. Best-effort: logs errors at debug level and never panics.
    pub fn compact_memory(&self) {
        self.conn.flush_prepared_statement_cache();
        if let Err(err) = self.conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);") {
            tracing::debug!("sqlite passive wal_checkpoint skipped during compact_memory: {err}");
        }
        if let Err(err) = self.conn.execute_batch("PRAGMA shrink_memory;") {
            tracing::debug!("sqlite shrink_memory skipped during compact_memory: {err}");
        }
    }

    pub fn schema_version(&self) -> CatResult<u32> {
        let v: i64 = self
            .conn
            .query_row("PRAGMA user_version;", [], |row| row.get(0))?;
        Ok(v.max(0) as u32)
    }

    pub fn journal_mode(&self) -> CatResult<String> {
        let mode: String = self
            .conn
            .query_row("PRAGMA journal_mode;", [], |row| row.get(0))?;
        Ok(mode)
    }

    pub fn foreign_keys_enabled(&self) -> CatResult<bool> {
        let enabled: i64 = self
            .conn
            .query_row("PRAGMA foreign_keys;", [], |row| row.get(0))?;
        Ok(enabled != 0)
    }

    pub fn busy_timeout_ms(&self) -> CatResult<i64> {
        let ms: i64 = self
            .conn
            .query_row("PRAGMA busy_timeout;", [], |row| row.get(0))?;
        Ok(ms)
    }

    /// Execute an atomic closure inside a SQLite transaction; any error rolls back all writes.
    pub fn in_transaction<T, F>(&mut self, op: F) -> CatResult<T>
    where
        F: FnOnce(&Transaction<'_>) -> CatResult<T>,
    {
        let tx = self.conn.transaction()?;
        let res = op(&tx)?;
        tx.commit()?;
        Ok(res)
    }

    /// Execute an atomic closure inside a nestable SQLite `SAVEPOINT`.
    ///
    /// Safe both at top-level (starts and commits/rolls back an implicit transaction) and nested
    /// inside an outer `SAVEPOINT` or transaction (zero `cannot start a transaction within a
    /// transaction` failures). Automatically rolls back and releases on `Err` or panic.
    pub fn with_savepoint<T, F>(&self, name: &str, f: F) -> CatResult<T>
    where
        F: FnOnce(&Connection) -> CatResult<T>,
    {
        let guard = SavepointGuard::enter(&self.conn, name)?;
        let res = f(&self.conn)?;
        guard.commit()?;
        Ok(res)
    }

    /// Execute a multi-step share/sync import workflow inside a single atomic SQLite `SAVEPOINT`
    /// transaction. Any inner `with_savepoint` write nests cleanly and the entire batch rolls back
    /// atomically if any step returns `Err`.
    pub fn run_atomic_import_transaction<T, F>(&self, f: F) -> CatResult<T>
    where
        F: FnOnce() -> CatResult<T>,
    {
        self.with_savepoint("atomic_import", |_| f())
    }
}
