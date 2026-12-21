//! Multi-group health watchdog and automatic failover engine.
//!
//! Periodically probes active nodes and round-robin backup candidates via dual independent
//! 204 origins (Google + Cloudflare), enforcing retry-before-penalize, high-throughput
//! transfer suppression, exponential backoff cooldowns, anti-ping-pong protection, and
//! atomic `watchdog-state.json` persistence.

use std::time::Duration;

mod chain_attribution;
mod chain_probe;
pub(crate) mod chain_runtime;
mod route_guard;
mod policy;
mod preaccel_guard;
mod probes;
mod relay_wave_book;
mod runner;
mod silent_drop;
mod storm;
#[cfg(test)]
mod tests;

pub(crate) use preaccel_guard::sync_enabled_relay_endpoints_from_db;
pub(crate) use chain_runtime::{ChainRuntime, LivePreAccelRelayGuidance};
pub(crate) use policy::{
    disambiguate_node_display_name_with_map, first_route_entry, is_unaccelerated_fallback_active,
    node_uses_domestic_preaccel, node_uses_global_domestic_preaccel,
};
pub(crate) use runner::spawn_group_strategy_watchdog;
pub use storm::{RelayDialAlert, SessionStormAlert, SessionStormTracker};

pub(super) const WATCHDOG_PROBE_PRIMARY_URL: &str = "https://www.gstatic.com/generate_204";
pub(super) const WATCHDOG_PROBE_SECONDARY_URL: &str = "https://cp.cloudflare.com/generate_204";
pub(super) const WATCHDOG_DEGRADED_THRESHOLD_ROUNDS: u32 = 4;
pub(super) const WATCHDOG_INTERVAL_SECS: u64 = 25;
pub(super) const WATCHDOG_RETRY_DELAY_MS: u64 = 1500;
pub(super) const WATCHDOG_ACTIVE_PROBE_TIMEOUT_MS: u64 = 4500;
pub(super) const WATCHDOG_CANDIDATE_PROBE_TIMEOUT_MS: u64 = 3500;
pub(super) const WATCHDOG_MAX_FAILOVER_CANDIDATES: usize = 8;
pub(super) const WATCHDOG_RECENT_FAILOVER_DEPARTURE_TTL: Duration = Duration::from_secs(600);
pub(super) const WATCHDOG_SWEEP_BATCH_SIZE: usize = 3;
pub(super) const WATCHDOG_SWEEP_TIMEOUT_MS: u64 = 3000;
pub(super) const WATCHDOG_RECOVERY_LIMIT: usize = 2;

pub(super) const WATCHDOG_STORM_BURST_WINDOW: Duration = Duration::from_secs(10);
pub(super) const WATCHDOG_STORM_BURST_THRESHOLD: usize = 6;
pub(super) const WATCHDOG_STORM_SESSION_CREATE_WINDOW: Duration = Duration::from_secs(180);
pub(super) const WATCHDOG_STORM_SESSION_CREATE_THRESHOLD: usize = 4;
pub(super) const WATCHDOG_STORM_SUSTAINED_WINDOW: Duration = Duration::from_secs(180);
pub(super) const WATCHDOG_STORM_SUSTAINED_THRESHOLD: usize = 8;
pub(super) const WATCHDOG_STORM_WAKE_COOLDOWN: Duration = Duration::from_secs(12);
pub(super) const WATCHDOG_STORM_ALERT_TTL: Duration = Duration::from_secs(45);
pub(super) const WATCHDOG_STORM_DIRECT_OUTAGE_WINDOW: Duration = Duration::from_secs(15);
pub(super) const WATCHDOG_STORM_DIRECT_OUTAGE_SUPPRESS_THRESHOLD: usize = 3;
pub(super) const WATCHDOG_STORM_STRIKE_WINDOW: Duration = Duration::from_secs(900);
pub(super) const WATCHDOG_STORM_STRIKE_THRESHOLD: u32 = 2;
pub(super) const WATCHDOG_STORM_MAX_TIMESTAMPS_PER_GROUP: usize = 64;
pub(super) const WATCHDOG_STORM_MAX_TRACKED_GROUPS: usize = 32;
pub(super) const WATCHDOG_STORM_WAKE_DEBOUNCE_MS: u64 = 1200;
pub(super) const WATCHDOG_RELAY_DIAL_WINDOW: Duration = Duration::from_secs(120);
pub(super) const WATCHDOG_RELAY_DIAL_ALERT_TTL: Duration = Duration::from_secs(60);
pub(super) const WATCHDOG_RELAY_DIAL_MAX_ENDPOINTS: usize = 32;
pub(super) const WATCHDOG_RELAY_DIAL_MAX_TIMESTAMPS: usize = 32;
