use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Default cost-effective weighting formula favoring upload throughput and low billing multiplier.
pub const DEFAULT_COST_EFFECTIVE_FORMULA: &str =
    "(up_mbps * 35 + min(down_mbps, 200) * 0.25 - ping_ms * 0.08 - jitter_ms * 0.15) / max(multiplier, 0.25)";

/// Cheap-first (data-saver) weighting formula that strictly prioritizes lower billing multipliers
/// (including latency-only nodes without speed samples, avoiding negative-numerator inversion,
/// and capping upload throughput so high-upload expensive nodes do not invert healthy cheaper ones)
/// while ranking speed/latency within the same multiplier tier and enabling graceful return to
/// recovered cheaper nodes during background maintenance.
pub const DEFAULT_CHEAP_FIRST_FORMULA: &str =
    "1000 / max(multiplier, 0.1) + (min(up_mbps, 40) * 2.5 + min(down_mbps, 200) * 0.1 - ping_ms * 0.05 - jitter_ms * 0.1) / max(multiplier, 0.25)";

/// Default raw-performance weighting formula ignoring billing multiplier.
pub const DEFAULT_MAX_PERF_FORMULA: &str =
    "up_mbps * 45 + min(down_mbps, 200) * 0.35 - ping_ms * 0.1";

/// Normalize whitespace around operators/tokens to compare preset formulas reliably.
fn normalize_formula_for_preset_match(expr: &str) -> String {
    expr.chars().filter(|c| !c.is_whitespace()).collect()
}

/// Return `true` when `formula_expr` matches the official cheap-first (low-multiplier priority)
/// preset formula, enabling automatic graceful return from higher-multiplier standbys once a
/// strictly cheaper healthy node recovers.
pub fn is_cheap_multiplier_priority_formula(formula_expr: &str) -> bool {
    let norm = normalize_formula_for_preset_match(formula_expr);
    !norm.is_empty() && norm == normalize_formula_for_preset_match(DEFAULT_CHEAP_FIRST_FORMULA)
}

/// Standard schema identifier for domestic pre-acceleration relay bundles.
pub const MMRELAY_SCHEMA_V1: &str = "mmrelay/v1";

/// Standard role tag for domestic pre-acceleration relay bundles.
pub const MMRELAY_ROLE_DOMESTIC_PRE_ACCEL: &str = "domestic_pre_accel";

/// Selection and routing mode for a smart multi-node group.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum MultiGroupMode {
    #[default]
    StickyBest,
    ConditionalPool,
    LoadBalanceConsistentHash,
    LoadBalanceRoundRobin,
    Manual,
}

impl MultiGroupMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::StickyBest => "sticky_best",
            Self::ConditionalPool => "conditional_pool",
            Self::LoadBalanceConsistentHash => "load_balance_consistent_hash",
            Self::LoadBalanceRoundRobin => "load_balance_round_robin",
            Self::Manual => "manual",
        }
    }

    pub fn from_db_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "sticky_best" => Self::StickyBest,
            "conditional_pool" => Self::ConditionalPool,
            "load_balance_consistent_hash" => Self::LoadBalanceConsistentHash,
            "load_balance_round_robin" => Self::LoadBalanceRoundRobin,
            "manual" => Self::Manual,
            _ => Self::StickyBest,
        }
    }
}

/// Three-way fallback policy when all candidates fall below trigger thresholds or hard gates.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum FallbackPolicy {
    /// Keep connectivity using the highest-scoring gate-passing node and raise a warning.
    #[default]
    DegradeBestWarn,
    /// Temporarily borrow a node from `fallback_pool_id` and probe primary pool for auto recovery.
    CrossPoolEscalate,
    /// Switch group to `REJECT` and sever old connections when hard gates fail across all nodes.
    StrictCircuitBreak,
}

impl FallbackPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::DegradeBestWarn => "degrade_best_warn",
            Self::CrossPoolEscalate => "cross_pool_escalate",
            Self::StrictCircuitBreak => "strict_circuit_break",
        }
    }

    pub fn from_db_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "degrade_best_warn" => Self::DegradeBestWarn,
            "cross_pool_escalate" => Self::CrossPoolEscalate,
            "strict_circuit_break" => Self::StrictCircuitBreak,
            _ => Self::DegradeBestWarn,
        }
    }
}

/// Connection teardown strategy when switching the active node of a group.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SwitchMode {
    /// Actively close existing connections bound to the previous node in this group.
    #[default]
    ForceCloseOld,
    /// Let existing connections finish naturally; route new connections to the new node.
    GracefulNewOnly,
}

impl SwitchMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ForceCloseOld => "force_close_old",
            Self::GracefulNewOnly => "graceful_new_only",
        }
    }

    pub fn from_db_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "force_close_old" => Self::ForceCloseOld,
            "graceful_new_only" => Self::GracefulNewOnly,
            _ => Self::ForceCloseOld,
        }
    }
}

/// Operational health state tracked per multi-group.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum MultiGroupState {
    #[default]
    Idle,
    Healthy,
    DegradedWarn,
    Escalated,
    CircuitOpen,
}

impl MultiGroupState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Healthy => "healthy",
            Self::DegradedWarn => "degraded_warn",
            Self::Escalated => "escalated",
            Self::CircuitOpen => "circuit_open",
        }
    }

    pub fn from_db_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "idle" => Self::Idle,
            "healthy" => Self::Healthy,
            "degraded_warn" => Self::DegradedWarn,
            "escalated" => Self::Escalated,
            "circuit_open" => Self::CircuitOpen,
            _ => Self::Idle,
        }
    }
}

/// Threshold trigger rule causing the arbiter to re-evaluate and switch active nodes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct TriggerRule {
    /// Safe AST boolean expression, e.g. `probe_up("ai") < 1.0 || latency_ms > 1500`.
    pub expr: String,
    /// Consecutive evaluations matching `expr` required before switching.
    pub consecutive_failures: u32,
    /// When true, hard disconnect (`ok == false`) bypasses `cooldown_sec`.
    pub bypass_cooldown_on_disconnect: bool,
}

impl Default for TriggerRule {
    fn default() -> Self {
        Self {
            expr: String::new(),
            consecutive_failures: 2,
            bypass_cooldown_on_disconnect: true,
        }
    }
}

/// Dynamic membership filter for `ConditionalPool` and filtered load-balance groups.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct DynamicFilterSpec {
    /// Optional safe AST expression evaluated per node (e.g. `multiplier <= 1 && google_clean == 1`).
    pub expr: Option<String>,
    pub sub_ids: Vec<String>,
    pub region_codes: Vec<String>,
    pub max_multiplier: Option<f64>,
    pub protocols: Vec<String>,
    pub require_google_clean: bool,
    pub require_443_native: Option<bool>,
}

/// Orchestrated multi-node selection/balancing group persisted in `multi_groups`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct MultiGroup {
    pub id: String,
    pub name: String,
    pub mode: MultiGroupMode,
    pub match_rules: Vec<String>,
    pub member_node_ids: Vec<String>,
    /// Optional subset of `member_node_ids` designated as in-group fallback seats.
    /// During normal operation primary members (`member_node_ids \ fallback_member_node_ids`)
    /// are strictly preferred; fallback seats take over automatically when all eligible primaries
    /// are unavailable, and background maintenance smoothly returns to primaries once recovered.
    #[serde(default)]
    pub fallback_member_node_ids: Vec<String>,
    pub dynamic_filter: Option<DynamicFilterSpec>,
    pub primary_probe_id: Option<String>,
    pub hard_gates: Vec<String>,
    pub trigger_rules: Vec<TriggerRule>,
    pub formula_expr: String,
    pub fallback_policy: FallbackPolicy,
    pub fallback_pool_id: Option<String>,
    /// RFC3339 timestamp recorded when cross-pool escalation started; cleared on recovery.
    pub escalated_since: Option<String>,
    /// Background recovery probe interval (seconds) while escalated to a fallback pool.
    pub recover_probe_interval_sec: u64,
    pub switch_mode: SwitchMode,
    pub cooldown_sec: u64,
    pub hysteresis_pct: f64,
    pub active_node_id: Option<String>,
    pub state: MultiGroupState,
    /// When `true`, this group's `match_rules` remain active for split routing even if it is not
    /// the currently selected active home group. Defaults to `false` to prevent unselected groups
    /// from silently hijacking traffic.
    #[serde(default)]
    pub independent_routing: bool,
}

impl Default for MultiGroup {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            mode: MultiGroupMode::StickyBest,
            match_rules: Vec::new(),
            member_node_ids: Vec::new(),
            fallback_member_node_ids: Vec::new(),
            dynamic_filter: None,
            primary_probe_id: None,
            hard_gates: Vec::new(),
            trigger_rules: Vec::new(),
            formula_expr: DEFAULT_COST_EFFECTIVE_FORMULA.to_string(),
            fallback_policy: FallbackPolicy::DegradeBestWarn,
            fallback_pool_id: None,
            escalated_since: None,
            recover_probe_interval_sec: 120,
            switch_mode: SwitchMode::ForceCloseOld,
            cooldown_sec: 60,
            hysteresis_pct: 20.0,
            active_node_id: None,
            state: MultiGroupState::Idle,
            independent_routing: false,
        }
    }
}

impl MultiGroup {
    /// Normalize `fallback_member_node_ids` in place: trim whitespace, drop empty entries,
    /// deduplicate preserving first-seen order, and strictly restrict to trimmed IDs present in
    /// `self.member_node_ids`.
    pub fn normalize_fallback_members(&mut self) {
        let member_set: HashSet<&str> = self
            .member_node_ids
            .iter()
            .map(|id| id.trim())
            .filter(|id| !id.is_empty())
            .collect();
        let mut seen: HashSet<String> = HashSet::with_capacity(self.fallback_member_node_ids.len());
        let mut normalized: Vec<String> = Vec::with_capacity(self.fallback_member_node_ids.len());
        for raw in &self.fallback_member_node_ids {
            let trimmed = raw.trim();
            if trimmed.is_empty() || !member_set.contains(trimmed) {
                continue;
            }
            if seen.insert(trimmed.to_string()) {
                normalized.push(trimmed.to_string());
            }
        }
        self.fallback_member_node_ids = normalized;
    }

    /// Return `true` iff `node_id` is both a member of `member_node_ids` and designated in
    /// `fallback_member_node_ids`.
    pub fn is_fallback_member(&self, node_id: &str) -> bool {
        let id = node_id.trim();
        if id.is_empty() {
            return false;
        }
        self.member_node_ids.iter().any(|m| m.trim() == id)
            && self.fallback_member_node_ids.iter().any(|f| f.trim() == id)
    }

    /// Return ordered, deduplicated primary (non-fallback) member IDs from `member_node_ids`.
    pub fn primary_member_ids(&self) -> Vec<String> {
        let fallback_set: HashSet<&str> = self
            .fallback_member_node_ids
            .iter()
            .map(|id| id.trim())
            .filter(|id| !id.is_empty())
            .collect();
        let mut seen: HashSet<&str> = HashSet::with_capacity(self.member_node_ids.len());
        let mut out = Vec::with_capacity(self.member_node_ids.len());
        for raw in &self.member_node_ids {
            let trimmed = raw.trim();
            if trimmed.is_empty() || fallback_set.contains(trimmed) {
                continue;
            }
            if seen.insert(trimmed) {
                out.push(trimmed.to_string());
            }
        }
        out
    }

    /// Return `true` iff this group's routing mode actually supports in-group primary/fallback
    /// stratification (`StickyBest` or `ConditionalPool`). `Manual` and load-balance modes flatten
    /// all members in Mihomo, so fallback stratification is inactive for them.
    pub fn supports_in_group_fallback_seats(&self) -> bool {
        matches!(
            self.mode,
            MultiGroupMode::StickyBest | MultiGroupMode::ConditionalPool
        )
    }

    /// Return `true` iff the provided enabled candidate pool contains at least one primary
    /// (non-fallback) member AND at least one fallback member, AND the group mode supports
    /// in-group fallback stratification (`StickyBest` | `ConditionalPool`). When all enabled
    /// candidates are marked fallback (or none are), stratification degrades cleanly to a single
    /// tier without ever deadlocking selection.
    pub fn has_effective_fallback_split(&self, enabled_pool_ids: &HashSet<&str>) -> bool {
        if !self.supports_in_group_fallback_seats() {
            return false;
        }
        let mut has_primary = false;
        let mut has_fallback = false;
        for &raw in enabled_pool_ids {
            let id = raw.trim();
            if id.is_empty() {
                continue;
            }
            if self.is_fallback_member(id) {
                has_fallback = true;
            } else {
                has_primary = true;
            }
            if has_primary && has_fallback {
                return true;
            }
        }
        false
    }

    /// Declarative fallback-seat display state: `true` when `active_node_id` is a fallback member
    /// and the group declares at least one static primary member. Separate from runtime
    /// `AutoFailover` return eligibility (which also checks user provenance and enabled primaries).
    pub fn is_active_in_fallback_mode(&self) -> bool {
        let Some(active) = self
            .active_node_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return false;
        };
        self.is_fallback_member(active) && !self.primary_member_ids().is_empty()
    }

    /// Effective fallback-seat runtime state against a concrete enabled candidate pool: `true`
    /// only when `active_node_id` is an enabled fallback member AND the group has an effective
    /// split (at least one enabled primary member exists in `enabled_pool_ids`).
    pub fn is_active_in_effective_fallback_mode(&self, enabled_pool_ids: &HashSet<&str>) -> bool {
        let Some(active) = self
            .active_node_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return false;
        };
        enabled_pool_ids.contains(active)
            && self.is_fallback_member(active)
            && self.has_effective_fallback_split(enabled_pool_ids)
    }

    /// Context-aware fallback-seat runtime state against the full set of enabled node IDs:
    /// returns `false` for `Manual` groups (which never auto-failover/auto-return), and
    /// intersects `self.member_node_ids` with `enabled_node_ids` so unrelated enabled nodes outside
    /// this group never masquerade as enabled primaries.
    pub fn is_active_in_fallback_mode_with_nodes(&self, enabled_node_ids: &HashSet<&str>) -> bool {
        if self.mode == MultiGroupMode::Manual {
            return false;
        }
        let member_enabled_pool: HashSet<&str> = self
            .member_node_ids
            .iter()
            .map(|id| id.trim())
            .filter(|id| !id.is_empty() && enabled_node_ids.contains(id))
            .collect();
        self.is_active_in_effective_fallback_mode(&member_enabled_pool)
    }
}

/// Domestic pre-acceleration relay entry aligned with `mmrelay/v1` and `preaccel_relays`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct PreAccelRelay {
    pub id: String,
    pub name: String,
    pub provider: String,
    pub region: String,
    pub server: String,
    pub port: u16,
    pub protocol: String,
    pub password: String,
    /// Optional TLS SNI / VLESS `servername`. Must remain empty for pure-IP domestic :443 relays.
    #[serde(alias = "servername")]
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
    /// Lower numeric value means higher priority in active-standby fallback ordering.
    pub priority: i32,
    pub expires_at: Option<String>,
    pub enabled: bool,
    pub last_probe_ms: Option<f64>,
    pub last_mbps: Option<f64>,
    pub last_up_mbps: Option<f64>,
    pub last_down_mbps: Option<f64>,
    /// Theoretical maximum upload throughput (Mbps) measured directly through this relay alone.
    #[serde(default)]
    pub last_direct_up_mbps: Option<f64>,
    /// Theoretical maximum download throughput (Mbps) measured directly through this relay alone.
    #[serde(default)]
    pub last_direct_down_mbps: Option<f64>,
    /// Display name of the overseas reference node used in the last two-hop speed benchmark.
    #[serde(default)]
    pub last_speed_ref_node: Option<String>,
    /// Whether this domestic relay host has public IPv6 egress capable of chaining IPv6-only business nodes.
    #[serde(default)]
    pub supports_ipv6: bool,
}

impl Default for PreAccelRelay {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            provider: String::new(),
            region: String::new(),
            server: String::new(),
            port: 443,
            protocol: "anytls".to_string(),
            password: String::new(),
            sni: None,
            skip_cert_verify: true,
            priority: 100,
            expires_at: None,
            enabled: true,
            last_probe_ms: None,
            last_mbps: None,
            last_up_mbps: None,
            last_down_mbps: None,
            last_direct_up_mbps: None,
            last_direct_down_mbps: None,
            last_speed_ref_node: None,
            supports_ipv6: false,
        }
    }
}

impl PreAccelRelay {
    /// Returns true if a non-empty SNI / servername is configured.
    pub fn has_non_empty_sni(&self) -> bool {
        self.sni
            .as_deref()
            .is_some_and(|value| !value.trim().is_empty())
    }
}

/// Interchange envelope for `mmrelay/v1` domestic pre-acceleration relay lists.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct MmRelayBundleV1 {
    pub schema: String,
    pub role: String,
    pub relays: Vec<PreAccelRelay>,
}

impl Default for MmRelayBundleV1 {
    fn default() -> Self {
        Self {
            schema: MMRELAY_SCHEMA_V1.to_string(),
            role: MMRELAY_ROLE_DOMESTIC_PRE_ACCEL.to_string(),
            relays: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_group_independent_routing_defaults_false_and_deserializes_legacy_json() {
        let def = MultiGroup::default();
        assert!(!def.independent_routing);

        let legacy: MultiGroup =
            serde_json::from_str(r#"{"id":"grp-legacy","name":"Legacy AI"}"#).unwrap();
        assert_eq!(legacy.id, "grp-legacy");
        assert!(!legacy.independent_routing);

        let enabled: MultiGroup = serde_json::from_str(
            r#"{"id":"grp-split","name":"Split AI","independent_routing":true}"#,
        )
        .unwrap();
        assert!(enabled.independent_routing);
    }

    #[test]
    fn preaccel_relay_supports_ipv6_defaults_false_and_deserializes_legacy_json() {
        let def = PreAccelRelay::default();
        assert!(!def.supports_ipv6);
        assert_eq!(def.last_speed_ref_node, None);

        let legacy: PreAccelRelay = serde_json::from_str(
            r#"{"id":"relay-1","name":"CN-GZ","server":"203.0.113.10","port":443,"protocol":"anytls","password":"pw"}"#,
        )
        .unwrap();
        assert!(!legacy.supports_ipv6);
        assert_eq!(legacy.last_speed_ref_node, None);

        let v6_enabled: PreAccelRelay = serde_json::from_str(
            r#"{"id":"relay-v6","name":"CN-V6","server":"203.0.113.11","port":443,"protocol":"anytls","password":"pw","supports_ipv6":true,"last_speed_ref_node":"TW-Ref-01"}"#,
        )
        .unwrap();
        assert!(v6_enabled.supports_ipv6);
        assert_eq!(v6_enabled.last_speed_ref_node.as_deref(), Some("TW-Ref-01"));
    }

    #[test]
    fn multi_group_mode_manual_roundtrips_db_and_serde() {
        assert_eq!(MultiGroupMode::Manual.as_str(), "manual");
        assert_eq!(MultiGroupMode::from_db_str("manual"), MultiGroupMode::Manual);
        assert_eq!(MultiGroupMode::from_db_str(" MANUAL "), MultiGroupMode::Manual);

        let serialized = serde_json::to_string(&MultiGroupMode::Manual).unwrap();
        assert_eq!(serialized, "\"manual\"");
        let parsed: MultiGroupMode = serde_json::from_str(&serialized).unwrap();
        assert_eq!(parsed, MultiGroupMode::Manual);

        let group: MultiGroup =
            serde_json::from_str(r#"{"id":"grp-manual","name":"Manual Pin","mode":"manual"}"#)
                .unwrap();
        assert_eq!(group.mode, MultiGroupMode::Manual);
    }

    #[test]
    fn multi_group_fallback_members_normalize_and_split_semantics() {
        let legacy: MultiGroup =
            serde_json::from_str(r#"{"id":"grp-old","name":"Old"}"#).unwrap();
        assert!(legacy.fallback_member_node_ids.is_empty());
        assert!(!legacy.is_active_in_fallback_mode());

        let mut grp = MultiGroup {
            id: "grp-tw".into(),
            name: "TW".into(),
            member_node_ids: vec!["tw-1".into(), "tw-2".into(), "jp-fb".into()],
            fallback_member_node_ids: vec![
                " ".into(),
                "jp-fb".into(),
                "orphan-node".into(),
                " jp-fb ".into(),
            ],
            active_node_id: Some("jp-fb".into()),
            ..Default::default()
        };
        grp.normalize_fallback_members();
        assert_eq!(grp.fallback_member_node_ids, vec!["jp-fb"]);
        assert_eq!(grp.primary_member_ids(), vec!["tw-1", "tw-2"]);
        assert!(grp.is_fallback_member("jp-fb"));
        assert!(!grp.is_fallback_member("tw-1"));
        assert!(!grp.is_fallback_member("orphan-node"));
        assert!(grp.is_active_in_fallback_mode());

        // Effective split requires at least one enabled primary + one enabled fallback.
        let both: HashSet<&str> = ["tw-1", "jp-fb"].into_iter().collect();
        assert!(grp.has_effective_fallback_split(&both));
        assert!(grp.is_active_in_effective_fallback_mode(&both));
        assert!(grp.is_active_in_fallback_mode_with_nodes(&both));

        let only_fb: HashSet<&str> = ["jp-fb"].into_iter().collect();
        assert!(!grp.has_effective_fallback_split(&only_fb));
        assert!(!grp.is_active_in_effective_fallback_mode(&only_fb));
        assert!(!grp.is_active_in_fallback_mode_with_nodes(&only_fb));

        // Unrelated enabled nodes outside `member_node_ids` must NOT count as enabled primaries.
        let outside_only: HashSet<&str> = ["jp-fb", "outside-enabled"].into_iter().collect();
        assert!(!grp.is_active_in_fallback_mode_with_nodes(&outside_only));

        // Disabled active fallback node MUST NOT report active fallback mode even when another
        // fallback member and primary member remain enabled.
        let mut grp_two_fb = grp.clone();
        grp_two_fb.member_node_ids.push("jp-fb2".into());
        grp_two_fb.fallback_member_node_ids.push("jp-fb2".into());
        let active_disabled_pool: HashSet<&str> = ["tw-1", "jp-fb2"].into_iter().collect();
        assert!(grp_two_fb.has_effective_fallback_split(&active_disabled_pool));
        assert!(!grp_two_fb.is_active_in_effective_fallback_mode(&active_disabled_pool));
        assert!(!grp_two_fb.is_active_in_fallback_mode_with_nodes(&active_disabled_pool));

        // Manual and load-balance modes never stratify or report active fallback failover mode.
        let mut manual_grp = grp.clone();
        manual_grp.mode = MultiGroupMode::Manual;
        assert!(!manual_grp.has_effective_fallback_split(&both));
        assert!(!manual_grp.is_active_in_fallback_mode_with_nodes(&both));

        let mut lb_grp = grp.clone();
        lb_grp.mode = MultiGroupMode::LoadBalanceRoundRobin;
        assert!(!lb_grp.has_effective_fallback_split(&both));
        assert!(!lb_grp.is_active_in_fallback_mode_with_nodes(&both));

        // All members marked fallback -> declarative active fallback mode is false (no primaries).
        let mut all_fb = grp.clone();
        all_fb.fallback_member_node_ids = vec!["tw-1".into(), "tw-2".into(), "jp-fb".into()];
        assert!(all_fb.primary_member_ids().is_empty());
        assert!(!all_fb.is_active_in_fallback_mode());
        assert!(!all_fb.has_effective_fallback_split(&both));
    }
}
