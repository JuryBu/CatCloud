//! Mihomo YAML configuration compiler, static validator, rule analyzer, and gateway exporter.
//!
//! ## Module Architecture (Acyclic DAG)
//! - `types`: Public constants, DTOs (`CompileInput`, `CompiledCoreConfig`, `CompileStats`,
//!   `StaticValidationReport`, `GatewayExport*`, `BulkRulesParseResult`, etc.), and YAML/SHA-256 helpers.
//! - `rules`: Mihomo rule grammar checks, AI routing defaults, target rewriting, dangling-rule
//!   auditing/repair, bulk rule parsing, and mandatory safety-rule pinning.
//! - `proxies_net`: Node/group compile pruning, chained `dialer-proxy` expansion, dangling dialer
//!   stripping, Sniffer/DNS/TUN builders, and proxy YAML mapping.
//! - `validation`: RFC 7396 YAML Merge Patch, `validate_compiled_yaml`, group cycle detection,
//!   and IPv4/IPv6 anti-loop CIDR checks.
//! - `compiler`: `compile_mihomo_config*` orchestration, post-override MTU/dialer reconciliation,
//!   and preview redaction.
//! - `gateway_redact`: AST-level YAML redaction engine for exported gateway configurations.
//! - `gateway_export`: Transparent gateway, relay fragment, and preferred-node YAML exporters.

mod compiler;
mod gateway_export;
mod gateway_redact;
mod proxies_net;
mod routing_topology;
mod rules;
mod types;
mod validation;

#[cfg(test)]
mod tests;

pub use types::{
    BulkRulesParseResult, CompileInput, CompileStats, CompiledCoreConfig, CompiledDialerBinding,
    CompiledGroupMapping, CompiledRoutingTopology,
    DEFAULT_FALLBACK_GROUP_NAME, DanglingRuleGroupSummary, DanglingRuleKind,
    DanglingRuleRepairAction, DanglingRuleRepairReport, DanglingRulesAudit, DeclaredRuleProviders,
    GatewayExportOptions,
    GatewayExportOutput, GatewayExportProfile, MAX_YAML_BYTES, PREACCEL_AFFINITY_GROUP_PREFIX,
    PREACCEL_FALLBACK_GROUP_NAME, PREACCEL_LB_GROUP_NAME, PREACCEL_SELECT_GROUP_NAME,
    PreAccelTransportDiagnostics, SINGLE_NODE_GROUP_NAME, StaticCheckIssue, StaticCheckSeverity,
    StaticValidationReport, build_preaccel_transport_diagnostics, is_preaccel_dialer_target,
};
pub use rules::{
    MISSING_RULE_PROVIDER_TARGET_PREFIX, audit_dangling_global_rules,
    build_default_ai_routing_rules, cascade_group_name_change_in_global_rules,
    collect_declared_rule_provider_names, collect_declared_rule_providers_checked,
    collect_valid_rule_target_names,
    expand_group_match_rule, extract_mihomo_rule_target, extract_rule_set_provider_names,
    is_builtin_mihomo_rule_target, parse_bulk_rules_text, repair_dangling_global_rules,
    resolve_default_fallback_group_name, rewrite_mihomo_rule_target,
};
pub use proxies_net::{
    TUN_CLOUDFLARE_TUNNEL_ROUTE_EXCLUDE_CIDRS, build_node_proxy_mapping,
    build_tun_route_exclude_addresses, build_tun_route_exclude_addresses_for_ranges,
    build_tun_route_exclude_addresses_with_all_extras, build_tun_route_exclude_addresses_with_extras,
    build_tun_route_exclude_addresses_with_relays, collect_public_relay_exclude_cidrs,
    derive_tun_inet4_from_fake_ip_range, is_effective_domestic_im_tun_bypass_enabled,
    is_effective_tun_lan_bypass_enabled, is_public_relay_host_cidr, pick_safe_tun_inet4_address,
    resolve_effective_tun_device_and_inet4, sanitize_business_node_transport,
    should_emit_tun_device_name,
};
pub use validation::{
    apply_yaml_merge_patch, format_static_validation_summary_zh, validate_compiled_yaml,
};
pub use compiler::{
    compile_mihomo_config, compile_mihomo_config_with_runtime_dir,
    compile_mihomo_config_with_tun_excludes, compile_mihomo_config_with_tun_excludes_and_affinities,
    config_has_explicit_tun_route_exclude_override, redact_compiled_yaml_for_preview,
};
pub use gateway_export::{export_gateway_yaml, export_gateway_yaml_with_affinities};
#[cfg(test)]
use rules::is_match_rule;
