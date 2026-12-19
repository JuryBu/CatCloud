use super::helpers::non_empty_str;
use super::{
    detect_is_443_native, detect_region_code, extract_auto_tags, extract_multiplier, json_to_u16,
    json_to_u64, normalize_protocol,
};
use crate::error::{CatError, CatResult};
use crate::models::ProxyNode;
use serde::de::{DeserializeSeed, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt;

const MAX_YAML_VALUE_NODES: usize = 250_000;
const MAX_YAML_ALLOC_BYTES: usize = 32 * 1024 * 1024;
const MAX_YAML_NESTING_DEPTH: usize = 64;
const YAML_VALUE_NODE_OVERHEAD_BYTES: usize = std::mem::size_of::<serde_yaml_ng::Value>();
const YAML_MAP_ENTRY_OVERHEAD_BYTES: usize = std::mem::size_of::<serde_yaml_ng::Value>() * 2;

/// Streaming allocation & depth budget enforced mid-deserialization so YAML billion-laughs /
/// exponential alias bombs abort immediately before unbounded memory expansion occurs.
struct YamlParseBudget {
    remaining_nodes: usize,
    remaining_bytes: usize,
    breach_reason: Option<String>,
}

impl YamlParseBudget {
    fn new() -> Self {
        Self {
            remaining_nodes: MAX_YAML_VALUE_NODES,
            remaining_bytes: MAX_YAML_ALLOC_BYTES,
            breach_reason: None,
        }
    }

    fn record_breach(&mut self, msg: String) -> String {
        if self.breach_reason.is_none() {
            self.breach_reason = Some(msg.clone());
        }
        msg
    }

    fn check_depth(&mut self, depth: usize) -> Result<(), String> {
        if depth > MAX_YAML_NESTING_DEPTH {
            return Err(self.record_breach(format!(
                "订阅或分享包 YAML 嵌套层级超过 {MAX_YAML_NESTING_DEPTH} 层安全上限，已拒绝解析以防栈溢出或内存溢出"
            )));
        }
        Ok(())
    }

    fn charge_node(&mut self, extra_bytes: usize) -> Result<(), String> {
        if self.remaining_nodes == 0 {
            return Err(self.record_breach(format!(
                "订阅或分享包 YAML 展开后节点数超过 {MAX_YAML_VALUE_NODES} 安全上限，已中止解析以防内存溢出"
            )));
        }
        self.remaining_nodes -= 1;
        self.charge_bytes(YAML_VALUE_NODE_OVERHEAD_BYTES.saturating_add(extra_bytes))
    }

    fn charge_bytes(&mut self, bytes: usize) -> Result<(), String> {
        if bytes > self.remaining_bytes {
            self.remaining_bytes = 0;
            return Err(self.record_breach(format!(
                "订阅或分享包 YAML 展开后内存占用超过 {} MiB 安全上限，已中止解析以防内存溢出",
                MAX_YAML_ALLOC_BYTES / (1024 * 1024)
            )));
        }
        self.remaining_bytes -= bytes;
        Ok(())
    }
}

struct BudgetedTagSeed<'a> {
    budget: &'a mut YamlParseBudget,
}

impl<'de, 'a> Visitor<'de> for BudgetedTagSeed<'a> {
    type Value = serde_yaml_ng::value::Tag;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a YAML tag string")
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        self.visit_string(v.to_owned())
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        if v.is_empty() {
            return Err(E::custom("empty YAML tag is not allowed"));
        }
        self.budget.charge_bytes(v.len()).map_err(E::custom)?;
        Ok(serde_yaml_ng::value::Tag::new(v))
    }
}

impl<'de, 'a> DeserializeSeed<'de> for BudgetedTagSeed<'a> {
    type Value = serde_yaml_ng::value::Tag;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        deserializer.deserialize_string(self)
    }
}

struct BudgetedYamlSeed<'a> {
    budget: &'a mut YamlParseBudget,
    depth: usize,
}

struct BudgetedYamlVisitor<'a> {
    budget: &'a mut YamlParseBudget,
    depth: usize,
}

impl<'de, 'a> DeserializeSeed<'de> for BudgetedYamlSeed<'a> {
    type Value = serde_yaml_ng::Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        self.budget
            .check_depth(self.depth)
            .map_err(serde::de::Error::custom)?;
        deserializer.deserialize_any(BudgetedYamlVisitor {
            budget: self.budget,
            depth: self.depth,
        })
    }
}

impl<'de, 'a> Visitor<'de> for BudgetedYamlVisitor<'a> {
    type Value = serde_yaml_ng::Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any YAML value")
    }

    fn visit_bool<E>(self, b: bool) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        self.budget.charge_node(0).map_err(E::custom)?;
        Ok(serde_yaml_ng::Value::Bool(b))
    }

    fn visit_i64<E>(self, i: i64) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        self.budget.charge_node(0).map_err(E::custom)?;
        Ok(serde_yaml_ng::Value::Number(i.into()))
    }

    fn visit_u64<E>(self, u: u64) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        self.budget.charge_node(0).map_err(E::custom)?;
        Ok(serde_yaml_ng::Value::Number(u.into()))
    }

    fn visit_f64<E>(self, f: f64) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        self.budget.charge_node(0).map_err(E::custom)?;
        Ok(serde_yaml_ng::Value::Number(f.into()))
    }

    fn visit_str<E>(self, s: &str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        self.budget.charge_node(s.len()).map_err(E::custom)?;
        Ok(serde_yaml_ng::Value::String(s.to_owned()))
    }

    fn visit_string<E>(self, s: String) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        self.budget.charge_node(s.len()).map_err(E::custom)?;
        Ok(serde_yaml_ng::Value::String(s))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        self.budget.charge_node(0).map_err(E::custom)?;
        Ok(serde_yaml_ng::Value::Null)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        self.budget.charge_node(0).map_err(E::custom)?;
        Ok(serde_yaml_ng::Value::Null)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        let next_depth = self.depth.saturating_add(1);
        BudgetedYamlSeed {
            budget: self.budget,
            depth: next_depth,
        }
        .deserialize(deserializer)
    }

    fn visit_newtype_struct<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        self.budget
            .charge_node(0)
            .map_err(serde::de::Error::custom)?;
        let next_depth = self.depth.saturating_add(1);
        BudgetedYamlSeed {
            budget: self.budget,
            depth: next_depth,
        }
        .deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut seq_access: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        self.budget
            .charge_node(0)
            .map_err(serde::de::Error::custom)?;
        let next_depth = self.depth.saturating_add(1);
        let mut seq = serde_yaml_ng::Sequence::new();
        while let Some(elem) = seq_access.next_element_seed(BudgetedYamlSeed {
            budget: &mut *self.budget,
            depth: next_depth,
        })? {
            seq.push(elem);
        }
        Ok(serde_yaml_ng::Value::Sequence(seq))
    }

    fn visit_map<A>(self, mut map_access: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        self.budget
            .charge_node(0)
            .map_err(serde::de::Error::custom)?;
        let next_depth = self.depth.saturating_add(1);
        let mut map = serde_yaml_ng::Mapping::new();
        while let Some(key) = map_access.next_key_seed(BudgetedYamlSeed {
            budget: &mut *self.budget,
            depth: next_depth,
        })? {
            let val = map_access.next_value_seed(BudgetedYamlSeed {
                budget: &mut *self.budget,
                depth: next_depth,
            })?;
            self.budget
                .charge_bytes(YAML_MAP_ENTRY_OVERHEAD_BYTES)
                .map_err(serde::de::Error::custom)?;
            map.insert(key, val);
        }
        Ok(serde_yaml_ng::Value::Mapping(map))
    }

    fn visit_enum<A>(self, data: A) -> Result<Self::Value, A::Error>
    where
        A: EnumAccess<'de>,
    {
        self.budget
            .charge_node(0)
            .map_err(serde::de::Error::custom)?;
        let (tag, variant) = data.variant_seed(BudgetedTagSeed {
            budget: &mut *self.budget,
        })?;
        let next_depth = self.depth.saturating_add(1);
        let value = variant.newtype_variant_seed(BudgetedYamlSeed {
            budget: &mut *self.budget,
            depth: next_depth,
        })?;
        Ok(serde_yaml_ng::Value::Tagged(Box::new(
            serde_yaml_ng::value::TaggedValue { tag, value },
        )))
    }
}

/// Iteratively verify YAML AST node count, byte budget, and nesting depth after `apply_merge()`.
fn validate_yaml_value_budget(root: &serde_yaml_ng::Value) -> CatResult<()> {
    let mut stack: Vec<(&serde_yaml_ng::Value, usize)> = vec![(root, 0)];
    let mut visited_nodes: usize = 0;
    let mut total_bytes: usize = 0;

    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_YAML_NESTING_DEPTH {
            return Err(CatError::Security(format!(
                "订阅或分享包 YAML 合并后嵌套层级超过 {MAX_YAML_NESTING_DEPTH} 层安全上限，已拒绝解析以防内存溢出"
            )));
        }
        visited_nodes += 1;
        if visited_nodes > MAX_YAML_VALUE_NODES {
            return Err(CatError::Security(format!(
                "订阅或分享包 YAML 展开后节点数超过 {MAX_YAML_VALUE_NODES} 安全上限，已拒绝解析以防内存溢出"
            )));
        }
        let node_bytes = match node {
            serde_yaml_ng::Value::String(s) => {
                YAML_VALUE_NODE_OVERHEAD_BYTES.saturating_add(s.len())
            }
            serde_yaml_ng::Value::Mapping(map) => YAML_VALUE_NODE_OVERHEAD_BYTES
                .saturating_add(map.len().saturating_mul(YAML_MAP_ENTRY_OVERHEAD_BYTES)),
            serde_yaml_ng::Value::Tagged(tagged) => {
                YAML_VALUE_NODE_OVERHEAD_BYTES.saturating_add(tagged.tag.to_string().len())
            }
            _ => YAML_VALUE_NODE_OVERHEAD_BYTES,
        };
        total_bytes = total_bytes.saturating_add(node_bytes);
        if total_bytes > MAX_YAML_ALLOC_BYTES {
            return Err(CatError::Security(format!(
                "订阅或分享包 YAML 展开后内存占用超过 {} MiB 安全上限，已拒绝解析以防内存溢出",
                MAX_YAML_ALLOC_BYTES / (1024 * 1024)
            )));
        }

        let next_depth = depth.saturating_add(1);
        match node {
            serde_yaml_ng::Value::Sequence(seq) => {
                for item in seq {
                    stack.push((item, next_depth));
                }
            }
            serde_yaml_ng::Value::Mapping(map) => {
                for (k, v) in map {
                    stack.push((k, next_depth));
                    stack.push((v, next_depth));
                }
            }
            serde_yaml_ng::Value::Tagged(tagged) => {
                stack.push((&tagged.value, next_depth));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Parse YAML text using a streaming budgeted `serde_yaml_ng::Deserializer` + `apply_merge()`
/// so YAML anchors and `<<: *anchor` merges are fully expanded before inspection, while
/// enforcing live node, byte, and nesting depth budgets against billion-laughs OOM bombs.
pub(crate) fn parse_clash_yaml_value(text: &str) -> CatResult<serde_yaml_ng::Value> {
    let mut budget = YamlParseBudget::new();
    let de = serde_yaml_ng::Deserializer::from_str(text);
    let parsed = BudgetedYamlSeed {
        budget: &mut budget,
        depth: 0,
    }
    .deserialize(de);
    let mut val = parsed.map_err(|e| {
        if let Some(reason) = budget.breach_reason.take() {
            tracing::warn!(error = %e, "subscription YAML rejected by streaming budget guard");
            return CatError::Security(reason);
        }
        let err_text = e.to_string();
        if err_text.contains("recursion limit exceeded")
            || err_text.contains("repetition limit exceeded")
        {
            tracing::warn!(error = %e, "subscription YAML rejected by parser safety limit");
            return CatError::Security(
                "订阅或分享包 YAML 触发解析安全上限（疑似锚点炸弹或过深嵌套），已拒绝解析以防内存溢出"
                    .to_string(),
            );
        }
        tracing::debug!(error = %e, "subscription YAML parse failed");
        CatError::Validation(
            "订阅 YAML 格式有误，无法解析（请确认内容为完整的 Clash/Mihomo 配置文件）"
                .to_string(),
        )
    })?;
    val.apply_merge().map_err(|e| {
        tracing::debug!(error = %e, "subscription YAML anchor merge failed");
        CatError::Validation(
            "订阅 YAML 锚点合并失败，配置中可能存在无效的引用定义".to_string(),
        )
    })?;
    validate_yaml_value_budget(&val)?;
    Ok(val)
}

/// Convert a `serde_yaml_ng::Value` into a `serde_json::Value` safely, coercing
/// non-string mapping keys to strings.
pub(crate) fn yaml_value_to_json(val: &serde_yaml_ng::Value) -> serde_json::Value {
    match val {
        serde_yaml_ng::Value::Null => serde_json::Value::Null,
        serde_yaml_ng::Value::Bool(b) => serde_json::Value::Bool(*b),
        serde_yaml_ng::Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                serde_json::Value::Number(serde_json::Number::from(u))
            } else if let Some(i) = n.as_i64() {
                serde_json::Value::Number(serde_json::Number::from(i))
            } else if let Some(f) = n.as_f64() {
                serde_json::Number::from_f64(f)
                    .map(serde_json::Value::Number)
                    .unwrap_or(serde_json::Value::Null)
            } else {
                serde_json::Value::Null
            }
        }
        serde_yaml_ng::Value::String(s) => serde_json::Value::String(s.clone()),
        serde_yaml_ng::Value::Sequence(seq) => {
            serde_json::Value::Array(seq.iter().map(yaml_value_to_json).collect())
        }
        serde_yaml_ng::Value::Mapping(map) => {
            let mut obj = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let key_str = yaml_key_to_string(k);
                obj.insert(key_str, yaml_value_to_json(v));
            }
            serde_json::Value::Object(obj)
        }
        serde_yaml_ng::Value::Tagged(tagged) => yaml_value_to_json(&tagged.value),
    }
}

fn yaml_key_to_string(key: &serde_yaml_ng::Value) -> String {
    match key {
        serde_yaml_ng::Value::String(s) => s.clone(),
        serde_yaml_ng::Value::Bool(b) => b.to_string(),
        serde_yaml_ng::Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                u.to_string()
            } else if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(f) = n.as_f64() {
                f.to_string()
            } else {
                "null".to_string()
            }
        }
        serde_yaml_ng::Value::Null => "null".to_string(),
        other => serde_yaml_ng::to_string(other)
            .unwrap_or_default()
            .trim()
            .to_string(),
    }
}

pub(crate) fn extract_nodes_from_clash_yaml(
    sub_id: &str,
    yaml_val: &serde_yaml_ng::Value,
) -> CatResult<(Vec<ProxyNode>, Vec<String>)> {
    let Some(root_map) = yaml_val.as_mapping() else {
        return Err(CatError::Validation(
            "订阅内容不是有效的 Clash YAML 配置格式，请确认复制的是完整订阅链接".to_string(),
        ));
    };

    let proxies_val = root_map
        .get(serde_yaml_ng::Value::String("proxies".to_string()))
        .or_else(|| root_map.get(serde_yaml_ng::Value::String("Proxy".to_string())));

    let Some(proxies_val) = proxies_val else {
        return Err(CatError::Validation(
            "订阅配置中缺少 proxies 节点列表，请确认该链接为有效的代理订阅".to_string(),
        ));
    };

    let Some(seq) = proxies_val.as_sequence() else {
        if proxies_val.is_null() {
            return Ok((Vec::new(), vec!["proxies 字段为空".to_string()]));
        }
        return Err(CatError::Validation(
            "订阅配置中的 proxies 字段格式不正确（应为节点数组）".to_string(),
        ));
    };

    let mut nodes = Vec::with_capacity(seq.len());
    let mut warnings = Vec::new();
    let mut used_ids = HashSet::with_capacity(seq.len());

    for (idx, item) in seq.iter().enumerate() {
        let json_item = yaml_value_to_json(item);
        let Some(obj) = json_item.as_object() else {
            warnings.push(format!("已跳过第 {} 条节点：格式不是键值对对象", idx + 1));
            continue;
        };
        match node_from_clash_json(sub_id, obj, &mut used_ids) {
            Ok(node) => nodes.push(node),
            Err(reason) => warnings.push(format!("已跳过第 {} 条节点：{reason}", idx + 1)),
        }
    }

    Ok((nodes, warnings))
}

pub(super) fn extract_nodes_from_clash_json_root(
    sub_id: &str,
    json_val: &serde_json::Value,
) -> Option<(Vec<ProxyNode>, Vec<String>)> {
    let arr = json_val.get("proxies").and_then(serde_json::Value::as_array)?;
    let mut nodes = Vec::with_capacity(arr.len());
    let mut warnings = Vec::new();
    let mut used_ids = HashSet::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            warnings.push(format!("已跳过第 {} 条节点：格式不是对象", idx + 1));
            continue;
        };
        match node_from_clash_json(sub_id, obj, &mut used_ids) {
            Ok(node) => nodes.push(node),
            Err(reason) => warnings.push(format!("已跳过第 {} 条节点：{reason}", idx + 1)),
        }
    }
    Some((nodes, warnings))
}

/// Extract proxy nodes from a standard sing-box JSON document containing an `outbounds` array,
/// translating sing-box fields (`server_port`, object `tls`, `transport`, `reality`, `obfs`, etc.)
/// into Mihomo-compatible `raw_config` maps.
pub(crate) fn extract_nodes_from_singbox_json(
    sub_id: &str,
    json_val: &serde_json::Value,
) -> Option<(Vec<ProxyNode>, Vec<String>)> {
    let outbounds = json_val
        .get("outbounds")
        .and_then(serde_json::Value::as_array)?;
    let mut nodes = Vec::new();
    let mut warnings = Vec::new();
    let mut used_ids = HashSet::new();

    for (idx, item) in outbounds.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let raw_type = obj
            .get("type")
            .or_else(|| obj.get("protocol"))
            .and_then(serde_json::Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if matches!(
            raw_type.as_str(),
            "" | "direct"
                | "block"
                | "dns"
                | "selector"
                | "urltest"
                | "freedom"
                | "blackhole"
                | "loopback"
        ) {
            continue;
        }
        if let Some(node) = node_from_singbox_outbound(sub_id, obj, &mut used_ids) {
            nodes.push(node);
        } else {
            let tag = obj
                .get("tag")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("未命名");
            warnings.push(format!(
                "已跳过 sing-box outbounds[{}]（{tag}）：协议暂不支持或缺少必要连接参数",
                idx + 1
            ));
        }
    }
    Some((nodes, warnings))
}

fn json_value_to_header_strings(val: &serde_json::Value) -> Vec<String> {
    match val {
        serde_json::Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                Vec::new()
            } else {
                vec![t.to_string()]
            }
        }
        serde_json::Value::Array(arr) => arr
            .iter()
            .filter_map(|item| match item {
                serde_json::Value::String(s) => {
                    let t = s.trim();
                    (!t.is_empty()).then(|| t.to_string())
                }
                serde_json::Value::Number(n) => Some(n.to_string()),
                serde_json::Value::Bool(b) => Some(b.to_string()),
                _ => None,
            })
            .collect(),
        serde_json::Value::Number(n) => vec![n.to_string()],
        serde_json::Value::Bool(b) => vec![b.to_string()],
        _ => Vec::new(),
    }
}

/// Normalize Mihomo `ws-opts.headers` (`map[string]string`):
/// array values are flattened to a scalar string (first non-empty item for `Host`,
/// comma-joined for multi-value headers).
pub(crate) fn normalize_ws_headers_map(
    headers: &serde_json::Map<String, serde_json::Value>,
) -> serde_json::Map<String, serde_json::Value> {
    let mut out = serde_json::Map::with_capacity(headers.len());
    for (k, v) in headers {
        let key = k.trim();
        if key.is_empty() {
            continue;
        }
        let vals = json_value_to_header_strings(v);
        if vals.is_empty() {
            continue;
        }
        let scalar = if key.eq_ignore_ascii_case("host") || vals.len() == 1 {
            vals[0].clone()
        } else {
            vals.join(", ")
        };
        out.insert(key.to_string(), serde_json::Value::String(scalar));
    }
    out
}

/// Normalize Mihomo `http-opts.headers` (`map[string][]string`):
/// scalar values are wrapped into single-element arrays, and optional sing-box
/// `transport.host` entries are merged into the `Host` array.
fn normalize_http_headers_map(
    headers: Option<&serde_json::Map<String, serde_json::Value>>,
    transport_host: Option<&serde_json::Value>,
) -> serde_json::Map<String, serde_json::Value> {
    let mut out = serde_json::Map::new();
    let mut host_values: Vec<String> = Vec::new();
    if let Some(map) = headers {
        for (k, v) in map {
            let key = k.trim();
            if key.is_empty() {
                continue;
            }
            let vals = json_value_to_header_strings(v);
            if vals.is_empty() {
                continue;
            }
            if key.eq_ignore_ascii_case("host") {
                for h in vals {
                    if !host_values.contains(&h) {
                        host_values.push(h);
                    }
                }
            } else {
                out.insert(key.to_string(), serde_json::json!(vals));
            }
        }
    }
    if let Some(host_val) = transport_host {
        for h in json_value_to_header_strings(host_val) {
            if !host_values.contains(&h) {
                host_values.push(h);
            }
        }
    }
    if !host_values.is_empty() {
        out.insert("Host".to_string(), serde_json::json!(host_values));
    }
    out
}

fn format_hy2_bandwidth(val: &serde_json::Value) -> Option<String> {
    if let Some(n) = val.as_u64() {
        return (n > 0).then(|| format!("{n} Mbps"));
    }
    if let Some(f) = val.as_f64() {
        if f.is_finite() && f > 0.0 {
            let rounded = f.round() as u64;
            return (rounded > 0).then(|| format!("{rounded} Mbps"));
        }
        return None;
    }
    let s = val.as_str()?.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(n) = s.parse::<u64>() {
        return (n > 0).then(|| format!("{n} Mbps"));
    }
    let num_prefix: String = s
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if !num_prefix.is_empty() {
        if let Ok(v) = num_prefix.parse::<f64>() {
            if !v.is_finite() || v <= 0.0 {
                return None;
            }
        }
    }
    Some(s.to_string())
}

/// Convert a single sing-box JSON outbound object into a Mihomo-compatible `ProxyNode`.
///
/// Guarantees that object-form sing-box `tls: { enabled: true, ... }` and `transport: { ... }`
/// are flattened into Mihomo-standard fields (`tls: bool`, `servername`/`sni`, `skip-cert-verify`,
/// `reality-opts`, `network`, `ws-opts`, `grpc-opts`, `h2-opts`, etc.) so downstream Mihomo
/// config compilation never fails on schema mismatch.
pub(crate) fn node_from_singbox_outbound(
    sub_id: &str,
    obj: &serde_json::Map<String, serde_json::Value>,
    used_ids: &mut HashSet<String>,
) -> Option<ProxyNode> {
    let raw_type = obj
        .get("type")
        .or_else(|| obj.get("protocol"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let raw_lower = raw_type.to_ascii_lowercase();
    if !matches!(
        raw_lower.as_str(),
        "shadowsocks"
            | "ss"
            | "vmess"
            | "vless"
            | "trojan"
            | "hysteria2"
            | "hy2"
            | "tuic"
            | "anytls"
            | "socks"
            | "socks5"
            | "http"
    ) {
        tracing::debug!(
            outbound_type = %raw_lower,
            "skipping unsupported sing-box outbound type"
        );
        return None;
    }

    let server = obj
        .get("server")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    let port = obj
        .get("server_port")
        .or_else(|| obj.get("port"))
        .and_then(json_to_u16)
        .filter(|&p| p > 0)?;

    let protocol = normalize_protocol(&raw_lower);

    // Enforce protocol-required credentials so incomplete nodes never break `mihomo -t`.
    let has_uuid = non_empty_str(obj.get("uuid")).is_some();
    let has_password = non_empty_str(obj.get("password")).is_some();
    let has_ss_cipher = non_empty_str(obj.get("method").or_else(|| obj.get("cipher"))).is_some();
    match protocol.as_str() {
        "ss" if !has_ss_cipher || !has_password => {
            tracing::debug!(
                protocol = %protocol,
                has_cipher = has_ss_cipher,
                has_password = has_password,
                "skipping sing-box ss outbound missing required cipher or password"
            );
            return None;
        }
        "vless" | "vmess" | "tuic" if !has_uuid => {
            tracing::debug!(
                protocol = %protocol,
                "skipping sing-box outbound missing required uuid"
            );
            return None;
        }
        "trojan" | "hysteria2" | "anytls" if !has_password => {
            tracing::debug!(
                protocol = %protocol,
                "skipping sing-box outbound missing required password"
            );
            return None;
        }
        _ => {}
    }

    let name = obj
        .get("tag")
        .or_else(|| obj.get("name"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("{protocol}-{server}:{port}"));

    let mut cfg = serde_json::Map::new();
    cfg.insert("name".into(), serde_json::json!(name));
    cfg.insert("type".into(), serde_json::json!(protocol));
    cfg.insert("server".into(), serde_json::json!(server));
    cfg.insert("port".into(), serde_json::json!(port));

    let udp_disabled = obj
        .get("network")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|n| n.trim().eq_ignore_ascii_case("tcp"));
    if matches!(
        protocol.as_str(),
        "vless" | "vmess" | "trojan" | "ss" | "socks5" | "anytls"
    ) {
        cfg.insert("udp".into(), serde_json::json!(!udp_disabled));
    }

    if let Some(uuid) = non_empty_str(obj.get("uuid")) {
        cfg.insert("uuid".into(), serde_json::json!(uuid));
    }
    if let Some(password) = non_empty_str(obj.get("password")) {
        cfg.insert("password".into(), serde_json::json!(password));
    }
    if let Some(username) = non_empty_str(obj.get("username")) {
        cfg.insert("username".into(), serde_json::json!(username));
    }
    if let Some(flow) = non_empty_str(obj.get("flow")) {
        cfg.insert("flow".into(), serde_json::json!(flow));
    }
    if let Some(pe) = non_empty_str(
        obj.get("packet_encoding")
            .or_else(|| obj.get("packet-encoding")),
    ) {
        cfg.insert("packet-encoding".into(), serde_json::json!(pe));
    }

    match protocol.as_str() {
        "ss" => {
            if let Some(method) = non_empty_str(obj.get("method").or_else(|| obj.get("cipher"))) {
                cfg.insert("cipher".into(), serde_json::json!(method));
            }
            if let Some(plugin) = non_empty_str(obj.get("plugin")) {
                let mapped = match plugin {
                    "obfs-local" | "simple-obfs" => "obfs",
                    other => other,
                };
                cfg.insert("plugin".into(), serde_json::json!(mapped));
                if let Some(po) = obj.get("plugin_opts").or_else(|| obj.get("plugin-opts")) {
                    if let Some(po_obj) = po.as_object() {
                        if !po_obj.is_empty() {
                            cfg.insert(
                                "plugin-opts".into(),
                                serde_json::Value::Object(po_obj.clone()),
                            );
                        }
                    } else if let Some(po_str) = po.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        let mut opts = serde_json::Map::new();
                        for part in po_str.split(';') {
                            if let Some((ok, ov)) = part.split_once('=') {
                                let key = match (mapped, ok.trim()) {
                                    ("obfs", "obfs") => "mode",
                                    ("obfs", "obfs-host") => "host",
                                    (_, other) => other,
                                };
                                opts.insert(key.to_string(), serde_json::json!(ov.trim()));
                            } else if !part.trim().is_empty() {
                                opts.insert(part.trim().to_string(), serde_json::json!(true));
                            }
                        }
                        if !opts.is_empty() {
                            cfg.insert("plugin-opts".into(), serde_json::Value::Object(opts));
                        }
                    }
                }
            }
        }
        "vmess" => {
            let cipher = non_empty_str(obj.get("security").or_else(|| obj.get("cipher")))
                .unwrap_or("auto");
            cfg.insert("cipher".into(), serde_json::json!(cipher));
            let alter_id = obj
                .get("alter_id")
                .or_else(|| obj.get("alterId"))
                .and_then(json_to_u64)
                .unwrap_or(0);
            cfg.insert("alterId".into(), serde_json::json!(alter_id));
        }
        "hysteria2" => {
            if let Some(up_val) = obj.get("up_mbps").or_else(|| obj.get("up")) {
                if let Some(bw) = format_hy2_bandwidth(up_val) {
                    cfg.insert("up".into(), serde_json::json!(bw));
                }
            }
            if let Some(down_val) = obj.get("down_mbps").or_else(|| obj.get("down")) {
                if let Some(bw) = format_hy2_bandwidth(down_val) {
                    cfg.insert("down".into(), serde_json::json!(bw));
                }
            }
            if let Some(obfs_val) = obj.get("obfs") {
                if let Some(obfs_obj) = obfs_val.as_object() {
                    if let Some(t) = non_empty_str(obfs_obj.get("type")) {
                        cfg.insert("obfs".into(), serde_json::json!(t));
                    }
                    if let Some(pw) = non_empty_str(obfs_obj.get("password")) {
                        cfg.insert("obfs-password".into(), serde_json::json!(pw));
                    }
                } else if let Some(t) = non_empty_str(Some(obfs_val)) {
                    cfg.insert("obfs".into(), serde_json::json!(t));
                }
            }
            if let Some(pw) = non_empty_str(obj.get("obfs-password")) {
                cfg.insert("obfs-password".into(), serde_json::json!(pw));
            }
            if let Some(ports_val) = obj.get("server_ports").or_else(|| obj.get("ports")) {
                if let Some(arr) = ports_val.as_array() {
                    let joined: Vec<String> = arr
                        .iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(|s| s.trim().replace(':', "-"))
                        .filter(|s| !s.is_empty())
                        .collect();
                    if !joined.is_empty() {
                        cfg.insert("ports".into(), serde_json::json!(joined.join(",")));
                    }
                } else if let Some(s) = non_empty_str(Some(ports_val)) {
                    cfg.insert("ports".into(), serde_json::json!(s.replace(':', "-")));
                }
            }
        }
        "tuic" => {
            if let Some(cc) = non_empty_str(
                obj.get("congestion_control")
                    .or_else(|| obj.get("congestion-controller")),
            ) {
                cfg.insert("congestion-controller".into(), serde_json::json!(cc));
            }
            if let Some(mode) = non_empty_str(
                obj.get("udp_relay_mode")
                    .or_else(|| obj.get("udp-relay-mode")),
            ) {
                cfg.insert("udp-relay-mode".into(), serde_json::json!(mode));
            }
            if let Some(z) = obj
                .get("zero_rtt_handshake")
                .or_else(|| obj.get("reduce-rtt"))
                .and_then(serde_json::Value::as_bool)
            {
                cfg.insert("reduce-rtt".into(), serde_json::json!(z));
            }
        }
        _ => {}
    }

    // Flatten sing-box `tls` object (or bool) into Mihomo-compatible fields.
    let uses_sni_key = matches!(
        protocol.as_str(),
        "trojan" | "hysteria2" | "hysteria" | "tuic" | "anytls"
    );
    let mut effective_tls = uses_sni_key;
    if let Some(tls_val) = obj.get("tls") {
        if let Some(tls_obj) = tls_val.as_object() {
            let tls_enabled = tls_obj
                .get("enabled")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let reality_obj = tls_obj
                .get("reality")
                .and_then(serde_json::Value::as_object);
            let reality_enabled = reality_obj.is_some_and(|r| {
                r.get("enabled")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false)
                    || non_empty_str(r.get("public_key").or_else(|| r.get("public-key"))).is_some()
            });
            effective_tls = tls_enabled || reality_enabled || uses_sni_key;
            if !uses_sni_key {
                cfg.insert("tls".into(), serde_json::json!(tls_enabled || reality_enabled));
            }
            if let Some(sni) = non_empty_str(
                tls_obj
                    .get("server_name")
                    .or_else(|| tls_obj.get("servername"))
                    .or_else(|| tls_obj.get("sni")),
            ) {
                cfg.insert(
                    if uses_sni_key { "sni" } else { "servername" }.into(),
                    serde_json::json!(sni),
                );
            }
            if let Some(insecure) = tls_obj
                .get("insecure")
                .or_else(|| tls_obj.get("skip-cert-verify"))
                .and_then(serde_json::Value::as_bool)
            {
                cfg.insert("skip-cert-verify".into(), serde_json::json!(insecure));
            }
            if let Some(alpn_val) = tls_obj.get("alpn") {
                if let Some(arr) = alpn_val.as_array() {
                    let list: Vec<String> = arr
                        .iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .collect();
                    if !list.is_empty() {
                        cfg.insert("alpn".into(), serde_json::json!(list));
                    }
                } else if let Some(s) = non_empty_str(Some(alpn_val)) {
                    cfg.insert("alpn".into(), serde_json::json!([s]));
                }
            }
            if let Some(fp) = tls_obj
                .get("utls")
                .and_then(serde_json::Value::as_object)
                .filter(|u| u.get("enabled").and_then(serde_json::Value::as_bool) != Some(false))
                .and_then(|u| non_empty_str(u.get("fingerprint")))
                .or_else(|| non_empty_str(tls_obj.get("fingerprint")))
            {
                cfg.insert("client-fingerprint".into(), serde_json::json!(fp));
            }
            if reality_enabled {
                if let Some(r) = reality_obj {
                    let mut rmap = serde_json::Map::new();
                    if let Some(pbk) =
                        non_empty_str(r.get("public_key").or_else(|| r.get("public-key")))
                    {
                        rmap.insert("public-key".into(), serde_json::json!(pbk));
                    }
                    if let Some(sid) =
                        non_empty_str(r.get("short_id").or_else(|| r.get("short-id")))
                    {
                        rmap.insert("short-id".into(), serde_json::json!(sid));
                    }
                    if !rmap.is_empty() {
                        cfg.insert("reality-opts".into(), serde_json::Value::Object(rmap));
                    }
                }
            }
        } else if let Some(b) = tls_val.as_bool() {
            effective_tls = b;
            if !uses_sni_key {
                cfg.insert("tls".into(), serde_json::json!(b));
            }
        }
    }

    // Also preserve flat Mihomo-style TLS hints if present without a sing-box `tls` object.
    if !cfg.contains_key("sni") && !cfg.contains_key("servername") {
        if let Some(sni) = non_empty_str(
            obj.get("server_name")
                .or_else(|| obj.get("servername"))
                .or_else(|| obj.get("sni")),
        ) {
            cfg.insert(
                if uses_sni_key { "sni" } else { "servername" }.into(),
                serde_json::json!(sni),
            );
        }
    }
    if !cfg.contains_key("skip-cert-verify") {
        if let Some(skip) = obj
            .get("skip-cert-verify")
            .or_else(|| obj.get("insecure"))
            .and_then(serde_json::Value::as_bool)
        {
            cfg.insert("skip-cert-verify".into(), serde_json::json!(skip));
        }
    }

    // Flatten sing-box `transport` object into Mihomo `network` + `ws-opts` / `grpc-opts` / `h2-opts`.
    if let Some(tr) = obj.get("transport").and_then(serde_json::Value::as_object) {
        let tr_type = non_empty_str(tr.get("type"))
            .unwrap_or("")
            .to_ascii_lowercase();
        match tr_type.as_str() {
            "ws" => {
                cfg.insert("network".into(), serde_json::json!("ws"));
                let mut ws_opts = serde_json::Map::new();
                if let Some(path) = non_empty_str(tr.get("path")) {
                    ws_opts.insert("path".into(), serde_json::json!(path));
                }
                if let Some(headers) = tr.get("headers").and_then(serde_json::Value::as_object) {
                    let norm_headers = normalize_ws_headers_map(headers);
                    if !norm_headers.is_empty() {
                        ws_opts.insert("headers".into(), serde_json::Value::Object(norm_headers));
                    }
                }
                if let Some(ed) = tr
                    .get("max_early_data")
                    .or_else(|| tr.get("max-early-data"))
                    .and_then(json_to_u64)
                {
                    ws_opts.insert("max-early-data".into(), serde_json::json!(ed));
                }
                if let Some(edh) = non_empty_str(
                    tr.get("early_data_header_name")
                        .or_else(|| tr.get("early-data-header-name")),
                ) {
                    ws_opts.insert("early-data-header-name".into(), serde_json::json!(edh));
                }
                if !ws_opts.is_empty() {
                    cfg.insert("ws-opts".into(), serde_json::Value::Object(ws_opts));
                }
            }
            "grpc" => {
                cfg.insert("network".into(), serde_json::json!("grpc"));
                if let Some(svc) = non_empty_str(
                    tr.get("service_name")
                        .or_else(|| tr.get("service-name"))
                        .or_else(|| tr.get("path")),
                ) {
                    cfg.insert(
                        "grpc-opts".into(),
                        serde_json::json!({ "grpc-service-name": svc }),
                    );
                }
            }
            "http" | "h2" => {
                if effective_tls || tr_type == "h2" {
                    cfg.insert("network".into(), serde_json::json!("h2"));
                    let mut h2_opts = serde_json::Map::new();
                    if let Some(path) = non_empty_str(tr.get("path")) {
                        h2_opts.insert("path".into(), serde_json::json!(path));
                    }
                    if let Some(host_val) = tr.get("host") {
                        let hosts = json_value_to_header_strings(host_val);
                        if !hosts.is_empty() {
                            h2_opts.insert("host".into(), serde_json::json!(hosts));
                        }
                    }
                    if !h2_opts.is_empty() {
                        cfg.insert("h2-opts".into(), serde_json::Value::Object(h2_opts));
                    }
                } else {
                    cfg.insert("network".into(), serde_json::json!("http"));
                    let mut http_opts = serde_json::Map::new();
                    if let Some(path_val) = tr.get("path") {
                        let paths = json_value_to_header_strings(path_val);
                        if !paths.is_empty() {
                            http_opts.insert("path".into(), serde_json::json!(paths));
                        }
                    }
                    if let Some(method) = non_empty_str(tr.get("method")) {
                        http_opts.insert("method".into(), serde_json::json!(method));
                    }
                    let norm_headers = normalize_http_headers_map(
                        tr.get("headers").and_then(serde_json::Value::as_object),
                        tr.get("host"),
                    );
                    if !norm_headers.is_empty() {
                        http_opts.insert("headers".into(), serde_json::Value::Object(norm_headers));
                    }
                    if !http_opts.is_empty() {
                        cfg.insert("http-opts".into(), serde_json::Value::Object(http_opts));
                    }
                }
            }
            "httpupgrade" => {
                cfg.insert("network".into(), serde_json::json!("ws"));
                let mut ws_opts = serde_json::Map::new();
                ws_opts.insert("v2ray-http-upgrade".into(), serde_json::json!(true));
                if let Some(path) = non_empty_str(tr.get("path")) {
                    ws_opts.insert("path".into(), serde_json::json!(path));
                }
                let mut headers_map = tr
                    .get("headers")
                    .and_then(serde_json::Value::as_object)
                    .map(normalize_ws_headers_map)
                    .unwrap_or_default();
                if !headers_map.keys().any(|k| k.eq_ignore_ascii_case("host")) {
                    if let Some(host) = tr
                        .get("host")
                        .and_then(|v| json_value_to_header_strings(v).into_iter().next())
                    {
                        headers_map.insert("Host".to_string(), serde_json::json!(host));
                    }
                }
                if !headers_map.is_empty() {
                    ws_opts.insert("headers".into(), serde_json::Value::Object(headers_map));
                }
                cfg.insert("ws-opts".into(), serde_json::Value::Object(ws_opts));
            }
            _ => {}
        }
    }

    Some(build_proxy_node(
        sub_id,
        name,
        protocol,
        server,
        port,
        serde_json::Value::Object(cfg),
        used_ids,
    ))
}

/// Convert a Clash/Mihomo JSON proxy object into a normalized `ProxyNode`.
pub(crate) fn node_from_clash_json(
    sub_id: &str,
    obj: &serde_json::Map<String, serde_json::Value>,
    used_ids: &mut HashSet<String>,
) -> Result<ProxyNode, String> {
    let raw_type = obj
        .get("type")
        .or_else(|| obj.get("protocol"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "缺少节点协议类型（type）".to_string())?;
    let protocol = normalize_protocol(raw_type);

    let server = obj
        .get("server")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "缺少服务器地址（server）".to_string())?
        .to_string();

    let port = obj
        .get("port")
        .and_then(json_to_u16)
        .filter(|&p| p > 0)
        .ok_or_else(|| "缺少有效端口（port）".to_string())?;

    let name = obj
        .get("name")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("{protocol}-{server}:{port}"));

    let mut normalized_obj = obj.clone();
    normalized_obj.insert("name".to_string(), serde_json::Value::String(name.clone()));
    normalized_obj.insert(
        "type".to_string(),
        serde_json::Value::String(protocol.clone()),
    );
    normalized_obj.insert(
        "server".to_string(),
        serde_json::Value::String(server.clone()),
    );
    normalized_obj.insert(
        "port".to_string(),
        serde_json::Value::Number(serde_json::Number::from(port)),
    );

    Ok(build_proxy_node(
        sub_id,
        name,
        protocol,
        server,
        port,
        serde_json::Value::Object(normalized_obj),
        used_ids,
    ))
}

/// Build a normalized `ProxyNode` with auto-inferred region, multiplier, 443-native flag,
/// descriptive tags, and deterministic collision-free ID.
pub(crate) fn build_proxy_node(
    sub_id: &str,
    name: String,
    protocol: String,
    server: String,
    port: u16,
    raw_config: serde_json::Value,
    used_ids: &mut HashSet<String>,
) -> ProxyNode {
    let protocol = normalize_protocol(&protocol);
    let region_code = detect_region_code(&name);
    let multiplier = extract_multiplier(&name);
    let is_443_native = detect_is_443_native(&protocol, port, &raw_config);
    let tags = extract_auto_tags(&name, multiplier);
    let id = stable_node_id(sub_id, &protocol, &server, port, &name, used_ids);

    ProxyNode {
        id,
        sub_id: sub_id.to_string(),
        name,
        protocol,
        server,
        port,
        raw_config,
        region_code,
        multiplier,
        is_443_native,
        entry_is_cn: None,
        entry_direct_verified: false,
        preaccel_eligible: true,
        preaccel_override: None,
        affinity_relay_ids: Vec::new(),
        chain_dialer: None,
        tags,
        enabled: true,
    }
}

/// Generate a deterministic, collision-free node ID for stable incremental sync across refreshes.
pub(crate) fn stable_node_id(
    sub_id: &str,
    protocol: &str,
    server: &str,
    port: u16,
    name: &str,
    used_ids: &mut HashSet<String>,
) -> String {
    let mut attempt = 0u32;
    loop {
        let mut hasher = Sha256::new();
        hasher.update(sub_id.as_bytes());
        hasher.update(b"\x1f");
        hasher.update(protocol.as_bytes());
        hasher.update(b"\x1f");
        hasher.update(server.to_ascii_lowercase().as_bytes());
        hasher.update(b"\x1f");
        hasher.update(port.to_string().as_bytes());
        hasher.update(b"\x1f");
        hasher.update(name.as_bytes());
        if attempt > 0 {
            hasher.update(b"\x1f");
            hasher.update(attempt.to_string().as_bytes());
        }
        let digest = hex::encode(hasher.finalize());
        let candidate = format!("node_{}", &digest[..16]);
        if used_ids.insert(candidate.clone()) {
            return candidate;
        }
        attempt = attempt.saturating_add(1);
    }
}

// ============================================================================
// Multi-protocol URI parser (vless / vmess / trojan / ss / hy2 / tuic / anytls)
// ============================================================================

#[cfg(test)]
mod yaml_bomb_tests {
    use super::{extract_nodes_from_clash_yaml, parse_clash_yaml_value};
    use crate::error::CatError;

    #[test]
    fn parse_clash_yaml_rejects_excessive_alias_merge_bomb_while_allowing_quoted_wildcards() {
        // Construct a small (< 3 KiB) billion-laughs style YAML anchor merge chain.
        let mut bomb = String::from("x-0: &a0 { k0: \"x\", k1: \"x\", k2: \"x\", k3: \"x\" }\n");
        for i in 1..=20 {
            bomb.push_str(&format!(
                "x-{i}: &a{i} {{ a: *a{}, b: *a{}, c: *a{}, d: *a{}, e: *a{}, f: *a{}, g: *a{} }}\n",
                i - 1, i - 1, i - 1, i - 1, i - 1, i - 1, i - 1
            ));
        }
        bomb.push_str("proxies: []\n");
        let err = parse_clash_yaml_value(&bomb)
            .expect_err("YAML alias bomb must be rejected before exponential OOM");
        assert!(
            matches!(err, CatError::Security(_)),
            "expected CatError::Security, got {err:?}"
        );
        assert!(
            err.to_string().contains("锚点") || err.to_string().contains("上限"),
            "unexpected error: {err}"
        );

        // Quoted wildcard patterns (`*.example.com`, `"*foo"`) must NOT trigger alias guard.
        let legit = r#"
proxies:
  - name: "Wildcard *Safe Node"
    type: vless
    server: 198.51.100.5
    port: 443
    uuid: 00000000-0000-4000-8000-000000000005
    servername: "*.example.com"
"#;
        assert!(parse_clash_yaml_value(legit).is_ok());
    }

    #[test]
    fn parse_clash_yaml_blocks_30_alias_binary_exponential_bomb_mid_stream() {
        // Only 30 alias references (2 per layer across 15 layers) over a 1,000-element leaf array
        // would expand to 32,768,000 nodes without live streaming budget enforcement.
        let leaf_items = vec!["1"; 1000].join(", ");
        let mut bomb = format!("x0: &a0 [{leaf_items}]\n");
        for i in 1..=15 {
            bomb.push_str(&format!("x{i}: &a{i} [*a{}, *a{}]\n", i - 1, i - 1));
        }
        bomb.push_str("proxies: []\n");

        let err = parse_clash_yaml_value(&bomb)
            .expect_err("30-alias binary exponential YAML bomb must be stopped mid-deserialization");
        assert!(
            matches!(err, CatError::Security(_)),
            "expected CatError::Security, got {err:?}"
        );
        assert!(
            err.to_string().contains("上限"),
            "unexpected security message: {err}"
        );
    }

    #[test]
    fn parse_clash_yaml_blocks_single_line_flow_bomb_with_apostrophe_scalar() {
        // Single-line flow YAML containing an unquoted apostrophe (`don't`) before a 30-alias
        // exponential expansion bomb — defeated naive line-quote scanners, caught by streaming seed.
        let leaf_items = vec!["1"; 1000].join(", ");
        let mut bomb = format!("{{ dummy: don't, x0: &a0 [{leaf_items}]");
        for i in 1..=15 {
            bomb.push_str(&format!(", x{i}: &a{i} [*a{}, *a{}]", i - 1, i - 1));
        }
        bomb.push_str(", proxies: [] }");
        assert!(!bomb.contains('\n'), "test payload must stay on a single line");

        let err = parse_clash_yaml_value(&bomb)
            .expect_err("single-line flow YAML bomb with `don't` must be blocked");
        assert!(
            matches!(err, CatError::Security(_)),
            "expected CatError::Security, got {err:?}"
        );
        assert!(
            err.to_string().contains("上限"),
            "unexpected security message: {err}"
        );
    }

    #[test]
    fn parse_clash_yaml_allows_150_unquoted_multiplier_asterisk_node_names() {
        let mut yaml = String::from("proxies:\n");
        for i in 1..=150 {
            yaml.push_str(&format!(
                "  - name: 香港 {i:02} *2.0\n    type: vless\n    server: 198.51.100.{}\n    port: 443\n    uuid: 00000000-0000-4000-8000-{i:012}\n",
                (i % 200) + 1
            ));
        }
        let val = parse_clash_yaml_value(&yaml)
            .expect("150 unquoted `HK *2.0` names must parse cleanly");
        let (nodes, warnings) =
            extract_nodes_from_clash_yaml("sub-asterisk", &val).expect("extract nodes");
        assert_eq!(nodes.len(), 150);
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        assert_eq!(nodes[0].name, "香港 01 *2.0");
        assert_eq!(nodes[149].name, "香港 150 *2.0");
    }

    #[test]
    fn parse_clash_yaml_allows_100_anchor_merge_template_nodes() {
        let mut yaml = String::from(
            "x-base: &base\n  type: vless\n  server: 198.51.100.20\n  port: 443\n  tls: true\n  servername: edge.example.invalid\nproxies:\n",
        );
        for i in 1..=100 {
            yaml.push_str(&format!(
                "  - <<: *base\n    name: HK-Template-{i:03}\n    uuid: 00000000-0000-4000-8000-{i:012}\n"
            ));
        }
        let val = parse_clash_yaml_value(&yaml)
            .expect("100 `<<: *base` template nodes must parse and merge cleanly");
        let (nodes, warnings) =
            extract_nodes_from_clash_yaml("sub-template", &val).expect("extract nodes");
        assert_eq!(nodes.len(), 100);
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        assert_eq!(nodes[0].name, "HK-Template-001");
        assert_eq!(nodes[0].protocol, "vless");
        assert_eq!(nodes[0].server, "198.51.100.20");
        assert_eq!(nodes[0].port, 443);
        assert_eq!(nodes[99].name, "HK-Template-100");
        assert_eq!(nodes[99].server, "198.51.100.20");
    }
}
