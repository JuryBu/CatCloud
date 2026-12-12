use super::IsolatedProbePath;
use crate::error::{CatError, CatResult};
use crate::models::{ProxyNode, is_ipv6_only_node};
use crate::probe::isolated_runner::{
    DEFAULT_PROBE_BOOTSTRAP_NAMESERVERS, DEFAULT_PROBE_NAMESERVERS, ISOLATED_BIND_HOST, YamlValue,
    compile_isolated_business_proxy_map, compile_relay_to_mihomo_yaml,
};
use serde_json::{Value, json};

pub(super) struct PathHops(Vec<Hop>);

struct Hop {
    name: String,
    udp_transport: bool,
}

impl PathHops {
    pub(super) fn confirmed_landing(&self, proxies: &Value) -> Option<String> {
        let mut upstream: Option<&Hop> = None;
        for hop in &self.0 {
            let proxy = proxies.get(hop.name.as_str())?;
            let expected_dialer = upstream.map_or("", |entry| entry.name.as_str());
            if proxy.get("dialer-proxy")?.as_str()? != expected_dialer
                || proxy.get("interface")?.as_str()? != ""
                || proxy.get("routing-mark")?.as_i64()? != 0
            {
                return None;
            }
            if let Some(entry) = upstream {
                if hop.udp_transport
                    && proxies.get(entry.name.as_str())?.get("udp")?.as_bool() != Some(true)
                {
                    return None;
                }
            }
            upstream = Some(hop);
        }
        upstream.map(|hop| hop.name.clone())
    }
}

pub(super) fn build_config(
    paths: &[IsolatedProbePath],
    controller_port: u16,
    secret: &str,
    batch_name: &str,
    ipv6: bool,
) -> CatResult<(String, Vec<Option<PathHops>>)> {
    let mut proxies = Vec::new();
    let path_hops: Vec<_> = paths
        .iter()
        .enumerate()
        .map(|(idx, path)| {
            let (hops, entries) = build_hops(path, &format!("{batch_name}-{idx}"), ipv6).ok()?;
            proxies.extend(entries);
            Some(PathHops(hops))
        })
        .collect();
    if proxies.is_empty() {
        return Err(CatError::Validation(
            "no reproducible isolated probe paths".into(),
        ));
    }

    let mut doc = serde_yaml_ng::to_value(json!({
        "mixed-port": 0,
        "allow-lan": false,
        "bind-address": ISOLATED_BIND_HOST,
        "external-controller": format!("{ISOLATED_BIND_HOST}:{controller_port}"),
        "secret": secret,
        "mode": "rule",
        "log-level": "warning",
        "ipv6": ipv6,
        "unified-delay": false,
        "tcp-concurrent": true,
        "geodata-mode": false,
        "geo-auto-update": false,
        "tun": { "enable": false },
        "profile": { "store-selected": false, "store-fake-ip": false },
        "dns": {
            "enable": true,
            "ipv6": ipv6,
            "enhanced-mode": "redir-host",
            "default-nameserver": DEFAULT_PROBE_BOOTSTRAP_NAMESERVERS,
            "proxy-server-nameserver": DEFAULT_PROBE_NAMESERVERS,
            "nameserver": DEFAULT_PROBE_NAMESERVERS
        },
        "rules": ["MATCH,REJECT"]
    }))?;
    doc["proxies"] = YamlValue::Sequence(proxies);
    Ok((serde_yaml_ng::to_string(&doc)?, path_hops))
}

fn build_hops(
    path: &IsolatedProbePath,
    prefix: &str,
    ipv6: bool,
) -> CatResult<(Vec<Hop>, Vec<YamlValue>)> {
    let mut hops = Vec::with_capacity(3);
    let mut entries = Vec::with_capacity(3);
    if let Some(cloud) = &path.cloud {
        let next = path.front.as_ref().unwrap_or(&path.landing);
        if is_ipv6_only_node(next) && !cloud.supports_ipv6 {
            return Err(CatError::Validation(
                "cloud lacks the required IPv6 path".into(),
            ));
        }
        let name = format!("{prefix}-cloud");
        let proxy = compile_relay_to_mihomo_yaml(cloud, &name)?;
        push_hop(&mut hops, &mut entries, name, proxy)?;
    }
    if let Some(front) = &path.front {
        push_node(
            &mut hops,
            &mut entries,
            front,
            format!("{prefix}-front"),
            ipv6,
        )?;
    }
    push_node(
        &mut hops,
        &mut entries,
        &path.landing,
        format!("{prefix}-landing"),
        ipv6,
    )?;
    Ok((hops, entries))
}

fn push_node(
    hops: &mut Vec<Hop>,
    entries: &mut Vec<YamlValue>,
    node: &ProxyNode,
    name: String,
    ipv6: bool,
) -> CatResult<()> {
    if !ipv6 && is_ipv6_only_node(node) {
        return Err(CatError::Validation("IPv6 path is not enabled".into()));
    }
    let upstream = hops.last().map(|hop| hop.name.as_str());
    let proxy = compile_isolated_business_proxy_map(node, &name, upstream)?;
    push_hop(hops, entries, name, proxy)
}

fn push_hop(
    hops: &mut Vec<Hop>,
    entries: &mut Vec<YamlValue>,
    name: String,
    proxy: YamlValue,
) -> CatResult<()> {
    let kind = proxy
        .get("type")
        .and_then(YamlValue::as_str)
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let valid_server = proxy
        .get("server")
        .and_then(YamlValue::as_str)
        .is_some_and(|host| !host.trim().is_empty());
    let valid_port = proxy
        .get("port")
        .and_then(YamlValue::as_u64)
        .is_some_and(|port| (1..=u64::from(u16::MAX)).contains(&port));
    if !valid_port
        || !valid_server
        || matches!(
            kind.as_str(),
            "" | "direct" | "reject" | "reject-drop" | "pass" | "dns"
        )
    {
        return Err(CatError::Validation("incomplete isolated path hop".into()));
    }
    let udp_transport = matches!(
        kind.as_str(),
        "hysteria2" | "hy2" | "hysteria" | "tuic" | "wireguard"
    );
    hops.push(Hop {
        name,
        udp_transport,
    });
    entries.push(proxy);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::PreAccelRelay;

    fn node(id: &str, protocol: &str) -> ProxyNode {
        ProxyNode {
            id: id.into(),
            name: id.into(),
            protocol: protocol.into(),
            server: "example.test".into(),
            raw_config: json!({"dialer-proxy": "stale", "dialer_proxy": "stale"}),
            ..Default::default()
        }
    }

    #[test]
    fn same_landing_under_different_routes_has_distinct_proxy_names() {
        let landing = node("landing", "anytls");
        let cloud = PreAccelRelay {
            server: "192.0.2.10".into(),
            ..Default::default()
        };
        let paths = vec![
            IsolatedProbePath {
                cloud: Some(cloud.clone()),
                front: Some(node("front-one", "trojan")),
                landing: landing.clone(),
            },
            IsolatedProbePath {
                cloud: None,
                front: Some(node("front-two", "trojan")),
                landing: landing.clone(),
            },
            IsolatedProbePath {
                cloud: Some(cloud),
                front: None,
                landing: landing.clone(),
            },
            IsolatedProbePath {
                cloud: None,
                front: None,
                landing,
            },
        ];
        let (yaml, bindings) = build_config(&paths, 40123, "test", "sample", false).unwrap();
        let doc: YamlValue = serde_yaml_ng::from_str(&yaml).unwrap();
        let entries = doc["proxies"].as_sequence().unwrap();
        assert_eq!(entries.len(), 8);
        assert_eq!(entries[1]["dialer-proxy"].as_str(), Some("sample-0-cloud"));
        assert_eq!(entries[2]["dialer-proxy"].as_str(), Some("sample-0-front"));
        assert_eq!(entries[4]["dialer-proxy"].as_str(), Some("sample-1-front"));
        assert_eq!(entries[6]["dialer-proxy"].as_str(), Some("sample-2-cloud"));
        assert!(entries[7].get("dialer-proxy").is_none());
        assert!(entries[7].get("dialer_proxy").is_none());
        assert_eq!(entries[7]["name"].as_str(), Some("sample-3-landing"));
        assert_eq!(bindings.len(), paths.len());
        assert!(doc.get("listeners").is_none());
        assert_eq!(doc["tun"]["enable"].as_bool(), Some(false));
        assert_eq!(doc["mixed-port"].as_u64(), Some(0));
    }

    #[test]
    fn udp_landing_requires_a_read_back_udp_capable_front() {
        let paths = vec![IsolatedProbePath {
            cloud: None,
            front: Some(node("front", "trojan")),
            landing: node("landing", "hysteria2"),
        }];
        let (_, bindings) = build_config(&paths, 40123, "test", "sample", false).unwrap();
        let hops = bindings[0].as_ref().unwrap();
        let mut proxies = json!({
            "sample-0-front": {"dialer-proxy": "", "udp": false, "interface": "", "routing-mark": 0},
            "sample-0-landing": {
                "dialer-proxy": "sample-0-front", "udp": true, "interface": "", "routing-mark": 0
            }
        });
        assert_eq!(hops.confirmed_landing(&proxies), None);
        proxies["sample-0-front"]["udp"] = json!(true);
        assert_eq!(
            hops.confirmed_landing(&proxies).as_deref(),
            Some("sample-0-landing")
        );
        proxies["sample-0-front"]["interface"] = json!("another");
        assert_eq!(hops.confirmed_landing(&proxies), None);
        proxies["sample-0-front"]["interface"] = json!("");
        proxies["sample-0-landing"]["dialer-proxy"] = json!("unexpected");
        assert_eq!(hops.confirmed_landing(&proxies), None);
    }

    #[test]
    fn missing_hop_stays_missing_while_other_paths_remain_available() {
        let mut missing = node("bad", "trojan");
        missing.port = 0;
        let paths = vec![
            IsolatedProbePath {
                cloud: None,
                front: Some(missing),
                landing: node("landing", "trojan"),
            },
            IsolatedProbePath {
                cloud: None,
                front: None,
                landing: node("other", "trojan"),
            },
        ];
        let (_, bindings) = build_config(&paths, 40123, "test", "sample", false).unwrap();
        assert!(bindings[0].is_none());
        assert!(bindings[1].is_some());
    }
}
