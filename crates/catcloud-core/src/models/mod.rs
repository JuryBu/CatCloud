pub mod chain_legacy;
pub mod group;
pub mod node;
pub mod settings;

pub use chain_legacy::*;
pub use group::*;
pub use node::*;
pub use settings::*;

pub fn detect_chain_protocol_advisory(landing: &ProxyNode, fronts: &[ProxyNode]) -> Option<&'static str> {
    let region = landing.region_code.trim().to_ascii_uppercase();
    let cross_ocean = matches!(
        region.as_str(),
        "US" | "CA" | "MX" | "BR" | "AR" | "CL" | "GB" | "UK" | "IE" | "DE" | "FR" | "IT"
            | "ES" | "PT" | "NL" | "BE" | "CH" | "AT" | "SE" | "NO" | "DK" | "FI" | "IS"
            | "PL" | "CZ" | "HU" | "RO" | "BG" | "EE" | "LV" | "LT" | "UA" | "GR" | "EU"
    );
    (cross_ocean && fronts.iter().any(|front| front.enabled && front.is_udp_only_transport()))
        .then_some("这条跨洋线路包含 UDP 前置。若上传速度不稳，可优先试用 TCP 前置。")
}

#[cfg(test)]
#[test]
fn chain_advisory_is_local_to_enabled_long_haul_fronts() {
    let mut landing = ProxyNode { region_code: "us".into(), ..Default::default() };
    let mut front = ProxyNode { protocol: "hysteria2".into(), enabled: true, ..Default::default() };
    assert!(detect_chain_protocol_advisory(&landing, std::slice::from_ref(&front)).is_some());
    for region in ["JP", "HK", "SG", "TW", ""] {
        landing.region_code = region.into();
        assert!(detect_chain_protocol_advisory(&landing, std::slice::from_ref(&front)).is_none());
    }
    landing.region_code = "DE".into();
    front.enabled = false;
    assert!(detect_chain_protocol_advisory(&landing, &[front]).is_none());
}
