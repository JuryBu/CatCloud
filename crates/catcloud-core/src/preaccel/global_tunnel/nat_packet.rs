pub use catcloud_windivert::nat_packet::{
    AcceleratedProcessStat, DOMESTIC_PUBLIC_DNS_IPV4S, GlobalPreAccelMetrics, Ipv4TcpMeta,
    MAX_NAT_ENTRIES, MAX_RELAY_FAIL_BYPASS_ENTRIES, NAT_CLOSING_GRACE, NAT_IDLE_TIMEOUT, NatEntry,
    NatKey, NatPacketView, NatTable, RELAY_BYPASS_TTL, RELAY_FAIL_THRESHOLD, RELAY_FAIL_WINDOW,
    RelayFailBypassCache, SELF_TEST_DETECTED_BY, build_windivert_filter,
    build_windivert_filter_with_options, clamp_tcp_syn_mss, classify_intercept_process,
    classify_intercept_process_with_exclusions, is_domestic_ipv4,
    is_non_proxy_communication_process, is_open_source_proxy_core_name,
    is_physical_nic_descriptor, is_system_or_self_excluded_process, normalize_process_basename,
    now_epoch_ms, parse_ipv4_tcp_packet, rewrite_ipv4_tcp_dst, rewrite_ipv4_tcp_from_loopback,
    rewrite_ipv4_tcp_src, rewrite_ipv4_tcp_to_loopback, should_intercept_port_443,
    should_intercept_process, socks5_noauth_connect_ipv4,
};
#[cfg(test)]
pub use catcloud_windivert::nat_packet::{
    CN_IPV4_RANGES, ExcludedPidTracker, MAX_PROCESS_STATS, forward_redirected_stream,
};

use crate::models::PreAccelRelay;
use crate::preaccel::schema::parse_server_ip;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// Extract distinct IPv4 addresses of enabled domestic relays (resolving domain relays on a
/// best-effort basis so kernel-level anti-loop exclusions stay complete).
pub fn collect_enabled_relay_ipv4s(relays: &[PreAccelRelay]) -> Vec<Ipv4Addr> {
    let mut set = BTreeSet::new();
    for relay in relays.iter().filter(|r| r.enabled) {
        let server = relay.server.trim();
        if server.is_empty() {
            continue;
        }
        if let Some(ip) = parse_server_ip(server) {
            if let IpAddr::V4(v4) = ip {
                set.insert(v4);
            }
            continue;
        }
        use std::net::ToSocketAddrs as _;
        if let Ok(addrs) = (server, relay.port).to_socket_addrs() {
            for addr in addrs {
                if let SocketAddr::V4(v4) = addr {
                    set.insert(*v4.ip());
                }
            }
        }
    }
    set.into_iter().collect()
}
