//! Lightweight shared WinDivert v2.2.2 transparent TCP NAT engine, protocol filter,
//! telemetry counters, and Windows security-product guidance crate.
//!
//! Shared between `catcloud-core` (in-process elevated desktop mode) and `catcloud-service`
//! (LocalSystem helper service hosting standalone WinDivert without UAC prompts).

pub mod error;
pub mod nat_packet;
pub mod security;
pub mod types;
pub mod windivert_win;

pub use error::{WinDivertError, WinDivertResult};
pub use nat_packet::{
    AcceleratedProcessStat, CN_IPV4_RANGES, DOMESTIC_PUBLIC_DNS_IPV4S,
    DOMESTIC_RELAY_FAIL_THRESHOLD, ExcludedPidTracker, GlobalPreAccelMetrics, Ipv4TcpMeta,
    MAX_NAT_ENTRIES, MAX_PROCESS_STATS, MAX_RELAY_FAIL_BYPASS_ENTRIES, NAT_CLOSING_GRACE,
    NAT_IDLE_TIMEOUT, NatEntry, NatKey, NatPacketView, NatTable, RELAY_BYPASS_TTL,
    RELAY_EARLY_ZERO_RX_WINDOW, RELAY_FAIL_THRESHOLD, RELAY_FAIL_WINDOW,
    RELAY_IP_MULTI_PORT_THRESHOLD, RelayFailBypassCache, RelayStreamOutcome, SELF_TEST_DETECTED_BY,
    build_windivert_filter, build_windivert_filter_with_options, clamp_tcp_syn_mss,
    classify_intercept_process, classify_intercept_process_with_exclusions,
    classify_relay_stream_outcome, forward_redirected_stream,
    forward_redirected_stream_with_fail_cache, is_domestic_ipv4,
    is_non_proxy_communication_process, is_open_source_proxy_core_name,
    is_physical_nic_descriptor, is_system_or_self_excluded_process, normalize_process_basename,
    now_epoch_ms, parse_ipv4_tcp_packet, rewrite_ipv4_tcp_dst, rewrite_ipv4_tcp_from_loopback,
    rewrite_ipv4_tcp_src, rewrite_ipv4_tcp_to_loopback, should_intercept_port_443,
    should_intercept_process, socks5_noauth_connect_ipv4,
};
pub use security::{
    WINDIVERT_ARM64_UNSUPPORTED_MSG, build_security_guidance, classify_self_test_failure,
    classify_security_products_from_process_names, detect_host_security_products,
    detect_windows_security_products,
};
pub use types::{
    GlobalPreAccelScope, PhysicalExitInterface, PhysicalInterfaceInfo,
    WINDIVERT_MAX_BINARY_BYTES, WINDIVERT_V222_DLL_SHA256, WINDIVERT_V222_SYS_SHA256,
    WinDivertAddress, WinDivertSelfTestOutcome, enforce_self_test_strict_204,
    validate_self_test_http_status,
};
pub use windivert_win::{
    WinDivertEngine, WinDivertEngineConfig, detect_primary_physical_interface,
    ensure_windivert_scm_service_path, normalize_scm_driver_path, parse_wininet_local_proxy_port,
    scm_binary_path_matches_expected, stop_windivert_kernel_service,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::net::Ipv4Addr;
    use std::time::{Duration, Instant};

    #[test]
    fn windivert_v222_sha256_constants_and_address_abi_are_valid() {
        assert_eq!(WINDIVERT_V222_DLL_SHA256.len(), 64);
        assert_eq!(WINDIVERT_V222_SYS_SHA256.len(), 64);
        assert_eq!(WINDIVERT_MAX_BINARY_BYTES, 512 * 1024);
        assert_eq!(std::mem::size_of::<WinDivertAddress>(), 80);

        let mut addr = WinDivertAddress::default();
        addr.set_layer(0);
        addr.set_outbound(true);
        addr.set_loopback(true);
        addr.set_network_if_idx(7);
        addr.set_network_sub_if_idx(2);
        assert!(addr.outbound());
        assert!(addr.loopback());
        assert!(!addr.impostor());
        assert_eq!(addr.network_if_idx(), 7);
        assert_eq!(addr.network_sub_if_idx(), 2);
    }

    #[test]
    fn cn_ipv4_ranges_are_strictly_sorted_and_non_overlapping() {
        for pair in CN_IPV4_RANGES.windows(2) {
            let (s1, e1) = pair[0];
            let (s2, e2) = pair[1];
            assert!(s1 <= e1);
            assert!(s2 <= e2);
            assert!(e1 < s2, "ranges overlap or unsorted: ({s1:#x}..={e1:#x}) vs ({s2:#x}..={e2:#x})");
        }
        assert!(is_domestic_ipv4(Ipv4Addr::new(223, 5, 5, 5)));
        assert!(!is_domestic_ipv4(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!is_domestic_ipv4(Ipv4Addr::new(192, 0, 2, 10)));
    }

    #[test]
    fn filter_builder_excludes_relays_dns_private_and_honors_skip_443() {
        let f_skip = build_windivert_filter_with_options(&[Ipv4Addr::new(203, 0, 113, 8)], 45678, true);
        assert!(f_skip.contains("tcp.DstPort != 443"));
        assert!(f_skip.contains("ip.DstAddr != 203.0.113.8"));
        assert!(f_skip.contains("tcp.SrcPort == 45678"));

        let f_noskip =
            build_windivert_filter_with_options(&[Ipv4Addr::new(203, 0, 113, 8)], 45678, false);
        assert!(!f_noskip.contains("tcp.DstPort != 443"));
    }

    #[test]
    fn nat_table_excluded_pid_tracker_and_relay_fail_cache_work() {
        let table = NatTable::new(4, Duration::from_secs(60));
        let now = Instant::now();
        let key = (Ipv4Addr::LOCALHOST, 51234);
        table.insert(
            key,
            NatEntry {
                orig_src_ip: Ipv4Addr::new(192, 168, 1, 10),
                orig_dst_ip: Ipv4Addr::new(203, 0, 113, 5),
                orig_dst_port: 8443,
                if_idx: 3,
                sub_if_idx: 0,
                owner_pid: 4242,
                process_name: "mihomo.exe".to_string(),
                detected_by: "open_core_name".to_string(),
                last_seen: now,
                closing_since: None,
            },
        );
        assert!(table.may_contain_port(51234));
        assert!(table.get_packet_view_and_touch(&key).is_some());
        assert!(table.mark_closing_if_matching(
            &key,
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(203, 0, 113, 5),
            8443,
        ));
        assert!(table.has_active_conflict(
            &key,
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(203, 0, 113, 99),
            8443,
        ));

        let tracker = ExcludedPidTracker::new(100, Some(200), [300], Some(400));
        assert!(tracker.snapshot_active().contains(&400));
        tracker.sync_main_core_pid(Some(500));
        let snap = tracker.snapshot_active();
        assert!(snap.contains(&100));
        assert!(snap.contains(&200));
        assert!(snap.contains(&300));
        assert!(snap.contains(&500));
        assert!(!snap.contains(&400));

        let fail_cache = RelayFailBypassCache::new();
        let dst = Ipv4Addr::new(203, 0, 113, 7);
        assert!(!fail_cache.record_failure(dst, 8443, now));
        assert!(!fail_cache.is_bypassed(dst, 8443, now));
        assert!(fail_cache.record_failure(dst, 8443, now + Duration::from_secs(1)));
        assert!(fail_cache.is_bypassed(dst, 8443, now + Duration::from_secs(2)));
        fail_cache.record_success(dst, 8443);
        assert!(!fail_cache.is_bypassed(dst, 8443, now + Duration::from_secs(3)));

        let targets = HashSet::from(["ssh.exe".to_string()]);
        let excluded_procs = HashSet::from(["mihomo.exe".to_string()]);
        let excluded_pids = HashSet::from([100u32]);
        let detected = HashMap::from([(900u32, "system_proxy_host")]);
        assert_eq!(
            classify_intercept_process_with_exclusions(
                900,
                Some("mihomo.exe"),
                GlobalPreAccelScope::AllNon443Tcp,
                &targets,
                &excluded_procs,
                &excluded_pids,
                &detected,
            ),
            None
        );
        assert_eq!(
            classify_intercept_process_with_exclusions(
                901,
                Some("ssh.exe"),
                GlobalPreAccelScope::ProxyAppsOnly,
                &targets,
                &excluded_procs,
                &excluded_pids,
                &detected,
            ),
            Some("manual")
        );
    }

    #[test]
    fn security_classification_and_guidance_work() {
        let products = classify_security_products_from_process_names(&[
            "MsMpEng.exe".to_string(),
            "HipsDaemon.exe".to_string(),
        ]);
        assert_eq!(
            products,
            vec!["火绒安全".to_string(), "Windows 安全中心（Defender）".to_string()]
        );
        let guidance = build_security_guidance(&products, None, "driver_load");
        assert!(guidance.contains("火绒安全"));
    }
}
