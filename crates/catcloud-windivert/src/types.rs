use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

/// Official WinDivert v2.2.2 (`x64/WinDivert.dll` / `WinDivert64.dll`) SHA-256 digest.
pub const WINDIVERT_V222_DLL_SHA256: &str =
    "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2";

/// Official WinDivert v2.2.2 (`x64/WinDivert64.sys`) SHA-256 digest.
pub const WINDIVERT_V222_SYS_SHA256: &str =
    "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2";

/// Hard upper bound for a single WinDivert binary file (`WinDivert64.dll` or `WinDivert64.sys`).
pub const WINDIVERT_MAX_BINARY_BYTES: usize = 512 * 1024;

/// Scope controlling which outbound non-443 TCP connections are intercepted by the
/// standalone global domestic :443 pre-acceleration engine.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum GlobalPreAccelScope {
    /// Intercept only third-party proxy cores and configured transfer tools
    /// (`global_target_processes`), leaving unrelated applications untouched.
    #[default]
    ProxyAppsOnly,
    /// Intercept all public non-443/non-53 TCP connections on physical interfaces
    /// (always excluding core OS services, CatCloud itself, and the standalone 443 tunnel).
    #[serde(rename = "all_non_443_tcp", alias = "all_non443_tcp")]
    AllNon443Tcp,
}

impl GlobalPreAccelScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProxyAppsOnly => "proxy_apps_only",
            Self::AllNon443Tcp => "all_non_443_tcp",
        }
    }

    /// Strictly parse canonical scope wire strings (`"proxy_apps_only"` | `"all_non_443_tcp"`).
    pub fn parse_canonical(raw: &str) -> Option<Self> {
        match raw {
            "proxy_apps_only" => Some(Self::ProxyAppsOnly),
            "all_non_443_tcp" => Some(Self::AllNon443Tcp),
            _ => None,
        }
    }
}

/// Exact 80-byte binary layout matching official `basil00/Divert` v2.2.2 `WINDIVERT_ADDRESS`.
///
/// Layout (little-endian Windows x64 ABI):
/// - `timestamp`: `i64` (bytes 0..8)
/// - `flags_lo`: `u32` (bytes 8..12) packing:
///   - bits `0..=7`: `Layer` (8 bits)
///   - bits `8..=15`: `Event` (8 bits)
///   - bit `16`: `Sniffed`
///   - bit `17`: `Outbound`
///   - bit `18`: `Loopback`
///   - bit `19`: `Impostor`
///   - bit `20`: `IPv6`
///   - bit `21`: `IPChecksum`
///   - bit `22`: `TCPChecksum`
///   - bit `23`: `UDPChecksum`
///   - bits `24..=31`: `Reserved1`
/// - `reserved2`: `u32` (bytes 12..16)
/// - `data`: `[u8; 64]` (bytes 16..80), union beginning with `WINDIVERT_DATA_NETWORK { IfIdx: u32, SubIfIdx: u32 }`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WinDivertAddress {
    pub timestamp: i64,
    pub flags_lo: u32,
    pub reserved2: u32,
    pub data: [u8; 64],
}

const _: () = assert!(std::mem::size_of::<WinDivertAddress>() == 80);

impl Default for WinDivertAddress {
    fn default() -> Self {
        Self {
            timestamp: 0,
            flags_lo: 0,
            reserved2: 0,
            data: [0u8; 64],
        }
    }
}

impl WinDivertAddress {
    const BIT_SNIFFED: u32 = 1 << 16;
    const BIT_OUTBOUND: u32 = 1 << 17;
    const BIT_LOOPBACK: u32 = 1 << 18;
    const BIT_IMPOSTOR: u32 = 1 << 19;
    const BIT_IPV6: u32 = 1 << 20;
    const BIT_IP_CHECKSUM: u32 = 1 << 21;
    const BIT_TCP_CHECKSUM: u32 = 1 << 22;
    const BIT_UDP_CHECKSUM: u32 = 1 << 23;

    pub fn layer(&self) -> u8 {
        (self.flags_lo & 0xFF) as u8
    }

    pub fn set_layer(&mut self, layer: u8) {
        self.flags_lo = (self.flags_lo & !0xFF) | u32::from(layer);
    }

    pub fn event(&self) -> u8 {
        ((self.flags_lo >> 8) & 0xFF) as u8
    }

    pub fn set_event(&mut self, event: u8) {
        self.flags_lo = (self.flags_lo & !(0xFF << 8)) | (u32::from(event) << 8);
    }

    pub fn sniffed(&self) -> bool {
        (self.flags_lo & Self::BIT_SNIFFED) != 0
    }

    pub fn set_sniffed(&mut self, value: bool) {
        self.set_bit(Self::BIT_SNIFFED, value);
    }

    pub fn outbound(&self) -> bool {
        (self.flags_lo & Self::BIT_OUTBOUND) != 0
    }

    pub fn set_outbound(&mut self, value: bool) {
        self.set_bit(Self::BIT_OUTBOUND, value);
    }

    pub fn loopback(&self) -> bool {
        (self.flags_lo & Self::BIT_LOOPBACK) != 0
    }

    pub fn set_loopback(&mut self, value: bool) {
        self.set_bit(Self::BIT_LOOPBACK, value);
    }

    pub fn impostor(&self) -> bool {
        (self.flags_lo & Self::BIT_IMPOSTOR) != 0
    }

    pub fn set_impostor(&mut self, value: bool) {
        self.set_bit(Self::BIT_IMPOSTOR, value);
    }

    pub fn ipv6(&self) -> bool {
        (self.flags_lo & Self::BIT_IPV6) != 0
    }

    pub fn set_ipv6(&mut self, value: bool) {
        self.set_bit(Self::BIT_IPV6, value);
    }

    pub fn ip_checksum(&self) -> bool {
        (self.flags_lo & Self::BIT_IP_CHECKSUM) != 0
    }

    pub fn set_ip_checksum(&mut self, value: bool) {
        self.set_bit(Self::BIT_IP_CHECKSUM, value);
    }

    pub fn tcp_checksum(&self) -> bool {
        (self.flags_lo & Self::BIT_TCP_CHECKSUM) != 0
    }

    pub fn set_tcp_checksum(&mut self, value: bool) {
        self.set_bit(Self::BIT_TCP_CHECKSUM, value);
    }

    pub fn udp_checksum(&self) -> bool {
        (self.flags_lo & Self::BIT_UDP_CHECKSUM) != 0
    }

    pub fn set_udp_checksum(&mut self, value: bool) {
        self.set_bit(Self::BIT_UDP_CHECKSUM, value);
    }

    pub fn network_if_idx(&self) -> u32 {
        u32::from_ne_bytes([self.data[0], self.data[1], self.data[2], self.data[3]])
    }

    pub fn set_network_if_idx(&mut self, if_idx: u32) {
        let bytes = if_idx.to_ne_bytes();
        self.data[0..4].copy_from_slice(&bytes);
    }

    pub fn network_sub_if_idx(&self) -> u32 {
        u32::from_ne_bytes([self.data[4], self.data[5], self.data[6], self.data[7]])
    }

    pub fn set_network_sub_if_idx(&mut self, sub_if_idx: u32) {
        let bytes = sub_if_idx.to_ne_bytes();
        self.data[4..8].copy_from_slice(&bytes);
    }

    fn set_bit(&mut self, mask: u32, value: bool) {
        if value {
            self.flags_lo |= mask;
        } else {
            self.flags_lo &= !mask;
        }
    }
}

/// Confirmed active physical Ethernet/Wi-Fi exit adapter metadata (excluding Wintun/TUN/VPN).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhysicalInterfaceInfo {
    pub if_idx: u32,
    pub friendly_name: String,
    pub local_ipv4: Ipv4Addr,
}

/// Backward-compatible alias for [`PhysicalInterfaceInfo`].
pub type PhysicalExitInterface = PhysicalInterfaceInfo;

/// Outcome of the built-in end-to-end WinDivert loopback dataplane self-test probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WinDivertSelfTestOutcome {
    Passed {
        latency_ms: u64,
        probe_host: String,
        status_code: u16,
    },
    BlockedAtDataplane {
        intercepted: u64,
        accepted: u64,
        send_errors: u64,
        detail: String,
    },
    NoPacketIntercepted {
        detail: String,
    },
    TunnelUnreachable {
        detail: String,
    },
}

/// Strict HTTP 204 validator for WinDivert dataplane self-test results (rejects captive-portal
/// 200/302 responses, 4xx/5xx gateway errors, and empty/truncated non-HTTP replies).
pub fn validate_self_test_http_status(status_code: Option<u16>) -> Result<u16, String> {
    match status_code {
        Some(204) => Ok(204),
        Some(code) => Err(format!(
            "返回非预期 HTTP {code}（期望 HTTP 204，疑似被门户劫持或上游异常）"
        )),
        None => Err("返回空响应或非标准 HTTP 报文（期望 HTTP 204）".to_string()),
    }
}

/// Enforce strict HTTP 204 semantics on a [`WinDivertSelfTestOutcome`].
pub fn enforce_self_test_strict_204(
    outcome: WinDivertSelfTestOutcome,
) -> WinDivertSelfTestOutcome {
    match outcome {
        WinDivertSelfTestOutcome::Passed {
            latency_ms,
            probe_host,
            status_code,
        } => match validate_self_test_http_status(Some(status_code)) {
            Ok(code) => WinDivertSelfTestOutcome::Passed {
                latency_ms,
                probe_host,
                status_code: code,
            },
            Err(reason) => WinDivertSelfTestOutcome::TunnelUnreachable {
                detail: format!("{probe_host} {reason}"),
            },
        },
        other => other,
    }
}
