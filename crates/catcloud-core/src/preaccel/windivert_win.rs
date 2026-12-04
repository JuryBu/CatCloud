#![cfg_attr(target_arch = "aarch64", allow(dead_code, unused_imports))]

pub use catcloud_windivert::{
    WinDivertEngine, WinDivertEngineConfig, WinDivertSelfTestOutcome,
    detect_primary_physical_interface,
};

use std::collections::HashSet;
use std::net::Ipv4Addr;
use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    GetAdaptersAddresses, GetIpForwardTable, IP_ADAPTER_ADDRESSES_LH, MIB_IPFORWARDROW,
    MIB_IPFORWARDTABLE,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < 512 {
        // SAFETY: Caller guarantees `ptr` points to a NUL-terminated UTF-16 string from Windows.
        let ch = unsafe { *ptr.add(len) };
        if ch == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: Slice of length `len` is valid UTF-16 memory within the NUL-terminated buffer.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
}

/// Query all IPv4 interface indices that currently hold a TUN-style full-traffic takeover route:
/// either default route `0.0.0.0/0` (including on-link `dwForwardNextHop == 0` routes created by
/// Wintun/TUN) or a `/1` split-default pair (low half + high half) on the same interface.
fn query_ipv4_tun_takeover_route_ifs() -> HashSet<u32> {
    let mut size: u32 = 0;
    let first = unsafe { GetIpForwardTable(std::ptr::null_mut(), &mut size, 0) };
    if first != ERROR_INSUFFICIENT_BUFFER && first != NO_ERROR {
        return HashSet::new();
    }
    if size == 0 {
        return HashSet::new();
    }

    let mut aligned_buf = vec![0u64; (size as usize).div_ceil(8).max(1)];
    let mut buf_size = u32::try_from(aligned_buf.len().saturating_mul(8)).unwrap_or(u32::MAX);
    let status = unsafe {
        GetIpForwardTable(
            aligned_buf.as_mut_ptr().cast::<MIB_IPFORWARDTABLE>(),
            &mut buf_size,
            0,
        )
    };
    if status != NO_ERROR {
        return HashSet::new();
    }

    let total_bytes = (buf_size as usize).min(aligned_buf.len().saturating_mul(8));
    let base_ptr = aligned_buf.as_ptr().cast::<u8>();
    let header_size = std::mem::size_of::<u32>();
    if total_bytes < header_size {
        return HashSet::new();
    }

    let num_entries = unsafe { std::ptr::read_unaligned(base_ptr.cast::<u32>()) } as usize;
    let table_offset = std::mem::offset_of!(MIB_IPFORWARDTABLE, table);
    let row_size = std::mem::size_of::<MIB_IPFORWARDROW>();
    let mask_slash1 = u32::from_ne_bytes([128, 0, 0, 0]);
    let dest_high_half = u32::from_ne_bytes([128, 0, 0, 0]);

    let mut takeover_ifs = HashSet::new();
    let mut has_low_half = HashSet::new();
    let mut has_high_half = HashSet::new();

    for idx in 0..num_entries {
        let Some(end_offset) = table_offset
            .checked_add(idx.saturating_add(1).saturating_mul(row_size))
        else {
            break;
        };
        if end_offset > total_bytes {
            break;
        }
        let row = unsafe {
            std::ptr::read_unaligned(
                base_ptr
                    .add(table_offset + idx * row_size)
                    .cast::<MIB_IPFORWARDROW>(),
            )
        };
        if row.dwForwardDest == 0 && row.dwForwardMask == 0 {
            takeover_ifs.insert(row.dwForwardIfIndex);
        } else if row.dwForwardMask == mask_slash1 {
            if row.dwForwardDest == 0 {
                has_low_half.insert(row.dwForwardIfIndex);
            } else if row.dwForwardDest == dest_high_half {
                has_high_half.insert(row.dwForwardIfIndex);
            }
        }
    }

    for if_idx in has_low_half {
        if has_high_half.contains(&if_idx) {
            takeover_ifs.insert(if_idx);
        }
    }
    takeover_ifs
}

/// Detect whether another active third-party proxy virtual NIC (TUN) is currently running on
/// Windows using `GetAdaptersAddresses(AF_INET)` crossed with active IPv4 default routes.
///
/// Strictly delegates classification to `crate::platform::classify_third_party_tun_adapter` so
/// CatCloud's own TUN adapter and non-proxy VPN/virtual NICs (Tailscale, WireGuard, VMware,
/// Hyper-V, WSL, Docker, etc.) are never false-positively flagged unless they directly collide
/// with `target_inet4_cidr`.
pub(crate) fn detect_active_third_party_tun_windows(
    own_device_names: &[&str],
    target_inet4_cidr: Option<&str>,
) -> Option<crate::platform::ThirdPartyTunConflict> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 32 * 1024;
    let mut aligned_buf: Vec<u64> = Vec::new();
    let mut ok = false;

    for _ in 0..4 {
        let alloc_bytes = (size as usize).max(16 * 1024);
        aligned_buf.resize(alloc_bytes.div_ceil(8), 0u64);
        let mut buf_size =
            u32::try_from(aligned_buf.len().saturating_mul(8)).unwrap_or(u32::MAX);

        // SAFETY: `aligned_buf` is 8-byte aligned and holds at least `buf_size` bytes.
        let status = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_INET),
                flags,
                std::ptr::null_mut(),
                aligned_buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut buf_size,
            )
        };
        if status == NO_ERROR {
            ok = true;
            break;
        }
        if status == ERROR_BUFFER_OVERFLOW || status == ERROR_INSUFFICIENT_BUFFER {
            size = buf_size.saturating_add(8192);
            continue;
        }
        return None;
    }

    if !ok || aligned_buf.is_empty() {
        return None;
    }

    let tun_takeover_ifs = query_ipv4_tun_takeover_route_ifs();
    let mut cur = aligned_buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    let mut steps = 0usize;
    while !cur.is_null() && steps < 256 {
        steps += 1;
        // SAFETY: Linked list entries reside inside `aligned_buf` populated by Windows.
        let adapter = unsafe { &*cur };
        cur = adapter.Next;

        if adapter.OperStatus != IfOperStatusUp {
            continue;
        }

        let if_idx = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
        let friendly_name = unsafe { wide_ptr_to_string(adapter.FriendlyName) };
        let description = unsafe { wide_ptr_to_string(adapter.Description) };

        let mut ipv4_addrs: Vec<Ipv4Addr> = Vec::new();
        let mut u_cur = adapter.FirstUnicastAddress;
        let mut u_steps = 0usize;
        while !u_cur.is_null() && u_steps < 32 {
            u_steps += 1;
            let unicast = unsafe { &*u_cur };
            u_cur = unicast.Next;
            let sa = unicast.Address;
            if !sa.lpSockaddr.is_null()
                && usize::try_from(sa.iSockaddrLength)
                    .is_ok_and(|n| n >= std::mem::size_of::<SOCKADDR_IN>())
            {
                let sin = unsafe { std::ptr::read_unaligned(sa.lpSockaddr.cast::<SOCKADDR_IN>()) };
                if sin.sin_family == AF_INET {
                    let ip = Ipv4Addr::from(unsafe { sin.sin_addr.S_un.S_addr }.to_ne_bytes());
                    ipv4_addrs.push(ip);
                }
            }
        }

        let has_default_route = if_idx > 0 && tun_takeover_ifs.contains(&if_idx);
        if let Some(conflict) = crate::platform::classify_third_party_tun_adapter(
            &friendly_name,
            &description,
            true,
            &ipv4_addrs,
            has_default_route,
            own_device_names,
            target_inet4_cidr,
        ) {
            return Some(conflict);
        }
    }

    None
}
