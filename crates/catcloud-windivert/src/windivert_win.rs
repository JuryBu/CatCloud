use crate::error::{WinDivertError, WinDivertResult};
use crate::nat_packet::GlobalPreAccelMetrics;
#[cfg(any(all(target_os = "windows", not(target_arch = "aarch64")), test))]
use crate::types::validate_self_test_http_status;
use crate::types::{GlobalPreAccelScope, PhysicalInterfaceInfo, WinDivertSelfTestOutcome};
use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
#[cfg(any(all(target_os = "windows", not(target_arch = "aarch64")), test))]
use std::time::Instant;
use tokio::sync::watch;
#[cfg(any(all(target_os = "windows", not(target_arch = "aarch64")), test))]
use url::Url;

/// Runtime parameters passed to start the Windows transparent WinDivert TCP NAT engine.
pub struct WinDivertEngineConfig {
    pub dll_path: PathBuf,
    pub socks_port: u16,
    pub relay_ipv4s: Vec<Ipv4Addr>,
    pub skip_443_native: bool,
    pub scope: GlobalPreAccelScope,
    pub target_processes: Vec<String>,
    pub excluded_processes: Vec<String>,
    pub excluded_pids: HashSet<u32>,
    pub tunnel_pid: Option<u32>,
    pub main_core_pid: Option<u32>,
    pub system_proxy_port_override: Option<u16>,
    pub strict_protected_dll_load: bool,
    pub metrics: Arc<GlobalPreAccelMetrics>,
}

/// Normalize a Windows SCM kernel driver `lpBinaryPathName` (which may carry `\??\`, `\\?\`,
/// outer quotes, forward slashes, or trailing separators) into a comparable canonical path.
pub fn normalize_scm_driver_path(raw: &str) -> String {
    let mut s = raw.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s = &s[1..s.len() - 1];
    }
    if let Some(rest) = s.strip_prefix(r"\??\") {
        s = rest;
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        s = rest;
    }
    let normalized = s.replace('/', "\\");
    normalized.trim_end_matches('\\').to_string()
}

/// Compare an existing SCM `WinDivert` service `lpBinaryPathName` against `expected_sys_path`.
///
/// Rejects embedded quotes, relative paths, `\SystemRoot\...` indirections, trailing arguments,
/// or any path mismatch (case-insensitive on Windows drive paths).
pub fn scm_binary_path_matches_expected(raw_scm_path: &str, expected_sys_path: &Path) -> bool {
    let actual_norm = normalize_scm_driver_path(raw_scm_path);
    let expected_raw = expected_sys_path.to_string_lossy();
    let expected_norm = normalize_scm_driver_path(&expected_raw);

    if actual_norm.is_empty() || expected_norm.is_empty() {
        return false;
    }
    if actual_norm.contains('"') || expected_norm.contains('"') {
        return false;
    }
    let exp_bytes = expected_norm.as_bytes();
    if exp_bytes.len() < 4
        || !exp_bytes[0].is_ascii_alphabetic()
        || exp_bytes[1] != b':'
        || exp_bytes[2] != b'\\'
    {
        return false;
    }
    actual_norm.eq_ignore_ascii_case(&expected_norm)
}

/// Parse WinINet registry values (`ProxyEnable`, `ProxyServer`, `AutoConfigURL`) into a local
/// loopback listening port when an active, non-PAC local system proxy is configured.
pub fn parse_wininet_local_proxy_port(
    proxy_enable: u32,
    proxy_server: &str,
    auto_config_url: Option<&str>,
) -> Option<u16> {
    if proxy_enable == 0 {
        return None;
    }
    if auto_config_url
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
    {
        return None;
    }
    let trimmed = proxy_server.trim();
    if trimmed.is_empty() {
        return None;
    }

    let selected = if trimmed.contains('=') {
        let mut chosen = None;
        for part in trimmed.split(';') {
            let part = part.trim();
            if let Some(rest) = part
                .strip_prefix("http=")
                .or_else(|| part.strip_prefix("HTTP="))
            {
                chosen = Some(rest.trim());
                break;
            }
            if chosen.is_none() {
                if let Some((_, rhs)) = part.split_once('=') {
                    chosen = Some(rhs.trim());
                }
            }
        }
        chosen?
    } else {
        trimmed
    };

    let without_scheme = selected
        .strip_prefix("http://")
        .or_else(|| selected.strip_prefix("https://"))
        .or_else(|| selected.strip_prefix("HTTP://"))
        .or_else(|| selected.strip_prefix("HTTPS://"))
        .unwrap_or(selected);

    let (host, port) = if let Some(rest) = without_scheme.strip_prefix('[') {
        let (ip, port_part) = rest.split_once("]:")?;
        let port = port_part.trim().parse::<u16>().ok()?;
        (ip.trim(), port)
    } else {
        let (h, p) = without_scheme.rsplit_once(':')?;
        let port = p.trim().parse::<u16>().ok()?;
        (h.trim(), port)
    };

    if port == 0 {
        return None;
    }
    let host_lower = host.to_ascii_lowercase();
    if host_lower == "127.0.0.1"
        || host_lower == "localhost"
        || host_lower == "::1"
        || host_lower == "0.0.0.0"
    {
        Some(port)
    } else {
        None
    }
}

#[cfg(any(all(target_os = "windows", not(target_arch = "aarch64")), test))]
struct SingleProbeAttempt {
    host: String,
    target_desc: String,
    nic_name: String,
    probe_io: Result<Result<Option<u16>, std::io::Error>, tokio::time::error::Elapsed>,
    intercepted_delta: u64,
    accepted_delta: u64,
    send_err_delta: u64,
    latency_ms: u64,
}

#[cfg(any(all(target_os = "windows", not(target_arch = "aarch64")), test))]
enum ProbeAttemptStep {
    Attempt(SingleProbeAttempt),
    RecordFailure(WinDivertSelfTestOutcome),
    Cancelled,
    SkipUrl,
}

/// Evaluate an ordered list of domestic HTTP non-443 204 probe URLs with a hard total budget,
/// per-URL budget cap, and optional cooperative cancellation signal (`cancel_rx`).
///
/// Enforces strict HTTP 204 inside the loop so non-204 responses (e.g. 502/302/200) record
/// `last_failure` and fall back to the next probe URL while firewall/dataplane blocks
/// (`intercepted > 0 && accepted == 0`) or cancellations abort immediately.
#[cfg(any(all(target_os = "windows", not(target_arch = "aarch64")), test))]
async fn evaluate_self_test_urls_budgeted<F, Fut>(
    probe_urls: &[&str],
    total_budget: Duration,
    per_url_cap: Duration,
    mut cancel_rx: Option<watch::Receiver<bool>>,
    mut probe_one: F,
) -> WinDivertSelfTestOutcome
where
    F: FnMut(String, u16, String, Duration, Option<watch::Receiver<bool>>) -> Fut,
    Fut: std::future::Future<Output = ProbeAttemptStep>,
{
    let deadline = Instant::now() + total_budget;
    let mut last_failure: Option<WinDivertSelfTestOutcome> = None;

    for &raw_url in probe_urls {
        if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            return WinDivertSelfTestOutcome::NoPacketIntercepted {
                detail: "底层透明探测已取消".to_string(),
            };
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining < Duration::from_millis(120) {
            break;
        }
        let url_budget = remaining.min(per_url_cap);

        let Ok(parsed) = Url::parse(raw_url.trim()) else {
            continue;
        };
        let Some(host) = parsed.host_str().map(ToString::to_string) else {
            continue;
        };
        let port = parsed.port_or_known_default().unwrap_or(80);
        if port == 443 || port == 53 {
            continue;
        }
        let path = if parsed.path().is_empty() {
            "/".to_string()
        } else {
            match parsed.query() {
                Some(q) => format!("{}?{q}", parsed.path()),
                None => parsed.path().to_string(),
            }
        };

        let attempt_fut = probe_one(host, port, path, url_budget, cancel_rx.clone());
        let step = if let Some(ref mut rx) = cancel_rx {
            tokio::select! {
                _ = wait_cancelled(rx) => ProbeAttemptStep::Cancelled,
                res = attempt_fut => res,
            }
        } else {
            attempt_fut.await
        };

        let attempt = match step {
            ProbeAttemptStep::Attempt(a) => a,
            ProbeAttemptStep::RecordFailure(failure) => {
                last_failure = Some(failure);
                continue;
            }
            ProbeAttemptStep::Cancelled => {
                return WinDivertSelfTestOutcome::NoPacketIntercepted {
                    detail: "底层透明探测已取消".to_string(),
                };
            }
            ProbeAttemptStep::SkipUrl => continue,
        };

        let SingleProbeAttempt {
            host,
            target_desc,
            nic_name,
            probe_io,
            intercepted_delta,
            accepted_delta,
            send_err_delta,
            latency_ms,
        } = attempt;

        match probe_io {
            Ok(Ok(Some(status_code))) => {
                if intercepted_delta > 0 && accepted_delta > 0 {
                    match validate_self_test_http_status(Some(status_code)) {
                        Ok(valid_code) => {
                            tracing::info!(
                                "WinDivert dataplane self-test PASSED via {target_desc} ({host}, HTTP {valid_code}, {latency_ms}ms, nic={nic_name}, intercepted={intercepted_delta}, accepted={accepted_delta})"
                            );
                            return WinDivertSelfTestOutcome::Passed {
                                latency_ms,
                                probe_host: host,
                                status_code: valid_code,
                            };
                        }
                        Err(reason) => {
                            tracing::warn!(
                                "WinDivert self-test received non-204 HTTP {status_code} from {host} ({target_desc}); continuing to next fallback 204 URL: {reason}"
                            );
                            last_failure = Some(WinDivertSelfTestOutcome::TunnelUnreachable {
                                detail: format!("{host} {reason}"),
                            });
                            continue;
                        }
                    }
                }
                last_failure = Some(WinDivertSelfTestOutcome::NoPacketIntercepted {
                    detail: format!(
                        "测试连接虽连通 {host}，但未命中底层抓包路径（nic={nic_name}，intercepted={intercepted_delta}，accepted={accepted_delta}）"
                    ),
                });
            }
            Ok(Ok(None)) | Ok(Err(_)) | Err(_) => {
                let err_note = match probe_io {
                    Err(_) => format!("连接或读取 {host} 超时（{} ms）", url_budget.as_millis()),
                    Ok(Err(e)) => format!("连接 {host} 失败：{e}"),
                    Ok(Ok(None)) => format!("{host} 返回了非标准 HTTP 响应"),
                    Ok(Ok(Some(code))) => format!("{host} 返回 HTTP {code}"),
                };
                if intercepted_delta > 0 && accepted_delta == 0 {
                    tracing::warn!(
                        "WinDivert dataplane self-test BLOCKED: {err_note} (intercepted={intercepted_delta}, accepted=0, send_errors={send_err_delta})"
                    );
                    return WinDivertSelfTestOutcome::BlockedAtDataplane {
                        intercepted: intercepted_delta,
                        accepted: accepted_delta,
                        send_errors: send_err_delta,
                        detail: format!(
                            "数据包已拦截但未到达本机 127.0.0.1 转发口（{err_note}）"
                        ),
                    };
                } else if intercepted_delta > 0 && accepted_delta > 0 {
                    tracing::warn!(
                        "WinDivert self-test reached local listener but upstream 443 tunnel failed for {host}: {err_note}"
                    );
                    last_failure = Some(WinDivertSelfTestOutcome::TunnelUnreachable {
                        detail: err_note,
                    });
                } else {
                    tracing::warn!(
                        "WinDivert self-test saw zero intercepted packets on nic `{nic_name}`: {err_note}"
                    );
                    last_failure = Some(WinDivertSelfTestOutcome::NoPacketIntercepted {
                        detail: format!(
                            "物理网卡「{nic_name}」未捕获到出站探测包（{err_note}）"
                        ),
                    });
                }
            }
        }
    }

    last_failure.unwrap_or_else(|| WinDivertSelfTestOutcome::NoPacketIntercepted {
        detail: "未找到可用的国内非 443 HTTP 探测地址或探测总预算已耗尽".to_string(),
    })
}

#[cfg(any(all(target_os = "windows", not(target_arch = "aarch64")), test))]
async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

// ============================================================================
// Windows x64 / x86 Native Implementation
// ============================================================================

#[cfg(all(target_os = "windows", not(target_arch = "aarch64")))]
mod imp {
    use super::*;
    use crate::nat_packet::{
        ExcludedPidTracker, Ipv4TcpMeta, MAX_NAT_ENTRIES, NAT_IDLE_TIMEOUT, NatEntry,
        NatPacketView, NatTable, RelayFailBypassCache, SELF_TEST_DETECTED_BY,
        build_windivert_filter_with_options, clamp_tcp_syn_mss,
        classify_intercept_process_with_exclusions, forward_redirected_stream_with_fail_cache,
        is_domestic_ipv4, is_non_proxy_communication_process, is_open_source_proxy_core_name,
        is_physical_nic_descriptor, is_system_or_self_excluded_process, normalize_process_basename,
        parse_ipv4_tcp_packet, rewrite_ipv4_tcp_from_loopback, rewrite_ipv4_tcp_to_loopback,
        should_intercept_port_443,
    };
    use crate::security::{build_security_guidance, detect_windows_security_products};
    use crate::types::WinDivertAddress;
    use std::collections::{HashMap, VecDeque};
    use std::ffi::{CString, OsStr, c_void};
    use std::net::{IpAddr, SocketAddr, SocketAddrV4};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawSocket;
    use std::sync::RwLock;
    use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
    use std::thread::JoinHandle;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpSocket, UdpSocket};
    use tokio::sync::Semaphore;
    use tokio::task::JoinHandle as TokioJoinHandle;
    use windows_sys::Win32::Foundation::{
        BOOL, CloseHandle, ERROR_BUFFER_OVERFLOW, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER,
        ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SUCCESS, FreeLibrary, GetLastError, HANDLE, HMODULE,
        INVALID_HANDLE_VALUE, NO_ERROR,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        GetAdaptersAddresses, GetExtendedTcpTable, GetIfTable, GetIpForwardTable,
        IP_ADAPTER_ADDRESSES_LH, MIB_IFROW, MIB_IFTABLE, MIB_IPFORWARDROW, MIB_IPFORWARDTABLE,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS,
        TCP_TABLE_OWNER_PID_LISTENER,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, IP_UNICAST_IF, IPPROTO_IP, SOCKADDR_IN, SOCKET, WSAGetLastError, setsockopt,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LOAD_WITH_ALTERED_SEARCH_PATH,
        LoadLibraryExW, LoadLibraryW,
    };
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, REG_DWORD, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW,
    };
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfigW, CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW,
        QUERY_SERVICE_CONFIGW, QueryServiceConfigW, QueryServiceStatus, SC_HANDLE,
        SC_MANAGER_CONNECT, SERVICE_CHANGE_CONFIG, SERVICE_CONTROL_STOP, SERVICE_NO_CHANGE,
        SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_STATUS, SERVICE_STOP, SERVICE_STOPPED,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };

    const WINDIVERT_LAYER_NETWORK: i32 = 0;
    const WINDIVERT_SHUTDOWN_BOTH: i32 = 3;
    const WINDIVERT_PARAM_QUEUE_LENGTH: i32 = 0;
    const WINDIVERT_PARAM_QUEUE_TIME: i32 = 1;
    const WINDIVERT_PARAM_QUEUE_SIZE: i32 = 2;
    const WINDIVERT_QUEUE_LENGTH: u64 = 8192;
    const WINDIVERT_QUEUE_SIZE_BYTES: u64 = 16 * 1024 * 1024;
    const WINDIVERT_SERVICE_NAME: &str = "WinDivert";
    const WINDIVERT_SERVICE_STOP_TIMEOUT: Duration = Duration::from_millis(700);
    const WINDIVERT_SCM_REPOINT_STOP_TIMEOUT: Duration = Duration::from_secs(2);
    const WINDIVERT_SERVICE_STOP_POLL_INTERVAL: Duration = Duration::from_millis(50);
    const STANDARD_ETHERNET_TCP_MSS: u16 = 1460;
    const ERROR_SERVICE_MARKED_FOR_DELETE: u32 = 1072;
    const MIB_TCP_STATE_SYN_SENT: u32 = 3;
    const INTERNET_SETTINGS_SUBKEY: &str =
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    const MAX_BYPASS_CACHE_ENTRIES: usize = 4096;
    const BYPASS_CACHE_TTL: Duration = Duration::from_secs(30);
    const MAX_PID_CACHE_ENTRIES: usize = 512;
    const PID_CACHE_TTL: Duration = Duration::from_secs(10);
    const RUNTIME_TABLE_REFRESH_INTERVAL: Duration = Duration::from_secs(2);
    const MAX_CONCURRENT_REDIRECT_CONNS: usize = 512;

    const EXCLUDED_NON_PROXY_LISTENER_PORTS: &[u16] = &[
        1433, 1434, 1521, 2179, 3306, 3389, 5040, 5357, 5432, 5985, 5986, 6379, 7680, 11211, 14588,
        27017,
    ];

    const EXCLUDED_NON_PROXY_LISTENER_PROCESSES: &[&str] = &[
        "mysqld.exe",
        "mariadbd.exe",
        "postgres.exe",
        "redis-server.exe",
        "mongod.exe",
        "sqlservr.exe",
        "spoolsv.exe",
        "dllhost.exe",
        "dashost.exe",
        "sihost.exe",
        "searchindexer.exe",
        "dwm.exe",
        "mpdefendercoreservice.exe",
        "msmpeng.exe",
        "vsserv.exe",
        "hipsdaemon.exe",
        "qqpcsvc.exe",
        "itunes.exe",
        "ituneshelper.exe",
        "gamingservices.exe",
        "gamingservicesnet.exe",
        "wslservice.exe",
        "vmware-authd.exe",
        "vmware-hostd.exe",
    ];

    struct ScopedHandle(HANDLE);

    impl Drop for ScopedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: Valid Win32 handle owned exclusively by this guard.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    struct ScopedRegKey(HKEY);

    impl Drop for ScopedRegKey {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Valid registry key handle opened by `RegOpenKeyExW`.
                unsafe {
                    let _ = RegCloseKey(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn strip_verbatim_prefix(path: &Path) -> PathBuf {
        let s = path.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            PathBuf::from(format!(r"\\{rest}"))
        } else if let Some(rest) = s.strip_prefix(r"\\?\") {
            PathBuf::from(rest)
        } else {
            path.to_path_buf()
        }
    }

    fn reg_query_dword(hkey: HKEY, name: &str) -> Option<u32> {
        let wide_name = to_wide_null(name);
        let mut reg_type: REG_VALUE_TYPE = 0;
        let mut data: u32 = 0;
        let mut size: u32 = std::mem::size_of::<u32>() as u32;
        // SAFETY: Valid pointers matching `size`.
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                wide_name.as_ptr(),
                std::ptr::null(),
                &mut reg_type,
                (&mut data as *mut u32).cast(),
                &mut size,
            )
        };
        if status == ERROR_SUCCESS && reg_type == REG_DWORD {
            Some(data)
        } else {
            None
        }
    }

    fn reg_query_sz(hkey: HKEY, name: &str) -> Option<String> {
        let wide_name = to_wide_null(name);
        let mut reg_type: REG_VALUE_TYPE = 0;
        let mut size_bytes: u32 = 0;
        // SAFETY: First call queries required byte size.
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                wide_name.as_ptr(),
                std::ptr::null(),
                &mut reg_type,
                std::ptr::null_mut(),
                &mut size_bytes,
            )
        };
        if status == ERROR_FILE_NOT_FOUND || status != ERROR_SUCCESS {
            return None;
        }
        if reg_type != REG_SZ && reg_type != REG_EXPAND_SZ {
            return None;
        }
        if size_bytes == 0 {
            return Some(String::new());
        }
        let wide_len = (size_bytes as usize).div_ceil(2).min(4096);
        let mut buf = vec![0u16; wide_len];
        let mut actual_bytes = (buf.len() * 2) as u32;
        // SAFETY: `buf` holds at least `actual_bytes` bytes.
        let status2 = unsafe {
            RegQueryValueExW(
                hkey,
                wide_name.as_ptr(),
                std::ptr::null(),
                &mut reg_type,
                buf.as_mut_ptr().cast(),
                &mut actual_bytes,
            )
        };
        if status2 != ERROR_SUCCESS {
            return None;
        }
        let unit_count = (actual_bytes as usize / 2).min(buf.len());
        buf.truncate(unit_count);
        while buf.last() == Some(&0) {
            buf.pop();
        }
        Some(String::from_utf16_lossy(&buf))
    }

    /// Lightweight native Win32 registry reader querying `HKCU\...\Internet Settings`
    /// for the active local loopback system proxy port (zero external platform dependency).
    fn read_hkcu_local_system_proxy_port() -> Option<u16> {
        let subkey = to_wide_null(INTERNET_SETTINGS_SUBKEY);
        let mut hkey: HKEY = std::ptr::null_mut();
        // SAFETY: Read-only registry open on `HKEY_CURRENT_USER`.
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                KEY_QUERY_VALUE,
                &mut hkey,
            )
        };
        if status != ERROR_SUCCESS || hkey.is_null() {
            return None;
        }
        let key = ScopedRegKey(hkey);
        let proxy_enable = reg_query_dword(key.0, "ProxyEnable").unwrap_or(0);
        let auto_config = reg_query_sz(key.0, "AutoConfigURL");
        let proxy_server = reg_query_sz(key.0, "ProxyServer").unwrap_or_default();
        parse_wininet_local_proxy_port(proxy_enable, &proxy_server, auto_config.as_deref())
    }

    type FnWinDivertOpen = unsafe extern "system" fn(*const u8, i32, i16, u64) -> HANDLE;
    type FnWinDivertRecv =
        unsafe extern "system" fn(HANDLE, *mut c_void, u32, *mut u32, *mut WinDivertAddress) -> BOOL;
    type FnWinDivertSend =
        unsafe extern "system" fn(HANDLE, *const c_void, u32, *mut u32, *const WinDivertAddress) -> BOOL;
    type FnWinDivertShutdown = unsafe extern "system" fn(HANDLE, i32) -> BOOL;
    type FnWinDivertClose = unsafe extern "system" fn(HANDLE) -> BOOL;
    type FnWinDivertSetParam = unsafe extern "system" fn(HANDLE, i32, u64) -> BOOL;
    type FnWinDivertHelperCalcChecksums =
        unsafe extern "system" fn(*mut c_void, u32, *mut WinDivertAddress, u64) -> BOOL;

    struct SendHandle(HANDLE);
    // SAFETY: WinDivert kernel handles are explicitly documented thread-safe for concurrent
    // `WinDivertShutdown` wakeup from control thread while worker blocks on `WinDivertRecv`.
    unsafe impl Send for SendHandle {}
    unsafe impl Sync for SendHandle {}

    /// Dynamically loaded `WinDivert64.dll` / `WinDivert.dll` symbol table.
    struct WinDivertLib {
        module: HMODULE,
        open: FnWinDivertOpen,
        recv: FnWinDivertRecv,
        send: FnWinDivertSend,
        shutdown: FnWinDivertShutdown,
        close: FnWinDivertClose,
        set_param: Option<FnWinDivertSetParam>,
        calc_checksums: FnWinDivertHelperCalcChecksums,
    }

    // SAFETY: Loaded DLL module handle and immutable resolved C function pointers are safe to share
    // across threads while `WinDivertLib` stays alive via `Arc`.
    unsafe impl Send for WinDivertLib {}
    unsafe impl Sync for WinDivertLib {}

    impl WinDivertLib {
        fn load(dll_path: &Path, strict_protected_dll_load: bool) -> WinDivertResult<Self> {
            let wide: Vec<u16> = OsStr::new(dll_path)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();

            // SAFETY: `wide` is a valid NUL-terminated UTF-16 path.
            let module = if strict_protected_dll_load {
                // Strict protected mode (used by elevated LocalSystem helper service):
                // resolve dependencies strictly from `%SystemRoot%\System32` with zero fallback
                // to `LOAD_WITH_ALTERED_SEARCH_PATH` or bare `LoadLibraryW`.
                unsafe {
                    LoadLibraryExW(
                        wide.as_ptr(),
                        std::ptr::null_mut(),
                        LOAD_LIBRARY_SEARCH_SYSTEM32,
                    )
                }
            } else {
                let mut m = unsafe {
                    LoadLibraryExW(
                        wide.as_ptr(),
                        std::ptr::null_mut(),
                        LOAD_WITH_ALTERED_SEARCH_PATH,
                    )
                };
                if m.is_null() {
                    m = unsafe { LoadLibraryW(wide.as_ptr()) };
                }
                m
            };

            if module.is_null() {
                let err = unsafe { GetLastError() };
                return Err(WinDivertError::new(format!(
                    "加载 WinDivert DLL 失败 (`{}`, win32_err={err})，请检查文件是否被安全软件隔离",
                    dll_path.display()
                )));
            }

            let resolve_required =
                |symbol: &str| -> WinDivertResult<unsafe extern "system" fn() -> isize> {
                    let cname = CString::new(symbol)
                        .map_err(|e| WinDivertError::new(format!("invalid symbol `{symbol}`: {e}")))?;
                    // SAFETY: `module` is valid and `cname` is NUL-terminated ASCII.
                    let proc = unsafe { GetProcAddress(module, cname.as_ptr().cast()) };
                    proc.ok_or_else(|| {
                        WinDivertError::new(format!(
                            "WinDivert DLL 缺少导出函数 `{symbol}`，请确认使用官方 v2.2.2 版本"
                        ))
                    })
                };

            let open_raw = match resolve_required("WinDivertOpen") {
                Ok(p) => p,
                Err(e) => {
                    unsafe {
                        let _ = FreeLibrary(module);
                    }
                    return Err(e);
                }
            };
            let recv_raw = match resolve_required("WinDivertRecv") {
                Ok(p) => p,
                Err(e) => {
                    unsafe {
                        let _ = FreeLibrary(module);
                    }
                    return Err(e);
                }
            };
            let send_raw = match resolve_required("WinDivertSend") {
                Ok(p) => p,
                Err(e) => {
                    unsafe {
                        let _ = FreeLibrary(module);
                    }
                    return Err(e);
                }
            };
            let shutdown_raw = match resolve_required("WinDivertShutdown") {
                Ok(p) => p,
                Err(e) => {
                    unsafe {
                        let _ = FreeLibrary(module);
                    }
                    return Err(e);
                }
            };
            let close_raw = match resolve_required("WinDivertClose") {
                Ok(p) => p,
                Err(e) => {
                    unsafe {
                        let _ = FreeLibrary(module);
                    }
                    return Err(e);
                }
            };
            let checksum_raw = match resolve_required("WinDivertHelperCalcChecksums") {
                Ok(p) => p,
                Err(e) => {
                    unsafe {
                        let _ = FreeLibrary(module);
                    }
                    return Err(e);
                }
            };

            let set_param = {
                let cname = CString::new("WinDivertSetParam").expect("static ascii");
                // SAFETY: Optional symbol lookup on valid `module`.
                unsafe { GetProcAddress(module, cname.as_ptr().cast()) }.map(|p| {
                    // SAFETY: Matches official WinDivert v2.2.2 `WinDivertSetParam` ABI.
                    unsafe {
                        std::mem::transmute::<
                            unsafe extern "system" fn() -> isize,
                            FnWinDivertSetParam,
                        >(p)
                    }
                })
            };

            // SAFETY: All function signatures match official `basil00/Divert` v2.2.2 `windivert.h`.
            let (open, recv, send, shutdown, close, calc_checksums) = unsafe {
                (
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, FnWinDivertOpen>(
                        open_raw,
                    ),
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, FnWinDivertRecv>(
                        recv_raw,
                    ),
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, FnWinDivertSend>(
                        send_raw,
                    ),
                    std::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        FnWinDivertShutdown,
                    >(shutdown_raw),
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, FnWinDivertClose>(
                        close_raw,
                    ),
                    std::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        FnWinDivertHelperCalcChecksums,
                    >(checksum_raw),
                )
            };

            Ok(Self {
                module,
                open,
                recv,
                send,
                shutdown,
                close,
                set_param,
                calc_checksums,
            })
        }
    }

    impl Drop for WinDivertLib {
        fn drop(&mut self) {
            if !self.module.is_null() {
                // SAFETY: All WinDivert handles and worker threads have already been closed/joined.
                unsafe {
                    let _ = FreeLibrary(self.module);
                }
                self.module = std::ptr::null_mut();
            }
        }
    }

    struct ScopedScHandle(SC_HANDLE);

    impl Drop for ScopedScHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Valid Service Control Manager or Service handle owned exclusively by this guard.
                unsafe {
                    let _ = CloseServiceHandle(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    fn query_scm_service_binary_path(svc: SC_HANDLE) -> WinDivertResult<String> {
        let mut needed: u32 = 0;
        // SAFETY: First size-discovery call on valid `svc` handle.
        unsafe {
            let _ = QueryServiceConfigW(svc, std::ptr::null_mut(), 0, &mut needed);
        }
        let err = unsafe { GetLastError() };
        if needed == 0 || (err != ERROR_INSUFFICIENT_BUFFER && err != NO_ERROR) {
            return Err(WinDivertError::new(format!(
                "QueryServiceConfigW(WinDivert) size query failed (win32_err={err})"
            )));
        }

        let word_count = (needed as usize)
            .div_ceil(std::mem::size_of::<usize>())
            .max(1);
        let mut buf = vec![0usize; word_count];
        let mut actual: u32 = 0;
        // SAFETY: `buf` is pointer-aligned and holds at least `needed` bytes.
        let ok = unsafe {
            QueryServiceConfigW(
                svc,
                buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>(),
                needed,
                &mut actual,
            )
        };
        if ok == 0 {
            let e = unsafe { GetLastError() };
            return Err(WinDivertError::new(format!(
                "QueryServiceConfigW(WinDivert) failed (win32_err={e})"
            )));
        }
        // SAFETY: Populated by `QueryServiceConfigW` inside `buf`.
        let cfg = unsafe { &*(buf.as_ptr() as *const QUERY_SERVICE_CONFIGW) };
        let path = unsafe { wide_ptr_to_string(cfg.lpBinaryPathName as *const u16) };
        Ok(path)
    }

    fn stop_service_handle_bounded(svc: SC_HANDLE, timeout: Duration) -> bool {
        let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
        if unsafe { QueryServiceStatus(svc, &mut status) } != 0
            && status.dwCurrentState == SERVICE_STOPPED
        {
            return true;
        }

        const ERROR_SERVICE_CANNOT_ACCEPT_CTRL: u32 = 1061;
        const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;

        let ctrl_ok = unsafe { ControlService(svc, SERVICE_CONTROL_STOP, &mut status) };
        if ctrl_ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_SERVICE_NOT_ACTIVE {
                return true;
            }
            if err != ERROR_SERVICE_CANNOT_ACCEPT_CTRL {
                return false;
            }
        } else if status.dwCurrentState == SERVICE_STOPPED {
            return true;
        }

        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            std::thread::sleep(WINDIVERT_SERVICE_STOP_POLL_INTERVAL);
            let mut cur: SERVICE_STATUS = unsafe { std::mem::zeroed() };
            if unsafe { QueryServiceStatus(svc, &mut cur) } == 0 {
                return false;
            }
            if cur.dwCurrentState == SERVICE_STOPPED {
                return true;
            }
        }

        let mut final_st: SERVICE_STATUS = unsafe { std::mem::zeroed() };
        let queried = unsafe { QueryServiceStatus(svc, &mut final_st) != 0 };
        queried && final_st.dwCurrentState == SERVICE_STOPPED
    }

    /// Verify that any pre-existing Windows SCM `WinDivert` kernel driver service points strictly
    /// to `expected_sys_path` (preventing BYOVD / pre-registered driver LPE).
    ///
    /// Behavior (strictly fail-closed):
    /// - If SCM has no `WinDivert` service registered (`ERROR_SERVICE_DOES_NOT_EXIST`), returns `Ok(())`.
    /// - If SCM's `lpBinaryPathName` already matches `expected_sys_path`, returns `Ok(())`.
    /// - If SCM's `lpBinaryPathName` points elsewhere:
    ///   - Stops the service if running (bounded `<= 2s`), returning an error if it refuses to stop.
    ///   - Calls `ChangeServiceConfigW` to repoint `lpBinaryPathName` to `expected_sys_path`.
    ///   - Re-queries `QueryServiceConfigW` to confirm the change succeeded before returning `Ok(())`.
    pub fn ensure_windivert_scm_service_path(expected_sys_path: &Path) -> WinDivertResult<()> {
        let clean_expected = strip_verbatim_prefix(expected_sys_path);
        let expected_str = clean_expected.to_string_lossy().into_owned();
        if !scm_binary_path_matches_expected(&expected_str, &clean_expected) {
            return Err(WinDivertError::new(
                "expected WinDivert64.sys path must be a clean local absolute Windows path",
            ));
        }

        // SAFETY: Opens local SCM handle; closed deterministically by `ScopedScHandle`.
        let scm_raw =
            unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
        if scm_raw.is_null() {
            let err = unsafe { GetLastError() };
            return Err(WinDivertError::new(format!(
                "OpenSCManagerW failed while verifying WinDivert SCM path (win32_err={err})"
            )));
        }
        let scm = ScopedScHandle(scm_raw);

        let service_wide = to_wide_null(WINDIVERT_SERVICE_NAME);
        // SAFETY: `scm.0` is valid and `service_wide` is NUL-terminated UTF-16.
        let svc_raw = unsafe {
            OpenServiceW(
                scm.0,
                service_wide.as_ptr(),
                SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG | SERVICE_QUERY_STATUS | SERVICE_STOP,
            )
        };
        if svc_raw.is_null() {
            let err = unsafe { GetLastError() };
            if err == ERROR_SERVICE_DOES_NOT_EXIST {
                return Ok(());
            }
            return Err(WinDivertError::new(format!(
                "OpenServiceW(WinDivert) failed while verifying SCM path (win32_err={err})"
            )));
        }
        let svc = ScopedScHandle(svc_raw);

        let current_bin_path = query_scm_service_binary_path(svc.0)?;
        if scm_binary_path_matches_expected(&current_bin_path, &clean_expected) {
            return Ok(());
        }

        tracing::warn!(
            "Existing SCM WinDivert service binary path `{current_bin_path}` differs from expected `{}`; repointing before start",
            clean_expected.display()
        );

        if !stop_service_handle_bounded(svc.0, WINDIVERT_SCM_REPOINT_STOP_TIMEOUT) {
            return Err(WinDivertError::new(
                "既有 SCM WinDivert 驱动服务指向非受保护路径且在 2 秒内无法停止，已拒绝启动以防驱动劫持",
            ));
        }

        let expected_wide = to_wide_null(&expected_str);
        // SAFETY: `svc.0` has `SERVICE_CHANGE_CONFIG` access and `expected_wide` is NUL-terminated UTF-16.
        let changed = unsafe {
            ChangeServiceConfigW(
                svc.0,
                SERVICE_NO_CHANGE,
                SERVICE_NO_CHANGE,
                SERVICE_NO_CHANGE,
                expected_wide.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        if changed == 0 {
            let err = unsafe { GetLastError() };
            return Err(WinDivertError::new(format!(
                "ChangeServiceConfigW(WinDivert) 重置驱动路径失败 (win32_err={err})"
            )));
        }

        let verified_bin_path = query_scm_service_binary_path(svc.0)?;
        if !scm_binary_path_matches_expected(&verified_bin_path, &clean_expected) {
            return Err(WinDivertError::new(
                "SCM WinDivert 驱动服务路径二次核验失败，已拒绝启动",
            ));
        }
        Ok(())
    }

    /// Best-effort bounded stop of the `WinDivert` kernel driver service via Windows SCM
    /// (`ControlService(SERVICE_CONTROL_STOP)` + 50ms poll up to 700ms).
    ///
    /// Intentionally NEVER calls `DeleteService` to prevent `ERROR_SERVICE_MARKED_FOR_DELETE (1072)`
    /// races on rapid re-enable and to avoid disrupting unrelated tools sharing WinDivert on the host.
    pub fn stop_windivert_kernel_service() -> bool {
        // SAFETY: Read-only connect to local SCM; deterministically closed by `ScopedScHandle`.
        let scm_raw =
            unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
        if scm_raw.is_null() {
            return false;
        }
        let scm = ScopedScHandle(scm_raw);

        let service_wide = to_wide_null(WINDIVERT_SERVICE_NAME);
        // SAFETY: `scm.0` is valid and `service_wide` is NUL-terminated UTF-16.
        let svc_raw = unsafe {
            OpenServiceW(
                scm.0,
                service_wide.as_ptr(),
                SERVICE_STOP | SERVICE_QUERY_STATUS,
            )
        };
        if svc_raw.is_null() {
            return false;
        }
        let svc = ScopedScHandle(svc_raw);
        stop_service_handle_bounded(svc.0, WINDIVERT_SERVICE_STOP_TIMEOUT)
    }

    /// RAII guard resetting `self_test_src_port` back to `0` on scope exit or cancellation.
    struct SelfTestPortGuard {
        slot: Arc<AtomicU16>,
    }

    impl Drop for SelfTestPortGuard {
        fn drop(&mut self) {
            self.slot.store(0, Ordering::SeqCst);
        }
    }

    /// Active Windows WinDivert kernel transparent TCP interceptor + local loopback SOCKS5 forwarder.
    pub struct WinDivertEngine {
        lib: Arc<WinDivertLib>,
        handle: SendHandle,
        stop_flag: Arc<AtomicBool>,
        shutdown_tx: watch::Sender<bool>,
        excluded_pid_tracker: Arc<ExcludedPidTracker>,
        system_proxy_port_override: Arc<AtomicU16>,
        physical_ifs: Arc<RwLock<HashSet<u32>>>,
        self_test_src_port: Arc<AtomicU16>,
        self_test_intercepted: Arc<AtomicU64>,
        self_test_accepted: Arc<AtomicU64>,
        send_errors: Arc<AtomicU64>,
        worker_thread: Option<JoinHandle<()>>,
        accept_task: Option<TokioJoinHandle<()>>,
        refresh_task: Option<TokioJoinHandle<()>>,
        redirect_port: u16,
        stopped: bool,
        service_torn_down: bool,
    }

    impl std::fmt::Debug for WinDivertEngine {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("WinDivertEngine")
                .field("redirect_port", &self.redirect_port)
                .field("running", &(!self.stop_flag.load(Ordering::Relaxed)))
                .field("send_errors", &self.send_errors.load(Ordering::Relaxed))
                .finish()
        }
    }

    impl WinDivertEngine {
        /// Start the local `127.0.0.1:0` loopback TCP redirector and open the WinDivert kernel filter.
        pub async fn start(cfg: WinDivertEngineConfig) -> WinDivertResult<Self> {
            // In strict protected mode, enforce SCM `WinDivert` driver binary path verification
            // BEFORE loading the DLL or calling `WinDivertOpen` (blocks BYOVD / pre-registered LPE).
            if cfg.strict_protected_dll_load {
                let expected_sys = cfg
                    .dll_path
                    .parent()
                    .ok_or_else(|| {
                        WinDivertError::new("受保护 WinDivert DLL 路径缺少父目录")
                    })?
                    .join("WinDivert64.sys");
                if !expected_sys.is_file() {
                    return Err(WinDivertError::new(format!(
                        "受保护目录缺少 WinDivert64.sys (`{}`)",
                        expected_sys.display()
                    )));
                }
                let expected_sys_for_scm = expected_sys.clone();
                tokio::task::spawn_blocking(move || {
                    ensure_windivert_scm_service_path(&expected_sys_for_scm)
                })
                .await
                .map_err(|e| {
                    WinDivertError::new(format!("SCM WinDivert 路径校验任务异常: {e}"))
                })??;
            }

            let lib = Arc::new(WinDivertLib::load(
                &cfg.dll_path,
                cfg.strict_protected_dll_load,
            )?);

            let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
                .await
                .map_err(|e| {
                    WinDivertError::new(format!("绑定本地透明重定向监听端口失败: {e}"))
                })?;
            let redirect_port = listener.local_addr()?.port();

            let target_processes_lower: HashSet<String> = cfg
                .target_processes
                .iter()
                .map(|p| normalize_process_basename(p))
                .filter(|p| !p.is_empty())
                .collect();
            let excluded_processes_lower: HashSet<String> = cfg
                .excluded_processes
                .iter()
                .map(|p| normalize_process_basename(p))
                .filter(|p| !p.is_empty())
                .collect();

            let excluded_pid_tracker = Arc::new(ExcludedPidTracker::new(
                std::process::id(),
                cfg.tunnel_pid,
                cfg.excluded_pids,
                cfg.main_core_pid,
            ));
            let system_proxy_port_override =
                Arc::new(AtomicU16::new(cfg.system_proxy_port_override.unwrap_or(0)));
            let detected_proxy_pids: Arc<RwLock<HashMap<u32, &'static str>>> =
                Arc::new(RwLock::new(HashMap::new()));
            let physical_ifs: Arc<RwLock<HashSet<u32>>> = Arc::new(RwLock::new(HashSet::new()));

            {
                let tracker_init = Arc::clone(&excluded_pid_tracker);
                let detected_init = Arc::clone(&detected_proxy_pids);
                let ifs_init = Arc::clone(&physical_ifs);
                let sys_proxy_init = Arc::clone(&system_proxy_port_override);
                let _ = tokio::task::spawn_blocking(move || {
                    let mut init_cache: HashMap<u32, (String, Instant)> =
                        HashMap::with_capacity(64);
                    refresh_runtime_tables(
                        &tracker_init,
                        &detected_init,
                        &ifs_init,
                        &sys_proxy_init,
                        &mut init_cache,
                    );
                })
                .await;
            }

            let filter_str = build_windivert_filter_with_options(
                &cfg.relay_ipv4s,
                redirect_port,
                cfg.skip_443_native,
            );
            let filter_cstr = CString::new(filter_str.as_str()).map_err(|e| {
                WinDivertError::new(format!("WinDivert 过滤表达式包含非法字符: {e}"))
            })?;

            let mut opened_handle = SendHandle(INVALID_HANDLE_VALUE);
            let mut open_err: u32 = 0;
            for attempt in 0..4 {
                let attempt_res: Result<SendHandle, u32> = {
                    // SAFETY: `filter_cstr` is a valid NUL-terminated ASCII filter for `WINDIVERT_LAYER_NETWORK`.
                    let h = unsafe {
                        (lib.open)(
                            filter_cstr.as_ptr().cast(),
                            WINDIVERT_LAYER_NETWORK,
                            0,
                            0,
                        )
                    };
                    if !h.is_null() && h != INVALID_HANDLE_VALUE {
                        Ok(SendHandle(h))
                    } else {
                        Err(unsafe { GetLastError() })
                    }
                };
                match attempt_res {
                    Ok(valid) => {
                        opened_handle = valid;
                        open_err = 0;
                        break;
                    }
                    Err(err) => {
                        open_err = err;
                        if open_err == ERROR_SERVICE_MARKED_FOR_DELETE && attempt < 3 {
                            tokio::time::sleep(Duration::from_millis(250)).await;
                            continue;
                        }
                        break;
                    }
                }
            }
            let raw_handle: HANDLE = opened_handle.0;

            if raw_handle.is_null() || raw_handle == INVALID_HANDLE_VALUE {
                let detected_products = detect_windows_security_products();
                let bin_dir = cfg.dll_path.parent();
                let sec_hint =
                    build_security_guidance(&detected_products, bin_dir, "driver_load");
                let hint = match open_err {
                    5 => "权限不足（错误码 5），请以管理员身份运行猫猫云梯".to_string(),
                    2 => format!(
                        "未找到 WinDivert64.sys 驱动文件（错误码 2，可能被安全软件隔离）。{sec_hint}"
                    ),
                    577 => format!(
                        "Windows 驱动签名或安全策略拦截了 WinDivert64.sys（错误码 577）。{sec_hint}"
                    ),
                    1072 => "旧版 WinDivert 驱动服务仍在卸载中（错误码 1072），请稍等几秒重试或重启电脑"
                        .to_string(),
                    1275 => format!(
                        "驱动加载被安全软件或系统策略拦截（错误码 1275）。{sec_hint}"
                    ),
                    _ => format!(
                        "请确认已管理员运行且安全软件未拦截 WinDivert64.sys。{sec_hint}"
                    ),
                };
                return Err(WinDivertError::new(format!(
                    "WinDivertOpen 启动失败 (win32_err={open_err}): {hint}"
                )));
            }

            if let Some(set_param) = lib.set_param {
                // SAFETY: `raw_handle` is a newly opened valid WinDivert handle.
                unsafe {
                    let _ =
                        set_param(raw_handle, WINDIVERT_PARAM_QUEUE_LENGTH, WINDIVERT_QUEUE_LENGTH);
                    let _ = set_param(raw_handle, WINDIVERT_PARAM_QUEUE_TIME, 2000);
                    let _ = set_param(
                        raw_handle,
                        WINDIVERT_PARAM_QUEUE_SIZE,
                        WINDIVERT_QUEUE_SIZE_BYTES,
                    );
                }
            }

            let nat_table = Arc::new(NatTable::new(MAX_NAT_ENTRIES, NAT_IDLE_TIMEOUT));
            let relay_fail_cache = Arc::new(RelayFailBypassCache::new());
            let stop_flag = Arc::new(AtomicBool::new(false));
            let (shutdown_tx, mut accept_shutdown_rx) = watch::channel(false);
            let self_test_src_port = Arc::new(AtomicU16::new(0));
            let self_test_intercepted = Arc::new(AtomicU64::new(0));
            let self_test_accepted = Arc::new(AtomicU64::new(0));
            let send_errors = Arc::new(AtomicU64::new(0));

            let nat_for_accept = Arc::clone(&nat_table);
            let fail_cache_for_accept = Arc::clone(&relay_fail_cache);
            let metrics_for_accept = Arc::clone(&cfg.metrics);
            let self_test_accepted_for_accept = Arc::clone(&self_test_accepted);
            let socks_port = cfg.socks_port;
            let conn_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_REDIRECT_CONNS));
            let accept_task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        changed = accept_shutdown_rx.changed() => {
                            if changed.is_err() || *accept_shutdown_rx.borrow() {
                                break;
                            }
                        }
                        accepted = listener.accept() => {
                            match accepted {
                                Ok((stream, peer_addr)) => {
                                    let Ok(permit) = Arc::clone(&conn_semaphore).try_acquire_owned() else {
                                        tracing::debug!(
                                            "global preaccel redirector concurrency limit ({MAX_CONCURRENT_REDIRECT_CONNS}) reached; dropping connection from {peer_addr}"
                                        );
                                        drop(stream);
                                        continue;
                                    };
                                    let nat_ref = Arc::clone(&nat_for_accept);
                                    let fail_cache_ref = Arc::clone(&fail_cache_for_accept);
                                    let metrics_ref = Arc::clone(&metrics_for_accept);
                                    let self_test_acc_ref = Arc::clone(&self_test_accepted_for_accept);
                                    let conn_shutdown = accept_shutdown_rx.clone();
                                    tokio::spawn(async move {
                                        let _permit = permit;
                                        forward_redirected_stream_with_fail_cache(
                                            stream,
                                            peer_addr,
                                            socks_port,
                                            nat_ref,
                                            metrics_ref,
                                            conn_shutdown,
                                            Some(self_test_acc_ref),
                                            Some(fail_cache_ref),
                                        ).await;
                                    });
                                }
                                Err(err) => {
                                    tracing::debug!("global preaccel redirector accept error: {err}");
                                    if *accept_shutdown_rx.borrow() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            });

            let mut refresh_shutdown_rx = shutdown_tx.subscribe();
            let tracker_refresh = Arc::clone(&excluded_pid_tracker);
            let detected_refresh = Arc::clone(&detected_proxy_pids);
            let ifs_refresh = Arc::clone(&physical_ifs);
            let sys_proxy_refresh = Arc::clone(&system_proxy_port_override);
            let refresh_task = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(RUNTIME_TABLE_REFRESH_INTERVAL);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                ticker.tick().await;
                let mut shared_name_cache: Option<HashMap<u32, (String, Instant)>> =
                    Some(HashMap::with_capacity(64));

                loop {
                    tokio::select! {
                        changed = refresh_shutdown_rx.changed() => {
                            if changed.is_err() || *refresh_shutdown_rx.borrow() {
                                break;
                            }
                        }
                        _ = ticker.tick() => {
                            if *refresh_shutdown_rx.borrow() {
                                break;
                            }
                            let tracker = Arc::clone(&tracker_refresh);
                            let detected = Arc::clone(&detected_refresh);
                            let ifs = Arc::clone(&ifs_refresh);
                            let sys_proxy = Arc::clone(&sys_proxy_refresh);
                            let mut cache = shared_name_cache
                                .take()
                                .unwrap_or_else(|| HashMap::with_capacity(64));
                            let res = tokio::task::spawn_blocking(move || {
                                refresh_runtime_tables(&tracker, &detected, &ifs, &sys_proxy, &mut cache);
                                cache
                            })
                            .await;
                            if let Ok(returned_cache) = res {
                                shared_name_cache = Some(returned_cache);
                            }
                        }
                    }
                }
            });

            let worker_ctx = PacketWorkerContext {
                lib: Arc::clone(&lib),
                handle: SendHandle(raw_handle),
                stop_flag: Arc::clone(&stop_flag),
                nat_table,
                relay_fail_cache,
                redirect_port,
                skip_443_native: cfg.skip_443_native,
                scope: cfg.scope,
                target_processes_lower,
                excluded_processes_lower,
                excluded_pids: excluded_pid_tracker.shared_set(),
                detected_proxy_pids,
                physical_ifs: Arc::clone(&physical_ifs),
                self_test_src_port: Arc::clone(&self_test_src_port),
                self_test_intercepted: Arc::clone(&self_test_intercepted),
                send_errors: Arc::clone(&send_errors),
            };

            let worker_thread = std::thread::Builder::new()
                .name("catcloud-windivert".to_string())
                .spawn(move || run_packet_worker(worker_ctx))
                .map_err(|e| {
                    let _ = shutdown_tx.send(true);
                    accept_task.abort();
                    refresh_task.abort();
                    unsafe {
                        let _ = (lib.shutdown)(raw_handle, WINDIVERT_SHUTDOWN_BOTH);
                        let _ = (lib.close)(raw_handle);
                    }
                    WinDivertError::new(format!("启动 WinDivert 抓包线程失败: {e}"))
                })?;

            tracing::info!(
                "WinDivert loopback transparent redirector started on 127.0.0.1:{redirect_port} -> standalone SOCKS5 127.0.0.1:{socks_port}"
            );

            Ok(Self {
                lib,
                handle: SendHandle(raw_handle),
                stop_flag,
                shutdown_tx,
                excluded_pid_tracker,
                system_proxy_port_override,
                physical_ifs,
                self_test_src_port,
                self_test_intercepted,
                self_test_accepted,
                send_errors,
                worker_thread: Some(worker_thread),
                accept_task: Some(accept_task),
                refresh_task: Some(refresh_task),
                redirect_port,
                stopped: false,
                service_torn_down: false,
            })
        }

        /// Execute an active end-to-end dataplane self-test with a hard total budget,
        /// per-URL budget (`<= 2.2s`), DNS budget (`<= 800ms`), and immediate cooperative
        /// cancellation via `cancel_rx`.
        pub async fn run_self_test_cancellable(
            &self,
            probe_urls: &[&str],
            total_budget: Duration,
            cancel_rx: Option<watch::Receiver<bool>>,
        ) -> WinDivertSelfTestOutcome {
            let per_url_cap = total_budget.min(Duration::from_millis(2200));
            let dns_cap = total_budget.min(Duration::from_millis(800));
            self.run_self_test_inner(probe_urls, total_budget, per_url_cap, dns_cap, cancel_rx)
                .await
        }

        /// Backward-compatible wrapper executing the built-in end-to-end dataplane self-test
        /// with per-URL `timeout`.
        pub async fn run_self_test(
            &self,
            probe_urls: &[&str],
            timeout: Duration,
        ) -> WinDivertSelfTestOutcome {
            let count = probe_urls.len().clamp(1, 4) as u32;
            let total_budget = timeout.saturating_mul(count);
            let dns_cap = timeout.min(Duration::from_millis(1200));
            self.run_self_test_inner(probe_urls, total_budget, timeout, dns_cap, None)
                .await
        }

        async fn run_self_test_inner(
            &self,
            probe_urls: &[&str],
            total_budget: Duration,
            per_url_cap: Duration,
            dns_cap: Duration,
            mut cancel_rx: Option<watch::Receiver<bool>>,
        ) -> WinDivertSelfTestOutcome {
            let overall_deadline = Instant::now() + total_budget;
            if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                return WinDivertSelfTestOutcome::NoPacketIntercepted {
                    detail: "底层透明探测已取消".to_string(),
                };
            }

            let nic_budget = overall_deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(1200));
            let nic_fut = tokio::time::timeout(
                nic_budget,
                tokio::task::spawn_blocking(detect_primary_physical_interface),
            );
            let nic_res = if let Some(ref mut rx) = cancel_rx {
                tokio::select! {
                    _ = wait_cancelled(rx) => {
                        return WinDivertSelfTestOutcome::NoPacketIntercepted {
                            detail: "底层透明探测已取消".to_string(),
                        };
                    }
                    r = nic_fut => r,
                }
            } else {
                nic_fut.await
            };

            let physical = match nic_res.ok().and_then(|r| r.ok()).flatten() {
                Some(nic) => nic,
                None => {
                    return WinDivertSelfTestOutcome::NoPacketIntercepted {
                        detail: "未检测到已连接的物理以太网或 Wi-Fi 出口网卡（请检查网络连接）"
                            .to_string(),
                    };
                }
            };

            {
                let mut guard = self
                    .physical_ifs
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                guard.insert(physical.if_idx);
            }

            let remaining_after_nic = overall_deadline.saturating_duration_since(Instant::now());
            let physical_ref = &physical;
            evaluate_self_test_urls_budgeted(
                probe_urls,
                remaining_after_nic,
                per_url_cap,
                cancel_rx,
                move |host, port, path, url_budget, mut url_cancel| async move {
                    let url_deadline = Instant::now() + url_budget;
                    let dns_budget = url_budget.min(dns_cap);
                    let Some(target_ip) = resolve_public_ipv4_for_self_test_budgeted(
                        &host,
                        port,
                        physical_ref.local_ipv4,
                        physical_ref.if_idx,
                        dns_budget,
                        url_cancel.clone(),
                    )
                    .await
                    else {
                        if url_cancel.as_ref().is_some_and(|rx| *rx.borrow()) {
                            return ProbeAttemptStep::Cancelled;
                        }
                        return ProbeAttemptStep::RecordFailure(
                            WinDivertSelfTestOutcome::TunnelUnreachable {
                                detail: format!("无法解析国内探测域名 {host} 的真实公网 IPv4"),
                            },
                        );
                    };

                    if url_cancel.as_ref().is_some_and(|rx| *rx.borrow()) {
                        return ProbeAttemptStep::Cancelled;
                    }

                    let before_intercepted = self.self_test_intercepted.load(Ordering::SeqCst);
                    let before_accepted = self.self_test_accepted.load(Ordering::SeqCst);
                    let before_send_err = self.send_errors.load(Ordering::SeqCst);

                    let sock = match TcpSocket::new_v4() {
                        Ok(s) => s,
                        Err(e) => {
                            return ProbeAttemptStep::RecordFailure(
                                WinDivertSelfTestOutcome::NoPacketIntercepted {
                                    detail: format!("创建探测套接字失败: {e}"),
                                },
                            );
                        }
                    };
                    if let Err(e) =
                        sock.bind(SocketAddr::V4(SocketAddrV4::new(physical_ref.local_ipv4, 0)))
                    {
                        return ProbeAttemptStep::RecordFailure(
                            WinDivertSelfTestOutcome::NoPacketIntercepted {
                                detail: format!(
                                    "绑定物理网卡本机地址 {} 失败: {e}",
                                    physical_ref.local_ipv4
                                ),
                            },
                        );
                    }
                    if let Err(e) = set_ipv4_unicast_interface(
                        sock.as_raw_socket() as usize,
                        physical_ref.if_idx,
                    ) {
                        return ProbeAttemptStep::RecordFailure(
                            WinDivertSelfTestOutcome::NoPacketIntercepted {
                                detail: format!(
                                    "绑定物理网卡出站接口 IP_UNICAST_IF (if_idx={}) 失败: {e}",
                                    physical_ref.if_idx
                                ),
                            },
                        );
                    }
                    let local_port = match sock.local_addr() {
                        Ok(SocketAddr::V4(v4)) => v4.port(),
                        _ => return ProbeAttemptStep::SkipUrl,
                    };

                    self.self_test_src_port.store(local_port, Ordering::SeqCst);
                    let _port_guard = SelfTestPortGuard {
                        slot: Arc::clone(&self.self_test_src_port),
                    };

                    let io_budget = url_deadline
                        .saturating_duration_since(Instant::now())
                        .max(Duration::from_millis(100));
                    let started = Instant::now();
                    let io_fut = tokio::time::timeout(io_budget, async {
                        let mut stream = sock
                            .connect(SocketAddr::V4(SocketAddrV4::new(target_ip, port)))
                            .await?;
                        let _ = stream.set_nodelay(true);
                        let req = format!(
                            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: CatCloud-SelfTest/1.0\r\nConnection: close\r\n\r\n"
                        );
                        stream.write_all(req.as_bytes()).await?;
                        read_http_status_code_from_stream(&mut stream).await
                    });

                    let probe_io = if let Some(ref mut rx) = url_cancel {
                        tokio::select! {
                            _ = wait_cancelled(rx) => return ProbeAttemptStep::Cancelled,
                            res = io_fut => res,
                        }
                    } else {
                        io_fut.await
                    };

                    // Brief bounded flush window for atomic counters (cancellable).
                    let flush_dur = url_deadline
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(40));
                    if !flush_dur.is_zero() {
                        if let Some(ref mut rx) = url_cancel {
                            tokio::select! {
                                _ = wait_cancelled(rx) => return ProbeAttemptStep::Cancelled,
                                _ = tokio::time::sleep(flush_dur) => {}
                            }
                        } else {
                            tokio::time::sleep(flush_dur).await;
                        }
                    }

                    let intercepted_delta = self
                        .self_test_intercepted
                        .load(Ordering::SeqCst)
                        .saturating_sub(before_intercepted);
                    let accepted_delta = self
                        .self_test_accepted
                        .load(Ordering::SeqCst)
                        .saturating_sub(before_accepted);
                    let send_err_delta = self
                        .send_errors
                        .load(Ordering::SeqCst)
                        .saturating_sub(before_send_err);
                    let latency_ms = started.elapsed().as_millis().max(1) as u64;

                    ProbeAttemptStep::Attempt(SingleProbeAttempt {
                        host,
                        target_desc: format!("{target_ip}:{port}"),
                        nic_name: physical_ref.friendly_name.clone(),
                        probe_io,
                        intercepted_delta,
                        accepted_delta,
                        send_err_delta,
                        latency_ms,
                    })
                },
            )
            .await
        }

        /// Dynamically update or clear the external main Mihomo core PID excluded from
        /// transparent WinDivert interception while always preserving self and tunnel PIDs.
        pub fn sync_main_core_pid(&self, main_core_pid: Option<u32>) {
            self.excluded_pid_tracker.sync_main_core_pid(main_core_pid);
        }

        /// Dynamically update or clear the active user-session system proxy port override
        /// (`None` or `Some(0)` falls back to reading `HKCU\...\Internet Settings`).
        pub fn sync_system_proxy_port(&self, port: Option<u16>) {
            self.system_proxy_port_override
                .store(port.unwrap_or(0), Ordering::Release);
        }

        pub fn redirect_port(&self) -> u16 {
            self.redirect_port
        }

        /// Deterministically stop packet interception, close the kernel handle, abort background
        /// tasks, and cleanly stop the `WinDivert` kernel driver service (`teardown_service = true`).
        pub fn stop_sync(&mut self) {
            self.stop_sync_with_teardown(true);
        }

        /// Deterministically stop packet interception, close the kernel handle, abort background tasks,
        /// and when `teardown_service == true` issue a bounded `ControlService(STOP)` (<= 700ms) on
        /// the `WinDivert` kernel service without calling `DeleteService`.
        pub fn stop_sync_with_teardown(&mut self, teardown_service: bool) {
            self.stopped = true;
            self.stop_flag.store(true, Ordering::SeqCst);
            let _ = self.shutdown_tx.send(true);

            if let Some(task) = self.refresh_task.take() {
                task.abort();
            }

            if !self.handle.0.is_null() && self.handle.0 != INVALID_HANDLE_VALUE {
                // SAFETY: Valid WinDivert handle owned by `self`.
                unsafe {
                    let _ = (self.lib.shutdown)(self.handle.0, WINDIVERT_SHUTDOWN_BOTH);
                }
            }

            if let Some(worker) = self.worker_thread.take() {
                let _ = worker.join();
            }

            if !self.handle.0.is_null() && self.handle.0 != INVALID_HANDLE_VALUE {
                // SAFETY: Worker thread has exited, so no concurrent `Recv`/`Send` can touch this handle.
                unsafe {
                    let _ = (self.lib.close)(self.handle.0);
                }
                self.handle.0 = std::ptr::null_mut();
            }

            if let Some(task) = self.accept_task.take() {
                task.abort();
            }

            if teardown_service && !self.service_torn_down {
                self.service_torn_down = true;
                let _ = stop_windivert_kernel_service();
            }
        }
    }

    impl Drop for WinDivertEngine {
        fn drop(&mut self) {
            if !self.stopped {
                self.stop_sync_with_teardown(true);
            }
        }
    }

    struct PacketWorkerContext {
        lib: Arc<WinDivertLib>,
        handle: SendHandle,
        stop_flag: Arc<AtomicBool>,
        nat_table: Arc<NatTable>,
        relay_fail_cache: Arc<RelayFailBypassCache>,
        redirect_port: u16,
        skip_443_native: bool,
        scope: GlobalPreAccelScope,
        target_processes_lower: HashSet<String>,
        excluded_processes_lower: HashSet<String>,
        excluded_pids: Arc<RwLock<HashSet<u32>>>,
        detected_proxy_pids: Arc<RwLock<HashMap<u32, &'static str>>>,
        physical_ifs: Arc<RwLock<HashSet<u32>>>,
        self_test_src_port: Arc<AtomicU16>,
        self_test_intercepted: Arc<AtomicU64>,
        send_errors: Arc<AtomicU64>,
    }

    fn run_packet_worker(ctx: PacketWorkerContext) {
        let mut pkt_buf = vec![0u8; 65535];
        let mut tcp_table_buf: Vec<u64> = Vec::with_capacity(2048);
        let self_pid = std::process::id();

        let mut pid_cache: HashMap<u32, (String, Instant)> = HashMap::with_capacity(64);
        let mut bypass_cache: HashMap<(Ipv4Addr, u16, Ipv4Addr, u16), Instant> =
            HashMap::with_capacity(256);
        let mut logged_processes: HashSet<String> = HashSet::with_capacity(16);

        while !ctx.stop_flag.load(Ordering::Relaxed) {
            let mut addr = WinDivertAddress::default();
            let mut recv_len: u32 = 0;

            // SAFETY: `pkt_buf` has capacity 65535 and `addr` is an exact 80-byte `WinDivertAddress`.
            let ok = unsafe {
                (ctx.lib.recv)(
                    ctx.handle.0,
                    pkt_buf.as_mut_ptr().cast(),
                    pkt_buf.len() as u32,
                    &mut recv_len,
                    &mut addr,
                )
            };
            if ok == 0 {
                if ctx.stop_flag.load(Ordering::Relaxed) {
                    break;
                }
                let err = unsafe { GetLastError() };
                if err == 232 || err == 995 || err == 6 {
                    break;
                }
                continue;
            }

            let pkt_len = (recv_len as usize).min(pkt_buf.len());
            if pkt_len < 40 {
                reinject_raw(&ctx.lib, ctx.handle.0, &pkt_buf[..pkt_len], &addr);
                continue;
            }

            let Some(meta) = parse_ipv4_tcp_packet(&pkt_buf[..pkt_len]) else {
                reinject_raw(&ctx.lib, ctx.handle.0, &pkt_buf[..pkt_len], &addr);
                continue;
            };

            if meta.src_port == ctx.redirect_port
                && meta.src_ip == Ipv4Addr::LOCALHOST
                && meta.dst_ip == Ipv4Addr::LOCALHOST
            {
                if let Some(entry) = ctx
                    .nat_table
                    .get_packet_view_and_touch(&(Ipv4Addr::LOCALHOST, meta.dst_port))
                {
                    if rewrite_ipv4_tcp_from_loopback(
                        &mut pkt_buf[..pkt_len],
                        meta.ihl_bytes,
                        entry.orig_dst_ip,
                        entry.orig_dst_port,
                        entry.orig_src_ip,
                    ) {
                        if (meta.tcp_flags & (Ipv4TcpMeta::FLAG_SYN | Ipv4TcpMeta::FLAG_ACK))
                            == (Ipv4TcpMeta::FLAG_SYN | Ipv4TcpMeta::FLAG_ACK)
                        {
                            let _ = clamp_tcp_syn_mss(
                                &mut pkt_buf[..pkt_len],
                                meta.ihl_bytes,
                                STANDARD_ETHERNET_TCP_MSS,
                            );
                        }
                        addr.set_outbound(false);
                        addr.set_loopback(false);
                        addr.set_impostor(false);
                        addr.set_network_if_idx(entry.if_idx);
                        addr.set_network_sub_if_idx(entry.sub_if_idx);
                        calc_and_inject(
                            &ctx.lib,
                            ctx.handle.0,
                            &mut pkt_buf[..pkt_len],
                            &mut addr,
                            &ctx.send_errors,
                        );
                        continue;
                    }
                }
                reinject_raw(&ctx.lib, ctx.handle.0, &pkt_buf[..pkt_len], &addr);
                continue;
            }

            if meta.src_port == ctx.redirect_port {
                reinject_raw(&ctx.lib, ctx.handle.0, &pkt_buf[..pkt_len], &addr);
                continue;
            }

            let now = Instant::now();
            let if_idx = addr.network_if_idx();
            let is_physical_if = {
                let guard = ctx
                    .physical_ifs
                    .read()
                    .unwrap_or_else(|e| e.into_inner());
                guard.contains(&if_idx)
            };
            if !is_physical_if {
                reinject_raw(&ctx.lib, ctx.handle.0, &pkt_buf[..pkt_len], &addr);
                continue;
            }

            let nat_key = (Ipv4Addr::LOCALHOST, meta.src_port);
            let flow_key = (meta.src_ip, meta.src_port, meta.dst_ip, meta.dst_port);

            if !meta.is_syn_only() {
                if !ctx.nat_table.may_contain_port(meta.src_port) {
                    reinject_raw(&ctx.lib, ctx.handle.0, &pkt_buf[..pkt_len], &addr);
                    continue;
                }
                if let Some(existing) = ctx.nat_table.get_packet_view_and_touch(&nat_key) {
                    if existing.orig_src_ip == meta.src_ip
                        && existing.orig_dst_ip == meta.dst_ip
                        && existing.orig_dst_port == meta.dst_port
                    {
                        if rewrite_ipv4_tcp_to_loopback(
                            &mut pkt_buf[..pkt_len],
                            meta.ihl_bytes,
                            ctx.redirect_port,
                        ) {
                            configure_loopback_outbound_addr(&mut addr);
                            calc_and_inject(
                                &ctx.lib,
                                ctx.handle.0,
                                &mut pkt_buf[..pkt_len],
                                &mut addr,
                                &ctx.send_errors,
                            );
                            continue;
                        }
                    }
                }
                reinject_raw(&ctx.lib, ctx.handle.0, &pkt_buf[..pkt_len], &addr);
                continue;
            }

            if let Some(existing) = ctx.nat_table.get_packet_view_and_touch(&nat_key) {
                if is_matching_active_syn_retransmit_view(
                    &existing,
                    meta.src_ip,
                    meta.dst_ip,
                    meta.dst_port,
                ) {
                    if rewrite_ipv4_tcp_to_loopback(
                        &mut pkt_buf[..pkt_len],
                        meta.ihl_bytes,
                        ctx.redirect_port,
                    ) {
                        if existing.is_self_test {
                            ctx.self_test_intercepted.fetch_add(1, Ordering::SeqCst);
                        }
                        let _ = clamp_tcp_syn_mss(
                            &mut pkt_buf[..pkt_len],
                            meta.ihl_bytes,
                            STANDARD_ETHERNET_TCP_MSS,
                        );
                        configure_loopback_outbound_addr(&mut addr);
                        calc_and_inject(
                            &ctx.lib,
                            ctx.handle.0,
                            &mut pkt_buf[..pkt_len],
                            &mut addr,
                            &ctx.send_errors,
                        );
                        continue;
                    }
                    reinject_raw(&ctx.lib, ctx.handle.0, &pkt_buf[..pkt_len], &addr);
                    continue;
                }
            }

            let active_self_test_port = ctx.self_test_src_port.load(Ordering::SeqCst);
            if active_self_test_port != 0 && meta.src_port == active_self_test_port {
                let owner_pid = lookup_tcp_owner_pid(
                    meta.src_ip,
                    meta.src_port,
                    meta.dst_ip,
                    meta.dst_port,
                    &mut tcp_table_buf,
                );
                if owner_pid == Some(self_pid) {
                    ctx.nat_table.insert(
                        nat_key,
                        NatEntry {
                            orig_src_ip: meta.src_ip,
                            orig_dst_ip: meta.dst_ip,
                            orig_dst_port: meta.dst_port,
                            if_idx,
                            sub_if_idx: addr.network_sub_if_idx(),
                            owner_pid: self_pid,
                            process_name: "catcloud-self-test".to_string(),
                            detected_by: SELF_TEST_DETECTED_BY.to_string(),
                            last_seen: now,
                            closing_since: None,
                        },
                    );
                    if rewrite_ipv4_tcp_to_loopback(
                        &mut pkt_buf[..pkt_len],
                        meta.ihl_bytes,
                        ctx.redirect_port,
                    ) {
                        let _ = clamp_tcp_syn_mss(
                            &mut pkt_buf[..pkt_len],
                            meta.ihl_bytes,
                            STANDARD_ETHERNET_TCP_MSS,
                        );
                        ctx.self_test_intercepted.fetch_add(1, Ordering::SeqCst);
                        configure_loopback_outbound_addr(&mut addr);
                        calc_and_inject(
                            &ctx.lib,
                            ctx.handle.0,
                            &mut pkt_buf[..pkt_len],
                            &mut addr,
                            &ctx.send_errors,
                        );
                        continue;
                    }
                    let _ = ctx.nat_table.remove_active_if_matching(
                        &nat_key,
                        meta.src_ip,
                        meta.dst_ip,
                        meta.dst_port,
                    );
                    reinject_raw(&ctx.lib, ctx.handle.0, &pkt_buf[..pkt_len], &addr);
                    continue;
                }
            }

            if should_bypass_domestic_http_80(meta.dst_port, meta.dst_ip)
                || should_fast_bypass_port_443(meta.dst_port, ctx.skip_443_native, meta.dst_ip)
            {
                reinject_raw(&ctx.lib, ctx.handle.0, &pkt_buf[..pkt_len], &addr);
                continue;
            }

            if ctx
                .relay_fail_cache
                .is_bypassed(meta.dst_ip, meta.dst_port, now)
            {
                let _ = ctx.nat_table.remove_active_if_matching(
                    &nat_key,
                    meta.src_ip,
                    meta.dst_ip,
                    meta.dst_port,
                );
                reinject_raw(&ctx.lib, ctx.handle.0, &pkt_buf[..pkt_len], &addr);
                continue;
            }

            if ctx
                .nat_table
                .has_active_conflict(&nat_key, meta.src_ip, meta.dst_ip, meta.dst_port)
            {
                reinject_raw(&ctx.lib, ctx.handle.0, &pkt_buf[..pkt_len], &addr);
                continue;
            }

            if let Some(&cached_at) = bypass_cache.get(&flow_key) {
                if now.saturating_duration_since(cached_at) < BYPASS_CACHE_TTL {
                    let _ = ctx.nat_table.remove_active_if_matching(
                        &nat_key,
                        meta.src_ip,
                        meta.dst_ip,
                        meta.dst_port,
                    );
                    reinject_raw(&ctx.lib, ctx.handle.0, &pkt_buf[..pkt_len], &addr);
                    continue;
                }
                bypass_cache.remove(&flow_key);
            }

            let owner_pid = lookup_tcp_owner_pid(
                meta.src_ip,
                meta.src_port,
                meta.dst_ip,
                meta.dst_port,
                &mut tcp_table_buf,
            );
            let intercept_match: Option<(u32, String, &'static str)> = match owner_pid {
                Some(pid) => {
                    let proc_name = lookup_process_name_cached(pid, &mut pid_cache, now);
                    let detected_by = {
                        let excluded_guard = ctx
                            .excluded_pids
                            .read()
                            .unwrap_or_else(|e| e.into_inner());
                        let detected_guard = ctx
                            .detected_proxy_pids
                            .read()
                            .unwrap_or_else(|e| e.into_inner());
                        classify_intercept_process_with_exclusions(
                            pid,
                            proc_name.as_deref(),
                            ctx.scope,
                            &ctx.target_processes_lower,
                            &ctx.excluded_processes_lower,
                            &excluded_guard,
                            &detected_guard,
                        )
                    };
                    detected_by
                        .filter(|reason| {
                            meta.dst_port != 443
                                || should_intercept_port_443(
                                    reason,
                                    ctx.skip_443_native,
                                    meta.dst_ip,
                                )
                        })
                        .map(|reason| {
                            (
                                pid,
                                proc_name.unwrap_or_else(|| format!("pid:{pid}")),
                                reason,
                            )
                        })
                }
                None => None,
            };

            if let Some((owner_pid, process_name, detected_by)) = intercept_match {
                if logged_processes.len() < 32 && logged_processes.insert(process_name.clone()) {
                    tracing::info!(
                        "WinDivert transparently accelerating process `{process_name}` (pid={owner_pid}, matched_by={detected_by}, if_idx={if_idx})"
                    );
                }
                ctx.nat_table.insert(
                    nat_key,
                    NatEntry {
                        orig_src_ip: meta.src_ip,
                        orig_dst_ip: meta.dst_ip,
                        orig_dst_port: meta.dst_port,
                        if_idx,
                        sub_if_idx: addr.network_sub_if_idx(),
                        owner_pid,
                        process_name,
                        detected_by: detected_by.to_string(),
                        last_seen: now,
                        closing_since: None,
                    },
                );
                if rewrite_ipv4_tcp_to_loopback(
                    &mut pkt_buf[..pkt_len],
                    meta.ihl_bytes,
                    ctx.redirect_port,
                ) {
                    let _ = clamp_tcp_syn_mss(
                        &mut pkt_buf[..pkt_len],
                        meta.ihl_bytes,
                        STANDARD_ETHERNET_TCP_MSS,
                    );
                    configure_loopback_outbound_addr(&mut addr);
                    calc_and_inject(
                        &ctx.lib,
                        ctx.handle.0,
                        &mut pkt_buf[..pkt_len],
                        &mut addr,
                        &ctx.send_errors,
                    );
                    continue;
                }
                let _ = ctx.nat_table.remove_active_if_matching(
                    &nat_key,
                    meta.src_ip,
                    meta.dst_ip,
                    meta.dst_port,
                );
            } else {
                let _ = ctx.nat_table.remove_active_if_matching(
                    &nat_key,
                    meta.src_ip,
                    meta.dst_ip,
                    meta.dst_port,
                );
                insert_bounded_bypass(&mut bypass_cache, flow_key, now);
            }

            reinject_raw(&ctx.lib, ctx.handle.0, &pkt_buf[..pkt_len], &addr);
        }
    }

    fn refresh_runtime_tables(
        excluded_pid_tracker: &ExcludedPidTracker,
        detected_proxy_pids: &RwLock<HashMap<u32, &'static str>>,
        physical_ifs: &RwLock<HashSet<u32>>,
        system_proxy_port_override: &AtomicU16,
        name_cache: &mut HashMap<u32, (String, Instant)>,
    ) {
        let now = Instant::now();

        let parent_edges = query_process_parent_edges();
        if !parent_edges.is_empty() {
            let roots = excluded_pid_tracker.current_root_pids();
            let descendants = collect_descendant_pids_from_roots(&roots, &parent_edges);
            excluded_pid_tracker.sync_descendant_pids(descendants);
        }

        let excluded_snapshot = excluded_pid_tracker.snapshot_active();
        let override_port = system_proxy_port_override.load(Ordering::Acquire);
        let sys_proxy_port = if override_port > 0 {
            Some(override_port)
        } else {
            read_hkcu_local_system_proxy_port()
        };
        let listeners = query_local_tcp_listeners();

        let mut listener_names: HashMap<u32, String> = HashMap::new();
        for &(_, _, pid) in &listeners {
            if pid == 0 || pid == 4 || excluded_snapshot.contains(&pid) {
                continue;
            }
            if listener_names.contains_key(&pid) {
                continue;
            }
            if let Some(name) = lookup_process_name_cached(pid, name_cache, now) {
                listener_names.insert(pid, name);
            }
        }

        let next_detected = classify_local_proxy_listeners(
            &listeners,
            sys_proxy_port,
            &excluded_snapshot,
            &listener_names,
        );
        {
            let mut guard = detected_proxy_pids
                .write()
                .unwrap_or_else(|e| e.into_inner());
            *guard = next_detected;
        }

        let refreshed_ifs = query_physical_interface_indices();
        if !refreshed_ifs.is_empty() {
            let mut guard = physical_ifs.write().unwrap_or_else(|e| e.into_inner());
            *guard = refreshed_ifs;
        }
    }

    fn collect_descendant_pids_from_roots(
        root_pids: &[u32],
        parent_edges: &[(u32, u32)],
    ) -> HashSet<u32> {
        let mut children_by_parent: HashMap<u32, Vec<u32>> = HashMap::new();
        for &(pid, ppid) in parent_edges {
            if pid == 0 || pid == ppid {
                continue;
            }
            children_by_parent.entry(ppid).or_default().push(pid);
        }

        let mut visited: HashSet<u32> = HashSet::new();
        let mut queue: VecDeque<u32> = VecDeque::new();
        for &root in root_pids {
            if root > 0 && visited.insert(root) {
                queue.push_back(root);
            }
        }

        while let Some(current) = queue.pop_front() {
            if let Some(children) = children_by_parent.get(&current) {
                for &child in children {
                    if child > 0 && visited.insert(child) {
                        queue.push_back(child);
                    }
                }
            }
        }

        visited
    }

    fn is_excluded_non_proxy_listener_port(port: u16) -> bool {
        port < 1024 || EXCLUDED_NON_PROXY_LISTENER_PORTS.contains(&port)
    }

    fn is_excluded_non_proxy_listener_process(name: &str) -> bool {
        if is_system_or_self_excluded_process(name) || is_non_proxy_communication_process(name) {
            return true;
        }
        let lower = normalize_process_basename(name);
        EXCLUDED_NON_PROXY_LISTENER_PROCESSES
            .iter()
            .any(|p| *p == lower)
    }

    fn is_common_proxy_listener_port(port: u16) -> bool {
        matches!(
            port,
            1080 | 1081 | 2080 | 2081 | 7890..=7899 | 10808 | 10809 | 17890..=17899 | 20170..=20172
        )
    }

    fn has_generic_proxy_process_stem(name: &str) -> bool {
        if is_open_source_proxy_core_name(name) {
            return true;
        }
        let lower = normalize_process_basename(name);
        if lower.is_empty() || is_excluded_non_proxy_listener_process(&lower) {
            return false;
        }
        const GENERIC_PROXY_STEMS: &[&str] = &[
            "proxy", "socks", "privoxy", "gost", "brook", "juicity", "mieru", "tun", "core",
            "serv",
        ];
        GENERIC_PROXY_STEMS.iter().any(|stem| lower.contains(stem))
    }

    #[inline]
    fn should_bypass_domestic_http_80(dst_port: u16, dst_ip: Ipv4Addr) -> bool {
        dst_port == 80 && is_domestic_ipv4(dst_ip)
    }

    #[inline]
    fn should_fast_bypass_port_443(dst_port: u16, skip_443_native: bool, dst_ip: Ipv4Addr) -> bool {
        dst_port == 443 && (skip_443_native || is_domestic_ipv4(dst_ip))
    }

    fn classify_local_proxy_listeners(
        listeners: &[(Ipv4Addr, u16, u32)],
        system_proxy_port: Option<u16>,
        excluded_pids: &HashSet<u32>,
        pid_names: &HashMap<u32, String>,
    ) -> HashMap<u32, &'static str> {
        let mut detected: HashMap<u32, &'static str> = HashMap::new();

        for &(local_ip, port, pid) in listeners {
            if pid == 0 || pid == 4 || excluded_pids.contains(&pid) {
                continue;
            }
            if !local_ip.is_loopback() && !local_ip.is_unspecified() {
                continue;
            }
            if port < 1024 {
                continue;
            }
            let name_opt = pid_names.get(&pid).map(String::as_str);
            if let Some(name) = name_opt {
                if is_system_or_self_excluded_process(name) {
                    continue;
                }
            }

            if system_proxy_port == Some(port) {
                detected.insert(pid, "system_proxy_host");
                continue;
            }

            if is_excluded_non_proxy_listener_port(port) {
                continue;
            }
            if let Some(name) = name_opt {
                if is_excluded_non_proxy_listener_process(name) {
                    continue;
                }
            }

            let matches_proxy_signal = is_common_proxy_listener_port(port)
                || name_opt.is_some_and(has_generic_proxy_process_stem);
            if !matches_proxy_signal {
                continue;
            }

            detected.entry(pid).or_insert("local_proxy_listener");
        }

        detected
    }

    fn query_process_parent_edges() -> Vec<(u32, u32)> {
        let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            return Vec::new();
        }
        let snapshot = ScopedHandle(raw);

        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        let mut edges: Vec<(u32, u32)> = Vec::with_capacity(256);
        if unsafe { Process32FirstW(snapshot.0, &mut entry) } == 0 {
            return edges;
        }
        loop {
            if entry.th32ProcessID > 0 {
                edges.push((entry.th32ProcessID, entry.th32ParentProcessID));
            }
            if unsafe { Process32NextW(snapshot.0, &mut entry) } == 0 {
                break;
            }
        }
        edges
    }

    fn query_local_tcp_listeners() -> Vec<(Ipv4Addr, u16, u32)> {
        let mut size: u32 = 16 * 1024;
        let mut aligned_buf: Vec<u64> = Vec::new();
        let mut ok = false;

        for _ in 0..4 {
            let alloc_bytes = (size as usize).max(4096);
            aligned_buf.resize(alloc_bytes.div_ceil(8), 0u64);
            let mut buf_size =
                u32::try_from(aligned_buf.len().saturating_mul(8)).unwrap_or(u32::MAX);

            let status = unsafe {
                GetExtendedTcpTable(
                    aligned_buf.as_mut_ptr().cast(),
                    &mut buf_size,
                    0,
                    u32::from(AF_INET),
                    TCP_TABLE_OWNER_PID_LISTENER,
                    0,
                )
            };
            if status == NO_ERROR {
                size = buf_size;
                ok = true;
                break;
            }
            if status == ERROR_INSUFFICIENT_BUFFER {
                size = buf_size.saturating_add(4096);
                continue;
            }
            return Vec::new();
        }

        if !ok {
            return Vec::new();
        }

        let total_bytes = aligned_buf.len().saturating_mul(8).min(size as usize);
        let base_ptr = aligned_buf.as_ptr().cast::<u8>();
        if total_bytes < std::mem::size_of::<u32>() {
            return Vec::new();
        }

        let num_entries =
            unsafe { (*(base_ptr.cast::<MIB_TCPTABLE_OWNER_PID>())).dwNumEntries } as usize;
        let table_offset = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
        let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();

        let mut listeners = Vec::with_capacity(num_entries.min(256));
        for idx in 0..num_entries {
            let Some(end_offset) =
                table_offset.checked_add(idx.saturating_add(1).saturating_mul(row_size))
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
                        .cast::<MIB_TCPROW_OWNER_PID>(),
                )
            };
            let local_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
            if !local_ip.is_loopback() && !local_ip.is_unspecified() {
                continue;
            }
            let local_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
            if local_port >= 1024 && row.dwOwningPid > 0 {
                listeners.push((local_ip, local_port, row.dwOwningPid));
            }
        }

        listeners
    }

    fn configure_loopback_outbound_addr(addr: &mut WinDivertAddress) {
        addr.set_outbound(true);
        addr.set_loopback(true);
        addr.set_impostor(false);
        addr.set_network_if_idx(0);
        addr.set_network_sub_if_idx(0);
    }

    #[inline]
    fn is_matching_active_syn_retransmit_view(
        view: &NatPacketView,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        dst_port: u16,
    ) -> bool {
        !view.is_closing
            && view.orig_src_ip == src_ip
            && view.orig_dst_ip == dst_ip
            && view.orig_dst_port == dst_port
    }

    #[cfg(test)]
    fn is_matching_active_syn_retransmit(
        entry: &NatEntry,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        dst_port: u16,
    ) -> bool {
        entry.closing_since.is_none()
            && entry.orig_src_ip == src_ip
            && entry.orig_dst_ip == dst_ip
            && entry.orig_dst_port == dst_port
    }

    fn calc_and_inject(
        lib: &WinDivertLib,
        handle: HANDLE,
        pkt: &mut [u8],
        addr: &mut WinDivertAddress,
        send_errors: &AtomicU64,
    ) {
        unsafe {
            let csum_ok =
                (lib.calc_checksums)(pkt.as_mut_ptr().cast(), pkt.len() as u32, addr, 0);
            if csum_ok == 0 {
                let err = GetLastError();
                let count = send_errors.fetch_add(1, Ordering::Relaxed) + 1;
                if count <= 5 {
                    tracing::warn!(
                        "WinDivertHelperCalcChecksums failed (count={count}, win32_err={err}, pkt_len={}, if_idx={}); skipping WinDivertSend",
                        pkt.len(),
                        addr.network_if_idx()
                    );
                }
                return;
            }
            let mut sent: u32 = 0;
            let ok = (lib.send)(handle, pkt.as_ptr().cast(), pkt.len() as u32, &mut sent, addr);
            if ok == 0 {
                let err = GetLastError();
                let count = send_errors.fetch_add(1, Ordering::Relaxed) + 1;
                if count <= 5 {
                    tracing::warn!(
                        "WinDivertSend 注入失败 (count={count}, win32_err={err}, if_idx={})",
                        addr.network_if_idx()
                    );
                }
            }
        }
    }

    fn reinject_raw(lib: &WinDivertLib, handle: HANDLE, pkt: &[u8], addr: &WinDivertAddress) {
        unsafe {
            let mut sent: u32 = 0;
            let _ = (lib.send)(handle, pkt.as_ptr().cast(), pkt.len() as u32, &mut sent, addr);
        }
    }

    fn insert_bounded_bypass(
        cache: &mut HashMap<(Ipv4Addr, u16, Ipv4Addr, u16), Instant>,
        key: (Ipv4Addr, u16, Ipv4Addr, u16),
        now: Instant,
    ) {
        if cache.len() >= MAX_BYPASS_CACHE_ENTRIES {
            cache.retain(|_, ts| now.saturating_duration_since(*ts) < BYPASS_CACHE_TTL);
            if cache.len() >= MAX_BYPASS_CACHE_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(key, now);
    }

    fn query_physical_interface_indices() -> HashSet<u32> {
        let mut indices = HashSet::new();
        let mut size: u32 = 0;

        let probe = unsafe { GetIfTable(std::ptr::null_mut(), &mut size, 0) };
        if probe != ERROR_INSUFFICIENT_BUFFER && probe != NO_ERROR {
            return indices;
        }
        if size == 0 {
            return indices;
        }

        let alloc_bytes = (size as usize).saturating_add(std::mem::size_of::<MIB_IFROW>() * 4);
        let mut aligned_buf = vec![0u64; alloc_bytes.div_ceil(8)];
        let mut actual_size =
            u32::try_from(aligned_buf.len().saturating_mul(8)).unwrap_or(u32::MAX);

        let status = unsafe {
            GetIfTable(
                aligned_buf.as_mut_ptr().cast::<MIB_IFTABLE>(),
                &mut actual_size,
                0,
            )
        };
        if status != NO_ERROR {
            return indices;
        }

        let base_ptr = aligned_buf.as_ptr().cast::<u8>();
        let total_bytes = aligned_buf
            .len()
            .saturating_mul(8)
            .min(actual_size as usize);
        if total_bytes < std::mem::size_of::<MIB_IFTABLE>() {
            return indices;
        }

        let num_entries = unsafe { (*(base_ptr.cast::<MIB_IFTABLE>())).dwNumEntries } as usize;
        let table_offset = std::mem::offset_of!(MIB_IFTABLE, table);
        let row_size = std::mem::size_of::<MIB_IFROW>();

        for idx in 0..num_entries {
            let Some(end_offset) =
                table_offset.checked_add(idx.saturating_add(1).saturating_mul(row_size))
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
                        .cast::<MIB_IFROW>(),
                )
            };
            let descr_len = (row.dwDescrLen as usize).min(row.bDescr.len());
            let raw_slice = &row.bDescr[..descr_len];
            let nul_pos = raw_slice
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(raw_slice.len());
            let descr = String::from_utf8_lossy(&raw_slice[..nul_pos]);

            if is_physical_nic_descriptor(row.dwType, row.dwOperStatus, &descr) {
                indices.insert(row.dwIndex);
            }
        }

        indices
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum TcpOwnerRowMatch {
        Exact(u32),
        SynSentSameRemote(u32),
        None,
    }

    fn classify_tcp_owner_row(
        row: &MIB_TCPROW_OWNER_PID,
        target_local_ip: u32,
        src_port: u16,
        target_remote_ip: u32,
        dst_port: u16,
    ) -> TcpOwnerRowMatch {
        let local_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
        if local_port != src_port {
            return TcpOwnerRowMatch::None;
        }
        let local_ip_ok = row.dwLocalAddr == target_local_ip || row.dwLocalAddr == 0;
        if !local_ip_ok {
            return TcpOwnerRowMatch::None;
        }
        let remote_port = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
        if row.dwRemoteAddr == target_remote_ip && remote_port == dst_port {
            return TcpOwnerRowMatch::Exact(row.dwOwningPid);
        }
        if row.dwRemoteAddr == target_remote_ip && row.dwState == MIB_TCP_STATE_SYN_SENT {
            return TcpOwnerRowMatch::SynSentSameRemote(row.dwOwningPid);
        }
        TcpOwnerRowMatch::None
    }

    fn lookup_tcp_owner_pid(
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        aligned_buf: &mut Vec<u64>,
    ) -> Option<u32> {
        let mut size: u32 = u32::try_from(aligned_buf.len().saturating_mul(8))
            .unwrap_or(u32::MAX)
            .max(16 * 1024);
        let mut ok = false;

        for _ in 0..4 {
            let alloc_bytes = (size as usize).max(4096);
            let needed_words = alloc_bytes.div_ceil(8);
            if aligned_buf.len() < needed_words {
                aligned_buf.resize(needed_words, 0u64);
            }
            let mut buf_size =
                u32::try_from(aligned_buf.len().saturating_mul(8)).unwrap_or(u32::MAX);

            let status = unsafe {
                GetExtendedTcpTable(
                    aligned_buf.as_mut_ptr().cast(),
                    &mut buf_size,
                    0,
                    u32::from(AF_INET),
                    TCP_TABLE_OWNER_PID_CONNECTIONS,
                    0,
                )
            };
            if status == NO_ERROR {
                size = buf_size;
                ok = true;
                break;
            }
            if status == ERROR_INSUFFICIENT_BUFFER {
                size = buf_size.saturating_add(4096);
                continue;
            }
            return None;
        }

        if !ok {
            return None;
        }

        let total_bytes = aligned_buf.len().saturating_mul(8).min(size as usize);
        let base_ptr = aligned_buf.as_ptr().cast::<u8>();
        if total_bytes < std::mem::size_of::<u32>() {
            return None;
        }

        let num_entries =
            unsafe { (*(base_ptr.cast::<MIB_TCPTABLE_OWNER_PID>())).dwNumEntries } as usize;
        let table_offset = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
        let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();

        let target_local_ip = u32::from_ne_bytes(src_ip.octets());
        let target_remote_ip = u32::from_ne_bytes(dst_ip.octets());

        let mut syn_sent_pid: Option<u32> = None;

        for idx in 0..num_entries {
            let Some(end_offset) =
                table_offset.checked_add(idx.saturating_add(1).saturating_mul(row_size))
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
                        .cast::<MIB_TCPROW_OWNER_PID>(),
                )
            };

            match classify_tcp_owner_row(
                &row,
                target_local_ip,
                src_port,
                target_remote_ip,
                dst_port,
            ) {
                TcpOwnerRowMatch::Exact(pid) => return Some(pid),
                TcpOwnerRowMatch::SynSentSameRemote(pid) => {
                    if syn_sent_pid.is_none() {
                        syn_sent_pid = Some(pid);
                    }
                }
                TcpOwnerRowMatch::None => {}
            }
        }

        syn_sent_pid
    }

    fn lookup_process_name_cached(
        pid: u32,
        cache: &mut HashMap<u32, (String, Instant)>,
        now: Instant,
    ) -> Option<String> {
        if let Some((name, ts)) = cache.get(&pid) {
            if now.saturating_duration_since(*ts) < PID_CACHE_TTL {
                return Some(name.clone());
            }
        }

        let resolved = query_process_filename(pid)?;
        if cache.len() >= MAX_PID_CACHE_ENTRIES {
            cache.retain(|_, (_, ts)| now.saturating_duration_since(*ts) < PID_CACHE_TTL);
            if cache.len() >= MAX_PID_CACHE_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(pid, (resolved.clone(), now));
        Some(resolved)
    }

    fn query_process_filename(pid: u32) -> Option<String> {
        if pid == 0 {
            return Some("Idle".to_string());
        }
        if pid == 4 {
            return Some("System".to_string());
        }

        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return None;
        }

        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = unsafe {
            QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
        };
        unsafe {
            let _ = CloseHandle(handle);
        }

        if ok == 0 || len == 0 {
            return None;
        }

        let full_path = String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]);
        let basename = full_path
            .rsplit(|c| c == '\\' || c == '/')
            .next()
            .unwrap_or(&full_path)
            .trim();
        if basename.is_empty() {
            None
        } else {
            Some(basename.to_string())
        }
    }

    unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        const MAX_WIDE_LEN: usize = 2048;
        let mut len = 0usize;
        while len < MAX_WIDE_LEN {
            if unsafe { *ptr.add(len) } == 0 {
                break;
            }
            len += 1;
        }
        if len == 0 {
            return String::new();
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        String::from_utf16_lossy(slice).trim().to_string()
    }

    fn is_usable_local_nic_ipv4(ip: Ipv4Addr) -> bool {
        let oct = ip.octets();
        if ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_link_local()
            || ip.is_multicast()
            || ip.is_broadcast()
        {
            return false;
        }
        if oct[0] == 198 && (oct[1] == 18 || oct[1] == 19) {
            return false;
        }
        true
    }

    fn is_routable_public_ipv4(ip: Ipv4Addr) -> bool {
        let oct = ip.octets();
        if ip.is_private()
            || ip.is_loopback()
            || ip.is_link_local()
            || ip.is_unspecified()
            || ip.is_broadcast()
            || ip.is_multicast()
            || ip.is_documentation()
        {
            return false;
        }
        if oct[0] == 100 && (oct[1] & 0xC0) == 64 {
            return false;
        }
        if oct[0] == 198 && (oct[1] == 18 || oct[1] == 19) {
            return false;
        }
        true
    }

    fn query_default_ipv4_route_metrics() -> HashMap<u32, u32> {
        let mut metrics: HashMap<u32, u32> = HashMap::new();
        let mut size: u32 = 16 * 1024;
        let mut aligned_buf: Vec<u64> = Vec::new();
        let mut ok = false;

        for _ in 0..4 {
            let alloc_bytes = (size as usize).max(4096);
            aligned_buf.resize(alloc_bytes.div_ceil(8), 0u64);
            let mut buf_size =
                u32::try_from(aligned_buf.len().saturating_mul(8)).unwrap_or(u32::MAX);

            let status = unsafe {
                GetIpForwardTable(
                    aligned_buf.as_mut_ptr().cast::<MIB_IPFORWARDTABLE>(),
                    &mut buf_size,
                    0,
                )
            };
            if status == NO_ERROR {
                size = buf_size;
                ok = true;
                break;
            }
            if status == ERROR_INSUFFICIENT_BUFFER {
                size = buf_size.saturating_add(4096);
                continue;
            }
            return metrics;
        }

        if !ok {
            return metrics;
        }

        let total_bytes = aligned_buf.len().saturating_mul(8).min(size as usize);
        let base_ptr = aligned_buf.as_ptr().cast::<u8>();
        if total_bytes < std::mem::size_of::<u32>() {
            return metrics;
        }

        let num_entries =
            unsafe { (*(base_ptr.cast::<MIB_IPFORWARDTABLE>())).dwNumEntries } as usize;
        let table_offset = std::mem::offset_of!(MIB_IPFORWARDTABLE, table);
        let row_size = std::mem::size_of::<MIB_IPFORWARDROW>();

        for idx in 0..num_entries {
            let Some(end_offset) =
                table_offset.checked_add(idx.saturating_add(1).saturating_mul(row_size))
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
            if row.dwForwardDest == 0 && row.dwForwardMask == 0 && row.dwForwardNextHop != 0 {
                metrics
                    .entry(row.dwForwardIfIndex)
                    .and_modify(|m| {
                        if row.dwForwardMetric1 < *m {
                            *m = row.dwForwardMetric1;
                        }
                    })
                    .or_insert(row.dwForwardMetric1);
            }
        }

        metrics
    }

    /// Detect the primary active physical Ethernet or Wi-Fi exit adapter on Windows using
    /// `GetAdaptersAddresses(AF_INET)` crossed with IPv4 default route metrics.
    pub fn detect_primary_physical_interface() -> Option<PhysicalInterfaceInfo> {
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        let mut size: u32 = 32 * 1024;
        let mut aligned_buf: Vec<u64> = Vec::new();
        let mut ok = false;

        for _ in 0..4 {
            let alloc_bytes = (size as usize).max(16 * 1024);
            aligned_buf.resize(alloc_bytes.div_ceil(8), 0u64);
            let mut buf_size =
                u32::try_from(aligned_buf.len().saturating_mul(8)).unwrap_or(u32::MAX);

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

        let route_metrics = query_default_ipv4_route_metrics();
        let mut candidates: Vec<(u8, u32, u32, PhysicalInterfaceInfo)> = Vec::new();

        let mut cur = aligned_buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let mut steps = 0usize;
        while !cur.is_null() && steps < 256 {
            steps += 1;
            let adapter = unsafe { &*cur };
            cur = adapter.Next;

            if adapter.OperStatus != IfOperStatusUp {
                continue;
            }

            let if_idx = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
            if if_idx == 0 {
                continue;
            }

            let friendly_name = unsafe { wide_ptr_to_string(adapter.FriendlyName) };
            let description = unsafe { wide_ptr_to_string(adapter.Description) };
            if friendly_name.is_empty() {
                continue;
            }

            let combined_label = format!("{description} {friendly_name}");
            if !is_physical_nic_descriptor(adapter.IfType, 5, &combined_label) {
                continue;
            }

            let mut local_ipv4: Option<Ipv4Addr> = None;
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
                    let sin =
                        unsafe { std::ptr::read_unaligned(sa.lpSockaddr.cast::<SOCKADDR_IN>()) };
                    if sin.sin_family == AF_INET {
                        let ip =
                            Ipv4Addr::from(unsafe { sin.sin_addr.S_un.S_addr }.to_ne_bytes());
                        if is_usable_local_nic_ipv4(ip) {
                            local_ipv4 = Some(ip);
                            break;
                        }
                    }
                }
            }

            let Some(local_ipv4) = local_ipv4 else {
                continue;
            };

            let (tier, primary_metric) = match route_metrics.get(&if_idx).copied() {
                Some(m) => (0u8, m),
                None => (1u8, adapter.Ipv4Metric),
            };

            candidates.push((
                tier,
                primary_metric,
                adapter.Ipv4Metric,
                PhysicalInterfaceInfo {
                    if_idx,
                    friendly_name,
                    local_ipv4,
                },
            ));
        }

        candidates.sort_by_key(|(tier, m1, m2, iface)| (*tier, *m1, *m2, iface.if_idx));
        candidates.into_iter().next().map(|(_, _, _, iface)| iface)
    }

    fn build_dns_a_query(host: &str, txid: u16) -> Option<Vec<u8>> {
        let trimmed = host.trim().trim_end_matches('.');
        if trimmed.is_empty() || trimmed.len() > 253 {
            return None;
        }

        let mut pkt = Vec::with_capacity(64);
        pkt.extend_from_slice(&txid.to_be_bytes());
        pkt.extend_from_slice(&0x0100u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());

        for label in trimmed.split('.') {
            let bytes = label.as_bytes();
            if bytes.is_empty() || bytes.len() > 63 {
                return None;
            }
            pkt.push(bytes.len() as u8);
            pkt.extend_from_slice(bytes);
        }
        pkt.push(0);
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        Some(pkt)
    }

    fn skip_dns_name(pkt: &[u8], mut offset: usize) -> Option<usize> {
        let mut jumps = 0usize;
        while offset < pkt.len() && jumps < 64 {
            let len = pkt[offset];
            if len == 0 {
                return Some(offset + 1);
            }
            if (len & 0xC0) == 0xC0 {
                if offset + 1 >= pkt.len() {
                    return None;
                }
                return Some(offset + 2);
            }
            if (len & 0xC0) != 0 {
                return None;
            }
            let next = offset.checked_add(1)?.checked_add(len as usize)?;
            if next > pkt.len() {
                return None;
            }
            offset = next;
            jumps += 1;
        }
        None
    }

    fn parse_dns_a_response(pkt: &[u8], expected_txid: u16) -> Option<Ipv4Addr> {
        if pkt.len() < 12 {
            return None;
        }
        let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
        if txid != expected_txid {
            return None;
        }
        let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
        if (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
            return None;
        }
        let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
        let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;

        let mut offset = 12usize;
        for _ in 0..qdcount {
            offset = skip_dns_name(pkt, offset)?;
            offset = offset.checked_add(4)?;
            if offset > pkt.len() {
                return None;
            }
        }

        for _ in 0..ancount {
            offset = skip_dns_name(pkt, offset)?;
            if offset.checked_add(10)? > pkt.len() {
                return None;
            }
            let rtype = u16::from_be_bytes([pkt[offset], pkt[offset + 1]]);
            let rclass = u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]);
            let rdlength = u16::from_be_bytes([pkt[offset + 8], pkt[offset + 9]]) as usize;
            let rdata_start = offset + 10;
            let rdata_end = rdata_start.checked_add(rdlength)?;
            if rdata_end > pkt.len() {
                return None;
            }
            if rtype == 1 && rclass == 1 && rdlength == 4 {
                let ip = Ipv4Addr::new(
                    pkt[rdata_start],
                    pkt[rdata_start + 1],
                    pkt[rdata_start + 2],
                    pkt[rdata_start + 3],
                );
                if is_routable_public_ipv4(ip) {
                    return Some(ip);
                }
            }
            offset = rdata_end;
        }

        None
    }

    fn set_ipv4_unicast_interface(raw_sock: usize, if_idx: u32) -> std::io::Result<()> {
        let idx_be: u32 = if_idx.to_be();
        let rc = unsafe {
            setsockopt(
                raw_sock as SOCKET,
                IPPROTO_IP,
                IP_UNICAST_IF,
                (&idx_be as *const u32).cast::<u8>(),
                std::mem::size_of::<u32>() as i32,
            )
        };
        if rc != 0 {
            let wsa_err = unsafe { WSAGetLastError() };
            return Err(std::io::Error::from_raw_os_error(wsa_err));
        }
        Ok(())
    }

    async fn resolve_public_ipv4_for_self_test_budgeted(
        host: &str,
        port: u16,
        local_ipv4: Ipv4Addr,
        if_idx: u32,
        dns_budget: Duration,
        mut cancel_rx: Option<watch::Receiver<bool>>,
    ) -> Option<Ipv4Addr> {
        if let Ok(ip) = host.trim().parse::<Ipv4Addr>() {
            return is_routable_public_ipv4(ip).then_some(ip);
        }

        let deadline = Instant::now() + dns_budget;
        let sys_budget = dns_budget.min(Duration::from_millis(400));

        let lookup_fut = tokio::time::timeout(sys_budget, tokio::net::lookup_host((host, port)));
        let sys_res = if let Some(ref mut rx) = cancel_rx {
            tokio::select! {
                _ = wait_cancelled(rx) => return None,
                r = lookup_fut => r,
            }
        } else {
            lookup_fut.await
        };

        if let Ok(Ok(addrs)) = sys_res {
            for addr in addrs {
                if let IpAddr::V4(v4) = addr.ip() {
                    if is_routable_public_ipv4(v4) {
                        return Some(v4);
                    }
                }
            }
        }

        const DOMESTIC_DNS_SERVERS: &[(Ipv4Addr, u16)] = &[
            (Ipv4Addr::new(223, 5, 5, 5), 53),
            (Ipv4Addr::new(119, 29, 29, 29), 53),
        ];

        for (idx, &(dns_ip, dns_port)) in DOMESTIC_DNS_SERVERS.iter().enumerate() {
            if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                return None;
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem < Duration::from_millis(60) {
                break;
            }
            let step_budget = rem.min(Duration::from_millis(350));

            let txid = 0x4343u16.wrapping_add(idx as u16);
            let Some(query) = build_dns_a_query(host, txid) else {
                return None;
            };
            let Ok(udp) = UdpSocket::bind(SocketAddrV4::new(local_ipv4, 0)).await else {
                continue;
            };
            if let Err(e) = set_ipv4_unicast_interface(udp.as_raw_socket() as usize, if_idx) {
                tracing::warn!(
                    "WinDivert self-test DNS socket failed to bind IP_UNICAST_IF (if_idx={if_idx}): {e}"
                );
                continue;
            }
            let dns_addr = SocketAddr::V4(SocketAddrV4::new(dns_ip, dns_port));
            let send_fut = tokio::time::timeout(step_budget, udp.send_to(&query, dns_addr));
            let sent_ok = if let Some(ref mut rx) = cancel_rx {
                tokio::select! {
                    _ = wait_cancelled(rx) => return None,
                    r = send_fut => matches!(r, Ok(Ok(_))),
                }
            } else {
                matches!(send_fut.await, Ok(Ok(_)))
            };
            if !sent_ok {
                continue;
            }

            let recv_budget = deadline
                .saturating_duration_since(Instant::now())
                .min(step_budget);
            if recv_budget < Duration::from_millis(30) {
                break;
            }
            let mut resp = [0u8; 512];
            let recv_fut = tokio::time::timeout(recv_budget, udp.recv_from(&mut resp));
            let recv_res = if let Some(ref mut rx) = cancel_rx {
                tokio::select! {
                    _ = wait_cancelled(rx) => return None,
                    r = recv_fut => r,
                }
            } else {
                recv_fut.await
            };
            if let Ok(Ok((n, _))) = recv_res {
                if let Some(ip) = parse_dns_a_response(&resp[..n], txid) {
                    return Some(ip);
                }
            }
        }

        None
    }

    async fn read_http_status_code_from_stream<R: AsyncRead + Unpin>(
        stream: &mut R,
    ) -> std::io::Result<Option<u16>> {
        let mut resp = [0u8; 256];
        let mut filled = 0usize;
        while filled < resp.len() {
            let n = stream.read(&mut resp[filled..]).await?;
            if n == 0 {
                break;
            }
            filled += n;
            if resp[..filled].windows(2).any(|w| w == b"\r\n") {
                break;
            }
        }
        Ok(parse_http_status_code(&resp[..filled]))
    }

    fn parse_http_status_code(buf: &[u8]) -> Option<u16> {
        let line_end = buf
            .windows(2)
            .position(|w| w == b"\r\n")
            .or_else(|| buf.iter().position(|&b| b == b'\n'))
            .unwrap_or(buf.len());
        let first_line = std::str::from_utf8(&buf[..line_end]).ok()?.trim();
        if !first_line.starts_with("HTTP/") {
            return None;
        }
        let code_token = first_line.split_whitespace().nth(1)?;
        if code_token.len() != 3 {
            return None;
        }
        let code = code_token.parse::<u16>().ok()?;
        (100..=599).contains(&code).then_some(code)
    }

    #[cfg(test)]
    mod win_tests {
        use super::*;
        use crate::nat_packet::classify_intercept_process;

        #[test]
        fn collect_descendant_pids_recursively_includes_full_tree_and_survives_cycles() {
            let edges = vec![
                (100, 50),
                (200, 100),
                (201, 200),
                (202, 200),
                (300, 100),
                (400, 100),
                (401, 400),
                (500, 100),
                (700, 401),
                (701, 700),
                (700, 701),
                (900, 1),
                (901, 900),
            ];

            let tree = collect_descendant_pids_from_roots(&[100], &edges);
            for expected in [100, 200, 201, 202, 300, 400, 401, 500, 700, 701] {
                assert!(
                    tree.contains(&expected),
                    "missing expected descendant {expected}"
                );
            }
            assert!(!tree.contains(&50));
            assert!(!tree.contains(&900));
            assert!(!tree.contains(&901));
            assert!(!tree.contains(&0));
        }

        #[test]
        fn classify_local_proxy_listeners_labels_system_proxy_host_and_filters_databases_and_excluded()
        {
            let excluded: HashSet<u32> = [100, 300, 400].into_iter().collect();
            let mut names: HashMap<u32, String> = HashMap::new();
            names.insert(300, "mihomo.exe".to_string());
            names.insert(1001, "custom-proxy-core.exe".to_string());
            names.insert(1002, "proxy-engine.exe".to_string());
            names.insert(1003, "mysqld.exe".to_string());
            names.insert(1004, "db-daemon.exe".to_string());
            names.insert(1005, "svchost.exe".to_string());
            names.insert(1006, "catcloud-helper.exe".to_string());
            names.insert(1007, "lan-only-app.exe".to_string());

            let listeners = vec![
                (Ipv4Addr::LOCALHOST, 7897, 300),
                (Ipv4Addr::LOCALHOST, 9091, 1001),
                (Ipv4Addr::LOCALHOST, 7897, 1001),
                (Ipv4Addr::UNSPECIFIED, 10808, 1002),
                (Ipv4Addr::LOCALHOST, 443, 1002),
                (Ipv4Addr::LOCALHOST, 13306, 1003),
                (Ipv4Addr::LOCALHOST, 1433, 1004),
                (Ipv4Addr::LOCALHOST, 3306, 1004),
                (Ipv4Addr::LOCALHOST, 5432, 1004),
                (Ipv4Addr::LOCALHOST, 6379, 1004),
                (Ipv4Addr::LOCALHOST, 14588, 1004),
                (Ipv4Addr::LOCALHOST, 27017, 1004),
                (Ipv4Addr::LOCALHOST, 7890, 1005),
                (Ipv4Addr::LOCALHOST, 7891, 1006),
                (Ipv4Addr::new(192, 0, 2, 10), 7890, 1007),
            ];

            let detected =
                classify_local_proxy_listeners(&listeners, Some(7897), &excluded, &names);
            assert_eq!(detected.get(&1001).copied(), Some("system_proxy_host"));
            assert_eq!(detected.get(&1002).copied(), Some("local_proxy_listener"));
            assert!(!detected.contains_key(&300));
            assert!(!detected.contains_key(&1003));
            assert!(!detected.contains_key(&1004));
            assert!(!detected.contains_key(&1005));
            assert!(!detected.contains_key(&1006));
            assert!(!detected.contains_key(&1007));
            assert_eq!(detected.len(), 2);
        }

        #[test]
        fn end_to_end_listener_classification_feeds_intercept_policy_and_excludes_self_tree() {
            let edges = vec![
                (100, 1),
                (101, 100),
                (102, 100),
                (103, 100),
                (888, 1),
            ];
            let excluded = collect_descendant_pids_from_roots(&[100], &edges);
            let mut names = HashMap::new();
            names.insert(102, "mihomo.exe".to_string());
            names.insert(888, "opaque-proxy-bin.exe".to_string());

            let listeners = vec![
                (Ipv4Addr::LOCALHOST, 27890, 102),
                (Ipv4Addr::LOCALHOST, 7897, 888),
            ];
            let detected =
                classify_local_proxy_listeners(&listeners, Some(7897), &excluded, &names);
            let manual_targets: HashSet<String> = HashSet::new();

            assert_eq!(
                classify_intercept_process(
                    102,
                    Some("mihomo.exe"),
                    GlobalPreAccelScope::AllNon443Tcp,
                    &manual_targets,
                    &excluded,
                    &detected,
                ),
                None
            );
            assert_eq!(
                classify_intercept_process(
                    888,
                    Some("opaque-proxy-bin.exe"),
                    GlobalPreAccelScope::ProxyAppsOnly,
                    &manual_targets,
                    &excluded,
                    &detected,
                ),
                Some("system_proxy_host")
            );
        }

        #[test]
        fn routable_public_ipv4_rejects_fake_ip_and_private_ranges() {
            assert!(!is_routable_public_ipv4(Ipv4Addr::new(198, 18, 0, 12)));
            assert!(!is_routable_public_ipv4(Ipv4Addr::new(198, 19, 255, 254)));
            assert!(!is_routable_public_ipv4(Ipv4Addr::new(192, 168, 1, 10)));
            assert!(!is_routable_public_ipv4(Ipv4Addr::new(10, 0, 0, 1)));
            assert!(!is_routable_public_ipv4(Ipv4Addr::new(100, 64, 0, 1)));
            assert!(!is_routable_public_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
            assert!(!is_routable_public_ipv4(Ipv4Addr::new(169, 254, 1, 5)));
            assert!(is_routable_public_ipv4(Ipv4Addr::new(223, 5, 5, 5)));
            assert!(is_routable_public_ipv4(Ipv4Addr::new(119, 29, 29, 29)));

            assert!(is_usable_local_nic_ipv4(Ipv4Addr::new(192, 168, 2, 100)));
            assert!(is_usable_local_nic_ipv4(Ipv4Addr::new(10, 0, 1, 5)));
            assert!(!is_usable_local_nic_ipv4(Ipv4Addr::new(198, 18, 0, 1)));
            assert!(!is_usable_local_nic_ipv4(Ipv4Addr::new(169, 254, 10, 2)));
            assert!(!is_usable_local_nic_ipv4(Ipv4Addr::LOCALHOST));
        }

        #[test]
        fn dns_a_query_and_response_parser_skips_fake_ip_and_handles_compression() {
            let query = build_dns_a_query("connect.rom.miui.com", 0x1234).expect("valid query");
            assert!(query.len() > 16);
            assert_eq!(&query[0..2], &[0x12, 0x34]);

            let mut resp = query.clone();
            resp[2] = 0x81;
            resp[3] = 0x80;
            resp[7] = 2;
            resp.extend_from_slice(&[
                0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 198, 18, 0,
                5,
            ]);
            resp.extend_from_slice(&[
                0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 119, 29,
                29, 29,
            ]);

            assert_eq!(
                parse_dns_a_response(&resp, 0x1234),
                Some(Ipv4Addr::new(119, 29, 29, 29))
            );
            assert_eq!(parse_dns_a_response(&resp, 0x9999), None);
        }

        #[test]
        fn parse_http_status_code_accepts_valid_lines_and_rejects_garbage() {
            assert_eq!(
                parse_http_status_code(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"),
                Some(204)
            );
            assert_eq!(parse_http_status_code(b"HTTP/1.0 200 OK\r\n"), Some(200));
            assert_eq!(parse_http_status_code(b"NOT_HTTP 200 OK"), None);
            assert_eq!(parse_http_status_code(b"HTTP/1.1 999 Invalid"), None);
            assert_eq!(parse_http_status_code(b""), None);
        }

        #[test]
        fn host_readonly_physical_nic_and_security_product_detection_do_not_panic() {
            if let Some(nic) = detect_primary_physical_interface() {
                assert!(nic.if_idx > 0);
                assert!(!nic.friendly_name.trim().is_empty());
                assert!(is_usable_local_nic_ipv4(nic.local_ipv4));
            }
            let products = detect_windows_security_products();
            assert!(products.len() <= 16);
        }

        #[tokio::test]
        async fn set_ipv4_unicast_interface_binds_tcp_and_udp_sockets_and_rejects_invalid_handle() {
            assert!(set_ipv4_unicast_interface(usize::MAX, 1).is_err());

            let tcp_lo = TcpSocket::new_v4().expect("create IPv4 TcpSocket");
            tcp_lo
                .bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                .expect("bind loopback TCP");
            set_ipv4_unicast_interface(tcp_lo.as_raw_socket() as usize, 0)
                .expect("set IP_UNICAST_IF=0 on TCP socket");

            let udp_lo = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind loopback UDP");
            set_ipv4_unicast_interface(udp_lo.as_raw_socket() as usize, 0)
                .expect("set IP_UNICAST_IF=0 on UDP socket");
        }

        #[test]
        fn configure_loopback_outbound_addr_aligns_flags_and_zeroes_interface_indices() {
            let mut addr = WinDivertAddress::default();
            addr.set_outbound(false);
            addr.set_loopback(false);
            addr.set_impostor(true);
            addr.set_network_if_idx(14);
            addr.set_network_sub_if_idx(2);

            configure_loopback_outbound_addr(&mut addr);

            assert!(addr.outbound());
            assert!(addr.loopback());
            assert!(!addr.impostor());
            assert_eq!(addr.network_if_idx(), 0);
            assert_eq!(addr.network_sub_if_idx(), 0);
        }

        #[test]
        fn syn_retransmit_idempotency_and_client_syn_mss_clamp_work() {
            let now = Instant::now();
            let src_ip = Ipv4Addr::new(192, 0, 2, 10);
            let dst_ip = Ipv4Addr::new(203, 0, 113, 44);
            let active_entry = NatEntry {
                orig_src_ip: src_ip,
                orig_dst_ip: dst_ip,
                orig_dst_port: 8443,
                if_idx: 5,
                sub_if_idx: 0,
                owner_pid: 4321,
                process_name: "mihomo.exe".to_string(),
                detected_by: "open_core_name".to_string(),
                last_seen: now,
                closing_since: None,
            };

            assert!(is_matching_active_syn_retransmit(
                &active_entry,
                src_ip,
                dst_ip,
                8443
            ));
            assert!(!is_matching_active_syn_retransmit(
                &active_entry,
                Ipv4Addr::new(192, 0, 2, 11),
                dst_ip,
                8443
            ));

            let mut closing_entry = active_entry;
            closing_entry.closing_since = Some(now);
            assert!(!is_matching_active_syn_retransmit(
                &closing_entry,
                src_ip,
                dst_ip,
                8443
            ));
        }

        #[test]
        fn classify_tcp_owner_row_rejects_loose_port_only_fallback_and_accepts_exact_or_syn_sent() {
            let local_ip = Ipv4Addr::new(192, 0, 2, 10);
            let remote_ip = Ipv4Addr::new(203, 0, 113, 50);
            let other_remote_ip = Ipv4Addr::new(203, 0, 113, 99);
            let target_local = u32::from_ne_bytes(local_ip.octets());
            let target_remote = u32::from_ne_bytes(remote_ip.octets());
            let other_remote = u32::from_ne_bytes(other_remote_ip.octets());

            let make_row =
                |state: u32, laddr: u32, lport: u16, raddr: u32, rport: u16, pid: u32| {
                    MIB_TCPROW_OWNER_PID {
                        dwState: state,
                        dwLocalAddr: laddr,
                        dwLocalPort: u32::from(lport.to_be()),
                        dwRemoteAddr: raddr,
                        dwRemotePort: u32::from(rport.to_be()),
                        dwOwningPid: pid,
                    }
                };

            let exact = make_row(5, target_local, 50000, target_remote, 8443, 1001);
            assert_eq!(
                classify_tcp_owner_row(&exact, target_local, 50000, target_remote, 8443),
                TcpOwnerRowMatch::Exact(1001)
            );
            let diff_remote = make_row(5, target_local, 50000, other_remote, 8443, 2001);
            assert_eq!(
                classify_tcp_owner_row(&diff_remote, target_local, 50000, target_remote, 8443),
                TcpOwnerRowMatch::None
            );
        }

        #[tokio::test]
        async fn read_http_status_code_from_stream_handles_tcp_segmentation_and_eof() {
            let (mut client, mut server) = tokio::io::duplex(64);
            let writer = tokio::spawn(async move {
                for chunk in [&b"HT"[..], &b"TP/1."[..], &b"1 2"[..], &b"04 No\r\n"[..]] {
                    server.write_all(chunk).await.unwrap();
                    tokio::task::yield_now().await;
                }
                let _ = server.shutdown().await;
            });

            let code = read_http_status_code_from_stream(&mut client)
                .await
                .expect("segmented read ok");
            assert_eq!(code, Some(204));
            let _ = writer.await;
        }

        #[test]
        fn domestic_http_80_bypass_and_443_gate_decisions_work_accurately() {
            let cn_ip = Ipv4Addr::from(0xDCB5_2694u32);
            let overseas_ip = Ipv4Addr::from(0x6812_0001u32);

            assert!(should_bypass_domestic_http_80(80, cn_ip));
            assert!(!should_bypass_domestic_http_80(80, overseas_ip));
            assert!(should_fast_bypass_port_443(443, true, overseas_ip));
            assert!(should_fast_bypass_port_443(443, false, cn_ip));
            assert!(!should_fast_bypass_port_443(443, false, overseas_ip));
            assert!(should_intercept_port_443("open_core_name", false, overseas_ip));
            assert!(!should_intercept_port_443("manual", false, overseas_ip));
        }

        #[test]
        fn read_hkcu_local_system_proxy_port_does_not_panic_on_host() {
            let _ = read_hkcu_local_system_proxy_port();
        }
    }
}

// ============================================================================
// Cross-Platform & Windows ARM64 Warning-Free Stubs
// ============================================================================

#[cfg(not(all(target_os = "windows", not(target_arch = "aarch64"))))]
mod imp {
    use super::*;
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    use crate::security::WINDIVERT_ARM64_UNSUPPORTED_MSG;

    /// Stub WinDivert engine for non-Windows targets and Windows ARM64.
    #[derive(Debug)]
    pub struct WinDivertEngine;

    impl WinDivertEngine {
        pub async fn start(_cfg: WinDivertEngineConfig) -> WinDivertResult<Self> {
            #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
            {
                Err(WinDivertError::new(WINDIVERT_ARM64_UNSUPPORTED_MSG))
            }
            #[cfg(not(all(target_os = "windows", target_arch = "aarch64")))]
            {
                Err(WinDivertError::new(
                    "WinDivert is only supported on Windows x64/x86 hosts",
                ))
            }
        }

        pub async fn run_self_test_cancellable(
            &self,
            _probe_urls: &[&str],
            _total_budget: Duration,
            _cancel_rx: Option<watch::Receiver<bool>>,
        ) -> WinDivertSelfTestOutcome {
            WinDivertSelfTestOutcome::NoPacketIntercepted {
                detail: "WinDivert is unavailable on this platform".to_string(),
            }
        }

        pub async fn run_self_test(
            &self,
            probe_urls: &[&str],
            timeout: Duration,
        ) -> WinDivertSelfTestOutcome {
            self.run_self_test_cancellable(probe_urls, timeout, None)
                .await
        }

        pub fn sync_main_core_pid(&self, _main_core_pid: Option<u32>) {}

        pub fn sync_system_proxy_port(&self, _port: Option<u16>) {}

        pub fn redirect_port(&self) -> u16 {
            0
        }

        pub fn stop_sync(&mut self) {}

        pub fn stop_sync_with_teardown(&mut self, _teardown_service: bool) {}
    }

    pub fn detect_primary_physical_interface() -> Option<PhysicalInterfaceInfo> {
        None
    }

    pub fn stop_windivert_kernel_service() -> bool {
        false
    }

    pub fn ensure_windivert_scm_service_path(_expected_sys_path: &Path) -> WinDivertResult<()> {
        #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
        {
            Err(WinDivertError::new(WINDIVERT_ARM64_UNSUPPORTED_MSG))
        }
        #[cfg(not(all(target_os = "windows", target_arch = "aarch64")))]
        {
            Err(WinDivertError::new(
                "WinDivert SCM service verification is only supported on Windows x64/x86 hosts",
            ))
        }
    }
}

pub use imp::{
    WinDivertEngine, detect_primary_physical_interface, ensure_windivert_scm_service_path,
    stop_windivert_kernel_service,
};

#[cfg(test)]
mod cross_platform_tests {
    use super::*;
    use std::collections::VecDeque;

    #[test]
    fn parse_wininet_local_proxy_port_handles_plain_protocol_prefixed_remote_and_pac() {
        assert_eq!(
            parse_wininet_local_proxy_port(1, "127.0.0.1:7897", None),
            Some(7897)
        );
        assert_eq!(
            parse_wininet_local_proxy_port(1, "LOCALHOST:10809", None),
            Some(10809)
        );
        assert_eq!(
            parse_wininet_local_proxy_port(
                1,
                "http=127.0.0.1:17890;https=127.0.0.1:17890;socks=127.0.0.1:17891",
                None
            ),
            Some(17890)
        );
        assert_eq!(
            parse_wininet_local_proxy_port(1, "[::1]:7890", None),
            Some(7890)
        );
        assert_eq!(
            parse_wininet_local_proxy_port(1, "http://127.0.0.1:7897", None),
            Some(7897)
        );
        // Disabled, PAC, or remote host must return None.
        assert_eq!(
            parse_wininet_local_proxy_port(0, "127.0.0.1:7897", None),
            None
        );
        assert_eq!(
            parse_wininet_local_proxy_port(
                1,
                "127.0.0.1:7897",
                Some("http://127.0.0.1:17891/proxy.pac")
            ),
            None
        );
        assert_eq!(
            parse_wininet_local_proxy_port(1, "198.51.100.10:7897", None),
            None
        );
    }

    #[test]
    fn scm_binary_path_matches_expected_accepts_canonical_and_rejects_hijacked_paths() {
        let expected = Path::new(r"C:\ProgramData\CatCloud\service\windivert\WinDivert64.sys");

        assert!(scm_binary_path_matches_expected(
            r"C:\ProgramData\CatCloud\service\windivert\WinDivert64.sys",
            expected
        ));
        assert!(scm_binary_path_matches_expected(
            r"\??\C:\ProgramData\CatCloud\service\windivert\WinDivert64.sys",
            expected
        ));
        assert!(scm_binary_path_matches_expected(
            r"\\?\c:\programdata\catcloud\service\windivert\windivert64.sys",
            expected
        ));
        assert!(scm_binary_path_matches_expected(
            r#""C:\ProgramData\CatCloud\service\windivert\WinDivert64.sys""#,
            expected
        ));

        // Attacker / third-party / argument-injected / SystemRoot paths MUST be rejected.
        assert!(!scm_binary_path_matches_expected(
            r"C:\Temp\Attacker\AppData\Local\Temp\evil.sys",
            expected
        ));
        assert!(!scm_binary_path_matches_expected(
            r"\??\C:\Temp\Attacker\WinDivert64.sys",
            expected
        ));
        assert!(!scm_binary_path_matches_expected(
            r"\SystemRoot\System32\drivers\WinDivert64.sys",
            expected
        ));
        assert!(!scm_binary_path_matches_expected(
            r"C:\ProgramData\CatCloud\service\windivert\WinDivert64.sys --evil",
            expected
        ));
        assert!(!scm_binary_path_matches_expected("", expected));
    }

    #[tokio::test]
    async fn evaluate_self_test_urls_budgeted_falls_back_on_non_204_and_cancels_promptly() {
        let urls = [
            "http://connectivitycheck.platform.hicloud.com/generate_204",
            "http://connect.rom.miui.com/generate_204",
            "http://backup-check.example.cn/generate_204",
        ];

        // 1. Primary returns 502 -> falls back to secondary returning 204 -> Passed.
        let statuses = Arc::new(std::sync::Mutex::new(VecDeque::from([
            Some(502u16),
            Some(204u16),
        ])));
        let s1 = Arc::clone(&statuses);
        let out = evaluate_self_test_urls_budgeted(
            &urls[..2],
            Duration::from_millis(4500),
            Duration::from_millis(2200),
            None,
            move |host, port, _path, _budget, _cancel| {
                let s = Arc::clone(&s1);
                async move {
                    let code = s.lock().unwrap().pop_front().flatten();
                    ProbeAttemptStep::Attempt(SingleProbeAttempt {
                        host,
                        target_desc: format!("203.0.113.10:{port}"),
                        nic_name: "WLAN".to_string(),
                        probe_io: Ok(Ok(code)),
                        intercepted_delta: 2,
                        accepted_delta: 1,
                        send_err_delta: 0,
                        latency_ms: 19,
                    })
                }
            },
        )
        .await;
        assert!(matches!(
            out,
            WinDivertSelfTestOutcome::Passed {
                status_code: 204,
                ref probe_host,
                ..
            } if probe_host == "connect.rom.miui.com"
        ));

        // 2. Cooperative cancellation aborts promptly without waiting for slow network probes.
        let (tx, rx) = watch::channel(false);
        let started = Instant::now();
        let cancel_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            let _ = tx.send(true);
        });
        let cancelled_out = evaluate_self_test_urls_budgeted(
            &urls,
            Duration::from_millis(4500),
            Duration::from_millis(2200),
            Some(rx),
            |_host, _port, _path, _budget, _cancel| async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                ProbeAttemptStep::SkipUrl
            },
        )
        .await;
        let _ = cancel_task.await;
        assert!(
            started.elapsed() < Duration::from_millis(800),
            "cancellable self-test must exit promptly on cancel signal"
        );
        assert!(matches!(
            cancelled_out,
            WinDivertSelfTestOutcome::NoPacketIntercepted { .. }
        ));

        // 3. Hard total budget caps multi-URL execution.
        let started_budget = Instant::now();
        let visited = Arc::new(std::sync::Mutex::new(0usize));
        let v_clone = Arc::clone(&visited);
        let budget_out = evaluate_self_test_urls_budgeted(
            &urls,
            Duration::from_millis(250),
            Duration::from_millis(2200),
            None,
            move |host, port, _path, budget, _cancel| {
                let v = Arc::clone(&v_clone);
                async move {
                    *v.lock().unwrap() += 1;
                    tokio::time::sleep(budget.min(Duration::from_millis(180))).await;
                    ProbeAttemptStep::Attempt(SingleProbeAttempt {
                        host,
                        target_desc: format!("203.0.113.20:{port}"),
                        nic_name: "WLAN".to_string(),
                        probe_io: Ok(Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "timeout",
                        ))),
                        intercepted_delta: 0,
                        accepted_delta: 0,
                        send_err_delta: 0,
                        latency_ms: 180,
                    })
                }
            },
        )
        .await;
        assert_eq!(*visited.lock().unwrap(), 1);
        assert!(started_budget.elapsed() < Duration::from_millis(700));
        assert!(matches!(
            budget_out,
            WinDivertSelfTestOutcome::NoPacketIntercepted { .. }
        ));
    }
}
