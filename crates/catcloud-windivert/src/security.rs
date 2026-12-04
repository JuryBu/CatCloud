use crate::nat_packet::normalize_process_basename;
use crate::types::WinDivertSelfTestOutcome;
use std::collections::HashSet;
use std::path::Path;

/// Actionable Chinese notice returned when WinDivert is requested on Windows ARM64,
/// where official WinDivert v2.2.2 provides no native ARM64 kernel driver.
pub const WINDIVERT_ARM64_UNSUPPORTED_MSG: &str = "当前为 Windows ARM64 架构，官方 WinDivert v2.2.2 未提供原生 ARM64 内核驱动；请使用内置的「本地独立 443 通道 (SOCKS5)」为其它软件提速";

/// Classify installed/active Windows security & firewall products from running process basenames.
///
/// Third-party security suites (Huorong, 360, Tencent PC Manager, Kaspersky, etc.) are ordered
/// ahead of built-in Windows Security (Defender) so user guidance targets the active filter first.
pub fn classify_security_products_from_process_names(process_names: &[String]) -> Vec<String> {
    let lowers: HashSet<String> = process_names
        .iter()
        .map(|raw| normalize_process_basename(raw))
        .filter(|s| !s.is_empty())
        .collect();

    const RULES: &[(&[&str], &str)] = &[
        (
            &["hipsdaemon.exe", "wsctrl.exe", "hipstray.exe", "hipsmain.exe"],
            "火绒安全",
        ),
        (
            &[
                "360tray.exe",
                "360safe.exe",
                "zhudongfangyu.exe",
                "360sd.exe",
                "360rp.exe",
            ],
            "360 安全卫士",
        ),
        (&["qqpctray.exe", "qqpcrtp.exe", "qqpcsvc.exe"], "腾讯电脑管家"),
        (&["avp.exe", "avpui.exe"], "卡巴斯基安全软件"),
        (&["ekrn.exe", "egui.exe"], "ESET 安全软件"),
        (&["bdagent.exe", "vsserv.exe"], "Bitdefender"),
        (&["mcshield.exe", "mfemms.exe"], "McAfee 安全软件"),
        (
            &["msmpeng.exe", "mpdefendercoreservice.exe"],
            "Windows 安全中心（Defender）",
        ),
    ];

    let mut detected = Vec::new();
    for (patterns, label) in RULES {
        if patterns.iter().any(|p| lowers.contains(*p)) {
            detected.push((*label).to_string());
        }
    }
    detected
}

/// Read-only scan of running Windows process executable names to identify installed security /
/// firewall products (Huorong, 360, Tencent PC Manager, Windows Defender, etc.) for tailored
/// user-facing allowlist guidance.
#[cfg(target_os = "windows")]
pub fn detect_windows_security_products() -> Vec<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };

    struct ScopedSnap(HANDLE);
    impl Drop for ScopedSnap {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: Valid ToolHelp snapshot handle owned exclusively by this guard.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    // SAFETY: Read-only ToolHelp process snapshot deterministically closed by `ScopedSnap`.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Vec::new();
    }
    let snapshot = ScopedSnap(raw);

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    let mut names: Vec<String> = Vec::with_capacity(128);
    if unsafe { Process32FirstW(snapshot.0, &mut entry) } == 0 {
        return Vec::new();
    }
    loop {
        let nul_pos = entry
            .szExeFile
            .iter()
            .position(|&ch| ch == 0)
            .unwrap_or(entry.szExeFile.len());
        if nul_pos > 0 {
            names.push(String::from_utf16_lossy(&entry.szExeFile[..nul_pos]));
        }
        if unsafe { Process32NextW(snapshot.0, &mut entry) } == 0 {
            break;
        }
    }

    classify_security_products_from_process_names(&names)
}

/// Non-Windows stub returning an empty list.
#[cfg(not(target_os = "windows"))]
pub fn detect_windows_security_products() -> Vec<String> {
    Vec::new()
}

/// Read-only best-effort detection of security products active on the current host.
pub fn detect_host_security_products() -> Vec<String> {
    detect_windows_security_products()
}

/// Build actionable, plain-Chinese security/firewall allowlist guidance tailored to the
/// host's detected security products (`stage`: `"download_or_write" | "driver_load" | "self_test_blocked"`).
pub fn build_security_guidance(
    products: &[String],
    bin_dir: Option<&Path>,
    stage: &str,
) -> String {
    let dir_hint = bin_dir
        .map(|d| format!("目录 `{}`", d.display()))
        .unwrap_or_else(|| "猫猫云梯所在目录".to_string());

    let primary = products.first().map(String::as_str);
    let action_desc = match stage {
        "download_or_write" => format!(
            "WinDivert v2.2.2 为官方签名开源网络过滤组件（已通过 SHA-256 校验），请将{dir_hint}加入信任/排除区后点击重试。"
        ),
        "driver_load" => format!(
            "请确认以管理员身份运行，并将{dir_hint}加入信任区；如近期装过其它网络加速/抓包软件，可重启电脑或关闭冲突拦截后重试。"
        ),
        _ => format!(
            "猫猫云梯已自动停止底层拦截以防止断网。请将{dir_hint}及主程序加入信任/网络放行区后，点击「重新探测」恢复自动加速。"
        ),
    };

    match primary {
        Some("火绒安全") => format!(
            "检测到当前电脑运行「火绒安全」：打开火绒 → 防护中心 → 信任区添加{dir_hint}（如开启联网控制/防火墙，一并放行猫猫云梯本地回环流量），然后重试。{action_desc}"
        ),
        Some("360 安全卫士") => format!(
            "检测到当前电脑运行「360 安全卫士」：打开 360 → 木马查杀/防护中心 → 信任区添加{dir_hint}，并在流量防火墙中放行猫猫云梯后重试。{action_desc}"
        ),
        Some("腾讯电脑管家") => format!(
            "检测到当前电脑运行「腾讯电脑管家」：打开电脑管家 → 病毒查杀 → 信任区添加{dir_hint}，放行猫猫云梯网络拦截组件后重试。{action_desc}"
        ),
        Some("Windows 安全中心（Defender）") => format!(
            "检测到当前为原生「Windows 安全中心（Defender）」：打开 Windows 安全中心 → 病毒和威胁防护 → 管理设置 → 添加排除项，将{dir_hint}加入文件夹排除项后重试。{action_desc}"
        ),
        Some(other) => format!(
            "检测到当前电脑运行「{other}」：请在该安全软件的信任/排除区中添加{dir_hint}并放行猫猫云梯的本地转发流量后重试。{action_desc}"
        ),
        None => format!(
            "如电脑开启了 Windows 安全中心、火绒或其它防火墙/杀毒软件，请将{dir_hint}加入信任排除项并放行本地转发后重试。{action_desc}"
        ),
    }
}

/// Convert a failed [`WinDivertSelfTestOutcome`] into a user-facing summary message and optional
/// security-product allowlist guidance.
pub fn classify_self_test_failure(
    outcome: &WinDivertSelfTestOutcome,
    detected_products: &[String],
    bin_dir: Option<&Path>,
) -> (String, Option<String>) {
    match outcome {
        WinDivertSelfTestOutcome::Passed { .. } => {
            ("底层透明加速探测已通过".to_string(), None)
        }
        WinDivertSelfTestOutcome::BlockedAtDataplane {
            intercepted,
            accepted,
            send_errors,
            detail,
        } => {
            let msg = format!(
                "底层透明加速自动探测未通过（拦截 {intercepted} 包、到达本地转发 {accepted} 次、注入异常 {send_errors} 次）：{detail}。已自动停止拦截以防断网，并安全退回本地独立 443 通道"
            );
            let guidance =
                build_security_guidance(detected_products, bin_dir, "self_test_blocked");
            (msg, Some(guidance))
        }
        WinDivertSelfTestOutcome::NoPacketIntercepted { detail } => {
            let msg = format!(
                "底层透明加速自动探测未捕获到物理网卡出站测试包：{detail}。已自动停止拦截并安全退回本地独立 443 通道"
            );
            let guidance =
                build_security_guidance(detected_products, bin_dir, "self_test_blocked");
            (msg, Some(guidance))
        }
        WinDivertSelfTestOutcome::TunnelUnreachable { detail } => {
            let msg = format!(
                "底层透明拦截已送达本机转发口，但经由国内 443 中转访问探测地址失败：{detail}。已自动停止拦截防止其它软件超时，请先测速确认国内中转线路畅通后点击「重新探测」"
            );
            (msg, None)
        }
    }
}
