//! Elevated Windows service installation, core synchronization, and uninstallation.
//!
//! Security guarantees:
//! - No `--source-service` flag: `--install` always copies itself via `GetModuleFileNameW(NULL)`.
//! - Every directory in `%ProgramData%\CatCloud\service\` is verified non-reparse and assigned
//!   `BUILTIN\Administrators` ownership plus Protected DACL via handle-level `SetSecurityInfo`.
//! - `--source-mihomo` is copied in a single read-only handle open into `staging\`, hashed in
//!   flight, statically PE-validated (MZ/PE/arch/1..=128 MiB/non-DLL), and version-probed via
//!   `mihomo -v` inside a Low IL (`S-1-16-4096`) `DISABLE_MAX_PRIVILEGE` restricted token +
//!   dedicated Job Object before atomic `MoveFileExW` placement.
//! - Existing `auth.json` token is preserved across upgrades/repairs.
//! - Existing SCM services are updated in place via `ChangeServiceConfigW` (never delete/recreate
//!   to avoid `ERROR_SERVICE_MARKED_FOR_DELETE = 1072`) after waiting on `OpenProcess(SYNCHRONIZE)`
//!   for the previous process image to unlock.
//! - `--install`/`--sync-core` write results only to `<service_root>\last-result-<32hex>.json`;
//!   `--uninstall --result-file` enforces strict filename pattern, `CREATE_NEW`,
//!   `FILE_FLAG_OPEN_REPARSE_POINT`, and `GetFinalPathNameByHandleW` containment under `%TEMP%`.

#![cfg(windows)]

use crate::pe_check::{
    MAX_MIHOMO_PE_BYTES, MAX_VERSION_PROBE_OUTPUT_BYTES, PeArch, parse_mihomo_version_output,
    validate_pe_header_file,
};
use crate::protocol::{
    AUTH_TOKEN_HEX_LEN, HELPER_PROTOCOL_VERSION, HELPER_SERVICE_DESCRIPTION,
    HELPER_SERVICE_DISPLAY_NAME, HELPER_SERVICE_NAME, HelperActionResult, SERVICE_VERSION,
    ServiceAuthFile, ServiceStateFile, generate_random_hex, is_valid_hex_token, quote_win32_arg,
    validate_result_nonce, validate_uninstall_result_filename,
};
use crate::win_acl::{
    OwnedHandle, OwnedLocalPtr, OwnedSecurityDescriptor, SendHandle, assert_handle_not_reparse,
    clear_dir_contents_no_reparse, create_well_known_sid, current_process_user_sid_string,
    ensure_protected_dir_elevated, get_final_path_by_handle, is_current_process_elevated,
    is_file_owner_ba_or_sy, lock_existing_file_acl_ba, open_path_no_reparse, os_to_wide_null,
    paths_equal_ci, paths_strictly_contained_ci, probe_entry_no_reparse,
    read_file_no_reparse_bounded, remove_dir_tree_no_reparse, remove_entry_no_reparse,
    strip_verbatim_prefix, suppress_os_error_dialogs, to_wide_null,
    verify_and_canonicalize_user_sid, verify_existing_path_no_reparse, write_protected_file_atomic,
};
use chrono::Utc;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SHARING_VIOLATION, GENERIC_READ,
    GENERIC_WRITE, GetLastError, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
    SetHandleInformation, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::{
    CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, PSID, SECURITY_ATTRIBUTES, SID_AND_ATTRIBUTES,
    SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_PRIVILEGES, TOKEN_ASSIGN_PRIMARY,
    TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenIntegrityLevel,
    WinBuiltinAdministratorsSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
    GetFileInformationByHandle, MOVEFILE_DELAY_UNTIL_REBOOT, MOVEFILE_REPLACE_EXISTING,
    MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_EXISTING,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation, SetInformationJobObject,
    TerminateJobObject,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
    CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE,
    SC_MANAGER_ALL_ACCESS, SC_STATUS_PROCESS_INFO, SERVICE_ALL_ACCESS, SERVICE_AUTO_START,
    SERVICE_CONFIG_DESCRIPTION, SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL,
    SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOPPED,
    SERVICE_WIN32_OWN_PROCESS, StartServiceW,
};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, CloseWindowStation, CreateDesktopW, CreateWindowStationW,
    GetProcessWindowStation, GetUserObjectInformationW, HDESK, HWINSTA, SetProcessWindowStation,
    UOI_NAME,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, DETACHED_PROCESS,
    GetCurrentProcess, GetExitCodeProcess, OpenProcess, OpenProcessToken, PROCESS_INFORMATION,
    PROCESS_SYNCHRONIZE, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOW, TerminateProcess,
    WaitForSingleObject,
};

const SE_GROUP_INTEGRITY: u32 = 0x0000_0020;
const JOB_OBJECT_UILIMIT_ALL: u32 = 0x0000_00FF;
const STAGING_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
/// Protected DACL for `%ProgramData%\CatCloud` when writing cross-account OTS UAC uninstall
/// result markers: `SY`/`BA` get full inheritable access, while `Authenticated Users` (`AU`)
/// receive non-inheritable `FRFX` (Read & Execute) on the parent directory alone so standard
/// users can read the sanitized uninstall status marker without weakening any child directory ACL.
const UNINSTALL_PARENT_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;FRFX;;;AU)";
const UNINSTALL_RESULT_FILE_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;AU)";
const LOW_IL_SID: &str = "S-1-16-4096";

struct ScHandleGuard(SC_HANDLE);

impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Valid SCM or service handle.
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

/// Resolve the production service base directory: `%ProgramData%\CatCloud\service`.
pub fn production_service_root() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("CatCloud").join("service")
}

/// Resolve the path of the currently executing binary via `GetModuleFileNameW(NULL)`.
pub fn current_module_exe_path() -> Result<PathBuf, String> {
    let mut cap = 512usize;
    loop {
        let mut buf = vec![0u16; cap];
        // SAFETY: Valid writable UTF-16 buffer of length `cap`.
        let len = unsafe { GetModuleFileNameW(std::ptr::null_mut(), buf.as_mut_ptr(), cap as u32) };
        if len == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!("GetModuleFileNameW failed (win32_err={err})"));
        }
        if (len as usize) < cap - 1 {
            let s = String::from_utf16_lossy(&buf[..len as usize]);
            return Ok(strip_verbatim_prefix(Path::new(&s)));
        }
        cap *= 2;
        if cap > 32_768 {
            return Err("GetModuleFileNameW path exceeded 32768 chars".to_string());
        }
    }
}

fn service_root_dir_sddl(user_sid: &str) -> String {
    // Note: Windows SDDL uses `FRFX` (`FILE_GENERIC_READ | FILE_GENERIC_EXECUTE`);
    // `RX` is an icacls shorthand and fails ConvertStringSecurityDescriptorToSecurityDescriptorW
    // with `ERROR_INVALID_ACL (1336)`.
    format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;{user_sid})")
}

fn service_binary_file_sddl(user_sid: &str) -> String {
    format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;{user_sid})")
}

fn service_readable_json_sddl(user_sid: &str) -> String {
    format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{user_sid})")
}

fn probe_staging_dir_sddl(cur_user_sid: &str) -> String {
    // Non-inheritable traverse-only (`FX`) for the current user during Low IL `-v` probe so
    // `CreateProcessAsUserW` can traverse `staging\` even after `DISABLE_MAX_PRIVILEGE` removes
    // `SeChangeNotifyPrivilege` and `BUILTIN\Administrators` is marked deny-only.
    format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;FX;;;{cur_user_sid})")
}

fn probe_file_temp_sddl(cur_user_sid: &str) -> String {
    format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;{cur_user_sid})")
}

/// Protected DACL + Low Mandatory Integrity Label (`S:(ML;;NW;;;LW)`) for the disposable
/// non-interactive WindowStation and Desktop hosting the Low IL `mihomo -v` probe.
///
/// An elevated UAC split-token's Logon SID is absent from `WinSta0\Default`'s DACL once
/// `BUILTIN\Administrators` is marked deny-only via `CreateRestrictedToken`, which causes child
/// initialization to fail with `0xC0000142 (STATUS_DLL_INIT_FAILED)`. Using a private disposable
/// WindowStation + Desktop (Chromium `CreateAltWindowStation` pattern) grants explicit access to
/// `cur_user_sid` at Low IL while completely isolating the probe from `WinSta0\Default`.
fn probe_alt_desktop_sddl(cur_user_sid: &str) -> String {
    format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{cur_user_sid})S:(ML;;NW;;;LW)")
}

/// Disposable non-interactive WindowStation + Desktop pair for sandboxed Low IL child probing.
struct IsolatedProbeDesktop {
    winsta: HWINSTA,
    desktop: HDESK,
    desktop_spec: String,
}

impl IsolatedProbeDesktop {
    fn create(cur_user_sid: &str) -> Result<Self, String> {
        // READ_CONTROL | WINSTA_ENUMDESKTOPS | WINSTA_READATTRIBUTES | WINSTA_CREATEDESKTOP
        // | WINSTA_EXITWINDOWS | WINSTA_ACCESSGLOBALATOMS | WINSTA_ENUMERATE | WINSTA_WRITEATTRIBUTES
        const WINSTA_PROBE_ACCESS: u32 =
            0x0002_0000 | 0x0001 | 0x0002 | 0x0008 | 0x0010 | 0x0020 | 0x0100 | 0x0200;
        const DESKTOP_PROBE_ACCESS: u32 = 0x000F_01FF;

        let sddl = probe_alt_desktop_sddl(cur_user_sid);
        let sd = OwnedSecurityDescriptor::from_sddl(&sddl)?;
        let sa = sd.as_security_attributes();

        let orig_ws = unsafe { GetProcessWindowStation() };
        if orig_ws.is_null() {
            let err = unsafe { GetLastError() };
            return Err(format!("GetProcessWindowStation failed (win32_err={err})"));
        }

        // Passing NULL lets Windows auto-generate a session-scoped non-interactive WindowStation
        // name without requiring `SeTcbPrivilege`.
        let ws = unsafe { CreateWindowStationW(std::ptr::null(), 0, WINSTA_PROBE_ACCESS, &sa) };
        if ws.is_null() {
            let err = unsafe { GetLastError() };
            return Err(format!("CreateWindowStationW failed (win32_err={err})"));
        }

        let mut name_buf = vec![0u16; 256];
        let mut needed: u32 = 0;
        let name_ok = unsafe {
            GetUserObjectInformationW(
                ws,
                UOI_NAME,
                name_buf.as_mut_ptr().cast(),
                (name_buf.len() * std::mem::size_of::<u16>()) as u32,
                &mut needed,
            )
        };
        if name_ok == 0 {
            let err = unsafe { GetLastError() };
            unsafe {
                let _ = CloseWindowStation(ws);
            }
            return Err(format!(
                "GetUserObjectInformationW(UOI_NAME) failed (win32_err={err})"
            ));
        }
        let nul_pos = name_buf.iter().position(|&c| c == 0).unwrap_or(name_buf.len());
        let ws_name = String::from_utf16_lossy(&name_buf[..nul_pos]);
        if ws_name.is_empty() {
            unsafe {
                let _ = CloseWindowStation(ws);
            }
            return Err("auto-generated probe WindowStation name was empty".to_string());
        }

        let desk_nonce = generate_random_hex(4)?;
        let desk_name = format!("cc_probe_{desk_nonce}");
        let desk_wide = to_wide_null(&desk_name);

        let sw_ok = unsafe { SetProcessWindowStation(ws) };
        if sw_ok == 0 {
            let err = unsafe { GetLastError() };
            unsafe {
                let _ = CloseWindowStation(ws);
            }
            return Err(format!("SetProcessWindowStation(alt) failed (win32_err={err})"));
        }

        let desk = unsafe {
            CreateDesktopW(
                desk_wide.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                DESKTOP_PROBE_ACCESS,
                &sa,
            )
        };
        let desk_err = if desk.is_null() {
            unsafe { GetLastError() }
        } else {
            0
        };

        // Always restore the process's original WindowStation immediately.
        unsafe {
            let _ = SetProcessWindowStation(orig_ws);
        }
        drop(sd);

        if desk.is_null() {
            unsafe {
                let _ = CloseWindowStation(ws);
            }
            return Err(format!("CreateDesktopW(alt) failed (win32_err={desk_err})"));
        }

        Ok(Self {
            winsta: ws,
            desktop: desk,
            desktop_spec: format!("{ws_name}\\{desk_name}"),
        })
    }
}

impl Drop for IsolatedProbeDesktop {
    fn drop(&mut self) {
        if !self.desktop.is_null() {
            unsafe {
                let _ = CloseDesktop(self.desktop);
            }
            self.desktop = std::ptr::null_mut();
        }
        if !self.winsta.is_null() {
            unsafe {
                let _ = CloseWindowStation(self.winsta);
            }
            self.winsta = std::ptr::null_mut();
        }
    }
}

/// Write an action result JSON into `<service_root>\last-result-<nonce>.json`, falling back to
/// `%ProgramData%\CatCloud\last-result-<nonce>.json` if `<service_root>` does not yet exist so
/// callers always receive the real diagnostic error instead of a bare exit code.
fn write_action_result_with_fallback(
    service_root: &Path,
    user_sid: &str,
    nonce: &str,
    result: &HelperActionResult,
) {
    if write_protected_action_result(service_root, user_sid, nonce, result).is_ok() {
        return;
    }
    if let Some(parent_catcloud) = service_root.parent() {
        let _ = ensure_protected_dir_elevated(parent_catcloud, UNINSTALL_PARENT_DIR_SDDL);
        let _ = write_protected_action_result(parent_catcloud, user_sid, nonce, result);
    }
}

/// Execute `--install --source-mihomo <path> --user-sid <sid> [--result-nonce <32hex>]`.
pub fn run_install(
    source_mihomo: &Path,
    raw_user_sid: &str,
    result_nonce: Option<&str>,
) -> Result<(), String> {
    if let Some(nonce) = result_nonce {
        if !validate_result_nonce(nonce) {
            return Err("invalid --result-nonce (expected 32 lowercase hex chars)".to_string());
        }
    }
    if !is_current_process_elevated() {
        return Err("--install requires Administrator privileges".to_string());
    }

    let user_sid = verify_and_canonicalize_user_sid(raw_user_sid)?;
    let service_root = production_service_root();
    let res = run_install_inner(&service_root, source_mihomo, &user_sid);

    if let Some(nonce) = result_nonce {
        let action_res = match &res {
            Ok((ver, sha)) => HelperActionResult::success("install", Some(ver.clone()), Some(sha.clone())),
            Err(e) => HelperActionResult::failure("install", e.clone()),
        };
        write_action_result_with_fallback(&service_root, &user_sid, nonce, &action_res);
    }

    res.map(|_| ())
}

fn run_install_inner(
    service_root: &Path,
    source_mihomo: &Path,
    user_sid: &str,
) -> Result<(String, String), String> {
    let parent_catcloud = service_root
        .parent()
        .ok_or_else(|| "invalid service root path".to_string())?;
    let root_sddl = service_root_dir_sddl(user_sid);
    let staging_dir = service_root.join("staging");
    let runtime_dir = service_root.join("runtime");
    let windivert_dir = service_root.join("windivert");
    let auth_path = service_root.join("auth.json");

    // 0. BEFORE modifying any directory ACLs, check whether a pre-existing `auth.json` is
    //    genuinely owned by `BUILTIN\Administrators` or `LocalSystem (S-1-5-18)`.
    //    Any pre-squatted `auth.json` created by a non-privileged user MUST be discarded so an
    //    attacker can never pre-seed a known RPC auth token.
    let preserved_auth_token = if auth_path.exists()
        && is_file_owner_ba_or_sy(&auth_path) == Ok(true)
    {
        read_existing_valid_auth_token(&auth_path)
    } else {
        None
    };

    // 1. Harden directory hierarchy with CreateDirectoryW(&sa) + BA ownership + Protected DACLs.
    ensure_protected_dir_elevated(parent_catcloud, &root_sddl)?;
    ensure_protected_dir_elevated(service_root, &root_sddl)?;
    ensure_protected_dir_elevated(&staging_dir, STAGING_DIR_SDDL)?;
    ensure_protected_dir_elevated(&runtime_dir, STAGING_DIR_SDDL)?;
    ensure_protected_dir_elevated(&windivert_dir, STAGING_DIR_SDDL)?;

    // 2. Stop existing service if running and wait on process SYNCHRONIZE handle (<= 6s) so all
    //    previous binary/runtime handles are completely released before sweeping & placing files.
    stop_service_and_wait_unlock(Duration::from_secs(6))?;

    // 3. Force-clear all pre-existing files and subdirectories under `staging` and `runtime`,
    //    and strictly whitelist-sweep the top level of `service_root` to eradicate any
    //    pre-squatted malicious DLLs/EXEs or unknown subdirectories.
    clear_dir_contents_no_reparse(&staging_dir)?;
    clear_dir_contents_no_reparse(&runtime_dir)?;
    sweep_windivert_dir_whitelist(&windivert_dir)?;
    sweep_service_root_whitelist(service_root)?;
    if preserved_auth_token.is_none() && auth_path.exists() {
        let _ = remove_entry_no_reparse(&auth_path);
    }

    // 4. Stage & validate `--source-mihomo` (single read-only open -> hash -> PE -> Low IL `-v`).
    let stage_nonce = generate_random_hex(8)?;
    let staged_mihomo = staging_dir.join(format!("mihomo.{stage_nonce}.tmp"));
    let mihomo_sha256 = copy_and_hash_single_open(source_mihomo, &staged_mihomo, MAX_MIHOMO_PE_BYTES)?;
    let verify_res = (|| -> Result<String, String> {
        validate_pe_header_file(&staged_mihomo, PeArch::current())?;
        probe_mihomo_version_low_il(&staged_mihomo)
    })();
    let mihomo_version = match verify_res {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_file(&staged_mihomo);
            return Err(e);
        }
    };

    // 5. Stage & hash current self binary (`GetModuleFileNameW(NULL)` — never `--source-service`).
    let self_exe = current_module_exe_path()?;
    let self_final = verify_existing_path_no_reparse(&self_exe)?;
    let target_service_exe = service_root.join("catcloud-service.exe");
    let same_service_exe = target_service_exe.exists()
        && verify_existing_path_no_reparse(&target_service_exe)
            .map(|dst| paths_equal_ci(&self_final, &dst))
            .unwrap_or(false);

    let staged_service = staging_dir.join(format!("catcloud-service.{stage_nonce}.tmp"));
    let service_sha256 =
        copy_and_hash_single_open(&self_final, &staged_service, MAX_MIHOMO_PE_BYTES)?;

    // 6. Atomically place `mihomo.exe` and `catcloud-service.exe` and lock ACLs.
    let target_mihomo = service_root.join("mihomo.exe");
    let bin_sddl = service_binary_file_sddl(user_sid);
    atomic_move_and_lock(&staged_mihomo, &target_mihomo, &bin_sddl)?;

    if same_service_exe {
        let _ = std::fs::remove_file(&staged_service);
        lock_existing_file_acl_ba(&target_service_exe, &bin_sddl)?;
    } else {
        atomic_move_and_lock(&staged_service, &target_service_exe, &bin_sddl)?;
    }

    // 7. Preserve existing valid `auth.json` token ONLY if verified BA/SY-owned before ACL lockdown;
    //    otherwise always mint a fresh 256-bit CSPRNG token.
    let auth_token = match preserved_auth_token {
        Some(existing) => existing,
        None => generate_random_hex(32)?,
    };
    if !is_valid_hex_token(&auth_token, AUTH_TOKEN_HEX_LEN) {
        return Err("failed to obtain valid 64-hex auth token".to_string());
    }
    let auth_bytes = serde_json::to_vec_pretty(&ServiceAuthFile { auth_token })
        .map_err(|e| format!("failed to serialize auth.json: {e}"))?;
    let json_sddl = service_readable_json_sddl(user_sid);
    write_protected_file_atomic(&auth_path, &auth_bytes, &json_sddl, true)?;

    // 8. Write `state.json`.
    let state = ServiceStateFile {
        service_version: SERVICE_VERSION.to_string(),
        protocol_version: HELPER_PROTOCOL_VERSION,
        service_sha256,
        mihomo_sha256: mihomo_sha256.clone(),
        mihomo_version: mihomo_version.clone(),
        authorized_user_sid: user_sid.to_string(),
        installed_at: Utc::now().to_rfc3339(),
    };
    let state_bytes = serde_json::to_vec_pretty(&state)
        .map_err(|e| format!("failed to serialize state.json: {e}"))?;
    write_protected_file_atomic(&service_root.join("state.json"), &state_bytes, &json_sddl, true)?;

    // 9. Register or update SCM service in place (never delete/recreate -> prevents 1072) and start.
    register_or_update_and_start_scm(&target_service_exe)?;

    // Clean any residual staging temp files.
    let _ = clear_dir_contents_no_reparse(&staging_dir);

    Ok((mihomo_version, mihomo_sha256))
}

fn sweep_service_root_whitelist(service_root: &Path) -> Result<(), String> {
    const ALLOWED_FILES: &[&str] = &[
        "catcloud-service.exe",
        "mihomo.exe",
        "state.json",
        "auth.json",
    ];
    const ALLOWED_DIRS: &[&str] = &["staging", "runtime", "windivert"];

    let entries = std::fs::read_dir(service_root)
        .map_err(|e| format!("read_dir({}) failed during whitelist sweep: {e}", service_root.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        let name_lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
        let Some((is_reparse, is_dir)) = probe_entry_no_reparse(&path)? else {
            continue;
        };

        let keep = !is_reparse
            && ((is_dir && ALLOWED_DIRS.contains(&name_lower.as_str()))
                || (!is_dir && ALLOWED_FILES.contains(&name_lower.as_str())));
        if !keep {
            remove_entry_no_reparse(&path)?;
        }
    }
    Ok(())
}

/// Remove any non-whitelisted files, subdirectories, or reparse points inside
/// `<service_root>\windivert\`, allowing strictly `WinDivert64.dll` and `WinDivert64.sys`.
pub(crate) fn sweep_windivert_dir_whitelist(windivert_dir: &Path) -> Result<(), String> {
    const ALLOWED_WINDIVERT_FILES: &[&str] = &["windivert64.dll", "windivert64.sys"];

    let _ = verify_existing_path_no_reparse(windivert_dir)?;
    let entries = std::fs::read_dir(windivert_dir).map_err(|e| {
        format!(
            "read_dir({}) failed during windivert whitelist sweep: {e}",
            windivert_dir.display()
        )
    })?;
    for entry in entries.flatten() {
        let path = entry.path();
        let name_lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
        let Some((is_reparse, is_dir)) = probe_entry_no_reparse(&path)? else {
            continue;
        };
        let keep = !is_reparse && !is_dir && ALLOWED_WINDIVERT_FILES.contains(&name_lower.as_str());
        if !keep {
            remove_entry_no_reparse(&path)?;
        }
    }
    Ok(())
}

/// Execute `--sync-core --source-mihomo <path> [--result-nonce <32hex>]`.
pub fn run_sync_core(source_mihomo: &Path, result_nonce: Option<&str>) -> Result<(), String> {
    if let Some(nonce) = result_nonce {
        if !validate_result_nonce(nonce) {
            return Err("invalid --result-nonce (expected 32 lowercase hex chars)".to_string());
        }
    }
    if !is_current_process_elevated() {
        return Err("--sync-core requires Administrator privileges".to_string());
    }

    let service_root = production_service_root();
    let state_path = service_root.join("state.json");
    let raw_state = read_file_no_reparse_bounded(&state_path, 64 * 1024)?;
    let mut state: ServiceStateFile = serde_json::from_slice(&raw_state)
        .map_err(|e| format!("failed to parse existing state.json: {e}"))?;
    let user_sid = verify_and_canonicalize_user_sid(&state.authorized_user_sid)?;

    let res = run_sync_core_inner(&service_root, source_mihomo, &user_sid, &mut state);

    if let Some(nonce) = result_nonce {
        let action_res = match &res {
            Ok((ver, sha)) => {
                HelperActionResult::success("sync_core", Some(ver.clone()), Some(sha.clone()))
            }
            Err(e) => HelperActionResult::failure("sync_core", e.clone()),
        };
        write_action_result_with_fallback(&service_root, &user_sid, nonce, &action_res);
    }

    res.map(|_| ())
}

fn run_sync_core_inner(
    service_root: &Path,
    source_mihomo: &Path,
    user_sid: &str,
    state: &mut ServiceStateFile,
) -> Result<(String, String), String> {
    let staging_dir = service_root.join("staging");
    let windivert_dir = service_root.join("windivert");
    ensure_protected_dir_elevated(&staging_dir, STAGING_DIR_SDDL)?;
    ensure_protected_dir_elevated(&windivert_dir, STAGING_DIR_SDDL)?;
    clear_dir_contents_no_reparse(&staging_dir)?;
    sweep_windivert_dir_whitelist(&windivert_dir)?;

    let stage_nonce = generate_random_hex(8)?;
    let staged_mihomo = staging_dir.join(format!("mihomo.{stage_nonce}.tmp"));
    let mihomo_sha256 =
        copy_and_hash_single_open(source_mihomo, &staged_mihomo, MAX_MIHOMO_PE_BYTES)?;
    let verify_res = (|| -> Result<String, String> {
        validate_pe_header_file(&staged_mihomo, PeArch::current())?;
        probe_mihomo_version_low_il(&staged_mihomo)
    })();
    let mihomo_version = match verify_res {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_file(&staged_mihomo);
            return Err(e);
        }
    };

    stop_service_and_wait_unlock(Duration::from_secs(6))?;

    let target_mihomo = service_root.join("mihomo.exe");
    let bin_sddl = service_binary_file_sddl(user_sid);
    atomic_move_and_lock(&staged_mihomo, &target_mihomo, &bin_sddl)?;

    // Preserve `auth.json` untouched; update only core metadata in `state.json`.
    state.mihomo_sha256 = mihomo_sha256.clone();
    state.mihomo_version = mihomo_version.clone();
    state.installed_at = Utc::now().to_rfc3339();
    let state_bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| format!("failed to serialize updated state.json: {e}"))?;
    let json_sddl = service_readable_json_sddl(user_sid);
    write_protected_file_atomic(&service_root.join("state.json"), &state_bytes, &json_sddl, true)?;

    start_existing_service_and_wait(Duration::from_secs(8))?;
    let _ = clear_dir_contents_no_reparse(&staging_dir);

    Ok((mihomo_version, mihomo_sha256))
}

/// Execute `--uninstall [--result-nonce <32hex>] [--result-file <path>]`.
pub fn run_uninstall(result_file: Option<&Path>, result_nonce: Option<&str>) -> Result<(), String> {
    if let Some(nonce) = result_nonce {
        if !validate_result_nonce(nonce) {
            return Err("invalid --result-nonce (expected 32 lowercase hex chars)".to_string());
        }
    }
    if !is_current_process_elevated() {
        return Err("--uninstall requires Administrator privileges".to_string());
    }

    // Pre-validate `--result-file` syntax & `%TEMP%` containment before mutating SCM.
    if let Some(rf) = result_file {
        prevalidate_uninstall_result_path(rf)?;
    }

    let res = run_uninstall_inner();

    let action_res = match &res {
        Ok(()) => HelperActionResult::success("uninstall", None, None),
        Err(e) => HelperActionResult::failure("uninstall", sanitize_uninstall_error(e)),
    };

    if let Some(nonce) = result_nonce {
        let write_res = write_uninstall_nonce_result(nonce, &action_res);
        if res.is_ok() {
            write_res?;
        }
    }

    if let Some(rf) = result_file {
        let write_res = write_uninstall_result_file_strict(rf, &action_res);
        if res.is_ok() {
            write_res?;
        }
    }

    res
}

fn sanitize_uninstall_error(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .take(256)
        .collect();
    cleaned.trim().to_string()
}

fn write_uninstall_nonce_result(nonce: &str, result: &HelperActionResult) -> Result<(), String> {
    if !validate_result_nonce(nonce) {
        return Err("invalid result nonce".to_string());
    }
    let service_root = production_service_root();
    let parent_catcloud = service_root
        .parent()
        .ok_or_else(|| "invalid production service root path".to_string())?;

    // Harden `%ProgramData%\CatCloud` with BA ownership + Protected DACL (AU:RX non-inheritable)
    // so cross-account Over-the-Shoulder UAC callers can read the sanitized uninstall result.
    ensure_protected_dir_elevated(parent_catcloud, UNINSTALL_PARENT_DIR_SDDL)?;

    // Clean stale `last-uninstall-result-*.json` markers under `%ProgramData%\CatCloud`.
    if let Ok(entries) = std::fs::read_dir(parent_catcloud) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str.starts_with("last-uninstall-result-") && name_str.ends_with(".json") {
                let _ = remove_entry_no_reparse(&entry.path());
            }
        }
    }

    let target_path = parent_catcloud.join(format!("last-uninstall-result-{nonce}.json"));
    let bytes = serde_json::to_vec_pretty(result)
        .map_err(|e| format!("failed to serialize uninstall HelperActionResult: {e}"))?;
    write_protected_file_atomic(&target_path, &bytes, UNINSTALL_RESULT_FILE_SDDL, true)
}

fn run_uninstall_inner() -> Result<(), String> {
    stop_service_and_wait_unlock(Duration::from_secs(6))?;
    // Best-effort stop of the WinDivert kernel driver service so `<service_root>\windivert\WinDivert64.sys`
    // is unlocked before directory removal.
    let _ = catcloud_windivert::stop_windivert_kernel_service();
    delete_scm_service_if_exists()?;

    let service_root = production_service_root();
    if service_root.exists() {
        let remove_res = remove_dir_tree_no_reparse(&service_root);
        if remove_res.is_err() && service_root.exists() {
            // When `--uninstall` is executed directly from `%ProgramData%\CatCloud\service\catcloud-service.exe`,
            // Windows keeps the running executable mapped so immediate deletion leaves self_exe + service_root.
            // Schedule reboot-time cleanup (self_exe first, then service_root) via MoveFileExW.
            let root_clean = strip_verbatim_prefix(&service_root);
            if let Ok(self_exe) = current_module_exe_path() {
                let self_clean = strip_verbatim_prefix(&self_exe);
                if paths_strictly_contained_ci(&self_clean, &root_clean) {
                    let self_w = os_to_wide_null(self_clean.as_os_str());
                    // SAFETY: Elevated process registering its own locked image for reboot deletion.
                    unsafe {
                        let _ = MoveFileExW(
                            self_w.as_ptr(),
                            std::ptr::null(),
                            MOVEFILE_DELAY_UNTIL_REBOOT,
                        );
                    }
                }
            }
            let root_w = os_to_wide_null(root_clean.as_os_str());
            // SAFETY: Elevated process registering `service_root` for reboot deletion after self_exe.
            unsafe {
                let _ = MoveFileExW(
                    root_w.as_ptr(),
                    std::ptr::null(),
                    MOVEFILE_DELAY_UNTIL_REBOOT,
                );
            }
        }
    }
    Ok(())
}

fn write_protected_action_result(
    service_root: &Path,
    user_sid: &str,
    nonce: &str,
    result: &HelperActionResult,
) -> Result<(), String> {
    if !validate_result_nonce(nonce) {
        return Err("invalid result nonce".to_string());
    }
    // Sweep older result markers inside the protected directory so unprivileged callers
    // (who only hold read permission) do not accumulate stale `last-result-*.json` files.
    if let Ok(entries) = std::fs::read_dir(service_root) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str.starts_with("last-result-") && name_str.ends_with(".json") {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    let path = service_root.join(format!("last-result-{nonce}.json"));
    let bytes = serde_json::to_vec_pretty(result)
        .map_err(|e| format!("failed to serialize HelperActionResult: {e}"))?;
    let sddl = service_readable_json_sddl(user_sid);
    write_protected_file_atomic(&path, &bytes, &sddl, true)
}

fn prevalidate_uninstall_result_path(path: &Path) -> Result<PathBuf, String> {
    let clean = strip_verbatim_prefix(path);
    let file_name = clean
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "uninstall --result-file has invalid filename".to_string())?;
    if !validate_uninstall_result_filename(file_name) {
        return Err(format!(
            "uninstall --result-file `{file_name}` must match ^catcloud-svc-result-[0-9a-f]{{32}}\\.json$"
        ));
    }

    let parent = clean
        .parent()
        .ok_or_else(|| "uninstall --result-file has no parent directory".to_string())?;
    let final_parent = verify_existing_path_no_reparse(parent)?;
    let final_temp = verify_existing_path_no_reparse(&std::env::temp_dir())?;

    if !paths_equal_ci(&final_parent, &final_temp)
        && !paths_strictly_contained_ci(&final_parent, &final_temp)
    {
        return Err(format!(
            "uninstall --result-file must reside strictly inside %TEMP% ({})",
            final_temp.display()
        ));
    }
    Ok(final_parent.join(file_name))
}

fn write_uninstall_result_file_strict(
    path: &Path,
    result: &HelperActionResult,
) -> Result<(), String> {
    let validated_path = prevalidate_uninstall_result_path(path)?;
    let final_temp = verify_existing_path_no_reparse(&std::env::temp_dir())?;
    let bytes = serde_json::to_vec_pretty(result)
        .map_err(|e| format!("failed to serialize uninstall result: {e}"))?;

    let wide = os_to_wide_null(validated_path.as_os_str());
    // SAFETY: `CREATE_NEW | FILE_FLAG_OPEN_REPARSE_POINT` prevents pre-planted symlink clobbering.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ,
            std::ptr::null(),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "CreateFileW(CREATE_NEW, {}) failed (win32_err={err})",
            validated_path.display()
        ));
    }
    let handle = OwnedHandle(raw);
    assert_handle_not_reparse(handle.0, &validated_path)?;
    let final_written = get_final_path_by_handle(handle.0)?;
    if !paths_strictly_contained_ci(&final_written, &final_temp) {
        return Err("uninstall result file resolved outside %TEMP%".to_string());
    }

    let mut file = unsafe { std::fs::File::from_raw_handle(handle.into_raw()) };
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("failed to write uninstall result file: {e}"))
}

fn copy_and_hash_single_open(src: &Path, dst: &Path, max_bytes: u64) -> Result<String, String> {
    let clean_src = verify_existing_path_no_reparse(src)?;
    let src_handle = open_path_no_reparse(&clean_src, GENERIC_READ, FILE_SHARE_READ, false)?;

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(src_handle.0, &mut info) } == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "GetFileInformationByHandle({}) failed (win32_err={err})",
            clean_src.display()
        ));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(format!(
            "source binary must be a regular file: {}",
            clean_src.display()
        ));
    }
    let size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
    if size == 0 || size > max_bytes {
        return Err(format!(
            "source binary {} size {size} exceeds limit {max_bytes}",
            clean_src.display()
        ));
    }

    let sd = crate::win_acl::OwnedSecurityDescriptor::from_sddl(STAGING_DIR_SDDL)?;
    let sa = sd.as_security_attributes();
    let dst_wide = os_to_wide_null(dst.as_os_str());
    let dst_raw = unsafe {
        CreateFileW(
            dst_wide.as_ptr(),
            GENERIC_WRITE,
            0,
            &sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    drop(sd);
    if dst_raw == INVALID_HANDLE_VALUE || dst_raw.is_null() {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "failed to create staging file {} (win32_err={err})",
            dst.display()
        ));
    }

    let mut src_file = unsafe { std::fs::File::from_raw_handle(src_handle.into_raw()) };
    let mut dst_file = unsafe { std::fs::File::from_raw_handle(dst_raw) };
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut copied: u64 = 0;

    let copy_res: Result<(), String> = (|| {
        loop {
            let n = src_file
                .read(&mut buf)
                .map_err(|e| format!("failed to read {}: {e}", clean_src.display()))?;
            if n == 0 {
                break;
            }
            copied = copied.saturating_add(n as u64);
            if copied > max_bytes {
                return Err(format!("source binary grew past {max_bytes} bytes"));
            }
            hasher.update(&buf[..n]);
            dst_file
                .write_all(&buf[..n])
                .map_err(|e| format!("failed to write {}: {e}", dst.display()))?;
        }
        dst_file
            .sync_all()
            .map_err(|e| format!("failed to flush {}: {e}", dst.display()))
    })();

    drop(src_file);
    drop(dst_file);

    if let Err(e) = copy_res {
        let _ = std::fs::remove_file(dst);
        return Err(e);
    }

    Ok(hex::encode(hasher.finalize()))
}

/// Build a minimal `CREATE_UNICODE_ENVIRONMENT` block for the Low IL `-v` probe containing
/// strictly `PATH=<SystemRoot>\System32`, `SystemRoot`, and `WINDIR`.
fn build_probe_minimal_environment_block() -> (Vec<u16>, PathBuf) {
    let sys_root = std::env::var("SystemRoot")
        .ok()
        .filter(|s| !s.is_empty() && !s.contains('\0'))
        .unwrap_or_else(|| r"C:\Windows".to_string());
    let windir = std::env::var("WINDIR")
        .ok()
        .filter(|s| !s.is_empty() && !s.contains('\0'))
        .unwrap_or_else(|| sys_root.clone());
    let sys32 = PathBuf::from(&sys_root).join("System32");
    let path_val = sys32.to_string_lossy().into_owned();

    // Sorted case-insensitively as required for Windows `CREATE_UNICODE_ENVIRONMENT` blocks.
    let entries = [
        ("PATH", path_val.as_str()),
        ("SystemRoot", sys_root.as_str()),
        ("WINDIR", windir.as_str()),
    ];
    let mut block: Vec<u16> = Vec::new();
    for (k, v) in entries {
        let line = format!("{k}={v}");
        block.extend(line.encode_utf16());
        block.push(0);
    }
    block.push(0);
    (block, sys32)
}

struct StagingAclRestoreGuard(Option<PathBuf>);
impl Drop for StagingAclRestoreGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            let _ = ensure_protected_dir_elevated(&dir, STAGING_DIR_SDDL);
        }
    }
}

/// Run `<staged_mihomo> -v` inside a hardened Low IL (`S-1-16-4096`) `DISABLE_MAX_PRIVILEGE` +
/// deny-only `BUILTIN\Administrators` restricted token, single-process Job Object
/// (`ActiveProcessLimit = 1`), and minimal `CREATE_UNICODE_ENVIRONMENT` block with a strict
/// 2-second timeout and 8 KiB output cap.
fn probe_mihomo_version_low_il(staged_mihomo: &Path) -> Result<String, String> {
    suppress_os_error_dialogs();

    // Temporarily grant current process user SID traverse-only (`FX`) on `staging\` and `FRFX`
    // on the single staged file so the restricted token (whose `BUILTIN\Administrators` group is
    // deny-only and `SeChangeNotifyPrivilege` is stripped) can traverse & execute it. Both ACLs
    // are restored unconditionally before returning.
    let cur_user_sid = current_process_user_sid_string()?;
    let alt_desktop = IsolatedProbeDesktop::create(&cur_user_sid).ok();
    let staging_parent = staged_mihomo.parent().map(Path::to_path_buf);
    if let Some(ref dir) = staging_parent {
        let temp_dir_sddl = probe_staging_dir_sddl(&cur_user_sid);
        ensure_protected_dir_elevated(dir, &temp_dir_sddl)?;
    }
    let _staging_restore = StagingAclRestoreGuard(staging_parent);

    let probe_file_sddl = probe_file_temp_sddl(&cur_user_sid);
    lock_existing_file_acl_ba(staged_mihomo, &probe_file_sddl)?;

    let mut cur_tok_raw: HANDLE = std::ptr::null_mut();
    let open_ok = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE
                | TOKEN_QUERY
                | TOKEN_ASSIGN_PRIMARY
                | TOKEN_ADJUST_DEFAULT
                | TOKEN_ADJUST_PRIVILEGES,
            &mut cur_tok_raw,
        )
    };
    if open_ok == 0 || cur_tok_raw.is_null() {
        let err = unsafe { GetLastError() };
        return Err(format!("OpenProcessToken for Low IL probe failed (win32_err={err})"));
    }
    let cur_tok = OwnedHandle(cur_tok_raw);

    // Strip `BUILTIN\Administrators` into deny-only (`SE_GROUP_USE_FOR_DENY_ONLY`) via SidsToDisable.
    // Per Win32 documentation, `Attributes` in `SidsToDisable` is ignored and kept 0.
    let ba_sid = create_well_known_sid(WinBuiltinAdministratorsSid)?;
    let disable_sids = [SID_AND_ATTRIBUTES {
        Sid: ba_sid.as_ptr() as PSID,
        Attributes: 0,
    }];

    let mut restricted_raw: HANDLE = std::ptr::null_mut();
    let rest_ok = unsafe {
        CreateRestrictedToken(
            cur_tok.0,
            DISABLE_MAX_PRIVILEGE,
            disable_sids.len() as u32,
            disable_sids.as_ptr(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
            &mut restricted_raw,
        )
    };
    if rest_ok == 0 || restricted_raw.is_null() {
        let err = unsafe { GetLastError() };
        return Err(format!("CreateRestrictedToken failed (win32_err={err})"));
    }
    let restricted_tok = OwnedHandle(restricted_raw);

    // Lower token integrity level strictly to Low IL (`S-1-16-4096`).
    let low_wide = to_wide_null(LOW_IL_SID);
    let mut low_sid: PSID = std::ptr::null_mut();
    if unsafe { ConvertStringSidToSidW(low_wide.as_ptr(), &mut low_sid) } == 0 || low_sid.is_null()
    {
        let err = unsafe { GetLastError() };
        return Err(format!("ConvertStringSidToSidW(Low IL) failed (win32_err={err})"));
    }
    let _low_sid_guard = OwnedLocalPtr(low_sid);

    let tml = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: low_sid,
            Attributes: SE_GROUP_INTEGRITY,
        },
    };
    let set_il_ok = unsafe {
        SetTokenInformation(
            restricted_tok.0,
            TokenIntegrityLevel,
            (&tml as *const TOKEN_MANDATORY_LABEL).cast(),
            std::mem::size_of::<TOKEN_MANDATORY_LABEL>() as u32,
        )
    };
    if set_il_ok == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "SetTokenInformation(TokenIntegrityLevel=Low) failed (win32_err={err})"
        ));
    }

    // Dedicated sandbox Job Object with ActiveProcessLimit = 1 (prevents child spawning).
    let job_raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if job_raw.is_null() {
        let err = unsafe { GetLastError() };
        return Err(format!("CreateJobObjectW(probe) failed (win32_err={err})"));
    }
    let job = SendHandle(job_raw);
    let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    ext.BasicLimitInformation.ActiveProcessLimit = 1;
    let set_ext_ok = unsafe {
        SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            (&ext as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if set_ext_ok == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "SetInformationJobObject(probe ExtendedLimit) failed (win32_err={err})"
        ));
    }
    let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: JOB_OBJECT_UILIMIT_ALL,
    };
    let set_ui_ok = unsafe {
        SetInformationJobObject(
            job.0,
            JobObjectBasicUIRestrictions,
            (&ui as *const JOBOBJECT_BASIC_UI_RESTRICTIONS).cast(),
            std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
        )
    };
    if set_ui_ok == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "SetInformationJobObject(probe UIRestrictions) failed (win32_err={err})"
        ));
    }

    // Anonymous stdout+stderr capture pipe.
    let pipe_sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 1,
    };
    let mut out_read_raw: HANDLE = std::ptr::null_mut();
    let mut out_write_raw: HANDLE = std::ptr::null_mut();
    if unsafe { CreatePipe(&mut out_read_raw, &mut out_write_raw, &pipe_sa, 8192) } == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!("CreatePipe(probe) failed (win32_err={err})"));
    }
    let out_read = OwnedHandle(out_read_raw);
    let out_write = OwnedHandle(out_write_raw);
    unsafe {
        let _ = SetHandleInformation(out_read.0, HANDLE_FLAG_INHERIT, 0);
    }

    let nul_sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 1,
    };
    let nul_wide = to_wide_null("NUL");
    let nul_in_raw = unsafe {
        CreateFileW(
            nul_wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &nul_sa,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    let nul_in = OwnedHandle(nul_in_raw);

    let (env_block, sys32_dir) = build_probe_minimal_environment_block();
    let clean_bin = strip_verbatim_prefix(staged_mihomo);
    let app_wide = os_to_wide_null(clean_bin.as_os_str());
    let cwd_wide = os_to_wide_null(sys32_dir.as_os_str());
    let mut cmd_buf = to_wide_null(&format!(
        "{} -v",
        quote_win32_arg(&clean_bin.to_string_lossy())
    ));

    let mut desktop_wide: Option<Vec<u16>> = alt_desktop
        .as_ref()
        .map(|d| to_wide_null(&d.desktop_spec));
    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    if let Some(ref mut desk_w) = desktop_wide {
        si.lpDesktop = desk_w.as_mut_ptr();
    }
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = if nul_in.is_valid() {
        nul_in.0
    } else {
        std::ptr::null_mut()
    };
    si.hStdOutput = out_write.0;
    si.hStdError = out_write.0;

    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        CreateProcessAsUserW(
            restricted_tok.0,
            app_wide.as_ptr(),
            cmd_buf.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            CREATE_SUSPENDED | DETACHED_PROCESS | CREATE_UNICODE_ENVIRONMENT,
            env_block.as_ptr().cast(),
            cwd_wide.as_ptr(),
            &si,
            &mut pi,
        )
    };
    drop(out_write);
    drop(nul_in);

    if ok == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "CreateProcessAsUserW(Low IL -v probe) failed (win32_err={err})"
        ));
    }
    let proc_h = OwnedHandle(pi.hProcess);
    let thread_h = OwnedHandle(pi.hThread);

    if unsafe { AssignProcessToJobObject(job.0, proc_h.0) } == 0 {
        let err = unsafe { GetLastError() };
        unsafe {
            let _ = TerminateProcess(proc_h.0, 1);
            let _ = TerminateJobObject(job.0, 1);
        }
        return Err(format!(
            "AssignProcessToJobObject(probe) failed (win32_err={err})"
        ));
    }
    if unsafe { ResumeThread(thread_h.0) } == u32::MAX {
        unsafe {
            let _ = TerminateJobObject(job.0, 1);
        }
        return Err("ResumeThread(probe) failed".to_string());
    }
    drop(thread_h);

    // Read output concurrently on a helper thread so the probe never deadlocks on a full pipe.
    let raw_read = out_read.into_raw() as usize;
    let reader_thread = std::thread::spawn(move || -> Vec<u8> {
        let mut f = unsafe { std::fs::File::from_raw_handle(raw_read as HANDLE) };
        let mut collected = Vec::with_capacity(512);
        let _ = std::io::Read::by_ref(&mut f)
            .take((MAX_VERSION_PROBE_OUTPUT_BYTES + 1) as u64)
            .read_to_end(&mut collected);
        collected
    });

    let wait_rc = unsafe { WaitForSingleObject(proc_h.0, 6000) };
    if wait_rc != WAIT_OBJECT_0 {
        unsafe {
            let _ = TerminateJobObject(job.0, 1);
        }
        drop(proc_h);
        let _ = reader_thread.join();
        drop(alt_desktop);
        let _ = lock_existing_file_acl_ba(staged_mihomo, STAGING_DIR_SDDL);
        return Err("Low IL mihomo -v probe timed out after 6 seconds".to_string());
    }
    let mut probe_exit_code: u32 = 0;
    let got_exit = unsafe { GetExitCodeProcess(proc_h.0, &mut probe_exit_code) } != 0;
    unsafe {
        let _ = TerminateJobObject(job.0, 0);
    }
    drop(proc_h);
    drop(alt_desktop);
    let _ = lock_existing_file_acl_ba(staged_mihomo, STAGING_DIR_SDDL);

    let output = reader_thread
        .join()
        .map_err(|_| "probe reader thread panicked".to_string())?;
    if got_exit && probe_exit_code != 0 {
        return Err(format!(
            "Low IL mihomo -v probe exited with code 0x{probe_exit_code:08X}"
        ));
    }
    if output.len() > MAX_VERSION_PROBE_OUTPUT_BYTES {
        return Err("mihomo -v probe output exceeded 8 KiB limit".to_string());
    }
    let text = String::from_utf8_lossy(&output);
    parse_mihomo_version_output(&text)
}

fn atomic_move_and_lock(src: &Path, dst: &Path, file_sddl: &str) -> Result<(), String> {
    const MAX_RETRIES: usize = 5;
    const RETRY_DELAY: Duration = Duration::from_millis(100);

    if dst.exists() {
        verify_existing_path_no_reparse(dst)?;
    }
    let src_w = os_to_wide_null(src.as_os_str());
    let dst_w = os_to_wide_null(dst.as_os_str());
    let mut moved = false;
    let mut last_err: u32 = 0;

    for attempt in 0..=MAX_RETRIES {
        let ok = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            moved = true;
            break;
        }
        last_err = unsafe { GetLastError() };
        if matches!(last_err, ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION)
            && attempt < MAX_RETRIES
        {
            std::thread::sleep(RETRY_DELAY);
            continue;
        }
        break;
    }

    if !moved {
        let _ = std::fs::remove_file(src);
        return Err(format!(
            "MoveFileExW({} -> {}) failed (win32_err={last_err})",
            src.display(),
            dst.display()
        ));
    }
    lock_existing_file_acl_ba(dst, file_sddl)
}

fn read_existing_valid_auth_token(auth_path: &Path) -> Option<String> {
    let raw = read_file_no_reparse_bounded(auth_path, 4096).ok()?;
    let parsed: ServiceAuthFile = serde_json::from_slice(&raw).ok()?;
    if is_valid_hex_token(&parsed.auth_token, AUTH_TOKEN_HEX_LEN) {
        Some(parsed.auth_token)
    } else {
        None
    }
}

fn query_service_status_process(svc: SC_HANDLE) -> Result<SERVICE_STATUS_PROCESS, String> {
    let mut ssp: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
    let mut bytes_needed: u32 = 0;
    let ok = unsafe {
        QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut bytes_needed,
        )
    };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!("QueryServiceStatusEx failed (win32_err={err})"));
    }
    Ok(ssp)
}

/// Stop existing `CatCloudHelperService` if installed/running and wait on the service process
/// `SYNCHRONIZE` handle so its executable image is completely unlocked before binary replacement.
fn stop_service_and_wait_unlock(timeout: Duration) -> Result<(), String> {
    let scm_raw = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS) };
    if scm_raw.is_null() {
        let err = unsafe { GetLastError() };
        return Err(format!("OpenSCManagerW failed (win32_err={err})"));
    }
    let scm = ScHandleGuard(scm_raw);

    let name_w = to_wide_null(HELPER_SERVICE_NAME);
    let svc_raw = unsafe { OpenServiceW(scm.0, name_w.as_ptr(), SERVICE_ALL_ACCESS) };
    if svc_raw.is_null() {
        let err = unsafe { GetLastError() };
        if err == ERROR_SERVICE_DOES_NOT_EXIST {
            return Ok(());
        }
        return Err(format!("OpenServiceW failed (win32_err={err})"));
    }
    let svc = ScHandleGuard(svc_raw);

    let ssp = query_service_status_process(svc.0)?;
    if ssp.dwCurrentState == SERVICE_STOPPED {
        return Ok(());
    }

    let proc_wait_handle = if ssp.dwProcessId != 0 {
        let h = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, ssp.dwProcessId) };
        if h.is_null() {
            None
        } else {
            Some(OwnedHandle(h))
        }
    } else {
        None
    };

    let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    let _ = unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut status) };

    let deadline = Instant::now() + timeout;
    if let Some(ref proc_h) = proc_wait_handle {
        let rem_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(u32::MAX as u128) as u32;
        if rem_ms > 0 {
            unsafe {
                let _ = WaitForSingleObject(proc_h.0, rem_ms);
            }
        }
    }

    while Instant::now() < deadline {
        if let Ok(cur) = query_service_status_process(svc.0) {
            if cur.dwCurrentState == SERVICE_STOPPED {
                return Ok(());
            }
        }
        std::thread::sleep(Duration::from_millis(120));
    }

    // Final check after loop.
    let final_ssp = query_service_status_process(svc.0)?;
    if final_ssp.dwCurrentState == SERVICE_STOPPED {
        Ok(())
    } else {
        Err(format!(
            "timed out waiting for {HELPER_SERVICE_NAME} to stop (state={})",
            final_ssp.dwCurrentState
        ))
    }
}

fn register_or_update_and_start_scm(target_service_exe: &Path) -> Result<(), String> {
    let scm_raw = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS) };
    if scm_raw.is_null() {
        let err = unsafe { GetLastError() };
        return Err(format!("OpenSCManagerW failed (win32_err={err})"));
    }
    let scm = ScHandleGuard(scm_raw);

    let name_w = to_wide_null(HELPER_SERVICE_NAME);
    let display_w = to_wide_null(HELPER_SERVICE_DISPLAY_NAME);
    let bin_cmd = format!(
        "\"{}\" --run-service",
        strip_verbatim_prefix(target_service_exe).display()
    );
    let bin_w = to_wide_null(&bin_cmd);

    let svc = {
        let existing = unsafe { OpenServiceW(scm.0, name_w.as_ptr(), SERVICE_ALL_ACCESS) };
        if !existing.is_null() {
            let guard = ScHandleGuard(existing);
            // Update existing service in place to avoid ERROR_SERVICE_MARKED_FOR_DELETE (1072).
            let ok = unsafe {
                ChangeServiceConfigW(
                    guard.0,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    bin_w.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    display_w.as_ptr(),
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                return Err(format!("ChangeServiceConfigW failed (win32_err={err})"));
            }
            guard
        } else {
            let created = unsafe {
                CreateServiceW(
                    scm.0,
                    name_w.as_ptr(),
                    display_w.as_ptr(),
                    SERVICE_ALL_ACCESS,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    bin_w.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            };
            if created.is_null() {
                let err = unsafe { GetLastError() };
                return Err(format!("CreateServiceW failed (win32_err={err})"));
            }
            ScHandleGuard(created)
        }
    };

    let mut desc_w = to_wide_null(HELPER_SERVICE_DESCRIPTION);
    let desc = SERVICE_DESCRIPTIONW {
        lpDescription: desc_w.as_mut_ptr(),
    };
    unsafe {
        let _ = ChangeServiceConfig2W(
            svc.0,
            SERVICE_CONFIG_DESCRIPTION,
            (&desc as *const SERVICE_DESCRIPTIONW).cast(),
        );
    }

    start_service_handle_and_wait(svc.0, Duration::from_secs(8))
}

fn start_existing_service_and_wait(timeout: Duration) -> Result<(), String> {
    let scm_raw = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS) };
    if scm_raw.is_null() {
        let err = unsafe { GetLastError() };
        return Err(format!("OpenSCManagerW failed (win32_err={err})"));
    }
    let scm = ScHandleGuard(scm_raw);
    let name_w = to_wide_null(HELPER_SERVICE_NAME);
    let svc_raw = unsafe { OpenServiceW(scm.0, name_w.as_ptr(), SERVICE_ALL_ACCESS) };
    if svc_raw.is_null() {
        let err = unsafe { GetLastError() };
        return Err(format!("OpenServiceW failed (win32_err={err})"));
    }
    let svc = ScHandleGuard(svc_raw);
    start_service_handle_and_wait(svc.0, timeout)
}

fn start_service_handle_and_wait(svc: SC_HANDLE, timeout: Duration) -> Result<(), String> {
    if unsafe { StartServiceW(svc, 0, std::ptr::null()) } == 0 {
        let err = unsafe { GetLastError() };
        // ERROR_SERVICE_ALREADY_RUNNING = 1056
        if err != 1056 {
            return Err(format!("StartServiceW failed (win32_err={err})"));
        }
    }

    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let ssp = query_service_status_process(svc)?;
        if ssp.dwCurrentState == SERVICE_RUNNING {
            return Ok(());
        }
        if ssp.dwCurrentState == SERVICE_STOPPED {
            return Err(format!(
                "service stopped unexpectedly during startup (exit_code={})",
                ssp.dwWin32ExitCode
            ));
        }
        std::thread::sleep(Duration::from_millis(120));
    }

    Err(format!(
        "timed out waiting for {HELPER_SERVICE_NAME} to reach SERVICE_RUNNING"
    ))
}

fn delete_scm_service_if_exists() -> Result<(), String> {
    let scm_raw = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS) };
    if scm_raw.is_null() {
        let err = unsafe { GetLastError() };
        return Err(format!("OpenSCManagerW failed (win32_err={err})"));
    }
    let scm = ScHandleGuard(scm_raw);
    let name_w = to_wide_null(HELPER_SERVICE_NAME);
    let svc_raw = unsafe { OpenServiceW(scm.0, name_w.as_ptr(), SERVICE_ALL_ACCESS) };
    if svc_raw.is_null() {
        let err = unsafe { GetLastError() };
        if err == ERROR_SERVICE_DOES_NOT_EXIST {
            return Ok(());
        }
        return Err(format!("OpenServiceW failed (win32_err={err})"));
    }
    let svc = ScHandleGuard(svc_raw);
    if unsafe { DeleteService(svc.0) } == 0 {
        let err = unsafe { GetLastError() };
        // ERROR_SERVICE_MARKED_FOR_DELETE = 1072 is idempotent for uninstall.
        if err != 1072 {
            return Err(format!("DeleteService failed (win32_err={err})"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::win_acl::OwnedSecurityDescriptor;

    #[test]
    fn all_production_install_sddl_strings_parse_cleanly_on_win32() {
        let sample_sid = "S-1-5-21-100-200-300-1001";
        let sddls = [
            ("STAGING_DIR_SDDL", STAGING_DIR_SDDL.to_string()),
            (
                "UNINSTALL_PARENT_DIR_SDDL",
                UNINSTALL_PARENT_DIR_SDDL.to_string(),
            ),
            (
                "UNINSTALL_RESULT_FILE_SDDL",
                UNINSTALL_RESULT_FILE_SDDL.to_string(),
            ),
            ("service_root_dir_sddl", service_root_dir_sddl(sample_sid)),
            (
                "service_binary_file_sddl",
                service_binary_file_sddl(sample_sid),
            ),
            (
                "service_readable_json_sddl",
                service_readable_json_sddl(sample_sid),
            ),
            ("probe_staging_dir_sddl", probe_staging_dir_sddl(sample_sid)),
            ("probe_file_temp_sddl", probe_file_temp_sddl(sample_sid)),
            ("probe_alt_desktop_sddl", probe_alt_desktop_sddl(sample_sid)),
        ];
        for (label, sddl) in sddls {
            assert!(
                !sddl.contains(";RX;"),
                "{label} must never use invalid icacls shorthand `RX`: {sddl}"
            );
            let sd = OwnedSecurityDescriptor::from_sddl(&sddl)
                .unwrap_or_else(|e| panic!("{label} failed Win32 SDDL parse (`{sddl}`): {e}"));
            sd.extract_dacl()
                .unwrap_or_else(|e| panic!("{label} failed DACL extraction: {e}"));
        }
    }

    #[test]
    fn isolated_probe_desktop_creates_and_restores_window_station() {
        let cur_sid = current_process_user_sid_string().expect("current user SID");
        let orig_ws = unsafe { GetProcessWindowStation() };
        let desktop = IsolatedProbeDesktop::create(&cur_sid)
            .expect("IsolatedProbeDesktop::create must succeed on Windows");
        assert!(
            desktop.desktop_spec.contains('\\'),
            "desktop_spec must include WindowStation\\Desktop: {}",
            desktop.desktop_spec
        );
        let after_ws = unsafe { GetProcessWindowStation() };
        assert_eq!(
            orig_ws, after_ws,
            "original process WindowStation must be restored immediately"
        );
        drop(desktop);
    }
}
