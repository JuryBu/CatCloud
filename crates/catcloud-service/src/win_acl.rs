//! Windows security primitives: DLL search-order hardening, SID verification, handle-level
//! reparse-point & UNC/remote-drive rejection, Protected DACL + Administrators ownership
//! enforcement, atomic protected file creation, and zero-race Named Pipe client verification.

#![cfg(windows)]

use crate::protocol::{generate_random_hex, validate_user_sid_syntax};
use std::ffi::{OsStr, c_void};
use std::io::Read;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::path::{Component, Path, PathBuf};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_INSUFFICIENT_BUFFER, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE, LocalFree, NO_ERROR,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    ConvertStringSidToSidW, GetSecurityInfo, SE_FILE_OBJECT, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACL, CheckTokenMembership, CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid,
    GROUP_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation, LookupAccountSidW,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSID, PSECURITY_DESCRIPTOR,
    SECURITY_ATTRIBUTES, SID_NAME_USE, SidTypeUser, TOKEN_ELEVATION, TOKEN_GROUPS, TOKEN_QUERY,
    TOKEN_USER, TokenElevation, TokenGroups, TokenUser, WELL_KNOWN_SID_TYPE,
    WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_NAME_NORMALIZED, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FileAttributeTagInfo, GetDriveTypeW, GetFileInformationByHandle, GetFileInformationByHandleEx,
    GetFinalPathNameByHandleW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    OPEN_EXISTING, READ_CONTROL, VOLUME_NAME_DOS, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX, SetErrorMode,
};
use windows_sys::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories, SetDllDirectoryW,
};
use windows_sys::Win32::System::Pipes::{
    GetNamedPipeClientProcessId, ImpersonateNamedPipeClient,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
};
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
use windows_sys::Win32::Security::RevertToSelf;

/// Win32 `DRIVE_UNKNOWN`.
pub const DRIVE_UNKNOWN: u32 = 0;
/// Win32 `DRIVE_NO_ROOT_DIR`.
pub const DRIVE_NO_ROOT_DIR: u32 = 1;
/// Win32 `DRIVE_REMOTE`.
pub const DRIVE_REMOTE: u32 = 4;
/// Win32 `IO_REPARSE_TAG_MOUNT_POINT`.
pub const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
/// Win32 `IO_REPARSE_TAG_SYMLINK`.
pub const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
/// Win32 `SE_GROUP_ENABLED`.
pub const SE_GROUP_ENABLED: u32 = 0x0000_0004;
/// Win32 `SDDL_REVISION_1`.
const SDDL_REVISION_1: u32 = 1;

/// Harden DLL loading search order at the very start of `main()`.
///
/// Restricts implicit DLL lookups strictly to `%SystemRoot%\System32` and removes the
/// current working directory from the search path to prevent DLL planting.
pub fn harden_dll_search_order() {
    let empty = to_wide_null("");
    // SAFETY: `LOAD_LIBRARY_SEARCH_SYSTEM32` is a documented flag and `empty` is NUL-terminated.
    unsafe {
        let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
        let _ = SetDllDirectoryW(empty.as_ptr());
    }
}

/// Suppress modal OS error dialogs (such as `0xC0000142` DLL init popups) for this process and
/// any spawned child processes that inherit the error mode.
pub fn suppress_os_error_dialogs() {
    // SAFETY: Standard Win32 process error mode flags.
    unsafe {
        let _ = SetErrorMode(
            SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX,
        );
    }
}

/// Convert a UTF-8 string slice into a NUL-terminated UTF-16 vector.
pub fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Convert an `OsStr` into a NUL-terminated UTF-16 vector.
pub fn os_to_wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// Strip Windows verbatim `\\?\` prefix for display or normalized comparisons.
pub fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

/// RAII wrapper around a Win32 kernel `HANDLE` that closes it automatically on drop.
pub struct OwnedHandle(pub HANDLE);

impl OwnedHandle {
    pub fn is_valid(&self) -> bool {
        !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE
    }

    /// Relinquish ownership and return the raw handle without closing it.
    pub fn into_raw(mut self) -> HANDLE {
        let h = self.0;
        self.0 = std::ptr::null_mut();
        h
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if self.is_valid() {
            // SAFETY: Valid owned Win32 kernel handle.
            unsafe {
                let _ = CloseHandle(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

/// Thread-safe RAII wrapper for kernel handles shared across threads (Jobs, Events, Processes).
pub struct SendHandle(pub HANDLE);

// SAFETY: Win32 kernel handles (Jobs, Events, Processes) are process-wide kernel objects safe
// to transfer or wait on across threads.
unsafe impl Send for SendHandle {}
unsafe impl Sync for SendHandle {}

impl SendHandle {
    pub fn is_valid(&self) -> bool {
        !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE
    }

    /// Relinquish ownership and return the raw handle without closing it.
    pub fn into_raw(mut self) -> HANDLE {
        let h = self.0;
        self.0 = std::ptr::null_mut();
        h
    }
}

impl Drop for SendHandle {
    fn drop(&mut self) {
        if self.is_valid() {
            // SAFETY: Valid owned Win32 kernel handle.
            unsafe {
                let _ = CloseHandle(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

/// RAII wrapper for Win32 `LocalAlloc`-backed pointers freed via `LocalFree`.
pub struct OwnedLocalPtr(pub *mut c_void);

impl Drop for OwnedLocalPtr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Pointer returned by a Win32 API documented to require `LocalFree`.
            unsafe {
                let _ = LocalFree(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

/// Owned Win32 `SECURITY_DESCRIPTOR` parsed from an SDDL string.
pub struct OwnedSecurityDescriptor {
    raw: PSECURITY_DESCRIPTOR,
}

impl OwnedSecurityDescriptor {
    pub fn from_sddl(sddl: &str) -> Result<Self, String> {
        let wide = to_wide_null(sddl);
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: Valid NUL-terminated UTF-16 SDDL string and valid out pointer.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed (win32_err={err})"
            ));
        }
        Ok(Self { raw: sd })
    }

    pub fn as_security_attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.raw,
            bInheritHandle: 0,
        }
    }

    pub fn extract_dacl(&self) -> Result<*const ACL, String> {
        let mut dacl_present: i32 = 0;
        let mut dacl_defaulted: i32 = 0;
        let mut p_dacl: *mut ACL = std::ptr::null_mut();
        // SAFETY: `self.raw` is a valid security descriptor owned by `self`.
        let ok = unsafe {
            GetSecurityDescriptorDacl(
                self.raw,
                &mut dacl_present,
                &mut p_dacl,
                &mut dacl_defaulted,
            )
        };
        if ok == 0 || dacl_present == 0 || p_dacl.is_null() {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "GetSecurityDescriptorDacl failed to extract DACL (win32_err={err})"
            ));
        }
        Ok(p_dacl as *const ACL)
    }
}

impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: Allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
            unsafe {
                let _ = LocalFree(self.raw);
            }
            self.raw = std::ptr::null_mut();
        }
    }
}

/// Allocate a binary buffer containing a well-known Windows SID (e.g. `BUILTIN\Administrators`).
pub fn create_well_known_sid(sid_type: WELL_KNOWN_SID_TYPE) -> Result<Vec<u8>, String> {
    let mut cb_sid: u32 = 128;
    let mut buf = vec![0u8; cb_sid as usize];
    // SAFETY: Valid writable SID buffer of length `cb_sid`.
    let ok = unsafe {
        CreateWellKnownSid(
            sid_type,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut cb_sid,
        )
    };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!("CreateWellKnownSid({sid_type}) failed (win32_err={err})"));
    }
    buf.truncate(cb_sid as usize);
    Ok(buf)
}

/// Return `true` when the current process runs with an elevated Administrators token.
pub fn is_current_process_elevated() -> bool {
    let mut token_raw: HANDLE = std::ptr::null_mut();
    // SAFETY: Query-only open of current process token.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_raw) };
    if ok == 0 || token_raw.is_null() {
        return false;
    }
    let token = OwnedHandle(token_raw);

    let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut ret_len: u32 = 0;
    // SAFETY: `elev` matches `TokenElevation` layout.
    let q_ok = unsafe {
        GetTokenInformation(
            token.0,
            TokenElevation,
            (&mut elev as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    if q_ok == 0 || elev.TokenIsElevated == 0 {
        return false;
    }

    let Ok(ba_sid) = create_well_known_sid(WinBuiltinAdministratorsSid) else {
        return false;
    };
    let mut is_member: i32 = 0;
    // SAFETY: `ba_sid` holds a valid SID produced by `CreateWellKnownSid`.
    let mem_ok = unsafe {
        CheckTokenMembership(
            std::ptr::null_mut(),
            ba_sid.as_ptr() as PSID,
            &mut is_member,
        )
    };
    mem_ok != 0 && is_member != 0
}

/// Strictly verify a Windows user SID both syntactically and semantically:
/// 1. Syntax check (`S-1-5-21-...`, RID `500` or `>= 1000`, zero SDDL metacharacters);
/// 2. `ConvertStringSidToSidW`;
/// 3. `LookupAccountSidW` requiring `peuse == SidTypeUser`;
/// 4. Canonical string roundtrip via `ConvertSidToStringSidW`.
pub fn verify_and_canonicalize_user_sid(sid_str: &str) -> Result<String, String> {
    if !validate_user_sid_syntax(sid_str) {
        return Err(format!("user SID `{sid_str}` failed strict syntax validation"));
    }

    let wide = to_wide_null(sid_str);
    let mut raw_sid: PSID = std::ptr::null_mut();
    // SAFETY: Valid NUL-terminated UTF-16 SID string.
    let ok = unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut raw_sid) };
    if ok == 0 || raw_sid.is_null() {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "ConvertStringSidToSidW failed for `{sid_str}` (win32_err={err})"
        ));
    }
    let _sid_guard = OwnedLocalPtr(raw_sid);

    // Two-pass LookupAccountSidW to confirm SidTypeUser.
    let mut name_len: u32 = 0;
    let mut domain_len: u32 = 0;
    let mut sid_use: SID_NAME_USE = 0;
    // SAFETY: Size-discovery call with null output buffers.
    unsafe {
        let _ = LookupAccountSidW(
            std::ptr::null(),
            raw_sid,
            std::ptr::null_mut(),
            &mut name_len,
            std::ptr::null_mut(),
            &mut domain_len,
            &mut sid_use,
        );
    }
    let err = unsafe { GetLastError() };
    if err != ERROR_INSUFFICIENT_BUFFER || name_len == 0 {
        return Err(format!(
            "LookupAccountSidW failed to resolve user account `{sid_str}` (win32_err={err})"
        ));
    }

    let mut name_buf = vec![0u16; name_len as usize];
    let mut domain_buf = vec![0u16; domain_len.max(1) as usize];
    // SAFETY: Output buffers are sized according to Win32 length query.
    let lookup_ok = unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            raw_sid,
            name_buf.as_mut_ptr(),
            &mut name_len,
            domain_buf.as_mut_ptr(),
            &mut domain_len,
            &mut sid_use,
        )
    };
    if lookup_ok == 0 {
        let e = unsafe { GetLastError() };
        return Err(format!(
            "LookupAccountSidW failed for `{sid_str}` (win32_err={e})"
        ));
    }
    if sid_use != SidTypeUser {
        return Err(format!(
            "SID `{sid_str}` is not a user account (SID_NAME_USE={sid_use}, expected SidTypeUser)"
        ));
    }

    // Canonicalize back to string via Win32 and re-verify syntax.
    let mut canonical_wide: *mut u16 = std::ptr::null_mut();
    // SAFETY: Valid binary SID owned by `_sid_guard`.
    let conv_ok = unsafe { ConvertSidToStringSidW(raw_sid, &mut canonical_wide) };
    if conv_ok == 0 || canonical_wide.is_null() {
        let e = unsafe { GetLastError() };
        return Err(format!("ConvertSidToStringSidW failed (win32_err={e})"));
    }
    let _str_guard = OwnedLocalPtr(canonical_wide.cast());

    // SAFETY: NUL-terminated UTF-16 string allocated by `ConvertSidToStringSidW`.
    let canonical = unsafe {
        let mut len = 0usize;
        while *canonical_wide.add(len) != 0 {
            len += 1;
            if len > 256 {
                return Err("canonical SID string exceeded 256 wide chars".to_string());
            }
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(canonical_wide, len))
    };

    if !validate_user_sid_syntax(&canonical) {
        return Err(format!(
            "canonicalized SID `{canonical}` failed strict syntax validation"
        ));
    }
    Ok(canonical)
}

/// Reject UNC paths, NT device namespaces, and remote network drives (`DRIVE_REMOTE`).
pub fn reject_remote_or_unc_path(path: &Path) -> Result<(), String> {
    let raw = path.to_string_lossy();
    if raw.starts_with(r"\\?\UNC\")
        || raw.starts_with(r"\\.\")
        || raw.starts_with(r"\??\")
        || (raw.starts_with(r"\\") && !raw.starts_with(r"\\?\"))
        || raw.starts_with("//")
    {
        return Err(format!("UNC or device path is forbidden: {}", path.display()));
    }

    let clean = strip_verbatim_prefix(path);
    let clean_s = clean.to_string_lossy();
    let bytes = clean_s.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || (bytes[2] != b'\\' && bytes[2] != b'/')
    {
        return Err(format!(
            "path must start with a local drive root (<X>:\\): {}",
            path.display()
        ));
    }

    let root = format!("{}:\\", bytes[0] as char);
    let root_wide = to_wide_null(&root);
    // SAFETY: NUL-terminated UTF-16 drive root string.
    let drive_type = unsafe { GetDriveTypeW(root_wide.as_ptr()) };
    if drive_type == DRIVE_REMOTE
        || drive_type == DRIVE_UNKNOWN
        || drive_type == DRIVE_NO_ROOT_DIR
    {
        return Err(format!(
            "drive `{root}` is remote or invalid (GetDriveTypeW={drive_type})"
        ));
    }
    Ok(())
}

/// Verify on an open Win32 file/directory handle that it is not a reparse point
/// (rejecting symlinks, mount points/junctions, and any other reparse tag).
pub fn assert_handle_not_reparse(handle: HANDLE, display: &Path) -> Result<(), String> {
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `handle` is an open Win32 file/directory handle.
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "GetFileInformationByHandle failed for {}: win32_err={err}",
            display.display()
        ));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(format!(
            "reparse point / symlink rejected at {}",
            display.display()
        ));
    }

    let mut tag_info: FILE_ATTRIBUTE_TAG_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: `FileAttributeTagInfo` matches `FILE_ATTRIBUTE_TAG_INFO`.
    let ex_ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileAttributeTagInfo,
            (&mut tag_info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    if ex_ok != 0 {
        if (tag_info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || tag_info.ReparseTag == IO_REPARSE_TAG_SYMLINK
            || tag_info.ReparseTag == IO_REPARSE_TAG_MOUNT_POINT
        {
            return Err(format!(
                "reparse tag 0x{:08X} rejected at {}",
                tag_info.ReparseTag,
                display.display()
            ));
        }
    }
    Ok(())
}

/// Resolve the normalized final filesystem path for an open Win32 handle.
pub fn get_final_path_by_handle(handle: HANDLE) -> Result<PathBuf, String> {
    let flags = VOLUME_NAME_DOS | FILE_NAME_NORMALIZED;
    // SAFETY: Query required UTF-16 buffer length.
    let needed = unsafe { GetFinalPathNameByHandleW(handle, std::ptr::null_mut(), 0, flags) };
    if needed == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "GetFinalPathNameByHandleW size query failed (win32_err={err})"
        ));
    }
    let mut buf = vec![0u16; (needed as usize) + 2];
    // SAFETY: Buffer is larger than `needed` wide characters.
    let written =
        unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, flags) };
    if written == 0 || (written as usize) >= buf.len() {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "GetFinalPathNameByHandleW failed (win32_err={err})"
        ));
    }
    let raw = String::from_utf16_lossy(&buf[..written as usize]);
    Ok(strip_verbatim_prefix(Path::new(&raw)))
}

/// Open an existing path with `FILE_FLAG_OPEN_REPARSE_POINT` and immediately reject reparse points.
pub fn open_path_no_reparse(
    path: &Path,
    desired_access: u32,
    share_mode: u32,
    is_dir: bool,
) -> Result<OwnedHandle, String> {
    reject_remote_or_unc_path(path)?;
    let wide = os_to_wide_null(path.as_os_str());
    let mut flags = FILE_FLAG_OPEN_REPARSE_POINT;
    if is_dir {
        flags |= FILE_FLAG_BACKUP_SEMANTICS;
    }
    // SAFETY: Valid NUL-terminated UTF-16 path.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            desired_access,
            share_mode,
            std::ptr::null(),
            OPEN_EXISTING,
            flags,
            std::ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "CreateFileW({}) failed (win32_err={err})",
            path.display()
        ));
    }
    let handle = OwnedHandle(raw);
    assert_handle_not_reparse(handle.0, path)?;
    Ok(handle)
}

/// Walk every existing component of `path` (from drive root downwards) using
/// `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT` to guarantee no symlink or
/// directory junction exists anywhere in the ancestor chain.
pub fn verify_ancestors_no_reparse(path: &Path) -> Result<(), String> {
    let clean = strip_verbatim_prefix(path);
    reject_remote_or_unc_path(&clean)?;

    let mut acc = PathBuf::new();
    for comp in clean.components() {
        match comp {
            Component::Prefix(p) => acc.push(p.as_os_str()),
            Component::RootDir => acc.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(format!(
                    "parent traversal (..) forbidden in path: {}",
                    path.display()
                ));
            }
            Component::Normal(seg) => {
                acc.push(seg);
                let wide = os_to_wide_null(acc.as_os_str());
                // SAFETY: Metadata-only open (`desired_access = 0`) with `OPEN_REPARSE_POINT`.
                let raw = unsafe {
                    CreateFileW(
                        wide.as_ptr(),
                        0,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        std::ptr::null(),
                        OPEN_EXISTING,
                        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                        std::ptr::null_mut(),
                    )
                };
                if raw == INVALID_HANDLE_VALUE || raw.is_null() {
                    // Component does not yet exist; remaining descendants cannot exist either.
                    break;
                }
                let h = OwnedHandle(raw);
                assert_handle_not_reparse(h.0, &acc)?;
            }
        }
    }
    Ok(())
}

/// Verify that `path` exists, that neither `path` nor any ancestor is a reparse point or on a
/// remote drive, and return its authoritative `GetFinalPathNameByHandleW` normalized path.
pub fn verify_existing_path_no_reparse(path: &Path) -> Result<PathBuf, String> {
    let clean = strip_verbatim_prefix(path);
    reject_remote_or_unc_path(&clean)?;
    verify_ancestors_no_reparse(&clean)?;

    let handle = open_path_no_reparse(
        &clean,
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        true,
    )?;
    let final_path = get_final_path_by_handle(handle.0)?;
    reject_remote_or_unc_path(&final_path)?;
    Ok(final_path)
}

/// Apply `BUILTIN\Administrators` Owner & Group plus a Protected DACL onto an open file or
/// directory handle (`SetSecurityInfo`), eliminating pre-squatted `WRITE_DAC` escalation.
pub fn apply_handle_security_ba_owner(handle: HANDLE, sddl: &str) -> Result<(), String> {
    let sd = OwnedSecurityDescriptor::from_sddl(sddl)?;
    let p_dacl = sd.extract_dacl()?;
    let ba_sid = create_well_known_sid(WinBuiltinAdministratorsSid)?;

    let sec_info = OWNER_SECURITY_INFORMATION
        | GROUP_SECURITY_INFORMATION
        | DACL_SECURITY_INFORMATION
        | PROTECTED_DACL_SECURITY_INFORMATION;

    // SAFETY: `handle`, `ba_sid`, and `p_dacl` (backed by `sd`) remain valid for the duration.
    let rc = unsafe {
        SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            sec_info,
            ba_sid.as_ptr() as PSID,
            ba_sid.as_ptr() as PSID,
            p_dacl,
            std::ptr::null(),
        )
    };
    drop(sd);
    if rc != NO_ERROR {
        return Err(format!(
            "SetSecurityInfo(BA owner + protected DACL) failed (win32_err={rc})"
        ));
    }
    Ok(())
}

/// Return the canonical Windows SID string (e.g. `S-1-5-21-...` or `S-1-5-18`) of the
/// current process token's `TokenUser`.
pub fn current_process_user_sid_string() -> Result<String, String> {
    let mut token_raw: HANDLE = std::ptr::null_mut();
    // SAFETY: Query-only open of current process token.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_raw) };
    if ok == 0 || token_raw.is_null() {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "OpenProcessToken(current user SID) failed (win32_err={err})"
        ));
    }
    let token = OwnedHandle(token_raw);

    let (user_buf, user_bytes) = query_token_info_aligned(token.0, TokenUser)?;
    if user_bytes < std::mem::size_of::<TOKEN_USER>() {
        return Err("truncated TokenUser buffer for current process".to_string());
    }
    // SAFETY: `user_buf` is pointer-aligned and populated by `GetTokenInformation(TokenUser)`.
    let token_user = unsafe { &*(user_buf.as_ptr() as *const TOKEN_USER) };
    let user_sid = token_user.User.Sid;
    if user_sid.is_null() {
        return Err("current process TokenUser SID is null".to_string());
    }

    let mut canonical_wide: *mut u16 = std::ptr::null_mut();
    // SAFETY: Valid binary SID pointer backed by `user_buf`.
    if unsafe { ConvertSidToStringSidW(user_sid, &mut canonical_wide) } == 0
        || canonical_wide.is_null()
    {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "ConvertSidToStringSidW(current user) failed (win32_err={err})"
        ));
    }
    let _str_guard = OwnedLocalPtr(canonical_wide.cast());

    // SAFETY: NUL-terminated UTF-16 string allocated by `ConvertSidToStringSidW`.
    unsafe {
        let mut len = 0usize;
        while *canonical_wide.add(len) != 0 {
            len += 1;
            if len > 256 {
                return Err("current user SID string exceeded 256 wide chars".to_string());
            }
        }
        Ok(String::from_utf16_lossy(std::slice::from_raw_parts(
            canonical_wide,
            len,
        )))
    }
}

/// Verify on a non-reparse file handle (`FILE_FLAG_OPEN_REPARSE_POINT`) via
/// `GetSecurityInfo(OWNER_SECURITY_INFORMATION)` that the file's Owner SID strictly equals
/// `BUILTIN\Administrators` or `LocalSystem (S-1-5-18)`.
pub fn is_file_owner_ba_or_sy(path: &Path) -> Result<bool, String> {
    let clean = strip_verbatim_prefix(path);
    verify_ancestors_no_reparse(&clean)?;

    let handle = open_path_no_reparse(
        &clean,
        READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        false,
    )?;

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `handle` is an open non-reparse Win32 handle.
    if unsafe { GetFileInformationByHandle(handle.0, &mut info) } == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "GetFileInformationByHandle({}) failed (win32_err={err})",
            clean.display()
        ));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(format!(
            "expected regular file for owner check, got directory: {}",
            clean.display()
        ));
    }

    let mut owner_sid: PSID = std::ptr::null_mut();
    let mut sd_raw: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: Queries owner SID from open file handle; returned `sd_raw` is freed via `LocalFree`.
    let rc = unsafe {
        GetSecurityInfo(
            handle.0,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner_sid,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd_raw,
        )
    };
    if rc != NO_ERROR || sd_raw.is_null() {
        return Err(format!(
            "GetSecurityInfo(OWNER_SECURITY_INFORMATION, {}) failed (win32_err={rc})",
            clean.display()
        ));
    }
    let _sd_guard = OwnedLocalPtr(sd_raw);

    if owner_sid.is_null() {
        return Ok(false);
    }

    let ba_sid = create_well_known_sid(WinBuiltinAdministratorsSid)?;
    let sy_sid = create_well_known_sid(WinLocalSystemSid)?;
    // SAFETY: `owner_sid` is backed by `_sd_guard`; `ba_sid` and `sy_sid` are valid well-known SIDs.
    let is_privileged = unsafe {
        EqualSid(owner_sid, ba_sid.as_ptr() as PSID) != 0
            || EqualSid(owner_sid, sy_sid.as_ptr() as PSID) != 0
    };
    Ok(is_privileged)
}

fn assert_handle_is_directory(handle: HANDLE, display: &Path) -> Result<(), String> {
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `handle` is an open Win32 handle.
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "GetFileInformationByHandle({}) failed (win32_err={err})",
            display.display()
        ));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        return Err(format!(
            "expected directory, found regular file at {}",
            display.display()
        ));
    }
    Ok(())
}

/// Ensure directory `dir` exists without following any reparse point — creating missing levels
/// directly with `CreateDirectoryW` + Protected DACL `SECURITY_ATTRIBUTES` (zero unprotected
/// window) — then force its Owner/Group to `BUILTIN\Administrators` and apply Protected DACL
/// `sddl` via handle-level `SetSecurityInfo`.
pub fn ensure_protected_dir_elevated(dir: &Path, sddl: &str) -> Result<(), String> {
    let clean = strip_verbatim_prefix(dir);
    verify_ancestors_no_reparse(&clean)?;

    let sd = OwnedSecurityDescriptor::from_sddl(sddl)?;
    let sa = sd.as_security_attributes();

    // Create missing directory levels incrementally using CreateDirectoryW(&sa) so newly created
    // directories are protected at the exact instant of creation.
    let mut acc = PathBuf::new();
    for comp in clean.components() {
        match comp {
            Component::Prefix(p) => acc.push(p.as_os_str()),
            Component::RootDir => acc.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(format!("parent traversal forbidden: {}", dir.display()));
            }
            Component::Normal(seg) => {
                acc.push(seg);
                if !acc.exists() {
                    let wide = os_to_wide_null(acc.as_os_str());
                    // SAFETY: Valid UTF-16 path and `SECURITY_ATTRIBUTES` backed by `sd`.
                    let created = unsafe { CreateDirectoryW(wide.as_ptr(), &sa) };
                    if created == 0 {
                        let err = unsafe { GetLastError() };
                        if err != ERROR_ALREADY_EXISTS {
                            return Err(format!(
                                "CreateDirectoryW({}) failed (win32_err={err})",
                                acc.display()
                            ));
                        }
                    }
                }
                let h = open_path_no_reparse(
                    &acc,
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    true,
                )?;
                assert_handle_is_directory(h.0, &acc)?;
                drop(h);
            }
        }
    }
    drop(sd);

    let sec_handle = open_path_no_reparse(
        &clean,
        READ_CONTROL | WRITE_DAC | WRITE_OWNER,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        true,
    )?;
    assert_handle_is_directory(sec_handle.0, &clean)?;
    apply_handle_security_ba_owner(sec_handle.0, sddl)
}

/// Ensure directory `dir` exists without following any reparse point (for unprivileged test mode).
pub fn ensure_dir_no_reparse_unprivileged(dir: &Path) -> Result<(), String> {
    let clean = strip_verbatim_prefix(dir);
    verify_ancestors_no_reparse(&clean)?;
    std::fs::create_dir_all(&clean)
        .map_err(|e| format!("failed to create test directory {}: {e}", clean.display()))?;
    let _ = verify_existing_path_no_reparse(&clean)?;
    Ok(())
}

/// Atomically create a new file with `SECURITY_ATTRIBUTES` set at creation time (zero unprotected
/// window), optionally lock `BUILTIN\Administrators` ownership on the open handle, flush bytes,
/// and atomically rename into `target_path` via `MoveFileExW`.
pub fn write_protected_file_atomic(
    target_path: &Path,
    bytes: &[u8],
    sddl: &str,
    enforce_ba_owner: bool,
) -> Result<(), String> {
    let clean = strip_verbatim_prefix(target_path);
    let parent = clean
        .parent()
        .ok_or_else(|| format!("target path has no parent directory: {}", clean.display()))?;
    verify_existing_path_no_reparse(parent)?;
    verify_ancestors_no_reparse(&clean)?;

    let sd = OwnedSecurityDescriptor::from_sddl(sddl)?;
    let sa = sd.as_security_attributes();

    let nonce = generate_random_hex(8)?;
    let file_name = clean
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_path = parent.join(format!(".{file_name}.{nonce}.tmp"));
    let tmp_wide = os_to_wide_null(tmp_path.as_os_str());

    let access = if enforce_ba_owner {
        GENERIC_WRITE | READ_CONTROL | WRITE_DAC | WRITE_OWNER
    } else {
        GENERIC_WRITE
    };

    // SAFETY: Valid UTF-16 temp path and `SECURITY_ATTRIBUTES` backed by `sd`.
    let raw = unsafe {
        CreateFileW(
            tmp_wide.as_ptr(),
            access,
            0,
            &sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    drop(sd);
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "CreateFileW(CREATE_NEW, {}) failed (win32_err={err})",
            tmp_path.display()
        ));
    }

    let handle = OwnedHandle(raw);
    if let Err(e) = assert_handle_not_reparse(handle.0, &tmp_path) {
        drop(handle);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    if enforce_ba_owner {
        if let Err(e) = apply_handle_security_ba_owner(handle.0, sddl) {
            drop(handle);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
    }

    // Transfer raw handle into `std::fs::File` for safe buffered write + FlushFileBuffers.
    let mut file = unsafe { std::fs::File::from_raw_handle(handle.into_raw()) };
    if let Err(e) = std::io::Write::write_all(&mut file, bytes).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to write protected file {}: {e}",
            clean.display()
        ));
    }
    drop(file);

    // Ensure destination (if already present) is not a reparse point before replacing.
    if clean.exists() {
        if let Err(e) = verify_existing_path_no_reparse(&clean) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
    }

    let dst_wide = os_to_wide_null(clean.as_os_str());
    // SAFETY: Both paths are NUL-terminated UTF-16 strings in the same directory.
    let moved = unsafe {
        MoveFileExW(
            tmp_wide.as_ptr(),
            dst_wide.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if moved == 0 {
        let err = unsafe { GetLastError() };
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!(
            "MoveFileExW({} -> {}) failed (win32_err={err})",
            tmp_path.display(),
            clean.display()
        ));
    }
    Ok(())
}

/// Apply `BA` owner + Protected DACL onto an already-existing non-reparse regular file.
pub fn lock_existing_file_acl_ba(path: &Path, sddl: &str) -> Result<(), String> {
    let clean = strip_verbatim_prefix(path);
    verify_existing_path_no_reparse(&clean)?;
    let handle = open_path_no_reparse(
        &clean,
        READ_CONTROL | WRITE_DAC | WRITE_OWNER,
        FILE_SHARE_READ,
        false,
    )?;
    apply_handle_security_ba_owner(handle.0, sddl)
}

/// Safely open a regular file with `FILE_FLAG_OPEN_REPARSE_POINT`, verify no reparse points in its
/// ancestor chain or handle, enforce `<= max_bytes`, and read its contents in one open.
pub fn read_file_no_reparse_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let clean = strip_verbatim_prefix(path);
    verify_existing_path_no_reparse(&clean)?;

    let handle = open_path_no_reparse(&clean, GENERIC_READ, FILE_SHARE_READ, false)?;

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `handle` is an open file handle.
    if unsafe { GetFileInformationByHandle(handle.0, &mut info) } == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "GetFileInformationByHandle({}) failed (win32_err={err})",
            clean.display()
        ));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(format!(
            "expected a regular file, got directory: {}",
            clean.display()
        ));
    }
    let file_size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
    if file_size > max_bytes as u64 {
        return Err(format!(
            "file {} size {file_size} exceeds limit {max_bytes} bytes",
            clean.display()
        ));
    }

    let file = unsafe { std::fs::File::from_raw_handle(handle.into_raw()) };
    let mut out = Vec::with_capacity((file_size as usize).min(64 * 1024));
    file.take((max_bytes as u64) + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("failed to read {}: {e}", clean.display()))?;
    if out.len() > max_bytes {
        return Err(format!(
            "file {} grew past limit {max_bytes} bytes during read",
            clean.display()
        ));
    }
    Ok(out)
}

/// Build the strict Named Pipe SDDL granting `0x0012019b` (read/write without
/// `FILE_CREATE_PIPE_INSTANCE = 0x0004`) exclusively to `authorized_user_sid`, plus `SY` and `BA`.
pub fn build_pipe_sddl(
    authorized_user_sid: &str,
    include_mandatory_label: bool,
) -> Result<String, String> {
    if !validate_user_sid_syntax(authorized_user_sid) {
        return Err("authorized_user_sid failed syntax check for pipe SDDL".to_string());
    }
    if include_mandatory_label {
        Ok(format!(
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019b;;;{authorized_user_sid})S:(ML;;NW;;;ME)"
        ))
    } else {
        Ok(format!(
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019b;;;{authorized_user_sid})"
        ))
    }
}

/// RAII guard guaranteeing `RevertToSelf()` executes immediately after `OpenThreadToken`.
///
/// If reverting impersonation ever fails, the process aborts immediately so the service thread
/// can never continue running with a leaked impersonation context.
struct RevertToSelfGuard {
    active: bool,
}

impl RevertToSelfGuard {
    fn new() -> Self {
        Self { active: true }
    }
}

impl Drop for RevertToSelfGuard {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            // SAFETY: Paired strictly with a successful `ImpersonateNamedPipeClient` on this thread.
            let ok = unsafe { RevertToSelf() };
            if ok == 0 {
                // Unrecoverable security invariant breach: abort immediately.
                std::process::abort();
            }
        }
    }
}

fn query_token_info_aligned(token: HANDLE, info_class: i32) -> Result<(Vec<usize>, usize), String> {
    let mut needed: u32 = 0;
    // SAFETY: Size-query pass.
    unsafe {
        let _ = GetTokenInformation(token, info_class, std::ptr::null_mut(), 0, &mut needed);
    }
    let err = unsafe { GetLastError() };
    if needed == 0 || (err != ERROR_INSUFFICIENT_BUFFER && err != NO_ERROR) {
        return Err(format!(
            "GetTokenInformation({info_class}) size query failed (win32_err={err})"
        ));
    }
    let byte_len = needed as usize;
    let word_size = std::mem::size_of::<usize>();
    let word_count = byte_len.div_ceil(word_size);
    let mut buf = vec![0usize; word_count];
    let mut actual: u32 = 0;
    // SAFETY: Output buffer is pointer-aligned (`usize`) and at least `needed` bytes long.
    let ok = unsafe {
        GetTokenInformation(
            token,
            info_class,
            buf.as_mut_ptr().cast(),
            needed,
            &mut actual,
        )
    };
    if ok == 0 {
        let e = unsafe { GetLastError() };
        return Err(format!(
            "GetTokenInformation({info_class}) failed (win32_err={e})"
        ));
    }
    Ok((buf, (actual as usize).min(word_count * word_size)))
}

/// Zero-race Named Pipe client identity verification:
/// 1. Reads client PID via `GetNamedPipeClientProcessId`;
/// 2. Calls `ImpersonateNamedPipeClient` -> `OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE)`
///    -> immediately drops the RAII `RevertToSelfGuard`;
/// 3. Permits exclusively:
///    - `TokenUser == authorized_user_sid` (binary `EqualSid`),
///    - `TokenUser == LocalSystem (S-1-5-18)`, or
///    - Elevated Administrators (`TokenElevation != 0` and enabled `BUILTIN\Administrators` group).
pub fn verify_pipe_client_identity(
    pipe_handle: HANDLE,
    authorized_user_sid: &str,
) -> Result<u32, String> {
    if !validate_user_sid_syntax(authorized_user_sid) {
        return Err("invalid authorized_user_sid configured on pipe server".to_string());
    }

    let mut client_pid: u32 = 0;
    // SAFETY: Valid connected Named Pipe server handle.
    if unsafe { GetNamedPipeClientProcessId(pipe_handle, &mut client_pid) } == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "GetNamedPipeClientProcessId failed (win32_err={err})"
        ));
    }

    // SAFETY: Impersonate only long enough to capture the thread token handle.
    if unsafe { ImpersonateNamedPipeClient(pipe_handle) } == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "ImpersonateNamedPipeClient failed (win32_err={err})"
        ));
    }
    let imp_guard = RevertToSelfGuard::new();

    let mut token_raw: HANDLE = std::ptr::null_mut();
    // SAFETY: `OpenAsSelf = 1 (TRUE)` ensures the service's own security context opens the token.
    let open_ok = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token_raw) };
    let open_err = if open_ok == 0 {
        unsafe { GetLastError() }
    } else {
        0
    };

    // Unconditionally revert impersonation BEFORE inspecting token contents.
    drop(imp_guard);

    if open_ok == 0 || token_raw.is_null() {
        return Err(format!(
            "OpenThreadToken failed after impersonation (win32_err={open_err})"
        ));
    }
    let token = OwnedHandle(token_raw);

    // Prepare expected binary SIDs.
    let wide_auth_sid = to_wide_null(authorized_user_sid);
    let mut auth_sid_raw: PSID = std::ptr::null_mut();
    // SAFETY: `authorized_user_sid` passed strict syntax validation above.
    if unsafe { ConvertStringSidToSidW(wide_auth_sid.as_ptr(), &mut auth_sid_raw) } == 0
        || auth_sid_raw.is_null()
    {
        return Err("failed to convert authorized_user_sid to binary SID".to_string());
    }
    let _auth_sid_guard = OwnedLocalPtr(auth_sid_raw);

    let system_sid = create_well_known_sid(WinLocalSystemSid)?;
    let admins_sid = create_well_known_sid(WinBuiltinAdministratorsSid)?;

    // 1. Check TokenUser against authorized_user_sid or LocalSystem.
    let (user_buf, user_bytes) = query_token_info_aligned(token.0, TokenUser)?;
    if user_bytes < std::mem::size_of::<TOKEN_USER>() {
        return Err("truncated TokenUser buffer".to_string());
    }
    // SAFETY: `user_buf` is pointer-aligned and populated by `GetTokenInformation(TokenUser)`.
    let token_user = unsafe { &*(user_buf.as_ptr() as *const TOKEN_USER) };
    let client_user_sid = token_user.User.Sid;
    if client_user_sid.is_null() {
        return Err("client TokenUser SID is null".to_string());
    }

    // SAFETY: All SIDs are valid Windows SID pointers.
    let matches_user_or_system = unsafe {
        EqualSid(client_user_sid, auth_sid_raw) != 0
            || EqualSid(client_user_sid, system_sid.as_ptr() as PSID) != 0
    };
    if matches_user_or_system {
        return Ok(client_pid);
    }

    // 2. Otherwise allow only elevated Administrators (`TokenElevation != 0` + enabled BA group).
    let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut ret_len: u32 = 0;
    let elev_ok = unsafe {
        GetTokenInformation(
            token.0,
            TokenElevation,
            (&mut elev as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    if elev_ok != 0 && elev.TokenIsElevated != 0 {
        let (groups_buf, groups_bytes) = query_token_info_aligned(token.0, TokenGroups)?;
        if groups_bytes >= std::mem::size_of::<TOKEN_GROUPS>() {
            // SAFETY: `groups_buf` is pointer-aligned and populated by `GetTokenInformation(TokenGroups)`.
            let tg = unsafe { &*(groups_buf.as_ptr() as *const TOKEN_GROUPS) };
            let count = tg.GroupCount as usize;
            let header_size = std::mem::offset_of!(TOKEN_GROUPS, Groups);
            let elem_size = std::mem::size_of::<windows_sys::Win32::Security::SID_AND_ATTRIBUTES>();
            if header_size.saturating_add(count.saturating_mul(elem_size)) <= groups_bytes {
                let slice = unsafe {
                    std::slice::from_raw_parts(tg.Groups.as_ptr(), count)
                };
                for g in slice {
                    if !g.Sid.is_null()
                        && (g.Attributes & SE_GROUP_ENABLED) != 0
                        && unsafe { EqualSid(g.Sid, admins_sid.as_ptr() as PSID) } != 0
                    {
                        return Ok(client_pid);
                    }
                }
            }
        }
    }

    Err("Named Pipe client SID is not authorized".to_string())
}

/// Case-insensitive path containment check on Windows: returns `true` only when `candidate`
/// is strictly inside `base_dir` (and not equal to `base_dir`).
pub fn paths_strictly_contained_ci(candidate: &Path, base_dir: &Path) -> bool {
    let cand_norm = strip_verbatim_prefix(candidate);
    let base_norm = strip_verbatim_prefix(base_dir);
    let cand_comps: Vec<Component<'_>> = cand_norm.components().collect();
    let base_comps: Vec<Component<'_>> = base_norm.components().collect();
    if base_comps.is_empty() || cand_comps.len() <= base_comps.len() {
        return false;
    }
    base_comps
        .iter()
        .zip(cand_comps.iter())
        .all(|(b, c)| comp_eq_ci(b, c))
}

/// Case-insensitive normalized path equality check on Windows.
pub fn paths_equal_ci(a: &Path, b: &Path) -> bool {
    let a_norm = strip_verbatim_prefix(a);
    let b_norm = strip_verbatim_prefix(b);
    let a_comps: Vec<Component<'_>> = a_norm.components().collect();
    let b_comps: Vec<Component<'_>> = b_norm.components().collect();
    if a_comps.is_empty() || a_comps.len() != b_comps.len() {
        return false;
    }
    a_comps.iter().zip(b_comps.iter()).all(|(x, y)| comp_eq_ci(x, y))
}

fn comp_eq_ci(a: &Component<'_>, b: &Component<'_>) -> bool {
    match (a, b) {
        (Component::Normal(x), Component::Normal(y)) => {
            x.to_string_lossy().eq_ignore_ascii_case(&y.to_string_lossy())
        }
        (Component::Prefix(x), Component::Prefix(y)) => x
            .as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&y.as_os_str().to_string_lossy()),
        _ => a == b,
    }
}

/// Remove a regular non-reparse file, clearing the read-only attribute if needed.
pub fn remove_file_clearing_readonly(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(first_err) => {
            if let Ok(meta) = std::fs::symlink_metadata(path) {
                if !meta.file_type().is_symlink() && meta.permissions().readonly() {
                    let mut perms = meta.permissions();
                    perms.set_readonly(false);
                    let _ = std::fs::set_permissions(path, perms);
                    if std::fs::remove_file(path).is_ok() {
                        return Ok(());
                    }
                }
            }
            Err(format!("remove_file({}) failed: {first_err}", path.display()))
        }
    }
}

/// Inspect a filesystem entry without following reparse points.
/// Returns `Ok(Some((is_reparse, is_dir)))` if the entry exists, or `Ok(None)` if it vanished.
pub fn probe_entry_no_reparse(path: &Path) -> Result<Option<(bool, bool)>, String> {
    let clean = strip_verbatim_prefix(path);
    let wide = os_to_wide_null(clean.as_os_str());
    // SAFETY: Metadata-only open (`desired_access = 0`) with `FILE_FLAG_OPEN_REPARSE_POINT`.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return Ok(None);
    }
    let h = OwnedHandle(raw);
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let is_dir = if unsafe { GetFileInformationByHandle(h.0, &mut info) } != 0 {
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
    } else {
        false
    };
    let is_reparse = assert_handle_not_reparse(h.0, &clean).is_err();
    Ok(Some((is_reparse, is_dir)))
}

/// Remove a single child entry (file, directory, symlink, or junction) without ever following
/// reparse points.
pub fn remove_entry_no_reparse(path: &Path) -> Result<(), String> {
    let Some((is_reparse, is_dir)) = probe_entry_no_reparse(path)? else {
        return Ok(());
    };
    if is_reparse {
        if is_dir {
            std::fs::remove_dir(path)
                .map_err(|e| format!("remove_dir(reparse {}) failed: {e}", path.display()))
        } else {
            std::fs::remove_file(path)
                .map_err(|e| format!("remove_file(reparse {}) failed: {e}", path.display()))
        }
    } else if is_dir {
        remove_dir_tree_no_reparse(path)
    } else {
        remove_file_clearing_readonly(path)
    }
}

/// Remove every file and subdirectory directly inside `dir` (keeping `dir` itself and its ACL),
/// refusing to follow any reparse point or junction.
pub fn clear_dir_contents_no_reparse(dir: &Path) -> Result<(), String> {
    let clean = strip_verbatim_prefix(dir);
    let _ = verify_existing_path_no_reparse(&clean)?;
    let entries = std::fs::read_dir(&clean)
        .map_err(|e| format!("read_dir({}) failed: {e}", clean.display()))?;
    let mut first_err: Option<String> = None;
    for entry in entries.flatten() {
        if let Err(e) = remove_entry_no_reparse(&entry.path()) {
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
    }
    if let Some(err) = first_err {
        Err(err)
    } else {
        Ok(())
    }
}

/// Safe recursive directory removal that refuses to follow reparse points/junctions.
pub fn remove_dir_tree_no_reparse(root: &Path) -> Result<(), String> {
    let clean = strip_verbatim_prefix(root);
    if !clean.exists() {
        return Ok(());
    }
    let Some((is_reparse, is_dir)) = probe_entry_no_reparse(&clean)? else {
        return Ok(());
    };
    if is_reparse {
        if is_dir {
            let _ = std::fs::remove_dir(&clean);
        } else {
            let _ = std::fs::remove_file(&clean);
        }
        return Ok(());
    }
    if !is_dir {
        return remove_file_clearing_readonly(&clean);
    }

    let entries = std::fs::read_dir(&clean)
        .map_err(|e| format!("read_dir({}) failed: {e}", clean.display()))?;
    let mut first_err: Option<String> = None;
    for entry in entries.flatten() {
        if let Err(e) = remove_entry_no_reparse(&entry.path()) {
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
    }
    if let Err(e) = std::fs::remove_dir(&clean) {
        return Err(first_err.unwrap_or_else(|| {
            format!("remove_dir({}) failed: {e}", clean.display())
        }));
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_pipe_sddl_enforces_no_create_pipe_instance_right() {
        let sid = "S-1-5-21-100-200-300-1001";
        let prod = build_pipe_sddl(sid, true).expect("prod sddl");
        assert_eq!(
            prod,
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019b;;;S-1-5-21-100-200-300-1001)S:(ML;;NW;;;ME)"
        );
        assert!(OwnedSecurityDescriptor::from_sddl(&prod).is_ok());

        // Reject invalid/injected SID.
        assert!(build_pipe_sddl("S-1-1-0", true).is_err());
        assert!(build_pipe_sddl("S-1-5-21-1-2-3-1001)(A;;FA;;;WD", true).is_err());
    }

    #[test]
    fn reject_remote_or_unc_path_blocks_unc_and_accepts_temp_dir() {
        assert!(reject_remote_or_unc_path(Path::new(r"\\attacker\share\cfg.yaml")).is_err());
        assert!(reject_remote_or_unc_path(Path::new(r"\\?\UNC\attacker\share\a")).is_err());
        assert!(reject_remote_or_unc_path(Path::new(r"\\.\pipe\foo")).is_err());

        let temp = std::env::temp_dir();
        assert!(reject_remote_or_unc_path(&temp).is_ok());
    }

    #[test]
    fn verify_existing_path_no_reparse_accepts_real_temp_file_and_checks_containment() {
        let base = std::env::temp_dir().join(format!(
            "catcloud-svc-acl-test-{}",
            generate_random_hex(6).unwrap()
        ));
        std::fs::create_dir_all(&base).unwrap();
        let file = base.join("sample.yaml");
        std::fs::write(&file, b"mode: rule\n").unwrap();

        let final_base = verify_existing_path_no_reparse(&base).expect("base ok");
        let final_file = verify_existing_path_no_reparse(&file).expect("file ok");
        assert!(paths_strictly_contained_ci(&final_file, &final_base));
        assert!(!paths_strictly_contained_ci(&final_base, &final_base));

        let data = read_file_no_reparse_bounded(&file, 1024).expect("read bounded");
        assert_eq!(data, b"mode: rule\n");

        let _ = remove_dir_tree_no_reparse(&base);
    }

    #[test]
    fn verify_and_canonicalize_user_sid_rejects_builtin_groups() {
        assert!(verify_and_canonicalize_user_sid("S-1-5-32-545").is_err());
        assert!(verify_and_canonicalize_user_sid("S-1-1-0").is_err());
        assert!(verify_and_canonicalize_user_sid("S-1-5-18").is_err());
    }

    #[test]
    fn verify_existing_path_rejects_windows_directory_junction_and_ancestor_junction() {
        let base = std::env::temp_dir().join(format!(
            "catcloud-svc-junction-test-{}",
            generate_random_hex(6).unwrap()
        ));
        let real_dir = base.join("real");
        let junction_dir = base.join("link");
        std::fs::create_dir_all(&real_dir).unwrap();
        let target_file = real_dir.join("runtime.yaml");
        std::fs::write(&target_file, b"mode: rule\n").unwrap();

        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction_dir.to_string_lossy(),
                &real_dir.to_string_lossy(),
            ])
            .output();

        if let Ok(out) = status {
            if out.status.success() {
                // Both the junction itself and any descendant traversed through it must be rejected.
                assert!(verify_existing_path_no_reparse(&junction_dir).is_err());
                assert!(verify_existing_path_no_reparse(&junction_dir.join("runtime.yaml")).is_err());
                assert!(read_file_no_reparse_bounded(&junction_dir.join("runtime.yaml"), 1024).is_err());
                let _ = std::fs::remove_dir(&junction_dir);
            }
        }

        let _ = remove_dir_tree_no_reparse(&base);
    }
}
