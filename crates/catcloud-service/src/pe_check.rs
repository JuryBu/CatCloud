//! Static PE header verification, Mihomo version output validation, GeoData whitelist,
//! and cross-platform configuration path syntax validation.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path};

/// Minimum accepted Mihomo PE binary size (1 MiB).
pub const MIN_MIHOMO_PE_BYTES: u64 = 1 * 1024 * 1024;

/// Maximum accepted Mihomo PE binary size (128 MiB).
pub const MAX_MIHOMO_PE_BYTES: u64 = 128 * 1024 * 1024;

/// Maximum allowed bytes read from `mihomo -v` probe output.
pub const MAX_VERSION_PROBE_OUTPUT_BYTES: usize = 8 * 1024;

/// Whitelisted GeoData filenames synchronized read-only from the user's working directory
/// into the protected service runtime directory.
pub const ALLOWED_GEODATA_FILES: &[&str] = &[
    "geosite.dat",
    "geoip.dat",
    "geoip.metadb",
    "Country.mmdb",
    "ASN.mmdb",
    "GeoLite2-ASN.mmdb",
];

/// Maximum size for a single synchronized GeoData file (64 MiB).
pub const MAX_GEODATA_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Target PE machine architecture expected for the current service binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeArch {
    X86_64,
    Aarch64,
    X86,
}

impl PeArch {
    /// Machine type corresponding to the compile-time host target architecture.
    pub fn current() -> Self {
        #[cfg(target_arch = "x86_64")]
        {
            Self::X86_64
        }
        #[cfg(target_arch = "aarch64")]
        {
            Self::Aarch64
        }
        #[cfg(target_arch = "x86")]
        {
            Self::X86
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86")))]
        {
            Self::X86_64
        }
    }

    pub fn coff_machine(self) -> u16 {
        match self {
            Self::X86_64 => 0x8664,  // IMAGE_FILE_MACHINE_AMD64
            Self::Aarch64 => 0xAA64, // IMAGE_FILE_MACHINE_ARM64
            Self::X86 => 0x014C,     // IMAGE_FILE_MACHINE_I386
        }
    }
}

/// Validate PE binary size and DOS/COFF headers from an already-read header buffer.
pub fn validate_pe_header_bytes(
    header: &[u8],
    file_size: u64,
    expected_arch: PeArch,
) -> Result<(), String> {
    const IMAGE_FILE_EXECUTABLE_IMAGE: u16 = 0x0002;
    const IMAGE_FILE_DLL: u16 = 0x2000;

    if file_size < MIN_MIHOMO_PE_BYTES || file_size > MAX_MIHOMO_PE_BYTES {
        return Err(format!(
            "binary size {file_size} bytes is outside allowed range ({MIN_MIHOMO_PE_BYTES}..={MAX_MIHOMO_PE_BYTES})"
        ));
    }
    if header.len() < 64 {
        return Err("binary is too small to contain a DOS header".to_string());
    }
    if &header[0..2] != b"MZ" {
        return Err("binary is missing MZ DOS signature".to_string());
    }

    let e_lfanew = u32::from_le_bytes([header[60], header[61], header[62], header[63]]) as usize;
    if e_lfanew < 64 || e_lfanew > 65_536 {
        return Err(format!("invalid PE header offset e_lfanew={e_lfanew}"));
    }
    if e_lfanew.saturating_add(24) > header.len() {
        return Err("PE COFF header extends past read header buffer".to_string());
    }
    if &header[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return Err("binary is missing PE\\0\\0 signature".to_string());
    }

    let machine = u16::from_le_bytes([header[e_lfanew + 4], header[e_lfanew + 5]]);
    let expected_machine = expected_arch.coff_machine();
    if machine != expected_machine {
        return Err(format!(
            "PE architecture mismatch: got 0x{machine:04X}, expected 0x{expected_machine:04X}"
        ));
    }

    let characteristics = u16::from_le_bytes([header[e_lfanew + 22], header[e_lfanew + 23]]);
    if (characteristics & IMAGE_FILE_EXECUTABLE_IMAGE) == 0 {
        return Err("PE image does not have IMAGE_FILE_EXECUTABLE_IMAGE flag set".to_string());
    }
    if (characteristics & IMAGE_FILE_DLL) != 0 {
        return Err("PE image is a DLL rather than an executable".to_string());
    }

    Ok(())
}

/// Read the leading header region of `path` and validate its PE structure against `expected_arch`.
pub fn validate_pe_header_file(path: &Path, expected_arch: PeArch) -> Result<u64, String> {
    let mut file =
        File::open(path).map_err(|e| format!("failed to open PE file {}: {e}", path.display()))?;
    let file_size = file
        .metadata()
        .map_err(|e| format!("failed to stat PE file {}: {e}", path.display()))?
        .len();
    if file_size < MIN_MIHOMO_PE_BYTES || file_size > MAX_MIHOMO_PE_BYTES {
        return Err(format!(
            "binary size {file_size} bytes is outside allowed range ({MIN_MIHOMO_PE_BYTES}..={MAX_MIHOMO_PE_BYTES})"
        ));
    }

    // Read initial 64 bytes to locate e_lfanew, then read the exact COFF header slice.
    let mut dos = [0u8; 64];
    file.read_exact(&mut dos)
        .map_err(|e| format!("failed to read DOS header: {e}"))?;
    if &dos[0..2] != b"MZ" {
        return Err("binary is missing MZ DOS signature".to_string());
    }
    let e_lfanew = u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]) as usize;
    if e_lfanew < 64 || e_lfanew > 65_536 {
        return Err(format!("invalid PE header offset e_lfanew={e_lfanew}"));
    }
    let needed = e_lfanew + 24;
    if (needed as u64) > file_size {
        return Err("PE COFF header extends past end of file".to_string());
    }

    let mut buf = vec![0u8; needed];
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("failed to rewind PE file: {e}"))?;
    file.read_exact(&mut buf)
        .map_err(|e| format!("failed to read PE header bytes: {e}"))?;
    validate_pe_header_bytes(&buf, file_size, expected_arch)?;
    Ok(file_size)
}

/// Parse and verify the version string returned by `mihomo.exe -v`.
///
/// Requires bounded output containing a recognizable Mihomo/Meta version banner.
pub fn parse_mihomo_version_output(raw: &str) -> Result<String, String> {
    if raw.len() > MAX_VERSION_PROBE_OUTPUT_BYTES {
        return Err("mihomo -v output exceeded 8 KiB safety limit".to_string());
    }
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("mihomo") || lower.contains("clash") {
            let safe_len = trimmed.len().min(200);
            let mut end = safe_len;
            while end > 0 && !trimmed.is_char_boundary(end) {
                end -= 1;
            }
            return Ok(trimmed[..end].to_string());
        }
    }
    Err("binary did not output a valid Mihomo version banner".to_string())
}

/// Cross-platform syntax validation of client-supplied `working_dir` and `config_path`.
///
/// On Windows, callers must additionally perform handle-level reparse-point, drive-type,
/// and `GetFinalPathNameByHandleW` containment checks.
pub fn validate_user_config_paths_syntax(
    working_dir: &Path,
    config_path: &Path,
) -> Result<(), String> {
    validate_single_path_syntax(working_dir, "working_dir")?;
    validate_single_path_syntax(config_path, "config_path")?;

    let ext = config_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());
    if !matches!(ext.as_deref(), Some("yaml" | "yml")) {
        return Err("config_path must have a .yaml or .yml extension".to_string());
    }

    Ok(())
}

pub fn validate_single_path_syntax(path: &Path, label: &str) -> Result<(), String> {
    let raw = path
        .to_str()
        .ok_or_else(|| format!("{label} must be valid UTF-8"))?;
    if raw.trim().is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if raw.contains('\0') || raw.contains('\r') || raw.contains('\n') {
        return Err(format!("{label} contains forbidden control characters"));
    }
    // Reject UNC network paths and NT device namespace prefixes.
    if raw.starts_with(r"\\.\")
        || raw.starts_with(r"\??\")
        || raw.starts_with(r"\\?\UNC\")
        || (raw.starts_with(r"\\") && !raw.starts_with(r"\\?\"))
        || raw.starts_with("//")
    {
        return Err(format!("{label} must not be a UNC or device namespace path"));
    }
    if !is_absolute_path_str(path, raw) {
        return Err(format!("{label} must be an absolute path"));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(format!("{label} must not contain parent directory traversal (..)"));
        }
    }
    // Also reject raw `..` path segments when testing Windows-style paths on non-Windows hosts.
    for seg in raw.split(['\\', '/']) {
        if seg == ".." {
            return Err(format!("{label} must not contain parent directory traversal (..)"));
        }
    }
    Ok(())
}

fn is_absolute_path_str(path: &Path, raw: &str) -> bool {
    if path.is_absolute() {
        return true;
    }
    // Recognize Windows drive-letter paths (e.g. `C:\...` or `\\?\C:\...`) on Unix unit tests.
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    let bytes = stripped.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_pe(machine: u16, characteristics: u16) -> Vec<u8> {
        let mut buf = vec![0u8; 256];
        buf[0] = b'M';
        buf[1] = b'Z';
        let pe_offset: u32 = 0x80;
        buf[60..64].copy_from_slice(&pe_offset.to_le_bytes());
        let off = pe_offset as usize;
        buf[off..off + 4].copy_from_slice(b"PE\0\0");
        buf[off + 4..off + 6].copy_from_slice(&machine.to_le_bytes());
        buf[off + 22..off + 24].copy_from_slice(&characteristics.to_le_bytes());
        buf
    }

    #[test]
    fn pe_header_validation_accepts_valid_exe_and_rejects_bad_images() {
        let valid_x64 = build_synthetic_pe(0x8664, 0x0022);
        assert!(validate_pe_header_bytes(&valid_x64, 2 * 1024 * 1024, PeArch::X86_64).is_ok());

        let valid_arm64 = build_synthetic_pe(0xAA64, 0x0022);
        assert!(validate_pe_header_bytes(&valid_arm64, 2 * 1024 * 1024, PeArch::Aarch64).is_ok());

        // Wrong architecture.
        assert!(validate_pe_header_bytes(&valid_arm64, 2 * 1024 * 1024, PeArch::X86_64).is_err());

        // DLL characteristic must be rejected.
        let dll = build_synthetic_pe(0x8664, 0x2022);
        assert!(validate_pe_header_bytes(&dll, 2 * 1024 * 1024, PeArch::X86_64).is_err());

        // Missing executable flag.
        let non_exec = build_synthetic_pe(0x8664, 0x0000);
        assert!(validate_pe_header_bytes(&non_exec, 2 * 1024 * 1024, PeArch::X86_64).is_err());

        // Too small / too large.
        assert!(validate_pe_header_bytes(&valid_x64, 512 * 1024, PeArch::X86_64).is_err());
        assert!(validate_pe_header_bytes(&valid_x64, 129 * 1024 * 1024, PeArch::X86_64).is_err());

        // Missing MZ magic.
        let mut bad_mz = valid_x64.clone();
        bad_mz[0] = b'X';
        assert!(validate_pe_header_bytes(&bad_mz, 2 * 1024 * 1024, PeArch::X86_64).is_err());

        // Missing PE\0\0 signature.
        let mut bad_pe = valid_x64;
        bad_pe[0x80] = b'N';
        assert!(validate_pe_header_bytes(&bad_pe, 2 * 1024 * 1024, PeArch::X86_64).is_err());
    }

    #[test]
    fn parse_mihomo_version_output_accepts_banner_and_rejects_arbitrary_binaries() {
        let banner = "Mihomo Meta v1.19.34 windows amd64 with go1.24.2\n";
        let ver = parse_mihomo_version_output(banner).expect("valid banner");
        assert!(ver.contains("Mihomo Meta v1.19.34"));

        assert!(parse_mihomo_version_output("Microsoft Windows [Version 10.0]").is_err());
        assert!(parse_mihomo_version_output("").is_err());
        let huge = format!("Mihomo {}\n", "a".repeat(9000));
        assert!(parse_mihomo_version_output(&huge).is_err());
    }

    #[test]
    fn validate_user_config_paths_syntax_blocks_traversal_unc_and_non_yaml() {
        assert!(validate_user_config_paths_syntax(
            Path::new(r"C:\CatCloudTest\Data"),
            Path::new(r"C:\CatCloudTest\Data\runtime.yaml"),
        )
        .is_ok());

        assert!(validate_user_config_paths_syntax(
            Path::new(r"C:\CatCloudTest\Data"),
            Path::new(r"C:\CatCloudTest\Data\..\evil.yaml"),
        )
        .is_err());

        assert!(validate_user_config_paths_syntax(
            Path::new(r"\\attacker\share\CatCloud"),
            Path::new(r"\\attacker\share\CatCloud\runtime.yaml"),
        )
        .is_err());

        assert!(validate_user_config_paths_syntax(
            Path::new(r"C:\CatCloudTest\Data"),
            Path::new(r"C:\CatCloudTest\Data\payload.exe"),
        )
        .is_err());

        assert!(validate_user_config_paths_syntax(
            Path::new("relative/dir"),
            Path::new(r"C:\CatCloudTest\Data\runtime.yaml"),
        )
        .is_err());
    }

    #[test]
    fn allowed_geodata_files_includes_geoip_metadb_for_mihomo_cold_start() {
        for expected in [
            "Country.mmdb",
            "geoip.metadb",
            "geoip.dat",
            "geosite.dat",
            "ASN.mmdb",
        ] {
            assert!(
                ALLOWED_GEODATA_FILES
                    .iter()
                    .any(|f| f.eq_ignore_ascii_case(expected)),
                "ALLOWED_GEODATA_FILES must include {expected}"
            );
        }
    }
}
