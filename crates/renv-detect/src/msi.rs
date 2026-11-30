//! OLE2 Compound File Binary Format (CFBF) parser for genuine Windows Installer (MSI/MSP) detection.

use std::collections::BTreeMap;
use std::io::{Read, Seek};

use renv_common::{
    Abi, ApplicationAnalysis, Architecture, DetectionConfidence, Ecosystem, Endianness,
    ExecutableFormat, GuestOs, Result,
};

use crate::read_exact_at;

/// CLSID_MsiDatabase: {000C1084-0000-0000-C000-000000000046}
const CLSID_MSI_DATABASE: &str = "000c1084-0000-0000-c000-000000000046";
/// CLSID_MsiPatch: {000C1086-0000-0000-C000-000000000046}
const CLSID_MSI_PATCH: &str = "000c1086-0000-0000-c000-000000000046";

pub fn parse_ole2_or_msi<R: Read + Seek>(
    reader: &mut R,
    path_hint: &str,
    file_size: u64,
) -> Result<ApplicationAnalysis> {
    let mut header = [0u8; 512];
    let mut metadata = BTreeMap::new();
    let mut warnings = Vec::new();

    if !read_exact_at(reader, 0, &mut header)? {
        warnings.push("truncated OLE2 Compound File header (< 512 bytes)".to_string());
        return Ok(generic_ole2(path_hint, file_size, metadata, warnings));
    }

    let major_ver = u16::from_le_bytes([header[26], header[27]]);
    let sector_shift = u16::from_le_bytes([header[30], header[31]]);
    let first_dir_sector = u32::from_le_bytes([header[48], header[49], header[50], header[51]]);

    metadata.insert("ole2_major_version".to_string(), major_ver.to_string());

    let sector_size: u64 = match sector_shift {
        9 => 512,
        12 => 4096,
        other => {
            warnings.push(format!("unexpected OLE2 sector shift {}", other));
            return Ok(generic_ole2(path_hint, file_size, metadata, warnings));
        }
    };

    let root_dir_offset = (first_dir_sector as u64 + 1).saturating_mul(sector_size);
    let mut root_entry = [0u8; 128];
    if root_dir_offset.saturating_add(128) <= file_size
        && read_exact_at(reader, root_dir_offset, &mut root_entry)?
    {
        let clsid = format_guid(&root_entry[80..96]);
        metadata.insert("ole2_root_clsid".to_string(), clsid.clone());

        if clsid == CLSID_MSI_DATABASE || clsid == CLSID_MSI_PATCH {
            metadata.insert(
                "msi_package_type".to_string(),
                if clsid == CLSID_MSI_PATCH {
                    "patch-msp"
                } else {
                    "installer-database-msi"
                }
                .to_string(),
            );
            return Ok(ApplicationAnalysis {
                path: path_hint.to_string(),
                file_size_bytes: file_size,
                sha256: None,
                format: ExecutableFormat::MsiInstaller,
                ecosystem: Ecosystem::Windows,
                guest_os: GuestOs::Windows,
                architectures: vec![Architecture::Unknown],
                abi: Abi::Win32,
                endianness: Endianness::Little,
                confidence: DetectionConfidence::Definitive,
                extension_mismatch: false,
                drm_or_encrypted: false,
                kernel_or_driver_binary: false,
                signed_indicator: None,
                executable_permission: None,
                imported_libraries: Vec::new(),
                metadata,
                warnings,
            });
        }
    } else {
        warnings.push("could not read OLE2 root directory entry within file bounds".to_string());
    }

    Ok(generic_ole2(path_hint, file_size, metadata, warnings))
}

fn generic_ole2(
    path_hint: &str,
    file_size: u64,
    metadata: BTreeMap<String, String>,
    warnings: Vec<String>,
) -> ApplicationAnalysis {
    ApplicationAnalysis {
        path: path_hint.to_string(),
        file_size_bytes: file_size,
        sha256: None,
        format: ExecutableFormat::Ole2Compound,
        ecosystem: Ecosystem::Unknown,
        guest_os: GuestOs::Unknown,
        architectures: vec![Architecture::Unknown],
        abi: Abi::Unknown,
        endianness: Endianness::Little,
        confidence: DetectionConfidence::Medium,
        extension_mismatch: false,
        drm_or_encrypted: false,
        kernel_or_driver_binary: false,
        signed_indicator: None,
        executable_permission: None,
        imported_libraries: Vec::new(),
        metadata,
        warnings,
    }
}

fn format_guid(bytes: &[u8]) -> String {
    let d1 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let d2 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let d3 = u16::from_le_bytes([bytes[6], bytes[7]]);
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        d1, d2, d3, bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}
