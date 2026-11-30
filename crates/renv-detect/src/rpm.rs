//! RPM Package Manager (.rpm) lead + header metadata parser.
//!
//! Reads both the 96-byte legacy RPM lead and the structured RPM Main Header tags
//! (`RPMTAG_NAME`, `RPMTAG_VERSION`, `RPMTAG_OS`, `RPMTAG_ARCH`) for accurate architecture detection.

use std::collections::BTreeMap;
use std::io::{Read, Seek};

use renv_common::{
    Abi, ApplicationAnalysis, Architecture, DetectionConfidence, Ecosystem, Endianness,
    ExecutableFormat, GuestOs, Result,
};

use crate::read_exact_at;

const RPM_HEADER_MAGIC: [u8; 3] = [0x8E, 0xAD, 0xE8];
const RPMTAG_NAME: u32 = 1000;
const RPMTAG_VERSION: u32 = 1001;
const RPMTAG_OS: u32 = 1021;
const RPMTAG_ARCH: u32 = 1022;
const RPM_STRING_TYPE: u32 = 6;

pub fn parse_rpm<R: Read + Seek>(
    reader: &mut R,
    path_hint: &str,
    file_size: u64,
) -> Result<ApplicationAnalysis> {
    let mut lead = [0u8; 96];
    let mut metadata = BTreeMap::new();
    let mut warnings = Vec::new();

    if !read_exact_at(reader, 0, &mut lead)? {
        warnings.push("truncated RPM lead (< 96 bytes)".to_string());
        return Ok(ApplicationAnalysis {
            path: path_hint.to_string(),
            file_size_bytes: file_size,
            sha256: None,
            format: ExecutableFormat::RpmPackage,
            ecosystem: Ecosystem::Linux,
            guest_os: GuestOs::Linux,
            architectures: vec![Architecture::Unknown],
            abi: Abi::GnuLinux,
            endianness: Endianness::NotApplicable,
            confidence: DetectionConfidence::Medium,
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

    let major = lead[4];
    let minor = lead[5];
    let pkg_type = u16::from_be_bytes([lead[6], lead[7]]);
    let lead_archnum = u16::from_be_bytes([lead[8], lead[9]]);

    let name_end = lead[10..76].iter().position(|&b| b == 0).unwrap_or(66);
    if let Ok(lead_name) = std::str::from_utf8(&lead[10..10 + name_end]) {
        if !lead_name.is_empty() {
            metadata.insert("rpm_lead_name".to_string(), lead_name.to_string());
        }
    }
    metadata.insert("rpm_format_version".to_string(), format!("{}.{}", major, minor));
    metadata.insert(
        "rpm_package_type".to_string(),
        if pkg_type == 1 { "source" } else { "binary" }.to_string(),
    );

    // Parse Signature Header (at offset 96), align to 8 bytes, then parse Main Header.
    let mut arch_from_header: Option<Architecture> = None;
    let mut has_sig_header = false;

    if let Some(sig_end) = skip_rpm_header(reader, 96, file_size)? {
        has_sig_header = true;
        let main_off = align_up_8(sig_end);
        if let Some(tags) = read_rpm_header_strings(reader, main_off, file_size)? {
            if let Some(n) = tags.get(&RPMTAG_NAME) {
                metadata.insert("rpm_name".to_string(), n.clone());
            }
            if let Some(v) = tags.get(&RPMTAG_VERSION) {
                metadata.insert("rpm_version".to_string(), v.clone());
            }
            if let Some(os) = tags.get(&RPMTAG_OS) {
                metadata.insert("rpm_os".to_string(), os.clone());
            }
            if let Some(a) = tags.get(&RPMTAG_ARCH) {
                metadata.insert("rpm_arch".to_string(), a.clone());
                arch_from_header = Some(map_rpm_arch_str(a));
            }
        }
    }

    let arch = arch_from_header.unwrap_or_else(|| map_legacy_lead_arch(lead_archnum));

    Ok(ApplicationAnalysis {
        path: path_hint.to_string(),
        file_size_bytes: file_size,
        sha256: None,
        format: ExecutableFormat::RpmPackage,
        ecosystem: Ecosystem::Linux,
        guest_os: GuestOs::Linux,
        architectures: vec![arch],
        abi: Abi::GnuLinux,
        endianness: Endianness::NotApplicable,
        confidence: DetectionConfidence::Definitive,
        extension_mismatch: false,
        drm_or_encrypted: false,
        kernel_or_driver_binary: false,
        signed_indicator: if has_sig_header { Some(true) } else { None },
        executable_permission: None,
        imported_libraries: Vec::new(),
        metadata,
        warnings,
    })
}

fn skip_rpm_header<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    file_size: u64,
) -> Result<Option<u64>> {
    let mut intro = [0u8; 16];
    if offset.saturating_add(16) > file_size || !read_exact_at(reader, offset, &mut intro)? {
        return Ok(None);
    }
    if intro[0..3] != RPM_HEADER_MAGIC {
        return Ok(None);
    }
    let nindex = u32::from_be_bytes([intro[8], intro[9], intro[10], intro[11]]) as u64;
    let hsize = u32::from_be_bytes([intro[12], intro[13], intro[14], intro[15]]) as u64;
    let end = offset
        .saturating_add(16)
        .saturating_add(nindex.saturating_mul(16))
        .saturating_add(hsize);
    if end <= file_size {
        Ok(Some(end))
    } else {
        Ok(None)
    }
}

fn read_rpm_header_strings<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    file_size: u64,
) -> Result<Option<BTreeMap<u32, String>>> {
    let mut intro = [0u8; 16];
    if offset.saturating_add(16) > file_size || !read_exact_at(reader, offset, &mut intro)? {
        return Ok(None);
    }
    if intro[0..3] != RPM_HEADER_MAGIC {
        return Ok(None);
    }
    let nindex = u32::from_be_bytes([intro[8], intro[9], intro[10], intro[11]]) as u64;
    let hsize = u32::from_be_bytes([intro[12], intro[13], intro[14], intro[15]]) as u64;
    let index_off = offset + 16;
    let store_off = index_off.saturating_add(nindex.saturating_mul(16));
    if store_off.saturating_add(hsize) > file_size || nindex > 4096 {
        return Ok(None);
    }

    let mut out = BTreeMap::new();
    for i in 0..nindex {
        let mut entry = [0u8; 16];
        if !read_exact_at(reader, index_off + i * 16, &mut entry)? {
            break;
        }
        let tag = u32::from_be_bytes([entry[0], entry[1], entry[2], entry[3]]);
        let typ = u32::from_be_bytes([entry[4], entry[5], entry[6], entry[7]]);
        let val_off = u32::from_be_bytes([entry[8], entry[9], entry[10], entry[11]]) as u64;

        if typ == RPM_STRING_TYPE
            && matches!(tag, RPMTAG_NAME | RPMTAG_VERSION | RPMTAG_OS | RPMTAG_ARCH)
            && val_off < hsize
        {
            let cap = ((hsize - val_off) as usize).min(128);
            let mut buf = vec![0u8; cap];
            if read_exact_at(reader, store_off + val_off, &mut buf)? {
                let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
                if let Ok(s) = std::str::from_utf8(&buf[..end]) {
                    out.insert(tag, s.to_string());
                }
            }
        }
    }

    Ok(Some(out))
}

fn align_up_8(v: u64) -> u64 {
    (v + 7) & !7
}

fn map_rpm_arch_str(s: &str) -> Architecture {
    match s.trim() {
        "x86_64" | "amd64" => Architecture::X86_64,
        "i386" | "i486" | "i586" | "i686" => Architecture::X86,
        "aarch64" | "arm64" => Architecture::Arm64,
        "armv7hl" | "armv7hnl" | "armhfp" | "arm" => Architecture::Arm32,
        "riscv64" => Architecture::RiscV64,
        "riscv32" => Architecture::RiscV32,
        "ppc64" | "ppc64le" => Architecture::PowerPc64,
        "ppc" => Architecture::PowerPc32,
        "loongarch64" => Architecture::LoongArch64,
        "s390x" => Architecture::S390x,
        "noarch" => Architecture::ArchIndependent,
        _ => Architecture::Unknown,
    }
}

fn map_legacy_lead_arch(archnum: u16) -> Architecture {
    match archnum {
        1 => Architecture::X86_64, // Legacy RPM lead uses 1 for both x86 and x86_64 when header absent
        5 => Architecture::PowerPc32,
        12 => Architecture::Arm32,
        16 => Architecture::PowerPc64,
        19 => Architecture::Arm64,
        21 => Architecture::RiscV64,
        _ => Architecture::Unknown,
    }
}
