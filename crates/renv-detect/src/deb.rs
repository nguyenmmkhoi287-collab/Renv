//! Debian package (.deb) ar-archive detector.

use std::collections::BTreeMap;
use std::io::{Read, Seek};

use renv_common::{
    Abi, ApplicationAnalysis, Architecture, DetectionConfidence, Ecosystem, Endianness,
    ExecutableFormat, GuestOs, Result,
};

use crate::read_exact_at;

pub fn parse_deb_or_ar<R: Read + Seek>(
    reader: &mut R,
    path_hint: &str,
    file_size: u64,
) -> Result<ApplicationAnalysis> {
    let mut metadata = BTreeMap::new();
    let mut warnings = Vec::new();
    let mut pos: u64 = 8; // Skip "!<arch>\n"

    let mut has_debian_binary = false;
    let mut control_member: Option<(String, u64, u64)> = None;
    let mut members = Vec::new();

    for _ in 0..32 {
        if pos.saturating_add(60) > file_size {
            break;
        }
        let mut hdr = [0u8; 60];
        if !read_exact_at(reader, pos, &mut hdr)? {
            break;
        }
        if &hdr[58..60] != b"`\n" {
            break;
        }

        let raw_name = std::str::from_utf8(&hdr[0..16]).unwrap_or("").trim();
        let name = raw_name.trim_end_matches('/').to_string();
        let size_str = std::str::from_utf8(&hdr[48..58]).unwrap_or("").trim();
        let size: u64 = size_str.parse().unwrap_or(0);
        let data_pos = pos + 60;

        if name == "debian-binary" {
            has_debian_binary = true;
            if size <= 32 && data_pos.saturating_add(size) <= file_size {
                let mut ver = vec![0u8; size as usize];
                if read_exact_at(reader, data_pos, &mut ver)? {
                    if let Ok(s) = std::str::from_utf8(&ver) {
                        metadata.insert("deb_format_version".to_string(), s.trim().to_string());
                    }
                }
            }
        } else if name.starts_with("control.tar") {
            control_member = Some((name.clone(), data_pos, size));
        }
        members.push(name);

        let padded_size = if size % 2 == 1 { size + 1 } else { size };
        pos = data_pos.saturating_add(padded_size);
    }

    if !has_debian_binary {
        warnings.push("POSIX ar archive does not contain a 'debian-binary' member".to_string());
        return Ok(ApplicationAnalysis {
            path: path_hint.to_string(),
            file_size_bytes: file_size,
            sha256: None,
            format: ExecutableFormat::Unknown,
            ecosystem: Ecosystem::Linux,
            guest_os: GuestOs::Linux,
            architectures: vec![Architecture::Unknown],
            abi: Abi::Unknown,
            endianness: Endianness::NotApplicable,
            confidence: DetectionConfidence::None,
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

    metadata.insert("ar_members".to_string(), members.join(", "));
    let mut arch = Architecture::Unknown;

    if let Some((ctrl_name, ctrl_off, ctrl_size)) = control_member {
        metadata.insert("deb_control_archive".to_string(), ctrl_name.clone());
        if ctrl_name == "control.tar" {
            // Uncompressed tar: directly parse the 'control' file for Architecture/Package.
            if let Some(parsed) = parse_uncompressed_control_tar(reader, ctrl_off, ctrl_size)? {
                if let Some(pkg) = parsed.get("Package") {
                    metadata.insert("deb_package".to_string(), pkg.clone());
                }
                if let Some(ver) = parsed.get("Version") {
                    metadata.insert("deb_version".to_string(), ver.clone());
                }
                if let Some(a) = parsed.get("Architecture") {
                    metadata.insert("deb_arch".to_string(), a.clone());
                    arch = map_deb_arch(a);
                }
            }
        } else {
            metadata.insert(
                "deb_arch_note".to_string(),
                format!(
                    "architecture metadata is compressed inside {} (decompression deferred to post-R0)",
                    ctrl_name
                ),
            );
        }
    }

    Ok(ApplicationAnalysis {
        path: path_hint.to_string(),
        file_size_bytes: file_size,
        sha256: None,
        format: ExecutableFormat::DebPackage,
        ecosystem: Ecosystem::Linux,
        guest_os: GuestOs::Linux,
        architectures: vec![arch],
        abi: Abi::GnuLinux,
        endianness: Endianness::NotApplicable,
        confidence: DetectionConfidence::Definitive,
        extension_mismatch: false,
        drm_or_encrypted: false,
        kernel_or_driver_binary: false,
        signed_indicator: None,
        executable_permission: None,
        imported_libraries: Vec::new(),
        metadata,
        warnings,
    })
}

fn parse_uncompressed_control_tar<R: Read + Seek>(
    reader: &mut R,
    tar_off: u64,
    tar_size: u64,
) -> Result<Option<BTreeMap<String, String>>> {
    let mut pos = tar_off;
    let end = tar_off.saturating_add(tar_size);

    for _ in 0..64 {
        if pos.saturating_add(512) > end {
            break;
        }
        let mut hdr = [0u8; 512];
        if !read_exact_at(reader, pos, &mut hdr)? {
            break;
        }
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let name_end = hdr[0..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = std::str::from_utf8(&hdr[0..name_end]).unwrap_or("");
        let size_end = hdr[124..136].iter().position(|&b| b == 0).unwrap_or(12);
        let size_oct = std::str::from_utf8(&hdr[124..124 + size_end])
            .unwrap_or("")
            .trim();
        let size = u64::from_str_radix(size_oct, 8).unwrap_or(0);
        let data_pos = pos + 512;

        if (name == "control" || name == "./control") && size <= 64 * 1024 {
            let mut content = vec![0u8; size as usize];
            if read_exact_at(reader, data_pos, &mut content)? {
                if let Ok(text) = std::str::from_utf8(&content) {
                    let mut fields = BTreeMap::new();
                    for line in text.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            fields.insert(k.trim().to_string(), v.trim().to_string());
                        }
                    }
                    return Ok(Some(fields));
                }
            }
        }

        let blocks = size.div_ceil(512);
        pos = data_pos.saturating_add(blocks.saturating_mul(512));
    }

    Ok(None)
}

fn map_deb_arch(s: &str) -> Architecture {
    match s.trim() {
        "amd64" => Architecture::X86_64,
        "i386" | "i686" => Architecture::X86,
        "arm64" => Architecture::Arm64,
        "armhf" | "armel" => Architecture::Arm32,
        "riscv64" => Architecture::RiscV64,
        "ppc64el" | "ppc64" => Architecture::PowerPc64,
        "powerpc" => Architecture::PowerPc32,
        "s390x" => Architecture::S390x,
        "all" => Architecture::ArchIndependent,
        _ => Architecture::Unknown,
    }
}
