//! Apple Mach-O (32/64-bit & Universal Fat/Fat64) and Java .class bytecode parser.
//!
//! Carefully disambiguates the shared `0xCAFEBABE` magic between Java `.class` files
//! and Universal (Fat) Mach-O binaries.

use std::collections::BTreeMap;
use std::io::{Read, Seek};

use renv_common::{
    Abi, ApplicationAnalysis, Architecture, DetectionConfidence, Ecosystem, Endianness,
    ExecutableFormat, GuestOs, Result,
};

use crate::read_exact_at;

const MH_MAGIC: u32 = 0xFEED_FACE;
const MH_CIGAM: u32 = 0xCEFA_EDFE;
const MH_MAGIC_64: u32 = 0xFEED_FACF;
const MH_CIGAM_64: u32 = 0xCFFA_EDFE;
const FAT_MAGIC: u32 = 0xCAFE_BABE;
const FAT_MAGIC_64: u32 = 0xCAFE_BABF;

const LC_LOAD_DYLIB: u32 = 0x0C;
const LC_CODE_SIGNATURE: u32 = 0x1D;
const LC_ENCRYPTION_INFO: u32 = 0x21;
const LC_VERSION_MIN_MACOSX: u32 = 0x24;
const LC_VERSION_MIN_IPHONEOS: u32 = 0x25;
const LC_ENCRYPTION_INFO_64: u32 = 0x2C;
const LC_BUILD_VERSION: u32 = 0x32;
const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
const LC_REEXPORT_DYLIB: u32 = 0x8000_001F;

pub fn is_macho_or_java_magic(head: &[u8]) -> bool {
    if head.len() < 4 {
        return false;
    }
    let be = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
    matches!(
        be,
        MH_MAGIC | MH_CIGAM | MH_MAGIC_64 | MH_CIGAM_64 | FAT_MAGIC | FAT_MAGIC_64
    )
}

pub fn parse_macho_or_java<R: Read + Seek>(
    reader: &mut R,
    path_hint: &str,
    file_size: u64,
) -> Result<ApplicationAnalysis> {
    let mut head = [0u8; 8];
    if !read_exact_at(reader, 0, &mut head)? {
        return Ok(parse_java_class_fallback(path_hint, file_size));
    }

    let magic_be = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
    match magic_be {
        FAT_MAGIC => {
            if let Some(fat) = try_parse_fat_macho(reader, path_hint, file_size, false)? {
                Ok(fat)
            } else {
                Ok(parse_java_class(&head, path_hint, file_size))
            }
        }
        FAT_MAGIC_64 => {
            if let Some(fat) = try_parse_fat_macho(reader, path_hint, file_size, true)? {
                Ok(fat)
            } else {
                Ok(parse_java_class_fallback(path_hint, file_size))
            }
        }
        _ => parse_single_macho(reader, 0, path_hint, file_size),
    }
}

/// Inspects a single Mach-O image starting at `base_offset` (also used for embedded IPA binaries).
pub fn parse_single_macho<R: Read + Seek>(
    reader: &mut R,
    base_offset: u64,
    path_hint: &str,
    file_size: u64,
) -> Result<ApplicationAnalysis> {
    let mut hdr = [0u8; 32];
    let mut metadata = BTreeMap::new();
    let mut warnings = Vec::new();

    if !read_exact_at(reader, base_offset, &mut hdr[..28])? {
        warnings.push("truncated Mach-O header".to_string());
        return Ok(ApplicationAnalysis {
            path: path_hint.to_string(),
            file_size_bytes: file_size,
            sha256: None,
            format: ExecutableFormat::MachOExecutable,
            ecosystem: Ecosystem::Apple,
            guest_os: GuestOs::MacOs,
            architectures: vec![Architecture::Unknown],
            abi: Abi::DarwinMachO,
            endianness: Endianness::Unknown,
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

    let magic_be = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let (is_64, is_le) = match magic_be {
        MH_MAGIC => (false, false),
        MH_CIGAM => (false, true),
        MH_MAGIC_64 => (true, false),
        MH_CIGAM_64 => (true, true),
        _ => (true, true),
    };

    let header_size = if is_64 { 32u64 } else { 28u64 };
    if is_64 {
        let _ = read_exact_at(reader, base_offset, &mut hdr)?;
    }

    let cputype = read_u32(&hdr[4..8], is_le);
    let filetype = read_u32(&hdr[12..16], is_le);
    let ncmds = read_u32(&hdr[16..20], is_le);

    let arch = map_macho_cputype(cputype);
    let format = match filetype {
        6 => ExecutableFormat::MachODylib,
        _ => ExecutableFormat::MachOExecutable,
    };
    metadata.insert("macho_filetype".to_string(), macho_filetype_name(filetype).to_string());

    let mut guest_os = GuestOs::MacOs;
    let mut encrypted = false;
    let mut signed = false;
    let mut imported_libraries = Vec::new();

    // Parse Load Commands (bounded to 512 commands for safety).
    let mut cmd_offset = base_offset.saturating_add(header_size);
    for _ in 0..ncmds.min(512) {
        let mut lc = [0u8; 8];
        if cmd_offset.saturating_add(8) > file_size || !read_exact_at(reader, cmd_offset, &mut lc)?
        {
            break;
        }
        let cmd = read_u32(&lc[0..4], is_le);
        let cmdsize = read_u32(&lc[4..8], is_le) as u64;
        if cmdsize < 8 || cmd_offset.saturating_add(cmdsize) > file_size {
            break;
        }

        match cmd {
            LC_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB | LC_REEXPORT_DYLIB if cmdsize >= 24 => {
                let mut dl = [0u8; 24];
                if read_exact_at(reader, cmd_offset, &mut dl)? {
                    let name_off = read_u32(&dl[8..12], is_le) as u64;
                    if name_off >= 24 && name_off < cmdsize {
                        let len = ((cmdsize - name_off) as usize).min(256);
                        let mut nb = vec![0u8; len];
                        if read_exact_at(reader, cmd_offset.saturating_add(name_off), &mut nb)? {
                            let end = nb.iter().position(|&b| b == 0).unwrap_or(nb.len());
                            if let Ok(path) = std::str::from_utf8(&nb[..end]) {
                                if !path.is_empty() && !imported_libraries.contains(&path.to_string())
                                {
                                    imported_libraries.push(path.to_string());
                                }
                            }
                        }
                    }
                }
            }
            LC_CODE_SIGNATURE => {
                signed = true;
            }
            LC_ENCRYPTION_INFO if cmdsize >= 20 => {
                let mut enc = [0u8; 20];
                if read_exact_at(reader, cmd_offset, &mut enc)? {
                    let cryptid = read_u32(&enc[16..20], is_le);
                    if cryptid != 0 {
                        encrypted = true;
                        metadata.insert("fairplay_cryptid".to_string(), cryptid.to_string());
                    }
                }
            }
            LC_ENCRYPTION_INFO_64 if cmdsize >= 24 => {
                let mut enc = [0u8; 24];
                if read_exact_at(reader, cmd_offset, &mut enc)? {
                    let cryptid = read_u32(&enc[16..20], is_le);
                    if cryptid != 0 {
                        encrypted = true;
                        metadata.insert("fairplay_cryptid".to_string(), cryptid.to_string());
                    }
                }
            }
            LC_VERSION_MIN_MACOSX => {
                guest_os = GuestOs::MacOs;
                metadata.insert("apple_platform".to_string(), "macOS".to_string());
            }
            LC_VERSION_MIN_IPHONEOS => {
                guest_os = GuestOs::Ios;
                metadata.insert("apple_platform".to_string(), "iOS".to_string());
            }
            LC_BUILD_VERSION if cmdsize >= 24 => {
                let mut bv = [0u8; 24];
                if read_exact_at(reader, cmd_offset, &mut bv)? {
                    let platform = read_u32(&bv[8..12], is_le);
                    let minos = read_u32(&bv[12..16], is_le);
                    let major = (minos >> 16) & 0xFFFF;
                    let minor = (minos >> 8) & 0xFF;
                    let patch = minos & 0xFF;
                    metadata.insert(
                        "apple_min_os".to_string(),
                        format!("{}.{}.{}", major, minor, patch),
                    );
                    match platform {
                        1 => {
                            guest_os = GuestOs::MacOs;
                            metadata.insert("apple_platform".to_string(), "macOS".to_string());
                        }
                        2 | 7 => {
                            guest_os = GuestOs::Ios;
                            metadata.insert(
                                "apple_platform".to_string(),
                                if platform == 7 { "iOS Simulator" } else { "iOS" }.to_string(),
                            );
                        }
                        3 => {
                            guest_os = GuestOs::Ios;
                            metadata.insert("apple_platform".to_string(), "tvOS".to_string());
                        }
                        4 => {
                            guest_os = GuestOs::Ios;
                            metadata.insert("apple_platform".to_string(), "watchOS".to_string());
                        }
                        6 => {
                            guest_os = GuestOs::MacOs;
                            metadata.insert("apple_platform".to_string(), "Mac Catalyst".to_string());
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }

        cmd_offset = cmd_offset.saturating_add(cmdsize);
    }

    if encrypted {
        warnings.push("Mach-O LC_ENCRYPTION_INFO cryptid != 0 (FairPlay DRM encrypted)".to_string());
    }

    Ok(ApplicationAnalysis {
        path: path_hint.to_string(),
        file_size_bytes: file_size,
        sha256: None,
        format,
        ecosystem: Ecosystem::Apple,
        guest_os,
        architectures: vec![arch],
        abi: Abi::DarwinMachO,
        endianness: if is_le {
            Endianness::Little
        } else {
            Endianness::Big
        },
        confidence: DetectionConfidence::Definitive,
        extension_mismatch: false,
        drm_or_encrypted: encrypted,
        kernel_or_driver_binary: false,
        signed_indicator: Some(signed),
        executable_permission: None,
        imported_libraries,
        metadata,
        warnings,
    })
}

fn try_parse_fat_macho<R: Read + Seek>(
    reader: &mut R,
    path_hint: &str,
    file_size: u64,
    is_64: bool,
) -> Result<Option<ApplicationAnalysis>> {
    let mut head = [0u8; 8];
    if !read_exact_at(reader, 0, &mut head)? {
        return Ok(None);
    }
    let nfat_arch = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
    // Java class files have major_version >= 45 in bytes 6..8, so nfat_arch is >= 45 for Java.
    if nfat_arch == 0 || nfat_arch > 32 {
        return Ok(None);
    }

    let entry_size: u64 = if is_64 { 32 } else { 20 };
    if 8u64.saturating_add((nfat_arch as u64).saturating_mul(entry_size)) > file_size {
        return Ok(None);
    }

    let mut archs = Vec::new();
    let mut first_slice_offset: Option<u64> = None;

    for i in 0..nfat_arch as u64 {
        let off = 8 + i * entry_size;
        let mut entry = [0u8; 32];
        if !read_exact_at(reader, off, &mut entry[..entry_size as usize])? {
            return Ok(None);
        }
        let cputype = u32::from_be_bytes([entry[0], entry[1], entry[2], entry[3]]);
        let slice_off = if is_64 {
            u64::from_be_bytes([
                entry[8], entry[9], entry[10], entry[11], entry[12], entry[13], entry[14],
                entry[15],
            ])
        } else {
            u32::from_be_bytes([entry[8], entry[9], entry[10], entry[11]]) as u64
        };
        let slice_size = if is_64 {
            u64::from_be_bytes([
                entry[16], entry[17], entry[18], entry[19], entry[20], entry[21], entry[22],
                entry[23],
            ])
        } else {
            u32::from_be_bytes([entry[12], entry[13], entry[14], entry[15]]) as u64
        };

        let arch = map_macho_cputype(cputype);
        if arch == Architecture::Unknown {
            return Ok(None);
        }
        if slice_off < 8 || slice_off.saturating_add(slice_size) > file_size {
            return Ok(None);
        }
        if first_slice_offset.is_none() {
            first_slice_offset = Some(slice_off);
        }
        if !archs.contains(&arch) {
            archs.push(arch);
        }
    }

    let mut metadata = BTreeMap::new();
    let mut warnings = Vec::new();
    metadata.insert("universal_slices".to_string(), nfat_arch.to_string());

    let mut guest_os = GuestOs::MacOs;
    let mut encrypted = false;
    let mut signed = None;
    let mut imported_libraries = Vec::new();

    if let Some(slice_off) = first_slice_offset {
        if let Ok(slice) = parse_single_macho(reader, slice_off, path_hint, file_size) {
            guest_os = slice.guest_os;
            encrypted = slice.drm_or_encrypted;
            signed = slice.signed_indicator;
            imported_libraries = slice.imported_libraries;
            for (k, v) in slice.metadata {
                metadata.entry(k).or_insert(v);
            }
            warnings.extend(slice.warnings);
        }
    }

    Ok(Some(ApplicationAnalysis {
        path: path_hint.to_string(),
        file_size_bytes: file_size,
        sha256: None,
        format: ExecutableFormat::MachOUniversal,
        ecosystem: Ecosystem::Apple,
        guest_os,
        architectures: archs,
        abi: Abi::DarwinMachO,
        endianness: Endianness::Little,
        confidence: DetectionConfidence::Definitive,
        extension_mismatch: false,
        drm_or_encrypted: encrypted,
        kernel_or_driver_binary: false,
        signed_indicator: signed,
        executable_permission: None,
        imported_libraries,
        metadata,
        warnings,
    }))
}

fn parse_java_class(head: &[u8; 8], path_hint: &str, file_size: u64) -> ApplicationAnalysis {
    let minor = u16::from_be_bytes([head[4], head[5]]);
    let major = u16::from_be_bytes([head[6], head[7]]);
    let mut metadata = BTreeMap::new();
    let mut warnings = Vec::new();
    metadata.insert(
        "class_file_version".to_string(),
        format!("{}.{}", major, minor),
    );
    if major >= 45 {
        metadata.insert("java_release".to_string(), java_version_name(major));
    } else {
        warnings.push(format!("unusual Java class major version {}", major));
    }

    ApplicationAnalysis {
        path: path_hint.to_string(),
        file_size_bytes: file_size,
        sha256: None,
        format: ExecutableFormat::JavaClass,
        ecosystem: Ecosystem::Java,
        guest_os: GuestOs::CrossPlatform,
        architectures: vec![Architecture::JvmBytecode],
        abi: Abi::Jvm,
        endianness: Endianness::Big,
        confidence: if major >= 45 {
            DetectionConfidence::Definitive
        } else {
            DetectionConfidence::Medium
        },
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

fn parse_java_class_fallback(path_hint: &str, file_size: u64) -> ApplicationAnalysis {
    ApplicationAnalysis {
        path: path_hint.to_string(),
        file_size_bytes: file_size,
        sha256: None,
        format: ExecutableFormat::Unknown,
        ecosystem: Ecosystem::Unknown,
        guest_os: GuestOs::Unknown,
        architectures: vec![Architecture::Unknown],
        abi: Abi::Unknown,
        endianness: Endianness::Unknown,
        confidence: DetectionConfidence::None,
        extension_mismatch: false,
        drm_or_encrypted: false,
        kernel_or_driver_binary: false,
        signed_indicator: None,
        executable_permission: None,
        imported_libraries: Vec::new(),
        metadata: BTreeMap::new(),
        warnings: vec!["truncated 0xCAFEBABE header".to_string()],
    }
}

fn map_macho_cputype(cputype: u32) -> Architecture {
    match cputype {
        7 => Architecture::X86,
        0x0100_0007 => Architecture::X86_64,
        12 => Architecture::Arm32,
        0x0100_000C => Architecture::Arm64,
        18 => Architecture::PowerPc32,
        0x0100_0012 => Architecture::PowerPc64,
        _ => Architecture::Unknown,
    }
}

fn macho_filetype_name(ft: u32) -> &'static str {
    match ft {
        1 => "MH_OBJECT",
        2 => "MH_EXECUTE",
        6 => "MH_DYLIB",
        7 => "MH_DYLINKER",
        8 => "MH_BUNDLE",
        _ => "OTHER",
    }
}

fn java_version_name(major: u16) -> String {
    match major {
        45 => "Java 1.1".to_string(),
        46 => "Java 1.2".to_string(),
        47 => "Java 1.3".to_string(),
        48 => "Java 1.4".to_string(),
        49 => "Java 5".to_string(),
        50 => "Java 6".to_string(),
        51 => "Java 7".to_string(),
        52 => "Java 8".to_string(),
        m if m >= 53 => format!("Java {}", m - 44),
        _ => format!("Unknown ({})", major),
    }
}

fn read_u32(b: &[u8], le: bool) -> u32 {
    if le {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    } else {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    }
}
