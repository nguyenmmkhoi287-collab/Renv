//! ZIP container inspector for APK, APKS, AAB, IPA, JAR, and generic ZIP archives.
//!
//! Reads the ZIP Central Directory (with fallback to Local File Headers) using bounded memory
//! to avoid ZIP bomb amplification.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Seek};

use renv_common::{
    Abi, ApplicationAnalysis, Architecture, DetectionConfidence, Ecosystem, Endianness,
    ExecutableFormat, GuestOs, Result,
};

use crate::macho_java;
use crate::read_exact_at;

const MAX_ZIP_ENTRIES: usize = 100_000;
const MAX_EOCD_SCAN: usize = 65_557;

#[derive(Debug)]
struct ZipEntryInfo {
    name: String,
    compression_method: u16,
    local_header_offset: u64,
    uncompressed_size: u64,
}

pub fn is_zip_magic(head: &[u8]) -> bool {
    head.len() >= 4
        && (head == b"PK\x03\x04" || head == b"PK\x05\x06" || head == b"PK\x07\x08")
}

pub fn parse_zip_package<R: Read + Seek>(
    reader: &mut R,
    path_hint: &str,
    file_size: u64,
) -> Result<ApplicationAnalysis> {
    let mut warnings = Vec::new();
    let (entries, cd_offset, truncated) = read_zip_entries(reader, file_size)?;
    if truncated {
        warnings.push(format!(
            "ZIP entry scan capped at {} entries for safety",
            MAX_ZIP_ENTRIES
        ));
    }

    let mut metadata = BTreeMap::new();
    metadata.insert("zip_entries".to_string(), entries.len().to_string());

    let mut has_android_manifest = false;
    let mut has_classes_dex = false;
    let mut has_resources_arsc = false;
    let mut has_bundle_config = false;
    let mut has_aab_base_manifest = false;
    let mut has_toc_pb = false;
    let mut nested_apk_count: usize = 0;
    let mut has_jar_manifest = false;
    let mut class_file_count: usize = 0;
    let mut has_v1_apk_sig = false;
    let mut ipa_app_dir: Option<String> = None;
    let mut has_ipa_info_plist = false;
    let mut android_abis: BTreeSet<String> = BTreeSet::new();

    for entry in &entries {
        let name = entry.name.as_str();
        if name == "AndroidManifest.xml" {
            has_android_manifest = true;
        } else if name == "classes.dex" || (name.starts_with("classes") && name.ends_with(".dex")) {
            has_classes_dex = true;
        } else if name == "resources.arsc" {
            has_resources_arsc = true;
        } else if name == "BundleConfig.pb" {
            has_bundle_config = true;
        } else if name == "base/manifest/AndroidManifest.xml" {
            has_aab_base_manifest = true;
        } else if name == "toc.pb" {
            has_toc_pb = true;
        } else if name.ends_with(".apk") {
            nested_apk_count += 1;
        } else if name == "META-INF/MANIFEST.MF" {
            has_jar_manifest = true;
        } else if name.ends_with(".class") {
            class_file_count += 1;
        }

        if name.starts_with("META-INF/")
            && (name.ends_with(".RSA") || name.ends_with(".DSA") || name.ends_with(".EC"))
        {
            has_v1_apk_sig = true;
        }

        // Extract Android native ABI directories: lib/<abi>/*.so or <split>/lib/<abi>/*.so
        if let Some(abi) = extract_android_lib_abi(name) {
            android_abis.insert(abi.to_string());
        }

        // Detect IPA Payload/<App>.app/Info.plist
        if let Some(rest) = name.strip_prefix("Payload/") {
            if let Some(app_end) = rest.find(".app/") {
                let app_prefix = format!("Payload/{}.app/", &rest[..app_end]);
                if ipa_app_dir.is_none() {
                    ipa_app_dir = Some(app_prefix);
                }
                if rest[app_end + 5..] == *"Info.plist" {
                    has_ipa_info_plist = true;
                }
            }
        }
    }

    // 1. Android App Bundle (AAB)
    if has_bundle_config || has_aab_base_manifest {
        let archs = map_android_abis(&android_abis, true);
        if !android_abis.is_empty() {
            metadata.insert(
                "android_native_abis".to_string(),
                android_abis.into_iter().collect::<Vec<_>>().join(", "),
            );
        }
        return Ok(ApplicationAnalysis {
            path: path_hint.to_string(),
            file_size_bytes: file_size,
            sha256: None,
            format: ExecutableFormat::Aab,
            ecosystem: Ecosystem::Android,
            guest_os: GuestOs::Android,
            architectures: archs,
            abi: Abi::AndroidDalvikArt,
            endianness: Endianness::Little,
            confidence: DetectionConfidence::High,
            extension_mismatch: false,
            drm_or_encrypted: false,
            kernel_or_driver_binary: false,
            signed_indicator: Some(has_v1_apk_sig),
            executable_permission: None,
            imported_libraries: Vec::new(),
            metadata,
            warnings,
        });
    }

    // 2. Android Split APK Archive (APKS)
    if has_toc_pb || nested_apk_count >= 1 {
        metadata.insert("nested_apk_count".to_string(), nested_apk_count.to_string());
        return Ok(ApplicationAnalysis {
            path: path_hint.to_string(),
            file_size_bytes: file_size,
            sha256: None,
            format: ExecutableFormat::Apks,
            ecosystem: Ecosystem::Android,
            guest_os: GuestOs::Android,
            architectures: vec![Architecture::DalvikBytecode],
            abi: Abi::AndroidDalvikArt,
            endianness: Endianness::Little,
            confidence: DetectionConfidence::High,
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

    // 3. Android Package (APK)
    if has_android_manifest || (has_classes_dex && has_resources_arsc) {
        let has_v2_sig = check_apk_signing_block_v2(reader, cd_offset)?;
        let signed = has_v1_apk_sig || has_v2_sig;
        if has_v2_sig {
            metadata.insert("apk_signing_scheme_v2_plus".to_string(), "present".to_string());
        }
        if has_classes_dex {
            metadata.insert("has_dex_bytecode".to_string(), "true".to_string());
        }
        let archs = map_android_abis(&android_abis, false);
        let abi = if android_abis.is_empty() {
            Abi::AndroidDalvikArt
        } else {
            metadata.insert(
                "android_native_abis".to_string(),
                android_abis.into_iter().collect::<Vec<_>>().join(", "),
            );
            Abi::AndroidBionic
        };

        return Ok(ApplicationAnalysis {
            path: path_hint.to_string(),
            file_size_bytes: file_size,
            sha256: None,
            format: ExecutableFormat::Apk,
            ecosystem: Ecosystem::Android,
            guest_os: GuestOs::Android,
            architectures: archs,
            abi,
            endianness: Endianness::Little,
            confidence: DetectionConfidence::High,
            extension_mismatch: false,
            drm_or_encrypted: false,
            kernel_or_driver_binary: false,
            signed_indicator: Some(signed),
            executable_permission: None,
            imported_libraries: Vec::new(),
            metadata,
            warnings,
        });
    }

    // 4. Apple iOS Application Archive (IPA)
    if has_ipa_info_plist || ipa_app_dir.is_some() {
        let mut archs = vec![Architecture::Arm64];
        let mut encrypted = false;
        let mut signed = None;
        let mut imported_libraries = Vec::new();

        if let Some(ref app_dir) = ipa_app_dir {
            metadata.insert("ipa_app_bundle".to_string(), app_dir.clone());
            // Guess primary binary name: Payload/<Name>.app/<Name>
            if let Some(name_part) = app_dir
                .strip_prefix("Payload/")
                .and_then(|s| s.strip_suffix(".app/"))
            {
                let bin_entry_name = format!("{}{}", app_dir, name_part);
                if let Some(entry) = entries.iter().find(|e| e.name == bin_entry_name) {
                    if entry.compression_method == 0 {
                        if let Some(data_off) =
                            zip_local_data_offset(reader, entry.local_header_offset, file_size)?
                        {
                            let mut magic = [0u8; 4];
                            if read_exact_at(reader, data_off, &mut magic)?
                                && macho_java::is_macho_or_java_magic(&magic)
                            {
                                if let Ok(inner) = macho_java::parse_single_macho(
                                    reader, data_off, path_hint, file_size,
                                ) {
                                    archs = inner.architectures;
                                    encrypted = inner.drm_or_encrypted;
                                    signed = inner.signed_indicator;
                                    imported_libraries = inner.imported_libraries;
                                    warnings.extend(inner.warnings);
                                    for (k, v) in inner.metadata {
                                        metadata.entry(k).or_insert(v);
                                    }
                                }
                            }
                        }
                    } else {
                        metadata.insert(
                            "ipa_binary_note".to_string(),
                            "embedded Mach-O binary is DEFLATE-compressed inside IPA; architecture inferred as iOS arm64".to_string(),
                        );
                    }
                }
            }
        }

        return Ok(ApplicationAnalysis {
            path: path_hint.to_string(),
            file_size_bytes: file_size,
            sha256: None,
            format: ExecutableFormat::Ipa,
            ecosystem: Ecosystem::Apple,
            guest_os: GuestOs::Ios,
            architectures: archs,
            abi: Abi::DarwinMachO,
            endianness: Endianness::Little,
            confidence: DetectionConfidence::High,
            extension_mismatch: false,
            drm_or_encrypted: encrypted,
            kernel_or_driver_binary: false,
            signed_indicator: signed,
            executable_permission: None,
            imported_libraries,
            metadata,
            warnings,
        });
    }

    // 5. Java Archive (JAR)
    if has_jar_manifest || class_file_count > 0 {
        metadata.insert("class_file_count".to_string(), class_file_count.to_string());
        if let Some(mf) = entries.iter().find(|e| e.name == "META-INF/MANIFEST.MF") {
            if mf.compression_method == 0 && mf.uncompressed_size <= 64 * 1024 {
                if let Some(data_off) =
                    zip_local_data_offset(reader, mf.local_header_offset, file_size)?
                {
                    let mut buf = vec![0u8; mf.uncompressed_size as usize];
                    if read_exact_at(reader, data_off, &mut buf)? {
                        if let Ok(text) = std::str::from_utf8(&buf) {
                            for line in text.lines() {
                                if let Some(mc) = line.strip_prefix("Main-Class:") {
                                    metadata.insert(
                                        "jar_main_class".to_string(),
                                        mc.trim().to_string(),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        return Ok(ApplicationAnalysis {
            path: path_hint.to_string(),
            file_size_bytes: file_size,
            sha256: None,
            format: ExecutableFormat::JavaJar,
            ecosystem: Ecosystem::Java,
            guest_os: GuestOs::CrossPlatform,
            architectures: vec![Architecture::JvmBytecode],
            abi: Abi::Jvm,
            endianness: Endianness::Big,
            confidence: DetectionConfidence::High,
            extension_mismatch: false,
            drm_or_encrypted: false,
            kernel_or_driver_binary: false,
            signed_indicator: Some(has_v1_apk_sig),
            executable_permission: None,
            imported_libraries: Vec::new(),
            metadata,
            warnings,
        });
    }

    // 6. Generic ZIP archive
    Ok(ApplicationAnalysis {
        path: path_hint.to_string(),
        file_size_bytes: file_size,
        sha256: None,
        format: ExecutableFormat::ZipArchive,
        ecosystem: Ecosystem::Unknown,
        guest_os: GuestOs::Unknown,
        architectures: vec![Architecture::Unknown],
        abi: Abi::Unknown,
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

fn extract_android_lib_abi(entry_name: &str) -> Option<&str> {
    if !entry_name.ends_with(".so") {
        return None;
    }
    let parts: Vec<&str> = entry_name.split('/').collect();
    // Patterns: lib/<abi>/libfoo.so or base/lib/<abi>/libfoo.so
    if parts.len() == 3 && parts[0] == "lib" {
        return Some(parts[1]);
    }
    if parts.len() == 4 && parts[1] == "lib" {
        return Some(parts[2]);
    }
    None
}

fn map_android_abis(abis: &BTreeSet<String>, is_bundle: bool) -> Vec<Architecture> {
    if abis.is_empty() {
        return vec![Architecture::DalvikBytecode];
    }
    let mut out = Vec::new();
    for abi in abis {
        let arch = match abi.as_str() {
            "arm64-v8a" => Architecture::Arm64,
            "armeabi-v7a" | "armeabi" => Architecture::Arm32,
            "x86_64" => Architecture::X86_64,
            "x86" => Architecture::X86,
            "riscv64" => Architecture::RiscV64,
            "mips" | "mips64" => Architecture::Mips,
            _ => Architecture::Unknown,
        };
        if !out.contains(&arch) {
            out.push(arch);
        }
    }
    if is_bundle && !out.contains(&Architecture::DalvikBytecode) {
        out.push(Architecture::DalvikBytecode);
    }
    out
}

fn check_apk_signing_block_v2<R: Read + Seek>(
    reader: &mut R,
    cd_offset: Option<u64>,
) -> Result<bool> {
    let Some(cd_off) = cd_offset else {
        return Ok(false);
    };
    if cd_off < 16 {
        return Ok(false);
    }
    let mut magic = [0u8; 16];
    if read_exact_at(reader, cd_off - 16, &mut magic)? {
        Ok(&magic == b"APK Sig Block 42")
    } else {
        Ok(false)
    }
}

fn zip_local_data_offset<R: Read + Seek>(
    reader: &mut R,
    local_header_offset: u64,
    file_size: u64,
) -> Result<Option<u64>> {
    if local_header_offset.saturating_add(30) > file_size {
        return Ok(None);
    }
    let mut lfh = [0u8; 30];
    if !read_exact_at(reader, local_header_offset, &mut lfh)? || &lfh[0..4] != b"PK\x03\x04" {
        return Ok(None);
    }
    let name_len = u16::from_le_bytes([lfh[26], lfh[27]]) as u64;
    let extra_len = u16::from_le_bytes([lfh[28], lfh[29]]) as u64;
    let data_off = local_header_offset
        .saturating_add(30)
        .saturating_add(name_len)
        .saturating_add(extra_len);
    if data_off <= file_size {
        Ok(Some(data_off))
    } else {
        Ok(None)
    }
}

fn read_zip_entries<R: Read + Seek>(
    reader: &mut R,
    file_size: u64,
) -> Result<(Vec<ZipEntryInfo>, Option<u64>, bool)> {
    // 1. Try reading End of Central Directory (EOCD) near end of file.
    if file_size >= 22 {
        let scan_len = (file_size as usize).min(MAX_EOCD_SCAN);
        let scan_start = file_size - scan_len as u64;
        let mut tail = vec![0u8; scan_len];
        if read_exact_at(reader, scan_start, &mut tail)? {
            for i in (0..=scan_len.saturating_sub(22)).rev() {
                if &tail[i..i + 4] == b"PK\x05\x06" {
                    let cd_size =
                        u32::from_le_bytes([tail[i + 12], tail[i + 13], tail[i + 14], tail[i + 15]])
                            as u64;
                    let cd_offset =
                        u32::from_le_bytes([tail[i + 16], tail[i + 17], tail[i + 18], tail[i + 19]])
                            as u64;

                    if cd_offset < file_size && cd_offset.saturating_add(cd_size) <= file_size {
                        let (entries, truncated) =
                            parse_central_directory(reader, cd_offset, cd_size)?;
                        return Ok((entries, Some(cd_offset), truncated));
                    }
                }
            }
        }
    }

    // 2. Fallback: walk sequential Local File Headers (for minimal/unterminated ZIP fixtures).
    let (entries, truncated) = parse_local_headers_fallback(reader, file_size)?;
    Ok((entries, None, truncated))
}

fn parse_central_directory<R: Read + Seek>(
    reader: &mut R,
    cd_offset: u64,
    cd_size: u64,
) -> Result<(Vec<ZipEntryInfo>, bool)> {
    let mut entries = Vec::new();
    let mut pos = cd_offset;
    let end = cd_offset.saturating_add(cd_size);
    let mut truncated = false;

    while pos.saturating_add(46) <= end {
        if entries.len() >= MAX_ZIP_ENTRIES {
            truncated = true;
            break;
        }
        let mut hdr = [0u8; 46];
        if !read_exact_at(reader, pos, &mut hdr)? || &hdr[0..4] != b"PK\x01\x02" {
            break;
        }
        let method = u16::from_le_bytes([hdr[10], hdr[11]]);
        let uncomp_size = u32::from_le_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]) as u64;
        let name_len = u16::from_le_bytes([hdr[28], hdr[29]]) as usize;
        let extra_len = u16::from_le_bytes([hdr[30], hdr[31]]) as u64;
        let comment_len = u16::from_le_bytes([hdr[32], hdr[33]]) as u64;
        let local_off = u32::from_le_bytes([hdr[42], hdr[43], hdr[44], hdr[45]]) as u64;

        let name_start = pos + 46;
        if name_start.saturating_add(name_len as u64) > end {
            break;
        }
        let mut name_bytes = vec![0u8; name_len];
        if !read_exact_at(reader, name_start, &mut name_bytes)? {
            break;
        }
        let name = String::from_utf8_lossy(&name_bytes).into_owned();
        entries.push(ZipEntryInfo {
            name,
            compression_method: method,
            local_header_offset: local_off,
            uncompressed_size: uncomp_size,
        });

        pos = name_start
            .saturating_add(name_len as u64)
            .saturating_add(extra_len)
            .saturating_add(comment_len);
    }

    Ok((entries, truncated))
}

fn parse_local_headers_fallback<R: Read + Seek>(
    reader: &mut R,
    file_size: u64,
) -> Result<(Vec<ZipEntryInfo>, bool)> {
    let mut entries = Vec::new();
    let mut pos: u64 = 0;
    let mut truncated = false;

    while pos.saturating_add(30) <= file_size {
        if entries.len() >= MAX_ZIP_ENTRIES {
            truncated = true;
            break;
        }
        let mut lfh = [0u8; 30];
        if !read_exact_at(reader, pos, &mut lfh)? || &lfh[0..4] != b"PK\x03\x04" {
            break;
        }
        let method = u16::from_le_bytes([lfh[8], lfh[9]]);
        let comp_size = u32::from_le_bytes([lfh[18], lfh[19], lfh[20], lfh[21]]) as u64;
        let uncomp_size = u32::from_le_bytes([lfh[22], lfh[23], lfh[24], lfh[25]]) as u64;
        let name_len = u16::from_le_bytes([lfh[26], lfh[27]]) as usize;
        let extra_len = u16::from_le_bytes([lfh[28], lfh[29]]) as u64;

        let name_start = pos + 30;
        if name_start.saturating_add(name_len as u64) > file_size {
            break;
        }
        let mut name_bytes = vec![0u8; name_len];
        if !read_exact_at(reader, name_start, &mut name_bytes)? {
            break;
        }
        let name = String::from_utf8_lossy(&name_bytes).into_owned();
        entries.push(ZipEntryInfo {
            name,
            compression_method: method,
            local_header_offset: pos,
            uncompressed_size: uncomp_size,
        });

        let next = name_start
            .saturating_add(name_len as u64)
            .saturating_add(extra_len)
            .saturating_add(comp_size);
        if next <= pos {
            break;
        }
        pos = next;
    }

    Ok((entries, truncated))
}
