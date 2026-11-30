//! WebAssembly Core Module & Component Model binary parser.

use std::collections::BTreeMap;
use std::io::{Read, Seek};

use renv_common::{
    Abi, ApplicationAnalysis, Architecture, DetectionConfidence, Ecosystem, Endianness,
    ExecutableFormat, GuestOs, Result,
};

use crate::read_exact_at;

pub fn parse_wasm<R: Read + Seek>(
    reader: &mut R,
    path_hint: &str,
    file_size: u64,
) -> Result<ApplicationAnalysis> {
    let mut hdr = [0u8; 8];
    let mut metadata = BTreeMap::new();
    let mut warnings = Vec::new();

    if !read_exact_at(reader, 0, &mut hdr)? {
        warnings.push("truncated WebAssembly header (< 8 bytes)".to_string());
        return Ok(ApplicationAnalysis {
            path: path_hint.to_string(),
            file_size_bytes: file_size,
            sha256: None,
            format: ExecutableFormat::WebAssemblyModule,
            ecosystem: Ecosystem::Web,
            guest_os: GuestOs::CrossPlatform,
            architectures: vec![Architecture::Wasm32],
            abi: Abi::WasmCore,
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
        });
    }

    let version_bytes = &hdr[4..8];
    let is_component = version_bytes[2] == 0x01 && version_bytes[3] == 0x00 && version_bytes[0] >= 0x0A;

    if is_component {
        let ver = u16::from_le_bytes([version_bytes[0], version_bytes[1]]);
        metadata.insert("wasm_component_version".to_string(), format!("0x{:04x}", ver));
        return Ok(ApplicationAnalysis {
            path: path_hint.to_string(),
            file_size_bytes: file_size,
            sha256: None,
            format: ExecutableFormat::WebAssemblyComponent,
            ecosystem: Ecosystem::Web,
            guest_os: GuestOs::CrossPlatform,
            architectures: vec![Architecture::Wasm32],
            abi: Abi::Wasi,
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

    let version = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    metadata.insert("wasm_version".to_string(), version.to_string());

    // Bounded scan of top-level Wasm sections (up to 64 KiB) to detect WASI imports.
    let scan_len = (file_size as usize).min(64 * 1024);
    let mut buf = vec![0u8; scan_len];
    let mut has_wasi = false;
    let mut has_memory64 = false;

    if read_exact_at(reader, 0, &mut buf)? {
        let mut pos = 8usize;
        let mut sections = 0usize;
        while pos < buf.len() && sections < 32 {
            let section_id = buf[pos];
            pos += 1;
            let Some((sec_len, next_pos)) = read_uleb128(&buf, pos) else {
                break;
            };
            pos = next_pos;
            let sec_end = pos.saturating_add(sec_len as usize).min(buf.len());
            let slice = &buf[pos..sec_end];

            // Section 2 = Import Section: check for WASI module import names.
            if section_id == 2 {
                if contains_subslice(slice, b"wasi_snapshot_preview1")
                    || contains_subslice(slice, b"wasi_unstable")
                    || contains_subslice(slice, b"wasi:")
                {
                    has_wasi = true;
                }
            }
            // Section 5 = Memory Section: check memory64 limits bit (bit 2 = 0x04).
            if section_id == 5 && slice.len() >= 2 {
                if let Some((count, mpos)) = read_uleb128(slice, 0) {
                    if count >= 1 && mpos < slice.len() && (slice[mpos] & 0x04) != 0 {
                        has_memory64 = true;
                    }
                }
            }

            pos = pos.saturating_add(sec_len as usize);
            sections += 1;
        }
    }

    let abi = if has_wasi {
        metadata.insert("wasi_imports_detected".to_string(), "true".to_string());
        Abi::Wasi
    } else {
        Abi::WasmCore
    };

    let arch = if has_memory64 {
        Architecture::Wasm64
    } else {
        Architecture::Wasm32
    };

    Ok(ApplicationAnalysis {
        path: path_hint.to_string(),
        file_size_bytes: file_size,
        sha256: None,
        format: ExecutableFormat::WebAssemblyModule,
        ecosystem: Ecosystem::Web,
        guest_os: GuestOs::CrossPlatform,
        architectures: vec![arch],
        abi,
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
    })
}

fn read_uleb128(buf: &[u8], mut pos: usize) -> Option<(u32, usize)> {
    let mut result: u32 = 0;
    let mut shift: u32 = 0;
    while pos < buf.len() && shift < 35 {
        let byte = buf[pos];
        pos += 1;
        result |= ((byte & 0x7F) as u32) << shift;
        if (byte & 0x80) == 0 {
            return Some((result, pos));
        }
        shift += 7;
    }
    None
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}
