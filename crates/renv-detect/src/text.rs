//! Content-based text, HTML, JavaScript, and shebang script detector.

use std::collections::BTreeMap;
use std::io::{Read, Seek};

use renv_common::{
    Abi, ApplicationAnalysis, Architecture, DetectionConfidence, Ecosystem, Endianness,
    ExecutableFormat, GuestOs, Result,
};

use crate::read_exact_at;

pub fn parse_text_or_script<R: Read + Seek>(
    reader: &mut R,
    path_hint: &str,
    file_size: u64,
) -> Result<Option<ApplicationAnalysis>> {
    let read_len = (file_size as usize).min(16 * 1024);
    if read_len == 0 {
        return Ok(None);
    }
    let mut buf = vec![0u8; read_len];
    if !read_exact_at(reader, 0, &mut buf)? {
        return Ok(None);
    }

    // Reject binary data containing NUL bytes.
    if buf.contains(&0) {
        return Ok(None);
    }

    let text = match std::str::from_utf8(&buf) {
        Ok(s) => s,
        Err(_) => return Ok(None),
    };
    let trimmed = text.trim_start_matches('\u{FEFF}').trim_start();
    let mut metadata = BTreeMap::new();

    // 1. Shebang scripts (#!)
    if let Some(first_line) = trimmed.strip_prefix("#!") {
        let interp = first_line
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        metadata.insert("shebang".to_string(), interp.clone());

        let lower = interp.to_ascii_lowercase();
        if lower.contains("node") || lower.contains("deno") || lower.contains("bun") {
            return Ok(Some(ApplicationAnalysis {
                path: path_hint.to_string(),
                file_size_bytes: file_size,
                sha256: None,
                format: ExecutableFormat::JavaScript,
                ecosystem: Ecosystem::Web,
                guest_os: GuestOs::CrossPlatform,
                architectures: vec![Architecture::WebScript],
                abi: Abi::WebBrowser,
                endianness: Endianness::NotApplicable,
                confidence: DetectionConfidence::High,
                extension_mismatch: false,
                drm_or_encrypted: false,
                kernel_or_driver_binary: false,
                signed_indicator: None,
                executable_permission: None,
                imported_libraries: Vec::new(),
                metadata,
                warnings: Vec::new(),
            }));
        }

        return Ok(Some(ApplicationAnalysis {
            path: path_hint.to_string(),
            file_size_bytes: file_size,
            sha256: None,
            format: ExecutableFormat::ShellScript,
            ecosystem: Ecosystem::Linux,
            guest_os: GuestOs::CrossPlatform,
            architectures: vec![Architecture::ArchIndependent],
            abi: Abi::PosixScript,
            endianness: Endianness::NotApplicable,
            confidence: DetectionConfidence::High,
            extension_mismatch: false,
            drm_or_encrypted: false,
            kernel_or_driver_binary: false,
            signed_indicator: None,
            executable_permission: None,
            imported_libraries: Vec::new(),
            metadata,
            warnings: Vec::new(),
        }));
    }

    // 2. HTML Document
    let lower_head: String = trimmed.chars().take(512).collect::<String>().to_ascii_lowercase();
    if lower_head.starts_with("<!doctype html")
        || lower_head.starts_with("<html")
        || (lower_head.contains("<html") && (lower_head.contains("<head") || lower_head.contains("<body")))
    {
        return Ok(Some(ApplicationAnalysis {
            path: path_hint.to_string(),
            file_size_bytes: file_size,
            sha256: None,
            format: ExecutableFormat::HtmlDocument,
            ecosystem: Ecosystem::Web,
            guest_os: GuestOs::CrossPlatform,
            architectures: vec![Architecture::WebScript],
            abi: Abi::WebBrowser,
            endianness: Endianness::NotApplicable,
            confidence: DetectionConfidence::High,
            extension_mismatch: false,
            drm_or_encrypted: false,
            kernel_or_driver_binary: false,
            signed_indicator: None,
            executable_permission: None,
            imported_libraries: Vec::new(),
            metadata,
            warnings: Vec::new(),
        }));
    }

    // 3. JavaScript source heuristic (clearly flagged as Heuristic confidence).
    let js_signals = [
        "import ",
        "export default",
        "export function",
        "export const",
        "module.exports",
        "'use strict'",
        "\"use strict\"",
        "console.log(",
        "document.getElementById(",
        "window.addEventListener(",
        "function ",
    ];
    let signal_hits = js_signals.iter().filter(|&&sig| trimmed.contains(sig)).count();
    let has_js_ext = path_hint.ends_with(".js")
        || path_hint.ends_with(".mjs")
        || path_hint.ends_with(".cjs");

    if signal_hits >= 2 || (signal_hits >= 1 && has_js_ext) {
        metadata.insert("js_heuristic_signals".to_string(), signal_hits.to_string());
        return Ok(Some(ApplicationAnalysis {
            path: path_hint.to_string(),
            file_size_bytes: file_size,
            sha256: None,
            format: ExecutableFormat::JavaScript,
            ecosystem: Ecosystem::Web,
            guest_os: GuestOs::CrossPlatform,
            architectures: vec![Architecture::WebScript],
            abi: Abi::WebBrowser,
            endianness: Endianness::NotApplicable,
            confidence: DetectionConfidence::Heuristic,
            extension_mismatch: false,
            drm_or_encrypted: false,
            kernel_or_driver_binary: false,
            signed_indicator: None,
            executable_permission: None,
            imported_libraries: Vec::new(),
            metadata,
            warnings: vec![
                "detected via JavaScript syntax heuristics (no binary magic header)".to_string(),
            ],
        }));
    }

    Ok(None)
}
