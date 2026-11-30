//! Content-based application, binary format, CPU architecture, and ABI detection.
//!
//! `renv-detect` inspects actual file headers, structural metadata, and container manifests
//! using bounded I/O (`Read + Seek`) rather than trusting filename extensions.

pub mod deb;
pub mod elf;
pub mod macho_java;
pub mod msi;
pub mod pe;
pub mod rpm;
pub mod text;
pub mod wasm;
pub mod zip_pkg;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use renv_common::sha256::sha256_file;
use renv_common::{
    Abi, ApplicationAnalysis, Architecture, DetectionConfidence, Ecosystem, Endianness,
    ExecutableFormat, GuestOs, RenvError, Result,
};

/// Options controlling static file inspection.
#[derive(Debug, Clone, Default)]
pub struct InspectOptions {
    /// When true, stream the file to compute its SHA-256 integrity digest.
    pub compute_sha256: bool,
}

/// Inspects an application or binary file on disk by reading its real contents.
pub fn inspect_file(path: &Path, options: &InspectOptions) -> Result<ApplicationAnalysis> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(RenvError::FileNotFound(path.to_path_buf()));
        }
        Err(e) => return Err(RenvError::io(path, e)),
    };

    if meta.is_dir() {
        return Err(RenvError::IsDirectory(path.to_path_buf()));
    }

    let file_size = meta.len();
    let exec_perm = check_executable_permission(&meta);
    let mut file = File::open(path).map_err(|e| RenvError::io(path, e))?;
    let path_str = path.to_string_lossy().into_owned();

    let mut analysis = inspect_reader(&mut file, &path_str, file_size)?;
    analysis.executable_permission = exec_perm;

    if options.compute_sha256 {
        let digest = sha256_file(path).map_err(|e| RenvError::io(path, e))?;
        analysis.sha256 = Some(digest);
    }

    Ok(analysis)
}

#[cfg(unix)]
fn check_executable_permission(meta: &fs::Metadata) -> Option<bool> {
    use std::os::unix::fs::PermissionsExt;
    Some((meta.permissions().mode() & 0o111) != 0)
}

#[cfg(not(unix))]
fn check_executable_permission(meta: &fs::Metadata) -> Option<bool> {
    // Windows does not use POSIX mode bits; readable regular files can be invoked if format matches.
    Some(meta.is_file())
}

/// Inspects any `Read + Seek` stream representing a file of known size.
pub fn inspect_reader<R: Read + Seek>(
    reader: &mut R,
    path_hint: &str,
    file_size: u64,
) -> Result<ApplicationAnalysis> {
    reader.seek(SeekFrom::Start(0))?;
    let mut probe = [0u8; 64];
    let probe_len = read_up_to(reader, &mut probe)?;
    let head = &probe[..probe_len];

    let mut analysis = if head.is_empty() {
        unknown_analysis(path_hint, file_size, Some("file is empty (0 bytes)"))
    } else if head.len() >= 2 && &head[0..2] == b"MZ" {
        if let Some(a) = pe::parse_pe(reader, path_hint, file_size)? {
            a
        } else {
            unknown_analysis(
                path_hint,
                file_size,
                Some("starts with DOS 'MZ' header but lacks a valid PE signature"),
            )
        }
    } else if head.len() >= 4 && &head[0..4] == b"\x7fELF" {
        elf::parse_elf(reader, path_hint, file_size)?
    } else if head.len() >= 4 && &head[0..4] == b"\0asm" {
        wasm::parse_wasm(reader, path_hint, file_size)?
    } else if head.len() >= 8 && &head[0..8] == b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1" {
        msi::parse_ole2_or_msi(reader, path_hint, file_size)?
    } else if head.len() >= 8 && &head[0..8] == b"!<arch>\n" {
        deb::parse_deb_or_ar(reader, path_hint, file_size)?
    } else if head.len() >= 4 && &head[0..4] == b"\xED\xAB\xEE\xDB" {
        rpm::parse_rpm(reader, path_hint, file_size)?
    } else if head.len() >= 4 && macho_java::is_macho_or_java_magic(&head[0..4]) {
        macho_java::parse_macho_or_java(reader, path_hint, file_size)?
    } else if head.len() >= 4 && zip_pkg::is_zip_magic(&head[0..4]) {
        zip_pkg::parse_zip_package(reader, path_hint, file_size)?
    } else if let Some(a) = text::parse_text_or_script(reader, path_hint, file_size)? {
        a
    } else {
        unknown_analysis(path_hint, file_size, None)
    };

    // Flag extension-vs-content mismatches (important for security and honest detection).
    if let Some(ext) = extract_extension(path_hint) {
        if is_extension_mismatch(&ext, analysis.format) {
            analysis.extension_mismatch = true;
            analysis.warnings.push(format!(
                "filename extension '.{}' contradicts detected binary content ({})",
                ext,
                analysis.format.display_name()
            ));
        }
    }

    Ok(analysis)
}

pub(crate) fn read_up_to<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

pub(crate) fn read_exact_at<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    buf: &mut [u8],
) -> std::io::Result<bool> {
    reader.seek(SeekFrom::Start(offset))?;
    let n = read_up_to(reader, buf)?;
    Ok(n == buf.len())
}

fn unknown_analysis(
    path_hint: &str,
    file_size: u64,
    warning: Option<&str>,
) -> ApplicationAnalysis {
    let mut warnings = Vec::new();
    if let Some(w) = warning {
        warnings.push(w.to_string());
    }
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
        warnings,
    }
}

fn extract_extension(path: &str) -> Option<String> {
    Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
}

fn is_extension_mismatch(ext: &str, format: ExecutableFormat) -> bool {
    if format == ExecutableFormat::Unknown {
        return false;
    }
    match ext {
        "exe" => !matches!(
            format,
            ExecutableFormat::PeExe | ExecutableFormat::DotNetAssembly
        ),
        "dll" => !matches!(
            format,
            ExecutableFormat::PeDll | ExecutableFormat::DotNetAssembly
        ),
        "msi" | "msp" => format != ExecutableFormat::MsiInstaller,
        "appimage" => format != ExecutableFormat::AppImage,
        "deb" => format != ExecutableFormat::DebPackage,
        "rpm" => format != ExecutableFormat::RpmPackage,
        "apk" => format != ExecutableFormat::Apk,
        "apks" => format != ExecutableFormat::Apks,
        "aab" => format != ExecutableFormat::Aab,
        "ipa" => format != ExecutableFormat::Ipa,
        "jar" => format != ExecutableFormat::JavaJar,
        "class" => format != ExecutableFormat::JavaClass,
        "wasm" => !matches!(
            format,
            ExecutableFormat::WebAssemblyModule | ExecutableFormat::WebAssemblyComponent
        ),
        "html" | "htm" => format != ExecutableFormat::HtmlDocument,
        "js" | "mjs" | "cjs" => format != ExecutableFormat::JavaScript,
        // Non-executable document/media extensions hiding an executable binary.
        "txt" | "md" | "pdf" | "png" | "jpg" | "jpeg" | "gif" | "svg" | "csv" | "json" => {
            matches!(
                format,
                ExecutableFormat::PeExe
                    | ExecutableFormat::PeDll
                    | ExecutableFormat::DotNetAssembly
                    | ExecutableFormat::MsiInstaller
                    | ExecutableFormat::ElfExecutable
                    | ExecutableFormat::ElfSharedLibrary
                    | ExecutableFormat::AppImage
                    | ExecutableFormat::MachOExecutable
                    | ExecutableFormat::MachOUniversal
                    | ExecutableFormat::Apk
                    | ExecutableFormat::Ipa
                    | ExecutableFormat::ShellScript
            )
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn handles_empty_and_truncated_inputs_without_panicking() {
        let empty: &[u8] = &[];
        let a = inspect_reader(&mut Cursor::new(empty), "empty.bin", 0).unwrap();
        assert_eq!(a.format, ExecutableFormat::Unknown);
        assert_eq!(a.confidence, DetectionConfidence::None);

        // Truncated MZ, ELF, Mach-O, RPM, OLE2, ZIP headers must never panic.
        for sample in [
            b"MZ\x00\x00".as_slice(),
            b"\x7fELF\x02\x01".as_slice(),
            b"\xFE\xED\xFA\xCF\x00".as_slice(),
            b"\xCA\xFE\xBA\xBE\x00\x00".as_slice(),
            b"\xED\xAB\xEE\xDB\x03".as_slice(),
            b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1".as_slice(),
            b"PK\x03\x04truncated".as_slice(),
            b"\x00asm\x01".as_slice(),
        ] {
            let res = inspect_reader(&mut Cursor::new(sample), "fuzz.bin", sample.len() as u64);
            assert!(res.is_ok(), "parser errored unexpectedly on truncated input");
        }
    }
}
