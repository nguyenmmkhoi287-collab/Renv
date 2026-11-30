//! Windows PE/COFF (EXE, DLL) and .NET CLR assembly binary parser, including
//! bounded Import Directory (`IMAGE_IMPORT_DESCRIPTOR`) DLL extraction.

use std::collections::BTreeMap;
use std::io::{Read, Seek};

use renv_common::{
    Abi, ApplicationAnalysis, Architecture, DetectionConfidence, Ecosystem, Endianness,
    ExecutableFormat, GuestOs, Result,
};

use crate::read_exact_at;

const IMAGE_FILE_DLL: u16 = 0x2000;
const PE32_MAGIC: u16 = 0x010B;
const PE32PLUS_MAGIC: u16 = 0x020B;
const COMIMAGE_FLAGS_ILONLY: u32 = 0x0000_0001;
const COMIMAGE_FLAGS_32BITREQUIRED: u32 = 0x0000_0002;
const COMIMAGE_FLAGS_STRONGNAMESIGNED: u32 = 0x0000_0008;
const MAX_IMPORT_DESCRIPTORS: usize = 256;

#[derive(Debug, Clone, Copy)]
struct PeSection {
    virt_addr: u32,
    virt_size: u32,
    raw_ptr: u32,
    raw_size: u32,
}

impl PeSection {
    fn rva_to_file_offset(&self, rva: u32) -> Option<u64> {
        let span = self.virt_size.max(self.raw_size);
        if rva >= self.virt_addr && rva < self.virt_addr.saturating_add(span) {
            Some(self.raw_ptr as u64 + (rva - self.virt_addr) as u64)
        } else {
            None
        }
    }
}

pub fn parse_pe<R: Read + Seek>(
    reader: &mut R,
    path_hint: &str,
    file_size: u64,
) -> Result<Option<ApplicationAnalysis>> {
    let mut dos = [0u8; 64];
    if !read_exact_at(reader, 0, &mut dos)? {
        return Ok(None);
    }
    if &dos[0..2] != b"MZ" {
        return Ok(None);
    }

    let pe_offset = u32::from_le_bytes([dos[0x3C], dos[0x3D], dos[0x3E], dos[0x3F]]) as u64;
    if pe_offset < 0x40 || pe_offset.saturating_add(24) > file_size {
        return Ok(None);
    }

    let mut pe_sig_and_coff = [0u8; 24];
    if !read_exact_at(reader, pe_offset, &mut pe_sig_and_coff)? {
        return Ok(None);
    }
    if &pe_sig_and_coff[0..4] != b"PE\0\0" {
        return Ok(None);
    }

    let machine = u16::from_le_bytes([pe_sig_and_coff[4], pe_sig_and_coff[5]]);
    let num_sections = u16::from_le_bytes([pe_sig_and_coff[6], pe_sig_and_coff[7]]);
    let opt_size = u16::from_le_bytes([pe_sig_and_coff[20], pe_sig_and_coff[21]]) as usize;
    let characteristics = u16::from_le_bytes([pe_sig_and_coff[22], pe_sig_and_coff[23]]);

    let pe_arch = map_pe_machine(machine);
    let is_dll = (characteristics & IMAGE_FILE_DLL) != 0;

    let mut metadata = BTreeMap::new();
    let mut warnings = Vec::new();
    metadata.insert("pe_machine_hex".to_string(), format!("0x{:04x}", machine));
    metadata.insert("pe_sections".to_string(), num_sections.to_string());

    let mut is_pe32_plus = false;
    let mut subsystem: Option<u16> = None;
    let mut signed_indicator: Option<bool> = None;
    let mut import_rva: u32 = 0;
    let mut import_size: u32 = 0;
    let mut clr_rva: u32 = 0;
    let mut clr_size: u32 = 0;

    let opt_offset = pe_offset + 24;
    let read_opt_len = opt_size.min(512);
    if read_opt_len >= 2 && opt_offset.saturating_add(read_opt_len as u64) <= file_size {
        let mut opt = vec![0u8; read_opt_len];
        if read_exact_at(reader, opt_offset, &mut opt)? {
            let magic = u16::from_le_bytes([opt[0], opt[1]]);
            match magic {
                PE32_MAGIC => {
                    is_pe32_plus = false;
                    metadata.insert("pe_format".to_string(), "PE32 (32-bit)".to_string());
                }
                PE32PLUS_MAGIC => {
                    is_pe32_plus = true;
                    metadata.insert("pe_format".to_string(), "PE32+ (64-bit)".to_string());
                }
                _ => {
                    warnings.push(format!(
                        "unrecognized PE optional header magic 0x{:04x}",
                        magic
                    ));
                }
            }

            if opt.len() >= 70 {
                let sub = u16::from_le_bytes([opt[68], opt[69]]);
                subsystem = Some(sub);
                metadata.insert("pe_subsystem".to_string(), subsystem_name(sub).to_string());
            }

            let dd_count_off = if is_pe32_plus { 108 } else { 92 };
            let dd_table_off = if is_pe32_plus { 112 } else { 96 };

            if opt.len() >= dd_count_off + 4 {
                let num_dd = u32::from_le_bytes([
                    opt[dd_count_off],
                    opt[dd_count_off + 1],
                    opt[dd_count_off + 2],
                    opt[dd_count_off + 3],
                ]) as usize;

                // Entry 1: Import Table (DLL dependencies)
                if num_dd > 1 && opt.len() >= dd_table_off + 2 * 8 {
                    let imp_off = dd_table_off + 8;
                    import_rva = u32::from_le_bytes([
                        opt[imp_off],
                        opt[imp_off + 1],
                        opt[imp_off + 2],
                        opt[imp_off + 3],
                    ]);
                    import_size = u32::from_le_bytes([
                        opt[imp_off + 4],
                        opt[imp_off + 5],
                        opt[imp_off + 6],
                        opt[imp_off + 7],
                    ]);
                }

                // Entry 4: Certificate Table (Authenticode)
                if num_dd > 4 && opt.len() >= dd_table_off + 5 * 8 {
                    let cert_off = dd_table_off + 4 * 8;
                    let cert_file_pos = u32::from_le_bytes([
                        opt[cert_off],
                        opt[cert_off + 1],
                        opt[cert_off + 2],
                        opt[cert_off + 3],
                    ]);
                    let cert_size = u32::from_le_bytes([
                        opt[cert_off + 4],
                        opt[cert_off + 5],
                        opt[cert_off + 6],
                        opt[cert_off + 7],
                    ]);
                    let has_cert = cert_file_pos != 0 && cert_size > 0;
                    signed_indicator = Some(has_cert);
                    if has_cert {
                        metadata.insert(
                            "authenticode_table_bytes".to_string(),
                            cert_size.to_string(),
                        );
                    }
                }

                // Entry 14: CLR Runtime Header (.NET)
                if num_dd > 14 && opt.len() >= dd_table_off + 15 * 8 {
                    let clr_off = dd_table_off + 14 * 8;
                    clr_rva = u32::from_le_bytes([
                        opt[clr_off],
                        opt[clr_off + 1],
                        opt[clr_off + 2],
                        opt[clr_off + 3],
                    ]);
                    clr_size = u32::from_le_bytes([
                        opt[clr_off + 4],
                        opt[clr_off + 5],
                        opt[clr_off + 6],
                        opt[clr_off + 7],
                    ]);
                }
            }
        }
    }

    let section_table_off = opt_offset + opt_size as u64;
    let sections = read_sections(reader, section_table_off, num_sections.min(96), file_size)?;

    let imported_libraries = if import_rva != 0 && import_size > 0 {
        parse_pe_imports(reader, &sections, import_rva, file_size)?
    } else {
        Vec::new()
    };

    let is_kernel_driver = matches!(subsystem, Some(1 | 10 | 11 | 12 | 13));
    let is_dotnet = clr_rva != 0 && clr_size > 0;

    if is_dotnet {
        let mut il_only = true;
        let mut requires_32bit = false;

        if let Some(clr_file_off) = resolve_rva(&sections, clr_rva) {
            let mut cor20 = [0u8; 20];
            if read_exact_at(reader, clr_file_off, &mut cor20)? {
                let major = u16::from_le_bytes([cor20[4], cor20[5]]);
                let minor = u16::from_le_bytes([cor20[6], cor20[7]]);
                let flags = u32::from_le_bytes([cor20[16], cor20[17], cor20[18], cor20[19]]);
                il_only = (flags & COMIMAGE_FLAGS_ILONLY) != 0;
                requires_32bit = (flags & COMIMAGE_FLAGS_32BITREQUIRED) != 0;
                let strong_named = (flags & COMIMAGE_FLAGS_STRONGNAMESIGNED) != 0;
                metadata.insert(
                    "clr_runtime_version".to_string(),
                    format!("{}.{}", major, minor),
                );
                metadata.insert("dotnet_il_only".to_string(), il_only.to_string());
                metadata.insert("dotnet_strong_named".to_string(), strong_named.to_string());
                metadata.insert(
                    "dotnet_kind".to_string(),
                    if is_dll { "library-dll" } else { "executable" }.to_string(),
                );
            }
        } else {
            metadata.insert(
                "dotnet_kind".to_string(),
                if is_dll { "library-dll" } else { "executable" }.to_string(),
            );
        }

        let (guest_os, architectures) = if il_only && !requires_32bit {
            (GuestOs::CrossPlatform, vec![Architecture::CilBytecode])
        } else if il_only && requires_32bit {
            (
                GuestOs::Windows,
                vec![Architecture::CilBytecode, Architecture::X86],
            )
        } else {
            (GuestOs::Windows, vec![Architecture::CilBytecode, pe_arch])
        };

        return Ok(Some(ApplicationAnalysis {
            path: path_hint.to_string(),
            file_size_bytes: file_size,
            sha256: None,
            format: ExecutableFormat::DotNetAssembly,
            ecosystem: Ecosystem::DotNet,
            guest_os,
            architectures,
            abi: Abi::DotNetClr,
            endianness: Endianness::Little,
            confidence: DetectionConfidence::Definitive,
            extension_mismatch: false,
            drm_or_encrypted: false,
            kernel_or_driver_binary: is_kernel_driver,
            signed_indicator,
            executable_permission: None,
            imported_libraries,
            metadata,
            warnings,
        }));
    }

    let abi = if is_kernel_driver {
        Abi::WindowsNativeKernel
    } else if is_pe32_plus || matches!(pe_arch, Architecture::X86_64 | Architecture::Arm64) {
        Abi::Win64
    } else {
        Abi::Win32
    };

    Ok(Some(ApplicationAnalysis {
        path: path_hint.to_string(),
        file_size_bytes: file_size,
        sha256: None,
        format: if is_dll {
            ExecutableFormat::PeDll
        } else {
            ExecutableFormat::PeExe
        },
        ecosystem: Ecosystem::Windows,
        guest_os: GuestOs::Windows,
        architectures: vec![pe_arch],
        abi,
        endianness: Endianness::Little,
        confidence: DetectionConfidence::Definitive,
        extension_mismatch: false,
        drm_or_encrypted: false,
        kernel_or_driver_binary: is_kernel_driver,
        signed_indicator,
        executable_permission: None,
        imported_libraries,
        metadata,
        warnings,
    }))
}

fn read_sections<R: Read + Seek>(
    reader: &mut R,
    section_table_off: u64,
    num_sections: u16,
    file_size: u64,
) -> Result<Vec<PeSection>> {
    let mut out = Vec::with_capacity(num_sections as usize);
    for i in 0..num_sections as u64 {
        let off = section_table_off.saturating_add(i * 40);
        if off.saturating_add(40) > file_size {
            break;
        }
        let mut sec = [0u8; 40];
        if !read_exact_at(reader, off, &mut sec)? {
            break;
        }
        out.push(PeSection {
            virt_size: u32::from_le_bytes([sec[8], sec[9], sec[10], sec[11]]),
            virt_addr: u32::from_le_bytes([sec[12], sec[13], sec[14], sec[15]]),
            raw_size: u32::from_le_bytes([sec[16], sec[17], sec[18], sec[19]]),
            raw_ptr: u32::from_le_bytes([sec[20], sec[21], sec[22], sec[23]]),
        });
    }
    Ok(out)
}

fn resolve_rva(sections: &[PeSection], rva: u32) -> Option<u64> {
    sections.iter().find_map(|s| s.rva_to_file_offset(rva))
}

fn parse_pe_imports<R: Read + Seek>(
    reader: &mut R,
    sections: &[PeSection],
    import_rva: u32,
    file_size: u64,
) -> Result<Vec<String>> {
    let Some(base_off) = resolve_rva(sections, import_rva) else {
        return Ok(Vec::new());
    };
    let mut libs = Vec::new();
    for i in 0..MAX_IMPORT_DESCRIPTORS as u64 {
        let desc_off = base_off.saturating_add(i * 20);
        if desc_off.saturating_add(20) > file_size {
            break;
        }
        let mut desc = [0u8; 20];
        if !read_exact_at(reader, desc_off, &mut desc)? {
            break;
        }
        if desc.iter().all(|&b| b == 0) {
            break;
        }
        let name_rva = u32::from_le_bytes([desc[12], desc[13], desc[14], desc[15]]);
        if name_rva == 0 {
            continue;
        }
        if let Some(name_off) = resolve_rva(sections, name_rva) {
            if let Some(name) = read_c_string(reader, name_off, file_size, 256)? {
                if !name.is_empty() && !libs.iter().any(|existing: &String| existing.eq_ignore_ascii_case(&name)) {
                    libs.push(name);
                }
            }
        }
    }
    Ok(libs)
}

fn read_c_string<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    file_size: u64,
    max_len: usize,
) -> Result<Option<String>> {
    if offset >= file_size {
        return Ok(None);
    }
    let avail = (file_size - offset).min(max_len as u64) as usize;
    let mut buf = vec![0u8; avail];
    if !read_exact_at(reader, offset, &mut buf)? {
        return Ok(None);
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    Ok(std::str::from_utf8(&buf[..end]).ok().map(str::to_string))
}

fn map_pe_machine(machine: u16) -> Architecture {
    match machine {
        0x014C => Architecture::X86,
        0x8664 => Architecture::X86_64,
        0x01C0 | 0x01C2 | 0x01C4 => Architecture::Arm32,
        0xAA64 => Architecture::Arm64,
        0x5032 => Architecture::RiscV32,
        0x5064 => Architecture::RiscV64,
        0x01F0 | 0x01F1 => Architecture::PowerPc32,
        0x6264 => Architecture::LoongArch64,
        0x0166 | 0x0266 | 0x0366 | 0x0466 => Architecture::Mips,
        _ => Architecture::Unknown,
    }
}

fn subsystem_name(sub: u16) -> &'static str {
    match sub {
        1 => "Native (Kernel Driver / NT Native)",
        2 => "Windows GUI",
        3 => "Windows Console (CUI)",
        5 => "OS/2 Console",
        7 => "POSIX Console",
        9 => "Windows CE GUI",
        10 => "EFI Application",
        11 => "EFI Boot Service Driver",
        12 => "EFI Runtime Driver",
        13 => "EFI ROM",
        14 => "Xbox",
        16 => "Windows Boot Application",
        _ => "Other/Unknown",
    }
}
