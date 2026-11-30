//! ELF (32/64-bit, LE/BE) and AppImage (Type 1 & Type 2) binary parser, including
//! static-PIE (`DF_1_PIE`) detection and bounded `PT_DYNAMIC` (`DT_NEEDED`, `DT_RPATH`,
//! `DT_RUNPATH`) dependency extraction.

use std::collections::BTreeMap;
use std::io::{Read, Seek};

use renv_common::{
    Abi, ApplicationAnalysis, Architecture, DetectionConfidence, Ecosystem, Endianness,
    ExecutableFormat, GuestOs, Result,
};

use crate::read_exact_at;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;

const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;
const DT_STRSZ: u64 = 10;
const DT_RPATH: u64 = 15;
const DT_RUNPATH: u64 = 29;
const DT_FLAGS_1: u64 = 0x6fff_fffb;
const DF_1_PIE: u64 = 0x0800_0000;

#[derive(Debug, Clone, Copy)]
struct LoadSegment {
    vaddr: u64,
    offset: u64,
    filesz: u64,
}

impl LoadSegment {
    fn vaddr_to_offset(&self, addr: u64) -> Option<u64> {
        if addr >= self.vaddr && addr < self.vaddr.saturating_add(self.filesz) {
            Some(self.offset.saturating_add(addr - self.vaddr))
        } else {
            None
        }
    }
}

pub fn parse_elf<R: Read + Seek>(
    reader: &mut R,
    path_hint: &str,
    file_size: u64,
) -> Result<ApplicationAnalysis> {
    let mut ehdr = [0u8; 64];
    let mut metadata = BTreeMap::new();
    let mut warnings = Vec::new();

    let mut ident = [0u8; 16];
    if !read_exact_at(reader, 0, &mut ident)? {
        warnings.push("truncated ELF identification header (< 16 bytes)".to_string());
        return Ok(fallback_elf(path_hint, file_size, metadata, warnings));
    }

    let ei_class = ident[4];
    let ei_data = ident[5];
    let ei_osabi = ident[7];

    let appimage_type = if &ident[8..11] == b"AI\x02" {
        Some(2u8)
    } else if &ident[8..11] == b"AI\x01" {
        Some(1u8)
    } else {
        None
    };

    if let Some(t) = appimage_type {
        metadata.insert("appimage_type".to_string(), format!("Type {}", t));
        metadata.insert(
            "appimage_payload".to_string(),
            if t == 2 { "SquashFS" } else { "ISO9660" }.to_string(),
        );
    }

    let endianness = match ei_data {
        1 => Endianness::Little,
        2 => Endianness::Big,
        _ => Endianness::Unknown,
    };
    let is_le = ei_data != 2;
    let is_64 = ei_class == 2;

    let header_len = if is_64 { 64 } else { 52 };
    if !read_exact_at(reader, 0, &mut ehdr[..header_len])? {
        warnings.push("truncated ELF header".to_string());
        return Ok(fallback_elf(path_hint, file_size, metadata, warnings));
    }

    let e_type = read_u16(&ehdr[16..18], is_le);
    let e_machine = read_u16(&ehdr[18..20], is_le);
    let (e_phoff, e_phentsize, e_phnum) = if is_64 {
        (
            read_u64(&ehdr[32..40], is_le),
            read_u16(&ehdr[54..56], is_le) as u64,
            read_u16(&ehdr[56..58], is_le),
        )
    } else {
        (
            read_u32(&ehdr[28..32], is_le) as u64,
            read_u16(&ehdr[42..44], is_le) as u64,
            read_u16(&ehdr[44..46], is_le),
        )
    };

    let arch = map_elf_machine(e_machine, is_64);
    metadata.insert(
        "elf_class".to_string(),
        if is_64 { "ELF64" } else { "ELF32" }.to_string(),
    );
    metadata.insert("elf_machine_id".to_string(), e_machine.to_string());
    metadata.insert("elf_osabi".to_string(), osabi_name(ei_osabi).to_string());

    let mut interp: Option<String> = None;
    let mut dynamic_span: Option<(u64, u64)> = None;
    let mut load_segments: Vec<LoadSegment> = Vec::new();
    let ph_limit = e_phnum.min(128);

    if e_phoff > 0 && e_phentsize >= 32 && ph_limit > 0 {
        for i in 0..ph_limit as u64 {
            let ph_pos = e_phoff.saturating_add(i.saturating_mul(e_phentsize));
            if ph_pos.saturating_add(e_phentsize) > file_size {
                break;
            }
            let read_len = (e_phentsize as usize).min(56);
            let mut ph = [0u8; 56];
            if !read_exact_at(reader, ph_pos, &mut ph[..read_len])? {
                break;
            }
            let p_type = read_u32(&ph[0..4], is_le);
            let (p_offset, p_vaddr, p_filesz) = if is_64 && read_len >= 40 {
                (
                    read_u64(&ph[8..16], is_le),
                    read_u64(&ph[16..24], is_le),
                    read_u64(&ph[32..40], is_le),
                )
            } else if !is_64 && read_len >= 20 {
                (
                    read_u32(&ph[4..8], is_le) as u64,
                    read_u32(&ph[8..12], is_le) as u64,
                    read_u32(&ph[16..20], is_le) as u64,
                )
            } else {
                (0, 0, 0)
            };

            if p_type == PT_LOAD && load_segments.len() < 64 {
                load_segments.push(LoadSegment {
                    vaddr: p_vaddr,
                    offset: p_offset,
                    filesz: p_filesz,
                });
            } else if p_type == PT_DYNAMIC {
                dynamic_span = Some((p_offset, p_filesz));
            } else if p_type == PT_INTERP && p_offset > 0 && p_filesz > 0 && p_offset < file_size {
                let cap = (p_filesz as usize).min(256);
                let mut buf = vec![0u8; cap];
                if read_exact_at(reader, p_offset, &mut buf)? {
                    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
                    if let Ok(s) = std::str::from_utf8(&buf[..end]) {
                        interp = Some(s.to_string());
                    }
                }
            }
        }
    }

    let mut imported_libraries = Vec::new();
    let mut is_pie_flag = false;

    if let Some((dyn_off, dyn_sz)) = dynamic_span {
        let dyn_info = parse_dynamic_section(
            reader,
            dyn_off,
            dyn_sz,
            is_64,
            is_le,
            &load_segments,
            file_size,
        )?;
        is_pie_flag = dyn_info.is_pie;
        imported_libraries = dyn_info.needed;
        if let Some(rp) = dyn_info.rpath {
            metadata.insert("elf_rpath".to_string(), rp);
        }
        if let Some(rp) = dyn_info.runpath {
            metadata.insert("elf_runpath".to_string(), rp);
        }
    }

    let is_static_pie = e_type == 3 && interp.is_none() && is_pie_flag && imported_libraries.is_empty();
    let has_dynamic_deps = interp.is_some() || !imported_libraries.is_empty();

    if let Some(ref p) = interp {
        metadata.insert("elf_interpreter".to_string(), p.clone());
    }
    metadata.insert(
        "elf_linkage".to_string(),
        if is_static_pie {
            "static-pie"
        } else if has_dynamic_deps || dynamic_span.is_some() {
            "dynamic"
        } else {
            "static"
        }
        .to_string(),
    );

    let (guest_os, ecosystem, abi) =
        classify_elf_os_and_abi(ei_osabi, interp.as_deref(), has_dynamic_deps, is_static_pie);

    let format = if appimage_type.is_some() {
        ExecutableFormat::AppImage
    } else {
        match e_type {
            1 => ExecutableFormat::ElfRelocatable,
            2 => ExecutableFormat::ElfExecutable,
            3 => {
                if interp.is_some() || is_pie_flag {
                    metadata.insert("elf_pie".to_string(), "true".to_string());
                    ExecutableFormat::ElfExecutable
                } else {
                    ExecutableFormat::ElfSharedLibrary
                }
            }
            _ => ExecutableFormat::ElfExecutable,
        }
    };

    Ok(ApplicationAnalysis {
        path: path_hint.to_string(),
        file_size_bytes: file_size,
        sha256: None,
        format,
        ecosystem,
        guest_os,
        architectures: vec![arch],
        abi,
        endianness,
        confidence: DetectionConfidence::Definitive,
        extension_mismatch: false,
        drm_or_encrypted: false,
        kernel_or_driver_binary: false,
        signed_indicator: None,
        executable_permission: None,
        imported_libraries,
        metadata,
        warnings,
    })
}

struct DynamicSectionInfo {
    needed: Vec<String>,
    rpath: Option<String>,
    runpath: Option<String>,
    is_pie: bool,
}

fn parse_dynamic_section<R: Read + Seek>(
    reader: &mut R,
    dyn_off: u64,
    dyn_sz: u64,
    is_64: bool,
    is_le: bool,
    loads: &[LoadSegment],
    file_size: u64,
) -> Result<DynamicSectionInfo> {
    let entry_size: u64 = if is_64 { 16 } else { 8 };
    let count = (dyn_sz / entry_size).min(512);

    let mut needed_offsets: Vec<u64> = Vec::new();
    let mut rpath_off: Option<u64> = None;
    let mut runpath_off: Option<u64> = None;
    let mut strtab_vaddr: Option<u64> = None;
    let mut strsz: Option<u64> = None;
    let mut is_pie = false;

    for i in 0..count {
        let pos = dyn_off.saturating_add(i.saturating_mul(entry_size));
        if pos.saturating_add(entry_size) > file_size {
            break;
        }
        let mut raw = [0u8; 16];
        if !read_exact_at(reader, pos, &mut raw[..entry_size as usize])? {
            break;
        }
        let (tag, val) = if is_64 {
            (read_u64(&raw[0..8], is_le), read_u64(&raw[8..16], is_le))
        } else {
            (
                read_u32(&raw[0..4], is_le) as u64,
                read_u32(&raw[4..8], is_le) as u64,
            )
        };

        match tag {
            DT_NULL => break,
            DT_NEEDED => {
                if needed_offsets.len() < 128 {
                    needed_offsets.push(val);
                }
            }
            DT_STRTAB => strtab_vaddr = Some(val),
            DT_STRSZ => strsz = Some(val),
            DT_RPATH => rpath_off = Some(val),
            DT_RUNPATH => runpath_off = Some(val),
            DT_FLAGS_1 => {
                if (val & DF_1_PIE) != 0 {
                    is_pie = true;
                }
            }
            _ => {}
        }
    }

    let mut needed = Vec::new();
    let mut rpath = None;
    let mut runpath = None;

    if let Some(vaddr) = strtab_vaddr {
        // Resolve DT_STRTAB virtual address via PT_LOAD (fall back to treating vaddr as direct file offset for simple fixtures).
        let strtab_file_off = loads
            .iter()
            .find_map(|s| s.vaddr_to_offset(vaddr))
            .or_else(|| if vaddr < file_size { Some(vaddr) } else { None });

        if let Some(base) = strtab_file_off {
            let max_strtab = strsz.unwrap_or(64 * 1024).min(256 * 1024);
            for off in needed_offsets {
                if off < max_strtab {
                    if let Some(s) = read_c_string(reader, base.saturating_add(off), file_size, 256)? {
                        if !s.is_empty() && !needed.contains(&s) {
                            needed.push(s);
                        }
                    }
                }
            }
            if let Some(off) = rpath_off {
                if off < max_strtab {
                    rpath = read_c_string(reader, base.saturating_add(off), file_size, 512)?;
                }
            }
            if let Some(off) = runpath_off {
                if off < max_strtab {
                    runpath = read_c_string(reader, base.saturating_add(off), file_size, 512)?;
                }
            }
        }
    }

    Ok(DynamicSectionInfo {
        needed,
        rpath,
        runpath,
        is_pie,
    })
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

fn classify_elf_os_and_abi(
    ei_osabi: u8,
    interp: Option<&str>,
    has_dynamic_deps: bool,
    is_static_pie: bool,
) -> (GuestOs, Ecosystem, Abi) {
    if let Some(p) = interp {
        if p.contains("/system/bin/linker") || p.contains("/apex/com.android.runtime") {
            return (GuestOs::Android, Ecosystem::Android, Abi::AndroidBionic);
        }
        if p.contains("musl") {
            return (GuestOs::Linux, Ecosystem::Linux, Abi::MuslLinux);
        }
        if p.contains("ld-linux") || p.contains("ld64.so") || p.contains("/lib64/ld-") {
            return (GuestOs::Linux, Ecosystem::Linux, Abi::GnuLinux);
        }
        if p.contains("ld-elf.so") {
            return (GuestOs::FreeBsd, Ecosystem::Linux, Abi::Unknown);
        }
    }

    if is_static_pie {
        return (GuestOs::Linux, Ecosystem::Linux, Abi::LinuxStatic);
    }

    match ei_osabi {
        3 => (
            GuestOs::Linux,
            Ecosystem::Linux,
            if has_dynamic_deps {
                Abi::GnuLinux
            } else {
                Abi::LinuxStatic
            },
        ),
        9 => (GuestOs::FreeBsd, Ecosystem::Linux, Abi::Unknown),
        0 => (
            GuestOs::Linux,
            Ecosystem::Linux,
            if has_dynamic_deps {
                Abi::GnuLinux
            } else {
                Abi::LinuxStatic
            },
        ),
        _ => (GuestOs::Linux, Ecosystem::Linux, Abi::Unknown),
    }
}

fn map_elf_machine(machine: u16, is_64: bool) -> Architecture {
    match machine {
        3 => Architecture::X86,
        62 => Architecture::X86_64,
        40 => Architecture::Arm32,
        183 => Architecture::Arm64,
        243 => {
            if is_64 {
                Architecture::RiscV64
            } else {
                Architecture::RiscV32
            }
        }
        20 => Architecture::PowerPc32,
        21 => Architecture::PowerPc64,
        258 => Architecture::LoongArch64,
        8 | 10 => Architecture::Mips,
        22 => Architecture::S390x,
        _ => Architecture::Unknown,
    }
}

fn osabi_name(osabi: u8) -> &'static str {
    match osabi {
        0 => "UNIX System V",
        3 => "GNU/Linux",
        6 => "Solaris",
        9 => "FreeBSD",
        12 => "OpenBSD",
        _ => "Other",
    }
}

fn fallback_elf(
    path_hint: &str,
    file_size: u64,
    metadata: BTreeMap<String, String>,
    warnings: Vec<String>,
) -> ApplicationAnalysis {
    ApplicationAnalysis {
        path: path_hint.to_string(),
        file_size_bytes: file_size,
        sha256: None,
        format: ExecutableFormat::ElfExecutable,
        ecosystem: Ecosystem::Linux,
        guest_os: GuestOs::Linux,
        architectures: vec![Architecture::Unknown],
        abi: Abi::Unknown,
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
    }
}

fn read_u16(b: &[u8], le: bool) -> u16 {
    if le {
        u16::from_le_bytes([b[0], b[1]])
    } else {
        u16::from_be_bytes([b[0], b[1]])
    }
}

fn read_u32(b: &[u8], le: bool) -> u32 {
    if le {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    } else {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    }
}

fn read_u64(b: &[u8], le: bool) -> u64 {
    if le {
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    } else {
        u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    }
}
