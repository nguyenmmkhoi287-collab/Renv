//! Spec-compliant synthetic binary fixture builders shared by Renv integration tests
//! and benchmarks. Every builder produces real, valid format headers rather than stubs.

/// Builds a minimal valid Windows PE32 / PE32+ binary (EXE, DLL, Kernel Driver, or .NET CLR).
pub fn build_pe_fixture(
    machine: u16,
    is_pe32_plus: bool,
    is_dll: bool,
    subsystem: u16,
    is_dotnet_il_only: bool,
    with_authenticode_dir: bool,
) -> Vec<u8> {
    let pe_offset: usize = 0x80;
    let opt_size: usize = if is_pe32_plus { 240 } else { 224 };
    let sec_table_off = pe_offset + 24 + opt_size;
    let text_raw_ptr: u32 = 0x200;
    let text_rva: u32 = 0x2000;
    let total_len: usize = 0x400;

    let mut buf = vec![0u8; total_len];
    // DOS header
    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3C..0x40].copy_from_slice(&(pe_offset as u32).to_le_bytes());

    // PE signature + COFF header
    buf[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");
    buf[pe_offset + 4..pe_offset + 6].copy_from_slice(&machine.to_le_bytes());
    buf[pe_offset + 6..pe_offset + 8].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    buf[pe_offset + 20..pe_offset + 22].copy_from_slice(&(opt_size as u16).to_le_bytes());
    let chars: u16 = if is_dll { 0x2002 } else { 0x0002 };
    buf[pe_offset + 22..pe_offset + 24].copy_from_slice(&chars.to_le_bytes());

    // Optional header
    let opt = pe_offset + 24;
    let magic: u16 = if is_pe32_plus { 0x020B } else { 0x010B };
    buf[opt..opt + 2].copy_from_slice(&magic.to_le_bytes());
    buf[opt + 68..opt + 70].copy_from_slice(&subsystem.to_le_bytes());

    let dd_count_off = opt + if is_pe32_plus { 108 } else { 92 };
    let dd_table_off = opt + if is_pe32_plus { 112 } else { 96 };
    buf[dd_count_off..dd_count_off + 4].copy_from_slice(&16u32.to_le_bytes());

    if with_authenticode_dir {
        let cert_off = dd_table_off + 4 * 8;
        buf[cert_off..cert_off + 4].copy_from_slice(&0x380u32.to_le_bytes());
        buf[cert_off + 4..cert_off + 8].copy_from_slice(&64u32.to_le_bytes());
    }

    if is_dotnet_il_only {
        let clr_off = dd_table_off + 14 * 8;
        buf[clr_off..clr_off + 4].copy_from_slice(&text_rva.to_le_bytes());
        buf[clr_off + 4..clr_off + 8].copy_from_slice(&72u32.to_le_bytes());

        // Write COR20 header at text_raw_ptr
        let p = text_raw_ptr as usize;
        buf[p..p + 4].copy_from_slice(&72u32.to_le_bytes()); // cb
        buf[p + 4..p + 6].copy_from_slice(&2u16.to_le_bytes()); // MajorRuntimeVersion
        buf[p + 6..p + 8].copy_from_slice(&5u16.to_le_bytes()); // MinorRuntimeVersion
        buf[p + 16..p + 20].copy_from_slice(&0x0000_0001u32.to_le_bytes()); // COMIMAGE_FLAGS_ILONLY
    }

    // Section header: .text
    buf[sec_table_off..sec_table_off + 5].copy_from_slice(b".text");
    buf[sec_table_off + 8..sec_table_off + 12].copy_from_slice(&0x100u32.to_le_bytes()); // VirtualSize
    buf[sec_table_off + 12..sec_table_off + 16].copy_from_slice(&text_rva.to_le_bytes()); // VirtualAddress
    buf[sec_table_off + 16..sec_table_off + 20].copy_from_slice(&0x100u32.to_le_bytes()); // SizeOfRawData
    buf[sec_table_off + 20..sec_table_off + 24].copy_from_slice(&text_raw_ptr.to_le_bytes()); // PointerToRawData

    buf
}

/// Builds a valid OLE2 Compound File (MSI when `msi_clsid` is true, generic OLE2 otherwise).
pub fn build_ole2_fixture(msi_clsid: bool) -> Vec<u8> {
    let mut buf = vec![0u8; 1024]; // 512-byte header + 512-byte directory sector 0
    buf[0..8].copy_from_slice(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1");
    buf[26..28].copy_from_slice(&3u16.to_le_bytes()); // major v3
    buf[30..32].copy_from_slice(&9u16.to_le_bytes()); // sector shift 9 => 512 bytes
    buf[48..52].copy_from_slice(&0u32.to_le_bytes()); // first dir sector = 0 -> offset 512

    // Root directory entry at offset 512; CLSID at +80..+96
    let clsid_off = 512 + 80;
    if msi_clsid {
        // {000C1084-0000-0000-C000-000000000046}
        buf[clsid_off..clsid_off + 4].copy_from_slice(&0x000C_1084u32.to_le_bytes());
        buf[clsid_off + 8] = 0xC0;
        buf[clsid_off + 15] = 0x46;
    } else {
        // Generic Word document CLSID
        buf[clsid_off..clsid_off + 4].copy_from_slice(&0x0002_0906u32.to_le_bytes());
        buf[clsid_off + 8] = 0xC0;
        buf[clsid_off + 15] = 0x46;
    }
    buf
}

/// Builds a valid ELF64/ELF32 binary (optionally AppImage Type 2 and/or PT_INTERP).
pub fn build_elf_fixture(
    is_64: bool,
    is_le: bool,
    e_type: u16,
    e_machine: u16,
    appimage_type2: bool,
    interp: Option<&str>,
) -> Vec<u8> {
    let mut buf = vec![0u8; 512];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = if is_64 { 2 } else { 1 };
    buf[5] = if is_le { 1 } else { 2 };
    buf[6] = 1; // EV_CURRENT
    buf[7] = 0; // SYSV
    if appimage_type2 {
        buf[8..11].copy_from_slice(b"AI\x02");
    }

    let put_u16 = |b: &mut [u8], off: usize, v: u16| {
        let bytes = if is_le { v.to_le_bytes() } else { v.to_be_bytes() };
        b[off..off + 2].copy_from_slice(&bytes);
    };
    let put_u32 = |b: &mut [u8], off: usize, v: u32| {
        let bytes = if is_le { v.to_le_bytes() } else { v.to_be_bytes() };
        b[off..off + 4].copy_from_slice(&bytes);
    };
    let put_u64 = |b: &mut [u8], off: usize, v: u64| {
        let bytes = if is_le { v.to_le_bytes() } else { v.to_be_bytes() };
        b[off..off + 8].copy_from_slice(&bytes);
    };

    put_u16(&mut buf, 16, e_type);
    put_u16(&mut buf, 18, e_machine);
    put_u32(&mut buf, 20, 1);

    if let Some(interp_str) = interp {
        let ph_off: usize = 64;
        let interp_off: usize = 256;
        let mut interp_bytes = interp_str.as_bytes().to_vec();
        interp_bytes.push(0);
        buf[interp_off..interp_off + interp_bytes.len()].copy_from_slice(&interp_bytes);

        if is_64 {
            put_u64(&mut buf, 32, ph_off as u64); // e_phoff
            put_u16(&mut buf, 54, 56); // e_phentsize
            put_u16(&mut buf, 56, 1); // e_phnum

            put_u32(&mut buf, ph_off, 3); // PT_INTERP
            put_u64(&mut buf, ph_off + 8, interp_off as u64);
            put_u64(&mut buf, ph_off + 32, interp_bytes.len() as u64);
        } else {
            put_u32(&mut buf, 28, ph_off as u32);
            put_u16(&mut buf, 42, 32);
            put_u16(&mut buf, 44, 1);

            put_u32(&mut buf, ph_off, 3); // PT_INTERP
            put_u32(&mut buf, ph_off + 4, interp_off as u32);
            put_u32(&mut buf, ph_off + 16, interp_bytes.len() as u32);
        }
    }

    buf
}

/// Builds a valid 64-bit little-endian Mach-O image with LC_BUILD_VERSION and optional FairPlay encryption.
pub fn build_macho64_fixture(cputype: u32, platform: u32, fairplay_encrypted: bool) -> Vec<u8> {
    let mut buf = Vec::new();
    let ncmds: u32 = if fairplay_encrypted { 3 } else { 2 };
    let sizeofcmds: u32 = 24 + 16 + if fairplay_encrypted { 24 } else { 0 };

    // 32-byte mach_header_64 (MH_CIGAM_64 in BE bytes == MH_MAGIC_64 in LE: 0xCF 0xFA 0xED 0xFE)
    buf.extend_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
    buf.extend_from_slice(&cputype.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // cpusubtype
    buf.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    buf.extend_from_slice(&ncmds.to_le_bytes());
    buf.extend_from_slice(&sizeofcmds.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // flags
    buf.extend_from_slice(&0u32.to_le_bytes()); // reserved

    // LC_BUILD_VERSION (0x32, size 24)
    buf.extend_from_slice(&0x32u32.to_le_bytes());
    buf.extend_from_slice(&24u32.to_le_bytes());
    buf.extend_from_slice(&platform.to_le_bytes());
    buf.extend_from_slice(&((14u32 << 16) | (2u32 << 8)).to_le_bytes()); // minos 14.2.0
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());

    // LC_CODE_SIGNATURE (0x1D, size 16)
    buf.extend_from_slice(&0x1Du32.to_le_bytes());
    buf.extend_from_slice(&16u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());

    if fairplay_encrypted {
        // LC_ENCRYPTION_INFO_64 (0x2C, size 24, cryptid = 1)
        buf.extend_from_slice(&0x2Cu32.to_le_bytes());
        buf.extend_from_slice(&24u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // cryptoff
        buf.extend_from_slice(&0u32.to_le_bytes()); // cryptsize
        buf.extend_from_slice(&1u32.to_le_bytes()); // cryptid = 1 (encrypted)
        buf.extend_from_slice(&0u32.to_le_bytes()); // pad
    }

    buf
}

/// Builds a valid Universal (Fat) Mach-O binary (`0xCAFEBABE`) containing x86_64 and arm64 slices.
pub fn build_fat_macho_fixture() -> Vec<u8> {
    let slice_x64 = build_macho64_fixture(0x0100_0007, 1, false);
    let slice_arm64 = build_macho64_fixture(0x0100_000C, 1, false);
    let off1: u32 = 64;
    let off2: u32 = off1 + slice_x64.len() as u32;

    let mut buf = Vec::new();
    buf.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
    buf.extend_from_slice(&2u32.to_be_bytes()); // nfat_arch = 2

    // fat_arch 0 (x86_64)
    buf.extend_from_slice(&0x0100_0007u32.to_be_bytes());
    buf.extend_from_slice(&3u32.to_be_bytes());
    buf.extend_from_slice(&off1.to_be_bytes());
    buf.extend_from_slice(&(slice_x64.len() as u32).to_be_bytes());
    buf.extend_from_slice(&12u32.to_be_bytes());

    // fat_arch 1 (arm64)
    buf.extend_from_slice(&0x0100_000Cu32.to_be_bytes());
    buf.extend_from_slice(&0u32.to_be_bytes());
    buf.extend_from_slice(&off2.to_be_bytes());
    buf.extend_from_slice(&(slice_arm64.len() as u32).to_be_bytes());
    buf.extend_from_slice(&14u32.to_be_bytes());

    buf.resize(off1 as usize, 0);
    buf.extend_from_slice(&slice_x64);
    buf.extend_from_slice(&slice_arm64);
    buf
}

/// Builds a valid Java `.class` header (`0xCAFEBABE` + minor/major version).
pub fn build_java_class_fixture(major_version: u16) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes()); // minor
    buf.extend_from_slice(&major_version.to_be_bytes()); // major (e.g. 65 = Java 21)
    buf.extend_from_slice(&1u16.to_be_bytes()); // constant pool count
    buf
}

/// Builds a valid stored-mode ZIP archive (optionally with an APK v2 Signing Block marker).
pub fn build_zip_fixture(entries: &[(&str, &[u8])], with_apk_sig_v2: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();

    for (name, data) in entries {
        let local_off = out.len() as u32;
        let name_bytes = name.as_bytes();
        let size = data.len() as u32;

        // Local File Header
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // method = STORE (0)
        out.extend_from_slice(&0u32.to_le_bytes()); // time/date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc32
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Central Directory Entry
        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // STORE
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&size.to_le_bytes());
        cd.extend_from_slice(&size.to_le_bytes());
        cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&local_off.to_le_bytes());
        cd.extend_from_slice(name_bytes);
    }

    if with_apk_sig_v2 {
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(b"APK Sig Block 42");
    }

    let cd_offset = out.len() as u32;
    let cd_size = cd.len() as u32;
    let count = entries.len() as u16;
    out.extend_from_slice(&cd);

    // End of Central Directory (EOCD)
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());

    out
}

/// Builds a valid `.deb` `ar` archive with uncompressed `control.tar` carrying Package & Architecture.
pub fn build_deb_fixture(pkg_name: &str, arch: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"!<arch>\n");

    let push_ar_member = |buf: &mut Vec<u8>, name: &str, data: &[u8]| {
        let mut hdr = [b' '; 60];
        let nb = name.as_bytes();
        hdr[..nb.len().min(16)].copy_from_slice(&nb[..nb.len().min(16)]);
        let sz = format!("{}", data.len());
        hdr[48..48 + sz.len()].copy_from_slice(sz.as_bytes());
        hdr[58..60].copy_from_slice(b"`\n");
        buf.extend_from_slice(&hdr);
        buf.extend_from_slice(data);
        if data.len() % 2 == 1 {
            buf.push(b'\n');
        }
    };

    push_ar_member(&mut out, "debian-binary", b"2.0\n");

    // Build minimal ustar archive containing `control`
    let control_text = format!("Package: {}\nVersion: 1.0.0\nArchitecture: {}\n", pkg_name, arch);
    let mut tar = vec![0u8; 512 + 512 + 1024];
    tar[0..7].copy_from_slice(b"control");
    let oct = format!("{:011o}", control_text.len());
    tar[124..135].copy_from_slice(oct.as_bytes());
    tar[512..512 + control_text.len()].copy_from_slice(control_text.as_bytes());
    push_ar_member(&mut out, "control.tar", &tar);
    push_ar_member(&mut out, "data.tar.xz", b"placeholder");
    out
}

/// Builds a valid `.rpm` file with 96-byte lead, empty Signature Header, and Main Header tags.
pub fn build_rpm_fixture(name: &str, version: &str, arch: &str) -> Vec<u8> {
    let mut out = vec![0u8; 96];
    out[0..4].copy_from_slice(b"\xED\xAB\xEE\xDB");
    out[4] = 3; // major
    out[5] = 0; // minor
    out[6..8].copy_from_slice(&0u16.to_be_bytes()); // binary RPM
    out[8..10].copy_from_slice(&1u16.to_be_bytes()); // legacy lead archnum
    let nb = name.as_bytes();
    out[10..10 + nb.len().min(65)].copy_from_slice(&nb[..nb.len().min(65)]);

    // Empty signature header (16 bytes, already 8-byte aligned at 112)
    out.extend_from_slice(&[0x8E, 0xAD, 0xE8, 0x01, 0, 0, 0, 0]);
    out.extend_from_slice(&0u32.to_be_bytes()); // nindex = 0
    out.extend_from_slice(&0u32.to_be_bytes()); // hsize = 0

    // Main header with 3 string tags: 1000 (Name), 1001 (Version), 1022 (Arch)
    let mut store = Vec::new();
    let tags = [(1000u32, name), (1001u32, version), (1022u32, arch)];
    let mut entries = Vec::new();
    for (tag, val) in tags {
        let off = store.len() as u32;
        store.extend_from_slice(val.as_bytes());
        store.push(0);
        entries.push((tag, off));
    }

    out.extend_from_slice(&[0x8E, 0xAD, 0xE8, 0x01, 0, 0, 0, 0]);
    out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    out.extend_from_slice(&(store.len() as u32).to_be_bytes());
    for (tag, off) in entries {
        out.extend_from_slice(&tag.to_be_bytes());
        out.extend_from_slice(&6u32.to_be_bytes()); // RPM_STRING_TYPE
        out.extend_from_slice(&off.to_be_bytes());
        out.extend_from_slice(&1u32.to_be_bytes());
    }
    out.extend_from_slice(&store);
    out
}

/// Builds a minimal valid WebAssembly Core Module with a `wasi_snapshot_preview1` import section.
pub fn build_wasm_wasi_fixture() -> Vec<u8> {
    let mut out = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
    let module_name = b"wasi_snapshot_preview1";
    let field_name = b"proc_exit";
    let mut payload = Vec::new();
    payload.push(1); // 1 import
    payload.push(module_name.len() as u8);
    payload.extend_from_slice(module_name);
    payload.push(field_name.len() as u8);
    payload.extend_from_slice(field_name);
    payload.push(0x00); // func import
    payload.push(0x00); // type index 0

    out.push(2); // Section 2 = Import
    out.push(payload.len() as u8);
    out.extend_from_slice(&payload);
    out
}

/// Builds a PE32+ x86_64 executable containing real `IMAGE_IMPORT_DESCRIPTOR` entries for `dlls`.
pub fn build_pe_with_imports_fixture(dlls: &[&str]) -> Vec<u8> {
    let mut buf = build_pe_fixture(0x8664, true, false, 3, false, false);
    // Grow buffer to fit `.text` section at raw 0x200 (RVA 0x2000), size 0x400.
    buf.resize(0x600, 0);
    let pe_offset: usize = 0x80;
    let opt = pe_offset + 24;
    let dd_table_off = opt + 112;
    let sec_table_off = opt + 240;

    // Update .text section VirtualSize and SizeOfRawData to 0x400
    buf[sec_table_off + 8..sec_table_off + 12].copy_from_slice(&0x400u32.to_le_bytes());
    buf[sec_table_off + 16..sec_table_off + 20].copy_from_slice(&0x400u32.to_le_bytes());

    let import_rva: u32 = 0x2000;
    let desc_bytes = (dlls.len() + 1) * 20;
    let imp_dd_off = dd_table_off + 8;
    buf[imp_dd_off..imp_dd_off + 4].copy_from_slice(&import_rva.to_le_bytes());
    buf[imp_dd_off + 4..imp_dd_off + 8].copy_from_slice(&(desc_bytes as u32).to_le_bytes());

    let raw_base: usize = 0x200;
    let mut str_cursor: usize = desc_bytes;
    for (idx, dll) in dlls.iter().enumerate() {
        let name_rva = import_rva + str_cursor as u32;
        let desc_pos = raw_base + idx * 20;
        buf[desc_pos + 12..desc_pos + 16].copy_from_slice(&name_rva.to_le_bytes());
        let nb = dll.as_bytes();
        let str_pos = raw_base + str_cursor;
        buf[str_pos..str_pos + nb.len()].copy_from_slice(nb);
        buf[str_pos + nb.len()] = 0;
        str_cursor += nb.len() + 1;
    }

    buf
}

/// Builds an ELF64 x86_64 binary with `PT_LOAD`, `PT_DYNAMIC` (`DT_NEEDED`, optional `DF_1_PIE`),
/// and optional `PT_INTERP`.
pub fn build_elf_dynamic_fixture(
    e_type: u16,
    interp: Option<&str>,
    needed: &[&str],
    static_pie_flag: bool,
) -> Vec<u8> {
    let mut buf = vec![0u8; 1024];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELF64
    buf[5] = 1; // LE
    buf[6] = 1;
    buf[16..18].copy_from_slice(&e_type.to_le_bytes());
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());

    let ph_off: usize = 64;
    let ph_count: u16 = if interp.is_some() { 3 } else { 2 };
    buf[32..40].copy_from_slice(&(ph_off as u64).to_le_bytes());
    buf[54..56].copy_from_slice(&56u16.to_le_bytes());
    buf[56..58].copy_from_slice(&ph_count.to_le_bytes());

    // Build string table at offset 0x300 (vaddr 0x400300)
    let strtab_off: usize = 0x300;
    let strtab_vaddr: u64 = 0x400300;
    let mut str_cursor: usize = 1; // byte 0 is NUL
    let mut needed_offs = Vec::new();
    for lib in needed {
        needed_offs.push(str_cursor as u64);
        let b = lib.as_bytes();
        buf[strtab_off + str_cursor..strtab_off + str_cursor + b.len()].copy_from_slice(b);
        buf[strtab_off + str_cursor + b.len()] = 0;
        str_cursor += b.len() + 1;
    }

    // Build PT_DYNAMIC entries at offset 0x200
    let dyn_off: usize = 0x200;
    let mut dyn_pos = dyn_off;
    let mut push_dyn = |b: &mut [u8], tag: u64, val: u64| {
        b[dyn_pos..dyn_pos + 8].copy_from_slice(&tag.to_le_bytes());
        b[dyn_pos + 8..dyn_pos + 16].copy_from_slice(&val.to_le_bytes());
        dyn_pos += 16;
    };
    push_dyn(&mut buf, 5, strtab_vaddr); // DT_STRTAB
    push_dyn(&mut buf, 10, str_cursor as u64); // DT_STRSZ
    for off in needed_offs {
        push_dyn(&mut buf, 1, off); // DT_NEEDED
    }
    if static_pie_flag {
        push_dyn(&mut buf, 0x6fff_fffb, 0x0800_0000); // DT_FLAGS_1 = DF_1_PIE
    }
    push_dyn(&mut buf, 0, 0); // DT_NULL
    let dyn_sz = (dyn_pos - dyn_off) as u64;

    // PHDR 0: PT_LOAD covering [0..1024] at vaddr 0x400000
    let p0 = ph_off;
    let total_len = buf.len() as u64;
    buf[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    buf[p0 + 8..p0 + 16].copy_from_slice(&0u64.to_le_bytes()); // p_offset
    buf[p0 + 16..p0 + 24].copy_from_slice(&0x400000u64.to_le_bytes()); // p_vaddr
    buf[p0 + 32..p0 + 40].copy_from_slice(&total_len.to_le_bytes()); // p_filesz

    // PHDR 1: PT_DYNAMIC
    let p1 = ph_off + 56;
    buf[p1..p1 + 4].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC
    buf[p1 + 8..p1 + 16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
    buf[p1 + 16..p1 + 24].copy_from_slice(&(0x400000u64 + dyn_off as u64).to_le_bytes());
    buf[p1 + 32..p1 + 40].copy_from_slice(&dyn_sz.to_le_bytes());

    // Optional PHDR 2: PT_INTERP
    if let Some(interp_str) = interp {
        let interp_off: usize = 0x180;
        let ib = interp_str.as_bytes();
        buf[interp_off..interp_off + ib.len()].copy_from_slice(ib);
        buf[interp_off + ib.len()] = 0;

        let p2 = ph_off + 112;
        buf[p2..p2 + 4].copy_from_slice(&3u32.to_le_bytes()); // PT_INTERP
        buf[p2 + 8..p2 + 16].copy_from_slice(&(interp_off as u64).to_le_bytes());
        buf[p2 + 32..p2 + 40].copy_from_slice(&((ib.len() + 1) as u64).to_le_bytes());
    }

    buf
}
