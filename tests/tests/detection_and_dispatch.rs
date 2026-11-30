//! Comprehensive integration tests verifying real binary content detection,
//! cross-platform strategy selection, security policies, and R0 unsupported execution refusal.

use std::fs;
use std::io::Cursor;
use std::path::PathBuf;

use renv_common::{
    Abi, Architecture, CompatibilityStatus, DetectionConfidence, Ecosystem, Endianness,
    ExecutableFormat, ExecutionStrategyKind, GuestOs, HostEnvironment, HostOs, ProbedTool,
    RenvError, SecurityRiskLevel,
};
use renv_core::{RenvEngine, SecurityPolicy};
use renv_detect::{InspectOptions, inspect_reader};
use renv_tests::{
    build_deb_fixture, build_elf_fixture, build_fat_macho_fixture, build_java_class_fixture,
    build_macho64_fixture, build_ole2_fixture, build_pe_fixture, build_rpm_fixture,
    build_wasm_wasi_fixture, build_zip_fixture,
};

fn simulated_host(os: HostOs, arch: Architecture, tools: &[&str]) -> HostEnvironment {
    HostEnvironment {
        os_family: if os == HostOs::Windows {
            "windows".to_string()
        } else {
            "unix".to_string()
        },
        os_detail: format!("Simulated {}", os),
        os,
        arch,
        pointer_width_bits: 64,
        endianness: Endianness::Little,
        native_abi: Abi::Unknown,
        probed_tools: tools
            .iter()
            .map(|t| ProbedTool {
                name: (*t).to_string(),
                path: format!("/usr/bin/{}", t),
            })
            .collect(),
    }
}

fn write_temp(name: &str, data: &[u8]) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("renv_int_test_{}_{}", std::process::id(), name));
    fs::write(&p, data).expect("write fixture");
    p
}

#[test]
fn detects_all_windows_and_dotnet_formats() {
    // 1. PE32+ x86_64 GUI EXE with Authenticode directory
    let pe_x64 = build_pe_fixture(0x8664, true, false, 2, false, true);
    let a = inspect_reader(&mut Cursor::new(&pe_x64), "app.exe", pe_x64.len() as u64).unwrap();
    assert_eq!(a.format, ExecutableFormat::PeExe);
    assert_eq!(a.ecosystem, Ecosystem::Windows);
    assert_eq!(a.guest_os, GuestOs::Windows);
    assert_eq!(a.architectures, vec![Architecture::X86_64]);
    assert_eq!(a.abi, Abi::Win64);
    assert_eq!(a.signed_indicator, Some(true));
    assert!(!a.kernel_or_driver_binary);

    // 2. PE32 x86 DLL
    let pe_dll = build_pe_fixture(0x014C, false, true, 3, false, false);
    let a = inspect_reader(&mut Cursor::new(&pe_dll), "lib.dll", pe_dll.len() as u64).unwrap();
    assert_eq!(a.format, ExecutableFormat::PeDll);
    assert_eq!(a.architectures, vec![Architecture::X86]);
    assert_eq!(a.abi, Abi::Win32);

    // 3. PE32+ ARM64 Kernel Driver (Subsystem 1 = Native)
    let pe_drv = build_pe_fixture(0xAA64, true, false, 1, false, false);
    let a = inspect_reader(&mut Cursor::new(&pe_drv), "driver.sys", pe_drv.len() as u64).unwrap();
    assert_eq!(a.architectures, vec![Architecture::Arm64]);
    assert!(a.kernel_or_driver_binary);
    assert_eq!(a.abi, Abi::WindowsNativeKernel);

    // 4. .NET Pure-IL Assembly
    let dotnet = build_pe_fixture(0x014C, false, false, 3, true, false);
    let a = inspect_reader(&mut Cursor::new(&dotnet), "tool.exe", dotnet.len() as u64).unwrap();
    assert_eq!(a.format, ExecutableFormat::DotNetAssembly);
    assert_eq!(a.ecosystem, Ecosystem::DotNet);
    assert_eq!(a.guest_os, GuestOs::CrossPlatform);
    assert_eq!(a.architectures, vec![Architecture::CilBytecode]);
    assert_eq!(a.abi, Abi::DotNetClr);

    // 5. Genuine MSI vs Generic OLE2
    let msi = build_ole2_fixture(true);
    let a = inspect_reader(&mut Cursor::new(&msi), "setup.msi", msi.len() as u64).unwrap();
    assert_eq!(a.format, ExecutableFormat::MsiInstaller);
    assert_eq!(a.ecosystem, Ecosystem::Windows);

    let ole = build_ole2_fixture(false);
    let a = inspect_reader(&mut Cursor::new(&ole), "fake.msi", ole.len() as u64).unwrap();
    assert_eq!(a.format, ExecutableFormat::Ole2Compound);
    assert!(a.extension_mismatch);
}

#[test]
fn detects_linux_elf_appimage_deb_and_rpm() {
    // ELF64 x86_64 glibc PIE
    let elf_x64 = build_elf_fixture(true, true, 3, 62, false, Some("/lib64/ld-linux-x86-64.so.2"));
    let a = inspect_reader(&mut Cursor::new(&elf_x64), "app", elf_x64.len() as u64).unwrap();
    assert_eq!(a.format, ExecutableFormat::ElfExecutable);
    assert_eq!(a.architectures, vec![Architecture::X86_64]);
    assert_eq!(a.abi, Abi::GnuLinux);
    assert_eq!(a.metadata.get("elf_pie").map(String::as_str), Some("true"));

    // ELF64 ARM64 musl
    let elf_arm64 = build_elf_fixture(true, true, 2, 183, false, Some("/lib/ld-musl-aarch64.so.1"));
    let a = inspect_reader(&mut Cursor::new(&elf_arm64), "bin", elf_arm64.len() as u64).unwrap();
    assert_eq!(a.architectures, vec![Architecture::Arm64]);
    assert_eq!(a.abi, Abi::MuslLinux);

    // ELF64 RISC-V 64 static
    let elf_rv = build_elf_fixture(true, true, 2, 243, false, None);
    let a = inspect_reader(&mut Cursor::new(&elf_rv), "rvbin", elf_rv.len() as u64).unwrap();
    assert_eq!(a.architectures, vec![Architecture::RiscV64]);
    assert_eq!(a.abi, Abi::LinuxStatic);

    // ELF64 PowerPC64 big-endian
    let elf_ppc = build_elf_fixture(true, false, 2, 21, false, None);
    let a = inspect_reader(&mut Cursor::new(&elf_ppc), "ppcbin", elf_ppc.len() as u64).unwrap();
    assert_eq!(a.architectures, vec![Architecture::PowerPc64]);
    assert_eq!(a.endianness, Endianness::Big);

    // ELF64 Android Bionic
    let elf_droid = build_elf_fixture(true, true, 3, 183, false, Some("/system/bin/linker64"));
    let a = inspect_reader(&mut Cursor::new(&elf_droid), "droid", elf_droid.len() as u64).unwrap();
    assert_eq!(a.guest_os, GuestOs::Android);
    assert_eq!(a.ecosystem, Ecosystem::Android);
    assert_eq!(a.abi, Abi::AndroidBionic);

    // AppImage Type 2
    let ai = build_elf_fixture(true, true, 2, 62, true, None);
    let a = inspect_reader(&mut Cursor::new(&ai), "App.AppImage", ai.len() as u64).unwrap();
    assert_eq!(a.format, ExecutableFormat::AppImage);
    assert_eq!(a.architectures, vec![Architecture::X86_64]);

    // DEB with uncompressed control.tar
    let deb = build_deb_fixture("hello", "amd64");
    let a = inspect_reader(&mut Cursor::new(&deb), "hello.deb", deb.len() as u64).unwrap();
    assert_eq!(a.format, ExecutableFormat::DebPackage);
    assert_eq!(a.architectures, vec![Architecture::X86_64]);
    assert_eq!(a.metadata.get("deb_package").map(String::as_str), Some("hello"));

    // RPM with Main Header arch tag
    let rpm = build_rpm_fixture("demo", "2.1.0", "aarch64");
    let a = inspect_reader(&mut Cursor::new(&rpm), "demo.rpm", rpm.len() as u64).unwrap();
    assert_eq!(a.format, ExecutableFormat::RpmPackage);
    assert_eq!(a.architectures, vec![Architecture::Arm64]);
    assert_eq!(a.metadata.get("rpm_name").map(String::as_str), Some("demo"));
}

#[test]
fn disambiguates_cafebabe_between_fat_macho_and_java_class() {
    let fat = build_fat_macho_fixture();
    let a_fat = inspect_reader(&mut Cursor::new(&fat), "universal", fat.len() as u64).unwrap();
    assert_eq!(a_fat.format, ExecutableFormat::MachOUniversal);
    assert_eq!(a_fat.ecosystem, Ecosystem::Apple);
    assert_eq!(a_fat.architectures, vec![Architecture::X86_64, Architecture::Arm64]);

    let cls = build_java_class_fixture(65); // Java 21
    let a_cls = inspect_reader(&mut Cursor::new(&cls), "Main.class", cls.len() as u64).unwrap();
    assert_eq!(a_cls.format, ExecutableFormat::JavaClass);
    assert_eq!(a_cls.ecosystem, Ecosystem::Java);
    assert_eq!(a_cls.architectures, vec![Architecture::JvmBytecode]);
    assert_eq!(a_cls.metadata.get("java_release").map(String::as_str), Some("Java 21"));
}

#[test]
fn detects_zip_based_apk_apks_aab_ipa_jar_and_generic_zip() {
    // APK with arm64-v8a + x86_64 native libs + v2 sig
    let apk = build_zip_fixture(
        &[
            ("AndroidManifest.xml", b"manifest"),
            ("classes.dex", b"dex\n035\0"),
            ("lib/arm64-v8a/libgame.so", b"\x7fELF"),
            ("lib/x86_64/libgame.so", b"\x7fELF"),
        ],
        true,
    );
    let a = inspect_reader(&mut Cursor::new(&apk), "game.apk", apk.len() as u64).unwrap();
    assert_eq!(a.format, ExecutableFormat::Apk);
    assert_eq!(a.ecosystem, Ecosystem::Android);
    assert!(a.architectures.contains(&Architecture::Arm64));
    assert!(a.architectures.contains(&Architecture::X86_64));
    assert_eq!(a.signed_indicator, Some(true));

    // AAB
    let aab = build_zip_fixture(
        &[
            ("BundleConfig.pb", b"pb"),
            ("base/manifest/AndroidManifest.xml", b"xml"),
            ("base/lib/arm64-v8a/libcore.so", b"\x7fELF"),
        ],
        false,
    );
    let a = inspect_reader(&mut Cursor::new(&aab), "release.aab", aab.len() as u64).unwrap();
    assert_eq!(a.format, ExecutableFormat::Aab);
    assert!(a.architectures.contains(&Architecture::Arm64));

    // APKS
    let apks = build_zip_fixture(&[("toc.pb", b"toc"), ("splits/base-master.apk", b"PK")], false);
    let a = inspect_reader(&mut Cursor::new(&apks), "bundle.apks", apks.len() as u64).unwrap();
    assert_eq!(a.format, ExecutableFormat::Apks);

    // IPA containing FairPlay-encrypted ARM64 Mach-O binary
    let ios_macho = build_macho64_fixture(0x0100_000C, 2, true);
    let ipa = build_zip_fixture(
        &[
            ("Payload/Sample.app/Info.plist", b"plist"),
            ("Payload/Sample.app/Sample", &ios_macho),
        ],
        false,
    );
    let a = inspect_reader(&mut Cursor::new(&ipa), "Sample.ipa", ipa.len() as u64).unwrap();
    assert_eq!(a.format, ExecutableFormat::Ipa);
    assert_eq!(a.guest_os, GuestOs::Ios);
    assert_eq!(a.architectures, vec![Architecture::Arm64]);
    assert!(a.drm_or_encrypted);

    // JAR with Main-Class
    let jar = build_zip_fixture(
        &[
            ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\nMain-Class: org.renv.Demo\r\n"),
            ("org/renv/Demo.class", &build_java_class_fixture(61)),
        ],
        false,
    );
    let a = inspect_reader(&mut Cursor::new(&jar), "demo.jar", jar.len() as u64).unwrap();
    assert_eq!(a.format, ExecutableFormat::JavaJar);
    assert_eq!(
        a.metadata.get("jar_main_class").map(String::as_str),
        Some("org.renv.Demo")
    );

    // Generic ZIP
    let zip = build_zip_fixture(&[("readme.txt", b"hello")], false);
    let a = inspect_reader(&mut Cursor::new(&zip), "archive.zip", zip.len() as u64).unwrap();
    assert_eq!(a.format, ExecutableFormat::ZipArchive);
}

#[test]
fn detects_wasm_html_js_and_scripts() {
    let wasm = build_wasm_wasi_fixture();
    let a = inspect_reader(&mut Cursor::new(&wasm), "tool.wasm", wasm.len() as u64).unwrap();
    assert_eq!(a.format, ExecutableFormat::WebAssemblyModule);
    assert_eq!(a.abi, Abi::Wasi);
    assert_eq!(a.architectures, vec![Architecture::Wasm32]);

    let html = b"<!DOCTYPE html><html><body><h1>Hello</h1></body></html>";
    let a = inspect_reader(&mut Cursor::new(html), "index.html", html.len() as u64).unwrap();
    assert_eq!(a.format, ExecutableFormat::HtmlDocument);
    assert_eq!(a.confidence, DetectionConfidence::High);

    let js = b"export function run() { console.log('hi'); }\n";
    let a = inspect_reader(&mut Cursor::new(js), "index.js", js.len() as u64).unwrap();
    assert_eq!(a.format, ExecutableFormat::JavaScript);
    assert_eq!(a.confidence, DetectionConfidence::Heuristic);

    let sh = b"#!/usr/bin/env bash\necho hello\n";
    let a = inspect_reader(&mut Cursor::new(sh), "start.sh", sh.len() as u64).unwrap();
    assert_eq!(a.format, ExecutableFormat::ShellScript);
}

#[test]
fn verifies_cross_host_strategy_selection_and_r0_refusal() {
    let pe_path = write_temp("win_x64.exe", &build_pe_fixture(0x8664, true, false, 3, false, false));
    let elf_x64_path = write_temp(
        "linux_x64",
        &build_elf_fixture(true, true, 2, 62, false, Some("/lib64/ld-linux-x86-64.so.2")),
    );
    let apk_path = write_temp(
        "arm_only.apk",
        &build_zip_fixture(
            &[
                ("AndroidManifest.xml", b"x"),
                ("classes.dex", b"dex"),
                ("lib/arm64-v8a/liba.so", b"\x7fELF"),
            ],
            false,
        ),
    );
    let drv_path = write_temp("drv.sys", &build_pe_fixture(0x8664, true, false, 1, false, false));

    // 1. Windows x86_64 host -> Windows EXE is NativeDirect & Implemented
    let win_engine = RenvEngine::with_host(
        simulated_host(HostOs::Windows, Architecture::X86_64, &["wsl", "java"]),
        SecurityPolicy::default(),
    );
    let rep_pe_on_win = win_engine.inspect(&pe_path, &InspectOptions::default()).unwrap();
    assert_eq!(rep_pe_on_win.execution_plan.strategy, ExecutionStrategyKind::NativeDirect);
    assert_eq!(rep_pe_on_win.execution_plan.status, CompatibilityStatus::Implemented);
    assert!(rep_pe_on_win.execution_plan.can_execute_in_r0);

    // 2. Windows x86_64 host -> Linux ELF uses WSL2 (HardwareVirtualizedVm), NOT executable in R0
    let rep_elf_on_win = win_engine.inspect(&elf_x64_path, &InspectOptions::default()).unwrap();
    assert_eq!(
        rep_elf_on_win.execution_plan.strategy,
        ExecutionStrategyKind::HardwareVirtualizedVm
    );
    assert!(!rep_elf_on_win.execution_plan.can_execute_in_r0);
    assert!(matches!(
        win_engine.execute(&elf_x64_path, vec![], false),
        Err(RenvError::UnsupportedExecution { .. })
    ));

    // 3. Linux ARM64 host -> Windows x86_64 EXE requires ApiAndArchTranslation (Wine + FEX/Box64)
    let linux_arm_engine = RenvEngine::with_host(
        simulated_host(HostOs::Linux, Architecture::Arm64, &["wine", "box64"]),
        SecurityPolicy::default(),
    );
    let rep_pe_on_arm_linux = linux_arm_engine
        .inspect(&pe_path, &InspectOptions::default())
        .unwrap();
    assert_eq!(
        rep_pe_on_arm_linux.execution_plan.strategy,
        ExecutionStrategyKind::ApiAndArchTranslation
    );
    assert!(rep_pe_on_arm_linux.execution_plan.requires_os_translation);
    assert!(rep_pe_on_arm_linux.execution_plan.requires_arch_translation);

    // 4. Linux ARM64 host -> Linux x86_64 ELF uses ArchTranslation only (zero OS emulation!)
    let rep_elf_on_arm_linux = linux_arm_engine
        .inspect(&elf_x64_path, &InspectOptions::default())
        .unwrap();
    assert_eq!(
        rep_elf_on_arm_linux.execution_plan.strategy,
        ExecutionStrategyKind::ArchTranslation
    );
    assert!(!rep_elf_on_arm_linux.execution_plan.requires_os_translation);
    assert!(rep_elf_on_arm_linux.execution_plan.requires_arch_translation);

    // 5. Linux x86_64 host -> ARM64-only APK uses ContainerizedOs (Waydroid) + ARM translation note
    let linux_x64_engine = RenvEngine::with_host(
        simulated_host(HostOs::Linux, Architecture::X86_64, &["waydroid"]),
        SecurityPolicy::default(),
    );
    let rep_apk_on_linux = linux_x64_engine
        .inspect(&apk_path, &InspectOptions::default())
        .unwrap();
    assert_eq!(
        rep_apk_on_linux.execution_plan.strategy,
        ExecutionStrategyKind::ContainerizedOs
    );
    assert!(rep_apk_on_linux.execution_plan.requires_arch_translation);

    // 6. Kernel driver is strictly Unsupported & Blocked on every host
    let rep_drv = win_engine.inspect(&drv_path, &InspectOptions::default()).unwrap();
    assert_eq!(rep_drv.execution_plan.status, CompatibilityStatus::Unsupported);
    assert_eq!(rep_drv.security.risk_level, SecurityRiskLevel::Blocked);
    assert!(!rep_drv.security.execution_allowed_by_policy);

    let _ = fs::remove_file(&pe_path);
    let _ = fs::remove_file(&elf_x64_path);
    let _ = fs::remove_file(&apk_path);
    let _ = fs::remove_file(&drv_path);
}

#[test]
fn real_host_detection_and_current_executable_inspection() {
    let engine = RenvEngine::new();
    let current = std::env::current_exe().expect("locate current test executable");
    let report = engine
        .inspect(&current, &InspectOptions { compute_sha256: true })
        .expect("inspect current executable");

    assert!(report.application.sha256.as_ref().is_some_and(|h| h.len() == 64));
    assert_eq!(report.execution_plan.strategy, ExecutionStrategyKind::NativeDirect);
    assert_eq!(report.execution_plan.status, CompatibilityStatus::Implemented);
    assert!(report.execution_plan.can_execute_in_r0);
    assert!(report.security.execution_allowed_by_policy);
}
