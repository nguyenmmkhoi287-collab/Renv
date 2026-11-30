//! Actionable dependency, ABI, architecture, permission, system API, and runtime diagnostics.
//!
//! Honest by design: never claims complete dependency analysis for formats whose inner
//! dependencies cannot be statically inspected (such as compressed archives, scripts, or
//! opaque containers).

use std::env;
use std::path::{Path, PathBuf};

use renv_common::{
    Abi, ApplicationAnalysis, Architecture, DependencyDiagnostic, DiagnosticCategory,
    DiagnosticReport, DiagnosticSeverity, DiscoveredRuntime, Ecosystem, ExecutableFormat,
    ExecutionPlan, GuestOs, HostEnvironment, HostOs, RuntimeAvailabilityStatus,
};

/// Produces an actionable dependency and readiness diagnostic report for `analysis`.
pub fn diagnose_application(
    analysis: &ApplicationAnalysis,
    host: &HostEnvironment,
    plan: &ExecutionPlan,
    discovered_runtimes: &[DiscoveredRuntime],
) -> DiagnosticReport {
    let mut diagnostics = Vec::new();
    let mut resolved_libraries = Vec::new();
    let mut missing_libraries = Vec::new();
    let mut limitations = Vec::new();
    let mut analysis_complete = true;

    let target_dir = Path::new(&analysis.path).parent().map(Path::to_path_buf);

    // 1. Execution permission check
    if analysis.executable_permission == Some(false) {
        diagnostics.push(DependencyDiagnostic {
            code: "DIAG-PERM-001".to_string(),
            severity: DiagnosticSeverity::Error,
            category: DiagnosticCategory::MissingPermission,
            subject: analysis.path.clone(),
            message: "Target file does not have execute permission set.".to_string(),
            remediation: format!("Grant execute permission before launching: chmod +x \"{}\"", analysis.path),
        });
    }

    // 2. Kernel / driver / DRM / library-only checks
    if analysis.kernel_or_driver_binary {
        diagnostics.push(DependencyDiagnostic {
            code: "DIAG-ABI-001".to_string(),
            severity: DiagnosticSeverity::Error,
            category: DiagnosticCategory::AbiIncompatibility,
            subject: analysis.abi.as_str().to_string(),
            message: "Binary targets a kernel-mode, native NT, or EFI subsystem.".to_string(),
            remediation: "User-space application runtimes cannot execute kernel drivers or firmware binaries.".to_string(),
        });
    }

    if analysis.format.is_library_only() {
        diagnostics.push(DependencyDiagnostic {
            code: "DIAG-ABI-002".to_string(),
            severity: DiagnosticSeverity::Error,
            category: DiagnosticCategory::AbiIncompatibility,
            subject: analysis.format.as_str().to_string(),
            message: format!("{} is a shared library/object without a standalone application entry point.", analysis.format.display_name()),
            remediation: "Launch the host executable that loads this library instead.".to_string(),
        });
    }

    // 3. Architecture compatibility check
    let native_arch_match = analysis
        .architectures
        .iter()
        .any(|a| a.natively_runs_on(host.arch, &host.os));
    let has_native_isa = analysis.architectures.iter().any(|a| a.is_native_cpu_isa());

    if has_native_isa && !native_arch_match {
        let guest_archs: Vec<&str> = analysis.architectures.iter().map(|a| a.as_str()).collect();
        diagnostics.push(DependencyDiagnostic {
            code: "DIAG-ARCH-001".to_string(),
            severity: DiagnosticSeverity::Error,
            category: DiagnosticCategory::ArchitectureMismatch,
            subject: guest_archs.join(", "),
            message: format!(
                "Binary targets CPU architecture(s) [{}], which cannot execute natively on this {} host.",
                guest_archs.join(", "),
                host.arch
            ),
            remediation: recommend_arch_remediation(&host.os, host.arch, &analysis.architectures),
        });
    }

    // 4. OS System API & ABI compatibility checks
    if analysis.guest_os != GuestOs::CrossPlatform
        && analysis.guest_os != GuestOs::Unknown
        && !analysis.guest_os.matches_host(&host.os)
    {
        diagnostics.push(DependencyDiagnostic {
            code: "DIAG-API-001".to_string(),
            severity: DiagnosticSeverity::Error,
            category: DiagnosticCategory::MissingSystemApi,
            subject: analysis.guest_os.to_string(),
            message: format!(
                "Application expects {} system APIs/syscalls (ABI: {}), which are not natively provided by {}.",
                analysis.guest_os, analysis.abi, host.os
            ),
            remediation: recommend_os_api_remediation(&host.os, analysis.guest_os),
        });
    }

    // Linux desktop vs Android Bionic ABI check
    if host.os == HostOs::Linux && analysis.abi == Abi::AndroidBionic {
        diagnostics.push(DependencyDiagnostic {
            code: "DIAG-ABI-003".to_string(),
            severity: DiagnosticSeverity::Error,
            category: DiagnosticCategory::AbiIncompatibility,
            subject: "android-bionic".to_string(),
            message: "Binary links against Android Bionic (/system/bin/linker) rather than desktop Linux glibc/musl.".to_string(),
            remediation: "Run inside an Android runtime container (Waydroid) rather than invoking directly on desktop Linux.".to_string(),
        });
    }

    // 5. Shared-library & dynamic-linker inspection for supported binary formats
    match analysis.format {
        ExecutableFormat::PeExe | ExecutableFormat::PeDll => {
            if host.os == HostOs::Windows && native_arch_match {
                let is_32bit = analysis.abi == Abi::Win32;
                let search_dirs = windows_dll_search_dirs(target_dir.as_deref(), is_32bit);
                for dll in &analysis.imported_libraries {
                    if is_windows_virtual_api_set(dll) || find_file_case_insensitive(&search_dirs, dll)
                    {
                        resolved_libraries.push(dll.clone());
                    } else {
                        missing_libraries.push(dll.clone());
                        diagnostics.push(DependencyDiagnostic {
                            code: "DIAG-LIB-001".to_string(),
                            severity: DiagnosticSeverity::Error,
                            category: DiagnosticCategory::MissingSharedLibrary,
                            subject: dll.clone(),
                            message: format!(
                                "Imported Windows DLL '{}' was not found alongside the executable, in System32/SysWOW64, or on PATH.",
                                dll
                            ),
                            remediation: format!(
                                "Place '{}' in the application directory or install the required redistributable (e.g., Visual C++ Runtime / DirectX).",
                                dll
                            ),
                        });
                    }
                }
                limitations.push(
                    "Static PE import analysis does not detect dynamically loaded DLLs via LoadLibrary() or delay-loaded/SxS manifest bindings."
                        .to_string(),
                );
            } else if !analysis.imported_libraries.is_empty() {
                analysis_complete = false;
                limitations.push(
                    "PE imported DLLs were extracted, but host library resolution only applies on a matching Windows host."
                        .to_string(),
                );
            }
        }
        ExecutableFormat::ElfExecutable | ExecutableFormat::ElfSharedLibrary | ExecutableFormat::AppImage => {
            if host.os == HostOs::Linux && analysis.guest_os == GuestOs::Linux && native_arch_match {
                // Check PT_INTERP dynamic linker exists on host
                if let Some(interp) = analysis.metadata.get("elf_interpreter") {
                    if !Path::new(interp).exists() {
                        diagnostics.push(DependencyDiagnostic {
                            code: "DIAG-ABI-004".to_string(),
                            severity: DiagnosticSeverity::Error,
                            category: DiagnosticCategory::AbiIncompatibility,
                            subject: interp.clone(),
                            message: format!(
                                "ELF dynamic linker '{}' declared in PT_INTERP does not exist on this Linux host.",
                                interp
                            ),
                            remediation: "Install the matching C library loader (glibc/musl) or run inside a matching container rootfs.".to_string(),
                        });
                    }
                }

                let search_dirs = linux_so_search_dirs(
                    target_dir.as_deref(),
                    analysis.metadata.get("elf_rpath").map(String::as_str),
                    analysis.metadata.get("elf_runpath").map(String::as_str),
                    host.arch,
                );
                for soname in &analysis.imported_libraries {
                    if soname.starts_with("linux-vdso") || find_file_exact(&search_dirs, soname) {
                        resolved_libraries.push(soname.clone());
                    } else {
                        missing_libraries.push(soname.clone());
                        diagnostics.push(DependencyDiagnostic {
                            code: "DIAG-LIB-001".to_string(),
                            severity: DiagnosticSeverity::Error,
                            category: DiagnosticCategory::MissingSharedLibrary,
                            subject: soname.clone(),
                            message: format!(
                                "ELF DT_NEEDED shared library '{}' was not found in RPATH/RUNPATH, LD_LIBRARY_PATH, or standard library paths.",
                                soname
                            ),
                            remediation: format!(
                                "Install the distribution package providing '{}' or stage it in LD_LIBRARY_PATH.",
                                soname
                            ),
                        });
                    }
                }
                limitations.push(
                    "Static ELF DT_NEEDED inspection does not resolve dlopen() runtime plugins or custom /etc/ld.so.cache paths outside standard library directories."
                        .to_string(),
                );
            } else if !analysis.imported_libraries.is_empty() {
                analysis_complete = false;
                limitations.push(
                    "ELF DT_NEEDED entries were extracted, but library resolution requires a matching Linux host or sysroot."
                        .to_string(),
                );
            }
        }
        ExecutableFormat::MachOExecutable | ExecutableFormat::MachODylib | ExecutableFormat::MachOUniversal => {
            analysis_complete = false;
            if host.os == HostOs::MacOs {
                for dylib in &analysis.imported_libraries {
                    if dylib.starts_with("/usr/lib/")
                        || dylib.starts_with("/System/Library/")
                        || dylib.starts_with('@')
                    {
                        resolved_libraries.push(dylib.clone());
                    } else if Path::new(dylib).exists() {
                        resolved_libraries.push(dylib.clone());
                    } else {
                        missing_libraries.push(dylib.clone());
                        diagnostics.push(DependencyDiagnostic {
                            code: "DIAG-LIB-001".to_string(),
                            severity: DiagnosticSeverity::Error,
                            category: DiagnosticCategory::MissingSharedLibrary,
                            subject: dylib.clone(),
                            message: format!("Referenced Mach-O dylib '{}' does not exist on disk.", dylib),
                            remediation: format!("Ensure '{}' is installed or bundled.", dylib),
                        });
                    }
                }
            }
            limitations.push(
                "macOS dyld shared cache entries (/usr/lib, /System/Library) and @rpath/@loader_path tokens are not fully expanded statically."
                    .to_string(),
            );
        }
        _ => {
            analysis_complete = false;
            let lim = format!(
                "Full static dependency resolution is not available for {} (inner runtime packages, scripts, or compressed manifests cannot be completely inspected without unpacking/executing).",
                analysis.format.display_name()
            );
            limitations.push(lim.clone());
            diagnostics.push(DependencyDiagnostic {
                code: "DIAG-LIM-001".to_string(),
                severity: DiagnosticSeverity::Info,
                category: DiagnosticCategory::InspectionLimitation,
                subject: analysis.format.as_str().to_string(),
                message: lim,
                remediation: "Inspect runtime requirements via `renv runtimes` and format documentation."
                    .to_string(),
            });
        }
    }

    // 6. Required runtime verification & configuration diagnostics
    let required_runtime_ids = required_runtimes_for(analysis, host);
    for rt_id in required_runtime_ids {
        if let Some(rt) = discovered_runtimes.iter().find(|r| r.id == rt_id) {
            match rt.status {
                RuntimeAvailabilityStatus::Verified => {}
                RuntimeAvailabilityStatus::Discovered => {
                    let detail = rt
                        .verification_error
                        .clone()
                        .unwrap_or_else(|| rt.operational_status.clone());
                    diagnostics.push(DependencyDiagnostic {
                        code: "DIAG-CFG-001".to_string(),
                        severity: DiagnosticSeverity::Error,
                        category: DiagnosticCategory::RuntimeConfigError,
                        subject: rt.id.clone(),
                        message: format!(
                            "Runtime '{}' was found at '{}' but failed operational verification: {}",
                            rt.name,
                            rt.executable_path.as_deref().unwrap_or("<unknown>"),
                            detail
                        ),
                        remediation: if rt.missing_dependencies.is_empty() {
                            format!("Run `renv runtime-info {}` and repair the runtime installation.", rt.id)
                        } else {
                            format!(
                                "Resolve missing prerequisites for {}: {}",
                                rt.id,
                                rt.missing_dependencies.join(", ")
                            )
                        },
                    });
                }
                RuntimeAvailabilityStatus::Unavailable => {
                    diagnostics.push(DependencyDiagnostic {
                        code: "DIAG-RT-001".to_string(),
                        severity: DiagnosticSeverity::Error,
                        category: DiagnosticCategory::MissingRuntime,
                        subject: rt.id.clone(),
                        message: format!("Required runtime '{}' is not installed on this host.", rt.name),
                        remediation: format!(
                            "Install '{}' and verify it via `renv runtime-info {}`.",
                            rt.name, rt.id
                        ),
                    });
                }
            }
        }
    }

    let has_blocking_error = diagnostics
        .iter()
        .any(|d| d.severity == DiagnosticSeverity::Error);

    DiagnosticReport {
        target_path: analysis.path.clone(),
        format: analysis.format,
        host_os: host.os.clone(),
        host_arch: host.arch,
        selected_strategy: plan.strategy,
        can_launch_now: plan.executable_now && !has_blocking_error,
        analysis_complete,
        inspected_libraries: analysis.imported_libraries.clone(),
        resolved_libraries,
        missing_libraries,
        diagnostics,
        limitations,
    }
}

fn required_runtimes_for(analysis: &ApplicationAnalysis, host: &HostEnvironment) -> Vec<&'static str> {
    match analysis.format {
        ExecutableFormat::JavaJar | ExecutableFormat::JavaClass => vec!["java"],
        ExecutableFormat::DotNetAssembly => vec!["dotnet"],
        ExecutableFormat::WebAssemblyModule | ExecutableFormat::WebAssemblyComponent => {
            vec!["wasmtime"]
        }
        ExecutableFormat::Apk | ExecutableFormat::Apks | ExecutableFormat::Aab => vec!["android"],
        ExecutableFormat::PeExe | ExecutableFormat::MsiInstaller if host.os != HostOs::Windows => {
            let mut v = vec!["wine"];
            let native_arch = analysis
                .architectures
                .iter()
                .any(|a| a.natively_runs_on(host.arch, &host.os));
            if !native_arch && host.os == HostOs::Linux {
                if host.arch == Architecture::Arm64 {
                    v.push("fex");
                } else if host.arch == Architecture::RiscV64 {
                    v.push("box64");
                }
            }
            v
        }
        ExecutableFormat::ElfExecutable
        | ExecutableFormat::AppImage
        | ExecutableFormat::DebPackage
        | ExecutableFormat::RpmPackage => {
            if host.os == HostOs::Windows {
                vec!["wsl"]
            } else if host.os == HostOs::Linux
                && !analysis
                    .architectures
                    .iter()
                    .any(|a| a.natively_runs_on(host.arch, &host.os))
            {
                match host.arch {
                    Architecture::Arm64 => vec!["fex", "box64", "qemu"],
                    Architecture::RiscV64 => vec!["box64", "qemu"],
                    Architecture::Arm32 => vec!["box86", "qemu"],
                    _ => vec!["qemu"],
                }
            } else {
                Vec::new()
            }
        }
        _ => {
            if analysis.ecosystem == Ecosystem::Android {
                vec!["android"]
            } else {
                Vec::new()
            }
        }
    }
}

fn recommend_arch_remediation(
    host_os: &HostOs,
    host_arch: Architecture,
    guest_archs: &[Architecture],
) -> String {
    match (host_os, host_arch) {
        (HostOs::Linux, Architecture::Arm64)
            if guest_archs.contains(&Architecture::X86_64)
                || guest_archs.contains(&Architecture::X86) =>
        {
            "Install FEX-Emu or Box64 (or QEMU linux-user as fallback) for x86/x86_64 translation on Linux ARM64.".to_string()
        }
        (HostOs::Linux, Architecture::RiscV64) if guest_archs.contains(&Architecture::X86_64) => {
            "Install Box64 (RV64 DynaRec) or qemu-x86_64.".to_string()
        }
        (HostOs::Linux, _) => {
            "Install matching QEMU user-mode translator and target architecture sysroot libraries."
                .to_string()
        }
        _ => format!(
            "Obtain a build targeting {} ({}) or use a verified cross-architecture runtime.",
            host_os, host_arch
        ),
    }
}

fn recommend_os_api_remediation(host_os: &HostOs, guest_os: GuestOs) -> String {
    match (host_os, guest_os) {
        (HostOs::Linux | HostOs::MacOs, GuestOs::Windows) => {
            "Install and verify Wine (WoW64) or Proton to provide Win32/NT API compatibility."
                .to_string()
        }
        (HostOs::Windows, GuestOs::Linux) => {
            "Install WSL2 (`wsl --install`) with a Linux distribution for Linux ELF/AppImage execution."
                .to_string()
        }
        (HostOs::MacOs, GuestOs::Linux) => {
            "Use a Linux microVM via Apple Virtualization.framework.".to_string()
        }
        (HostOs::Linux, GuestOs::Android) => {
            "Install Waydroid with Linux kernel binder + memfd support and a Wayland session."
                .to_string()
        }
        (HostOs::Windows, GuestOs::Android) => {
            "WSA was discontinued in March 2025; configure an Android SDK Emulator AVD with WHPX."
                .to_string()
        }
        (_, GuestOs::Ios | GuestOs::MacOs) => {
            "Apple GUI/iOS frameworks are proprietary and unsupported on non-Apple hosts."
                .to_string()
        }
        _ => "Use a compatible host OS or verified compatibility runtime.".to_string(),
    }
}

fn is_windows_virtual_api_set(dll: &str) -> bool {
    let lower = dll.to_ascii_lowercase();
    lower.starts_with("api-ms-win-") || lower.starts_with("ext-ms-win-")
}

fn windows_dll_search_dirs(target_dir: Option<&Path>, is_32bit: bool) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(d) = target_dir {
        dirs.push(d.to_path_buf());
    }
    let sys_root = env::var_os("SystemRoot")
        .or_else(|| env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    if is_32bit {
        dirs.push(sys_root.join("SysWOW64"));
    }
    dirs.push(sys_root.join("System32"));
    dirs.push(sys_root);
    if let Some(path_var) = env::var_os("PATH") {
        for p in env::split_paths(&path_var) {
            if !p.as_os_str().is_empty() {
                dirs.push(p);
            }
        }
    }
    dirs
}

fn linux_so_search_dirs(
    target_dir: Option<&Path>,
    rpath: Option<&str>,
    runpath: Option<&str>,
    arch: Architecture,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let origin = target_dir
        .map(|d| d.to_string_lossy().into_owned())
        .unwrap_or_default();

    for raw in [rpath, runpath].into_iter().flatten() {
        for part in raw.split(':') {
            if !part.is_empty() {
                let expanded = part
                    .replace("$ORIGIN", &origin)
                    .replace("${ORIGIN}", &origin);
                dirs.push(PathBuf::from(expanded));
            }
        }
    }
    if let Some(ld) = env::var_os("LD_LIBRARY_PATH") {
        for p in env::split_paths(&ld) {
            dirs.push(p);
        }
    }
    if let Some(d) = target_dir {
        dirs.push(d.to_path_buf());
    }

    let multiarch = match arch {
        Architecture::X86_64 => Some("x86_64-linux-gnu"),
        Architecture::Arm64 => Some("aarch64-linux-gnu"),
        Architecture::RiscV64 => Some("riscv64-linux-gnu"),
        Architecture::X86 => Some("i386-linux-gnu"),
        Architecture::Arm32 => Some("arm-linux-gnueabihf"),
        _ => None,
    };
    if let Some(ma) = multiarch {
        dirs.push(PathBuf::from("/lib").join(ma));
        dirs.push(PathBuf::from("/usr/lib").join(ma));
    }
    dirs.push(PathBuf::from("/lib64"));
    dirs.push(PathBuf::from("/usr/lib64"));
    dirs.push(PathBuf::from("/lib"));
    dirs.push(PathBuf::from("/usr/lib"));
    dirs
}

fn find_file_case_insensitive(dirs: &[PathBuf], name: &str) -> bool {
    // Fast direct path check first (Windows NTFS is case-insensitive by default).
    for dir in dirs {
        if dir.join(name).is_file() {
            return true;
        }
    }
    false
}

fn find_file_exact(dirs: &[PathBuf], name: &str) -> bool {
    for dir in dirs {
        if dir.join(name).is_file() {
            return true;
        }
    }
    false
}
