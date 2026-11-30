//! Fast, zero-subprocess host OS, CPU architecture, ABI, and runtime-tool detection.

use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use renv_common::{Abi, Architecture, Endianness, HostEnvironment, HostOs, ProbedTool};

const WINDOWS_TOOLS: &[&str] = &[
    "wsl",
    "msiexec",
    "java",
    "dotnet",
    "wasmtime",
    "wasmer",
    "node",
    "deno",
    "bun",
    "qemu-system-x86_64",
    "qemu-system-aarch64",
];

const UNIX_TOOLS: &[&str] = &[
    "wine",
    "wine64",
    "proton",
    "java",
    "dotnet",
    "wasmtime",
    "wasmer",
    "node",
    "deno",
    "bun",
    "box64",
    "box86",
    "FEXInterpreter",
    "qemu-x86_64",
    "qemu-aarch64",
    "qemu-riscv64",
    "qemu-system-x86_64",
    "qemu-system-aarch64",
    "waydroid",
    "darling",
    "bwrap",
];

/// Detects the current host OS, CPU architecture, ABI, and installed runtime tools on PATH.
///
/// Designed for fast startup: uses compile-time target metadata, lightweight procfs/env reads,
/// and direct filesystem PATH lookup without spawning subprocesses.
pub fn detect_host() -> HostEnvironment {
    let os = detect_host_os();
    let arch = detect_host_arch();
    let pointer_width_bits = (usize::BITS) as u32;
    let endianness = if cfg!(target_endian = "little") {
        Endianness::Little
    } else {
        Endianness::Big
    };
    let native_abi = detect_native_abi(&os, arch);
    let os_detail = detect_os_detail(&os);
    let probed_tools = probe_path_tools(&os);

    HostEnvironment {
        os,
        os_family: env::consts::FAMILY.to_string(),
        os_detail,
        arch,
        pointer_width_bits,
        endianness,
        native_abi,
        probed_tools,
    }
}

fn detect_host_os() -> HostOs {
    match env::consts::OS {
        "windows" => HostOs::Windows,
        "linux" => HostOs::Linux,
        "macos" => HostOs::MacOs,
        "freebsd" => HostOs::FreeBsd,
        other => HostOs::Other(other.to_string()),
    }
}

fn detect_host_arch() -> Architecture {
    match env::consts::ARCH {
        "x86" => Architecture::X86,
        "x86_64" => Architecture::X86_64,
        "arm" => Architecture::Arm32,
        "aarch64" => Architecture::Arm64,
        "riscv32" => Architecture::RiscV32,
        "riscv64" => Architecture::RiscV64,
        "powerpc" => Architecture::PowerPc32,
        "powerpc64" => Architecture::PowerPc64,
        "loongarch64" => Architecture::LoongArch64,
        "mips" | "mips64" => Architecture::Mips,
        "s390x" => Architecture::S390x,
        _ => Architecture::Unknown,
    }
}

fn detect_native_abi(os: &HostOs, arch: Architecture) -> Abi {
    match os {
        HostOs::Windows => match arch {
            Architecture::X86 | Architecture::Arm32 => Abi::Win32,
            _ => Abi::Win64,
        },
        HostOs::Linux => {
            if cfg!(target_env = "musl") {
                Abi::MuslLinux
            } else {
                Abi::GnuLinux
            }
        }
        HostOs::MacOs => Abi::DarwinMachO,
        _ => Abi::Unknown,
    }
}

fn detect_os_detail(os: &HostOs) -> String {
    match os {
        HostOs::Linux => {
            if let Ok(os_release) = fs::read_to_string("/etc/os-release") {
                for line in os_release.lines() {
                    if let Some(pretty) = line.strip_prefix("PRETTY_NAME=") {
                        return pretty.trim_matches('"').to_string();
                    }
                }
            }
            if let Ok(ver) = fs::read_to_string("/proc/version") {
                return ver.lines().next().unwrap_or("Linux").trim().to_string();
            }
            "Linux".to_string()
        }
        HostOs::Windows => {
            let os_env = env::var("OS").unwrap_or_else(|_| "Windows_NT".to_string());
            let proc_arch = env::var("PROCESSOR_ARCHITECTURE")
                .unwrap_or_else(|_| env::consts::ARCH.to_string());
            format!("{} ({})", os_env, proc_arch)
        }
        HostOs::MacOs => "macOS (Darwin/XNU)".to_string(),
        HostOs::FreeBsd => "FreeBSD".to_string(),
        HostOs::Other(name) => name.clone(),
    }
}

fn probe_path_tools(os: &HostOs) -> Vec<ProbedTool> {
    let Some(path_var) = env::var_os("PATH") else {
        return Vec::new();
    };
    let is_windows = *os == HostOs::Windows;
    let candidates = if is_windows {
        WINDOWS_TOOLS
    } else {
        UNIX_TOOLS
    };

    let mut seen = HashSet::new();
    let dirs: Vec<PathBuf> = env::split_paths(&path_var)
        .filter(|d| d.is_absolute() && seen.insert(d.clone()) && d.is_dir())
        .collect();

    let mut found = Vec::new();
    for &tool in candidates {
        if let Some(resolved) = find_in_dirs(&dirs, tool, is_windows) {
            found.push(ProbedTool {
                name: tool.to_string(),
                path: resolved.to_string_lossy().into_owned(),
            });
        }
    }
    found
}

fn find_in_dirs(dirs: &[PathBuf], name: &str, is_windows: bool) -> Option<PathBuf> {
    if is_windows {
        let exe_name = format!("{}.exe", name);
        for dir in dirs {
            let candidate = dir.join(&exe_name);
            if is_regular_file(&candidate) {
                return Some(candidate);
            }
        }
        None
    } else {
        for dir in dirs {
            let candidate = dir.join(name);
            if is_regular_file(&candidate) {
                return Some(candidate);
            }
        }
        None
    }
}

fn is_regular_file(path: &Path) -> bool {
    fs::metadata(path).map(|m| m.is_file()).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_valid_host_os_and_arch() {
        let host = detect_host();
        assert_ne!(host.arch, Architecture::Unknown);
        assert!(host.pointer_width_bits == 32 || host.pointer_width_bits == 64);
        assert!(!host.os_detail.is_empty());
    }
}
