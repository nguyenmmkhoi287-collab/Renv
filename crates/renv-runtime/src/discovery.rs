//! Operational runtime discovery, parallel probing, and correctness-preserving TTL caching.
//!
//! Security hardening (Phase 1 audit fix VULN-05):
//! - Rejects empty or relative `PATH` directories (prevents `.` PATH hijacking).
//! - Rejects world-writable runtime binaries and binaries inside world-writable non-sticky dirs.
//! - Cache keys include both `PATH` contents and per-binary `(len, mtime)` fingerprints so
//!   installing, removing, or modifying a runtime invalidates the cache immediately.

use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, UNIX_EPOCH};

use renv_common::{
    Architecture, DiscoveredRuntime, HostEnvironment, HostOs, RuntimeAvailabilityStatus,
};

use crate::adapters::{RuntimeAdapter, WineAdapter};
use crate::platform;

pub(crate) const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_millis(2_500);
const MAX_PROBE_OUTPUT_BYTES: usize = 64 * 1024;
const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(60);

/// Canonical list of all R2 runtime discovery identifiers.
pub const KNOWN_RUNTIME_IDS: &[&str] = &[
    "wine",
    "proton",
    "qemu",
    "fex",
    "box64",
    "box86",
    "java",
    "dotnet",
    "android",
    "wasmtime",
    "wsl",
];

#[derive(Debug, Clone)]
struct CachedSnapshot {
    captured_at: Instant,
    path_env: String,
    host_os: HostOs,
    host_arch: Architecture,
    file_fingerprints: Vec<(PathBuf, Option<(u64, u128)>)>,
    path_dir_fingerprints: Vec<(PathBuf, Option<(u64, u128)>)>,
    runtimes: Vec<DiscoveredRuntime>,
}

static DISCOVERY_CACHE: OnceLock<Mutex<Option<CachedSnapshot>>> = OnceLock::new();

fn cache_mutex() -> &'static Mutex<Option<CachedSnapshot>> {
    DISCOVERY_CACHE.get_or_init(|| Mutex::new(None))
}

/// Invalidates the in-memory runtime discovery cache explicitly.
pub fn clear_discovery_cache() {
    if let Ok(mut guard) = cache_mutex().lock() {
        *guard = None;
    }
}

/// Runs sequential discovery across all runtimes (retained for explicit sequential benchmarking).
pub fn discover_all_runtimes_sequential(host: &HostEnvironment) -> Vec<DiscoveredRuntime> {
    let ids = target_runtime_ids(host);
    ids.into_iter()
        .filter_map(|id| discover_runtime_by_name(id, host))
        .collect()
}

/// Runs parallel operational discovery across all runtimes using scoped threads (no async runtime bloat).
pub fn discover_all_runtimes_parallel(host: &HostEnvironment) -> Vec<DiscoveredRuntime> {
    let ids = target_runtime_ids(host);
    thread::scope(|scope| {
        let handles: Vec<_> = ids
            .into_iter()
            .map(|id| scope.spawn(move || discover_runtime_by_name(id, host)))
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().ok().flatten())
            .collect()
    })
}

/// Returns operationally discovered runtimes using parallel probing + validated TTL cache.
///
/// Cache hits occur ONLY when:
/// - `TTL` (60s) has not expired,
/// - `HostOs`, `Architecture`, and `PATH` are identical, and
/// - Every previously discovered runtime executable has identical `(size, mtime)` on disk.
pub fn discover_all_runtimes(host: &HostEnvironment) -> Vec<DiscoveredRuntime> {
    discover_all_runtimes_with_cache(host, true)
}

pub fn discover_all_runtimes_with_cache(
    host: &HostEnvironment,
    use_cache: bool,
) -> Vec<DiscoveredRuntime> {
    let path_env = env::var("PATH").unwrap_or_default();

    if use_cache {
        if let Ok(guard) = cache_mutex().lock() {
            if let Some(ref snap) = *guard {
                let valid = snap.captured_at.elapsed() < DEFAULT_CACHE_TTL
                    && snap.path_env == path_env
                    && snap.host_os == host.os
                    && snap.host_arch == host.arch
                    && fingerprints_match(&snap.file_fingerprints)
                    && fingerprints_match(&snap.path_dir_fingerprints);
                if valid {
                    return snap.runtimes.clone();
                }
            }
        }
    }

    let runtimes = discover_all_runtimes_parallel(host);
    let fingerprints: Vec<(PathBuf, Option<(u64, u128)>)> = runtimes
        .iter()
        .filter_map(|r| r.executable_path.as_ref())
        .map(|p| {
            let pb = PathBuf::from(p);
            let fp = stat_fingerprint(&pb);
            (pb, fp)
        })
        .collect();
    let path_dir_fingerprints: Vec<(PathBuf, Option<(u64, u128)>)> = env::var_os("PATH")
        .map(|pv| {
            env::split_paths(&pv)
                .filter(|d| d.is_absolute() && d.is_dir())
                .map(|d| {
                    let fp = stat_fingerprint(&d);
                    (d, fp)
                })
                .collect()
        })
        .unwrap_or_default();

    if let Ok(mut guard) = cache_mutex().lock() {
        *guard = Some(CachedSnapshot {
            captured_at: Instant::now(),
            path_env,
            host_os: host.os.clone(),
            host_arch: host.arch,
            file_fingerprints: fingerprints,
            path_dir_fingerprints,
            runtimes: runtimes.clone(),
        });
    }

    runtimes
}

fn target_runtime_ids(host: &HostEnvironment) -> Vec<&'static str> {
    let mut ids = vec![
        "wine", "proton", "qemu", "fex", "box64", "box86", "java", "dotnet", "android", "wasmtime",
    ];
    if host.os == HostOs::Windows {
        ids.push("wsl");
    }
    ids
}

fn stat_fingerprint(path: &Path) -> Option<(u64, u128)> {
    let meta = fs::metadata(path).ok()?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Some((meta.len(), mtime))
}

fn fingerprints_match(expected: &[(PathBuf, Option<(u64, u128)>)]) -> bool {
    expected
        .iter()
        .all(|(path, fp)| stat_fingerprint(path) == *fp)
}

/// Discovers and verifies a single runtime by name or alias.
pub fn discover_runtime_by_name(name: &str, host: &HostEnvironment) -> Option<DiscoveredRuntime> {
    let normalized = name.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "wine" | "wine64" => Some(WineAdapter.discover(host)),
        "proton" => Some(probe_proton(host)),
        "qemu" | "qemu-user" | "qemu-system" => Some(probe_qemu(host)),
        "fex" | "fex-emu" | "fexinterpreter" => Some(probe_fex(host)),
        "box64" => Some(probe_box64(host)),
        "box86" => Some(probe_box86(host)),
        "java" | "jvm" | "openjdk" => Some(probe_java(host)),
        "dotnet" | ".net" | "coreclr" => Some(probe_dotnet(host)),
        "android" | "waydroid" | "emulator" => Some(probe_android(host)),
        "wasmtime" | "wasm" => Some(probe_wasmtime(host)),
        "wsl" | "wsl2" => Some(probe_wsl(host)),
        _ => None,
    }
}

pub(crate) struct ProbeOutcome {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub spawn_error: Option<String>,
}

/// Verifies a runtime executable's filesystem integrity before executing a read-only probe
/// (fixes VULN-05 & R2.1-06: rejects non-absolute paths, non-regular files, missing execute
/// bit, world-writable binaries, and binaries OR symlinks inside world-writable non-sticky dirs).
pub(crate) fn verify_runtime_binary(path: &Path) -> std::result::Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err(format!(
            "refusing non-absolute runtime path '{}'",
            path.display()
        ));
    }
    // Check original path's parent directory BEFORE following symlinks (prevents writable-dir symlink hijack).
    if let Some(orig_parent) = path.parent() {
        if platform::is_dir_world_writable_unsticky(orig_parent) {
            return Err(format!(
                "refusing runtime path inside world-writable directory '{}'",
                orig_parent.display()
            ));
        }
    }
    let canonical = fs::canonicalize(path)
        .map_err(|e| format!("cannot canonicalize '{}': {}", path.display(), e))?;
    if !canonical.is_file() {
        return Err(format!("'{}' is not a regular file", canonical.display()));
    }
    if !platform::has_execute_permission(&canonical) {
        return Err(format!(
            "'{}' lacks execute permission",
            canonical.display()
        ));
    }
    if platform::is_world_writable(&canonical) {
        return Err(format!(
            "refusing to run world-writable runtime binary '{}'",
            canonical.display()
        ));
    }
    // Check all ancestor directories of canonical path against world-writable non-sticky dirs.
    let mut cur = canonical.parent();
    while let Some(dir) = cur {
        if platform::is_dir_world_writable_unsticky(dir) {
            return Err(format!(
                "refusing runtime binary under world-writable directory '{}'",
                dir.display()
            ));
        }
        cur = dir.parent();
    }
    Ok(canonical)
}

/// Runs a timeout-bounded, shell-free, env-sanitized probe command with captured stdout/stderr.
pub(crate) fn run_probe(exe: &Path, args: &[&str], timeout: Duration) -> ProbeOutcome {
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // R2.1-05: Strip dangerous loader/injection variables from discovery probes too.
    for &var in renv_sandbox::DANGEROUS_ENV_VARS {
        cmd.env_remove(var);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return ProbeOutcome {
                exit_code: None,
                stdout: String::new(),
                stderr: String::new(),
                timed_out: false,
                spawn_error: Some(e.to_string()),
            };
        }
    };

    let out_handle = child.stdout.take().map(spawn_probe_reader);
    let err_handle = child.stderr.take().map(spawn_probe_reader);

    let deadline = Instant::now() + timeout;
    let mut exit_code = None;
    let mut timed_out = false;

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code();
                break;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                break;
            }
        }
    }

    let stdout = out_handle.and_then(|h| h.join().ok()).unwrap_or_default();
    let stderr = err_handle.and_then(|h| h.join().ok()).unwrap_or_default();

    ProbeOutcome {
        exit_code,
        stdout,
        stderr,
        timed_out,
        spawn_error: None,
    }
}

fn spawn_probe_reader<R: Read + Send + 'static>(mut pipe: R) -> thread::JoinHandle<String> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            match pipe.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len() < MAX_PROBE_OUTPUT_BYTES {
                        let keep = n.min(MAX_PROBE_OUTPUT_BYTES - buf.len());
                        buf.extend_from_slice(&tmp[..keep]);
                    }
                }
                Err(_) => break,
            }
        }
        decode_probe_text(&buf)
    })
}

fn decode_probe_text(bytes: &[u8]) -> String {
    if bytes.len() >= 4 && bytes.len() % 2 == 0 {
        let nul_odd = bytes.iter().skip(1).step_by(2).filter(|&&b| b == 0).count();
        if nul_odd > bytes.len() / 4 {
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            return String::from_utf16_lossy(&units)
                .trim_start_matches('\u{FEFF}')
                .to_string();
        }
    }
    String::from_utf8_lossy(bytes).into_owned()
}

/// Searches ONLY absolute `PATH` directories (rejects `.` / empty relative segments — VULN-05).
pub(crate) fn find_executable_in_absolute_path(
    names: &[&str],
    host: &HostEnvironment,
) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    let dirs: Vec<PathBuf> = env::split_paths(&path_var)
        .filter(|d| d.is_absolute() && !platform::is_dir_world_writable_unsticky(d))
        .collect();
    let is_win = host.os == HostOs::Windows;
    for &name in names {
        for dir in &dirs {
            if is_win {
                // R2.1-06: Only resolve native `.exe` binaries on Windows (never `.cmd`/`.bat` shell scripts).
                for suffix in [".exe", ""] {
                    let p = dir.join(format!("{}{}", name, suffix));
                    if p.is_file() {
                        return Some(p);
                    }
                }
            } else {
                let p = dir.join(name);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    None
}

pub(crate) fn first_non_empty_line(s: &str) -> Option<String> {
    s.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(str::to_string)
}

fn unavailable_runtime(
    id: &str,
    name: &str,
    archs: Vec<Architecture>,
    reqs: Vec<String>,
    note: &str,
    started: Instant,
) -> DiscoveredRuntime {
    DiscoveredRuntime {
        id: id.to_string(),
        name: name.to_string(),
        status: RuntimeAvailabilityStatus::Unavailable,
        executable_path: None,
        version: None,
        supported_architectures: archs,
        required_dependencies: reqs,
        missing_dependencies: Vec::new(),
        operational_status: note.to_string(),
        verification_error: None,
        probe_duration_us: started.elapsed().as_micros() as u64,
    }
}

fn probe_simple_version_runtime(
    id: &str,
    name: &str,
    candidates: &[&str],
    version_args: &[&str],
    archs: Vec<Architecture>,
    required_deps: Vec<String>,
    missing_deps: Vec<String>,
    host: &HostEnvironment,
) -> DiscoveredRuntime {
    let started = Instant::now();
    let Some(raw_path) = find_executable_in_absolute_path(candidates, host) else {
        return unavailable_runtime(
            id,
            name,
            archs,
            required_deps,
            "Executable not found in verified absolute PATH entries.",
            started,
        );
    };

    let exe = match verify_runtime_binary(&raw_path) {
        Ok(p) => p,
        Err(reason) => {
            return DiscoveredRuntime {
                id: id.to_string(),
                name: name.to_string(),
                status: RuntimeAvailabilityStatus::Discovered,
                executable_path: Some(raw_path.to_string_lossy().into_owned()),
                version: None,
                supported_architectures: archs,
                required_dependencies: required_deps,
                missing_dependencies: missing_deps,
                operational_status: "Executable found but failed safety verification.".to_string(),
                verification_error: Some(reason),
                probe_duration_us: started.elapsed().as_micros() as u64,
            };
        }
    };

    let outcome = run_probe(&exe, version_args, DEFAULT_PROBE_TIMEOUT);
    let combined = format!("{}\n{}", outcome.stdout, outcome.stderr);
    let version_line = first_non_empty_line(&combined);

    if let Some(err) = outcome.spawn_error {
        return DiscoveredRuntime {
            id: id.to_string(),
            name: name.to_string(),
            status: RuntimeAvailabilityStatus::Discovered,
            executable_path: Some(exe.to_string_lossy().into_owned()),
            version: None,
            supported_architectures: archs,
            required_dependencies: required_deps,
            missing_dependencies: missing_deps,
            operational_status: "Executable exists but failed to launch probe.".to_string(),
            verification_error: Some(err),
            probe_duration_us: started.elapsed().as_micros() as u64,
        };
    }

    if outcome.timed_out || outcome.exit_code != Some(0) {
        return DiscoveredRuntime {
            id: id.to_string(),
            name: name.to_string(),
            status: RuntimeAvailabilityStatus::Discovered,
            executable_path: Some(exe.to_string_lossy().into_owned()),
            version: version_line,
            supported_architectures: archs,
            required_dependencies: required_deps,
            missing_dependencies: missing_deps,
            operational_status: if outcome.timed_out {
                "Runtime probe timed out.".to_string()
            } else {
                format!(
                    "Probe returned non-zero exit code ({:?}).",
                    outcome.exit_code
                )
            },
            verification_error: first_non_empty_line(&outcome.stderr)
                .or_else(|| first_non_empty_line(&outcome.stdout)),
            probe_duration_us: started.elapsed().as_micros() as u64,
        };
    }

    let (status, op_status) = if missing_deps.is_empty() {
        (
            RuntimeAvailabilityStatus::Verified,
            "Verified operational via live version probe.".to_string(),
        )
    } else {
        (
            RuntimeAvailabilityStatus::Discovered,
            format!(
                "Executable responded to version probe, but required host prerequisites are missing: {}",
                missing_deps.join(", ")
            ),
        )
    };

    DiscoveredRuntime {
        id: id.to_string(),
        name: name.to_string(),
        status,
        executable_path: Some(exe.to_string_lossy().into_owned()),
        version: version_line,
        supported_architectures: archs,
        required_dependencies: required_deps,
        missing_dependencies: missing_deps,
        operational_status: op_status,
        verification_error: None,
        probe_duration_us: started.elapsed().as_micros() as u64,
    }
}

pub(crate) fn probe_proton(host: &HostEnvironment) -> DiscoveredRuntime {
    let started = Instant::now();
    let archs = vec![Architecture::X86, Architecture::X86_64];
    let reqs = vec![
        "Linux host".to_string(),
        "python3".to_string(),
        "Vulkan 1.3+ driver (DXVK/VKD3D-Proton)".to_string(),
    ];

    if host.os != HostOs::Linux {
        return unavailable_runtime(
            "proton",
            "Proton (Valve Windows Game Compatibility)",
            archs,
            reqs,
            "Proton is Linux-only and not available on this host OS.",
            started,
        );
    }

    let mut candidate = find_executable_in_absolute_path(&["proton"], host);
    if candidate.is_none() {
        if let Ok(home) = env::var("HOME") {
            let search_roots = [
                PathBuf::from(&home).join(".local/share/Steam/steamapps/common"),
                PathBuf::from(&home).join(".steam/root/compatibilitytools.d"),
            ];
            'outer: for root in &search_roots {
                if let Ok(entries) = fs::read_dir(root) {
                    for e in entries.flatten() {
                        let p = e.path().join("proton");
                        if p.is_file() {
                            candidate = Some(p);
                            break 'outer;
                        }
                    }
                }
            }
        }
    }

    let Some(proton_path) = candidate else {
        return unavailable_runtime(
            "proton",
            "Proton (Valve Windows Game Compatibility)",
            archs,
            reqs,
            "No Proton installation found in verified PATH or standard Steam directories.",
            started,
        );
    };

    let mut missing = Vec::new();
    if find_executable_in_absolute_path(&["python3"], host).is_none() {
        missing.push("python3".to_string());
    }
    let version = proton_path
        .parent()
        .and_then(|d| fs::read_to_string(d.join("version")).ok())
        .and_then(|s| first_non_empty_line(&s))
        .or_else(|| {
            proton_path
                .parent()
                .and_then(|d| d.file_name())
                .map(|n| n.to_string_lossy().into_owned())
        });

    let has_dist_wine = proton_path
        .parent()
        .is_some_and(|d| d.join("files/bin/wine").is_file() || d.join("dist/bin/wine").is_file());
    if !has_dist_wine {
        missing.push("bundled Proton Wine runtime (files/bin/wine)".to_string());
    }

    let (status, op_status) = if missing.is_empty() {
        (
            RuntimeAvailabilityStatus::Verified,
            "Proton installation verified with bundled Wine and python3.".to_string(),
        )
    } else {
        (
            RuntimeAvailabilityStatus::Discovered,
            format!("Proton script found, but missing: {}", missing.join(", ")),
        )
    };

    DiscoveredRuntime {
        id: "proton".to_string(),
        name: "Proton (Valve Windows Game Compatibility)".to_string(),
        status,
        executable_path: Some(proton_path.to_string_lossy().into_owned()),
        version,
        supported_architectures: archs,
        required_dependencies: reqs,
        missing_dependencies: missing,
        operational_status: op_status,
        verification_error: None,
        probe_duration_us: started.elapsed().as_micros() as u64,
    }
}

pub(crate) fn probe_qemu(host: &HostEnvironment) -> DiscoveredRuntime {
    let started = Instant::now();
    let candidates: &[(&str, Architecture)] = &[
        ("qemu-system-x86_64", Architecture::X86_64),
        ("qemu-system-aarch64", Architecture::Arm64),
        ("qemu-system-riscv64", Architecture::RiscV64),
        ("qemu-system-ppc64", Architecture::PowerPc64),
        ("qemu-x86_64", Architecture::X86_64),
        ("qemu-aarch64", Architecture::Arm64),
        ("qemu-arm", Architecture::Arm32),
        ("qemu-riscv64", Architecture::RiscV64),
    ];

    let mut primary_path: Option<PathBuf> = None;
    let mut found_archs = Vec::new();
    for &(bin, arch) in candidates {
        if let Some(p) = find_executable_in_absolute_path(&[bin], host) {
            if primary_path.is_none() {
                primary_path = Some(p);
            }
            if !found_archs.contains(&arch) {
                found_archs.push(arch);
            }
        }
    }

    let reqs = match host.os {
        HostOs::Linux => vec!["/dev/kvm (recommended for system VMs)".to_string()],
        HostOs::Windows => vec!["WHPX / Hyper-V (recommended for system VMs)".to_string()],
        HostOs::MacOs => vec!["Hypervisor.framework (recommended for system VMs)".to_string()],
        _ => Vec::new(),
    };

    let Some(raw_path) = primary_path else {
        return unavailable_runtime(
            "qemu",
            "QEMU (User-Mode & System Emulation)",
            vec![
                Architecture::X86,
                Architecture::X86_64,
                Architecture::Arm32,
                Architecture::Arm64,
                Architecture::RiscV64,
                Architecture::PowerPc64,
            ],
            reqs,
            "No QEMU binaries (qemu-system-* or qemu-<arch>) found on verified PATH.",
            started,
        );
    };

    let exe = match verify_runtime_binary(&raw_path) {
        Ok(p) => p,
        Err(reason) => {
            return DiscoveredRuntime {
                id: "qemu".to_string(),
                name: "QEMU (User-Mode & System Emulation)".to_string(),
                status: RuntimeAvailabilityStatus::Discovered,
                executable_path: Some(raw_path.to_string_lossy().into_owned()),
                version: None,
                supported_architectures: found_archs,
                required_dependencies: reqs,
                missing_dependencies: Vec::new(),
                operational_status: "QEMU binary failed executable verification.".to_string(),
                verification_error: Some(reason),
                probe_duration_us: started.elapsed().as_micros() as u64,
            };
        }
    };

    let outcome = run_probe(&exe, &["--version"], DEFAULT_PROBE_TIMEOUT);
    let version = first_non_empty_line(&outcome.stdout)
        .or_else(|| first_non_empty_line(&outcome.stderr));

    if outcome.exit_code == Some(0) && !outcome.timed_out {
        let mut note = "Verified operational via --version probe.".to_string();
        if host.os == HostOs::Linux && !Path::new("/dev/kvm").exists() {
            note.push_str(
                " Note: /dev/kvm not accessible (system VMs would fall back to slow TCG).",
            );
        }
        DiscoveredRuntime {
            id: "qemu".to_string(),
            name: "QEMU (User-Mode & System Emulation)".to_string(),
            status: RuntimeAvailabilityStatus::Verified,
            executable_path: Some(exe.to_string_lossy().into_owned()),
            version,
            supported_architectures: found_archs,
            required_dependencies: reqs,
            missing_dependencies: Vec::new(),
            operational_status: note,
            verification_error: None,
            probe_duration_us: started.elapsed().as_micros() as u64,
        }
    } else {
        DiscoveredRuntime {
            id: "qemu".to_string(),
            name: "QEMU (User-Mode & System Emulation)".to_string(),
            status: RuntimeAvailabilityStatus::Discovered,
            executable_path: Some(exe.to_string_lossy().into_owned()),
            version,
            supported_architectures: found_archs,
            required_dependencies: reqs,
            missing_dependencies: Vec::new(),
            operational_status: "QEMU binary found but --version probe failed.".to_string(),
            verification_error: outcome.spawn_error.or_else(|| {
                if outcome.timed_out {
                    Some("probe timed out".to_string())
                } else {
                    Some(format!("exit code {:?}", outcome.exit_code))
                }
            }),
            probe_duration_us: started.elapsed().as_micros() as u64,
        }
    }
}

pub(crate) fn probe_fex(host: &HostEnvironment) -> DiscoveredRuntime {
    let mut missing = Vec::new();
    if host.os != HostOs::Linux || host.arch != Architecture::Arm64 {
        return unavailable_runtime(
            "fex",
            "FEX-Emu (ARM64 Linux x86/x86_64 Translator)",
            vec![Architecture::X86, Architecture::X86_64],
            vec![
                "Linux ARM64 host".to_string(),
                "FEX RootFS image (~/.fex-emu/RootFS)".to_string(),
            ],
            "FEX-Emu targets Linux ARM64 hosts.",
            Instant::now(),
        );
    }
    if let Ok(home) = env::var("HOME") {
        let rootfs = PathBuf::from(home).join(".fex-emu/RootFS");
        if !rootfs.is_dir() {
            missing.push("FEX RootFS (~/.fex-emu/RootFS)".to_string());
        }
    }
    probe_simple_version_runtime(
        "fex",
        "FEX-Emu (ARM64 Linux x86/x86_64 Translator)",
        &["FEXInterpreter", "FEXBash"],
        &["--version"],
        vec![Architecture::X86, Architecture::X86_64],
        vec![
            "Linux ARM64 host".to_string(),
            "FEX RootFS image".to_string(),
        ],
        missing,
        host,
    )
}

pub(crate) fn probe_box64(host: &HostEnvironment) -> DiscoveredRuntime {
    if host.os != HostOs::Linux {
        return unavailable_runtime(
            "box64",
            "Box64 (x86_64 Linux DynaRec Translator)",
            vec![Architecture::X86_64],
            vec!["Linux ARM64, RISC-V 64, or LoongArch64 host".to_string()],
            "Box64 is Linux-only.",
            Instant::now(),
        );
    }
    probe_simple_version_runtime(
        "box64",
        "Box64 (x86_64 Linux DynaRec Translator)",
        &["box64"],
        &["--version"],
        vec![Architecture::X86_64],
        vec!["Linux 64-bit non-x86 host (ARM64/RV64/LoongArch64)".to_string()],
        Vec::new(),
        host,
    )
}

pub(crate) fn probe_box86(host: &HostEnvironment) -> DiscoveredRuntime {
    if host.os != HostOs::Linux {
        return unavailable_runtime(
            "box86",
            "Box86 (32-bit x86 Linux DynaRec Translator)",
            vec![Architecture::X86],
            vec!["Linux 32-bit ARM host + 32-bit host libraries".to_string()],
            "Box86 is Linux-only (32-bit ARM hosts).",
            Instant::now(),
        );
    }
    probe_simple_version_runtime(
        "box86",
        "Box86 (32-bit x86 Linux DynaRec Translator)",
        &["box86"],
        &["--version"],
        vec![Architecture::X86],
        vec!["Linux 32-bit host libraries".to_string()],
        Vec::new(),
        host,
    )
}

fn probe_java(host: &HostEnvironment) -> DiscoveredRuntime {
    probe_simple_version_runtime(
        "java",
        "Java Virtual Machine (OpenJDK / JVM)",
        &["java"],
        &["-version"],
        vec![Architecture::JvmBytecode],
        vec!["JRE / JDK installation".to_string()],
        Vec::new(),
        host,
    )
}

fn probe_dotnet(host: &HostEnvironment) -> DiscoveredRuntime {
    let started = Instant::now();
    let reqs = vec![".NET Runtime (Microsoft.NETCore.App)".to_string()];
    let Some(raw_path) = find_executable_in_absolute_path(&["dotnet"], host) else {
        return unavailable_runtime(
            "dotnet",
            ".NET Runtime (CoreCLR)",
            vec![Architecture::CilBytecode, host.arch],
            reqs,
            "Executable 'dotnet' not found in verified PATH.",
            started,
        );
    };

    let exe = match verify_runtime_binary(&raw_path) {
        Ok(p) => p,
        Err(reason) => {
            return DiscoveredRuntime {
                id: "dotnet".to_string(),
                name: ".NET Runtime (CoreCLR)".to_string(),
                status: RuntimeAvailabilityStatus::Discovered,
                executable_path: Some(raw_path.to_string_lossy().into_owned()),
                version: None,
                supported_architectures: vec![Architecture::CilBytecode, host.arch],
                required_dependencies: reqs,
                missing_dependencies: Vec::new(),
                operational_status: "dotnet binary failed executable verification.".to_string(),
                verification_error: Some(reason),
                probe_duration_us: started.elapsed().as_micros() as u64,
            };
        }
    };

    let rt_out = run_probe(&exe, &["--list-runtimes"], DEFAULT_PROBE_TIMEOUT);
    let ver_out = run_probe(&exe, &["--version"], DEFAULT_PROBE_TIMEOUT);
    let version = first_non_empty_line(&ver_out.stdout)
        .or_else(|| first_non_empty_line(&rt_out.stdout));

    if rt_out.timed_out || ver_out.timed_out {
        return DiscoveredRuntime {
            id: "dotnet".to_string(),
            name: ".NET Runtime (CoreCLR)".to_string(),
            status: RuntimeAvailabilityStatus::Discovered,
            executable_path: Some(exe.to_string_lossy().into_owned()),
            version,
            supported_architectures: vec![Architecture::CilBytecode, host.arch],
            required_dependencies: reqs,
            missing_dependencies: Vec::new(),
            operational_status: "dotnet probe timed out.".to_string(),
            verification_error: Some("probe exceeded 2500 ms timeout".to_string()),
            probe_duration_us: started.elapsed().as_micros() as u64,
        };
    }

    let runtime_count = rt_out
        .stdout
        .lines()
        .filter(|l| l.contains("Microsoft.NETCore.App") || l.contains("Microsoft.AspNetCore.App"))
        .count();

    if rt_out.exit_code == Some(0) && runtime_count > 0 {
        DiscoveredRuntime {
            id: "dotnet".to_string(),
            name: ".NET Runtime (CoreCLR)".to_string(),
            status: RuntimeAvailabilityStatus::Verified,
            executable_path: Some(exe.to_string_lossy().into_owned()),
            version,
            supported_architectures: vec![Architecture::CilBytecode, host.arch],
            required_dependencies: reqs,
            missing_dependencies: Vec::new(),
            operational_status: format!(
                "Verified operational ({} installed .NET runtime(s) reported by --list-runtimes).",
                runtime_count
            ),
            verification_error: None,
            probe_duration_us: started.elapsed().as_micros() as u64,
        }
    } else {
        DiscoveredRuntime {
            id: "dotnet".to_string(),
            name: ".NET Runtime (CoreCLR)".to_string(),
            status: RuntimeAvailabilityStatus::Discovered,
            executable_path: Some(exe.to_string_lossy().into_owned()),
            version,
            supported_architectures: vec![Architecture::CilBytecode, host.arch],
            required_dependencies: reqs,
            missing_dependencies: vec!["Microsoft.NETCore.App shared runtime".to_string()],
            operational_status:
                "dotnet host binary exists, but no installed .NET shared runtimes were verified."
                    .to_string(),
            verification_error: first_non_empty_line(&rt_out.stderr),
            probe_duration_us: started.elapsed().as_micros() as u64,
        }
    }
}

pub(crate) fn probe_android(host: &HostEnvironment) -> DiscoveredRuntime {
    let started = Instant::now();
    if host.os == HostOs::Linux {
        let mut missing = Vec::new();
        let has_binder = Path::new("/dev/binder").exists()
            || Path::new("/dev/binderfs").exists()
            || Path::new("/dev/anbox-binder").exists();
        if !has_binder {
            missing.push("Linux kernel binder driver (/dev/binder or /dev/binderfs)".to_string());
        }
        if env::var_os("WAYLAND_DISPLAY").is_none() {
            missing.push("Wayland display session ($WAYLAND_DISPLAY)".to_string());
        }
        return probe_simple_version_runtime(
            "android",
            "Android Runtime Candidate (Waydroid LXC)",
            &["waydroid"],
            &["--version"],
            vec![Architecture::DalvikBytecode, host.arch],
            vec![
                "Waydroid".to_string(),
                "Linux kernel binder + memfd".to_string(),
                "Wayland compositor".to_string(),
            ],
            missing,
            host,
        );
    }

    let mut reqs = vec![
        "Android SDK Emulator (emulator) + AVD system image".to_string(),
        if host.os == HostOs::Windows {
            "WHPX (Windows Hypervisor Platform; WSA discontinued March 2025)".to_string()
        } else {
            "Apple Hypervisor.framework".to_string()
        },
    ];
    let candidate = find_executable_in_absolute_path(&["emulator"], host).or_else(|| {
        env::var_os("ANDROID_HOME")
            .or_else(|| env::var_os("ANDROID_SDK_ROOT"))
            .map(PathBuf::from)
            .filter(|sdk| sdk.is_absolute())
            .map(|sdk| {
                sdk.join("emulator").join(if host.os == HostOs::Windows {
                    "emulator.exe"
                } else {
                    "emulator"
                })
            })
            .filter(|p| p.is_file())
    });

    let Some(raw_path) = candidate else {
        return unavailable_runtime(
            "android",
            "Android Runtime Candidate (Android Emulator VM)",
            vec![Architecture::DalvikBytecode, host.arch],
            reqs,
            if host.os == HostOs::Windows {
                "No Android Emulator found on PATH or ANDROID_HOME (Windows Subsystem for Android was discontinued in March 2025)."
            } else {
                "No Android Emulator found on PATH or ANDROID_HOME."
            },
            started,
        );
    };

    let exe = match verify_runtime_binary(&raw_path) {
        Ok(p) => p,
        Err(reason) => {
            return DiscoveredRuntime {
                id: "android".to_string(),
                name: "Android Runtime Candidate (Android Emulator VM)".to_string(),
                status: RuntimeAvailabilityStatus::Discovered,
                executable_path: Some(raw_path.to_string_lossy().into_owned()),
                version: None,
                supported_architectures: vec![Architecture::DalvikBytecode, host.arch],
                required_dependencies: reqs,
                missing_dependencies: Vec::new(),
                operational_status: "Android emulator failed executable verification.".to_string(),
                verification_error: Some(reason),
                probe_duration_us: started.elapsed().as_micros() as u64,
            };
        }
    };

    let ver_out = run_probe(&exe, &["-version"], DEFAULT_PROBE_TIMEOUT);
    let avd_out = run_probe(&exe, &["-list-avds"], DEFAULT_PROBE_TIMEOUT);
    let version = first_non_empty_line(&ver_out.stdout);
    let has_avd = avd_out.stdout.lines().any(|l| !l.trim().is_empty());
    let mut missing = Vec::new();
    if !has_avd {
        missing.push("Configured Android Virtual Device (AVD)".to_string());
    }
    reqs.push("adb (Android Debug Bridge)".to_string());

    let (status, op_status) = if ver_out.exit_code == Some(0) && missing.is_empty() {
        (
            RuntimeAvailabilityStatus::Verified,
            "Android Emulator verified with at least one configured AVD.".to_string(),
        )
    } else {
        (
            RuntimeAvailabilityStatus::Discovered,
            format!(
                "Android Emulator binary found, but not operationally ready: {}",
                if missing.is_empty() {
                    "probe failed".to_string()
                } else {
                    missing.join(", ")
                }
            ),
        )
    };

    DiscoveredRuntime {
        id: "android".to_string(),
        name: "Android Runtime Candidate (Android Emulator VM)".to_string(),
        status,
        executable_path: Some(exe.to_string_lossy().into_owned()),
        version,
        supported_architectures: vec![Architecture::DalvikBytecode, host.arch],
        required_dependencies: reqs,
        missing_dependencies: missing,
        operational_status: op_status,
        verification_error: None,
        probe_duration_us: started.elapsed().as_micros() as u64,
    }
}

fn probe_wasmtime(host: &HostEnvironment) -> DiscoveredRuntime {
    probe_simple_version_runtime(
        "wasmtime",
        "Wasmtime (WebAssembly & WASI Runtime)",
        &["wasmtime"],
        &["--version"],
        vec![Architecture::Wasm32, Architecture::Wasm64],
        vec!["Standalone native binary (zero external deps)".to_string()],
        Vec::new(),
        host,
    )
}

fn probe_wsl(host: &HostEnvironment) -> DiscoveredRuntime {
    let started = Instant::now();
    let reqs = vec![
        "Windows 10/11 Hyper-V / Virtual Machine Platform".to_string(),
        "Installed WSL2 Linux distribution".to_string(),
    ];
    if host.os != HostOs::Windows {
        return unavailable_runtime(
            "wsl",
            "WSL2 / WSLg (Windows Subsystem for Linux)",
            vec![host.arch],
            reqs,
            "WSL is Windows-only.",
            started,
        );
    }

    let Some(raw_path) = find_executable_in_absolute_path(&["wsl"], host) else {
        return unavailable_runtime(
            "wsl",
            "WSL2 / WSLg (Windows Subsystem for Linux)",
            vec![host.arch],
            reqs,
            "wsl.exe not found on verified PATH.",
            started,
        );
    };

    let exe = match verify_runtime_binary(&raw_path) {
        Ok(p) => p,
        Err(reason) => {
            return DiscoveredRuntime {
                id: "wsl".to_string(),
                name: "WSL2 / WSLg (Windows Subsystem for Linux)".to_string(),
                status: RuntimeAvailabilityStatus::Discovered,
                executable_path: Some(raw_path.to_string_lossy().into_owned()),
                version: None,
                supported_architectures: vec![host.arch],
                required_dependencies: reqs,
                missing_dependencies: Vec::new(),
                operational_status: "wsl.exe failed executable verification.".to_string(),
                verification_error: Some(reason),
                probe_duration_us: started.elapsed().as_micros() as u64,
            };
        }
    };

    let list_out = run_probe(&exe, &["--list", "--quiet"], DEFAULT_PROBE_TIMEOUT);
    let combined = format!("{}\n{}", list_out.stdout, list_out.stderr);
    let lower = combined.to_ascii_lowercase();

    if list_out.timed_out {
        return DiscoveredRuntime {
            id: "wsl".to_string(),
            name: "WSL2 / WSLg (Windows Subsystem for Linux)".to_string(),
            status: RuntimeAvailabilityStatus::Discovered,
            executable_path: Some(exe.to_string_lossy().into_owned()),
            version: None,
            supported_architectures: vec![host.arch],
            required_dependencies: reqs,
            missing_dependencies: vec!["WSL service response".to_string()],
            operational_status: "wsl.exe timed out during verification.".to_string(),
            verification_error: Some("probe timed out".to_string()),
            probe_duration_us: started.elapsed().as_micros() as u64,
        };
    }

    if list_out.exit_code != Some(0)
        || lower.contains("not installed")
        || lower.contains("no installed distributions")
    {
        return DiscoveredRuntime {
            id: "wsl".to_string(),
            name: "WSL2 / WSLg (Windows Subsystem for Linux)".to_string(),
            status: RuntimeAvailabilityStatus::Discovered,
            executable_path: Some(exe.to_string_lossy().into_owned()),
            version: None,
            supported_architectures: vec![host.arch],
            required_dependencies: reqs,
            missing_dependencies: vec!["Installed WSL2 subsystem / Linux distribution".to_string()],
            operational_status:
                "wsl.exe stub exists on Windows, but WSL / Linux distributions are not installed."
                    .to_string(),
            verification_error: first_non_empty_line(&combined),
            probe_duration_us: started.elapsed().as_micros() as u64,
        };
    }

    let distros: Vec<String> = list_out
        .stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();

    if distros.is_empty() {
        return DiscoveredRuntime {
            id: "wsl".to_string(),
            name: "WSL2 / WSLg (Windows Subsystem for Linux)".to_string(),
            status: RuntimeAvailabilityStatus::Discovered,
            executable_path: Some(exe.to_string_lossy().into_owned()),
            version: None,
            supported_architectures: vec![host.arch],
            required_dependencies: reqs,
            missing_dependencies: vec!["At least one installed Linux distribution".to_string()],
            operational_status: "WSL is present, but no Linux distributions are installed."
                .to_string(),
            verification_error: None,
            probe_duration_us: started.elapsed().as_micros() as u64,
        };
    }

    let ver_out = run_probe(&exe, &["--version"], DEFAULT_PROBE_TIMEOUT);
    let version = first_non_empty_line(&ver_out.stdout);

    DiscoveredRuntime {
        id: "wsl".to_string(),
        name: "WSL2 / WSLg (Windows Subsystem for Linux)".to_string(),
        status: RuntimeAvailabilityStatus::Verified,
        executable_path: Some(exe.to_string_lossy().into_owned()),
        version,
        supported_architectures: vec![host.arch],
        required_dependencies: reqs,
        missing_dependencies: Vec::new(),
        operational_status: format!(
            "Verified operational with {} distribution(s): {}",
            distros.len(),
            distros.join(", ")
        ),
        verification_error: None,
        probe_duration_us: started.elapsed().as_micros() as u64,
    }
}
