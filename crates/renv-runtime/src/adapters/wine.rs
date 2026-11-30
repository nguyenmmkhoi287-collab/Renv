//! Real Wine Compatibility Backend (Phase 3): Linux x86_64 host -> Windows x86_64 / x86 PE.
//!
//! Rules strictly honored:
//! - Never bundles Wine into Renv Core.
//! - Never downloads or installs Wine automatically.
//! - Verifies Wine executable path safety (no relative PATH, no world-writable file/dir),
//!   operational `wine --version` response, `wineserver` presence, and version/architecture.
//! - Launches real Windows executables out-of-process with isolated user-private `WINEPREFIX`,
//!   shell-free argv forwarding, working directory, stdout/stderr capture, process tracking,
//!   and sandbox path grants.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use renv_common::{
    ApplicationAnalysis, Architecture, DiscoveredRuntime, Ecosystem, ExecutableFormat,
    HostEnvironment, HostOs, RenvError, Result, RuntimeAvailabilityStatus,
};

use crate::adapters::{
    AdapterCompatibility, AdapterLaunchRequest, PreparedRuntimeCommand, RuntimeAdapter,
};
use crate::discovery::{
    DEFAULT_PROBE_TIMEOUT, find_executable_in_absolute_path, first_non_empty_line, run_probe,
    verify_runtime_binary,
};
use crate::platform;

/// Parsed Wine installation metadata from live operational probing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WineVersionInfo {
    pub raw_string: String,
    pub major: Option<u32>,
    pub minor: Option<u32>,
    pub unified_wow64_default: bool,
}

impl WineVersionInfo {
    /// Parses standard Wine version output such as `wine-9.0`, `wine-10.12 (Staging)`, or `wine-11.0`.
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        let after_prefix = trimmed
            .strip_prefix("wine-")
            .or_else(|| trimmed.strip_prefix("Wine "))
            .unwrap_or(trimmed);
        let ver_token = after_prefix.split_whitespace().next().unwrap_or("");
        let mut parts = ver_token.split('.');
        let major = parts
            .next()
            .and_then(|s| s.chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse::<u32>().ok());
        let minor = parts
            .next()
            .and_then(|s| s.chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse::<u32>().ok());
        // Unified WoW64 is standard in Wine 11.0+ and widely supported in Wine 9.0+.
        let unified_wow64_default = major.is_some_and(|m| m >= 10);
        Self {
            raw_string: trimmed.to_string(),
            major,
            minor,
            unified_wow64_default,
        }
    }
}

/// Standard Linux Wine binary search locations (all absolute, verified before execution).
const LINUX_WINE_CANDIDATES: &[&str] = &[
    "/usr/bin/wine",
    "/usr/bin/wine64",
    "/usr/local/bin/wine",
    "/usr/local/bin/wine64",
    "/opt/wine-stable/bin/wine",
    "/opt/wine-devel/bin/wine",
    "/opt/wine-staging/bin/wine",
];

/// Standard Linux `wineserver` locations (covers both WineHQ `/usr/bin/wineserver` and
/// Debian/Ubuntu archive `/usr/lib/wine/wineserver` multiarch layouts).
const LINUX_WINESERVER_CANDIDATES: &[&str] = &[
    "/usr/bin/wineserver",
    "/usr/lib/wine/wineserver",
    "/usr/lib/x86_64-linux-gnu/wine/wineserver",
    "/usr/lib/wine/wineserver64",
    "/usr/lib/wine/wineserver32",
    "/usr/local/bin/wineserver",
    "/opt/wine-stable/bin/wineserver",
    "/opt/wine-devel/bin/wineserver",
    "/opt/wine-staging/bin/wineserver",
];

/// Wine compatibility runtime adapter.
#[derive(Debug, Default)]
pub struct WineAdapter;

impl WineAdapter {
    /// Discovers candidate Wine binaries across absolute PATH entries and standard Linux roots.
    pub fn find_wine_binary(host: &HostEnvironment) -> Option<PathBuf> {
        if let Some(p) = find_executable_in_absolute_path(&["wine", "wine64"], host) {
            return Some(p);
        }
        if host.os == HostOs::Linux {
            for &cand in LINUX_WINE_CANDIDATES {
                let p = PathBuf::from(cand);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        None
    }

    /// Resolves `wineserver` alongside the discovered `wine` executable, on absolute PATH,
    /// or in standard Debian/Ubuntu/WineHQ Linux directories.
    pub fn find_wineserver(wine_exe: &Path, host: &HostEnvironment) -> Option<PathBuf> {
        if let Some(parent) = wine_exe.parent() {
            let sibling = parent.join("wineserver");
            if sibling.is_file() {
                return Some(sibling);
            }
        }
        if let Some(p) = find_executable_in_absolute_path(&["wineserver"], host) {
            return Some(p);
        }
        if host.os == HostOs::Linux {
            for &cand in LINUX_WINESERVER_CANDIDATES {
                let p = PathBuf::from(cand);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        None
    }

    /// Resolves the best verified Wine loader binary for a given Windows PE architecture
    /// (prefers sibling `wine64` on pre-Wine-10 installations when running `x86_64` PE).
    pub fn resolve_loader_for_arch(
        verified_wine: &Path,
        version: Option<&str>,
        guest_arch: Architecture,
    ) -> PathBuf {
        let info = version.map(WineVersionInfo::parse);
        let unified = info.as_ref().is_some_and(|v| v.unified_wow64_default);
        if guest_arch == Architecture::X86_64 && !unified {
            if let Some(parent) = verified_wine.parent() {
                let wine64 = parent.join("wine64");
                if wine64.is_file() && verify_runtime_binary(&wine64).is_ok() {
                    return wine64;
                }
            }
        }
        verified_wine.to_path_buf()
    }
}

impl RuntimeAdapter for WineAdapter {
    fn id(&self) -> &'static str {
        "wine"
    }

    fn name(&self) -> &'static str {
        "Wine (Win32/NT Compatibility Layer)"
    }

    fn is_execution_implemented(&self) -> bool {
        true
    }

    fn supports_host_os(&self, os: &HostOs) -> bool {
        matches!(os, HostOs::Linux | HostOs::MacOs | HostOs::FreeBsd)
    }

    fn supported_ecosystems(&self) -> &'static [Ecosystem] {
        &[Ecosystem::Windows]
    }

    fn discover(&self, host: &HostEnvironment) -> DiscoveredRuntime {
        let started = Instant::now();
        let reqs = vec![
            "Linux/macOS non-Windows host".to_string(),
            "wineserver".to_string(),
            "Vulkan/OpenGL host driver (for GUI/Direct3D apps)".to_string(),
        ];

        if host.os == HostOs::Windows {
            return DiscoveredRuntime {
                id: self.id().to_string(),
                name: self.name().to_string(),
                status: RuntimeAvailabilityStatus::Unavailable,
                executable_path: None,
                version: None,
                supported_architectures: vec![Architecture::X86_64, Architecture::X86],
                required_dependencies: reqs,
                missing_dependencies: Vec::new(),
                operational_status:
                    "Host is Windows; native execution runs compatible Windows binaries directly."
                        .to_string(),
                verification_error: None,
                probe_duration_us: started.elapsed().as_micros() as u64,
            };
        }

        let Some(raw_path) = Self::find_wine_binary(host) else {
            return DiscoveredRuntime {
                id: self.id().to_string(),
                name: self.name().to_string(),
                status: RuntimeAvailabilityStatus::Unavailable,
                executable_path: None,
                version: None,
                supported_architectures: vec![Architecture::X86_64, Architecture::X86],
                required_dependencies: reqs,
                missing_dependencies: vec!["wine".to_string()],
                operational_status:
                    "Wine executable not found in verified PATH or standard Linux locations. Install Wine manually if needed (Renv never auto-installs third-party runtimes)."
                        .to_string(),
                verification_error: None,
                probe_duration_us: started.elapsed().as_micros() as u64,
            };
        };

        let exe = match verify_runtime_binary(&raw_path) {
            Ok(p) => p,
            Err(reason) => {
                return DiscoveredRuntime {
                    id: self.id().to_string(),
                    name: self.name().to_string(),
                    status: RuntimeAvailabilityStatus::Discovered,
                    executable_path: Some(raw_path.to_string_lossy().into_owned()),
                    version: None,
                    supported_architectures: vec![Architecture::X86_64, Architecture::X86],
                    required_dependencies: reqs,
                    missing_dependencies: Vec::new(),
                    operational_status: "Wine binary failed security verification.".to_string(),
                    verification_error: Some(reason),
                    probe_duration_us: started.elapsed().as_micros() as u64,
                };
            }
        };

        let mut missing = Vec::new();
        let wineserver = Self::find_wineserver(&exe, host);
        if let Some(ref ws) = wineserver {
            if let Err(err) = verify_runtime_binary(ws) {
                missing.push(format!("verified wineserver ({})", err));
            }
        } else {
            missing.push("wineserver".to_string());
        }

        let outcome = run_probe(&exe, &["--version"], DEFAULT_PROBE_TIMEOUT);
        let combined = format!("{}\n{}", outcome.stdout, outcome.stderr);
        let version_line = first_non_empty_line(&combined);

        if let Some(err) = outcome.spawn_error {
            return DiscoveredRuntime {
                id: self.id().to_string(),
                name: self.name().to_string(),
                status: RuntimeAvailabilityStatus::Discovered,
                executable_path: Some(exe.to_string_lossy().into_owned()),
                version: None,
                supported_architectures: vec![Architecture::X86_64, Architecture::X86],
                required_dependencies: reqs,
                missing_dependencies: missing,
                operational_status: "Wine binary exists but failed to launch --version probe."
                    .to_string(),
                verification_error: Some(err),
                probe_duration_us: started.elapsed().as_micros() as u64,
            };
        }

        if outcome.timed_out || outcome.exit_code != Some(0) {
            return DiscoveredRuntime {
                id: self.id().to_string(),
                name: self.name().to_string(),
                status: RuntimeAvailabilityStatus::Discovered,
                executable_path: Some(exe.to_string_lossy().into_owned()),
                version: version_line,
                supported_architectures: vec![Architecture::X86_64, Architecture::X86],
                required_dependencies: reqs,
                missing_dependencies: missing,
                operational_status: if outcome.timed_out {
                    "Wine --version probe timed out.".to_string()
                } else {
                    format!(
                        "Wine --version returned non-zero exit code ({:?}).",
                        outcome.exit_code
                    )
                },
                verification_error: first_non_empty_line(&outcome.stderr),
                probe_duration_us: started.elapsed().as_micros() as u64,
            };
        }

        let ver_str = version_line.unwrap_or_else(|| "wine (version unparsed)".to_string());
        let parsed = WineVersionInfo::parse(&ver_str);
        let mut archs = Vec::new();
        if host.arch == Architecture::X86_64 {
            archs.push(Architecture::X86_64);
            archs.push(Architecture::X86);
        } else {
            archs.push(host.arch);
        }

        let (status, op_status) = if missing.is_empty() {
            (
                RuntimeAvailabilityStatus::Verified,
                format!(
                    "Verified operational ({}{}, wineserver verified).",
                    parsed.raw_string,
                    if parsed.unified_wow64_default {
                        ", unified WoW64"
                    } else {
                        ""
                    }
                ),
            )
        } else {
            (
                RuntimeAvailabilityStatus::Discovered,
                format!(
                    "Wine responded ({}) but missing prerequisites: {}",
                    parsed.raw_string,
                    missing.join(", ")
                ),
            )
        };

        DiscoveredRuntime {
            id: self.id().to_string(),
            name: self.name().to_string(),
            status,
            executable_path: Some(exe.to_string_lossy().into_owned()),
            version: Some(parsed.raw_string),
            supported_architectures: archs,
            required_dependencies: reqs,
            missing_dependencies: missing,
            operational_status: op_status,
            verification_error: None,
            probe_duration_us: started.elapsed().as_micros() as u64,
        }
    }

    fn evaluate(
        &self,
        analysis: &ApplicationAnalysis,
        host: &HostEnvironment,
        runtime: &DiscoveredRuntime,
    ) -> AdapterCompatibility {
        if analysis.ecosystem != Ecosystem::Windows
            || analysis.format != ExecutableFormat::PeExe
            || analysis.kernel_or_driver_binary
        {
            return AdapterCompatibility::Incompatible {
                reason: "Wine adapter targets user-mode Windows PE (.exe) executables.".to_string(),
            };
        }

        if host.os != HostOs::Linux {
            return AdapterCompatibility::Incompatible {
                reason: format!(
                    "R2 Wine backend targets Linux x86_64 hosts (current host: {}).",
                    host.os
                ),
            };
        }

        if host.arch != Architecture::X86_64 {
            return AdapterCompatibility::Incompatible {
                reason: format!(
                    "R2 Wine backend requires an x86_64 Linux host (current arch: {}; cross-ISA Wine+FEX/Box64 is planned for R3).",
                    host.arch
                ),
            };
        }

        let guest_arch = analysis
            .architectures
            .first()
            .copied()
            .unwrap_or(Architecture::Unknown);
        if !matches!(guest_arch, Architecture::X86_64 | Architecture::X86) {
            return AdapterCompatibility::Incompatible {
                reason: format!(
                    "Wine on Linux x86_64 cannot execute Windows {} PE binaries without CPU translation.",
                    guest_arch
                ),
            };
        }

        match runtime.status {
            RuntimeAvailabilityStatus::Verified => {
                let mut limitations = vec![
                    "Wine translates user-space Win32/NT APIs; kernel drivers, kernel anti-cheat, and undocumented NT internals are unsupported.".to_string(),
                ];
                if guest_arch == Architecture::X86 {
                    limitations.push(
                        "32-bit Windows PE execution relies on Wine WoW64 (Wine 10/11+) or host 32-bit multilib libraries."
                            .to_string(),
                    );
                }
                AdapterCompatibility::Ready {
                    with_limitations: limitations,
                }
            }
            RuntimeAvailabilityStatus::Discovered => AdapterCompatibility::RuntimeUnavailable {
                reason: format!(
                    "Wine was discovered at '{}' but failed operational verification: {}",
                    runtime.executable_path.as_deref().unwrap_or("<unknown>"),
                    runtime
                        .verification_error
                        .as_deref()
                        .unwrap_or(&runtime.operational_status)
                ),
            },
            RuntimeAvailabilityStatus::Unavailable => AdapterCompatibility::RuntimeUnavailable {
                reason: "Wine is not installed on this Linux host (Renv never auto-installs runtimes)."
                    .to_string(),
            },
        }
    }

    fn prepare_launch(
        &self,
        analysis: &ApplicationAnalysis,
        host: &HostEnvironment,
        runtime: &DiscoveredRuntime,
        request: &AdapterLaunchRequest,
    ) -> Result<PreparedRuntimeCommand> {
        match self.evaluate(analysis, host, runtime) {
            AdapterCompatibility::Ready { .. } => {}
            AdapterCompatibility::RuntimeUnavailable { reason }
            | AdapterCompatibility::AdapterNotImplemented { reason }
            | AdapterCompatibility::Incompatible { reason } => {
                return Err(RenvError::UnsupportedExecution {
                    reason,
                    required_module: Some("renv.windows".to_string()),
                });
            }
        }

        let wine_path_str = runtime.executable_path.as_deref().ok_or_else(|| {
            RenvError::UnsupportedExecution {
                reason: "verified Wine runtime record is missing executable_path".to_string(),
                required_module: Some("renv.windows".to_string()),
            }
        })?;

        let guest_arch = analysis
            .architectures
            .first()
            .copied()
            .unwrap_or(Architecture::X86_64);
        let chosen_loader = Self::resolve_loader_for_arch(
            Path::new(wine_path_str),
            runtime.version.as_deref(),
            guest_arch,
        );

        // Re-verify runtime binary immediately before launch (VULN-05 TOCTOU defense).
        let verified_wine = verify_runtime_binary(&chosen_loader).map_err(|reason| {
            RenvError::SecurityPolicyDenied {
                reason: format!("Wine runtime executable verification failed: {}", reason),
            }
        })?;

        // Prepare isolated user-private WINEPREFIX under Renv state root unless caller set WINEPREFIX.
        // R2.2 Phase 2: Always assign distinct private prefixes (`wine-x86_64` vs `wine-x86`) so
        // 32-bit and 64-bit Windows applications NEVER accidentally share prefix state!
        let parsed_ver = runtime.version.as_deref().map(WineVersionInfo::parse);
        let unified_wow64 = parsed_ver.as_ref().is_some_and(|v| v.unified_wow64_default);
        let (prefix_subdir, default_winearch) = match guest_arch {
            Architecture::X86 => (
                "wine-x86",
                if unified_wow64 { "win64" } else { "win32" },
            ),
            _ => ("wine-x86_64", "win64"),
        };

        let explicit_prefix = request
            .env_vars
            .iter()
            .find(|(k, _)| k == "WINEPREFIX")
            .map(|(_, v)| PathBuf::from(v));

        let wineprefix = match explicit_prefix {
            Some(p) => {
                platform::ensure_private_dir(&p)?;
                p
            }
            None => {
                let prefix_dir = request.state_root.join("prefixes").join(prefix_subdir);
                platform::ensure_private_dir(&prefix_dir)?;
                prefix_dir
            }
        };

        let mut env_vars = Vec::new();
        env_vars.push((
            "WINEPREFIX".to_string(),
            wineprefix.to_string_lossy().into_owned(),
        ));
        if !request.env_vars.iter().any(|(k, _)| k == "WINEARCH") {
            env_vars.push(("WINEARCH".to_string(), default_winearch.to_string()));
        }
        if !request.env_vars.iter().any(|(k, _)| k == "WINEDEBUG") {
            env_vars.push(("WINEDEBUG".to_string(), "-all".to_string()));
        }
        // Pass through explicit display/audio/XDG vars if present so GUI/headless Wine runs cleanly.
        for passthrough in ["DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "HOME"] {
            if let Ok(val) = env::var(passthrough) {
                if !request.env_vars.iter().any(|(k, _)| k == passthrough) {
                    env_vars.push((passthrough.to_string(), val));
                }
            }
        }
        // Append user env vars (overriding defaults when explicitly set).
        for (k, v) in &request.env_vars {
            if k != "WINEPREFIX" {
                env_vars.push((k.clone(), v.clone()));
            }
        }

        // Shell-free argv: `wine <canonical_pe_path> <user_args...>`
        let mut runtime_args = Vec::with_capacity(1 + request.args.len());
        runtime_args.push(request.target_canonical_path.to_string_lossy().into_owned());
        runtime_args.extend(request.args.iter().cloned());

        let mut ro_paths = Vec::new();
        if let Some(target_dir) = request.target_canonical_path.parent() {
            ro_paths.push(target_dir.to_path_buf());
        }
        if let Some(wine_bin_dir) = verified_wine.parent() {
            ro_paths.push(wine_bin_dir.to_path_buf());
            if let Some(wine_root) = wine_bin_dir.parent() {
                for sub in ["lib", "lib64", "lib32", "share"] {
                    let p = wine_root.join(sub);
                    if p.is_dir() {
                        ro_paths.push(p);
                    }
                }
            }
        }
        for extra_wine_dir in [
            "/usr/lib/wine",
            "/usr/lib/x86_64-linux-gnu/wine",
            "/usr/lib/i386-linux-gnu/wine",
            "/usr/lib32",
            "/lib32",
            "/etc/fonts",
            "/etc/passwd",
            "/etc/group",
            "/etc/nsswitch.conf",
            "/etc/localtime",
        ] {
            let p = PathBuf::from(extra_wine_dir);
            if p.exists() && !ro_paths.contains(&p) {
                ro_paths.push(p);
            }
        }

        let mut rw_paths = vec![wineprefix.clone()];
        if let Some(ref wd) = request.working_dir {
            if wd.is_dir() {
                rw_paths.push(wd.clone());
            }
        }

        // Ensure canonical prefix exists on disk before sandbox mounts it.
        if !wineprefix.exists() {
            let _ = fs::create_dir_all(&wineprefix);
        }

        Ok(PreparedRuntimeCommand {
            adapter_id: "wine".to_string(),
            runtime_executable: verified_wine,
            runtime_args,
            env_vars,
            working_dir: request.working_dir.clone(),
            sandbox_read_only_paths: ro_paths,
            sandbox_read_write_paths: rw_paths,
            notes: vec![format!(
                "Prepared out-of-process Wine execution (WINEARCH={}, isolated WINEPREFIX={})",
                default_winearch,
                wineprefix.display()
            )],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wine_version_strings_and_wow64_threshold() {
        let v9 = WineVersionInfo::parse("wine-9.0");
        assert_eq!(v9.major, Some(9));
        assert_eq!(v9.minor, Some(0));
        assert!(!v9.unified_wow64_default);

        let v11 = WineVersionInfo::parse("wine-11.0 (Staging)");
        assert_eq!(v11.major, Some(11));
        assert_eq!(v11.minor, Some(0));
        assert!(v11.unified_wow64_default);
    }
}
