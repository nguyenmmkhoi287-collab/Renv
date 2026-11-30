//! Platform-isolated sandbox architecture for Renv R2.1.
//!
//! Design rule: **Never claim an application is fully sandboxed if only a subset of protections
//! is active.** Every spawn returns an explicit `SandboxStatusReport` listing active protections,
//! missing protections, and platform limitations.
//!
//! Safety boundary: All OS kernel FFI (`CreateJobObjectW`, `CreateRestrictedToken`,
//! `CreateAppContainerProfile`, `DeleteAppContainerProfile`, `CreateFileW` read-only TOCTOU lock,
//! `GetProcessTimes`, `QueryFullProcessImageNameW`, `GetSystemDirectoryW`, Linux `landlock_*`,
//! `prctl`, `seccomp`, `setrlimit`) is strictly isolated in this crate while the rest of the
//! workspace enforces `#![forbid(unsafe_code)]`.

pub mod policy;

#[cfg(windows)]
mod windows;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

use std::fs::File;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};

use renv_common::{RenvError, Result, SandboxEnforcementLevel, SandboxMode, SandboxStatusReport};

pub use policy::{
    FilesystemPolicy, HostSandboxCapabilities, NetworkPolicy, ResourceLimits, SandboxPolicy,
    SandboxedSpawnSpec,
};

#[cfg(windows)]
pub use windows::{
    LockedExecutable, Win32ProcessInfo, delete_appcontainer_profile, get_windows_system_directory,
    lock_executable_for_verify, query_windows_process_info,
};

/// Dangerous dynamic-linker, profiler, runtime-hook, and shell-hook environment variables
/// stripped from inherited environments and blocked in explicit `--env` injection when
/// `strip_dangerous_env` is enabled (fixes VULN-04 and R2.1-05).
pub const DANGEROUS_ENV_VARS: &[&str] = &[
    // Unix dynamic linker hooks
    "LD_PRELOAD",
    "LD_AUDIT",
    "LD_DYNAMIC_WEAK",
    "LD_ORIGIN_PATH",
    "LD_PROFILE",
    "LD_DEBUG_OUTPUT",
    "LD_USE_LOAD_BIAS",
    // macOS dyld hooks
    "DYLD_INSERT_LIBRARIES",
    "DYLD_FORCE_FLAT_NAMESPACE",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    // Shell & libc injection hooks
    "BASH_ENV",
    "ENV",
    "CDPATH",
    "IFS",
    "PROMPT_COMMAND",
    "GCONV_PATH",
    "HOSTALIASES",
    // Windows / CLR / JVM / Scripting runtime injection hooks (R2.1-05)
    "COR_ENABLE_PROFILING",
    "COR_PROFILER",
    "COR_PROFILER_PATH",
    "CORECLR_ENABLE_PROFILING",
    "CORECLR_PROFILER",
    "CORECLR_PROFILER_PATH",
    "DOTNET_STARTUP_HOOKS",
    "APPINIT_DLLS",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "NODE_OPTIONS",
    "PYTHONINSPECT",
    "PERL5OPT",
    "RUBYOPT",
];

/// Returns true if `name` matches any dangerous loader/injection variable (case-insensitive).
pub fn is_dangerous_env_var(name: &str) -> bool {
    DANGEROUS_ENV_VARS
        .iter()
        .any(|d| d.eq_ignore_ascii_case(name))
}

/// Validates user-supplied environment variable pairs (rejecting empty keys, `=`, and NULs).
pub fn validate_env_vars(vars: &[(String, String)]) -> Result<()> {
    for (k, v) in vars {
        if k.is_empty() {
            return Err(RenvError::InvalidArgument(
                "environment variable key cannot be empty".to_string(),
            ));
        }
        if k.contains('=') || k.contains('\0') {
            return Err(RenvError::InvalidArgument(format!(
                "invalid environment variable key '{}': cannot contain '=' or NUL",
                k
            )));
        }
        if v.contains('\0') {
            return Err(RenvError::InvalidArgument(format!(
                "invalid environment variable value for '{}': cannot contain NUL",
                k
            )));
        }
    }
    Ok(())
}

/// Computes the sanitized environment block for a child process.
///
/// R2.1-05 hardening: when `strip_dangerous_env` is enabled, strips `DANGEROUS_ENV_VARS` from
/// inherited environment AND rejects explicit attempts to inject them via `spec.env_vars`.
pub fn build_sanitized_env(spec: &SandboxedSpawnSpec) -> Result<Vec<(String, String)>> {
    validate_env_vars(&spec.env_vars)?;

    if spec.strip_dangerous_env {
        for (k, _) in &spec.env_vars {
            if is_dangerous_env_var(k) {
                return Err(RenvError::SecurityPolicyDenied {
                    reason: format!(
                        "[SEC-011] refusing dangerous loader/hook environment variable '{}' while strip_dangerous_env is enabled (pass --no-strip-env to explicitly override)",
                        k
                    ),
                });
            }
        }
    }

    let mut env_map: Vec<(String, String)> = if spec.clear_env {
        Vec::new()
    } else {
        std::env::vars()
            .filter(|(k, _)| !spec.strip_dangerous_env || !is_dangerous_env_var(k))
            .collect()
    };

    for (k, v) in &spec.env_vars {
        if let Some(existing) = env_map.iter_mut().find(|(ek, _)| {
            if cfg!(windows) {
                ek.eq_ignore_ascii_case(k)
            } else {
                ek == k
            }
        }) {
            existing.1 = v.clone();
        } else {
            env_map.push((k.clone(), v.clone()));
        }
    }
    Ok(env_map)
}

/// Probes live OS sandbox capabilities supported on the current host.
pub fn probe_host_sandbox() -> HostSandboxCapabilities {
    #[cfg(windows)]
    {
        windows::probe_capabilities()
    }
    #[cfg(target_os = "linux")]
    {
        linux::probe_capabilities()
    }
    #[cfg(target_os = "macos")]
    {
        macos::probe_capabilities()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        HostSandboxCapabilities {
            os: std::env::consts::OS.to_string(),
            supports_full_isolation: false,
            available_mechanisms: Vec::new(),
            limitations: vec![
                "No platform sandbox adapter is implemented for this OS.".to_string(),
            ],
            landlock_abi_version: None,
            bubblewrap_path: None,
            seccomp_available: false,
            windows_job_objects: false,
            windows_restricted_tokens: false,
            windows_appcontainer_api: false,
            macos_seatbelt_available: false,
        }
    }
}

/// Unified pipe reader returned by `SandboxedChild::take_stdout` / `take_stderr`.
#[derive(Debug)]
pub enum ChildPipeReader {
    StdStdout(std::process::ChildStdout),
    StdStderr(std::process::ChildStderr),
    File(File),
}

impl Read for ChildPipeReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::StdStdout(s) => s.read(buf),
            Self::StdStderr(s) => s.read(buf),
            Self::File(f) => f.read(buf),
        }
    }
}

/// Platform-neutral handle to a launched (sandboxed or unsandboxed) child process.
#[derive(Debug)]
pub struct SandboxedChild {
    inner: SandboxedChildInner,
    report: SandboxStatusReport,
    process_identity: Option<String>,
}

#[derive(Debug)]
enum SandboxedChildInner {
    Std(Child),
    #[cfg(windows)]
    Win32(windows::Win32SandboxedProcess),
}

impl SandboxedChild {
    pub fn pid(&self) -> u32 {
        match &self.inner {
            SandboxedChildInner::Std(c) => c.id(),
            #[cfg(windows)]
            SandboxedChildInner::Win32(w) => w.pid(),
        }
    }

    pub fn sandbox_report(&self) -> &SandboxStatusReport {
        &self.report
    }

    /// Strong OS process identity captured directly at spawn (e.g., Windows creation FILETIME +
    /// full image path) to defeat PID-reuse races (R2.1-02).
    pub fn process_identity(&self) -> Option<&str> {
        self.process_identity.as_deref()
    }

    /// Returns the ephemeral AppContainer profile name on Windows when AppContainer is active.
    pub fn appcontainer_profile_name(&self) -> Option<&str> {
        #[cfg(windows)]
        if let SandboxedChildInner::Win32(w) = &self.inner {
            return w.appcontainer_profile_name();
        }
        None
    }

    pub fn take_stdout(&mut self) -> Option<ChildPipeReader> {
        match &mut self.inner {
            SandboxedChildInner::Std(c) => c.stdout.take().map(ChildPipeReader::StdStdout),
            #[cfg(windows)]
            SandboxedChildInner::Win32(w) => w.take_stdout().map(ChildPipeReader::File),
        }
    }

    pub fn take_stderr(&mut self) -> Option<ChildPipeReader> {
        match &mut self.inner {
            SandboxedChildInner::Std(c) => c.stderr.take().map(ChildPipeReader::StdStderr),
            #[cfg(windows)]
            SandboxedChildInner::Win32(w) => w.take_stderr().map(ChildPipeReader::File),
        }
    }

    /// Non-blocking exit poll.
    pub fn try_wait(&mut self) -> std::io::Result<Option<Option<i32>>> {
        match &mut self.inner {
            SandboxedChildInner::Std(c) => Ok(c.try_wait()?.map(|s| s.code())),
            #[cfg(windows)]
            SandboxedChildInner::Win32(w) => w.try_wait(),
        }
    }

    /// Blocks until the child process exits and returns its exit code.
    pub fn wait(&mut self) -> std::io::Result<Option<i32>> {
        match &mut self.inner {
            SandboxedChildInner::Std(c) => Ok(c.wait()?.code()),
            #[cfg(windows)]
            SandboxedChildInner::Win32(w) => w.wait(),
        }
    }

    /// Terminates the child (and its entire process tree when Job Objects / namespaces are active).
    pub fn kill_tree(&mut self) -> std::io::Result<()> {
        match &mut self.inner {
            SandboxedChildInner::Std(c) => c.kill(),
            #[cfg(windows)]
            SandboxedChildInner::Win32(w) => w.kill_tree(),
        }
    }

    /// Releases parent-bound kill-on-close when detaching while preserving resource limits (R2.1-03).
    pub fn release_for_detach(&mut self) {
        #[cfg(windows)]
        if let SandboxedChildInner::Win32(w) = &mut self.inner {
            w.detach_job_handle();
        }
    }
}

/// Spawns `spec` according to its `SandboxPolicy`, enforcing strict refusal when required
/// protections cannot be activated and eliminating pre-spawn TOCTOU swaps (R2.1-01).
pub fn spawn_sandboxed(spec: &SandboxedSpawnSpec) -> Result<SandboxedChild> {
    validate_env_vars(&spec.env_vars)?;

    if spec.policy.mode == SandboxMode::Off {
        return spawn_unsandboxed(
            spec,
            SandboxStatusReport::none(
                SandboxMode::Off,
                "Sandboxing explicitly disabled via SandboxMode::Off.",
            ),
        );
    }

    #[cfg(windows)]
    {
        windows::spawn_windows_sandboxed(spec)
    }
    #[cfg(target_os = "linux")]
    {
        linux::spawn_linux_sandboxed(spec)
    }
    #[cfg(target_os = "macos")]
    {
        macos::spawn_macos_sandboxed(spec)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        if spec.policy.mode == SandboxMode::Strict {
            return Err(RenvError::SandboxUnsupported {
                reason: format!("no sandbox adapter available for OS '{}'", std::env::consts::OS),
                missing_protections: vec![
                    "filesystem-isolation".to_string(),
                    "network-isolation".to_string(),
                    "privilege-restriction".to_string(),
                ],
            });
        }
        spawn_unsandboxed(
            spec,
            SandboxStatusReport::none(
                spec.policy.mode,
                "No OS sandbox adapter is implemented for this host OS.",
            ),
        )
    }
}

pub(crate) fn spawn_unsandboxed(
    spec: &SandboxedSpawnSpec,
    report: SandboxStatusReport,
) -> Result<SandboxedChild> {
    let env_entries = build_sanitized_env(spec)?;

    // R2.1-01: Hold a read-only no-write/no-delete lock handle across spawn on Windows
    // (or verify on open no-follow fd on Unix) when `expected_sha256` is supplied.
    #[cfg(windows)]
    let _win_lock = if let Some(ref expected) = spec.expected_sha256 {
        Some(windows::lock_and_verify_executable(&spec.program, expected)?)
    } else {
        None
    };

    #[cfg(unix)]
    let _unix_guard = if let Some(ref expected) = spec.expected_sha256 {
        Some(verify_unix_file_nofollow(&spec.program, expected)?)
    } else {
        None
    };

    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args);
    if let Some(ref wd) = spec.working_dir {
        cmd.current_dir(wd);
    }
    cmd.env_clear();
    for (k, v) in env_entries {
        cmd.env(k, v);
    }
    configure_stdio(&mut cmd, spec);
    let child = cmd.spawn().map_err(|e| RenvError::ExecutionFailed {
        detail: format!("failed to spawn '{}': {}", spec.program.display(), e),
    })?;

    #[cfg(windows)]
    let process_identity = windows::query_windows_process_info(child.id()).map(|i| i.identity);
    #[cfg(not(windows))]
    let process_identity = None;

    Ok(SandboxedChild {
        inner: SandboxedChildInner::Std(child),
        report,
        process_identity,
    })
}

/// Opens a regular file on Unix with `O_NOFOLLOW` and verifies SHA-256 on the open descriptor,
/// keeping the `File` open across spawn so its inode cannot be recycled.
#[cfg(unix)]
pub(crate) fn verify_unix_file_nofollow(
    path: &std::path::Path,
    expected_sha256: &str,
) -> Result<File> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;

    #[cfg(target_os = "linux")]
    const O_NOFOLLOW: i32 = 0o400000;
    #[cfg(target_os = "macos")]
    const O_NOFOLLOW: i32 = 0x0100;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    const O_NOFOLLOW: i32 = 0;

    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .map_err(|e| RenvError::SecurityPolicyDenied {
            reason: format!(
                "[SEC-008] cannot open '{}' with O_NOFOLLOW for pre-spawn integrity verification: {}",
                path.display(),
                e
            ),
        })?;

    let meta = file.metadata().map_err(|e| RenvError::io(path, e))?;
    if !meta.is_file() {
        return Err(RenvError::SecurityPolicyDenied {
            reason: format!(
                "[SEC-008] target '{}' is not a regular file at pre-spawn verification",
                path.display()
            ),
        });
    }

    let actual = renv_common::sha256::sha256_reader(&mut file)
        .map_err(|e| RenvError::io(path, e))?;
    if !actual.eq_ignore_ascii_case(expected_sha256) {
        return Err(RenvError::SecurityPolicyDenied {
            reason: format!(
                "[SEC-008] TOCTOU integrity mismatch for '{}': expected SHA-256 {} but observed {} on open descriptor",
                path.display(),
                &expected_sha256[..16.min(expected_sha256.len())],
                &actual[..16.min(actual.len())]
            ),
        });
    }

    Ok(file)
}

pub(crate) fn configure_stdio(cmd: &mut Command, spec: &SandboxedSpawnSpec) {
    if spec.capture_output {
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
    } else if spec.detach {
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::null());
        cmd.stderr(Stdio::null());
    } else {
        cmd.stdin(Stdio::inherit());
        cmd.stdout(Stdio::inherit());
        cmd.stderr(Stdio::inherit());
    }
}

pub(crate) fn compute_enforcement_level(
    active: &[String],
    missing: &[String],
) -> SandboxEnforcementLevel {
    if active.is_empty() {
        SandboxEnforcementLevel::None
    } else if missing.is_empty() {
        SandboxEnforcementLevel::Full
    } else {
        SandboxEnforcementLevel::Partial
    }
}

#[allow(dead_code)]
fn _keep_imports(_: ExitStatus, _: PathBuf) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_dangerous_env_injection_when_stripping_enabled() {
        for var in [
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "DOTNET_STARTUP_HOOKS",
            "COR_ENABLE_PROFILING",
            "JAVA_TOOL_OPTIONS",
            "NODE_OPTIONS",
        ] {
            let spec = SandboxedSpawnSpec {
                program: PathBuf::from("app"),
                args: Vec::new(),
                working_dir: None,
                env_vars: vec![(var.to_string(), "/evil".to_string())],
                clear_env: true,
                strip_dangerous_env: true,
                capture_output: false,
                detach: false,
                expected_sha256: None,
                policy: SandboxPolicy::off(),
            };
            assert!(
                matches!(build_sanitized_env(&spec), Err(RenvError::SecurityPolicyDenied { .. })),
                "expected '{}' to be blocked when strip_dangerous_env=true",
                var
            );
        }
    }
}
