//! Hardened macOS sandbox adapter wrapping Seatbelt (`/usr/bin/sandbox-exec`, R2.1-08 / R2.2).
//!
//! Honest status reporting: Apple marks `/usr/bin/sandbox-exec` as deprecated for third-party
//! apps and Seatbelt does not enforce kernel memory or process-tree kill-on-close ceilings.
//! Renv enforces SBPL path canonicalization, newline/NUL injection prevention, `--` option
//! separation, `(deny process-fork)` when `max_processes == Some(1)`, POSIX `RLIMIT_CPU`,
//! and `O_NOFOLLOW` + pre/post-spawn inode checks, while strictly refusing `Strict` mode
//! whenever unsupported limits are requested.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

use renv_common::{RenvError, Result, SandboxMode, SandboxStatusReport};

use crate::policy::{FilesystemPolicy, HostSandboxCapabilities, NetworkPolicy, SandboxedSpawnSpec};
use crate::{
    SandboxedChild, SandboxedChildInner, build_sanitized_env, compute_enforcement_level,
    configure_stdio, verify_unix_file_nofollow,
};

const SANDBOX_EXEC_PATH: &str = "/usr/bin/sandbox-exec";
const RLIMIT_CPU: i32 = 0;

#[repr(C)]
struct RLimit {
    rlim_cur: u64,
    rlim_max: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
}

impl FileIdentity {
    fn from_meta(m: &fs::Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            size: m.len(),
            mtime: m.mtime(),
            mtime_nsec: m.mtime_nsec(),
        }
    }
}

fn verify_path_identity_matches(path: &Path, expected: FileIdentity) -> Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|e| RenvError::SecurityPolicyDenied {
        reason: format!(
            "[SEC-008] TOCTOU check failed for '{}': {}",
            path.display(),
            e
        ),
    })?;
    if meta.file_type().is_symlink() {
        return Err(RenvError::SecurityPolicyDenied {
            reason: format!(
                "[SEC-008] TOCTOU symlink substitution detected at '{}'",
                path.display()
            ),
        });
    }
    let current = FileIdentity::from_meta(&meta);
    if current != expected {
        return Err(RenvError::SecurityPolicyDenied {
            reason: format!(
                "[SEC-008] TOCTOU concurrent file replacement detected at '{}' (expected ino={}, size={}, got ino={}, size={})",
                path.display(),
                expected.ino,
                expected.size,
                current.ino,
                current.size
            ),
        });
    }
    Ok(())
}

unsafe extern "C" {
    fn setrlimit(resource: i32, rlim: *const RLimit) -> i32;
}

pub fn probe_capabilities() -> HostSandboxCapabilities {
    let available = Path::new(SANDBOX_EXEC_PATH).is_file();
    let mut mechanisms = Vec::new();
    let mut limitations = vec![
        "Apple marks `sandbox-exec` (Seatbelt) as deprecated; App Sandbox requires Xcode code-signed entitlements and cannot wrap arbitrary unbundled CLI binaries, and EndpointSecurity is an EDR authorization framework rather than a per-process sandbox."
            .to_string(),
        "Seatbelt profiles do not provide kernel memory or PID-tree kill-on-close limits equivalent to Linux cgroups/bwrap or Windows Job Objects."
            .to_string(),
    ];
    if available {
        mechanisms.push("macos-seatbelt (`/usr/bin/sandbox-exec`, deprecated by Apple)".to_string());
    } else {
        limitations.push("/usr/bin/sandbox-exec not found on this macOS host.".to_string());
    }
    mechanisms.push("macos-rlimit-cpu (POSIX setrlimit RLIMIT_CPU)".to_string());

    HostSandboxCapabilities {
        os: "macos".to_string(),
        supports_full_isolation: false,
        available_mechanisms: mechanisms,
        limitations,
        landlock_abi_version: None,
        bubblewrap_path: None,
        seccomp_available: false,
        windows_job_objects: false,
        windows_restricted_tokens: false,
        windows_appcontainer_api: false,
        macos_seatbelt_available: available,
    }
}

pub fn spawn_macos_sandboxed(spec: &SandboxedSpawnSpec) -> Result<SandboxedChild> {
    let seatbelt = Path::new(SANDBOX_EXEC_PATH);
    spawn_macos_sandboxed_with_exec(spec, seatbelt.is_file().then_some(seatbelt))
}

fn spawn_macos_sandboxed_with_exec(
    spec: &SandboxedSpawnSpec,
    seatbelt_exec: Option<&Path>,
) -> Result<SandboxedChild> {
    let policy = &spec.policy;
    let env_entries = build_sanitized_env(spec)?;

    // R2.1-01 / R2.2 Phase 4: O_NOFOLLOW pre-spawn SHA-256 verification on open file descriptor,
    // plus inode/size/mtime capture for pre- and post-spawn TOCTOU replacement checks.
    let verified_fd = if let Some(ref expected) = spec.expected_sha256 {
        Some(verify_unix_file_nofollow(&spec.program, expected)?)
    } else {
        None
    };
    let verified_identity = verified_fd
        .as_ref()
        .and_then(|f| f.metadata().ok())
        .map(|m| FileIdentity::from_meta(&m));

    let mut active = Vec::new();
    let mut missing = Vec::new();
    let limitations = vec![
        "macOS `sandbox-exec` (Seatbelt) is deprecated by Apple and does not enforce kernel memory or process-tree kill-on-close limits."
            .to_string(),
    ];

    if policy.resources.max_memory_bytes.is_some() {
        missing.push("kernel-memory-limit (unsupported reliably via sandbox-exec)".to_string());
    }
    if let Some(max_procs) = policy.resources.max_processes {
        if max_procs == 1 {
            active.push("macos-seatbelt-deny-process-fork".to_string());
        } else {
            missing.push(
                "kernel-process-count-limit (only max_processes=1 is enforced via deny process-fork)"
                    .to_string(),
            );
        }
    }
    if let Some(cpu) = policy.resources.max_cpu_time_secs {
        active.push(format!("macos-rlimit-cpu({}s)", cpu));
    }
    if policy.kill_on_close && !spec.detach {
        missing.push("process-tree-kill-on-close".to_string());
    }

    let Some(exec_path) = seatbelt_exec else {
        missing.push("filesystem-isolation".to_string());
        missing.push("network-isolation".to_string());
        if policy.mode == SandboxMode::Strict {
            return Err(RenvError::SandboxUnsupported {
                reason: "/usr/bin/sandbox-exec is unavailable on this macOS host".to_string(),
                missing_protections: missing,
            });
        }
        return crate::spawn_unsandboxed(
            spec,
            SandboxStatusReport::none(
                policy.mode,
                "/usr/bin/sandbox-exec not found; executing unsandboxed in best-effort mode.",
            ),
        );
    };

    let profile = build_seatbelt_profile(spec)?;
    if matches!(policy.filesystem, FilesystemPolicy::Restricted { .. }) {
        active.push("macos-seatbelt-filesystem-profile".to_string());
    }
    if policy.network == NetworkPolicy::Deny {
        active.push("macos-seatbelt-network-denied".to_string());
    }
    active.push("macos-seatbelt-process-profile".to_string());

    if policy.mode == SandboxMode::Strict && !missing.is_empty() {
        return Err(RenvError::SandboxUnsupported {
            reason: "macOS Seatbelt cannot satisfy all strict sandbox requirements".to_string(),
            missing_protections: missing,
        });
    }

    let mut cmd = Command::new(exec_path);
    cmd.args(["-p", &profile, "--"]);
    cmd.arg(&spec.program);
    cmd.args(&spec.args);
    if let Some(ref wd) = spec.working_dir {
        cmd.current_dir(wd);
    }
    cmd.env_clear();
    for (k, v) in env_entries {
        cmd.env(k, v);
    }
    configure_stdio(&mut cmd, spec);

    if let Some(cpu_secs) = policy.resources.max_cpu_time_secs {
        unsafe {
            cmd.pre_exec(move || {
                let lim = RLimit {
                    rlim_cur: cpu_secs,
                    rlim_max: cpu_secs,
                };
                if setrlimit(RLIMIT_CPU, &lim) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    if let Some(expected_id) = verified_identity {
        verify_path_identity_matches(&spec.program, expected_id)?;
    }

    let mut child = cmd.spawn().map_err(|e| RenvError::ExecutionFailed {
        detail: format!("failed to spawn via sandbox-exec: {}", e),
    })?;

    if let Some(expected_id) = verified_identity {
        if let Err(err) = verify_path_identity_matches(&spec.program, expected_id) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
    }
    drop(verified_fd);

    let enforcement = compute_enforcement_level(&active, &missing);
    Ok(SandboxedChild {
        inner: SandboxedChildInner::Std(child),
        report: SandboxStatusReport {
            requested_mode: policy.mode,
            enforcement,
            backend: "macos-seatbelt (sandbox-exec)".to_string(),
            active_protections: active,
            missing_protections: missing,
            limitations,
        },
        process_identity: None,
    })
}

fn build_seatbelt_profile(spec: &SandboxedSpawnSpec) -> Result<String> {
    // Allow mapping executable pages for files that are already permitted by `file-read*`,
    // plus self-signals, self process-info, and metadata reads required by dyld/Cryptexes on
    // modern macOS ARM64/x64 while keeping file reads, file writes, and network strictly gated.
    let mut p = String::from(
        "(version 1)\n(deny default)\n(allow process-exec)\n(allow process-info* (target self))\n(allow signal (target self))\n(allow file-read-metadata)\n(allow file-map-executable)\n",
    );
    if spec.policy.resources.max_processes == Some(1) {
        p.push_str("(deny process-fork)\n");
    } else {
        p.push_str("(allow process-fork)\n");
    }
    p.push_str("(allow sysctl-read)\n(allow mach-lookup)\n");

    match &spec.policy.filesystem {
        FilesystemPolicy::Unrestricted => {
            p.push_str("(allow file-read*)\n(allow file-write*)\n");
        }
        FilesystemPolicy::Restricted {
            read_only,
            read_write,
        } => {
            p.push_str(
                "(allow file-read* (literal \"/\") (subpath \"/usr\") (subpath \"/System\") (subpath \"/Library\") (subpath \"/dev\") (subpath \"/private/etc\") (subpath \"/private/var/db\") (subpath \"/private/preboot\"))\n",
            );
            let prog = canonical_sbpl_path(&spec.program)?;
            p.push_str(&format!("(allow file-read* (literal \"{}\"))\n", prog));
            for path in read_only {
                let s = canonical_sbpl_path(path)?;
                p.push_str(&format!("(allow file-read* (subpath \"{}\"))\n", s));
            }
            for path in read_write {
                let s = canonical_sbpl_path(path)?;
                p.push_str(&format!(
                    "(allow file-read* file-write* (subpath \"{}\"))\n",
                    s
                ));
            }
        }
    }
    if spec.policy.network == NetworkPolicy::Allow {
        p.push_str("(allow network*)\n");
    } else {
        p.push_str("(deny network*)\n");
    }
    Ok(p)
}

/// Canonicalizes paths on macOS (`/var` -> `/private/var`, `/tmp` -> `/private/tmp`) and
/// rejects control/newline/NUL characters to prevent SBPL profile injection (R2.1-08).
fn canonical_sbpl_path(path: &Path) -> Result<String> {
    let raw_input = path.to_string_lossy();
    if raw_input.contains('\0') || raw_input.contains('\n') || raw_input.contains('\r') {
        return Err(RenvError::SecurityPolicyDenied {
            reason: format!(
                "refusing sandbox path containing control/newline characters: '{}'",
                path.display()
            ),
        });
    }
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let raw = resolved.to_string_lossy();
    if raw.contains('\0') || raw.contains('\n') || raw.contains('\r') {
        return Err(RenvError::SecurityPolicyDenied {
            reason: format!(
                "refusing canonical sandbox path containing control/newline characters: '{}'",
                resolved.display()
            ),
        });
    }
    Ok(raw.replace('\\', "\\\\").replace('"', "\\\""))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{ResourceLimits, SandboxPolicy};
    use renv_common::SandboxEnforcementLevel;
    use std::path::PathBuf;
    use std::process::Stdio;

    #[test]
    fn seatbelt_profile_rejects_injection_canonicalizes_and_handles_missing_exec() {
        // 1. Newline, carriage-return, and NUL injection MUST be rejected!
        for bad in [
            "/tmp/ok\n(allow file-write*)",
            "/tmp/ok\r(allow network*)",
            "/tmp/ok\0evil",
        ] {
            assert!(
                canonical_sbpl_path(Path::new(bad)).is_err(),
                "expected injection path {:?} to be rejected",
                bad
            );
        }

        // 2. Canonicalization resolves /tmp -> /private/tmp on macOS!
        let canon_tmp = canonical_sbpl_path(Path::new("/tmp")).expect("canonicalize /tmp");
        assert!(
            canon_tmp.starts_with("/private/tmp"),
            "expected /private/tmp on macOS, got {}",
            canon_tmp
        );

        let base_spec = SandboxedSpawnSpec {
            program: PathBuf::from("/usr/bin/true"),
            args: vec!["--flag".to_string()],
            working_dir: None,
            env_vars: Vec::new(),
            clear_env: false,
            strip_dangerous_env: true,
            capture_output: true,
            detach: false,
            expected_sha256: None,
            policy: SandboxPolicy {
                mode: SandboxMode::BestEffort,
                filesystem: FilesystemPolicy::Restricted {
                    read_only: vec![PathBuf::from("/tmp")],
                    read_write: Vec::new(),
                },
                network: NetworkPolicy::Deny,
                resources: ResourceLimits {
                    max_memory_bytes: None,
                    max_processes: Some(1),
                    max_cpu_time_secs: Some(5),
                },
                kill_on_close: false,
                drop_privileges: true,
                try_appcontainer: false,
            },
        };
        let profile = build_seatbelt_profile(&base_spec).expect("build profile");
        assert!(profile.contains("(deny default)"));
        assert!(profile.contains("(deny process-fork)"));
        assert!(profile.contains("(deny network*)"));
        assert!(profile.contains("(allow file-map-executable)"));
        assert!(profile.contains("/private/tmp"));

        // 3. Missing `sandbox-exec`: Strict mode MUST refuse; BestEffort MUST honestly report None!
        let mut strict_missing = base_spec.clone();
        strict_missing.policy.mode = SandboxMode::Strict;
        assert!(matches!(
            spawn_macos_sandboxed_with_exec(&strict_missing, None),
            Err(RenvError::SandboxUnsupported { .. })
        ));

        let mut best_missing = base_spec;
        best_missing.args.clear();
        let mut child = spawn_macos_sandboxed_with_exec(&best_missing, None)
            .expect("BestEffort missing sandbox-exec should fall back honestly");
        assert_eq!(
            child.sandbox_report().enforcement,
            SandboxEnforcementLevel::None
        );
        assert_eq!(child.wait().expect("wait /usr/bin/true"), Some(0));

        // 4. Real `/usr/bin/sandbox-exec` rejects syntactically invalid SBPL profiles!
        let require_macos = std::env::var("RENV_REQUIRE_MACOS_SANDBOX").as_deref() == Ok("1");
        let has_seatbelt = Path::new(SANDBOX_EXEC_PATH).is_file();
        if require_macos {
            assert!(
                has_seatbelt,
                "RENV_REQUIRE_MACOS_SANDBOX=1 but /usr/bin/sandbox-exec is missing"
            );
        }
        if has_seatbelt {
            let st = Command::new(SANDBOX_EXEC_PATH)
                .args(["-p", "(version 1) (invalid-unclosed-rule", "--", "/usr/bin/true"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .expect("invoke sandbox-exec with invalid SBPL");
            assert!(
                !st.success(),
                "invalid SBPL profile must be rejected by sandbox-exec"
            );
        }
    }
}
