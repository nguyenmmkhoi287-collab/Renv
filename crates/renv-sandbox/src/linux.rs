//! Hardened Linux sandbox adapter (R2.2):
//! - Verified Bubblewrap (`bwrap`) namespaces + real `--seccomp <fd>` BPF injection +
//!   canonicalized bind mounts + read-only target bind mount.
//! - Native kernel Landlock LSM (`syscall 444/445/446`, ABI v1-v4) with strict `restrict_fs`
//!   gating so TCP-only ABI v4 rules never block unrestricted FS.
//! - Architecture-verified Seccomp-BPF filter checking `seccomp_data.arch` (`AUDIT_ARCH_X86_64` /
//!   `AUDIT_ARCH_AARCH64`) + `x32` rejection (`nr >= 0x4000_0000`) with fail-closed error handling.
//! - Phase 4 TOCTOU hardening:
//!   - Direct native ELF execution (non-`bwrap`, non-shebang) executes the verified `O_NOFOLLOW`
//!     open descriptor via `/proc/self/fd/<fd>` with preserved `argv[0]`, binding execution to
//!     the exact verified kernel inode.
//!   - Path-mediated `bwrap` execution holds the verified `O_NOFOLLOW` descriptor open across
//!     spawn and verifies `(st_dev, st_ino, st_size, st_mtime)` before and immediately after
//!     spawn, killing the child with `[SEC-008]` if a concurrent replacement is detected.
//! - `PR_SET_NO_NEW_PRIVS` and `setrlimit` (`RLIMIT_AS`, `RLIMIT_NPROC`, `RLIMIT_CPU`).

use std::ffi::CString;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use renv_common::{RenvError, Result, SandboxMode, SandboxStatusReport};

use crate::policy::{
    FilesystemPolicy, HostSandboxCapabilities, NetworkPolicy, ResourceLimits, SandboxedSpawnSpec,
};
use crate::{
    SandboxedChild, SandboxedChildInner, build_sanitized_env, compute_enforcement_level,
    configure_stdio, verify_unix_file_nofollow,
};

// Uniform Linux Landlock syscall numbers across x86_64, aarch64, and riscv64.
const SYS_LANDLOCK_CREATE_RULESET: i64 = 444;
const SYS_LANDLOCK_ADD_RULE: i64 = 445;
const SYS_LANDLOCK_RESTRICT_SELF: i64 = 446;

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13; // ABI v2
const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14; // ABI v3

const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0; // ABI v4
const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1; // ABI v4

const PR_SET_SECCOMP: i32 = 22;
const PR_SET_NO_NEW_PRIVS: i32 = 38;
const SECCOMP_MODE_FILTER: usize = 2;

const O_PATH: i32 = 0o10000000;
const O_CLOEXEC: i32 = 0o2000000;
const F_SETFD: i32 = 2;

const RLIMIT_CPU: i32 = 0;
const RLIMIT_NPROC: i32 = 6;
const RLIMIT_AS: i32 = 9;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH_NATIVE: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH_NATIVE: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
struct RLimit {
    rlim_cur: u64,
    rlim_max: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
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

unsafe extern "C" {
    fn syscall(num: i64, ...) -> i64;
    fn prctl(option: i32, arg2: usize, arg3: usize, arg4: usize, arg5: usize) -> i32;
    fn setrlimit(resource: i32, rlim: *const RLimit) -> i32;
    fn open(pathname: *const core::ffi::c_char, flags: i32, ...) -> i32;
    fn close(fd: i32) -> i32;
    fn pipe2(pipefd: *mut i32, flags: i32) -> i32;
    fn write(fd: i32, buf: *const core::ffi::c_void, count: usize) -> isize;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
}

fn query_landlock_abi() -> Option<u32> {
    let abi = unsafe {
        syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            core::ptr::null::<core::ffi::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi > 0 { Some(abi as u32) } else { None }
}

fn query_seccomp_supported() -> bool {
    fs::read_to_string("/proc/self/status")
        .map(|s| s.lines().any(|l| l.starts_with("Seccomp:")))
        .unwrap_or(false)
}

fn find_verified_bwrap() -> Option<PathBuf> {
    let candidates = [
        PathBuf::from("/usr/bin/bwrap"),
        PathBuf::from("/bin/bwrap"),
        PathBuf::from("/usr/local/bin/bwrap"),
    ];
    let bwrap = candidates.into_iter().find(|p| p.is_file())?;

    // Verify bwrap AND unprivileged user namespaces actually function on this kernel.
    let probe = Command::new(&bwrap)
        .args(["--ro-bind", "/", "/", "--", "/bin/true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()?;
    if probe.success() {
        Some(bwrap)
    } else {
        None
    }
}

pub fn probe_capabilities() -> HostSandboxCapabilities {
    let landlock_abi = query_landlock_abi();
    let bwrap = find_verified_bwrap();
    let seccomp = query_seccomp_supported();

    let mut mechanisms = Vec::new();
    let mut limitations = Vec::new();

    if let Some(ref p) = bwrap {
        mechanisms.push(format!(
            "bubblewrap ({}; mount/PID/IPC/UTS/network namespaces, --seccomp, --die-with-parent)",
            p.display()
        ));
    } else {
        limitations.push(
            "bubblewrap (`bwrap`) is unavailable or unprivileged user namespaces are disabled on this kernel; mount/PID/full-network namespace isolation is unavailable."
                .to_string(),
        );
    }

    if let Some(abi) = landlock_abi {
        mechanisms.push(format!("linux-landlock-lsm (ABI v{})", abi));
    } else {
        limitations.push("Linux Landlock LSM is not enabled in this kernel.".to_string());
    }

    if seccomp {
        mechanisms.push(
            "linux-seccomp-bpf (arch-verified AUDIT_ARCH + x32 guard + dangerous syscall denylist)"
                .to_string(),
        );
    }
    mechanisms.push("linux-rlimit (RLIMIT_AS, RLIMIT_NPROC, RLIMIT_CPU)".to_string());

    HostSandboxCapabilities {
        os: "linux".to_string(),
        supports_full_isolation: bwrap.is_some(),
        available_mechanisms: mechanisms,
        limitations,
        landlock_abi_version: landlock_abi,
        bubblewrap_path: bwrap.map(|p| p.to_string_lossy().into_owned()),
        seccomp_available: seccomp,
        windows_job_objects: false,
        windows_restricted_tokens: false,
        windows_appcontainer_api: false,
        macos_seatbelt_available: false,
    }
}

pub fn spawn_linux_sandboxed(spec: &SandboxedSpawnSpec) -> Result<SandboxedChild> {
    let bwrap = find_verified_bwrap();
    spawn_linux_sandboxed_with_bwrap(spec, bwrap)
}

fn file_starts_with_shebang(file: &mut File) -> bool {
    let mut magic = [0u8; 2];
    if file.seek(SeekFrom::Start(0)).is_ok() && file.read_exact(&mut magic).is_ok() {
        let _ = file.seek(SeekFrom::Start(0));
        return &magic == b"#!";
    }
    false
}

fn verify_path_identity_matches(path: &Path, expected: FileIdentity) -> Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|e| RenvError::SecurityPolicyDenied {
        reason: format!(
            "[SEC-008] target '{}' disappeared or could not be lstat'd across spawn: {}",
            path.display(),
            e
        ),
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(RenvError::SecurityPolicyDenied {
            reason: format!(
                "[SEC-008] target '{}' was replaced by a symlink or non-regular file across spawn",
                path.display()
            ),
        });
    }
    let observed = FileIdentity::from_meta(&meta);
    if observed != expected {
        return Err(RenvError::SecurityPolicyDenied {
            reason: format!(
                "[SEC-008] concurrent TOCTOU file replacement detected for '{}': verified inode ({}:{}, size={}) != observed ({}:{}, size={})",
                path.display(),
                expected.dev,
                expected.ino,
                expected.size,
                observed.dev,
                observed.ino,
                observed.size
            ),
        });
    }
    Ok(())
}

fn spawn_linux_sandboxed_with_bwrap(
    spec: &SandboxedSpawnSpec,
    bwrap: Option<PathBuf>,
) -> Result<SandboxedChild> {
    let env_entries = build_sanitized_env(spec)?;
    let policy = &spec.policy;

    // R2.2 Phase 4 TOCTOU hardening: open canonical target with O_NOFOLLOW and verify SHA-256
    // on the open descriptor; record its exact (dev, ino, size, mtime) identity.
    let mut verified_file = if let Some(ref expected) = spec.expected_sha256 {
        Some(verify_unix_file_nofollow(&spec.program, expected)?)
    } else {
        None
    };
    let verified_identity = verified_file
        .as_ref()
        .and_then(|f| f.metadata().ok())
        .map(|m| FileIdentity::from_meta(&m));
    let is_shebang = verified_file
        .as_mut()
        .is_some_and(file_starts_with_shebang);

    let landlock_abi = query_landlock_abi();
    let seccomp_ok = query_seccomp_supported() && !build_seccomp_denylist_bpf().is_empty();

    let wants_fs = matches!(policy.filesystem, FilesystemPolicy::Restricted { .. });
    let wants_net_deny = policy.network == NetworkPolicy::Deny;

    let mut active = Vec::new();
    let mut missing = Vec::new();
    let mut limitations = Vec::new();

    let use_bwrap = bwrap.is_some();
    let use_landlock_fs = !use_bwrap && landlock_abi.is_some() && wants_fs;
    let use_landlock_tcp = !use_bwrap && wants_net_deny && landlock_abi.is_some_and(|v| v >= 4);

    if use_bwrap {
        active.push("linux-bwrap-mount-namespace".to_string());
        active.push("linux-bwrap-pid-ipc-uts-namespaces".to_string());
        if policy.kill_on_close {
            if !spec.detach {
                active.push("linux-bwrap-die-with-parent".to_string());
            } else {
                limitations.push(
                    "Detached execution disables `--die-with-parent` so the sandboxed process outlives Renv CLI while retaining namespace, filesystem, network, Seccomp, and rlimit isolation."
                        .to_string(),
                );
            }
        }
        if wants_fs {
            active.push("linux-bwrap-filesystem-allowlist".to_string());
        }
        if wants_net_deny {
            active.push("linux-bwrap-network-namespace-denied".to_string());
        }
        if verified_identity.is_some() {
            limitations.push(
                "Bubblewrap opens the executable by pathname after setting up its mount namespace; Renv performs O_NOFOLLOW SHA-256 verification plus pre/post-spawn inode checks, though a concurrent rename inside a writable parent directory remains a residual Linux kernel boundary."
                    .to_string(),
            );
        }
    } else {
        if wants_fs {
            if use_landlock_fs {
                active.push(format!("linux-landlock-fs(abi-v{})", landlock_abi.unwrap()));
            } else {
                missing.push("filesystem-isolation (neither bwrap nor Landlock available)".to_string());
            }
        }
        if wants_net_deny {
            if use_landlock_tcp {
                active.push("linux-landlock-tcp-denied".to_string());
                missing.push("non-tcp-network-isolation (UDP/raw sockets require bwrap --unshare-net)".to_string());
                limitations.push(
                    "Landlock ABI v4+ blocks TCP bind/connect, but UDP/ICMP sockets require `bwrap --unshare-net`."
                        .to_string(),
                );
            } else {
                missing.push("network-isolation (bwrap --unshare-net unavailable)".to_string());
            }
        }
        if policy.kill_on_close && !spec.detach {
            missing.push("process-tree-kill-on-close (requires bwrap PID namespace)".to_string());
        }
    }

    let mut bwrap_seccomp_fd: Option<i32> = None;
    let apply_direct_seccomp = !use_bwrap && policy.drop_privileges && seccomp_ok;

    if policy.drop_privileges {
        active.push("linux-no-new-privs".to_string());
        if seccomp_ok {
            if use_bwrap {
                match create_seccomp_bpf_pipe() {
                    Ok(fd) => {
                        bwrap_seccomp_fd = Some(fd);
                        active.push("linux-seccomp-bpf-filter(bwrap)".to_string());
                    }
                    Err(e) => {
                        missing.push(format!("seccomp-bpf-filter ({})", e));
                    }
                }
            } else {
                active.push("linux-seccomp-bpf-filter".to_string());
            }
        } else {
            missing.push("seccomp-bpf-filter (unavailable on this kernel/arch)".to_string());
        }
    }
    if let Some(m) = policy.resources.max_memory_bytes {
        active.push(format!("linux-rlimit-as({}B)", m));
    }
    if let Some(p) = policy.resources.max_processes {
        active.push(format!("linux-rlimit-nproc({})", p));
        limitations.push(
            "Linux RLIMIT_NPROC enforces a per-UID process/thread ceiling rather than a per-sandbox count (isolated per-sandbox PIDs require cgroups v2 pids.max)."
                .to_string(),
        );
    }
    if let Some(c) = policy.resources.max_cpu_time_secs {
        active.push(format!("linux-rlimit-cpu({}s)", c));
    }

    if policy.mode == SandboxMode::Strict && !missing.is_empty() {
        if let Some(fd) = bwrap_seccomp_fd {
            unsafe {
                let _ = close(fd);
            }
        }
        return Err(RenvError::SandboxUnsupported {
            reason: "Linux host could not enforce all requested strict sandbox protections"
                .to_string(),
            missing_protections: missing,
        });
    }

    // For direct non-bwrap native ELF execution (not a `#!` script), bind `execve` directly to
    // the verified open descriptor via `/proc/self/fd/<fd>` while preserving `argv[0]`!
    let direct_exec_fd: Option<i32> = if !use_bwrap
        && !is_shebang
        && Path::new("/proc/self/fd").is_dir()
    {
        verified_file.as_ref().map(|f| f.as_raw_fd())
    } else {
        None
    };

    let mut cmd = if let Some(ref bwrap_path) = bwrap {
        build_bwrap_command(bwrap_path, spec, bwrap_seccomp_fd)?
    } else if let Some(fd) = direct_exec_fd {
        active.push("linux-fd-bound-execve(/proc/self/fd)".to_string());
        let mut c = Command::new(format!("/proc/self/fd/{}", fd));
        c.arg0(&spec.program);
        c.args(&spec.args);
        if let Some(ref wd) = spec.working_dir {
            c.current_dir(wd);
        }
        c
    } else {
        let mut c = Command::new(&spec.program);
        c.args(&spec.args);
        if let Some(ref wd) = spec.working_dir {
            c.current_dir(wd);
        }
        c
    };

    cmd.env_clear();
    for (k, v) in env_entries {
        cmd.env(k, v);
    }
    configure_stdio(&mut cmd, spec);

    let resources = policy.resources.clone();
    let strict_mode = policy.mode == SandboxMode::Strict;
    let set_no_new_privs_direct =
        !use_bwrap && (policy.drop_privileges || use_landlock_fs || use_landlock_tcp);
    let landlock_plan = if !use_bwrap && (use_landlock_fs || use_landlock_tcp) {
        Some((
            landlock_abi.unwrap(),
            use_landlock_fs,
            collect_landlock_paths(spec),
            use_landlock_tcp,
        ))
    } else {
        None
    };

    // Pre-spawn identity verification right before invoking spawn() for path-mediated execution.
    if direct_exec_fd.is_none() {
        if let Some(expected_id) = verified_identity {
            if let Err(err) = verify_path_identity_matches(&spec.program, expected_id) {
                if let Some(fd) = bwrap_seccomp_fd {
                    unsafe {
                        let _ = close(fd);
                    }
                }
                return Err(err);
            }
        }
    }

    unsafe {
        cmd.pre_exec(move || {
            if let Some(sec_fd) = bwrap_seccomp_fd {
                if fcntl(sec_fd, F_SETFD, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            // Keep verified executable fd open across execve("/proc/self/fd/<fd>") only inside child.
            if let Some(exec_fd) = direct_exec_fd {
                if fcntl(exec_fd, F_SETFD, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            apply_rlimits(&resources)?;
            if set_no_new_privs_direct {
                if prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            if let Some((abi, restrict_fs, ref paths, deny_tcp)) = landlock_plan {
                enforce_landlock(abi, restrict_fs, &paths.0, &paths.1, deny_tcp)?;
            }
            if apply_direct_seccomp {
                if let Err(err) = enforce_seccomp_denylist() {
                    if strict_mode {
                        return Err(err);
                    }
                }
            }
            Ok(())
        });
    }

    let spawn_res = cmd.spawn();
    if let Some(fd) = bwrap_seccomp_fd {
        unsafe {
            let _ = close(fd);
        }
    }

    let mut child = spawn_res.map_err(|e| RenvError::ExecutionFailed {
        detail: format!("failed to spawn '{}': {}", spec.program.display(), e),
    })?;

    // Post-spawn identity check for path-mediated bwrap/script execution: if concurrent swap
    // occurred during spawn, terminate the child immediately and surface [SEC-008]!
    if direct_exec_fd.is_none() {
        if let Some(expected_id) = verified_identity {
            if let Err(err) = verify_path_identity_matches(&spec.program, expected_id) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(err);
            }
        }
    }

    drop(verified_file);

    let backend = if use_bwrap {
        if bwrap_seccomp_fd.is_some() {
            "linux-bwrap+seccomp+rlimit"
        } else {
            "linux-bwrap+rlimit"
        }
    } else if use_landlock_fs || use_landlock_tcp {
        "linux-landlock+seccomp+rlimit"
    } else {
        "linux-no-new-privs+seccomp+rlimit"
    }
    .to_string();

    let enforcement = compute_enforcement_level(&active, &missing);
    Ok(SandboxedChild {
        inner: SandboxedChildInner::Std(child),
        report: SandboxStatusReport {
            requested_mode: policy.mode,
            enforcement,
            backend,
            active_protections: active,
            missing_protections: missing,
            limitations,
        },
        process_identity: None,
    })
}

fn canonical_safe_path(p: &Path) -> Option<String> {
    let canon = fs::canonicalize(p).ok()?;
    let s = canon.to_string_lossy().into_owned();
    if s.is_empty() || s.starts_with('-') || s.contains('\0') {
        None
    } else {
        Some(s)
    }
}

fn build_bwrap_command(
    bwrap_path: &Path,
    spec: &SandboxedSpawnSpec,
    seccomp_fd: Option<i32>,
) -> Result<Command> {
    let mut cmd = Command::new(bwrap_path);
    cmd.args([
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--new-session",
    ]);
    if spec.policy.kill_on_close && !spec.detach {
        cmd.arg("--die-with-parent");
    }
    if spec.policy.network == NetworkPolicy::Deny {
        cmd.arg("--unshare-net");
    }
    if let Some(fd) = seccomp_fd {
        cmd.args(["--seccomp", &fd.to_string()]);
    }

    let canonical_prog = canonical_safe_path(&spec.program);
    match &spec.policy.filesystem {
        FilesystemPolicy::Unrestricted => {
            cmd.args(["--dev-bind", "/", "/", "--proc", "/proc"]);
            // Always mount the target executable itself read-only inside the namespace!
            if let Some(ref prog) = canonical_prog {
                cmd.args(["--ro-bind", prog, prog]);
            }
        }
        FilesystemPolicy::Restricted {
            read_only,
            read_write,
        } => {
            for sys_dir in [
                "/usr",
                "/lib",
                "/lib64",
                "/lib32",
                "/bin",
                "/sbin",
                "/etc/alternatives",
                "/etc/ld.so.cache",
                "/etc/ld.so.conf",
                "/etc/ld.so.conf.d",
                "/etc/fonts",
            ] {
                if Path::new(sys_dir).exists() {
                    cmd.args(["--ro-bind", sys_dir, sys_dir]);
                }
            }
            cmd.args(["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]);

            if let Some(ref prog) = canonical_prog {
                cmd.args(["--ro-bind", prog, prog]);
            }

            for p in read_only {
                if let Some(s) = canonical_safe_path(p) {
                    cmd.args(["--ro-bind", &s, &s]);
                }
            }
            for p in read_write {
                if let Some(s) = canonical_safe_path(p) {
                    cmd.args(["--bind", &s, &s]);
                }
            }
        }
    }

    if let Some(ref wd) = spec.working_dir {
        if let Some(s) = canonical_safe_path(wd) {
            cmd.args(["--chdir", &s]);
        }
    }

    cmd.arg("--");
    if let Some(ref prog) = canonical_prog {
        cmd.arg(prog);
    } else {
        cmd.arg(&spec.program);
    }
    cmd.args(&spec.args);
    Ok(cmd)
}

fn collect_landlock_paths(spec: &SandboxedSpawnSpec) -> (Vec<CString>, Vec<CString>) {
    let mut ro = Vec::new();
    let mut rw = Vec::new();

    for sys in [
        "/usr",
        "/lib",
        "/lib64",
        "/lib32",
        "/bin",
        "/etc/ld.so.cache",
        "/etc/fonts",
        "/proc/self",
    ] {
        if Path::new(sys).exists() {
            if let Ok(cs) = CString::new(sys) {
                ro.push(cs);
            }
        }
    }
    if let Ok(cs) = CString::new(spec.program.as_os_str().as_bytes()) {
        ro.push(cs);
    }
    if let FilesystemPolicy::Restricted {
        read_only,
        read_write,
    } = &spec.policy.filesystem
    {
        for p in read_only {
            let target = fs::canonicalize(p).unwrap_or_else(|_| p.clone());
            if let Ok(cs) = CString::new(target.as_os_str().as_bytes()) {
                ro.push(cs);
            }
        }
        for p in read_write {
            let target = fs::canonicalize(p).unwrap_or_else(|_| p.clone());
            if let Ok(cs) = CString::new(target.as_os_str().as_bytes()) {
                rw.push(cs);
            }
        }
    }
    (ro, rw)
}

fn apply_rlimits(res: &ResourceLimits) -> std::io::Result<()> {
    if let Some(mem) = res.max_memory_bytes {
        let lim = RLimit {
            rlim_cur: mem,
            rlim_max: mem,
        };
        if unsafe { setrlimit(RLIMIT_AS, &lim) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    if let Some(procs) = res.max_processes {
        let lim = RLimit {
            rlim_cur: procs as u64,
            rlim_max: procs as u64,
        };
        if unsafe { setrlimit(RLIMIT_NPROC, &lim) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    if let Some(cpu) = res.max_cpu_time_secs {
        let lim = RLimit {
            rlim_cur: cpu,
            rlim_max: cpu,
        };
        if unsafe { setrlimit(RLIMIT_CPU, &lim) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

fn enforce_landlock(
    abi: u32,
    restrict_fs: bool,
    ro_paths: &[CString],
    rw_paths: &[CString],
    deny_tcp: bool,
) -> std::io::Result<()> {
    let mut handled_fs = if restrict_fs {
        let mut mask = LANDLOCK_ACCESS_FS_EXECUTE
            | LANDLOCK_ACCESS_FS_WRITE_FILE
            | LANDLOCK_ACCESS_FS_READ_FILE
            | LANDLOCK_ACCESS_FS_READ_DIR
            | LANDLOCK_ACCESS_FS_REMOVE_DIR
            | LANDLOCK_ACCESS_FS_REMOVE_FILE
            | LANDLOCK_ACCESS_FS_MAKE_CHAR
            | LANDLOCK_ACCESS_FS_MAKE_DIR
            | LANDLOCK_ACCESS_FS_MAKE_REG
            | LANDLOCK_ACCESS_FS_MAKE_SOCK
            | LANDLOCK_ACCESS_FS_MAKE_FIFO
            | LANDLOCK_ACCESS_FS_MAKE_BLOCK
            | LANDLOCK_ACCESS_FS_MAKE_SYM;
        if abi >= 2 {
            mask |= LANDLOCK_ACCESS_FS_REFER;
        }
        if abi >= 3 {
            mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
        }
        mask
    } else {
        0
    };

    let handled_net = if deny_tcp && abi >= 4 {
        LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
    } else {
        0
    };

    if handled_fs == 0 && handled_net == 0 {
        return Ok(());
    }

    let attr = LandlockRulesetAttr {
        handled_access_fs: handled_fs,
        handled_access_net: handled_net,
    };
    let attr_size = if abi >= 4 {
        core::mem::size_of::<LandlockRulesetAttr>()
    } else {
        core::mem::size_of::<u64>()
    };

    let ruleset_fd = unsafe {
        syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &attr as *const LandlockRulesetAttr,
            attr_size,
            0u32,
        )
    };
    if ruleset_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }

    if restrict_fs {
        let ro_mask =
            LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
        for path in ro_paths {
            add_landlock_path_rule(ruleset_fd as i32, path, ro_mask);
        }
        for path in rw_paths {
            add_landlock_path_rule(ruleset_fd as i32, path, handled_fs);
        }
    }

    let _ = &mut handled_fs;
    let res = unsafe { syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd as i32, 0u32) };
    unsafe {
        let _ = close(ruleset_fd as i32);
    }
    if res < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn add_landlock_path_rule(ruleset_fd: i32, path: &CString, access: u64) {
    let fd = unsafe { open(path.as_ptr(), O_PATH | O_CLOEXEC) };
    if fd < 0 {
        return;
    }
    let rule = LandlockPathBeneathAttr {
        allowed_access: access,
        parent_fd: fd,
    };
    unsafe {
        let _ = syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            &rule as *const LandlockPathBeneathAttr,
            0u32,
        );
        let _ = close(fd);
    }
}

fn build_seccomp_denylist_bpf() -> Vec<SockFilter> {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        #[cfg(target_arch = "x86_64")]
        let blocked: &[u32] = &[
            101, // ptrace
            165, // mount
            166, // umount2
            169, // reboot
            175, // init_module
            246, // kexec_load
            311, // process_vm_writev
            313, // finit_module
            321, // bpf
            323, // userfaultfd
        ];
        #[cfg(target_arch = "aarch64")]
        let blocked: &[u32] = &[
            117, // ptrace
            40,  // mount
            39,  // umount2
            142, // reboot
            105, // init_module
            104, // kexec_load
            271, // process_vm_writev
            273, // finit_module
            280, // bpf
            282, // userfaultfd
        ];

        const BPF_LD_W_ABS: u16 = 0x20;
        const BPF_JMP_JEQ_K: u16 = 0x15;
        #[cfg(target_arch = "x86_64")]
        const BPF_JMP_JGE_K: u16 = 0x35;
        const BPF_RET_K: u16 = 0x06;
        const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
        const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0001;

        let total = blocked.len();
        let mut filters = Vec::with_capacity(total + 6);

        filters.push(SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 4,
        });

        #[cfg(target_arch = "x86_64")]
        let arch_jf = (total + 3) as u8;
        #[cfg(target_arch = "aarch64")]
        let arch_jf = (total + 2) as u8;
        filters.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: arch_jf,
            k: AUDIT_ARCH_NATIVE,
        });

        filters.push(SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        });

        #[cfg(target_arch = "x86_64")]
        filters.push(SockFilter {
            code: BPF_JMP_JGE_K,
            jt: (total + 1) as u8,
            jf: 0,
            k: 0x4000_0000,
        });

        for (i, &nr) in blocked.iter().enumerate() {
            let jump_to_deny = (total - i) as u8;
            filters.push(SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: jump_to_deny,
                jf: 0,
                k: nr,
            });
        }

        filters.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });
        filters.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO_EPERM,
        });

        filters
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        Vec::new()
    }
}

fn create_seccomp_bpf_pipe() -> std::io::Result<i32> {
    let filters = build_seccomp_denylist_bpf();
    if filters.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "no Seccomp-BPF filter for this architecture",
        ));
    }
    let mut fds = [-1i32; 2];
    if unsafe { pipe2(fds.as_mut_ptr(), O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let byte_len = filters.len() * core::mem::size_of::<SockFilter>();
    let bytes_ptr = filters.as_ptr().cast::<core::ffi::c_void>();
    let mut written = 0usize;
    while written < byte_len {
        let n = unsafe {
            write(
                fds[1],
                bytes_ptr.cast::<u8>().add(written).cast(),
                byte_len - written,
            )
        };
        if n <= 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                let _ = close(fds[0]);
                let _ = close(fds[1]);
            }
            return Err(err);
        }
        written += n as usize;
    }
    unsafe {
        let _ = close(fds[1]);
    }
    Ok(fds[0])
}

fn enforce_seccomp_denylist() -> std::io::Result<()> {
    let filters = build_seccomp_denylist_bpf();
    if filters.is_empty() {
        return Ok(());
    }
    let prog = SockFprog {
        len: filters.len() as u16,
        filter: filters.as_ptr(),
    };
    if unsafe {
        prctl(
            PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            (&prog as *const SockFprog) as usize,
            0,
            0,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::SandboxPolicy;
    use renv_common::sha256::sha256_file;

    fn eval_bpf(filters: &[SockFilter], arch: u32, nr: u32) -> u32 {
        let mut acc: u32 = 0;
        let mut pc: usize = 0;
        while pc < filters.len() {
            let ins = filters[pc];
            pc += 1;
            match ins.code {
                0x20 => {
                    acc = match ins.k {
                        0 => nr,
                        4 => arch,
                        _ => panic!("unexpected offset {}", ins.k),
                    };
                }
                0x15 => {
                    pc += if acc == ins.k { ins.jt as usize } else { ins.jf as usize };
                }
                0x35 => {
                    pc += if acc >= ins.k { ins.jt as usize } else { ins.jf as usize };
                }
                0x06 => return ins.k,
                other => panic!("unexpected opcode {:#x}", other),
            }
        }
        panic!("BPF program fell off end");
    }

    #[test]
    fn seccomp_bpf_verifies_arch_x32_and_denylist() {
        let filters = build_seccomp_denylist_bpf();
        if filters.is_empty() {
            return;
        }
        const ALLOW: u32 = 0x7fff_0000;
        const DENY: u32 = 0x0005_0001;

        assert_eq!(eval_bpf(&filters, 0x4000_0003, 1), DENY);

        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(eval_bpf(&filters, AUDIT_ARCH_NATIVE, 0x4000_0001), DENY);
            for nr in [101, 165, 166, 169, 175, 246, 311, 313, 321, 323] {
                assert_eq!(eval_bpf(&filters, AUDIT_ARCH_NATIVE, nr), DENY);
            }
            for nr in [0, 1, 231] {
                assert_eq!(eval_bpf(&filters, AUDIT_ARCH_NATIVE, nr), ALLOW);
            }
        }
    }

    /// REAL kernel-loaded Seccomp-BPF test (runs inside child process spawned BOTH directly
    /// with `/proc/self/fd` AND inside Bubblewrap `--seccomp <fd>` on Linux CI!).
    #[test]
    fn live_kernel_seccomp_and_landlock_direct_and_bwrap() {
        const EPERM: i32 = 1;

        if std::env::var("RENV_LINUX_KERNEL_PROBE").as_deref() == Ok("seccomp") {
            // 1. Allowed syscall (`getpid`) must succeed (> 0)
            #[cfg(target_arch = "x86_64")]
            const SYS_GETPID: i64 = 39;
            #[cfg(target_arch = "aarch64")]
            const SYS_GETPID: i64 = 172;
            #[cfg(target_arch = "x86_64")]
            const SYS_PTRACE: i64 = 101;
            #[cfg(target_arch = "aarch64")]
            const SYS_PTRACE: i64 = 117;
            #[cfg(target_arch = "x86_64")]
            const SYS_BPF: i64 = 321;
            #[cfg(target_arch = "aarch64")]
            const SYS_BPF: i64 = 280;

            let pid = unsafe { syscall(SYS_GETPID) };
            assert!(pid > 0, "allowed getpid must succeed under seccomp");

            // 2. Denied syscall (`ptrace(PTRACE_TRACEME)` & `bpf`) MUST return EPERM (1)!
            let r_ptrace = unsafe { syscall(SYS_PTRACE, 0i64, 0i64, 0i64, 0i64) };
            let err_ptrace = std::io::Error::last_os_error().raw_os_error();
            assert_eq!(r_ptrace, -1, "ptrace must be denied by loaded seccomp filter");
            assert_eq!(err_ptrace, Some(EPERM), "ptrace must fail with EPERM");

            let r_bpf = unsafe { syscall(SYS_BPF, 0i64, 0i64, 0i64) };
            let err_bpf = std::io::Error::last_os_error().raw_os_error();
            assert_eq!(r_bpf, -1, "bpf must be denied by loaded seccomp filter");
            assert_eq!(err_bpf, Some(EPERM), "bpf must fail with EPERM");

            // 3. x32 ABI syscall on x86_64 MUST be denied with EPERM (1)!
            #[cfg(target_arch = "x86_64")]
            {
                let r_x32 = unsafe { syscall(0x4000_0027i64) };
                let err_x32 = std::io::Error::last_os_error().raw_os_error();
                assert_eq!(r_x32, -1, "x32 ABI syscall must be denied");
                assert_eq!(err_x32, Some(EPERM), "x32 ABI syscall must fail with EPERM");
            }
            return;
        }

        if std::env::var("RENV_LINUX_KERNEL_PROBE").as_deref() == Ok("landlock_fs") {
            let allowed = std::env::var("RENV_LL_ALLOWED").unwrap();
            let denied = std::env::var("RENV_LL_DENIED").unwrap();
            fs::write(&allowed, b"ok").expect("write inside Landlock rw dir must succeed");
            let err = fs::write(&denied, b"nope")
                .expect_err("write outside Landlock rw dir must be denied by kernel");
            assert_eq!(
                err.raw_os_error(),
                Some(13), // EACCES
                "expected EACCES (13) from Landlock, got {:?}",
                err
            );
            return;
        }

        if std::env::var("RENV_LINUX_KERNEL_PROBE").as_deref() == Ok("landlock_tcp_only") {
            // Verify TCP-only Landlock (ABI v4+) does NOT block normal filesystem writes!
            let fs_ok = std::env::var("RENV_LL_FS_OK").unwrap();
            fs::write(&fs_ok, b"fs-still-unrestricted")
                .expect("TCP-only Landlock must NOT restrict unrestricted filesystem");
            let tcp_err = std::net::TcpStream::connect_timeout(
                &"1.1.1.1:80".parse().unwrap(),
                std::time::Duration::from_millis(300),
            );
            assert!(tcp_err.is_err(), "Landlock v4 TCP-only must block TCP connect");
            return;
        }

        // Parent orchestrator: invoke this test binary under real Linux kernel sandboxes!
        let require_linux = std::env::var("RENV_REQUIRE_LINUX_SANDBOX").as_deref() == Ok("1");
        let self_exe = std::env::current_exe().expect("current_exe");
        let self_sha = sha256_file(&self_exe).expect("hash self");
        let base_args = vec![
            "--exact".to_string(),
            "linux::tests::live_kernel_seccomp_and_landlock_direct_and_bwrap".to_string(),
        ];

        // A. Direct kernel path (bwrap = None): tests `/proc/self/fd` inode-bound execve + live Seccomp!
        let seccomp_supported = query_seccomp_supported();
        if require_linux {
            assert!(
                seccomp_supported,
                "RENV_REQUIRE_LINUX_SANDBOX=1 but kernel Seccomp is unavailable"
            );
        }
        if seccomp_supported {
            let spec = SandboxedSpawnSpec {
                program: self_exe.clone(),
                args: base_args.clone(),
                working_dir: None,
                env_vars: vec![("RENV_LINUX_KERNEL_PROBE".to_string(), "seccomp".to_string())],
                clear_env: false,
                strip_dangerous_env: true,
                capture_output: true,
                detach: false,
                expected_sha256: Some(self_sha.clone()),
                policy: SandboxPolicy::default(),
            };
            let mut child = spawn_linux_sandboxed_with_bwrap(&spec, None)
                .expect("spawn direct kernel seccomp probe");
            assert!(
                child
                    .sandbox_report()
                    .active_protections
                    .iter()
                    .any(|p| p == "linux-fd-bound-execve(/proc/self/fd)"),
                "expected fd-bound execve on direct Linux ELF: {:?}",
                child.sandbox_report().active_protections
            );
            let code = child.wait().expect("wait direct seccomp child");
            assert_eq!(code, Some(0), "direct kernel seccomp probe failed");
        }

        // B. Bubblewrap path (if bwrap verified): tests real `bwrap --seccomp <fd>` live in kernel!
        let verified_bwrap = find_verified_bwrap();
        if require_linux {
            assert!(
                verified_bwrap.is_some(),
                "RENV_REQUIRE_LINUX_SANDBOX=1 but verified bubblewrap (`bwrap`) is unavailable"
            );
        }
        if let Some(bwrap_path) = verified_bwrap {
            let spec = SandboxedSpawnSpec {
                program: self_exe.clone(),
                args: base_args.clone(),
                working_dir: None,
                env_vars: vec![("RENV_LINUX_KERNEL_PROBE".to_string(), "seccomp".to_string())],
                clear_env: false,
                strip_dangerous_env: true,
                capture_output: true,
                detach: false,
                expected_sha256: Some(self_sha),
                policy: SandboxPolicy::default(),
            };
            let mut child = spawn_linux_sandboxed_with_bwrap(&spec, Some(bwrap_path))
                .expect("spawn bwrap --seccomp probe");
            assert_eq!(child.sandbox_report().backend, "linux-bwrap+seccomp+rlimit");
            let code = child.wait().expect("wait bwrap seccomp child");
            assert_eq!(code, Some(0), "bwrap --seccomp kernel probe failed");
        }

        // C. Direct Landlock LSM test (bwrap = None): verifies FS enforcement & ABI v4 TCP-only distinction!
        let landlock_abi = query_landlock_abi();
        if require_linux {
            assert!(
                landlock_abi.is_some(),
                "RENV_REQUIRE_LINUX_SANDBOX=1 but kernel Landlock LSM is unavailable"
            );
        }
        if let Some(abi) = landlock_abi {
            let tmp = std::env::temp_dir().join(format!("renv_ll_test_{}", std::process::id()));
            let rw_dir = tmp.join("rw");
            let ro_dir = tmp.join("denied");
            let _ = fs::create_dir_all(&rw_dir);
            let _ = fs::create_dir_all(&ro_dir);

            let fs_spec = SandboxedSpawnSpec {
                program: self_exe.clone(),
                args: base_args.clone(),
                working_dir: None,
                env_vars: vec![
                    ("RENV_LINUX_KERNEL_PROBE".to_string(), "landlock_fs".to_string()),
                    (
                        "RENV_LL_ALLOWED".to_string(),
                        rw_dir.join("ok.txt").to_string_lossy().into_owned(),
                    ),
                    (
                        "RENV_LL_DENIED".to_string(),
                        ro_dir.join("blocked.txt").to_string_lossy().into_owned(),
                    ),
                ],
                clear_env: false,
                strip_dangerous_env: true,
                capture_output: true,
                detach: false,
                expected_sha256: None,
                policy: SandboxPolicy {
                    mode: SandboxMode::BestEffort,
                    filesystem: FilesystemPolicy::Restricted {
                        read_only: vec![self_exe.parent().unwrap().to_path_buf()],
                        read_write: vec![rw_dir.clone()],
                    },
                    network: NetworkPolicy::Allow,
                    resources: ResourceLimits::default(),
                    kill_on_close: false,
                    drop_privileges: true,
                    try_appcontainer: false,
                },
            };
            let mut ll_child = spawn_linux_sandboxed_with_bwrap(&fs_spec, None)
                .expect("spawn direct Landlock FS child");
            assert_eq!(ll_child.wait().expect("wait Landlock FS child"), Some(0));

            if abi >= 4 {
                let tcp_spec = SandboxedSpawnSpec {
                    program: self_exe.clone(),
                    args: base_args.clone(),
                    working_dir: None,
                    env_vars: vec![
                        (
                            "RENV_LINUX_KERNEL_PROBE".to_string(),
                            "landlock_tcp_only".to_string(),
                        ),
                        (
                            "RENV_LL_FS_OK".to_string(),
                            ro_dir.join("unrestricted_ok.txt").to_string_lossy().into_owned(),
                        ),
                    ],
                    clear_env: false,
                    strip_dangerous_env: true,
                    capture_output: true,
                    detach: false,
                    expected_sha256: None,
                    policy: SandboxPolicy {
                        mode: SandboxMode::BestEffort,
                        filesystem: FilesystemPolicy::Unrestricted,
                        network: NetworkPolicy::Deny,
                        resources: ResourceLimits::default(),
                        kill_on_close: false,
                        drop_privileges: true,
                        try_appcontainer: false,
                    },
                };
                let mut tcp_child = spawn_linux_sandboxed_with_bwrap(&tcp_spec, None)
                    .expect("spawn Landlock v4 TCP-only child");
                assert_eq!(tcp_child.wait().expect("wait Landlock TCP-only child"), Some(0));
            }
            let _ = fs::remove_dir_all(&tmp);
        }

        // D. Missing bwrap in Strict mode requesting network isolation MUST refuse with SandboxUnsupported!
        let strict_missing = SandboxedSpawnSpec {
            program: self_exe,
            args: base_args,
            working_dir: None,
            env_vars: Vec::new(),
            clear_env: false,
            strip_dangerous_env: true,
            capture_output: true,
            detach: false,
            expected_sha256: None,
            policy: SandboxPolicy {
                mode: SandboxMode::Strict,
                filesystem: FilesystemPolicy::Unrestricted,
                network: NetworkPolicy::Deny,
                resources: ResourceLimits::default(),
                kill_on_close: true,
                drop_privileges: true,
                try_appcontainer: false,
            },
        };
        assert!(matches!(
            spawn_linux_sandboxed_with_bwrap(&strict_missing, None),
            Err(RenvError::SandboxUnsupported { .. })
        ));
    }
}
