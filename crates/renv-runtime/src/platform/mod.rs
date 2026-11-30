//! Platform-isolated process control, strong kernel identity probing (PID-reuse defense),
//! memory RSS inspection, private state paths with NTFS reparse-point/symlink defense,
//! and executable safety checks. Keeps `#![forbid(unsafe_code)]` across all of `renv-runtime`.

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use renv_common::{RenvError, Result};

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

/// Live OS probe for an existing process ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsProcessProbe {
    pub alive: bool,
    pub memory_rss_kib: Option<u64>,
    /// Strong OS-level identity token (Windows 100ns creation FILETIME + full image path;
    /// Linux `/proc/<pid>/stat` starttime + `/proc/<pid>/exe`; macOS `lstart` + `comm`)
    /// used to defeat PID-reuse races before sending any termination signal (R2.1-02).
    pub process_identity: Option<String>,
}

/// Outcome of an OS-level process termination attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsTerminationResult {
    pub terminated: bool,
    pub graceful: bool,
    pub forced: bool,
    pub already_exited: bool,
    pub detail: String,
}

/// Returns true if `meta` represents a symlink OR (on Windows) any NTFS reparse point
/// (directory junction, mount point, symlink) — fixes R2.1-06.
pub fn is_symlink_or_reparse_point(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// Returns true if `path` or any component below the OS root/temp prefix is a symlink or
/// Windows NTFS reparse point / junction (fixes R2.1-06).
pub fn path_has_symlink_or_reparse_component(path: &Path) -> bool {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if is_symlink_or_reparse_point(&meta) {
            return true;
        }
    }
    // Check intermediate parent components (skipping well-known OS root symlinks like macOS `/var`).
    let mut cur = path.parent();
    while let Some(p) = cur {
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if p.parent().is_none() {
            break;
        }
        #[cfg(target_os = "macos")]
        if matches!(p.to_str(), Some("/var") | Some("/tmp") | Some("/etc")) {
            break;
        }
        if !name.is_empty() {
            if let Ok(meta) = fs::symlink_metadata(p) {
                if is_symlink_or_reparse_point(&meta) {
                    return true;
                }
            }
        }
        cur = p.parent();
    }
    false
}

/// Returns a user-private root directory for Renv runtime state, prefixes, caches, and logs.
///
/// Fixes Phase 1 audit finding VULN-02: never defaults to a world-writable shared `/tmp/renv-state`.
pub fn default_user_state_root() -> PathBuf {
    if let Some(home) = env::var_os("RENV_HOME").filter(|s| !s.is_empty()) {
        return PathBuf::from(home);
    }
    #[cfg(windows)]
    {
        if let Some(local) = env::var_os("LOCALAPPDATA").filter(|s| !s.is_empty()) {
            return PathBuf::from(local).join("Renv");
        }
        if let Some(profile) = env::var_os("USERPROFILE").filter(|s| !s.is_empty()) {
            return PathBuf::from(profile).join(".renv");
        }
    }
    #[cfg(unix)]
    {
        if let Some(xdg) = env::var_os("XDG_STATE_HOME").filter(|s| !s.is_empty()) {
            return PathBuf::from(xdg).join("renv");
        }
        if let Some(home) = env::var_os("HOME").filter(|s| !s.is_empty()) {
            return PathBuf::from(home).join(".local").join("state").join("renv");
        }
    }
    let user_tag = env::var("USER")
        .or_else(|_| env::var("USERNAME"))
        .unwrap_or_else(|_| format!("pid-{}", std::process::id()));
    env::temp_dir().join(format!("renv-state-{}", user_tag))
}

/// Ensures a private directory exists with restrictive owner-only permissions (0o700 on Unix)
/// and rejects symlink / NTFS junction / reparse-point substitution on the target directory
/// and its immediate ancestors (fixes VULN-02 & R2.1-06).
pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    // Reject any symlink/junction on `dir` or its existing parent components.
    if path_has_symlink_or_reparse_component(dir) {
        return Err(RenvError::SecurityPolicyDenied {
            reason: format!(
                "refusing to use symlink or NTFS junction/reparse-point state/log directory '{}'",
                dir.display()
            ),
        });
    }

    if let Ok(meta) = fs::symlink_metadata(dir) {
        if !meta.is_dir() {
            return Err(RenvError::InvalidPath {
                path: dir.to_path_buf(),
                reason: "state path exists and is not a directory".to_string(),
            });
        }
    } else {
        fs::create_dir_all(dir)?;
    }

    // Re-check after creation against race substitution.
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if is_symlink_or_reparse_point(&meta) {
            return Err(RenvError::SecurityPolicyDenied {
                reason: format!(
                    "refusing to use symlink/reparse-point state directory '{}'",
                    dir.display()
                ),
            });
        }
    }

    #[cfg(unix)]
    unix::set_private_dir_mode(dir)?;
    Ok(())
}

/// Applies owner-only permissions (`0o600`) to a sensitive file on Unix.
pub fn restrict_private_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        unix::set_private_file_mode(path)?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Rejects symlinks and Windows NTFS reparse points at `path` or its parent directory before
/// opening/writing state or audit log files (fixes VULN-02 & R2.1-06).
pub fn reject_if_symlink(path: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if is_symlink_or_reparse_point(&meta) {
            return Err(RenvError::SecurityPolicyDenied {
                reason: format!(
                    "refusing to write through symlink/reparse-point '{}'",
                    path.display()
                ),
            });
        }
    }
    if let Some(parent) = path.parent() {
        if path_has_symlink_or_reparse_component(parent) {
            return Err(RenvError::SecurityPolicyDenied {
                reason: format!(
                    "refusing to write inside symlink/junction parent directory of '{}'",
                    path.display()
                ),
            });
        }
    }
    Ok(())
}

/// Checks whether a single PID is currently alive on the host OS.
pub fn probe_pid(pid: u32) -> OsProcessProbe {
    #[cfg(windows)]
    {
        windows::probe_pid(pid)
    }
    #[cfg(unix)]
    {
        unix::probe_pid(pid)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = pid;
        OsProcessProbe {
            alive: false,
            memory_rss_kib: None,
            process_identity: None,
        }
    }
}

/// Batched liveness, identity, and RSS check for multiple PIDs.
pub fn probe_many_pids(pids: &[u32]) -> HashMap<u32, OsProcessProbe> {
    if pids.is_empty() {
        return HashMap::new();
    }
    #[cfg(windows)]
    {
        windows::probe_many_pids(pids)
    }
    #[cfg(unix)]
    {
        unix::probe_many_pids(pids)
    }
    #[cfg(not(any(windows, unix)))]
    {
        HashMap::new()
    }
}

/// Attempts graceful shutdown of `pid`, escalating to forced termination after `grace`
/// when `force_after_grace` is true.
pub fn terminate_pid(
    pid: u32,
    grace: Duration,
    force_after_grace: bool,
) -> Result<OsTerminationResult> {
    #[cfg(windows)]
    {
        windows::terminate_pid(pid, grace, force_after_grace)
    }
    #[cfg(unix)]
    {
        unix::terminate_pid(pid, grace, force_after_grace)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (grace, force_after_grace);
        Err(RenvError::ProcessControlFailed {
            pid,
            detail: "unsupported host OS for process control".to_string(),
        })
    }
}

/// Returns the current Renv process resident set size (working set) in KiB, if supported.
pub fn current_process_rss_kib() -> Option<u64> {
    probe_pid(std::process::id()).memory_rss_kib
}

/// Verifies whether `path` has executable permission on the host OS.
pub fn has_execute_permission(path: &Path) -> bool {
    #[cfg(unix)]
    {
        unix::has_execute_permission(path)
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

/// Returns true if a file is world-writable (security risk on Unix for runtime executables).
pub fn is_world_writable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        unix::is_world_writable(path)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

/// Returns true if a directory is world-writable without the sticky bit (VULN-05 defense).
pub fn is_dir_world_writable_unsticky(dir: &Path) -> bool {
    #[cfg(unix)]
    {
        unix::is_dir_world_writable_unsticky(dir)
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        false
    }
}
