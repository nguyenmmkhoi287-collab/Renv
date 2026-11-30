//! Hardened Unix (Linux / macOS / BSD) process probing, PID-reuse identity verification,
//! termination via absolute system binaries, and strict permission checks (zero `unsafe`).

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use renv_common::{RenvError, Result};

use super::{OsProcessProbe, OsTerminationResult};

fn absolute_unix_tool(name: &str) -> PathBuf {
    for prefix in ["/bin", "/usr/bin"] {
        let p = PathBuf::from(prefix).join(name);
        if p.is_file() {
            return p;
        }
    }
    PathBuf::from("/bin").join(name)
}

pub fn probe_pid(pid: u32) -> OsProcessProbe {
    #[cfg(target_os = "linux")]
    {
        let status_path = format!("/proc/{}/status", pid);
        if let Ok(content) = fs::read_to_string(&status_path) {
            let mut is_zombie = false;
            let mut rss_kib = None;
            for line in content.lines() {
                if let Some(state) = line.strip_prefix("State:") {
                    if state.trim_start().starts_with('Z') {
                        is_zombie = true;
                    }
                } else if let Some(rss) = line.strip_prefix("VmRSS:") {
                    let digits: String = rss.chars().filter(|c| c.is_ascii_digit()).collect();
                    rss_kib = digits.parse::<u64>().ok();
                }
            }
            let identity = read_linux_proc_starttime(pid);
            return OsProcessProbe {
                alive: !is_zombie,
                memory_rss_kib: rss_kib,
                process_identity: identity,
            };
        }
        return OsProcessProbe {
            alive: false,
            memory_rss_kib: None,
            process_identity: None,
        };
    }

    #[cfg(not(target_os = "linux"))]
    {
        let ps = absolute_unix_tool("ps");
        let output = Command::new(&ps)
            .args(["-p", &pid.to_string(), "-o", "pid=,rss=,state=,lstart=,comm="])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output();
        if let Ok(out) = output {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                if let Some(line) = text.lines().find(|l| !l.trim().is_empty()) {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() >= 3 && parts[0].parse::<u32>().ok() == Some(pid) {
                        let rss = parts[1].parse::<u64>().ok();
                        let zombie = parts[2].starts_with('Z');
                        // `lstart` produces 5 whitespace tokens (e.g. `Sat Nov 28 22:00:00 2026`),
                        // followed by `comm`, forming a strong start-time + image identity (R2.1-02).
                        let identity = if parts.len() > 3 {
                            Some(format!("unix-lstart:{}", parts[3..].join(" ")))
                        } else {
                            None
                        };
                        return OsProcessProbe {
                            alive: !zombie,
                            memory_rss_kib: rss,
                            process_identity: identity,
                        };
                    }
                }
            }
        }
        OsProcessProbe {
            alive: false,
            memory_rss_kib: None,
            process_identity: None,
        }
    }
}

#[cfg(target_os = "linux")]
fn read_linux_proc_starttime(pid: u32) -> Option<String> {
    let stat = fs::read_to_string(format!("/proc/{}/stat", pid)).ok()?;
    // Field 2 is `(comm)` which may contain spaces/parens; split after last `)`.
    let after_comm = stat.rsplit_once(')')?.1;
    // Field 3 (state) is index 0 after `)`; field 22 (starttime) is index 19.
    let starttime = after_comm.split_whitespace().nth(19)?;
    let exe_tag = fs::read_link(format!("/proc/{}/exe", pid))
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "<unreadable>".to_string());
    Some(format!("linux-st:{}:{}", starttime, exe_tag))
}

pub fn probe_many_pids(pids: &[u32]) -> HashMap<u32, OsProcessProbe> {
    let mut map = HashMap::with_capacity(pids.len());
    for &pid in pids {
        map.insert(pid, probe_pid(pid));
    }
    map
}

pub fn terminate_pid(
    pid: u32,
    grace: Duration,
    force_after_grace: bool,
) -> Result<OsTerminationResult> {
    if !probe_pid(pid).alive {
        return Ok(OsTerminationResult {
            terminated: true,
            graceful: false,
            forced: false,
            already_exited: true,
            detail: format!("PID {} had already exited", pid),
        });
    }

    let pid_str = pid.to_string();
    let kill_bin = absolute_unix_tool("kill");

    let term_status = Command::new(&kill_bin)
        .args(["-TERM", &pid_str])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| RenvError::ProcessControlFailed {
            pid,
            detail: format!("failed to invoke {} -TERM: {}", kill_bin.display(), e),
        })?;

    if term_status.status.success() {
        let deadline = Instant::now() + grace;
        while Instant::now() < deadline {
            if !probe_pid(pid).alive {
                return Ok(OsTerminationResult {
                    terminated: true,
                    graceful: true,
                    forced: false,
                    already_exited: false,
                    detail: format!("PID {} exited gracefully after SIGTERM", pid),
                });
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    if !force_after_grace {
        return Ok(OsTerminationResult {
            terminated: false,
            graceful: false,
            forced: false,
            already_exited: false,
            detail: format!("PID {} did not exit after SIGTERM (force disabled)", pid),
        });
    }

    let kill_out = Command::new(&kill_bin)
        .args(["-KILL", &pid_str])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| RenvError::ProcessControlFailed {
            pid,
            detail: format!("failed to invoke {} -KILL: {}", kill_bin.display(), e),
        })?;

    let deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < deadline {
        if !probe_pid(pid).alive {
            return Ok(OsTerminationResult {
                terminated: true,
                graceful: false,
                forced: true,
                already_exited: false,
                detail: format!("PID {} terminated forcefully via SIGKILL", pid),
            });
        }
        thread::sleep(Duration::from_millis(15));
    }

    if !kill_out.status.success() && probe_pid(pid).alive {
        let err = String::from_utf8_lossy(&kill_out.stderr).trim().to_string();
        return Err(RenvError::ProcessControlFailed {
            pid,
            detail: format!("SIGKILL failed: {}", err),
        });
    }

    Ok(OsTerminationResult {
        terminated: true,
        graceful: false,
        forced: true,
        already_exited: false,
        detail: format!("PID {} terminated via SIGKILL", pid),
    })
}

pub fn has_execute_permission(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

pub fn is_world_writable(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| (m.permissions().mode() & 0o002) != 0)
        .unwrap_or(false)
}

pub fn is_dir_world_writable_unsticky(dir: &Path) -> bool {
    fs::metadata(dir)
        .map(|m| {
            let mode = m.permissions().mode();
            (mode & 0o002) != 0 && (mode & 0o1000) == 0
        })
        .unwrap_or(false)
}

pub fn set_private_dir_mode(dir: &Path) -> Result<()> {
    let perms = fs::Permissions::from_mode(0o700);
    fs::set_permissions(dir, perms)?;
    Ok(())
}

pub fn set_private_file_mode(path: &Path) -> Result<()> {
    let perms = fs::Permissions::from_mode(0o600);
    fs::set_permissions(path, perms)?;
    Ok(())
}
