//! Hardened Windows-specific process probing and termination utilities (zero `unsafe`).
//!
//! R2.1 hardening:
//! - R2.1-02: Uses strong Win32 kernel process identity (`GetProcessTimes` 100ns creation
//!   FILETIME + `QueryFullProcessImageNameW` + `K32GetProcessMemoryInfo` RSS) via safe
//!   `renv_sandbox::query_windows_process_info(pid)` instead of weak image-filename matching.
//! - R2.1-05: Resolves `taskkill.exe` via `GetSystemDirectoryW` (immune to `SystemRoot`/`WINDIR`
//!   environment variable spoofing).

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use renv_common::{RenvError, Result};
use renv_sandbox::{get_windows_system_directory, query_windows_process_info};

use super::{OsProcessProbe, OsTerminationResult};

fn system32_tool(name: &str) -> PathBuf {
    get_windows_system_directory().join(name)
}

pub fn probe_pid(pid: u32) -> OsProcessProbe {
    if let Some(info) = query_windows_process_info(pid) {
        return OsProcessProbe {
            alive: info.alive,
            memory_rss_kib: info.memory_rss_kib,
            process_identity: Some(info.identity),
        };
    }

    // Process may either be exited or owned by a higher-privilege account (OpenProcess access
    // denied). Probe existence cleanly via `tasklist.exe` from GetSystemDirectoryW so we
    // accurately report `alive: true, process_identity: None` (triggering fail-closed [SEC-010]!).
    let filter = format!("PID eq {}", pid);
    let tasklist = system32_tool("tasklist.exe");
    let output = Command::new(&tasklist)
        .args(["/FI", &filter, "/FO", "CSV", "/NH"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output();

    if let Ok(out) = output {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            if let Some((_image, found_pid, rss)) = parse_tasklist_csv_line(line) {
                if found_pid == pid {
                    // Intentionally leave `process_identity: None` because creation time could
                    // not be queried (e.g. elevated process) — terminate_tracked fails closed!
                    return OsProcessProbe {
                        alive: true,
                        memory_rss_kib: rss,
                        process_identity: None,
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
    let taskkill = system32_tool("taskkill.exe");

    let graceful_out = Command::new(&taskkill)
        .args(["/PID", &pid_str, "/T"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| RenvError::ProcessControlFailed {
            pid,
            detail: format!("failed to invoke {}: {}", taskkill.display(), e),
        })?;

    if graceful_out.status.success() {
        let deadline = Instant::now() + grace;
        while Instant::now() < deadline {
            if !probe_pid(pid).alive {
                return Ok(OsTerminationResult {
                    terminated: true,
                    graceful: true,
                    forced: false,
                    already_exited: false,
                    detail: format!("PID {} exited gracefully after shutdown request", pid),
                });
            }
            thread::sleep(Duration::from_millis(25));
        }
    }

    if !force_after_grace {
        let stderr = String::from_utf8_lossy(&graceful_out.stderr)
            .trim()
            .to_string();
        return Ok(OsTerminationResult {
            terminated: false,
            graceful: false,
            forced: false,
            already_exited: false,
            detail: if stderr.is_empty() {
                format!("PID {} did not exit within grace period (force disabled)", pid)
            } else {
                format!("graceful shutdown declined by OS: {}", stderr)
            },
        });
    }

    let force_out = Command::new(&taskkill)
        .args(["/F", "/PID", &pid_str, "/T"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| RenvError::ProcessControlFailed {
            pid,
            detail: format!("failed to invoke forced {}: {}", taskkill.display(), e),
        })?;

    let deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < deadline {
        if !probe_pid(pid).alive {
            return Ok(OsTerminationResult {
                terminated: true,
                graceful: false,
                forced: true,
                already_exited: false,
                detail: format!("PID {} terminated forcefully after graceful attempt", pid),
            });
        }
        thread::sleep(Duration::from_millis(20));
    }

    if !force_out.status.success() && probe_pid(pid).alive {
        let err = String::from_utf8_lossy(&force_out.stderr).trim().to_string();
        return Err(RenvError::ProcessControlFailed {
            pid,
            detail: format!("forced termination failed: {}", err),
        });
    }

    Ok(OsTerminationResult {
        terminated: true,
        graceful: false,
        forced: true,
        already_exited: false,
        detail: format!("PID {} terminated forcefully", pid),
    })
}

/// Parses a `tasklist /FO CSV /NH` line: `"image.exe","1234","Console","1","12,345 K"`.
fn parse_tasklist_csv_line(line: &str) -> Option<(String, u32, Option<u64>)> {
    let trimmed = line.trim();
    if !trimmed.starts_with('"') {
        return None;
    }
    let mut fields = Vec::new();
    let mut in_quotes = false;
    let mut cur = String::new();
    for ch in trimmed.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => fields.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
    }
    fields.push(cur);

    if fields.len() < 5 {
        return None;
    }
    let image = fields[0].trim().to_string();
    let pid: u32 = fields[1].trim().parse().ok()?;
    let mem_digits: String = fields[4].chars().filter(|c| c.is_ascii_digit()).collect();
    let rss_kib = mem_digits.parse::<u64>().ok();
    Some((image, pid, rss_kib))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_tasklist_csv_line() {
        let parsed =
            parse_tasklist_csv_line(r#""renv.exe","20456","Console","1","73,360 K""#).unwrap();
        assert_eq!(parsed, ("renv.exe".to_string(), 20456, Some(73360)));
        assert!(parse_tasklist_csv_line("INFO: No tasks are running").is_none());
    }
}
