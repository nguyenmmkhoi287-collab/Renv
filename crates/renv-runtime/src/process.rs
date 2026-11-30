//! Sandboxed execution engine, non-blocking process lifecycle handles, bounded async I/O
//! capture, TOCTOU pre-spawn hash verification, PID-reuse-safe termination, and hardened
//! cross-CLI process state persistence.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use renv_common::json::{JsonObjectWriter, ToJson};
use renv_common::{
    ManagedProcessRecord, ProcessState, RenvError, Result, SandboxEnforcementLevel,
    SandboxStatusReport,
};
use renv_sandbox::{SandboxPolicy, SandboxedChild, SandboxedSpawnSpec, spawn_sandboxed};

use crate::platform;

/// Default maximum bytes captured per output stream (4 MiB) to prevent memory exhaustion.
pub const DEFAULT_MAX_CAPTURE_BYTES: usize = 4 * 1024 * 1024;

/// Configuration for spawning a native or runtime-mediated process without shell interpolation.
#[derive(Debug, Clone)]
pub struct NativeSpawnOptions {
    pub target_path: PathBuf,
    pub args: Vec<String>,
    pub working_dir: Option<PathBuf>,
    pub env_vars: Vec<(String, String)>,
    pub clear_env: bool,
    pub strip_dangerous_env: bool,
    pub capture_output: bool,
    pub max_capture_bytes: usize,
    pub detach: bool,
    pub timeout_ms: Option<u64>,
    /// Optional SHA-256 hex digest verified immediately before spawning to eliminate TOCTOU swaps (VULN-01).
    pub expected_sha256: Option<String>,
    /// Explicit sandbox policy governing this process.
    pub sandbox_policy: SandboxPolicy,
}

impl NativeSpawnOptions {
    pub fn new(target_path: PathBuf) -> Self {
        Self {
            target_path,
            args: Vec::new(),
            working_dir: None,
            env_vars: Vec::new(),
            clear_env: false,
            strip_dangerous_env: true,
            capture_output: false,
            max_capture_bytes: DEFAULT_MAX_CAPTURE_BYTES,
            detach: false,
            timeout_ms: None,
            expected_sha256: None,
            sandbox_policy: SandboxPolicy::default(),
        }
    }
}

/// Completed outcome of a managed process lifecycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessCompletion {
    pub pid: u32,
    pub state: ProcessState,
    pub exit_code: Option<i32>,
    pub stdout: Option<String>,
    pub stderr: Option<String>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub duration_ms: u64,
    pub sandbox_report: SandboxStatusReport,
}

/// Outcome of terminating a tracked process via `renv terminate <PID>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminationReport {
    pub pid: u32,
    pub terminated: bool,
    pub graceful: bool,
    pub forced: bool,
    pub already_exited: bool,
    pub target_path: String,
    pub message: String,
}

impl ToJson for TerminationReport {
    fn write_json(&self, out: &mut String) {
        let mut obj = JsonObjectWriter::new(out);
        obj.field("pid", &self.pid);
        obj.field("terminated", &self.terminated);
        obj.field("graceful", &self.graceful);
        obj.field("forced", &self.forced);
        obj.field("already_exited", &self.already_exited);
        obj.field("target_path", &self.target_path);
        obj.field("message", &self.message);
        obj.finish();
    }
}

#[derive(Debug)]
struct CapturedStream {
    text: String,
    truncated: bool,
}

/// Non-blocking handle to a live Renv-managed child process (native or compatibility-adapter).
#[derive(Debug)]
pub struct ProcessHandle {
    child: SandboxedChild,
    pid: u32,
    state: ProcessState,
    exit_code: Option<i32>,
    started_at: Instant,
    record: ManagedProcessRecord,
    store: Option<ProcessRegistryStore>,
    stdout_thread: Option<JoinHandle<CapturedStream>>,
    stderr_thread: Option<JoinHandle<CapturedStream>>,
    stdout_collected: Option<CapturedStream>,
    stderr_collected: Option<CapturedStream>,
}

impl ProcessHandle {
    /// Spawns a process directly via `renv-sandbox` (never via a shell), verifies TOCTOU digest
    /// when provided, and registers lifecycle tracking metadata.
    pub fn spawn(
        options: &NativeSpawnOptions,
        runtime_id: &str,
        store: Option<ProcessRegistryStore>,
    ) -> Result<Self> {
        let canonical = fs::canonicalize(&options.target_path).map_err(|e| RenvError::InvalidPath {
            path: options.target_path.clone(),
            reason: format!("cannot resolve executable path: {}", e),
        })?;

        if !canonical.is_file() {
            return Err(RenvError::InvalidPath {
                path: canonical,
                reason: "target is not a regular file".to_string(),
            });
        }

        // R2.1-01: Pass `expected_sha256` directly into `spawn_sandboxed` so Windows holds an
        // exclusive read-only NTFS lock handle across SHA-256 verification and `CreateProcessW`
        // (blocking concurrent writes/deletes/renames with ERROR_SHARING_VIOLATION), and Unix
        // verifies on an `O_NOFOLLOW` descriptor held open across spawn.
        if let Some(ref wd) = options.working_dir {
            if !wd.is_dir() {
                return Err(RenvError::InvalidPath {
                    path: wd.clone(),
                    reason: "working directory does not exist or is not a directory".to_string(),
                });
            }
        }

        let spec = SandboxedSpawnSpec {
            program: canonical.clone(),
            args: options.args.clone(),
            working_dir: options.working_dir.clone(),
            env_vars: options.env_vars.clone(),
            clear_env: options.clear_env,
            strip_dangerous_env: options.strip_dangerous_env,
            capture_output: options.capture_output,
            detach: options.detach,
            expected_sha256: options.expected_sha256.clone(),
            policy: options.sandbox_policy.clone(),
        };

        let started_at = Instant::now();
        let now_ms = unix_now_ms();
        let mut child = spawn_sandboxed(&spec)?;
        let pid = child.pid();

        // Capture strong OS process identity (creation time + full path) for PID-reuse defense (R2.1-02).
        let os_identity = child
            .process_identity()
            .map(str::to_string)
            .or_else(|| capture_initial_process_identity(pid, &canonical));

        let cap = options.max_capture_bytes.max(1024);
        let stdout_thread = child
            .take_stdout()
            .map(|pipe| spawn_bounded_reader(pipe, cap));
        let stderr_thread = child
            .take_stderr()
            .map(|pipe| spawn_bounded_reader(pipe, cap));

        let record = ManagedProcessRecord {
            pid,
            target_path: options.target_path.to_string_lossy().into_owned(),
            canonical_path: canonical.to_string_lossy().into_owned(),
            args: options.args.clone(),
            working_dir: options
                .working_dir
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            runtime_id: runtime_id.to_string(),
            state: ProcessState::Running,
            exit_code: None,
            started_at_unix_ms: now_ms,
            updated_at_unix_ms: now_ms,
            memory_rss_kib: None,
            os_process_identity: os_identity,
            sandbox_enforcement: child.sandbox_report().enforcement,
        };

        if let Some(ref s) = store {
            let _ = s.save(&record);
        }

        Ok(Self {
            child,
            pid,
            state: ProcessState::Running,
            exit_code: None,
            started_at,
            record,
            store,
            stdout_thread,
            stderr_thread,
            stdout_collected: None,
            stderr_collected: None,
        })
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn state(&self) -> ProcessState {
        self.state
    }

    pub fn record(&self) -> &ManagedProcessRecord {
        &self.record
    }

    pub fn sandbox_report(&self) -> &SandboxStatusReport {
        self.child.sandbox_report()
    }

    pub fn appcontainer_profile_name(&self) -> Option<&str> {
        self.child.appcontainer_profile_name()
    }

    /// Non-blocking status poll. Never blocks the caller.
    pub fn try_poll(&mut self) -> Result<ProcessState> {
        if matches!(
            self.state,
            ProcessState::Exited | ProcessState::Terminated | ProcessState::Failed
        ) {
            return Ok(self.state);
        }

        match self.child.try_wait() {
            Ok(Some(code)) => {
                self.exit_code = code;
                self.state = ProcessState::Exited;
                self.persist_state();
                Ok(self.state)
            }
            Ok(None) => Ok(ProcessState::Running),
            Err(e) => {
                self.state = ProcessState::Failed;
                self.persist_state();
                Err(RenvError::ExecutionFailed {
                    detail: format!("failed polling PID {}: {}", self.pid, e),
                })
            }
        }
    }

    /// Blocks until the process exits and collects any captured stdout/stderr.
    pub fn wait(mut self) -> Result<ProcessCompletion> {
        if !matches!(
            self.state,
            ProcessState::Exited | ProcessState::Terminated | ProcessState::Failed
        ) {
            let code = self.child.wait().map_err(|e| RenvError::ExecutionFailed {
                detail: format!("failed waiting for PID {}: {}", self.pid, e),
            })?;
            self.exit_code = code;
            self.state = ProcessState::Exited;
            self.persist_state();
        }
        Ok(self.finish_completion())
    }

    /// Waits up to `timeout` for the process to exit without blocking indefinitely.
    pub fn wait_timeout(&mut self, timeout: Duration) -> Result<Option<ProcessCompletion>> {
        let deadline = Instant::now() + timeout;
        loop {
            if self.try_poll()? != ProcessState::Running {
                return Ok(Some(self.collect_completion_in_place()));
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Requests graceful shutdown first, escalating to forced process-tree termination.
    pub fn terminate_graceful(&mut self, grace: Duration) -> Result<ProcessCompletion> {
        if self.try_poll()? != ProcessState::Running {
            return Ok(self.collect_completion_in_place());
        }

        let _ = platform::terminate_pid(self.pid, grace, false);
        if self.wait_timeout(grace)?.is_none() {
            let _ = self.child.kill_tree();
            let _ = self.child.wait();
        }
        self.state = ProcessState::Terminated;
        self.persist_state();
        Ok(self.collect_completion_in_place())
    }

    /// Immediately terminates the process (and its Job Object tree on Windows) and reaps it.
    pub fn kill_now(&mut self) -> Result<ProcessCompletion> {
        if self.try_poll()? == ProcessState::Running {
            let _ = self.child.kill_tree();
            let code = self.child.wait().ok().flatten();
            self.exit_code = code;
            self.state = ProcessState::Terminated;
            self.persist_state();
        }
        Ok(self.collect_completion_in_place())
    }

    /// Releases the handle without waiting or killing the child (for detached background launches).
    pub fn detach(mut self) -> (ManagedProcessRecord, SandboxStatusReport) {
        self.child.release_for_detach();
        let report = self.child.sandbox_report().clone();
        (self.record, report)
    }

    fn persist_state(&mut self) {
        self.record.state = self.state;
        self.record.exit_code = self.exit_code;
        self.record.updated_at_unix_ms = unix_now_ms();
        if let Some(ref s) = self.store {
            let _ = s.save(&self.record);
        }
    }

    fn drain_streams(&mut self) {
        if let Some(h) = self.stdout_thread.take() {
            self.stdout_collected = h.join().ok();
        }
        if let Some(h) = self.stderr_thread.take() {
            self.stderr_collected = h.join().ok();
        }
    }

    fn collect_completion_in_place(&mut self) -> ProcessCompletion {
        self.drain_streams();
        ProcessCompletion {
            pid: self.pid,
            state: self.state,
            exit_code: self.exit_code,
            stdout: self.stdout_collected.as_ref().map(|s| s.text.clone()),
            stderr: self.stderr_collected.as_ref().map(|s| s.text.clone()),
            stdout_truncated: self
                .stdout_collected
                .as_ref()
                .is_some_and(|s| s.truncated),
            stderr_truncated: self
                .stderr_collected
                .as_ref()
                .is_some_and(|s| s.truncated),
            duration_ms: self.started_at.elapsed().as_millis() as u64,
            sandbox_report: self.child.sandbox_report().clone(),
        }
    }

    fn finish_completion(mut self) -> ProcessCompletion {
        self.collect_completion_in_place()
    }
}

fn capture_initial_process_identity(pid: u32, _canonical: &Path) -> Option<String> {
    platform::probe_pid(pid).process_identity
}

fn spawn_bounded_reader<R: Read + Send + 'static>(
    mut pipe: R,
    max_bytes: usize,
) -> JoinHandle<CapturedStream> {
    thread::spawn(move || {
        let mut collected = Vec::new();
        let mut truncated = false;
        let mut chunk = [0u8; 8192];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if collected.len() < max_bytes {
                        let keep = n.min(max_bytes - collected.len());
                        collected.extend_from_slice(&chunk[..keep]);
                        if keep < n {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                    }
                }
                Err(_) => break,
            }
        }
        CapturedStream {
            text: String::from_utf8_lossy(&collected).into_owned(),
            truncated,
        }
    })
}

/// Hardened portable persistent store for Renv-managed processes across CLI invocations.
///
/// Fixes VULN-02 (user-private 0o700 dir, 0o600 files, symlink rejection, atomic `create_new` temp)
/// and VULN-03 (OS process identity verification before `terminate_tracked`).
#[derive(Debug, Clone)]
pub struct ProcessRegistryStore {
    dir: PathBuf,
}

impl ProcessRegistryStore {
    pub fn default_store() -> Self {
        Self::new(
            platform::default_user_state_root()
                .join("state")
                .join("processes"),
        )
    }

    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn save(&self, rec: &ManagedProcessRecord) -> Result<()> {
        platform::ensure_private_dir(&self.dir)?;
        let path = self.record_path(rec.pid);
        platform::reject_if_symlink(&path)?;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = self
            .dir
            .join(format!(".{}.{}.{}.tmp", rec.pid, std::process::id(), nanos));

        let serialized = serialize_record(rec);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        file.write_all(serialized.as_bytes())?;
        drop(file);

        let _ = platform::restrict_private_file(&tmp);
        let _ = fs::remove_file(&path);
        fs::rename(&tmp, &path)?;
        Ok(())
    }

    pub fn get(&self, pid: u32) -> Result<Option<ManagedProcessRecord>> {
        let path = self.record_path(pid);
        if !path.is_file() {
            return Ok(None);
        }
        platform::reject_if_symlink(&path)?;
        let content = fs::read_to_string(&path)?;
        Ok(deserialize_record(&content))
    }

    pub fn remove(&self, pid: u32) -> Result<()> {
        let path = self.record_path(pid);
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        Ok(())
    }

    /// Loads all tracked process records and reconciles live OS state, identity, and RSS memory.
    pub fn list_reconciled(&self) -> Result<Vec<ManagedProcessRecord>> {
        if !self.dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut records = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let Ok(entry) = entry else { continue };
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("rec") {
                continue;
            }
            if fs::symlink_metadata(&path)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(true)
            {
                continue;
            }
            if let Ok(text) = fs::read_to_string(&path) {
                if let Some(rec) = deserialize_record(&text) {
                    records.push(rec);
                }
            }
        }

        let live_candidates: Vec<u32> = records
            .iter()
            .filter(|r| matches!(r.state, ProcessState::Starting | ProcessState::Running))
            .map(|r| r.pid)
            .collect();

        let probes = platform::probe_many_pids(&live_candidates);
        let now_ms = unix_now_ms();
        for rec in &mut records {
            if let Some(probe) = probes.get(&rec.pid) {
                let identity_matches = match (&rec.os_process_identity, &probe.process_identity) {
                    (Some(expected), Some(actual)) => {
                        identities_match(expected, actual, &rec.canonical_path)
                    }
                    _ => true,
                };
                if probe.alive && identity_matches {
                    rec.state = ProcessState::Running;
                    rec.memory_rss_kib = probe.memory_rss_kib;
                } else {
                    rec.state = ProcessState::Exited;
                    rec.memory_rss_kib = None;
                    rec.updated_at_unix_ms = now_ms;
                    let _ = self.save(rec);
                }
            }
        }

        records.sort_by_key(|r| std::cmp::Reverse(r.started_at_unix_ms));
        Ok(records)
    }

    /// Terminates a Renv-tracked process safely after verifying OS process identity (VULN-03).
    pub fn terminate_tracked(
        &self,
        pid: u32,
        grace: Duration,
        force_after_grace: bool,
    ) -> Result<TerminationReport> {
        let mut rec = self
            .get(pid)?
            .ok_or(RenvError::ProcessNotFound(pid))?;

        // R2.1-02 fail-closed PID-reuse defense: if we recorded an OS process identity and the
        // live process has a different OR unreadable identity (e.g., elevated system process
        // reusing the PID), strictly refuse termination with [SEC-010]!
        let live_probe = platform::probe_pid(pid);
        if live_probe.alive {
            if let Some(ref expected) = rec.os_process_identity {
                match live_probe.process_identity.as_deref() {
                    Some(actual) if identities_match(expected, actual, &rec.canonical_path) => {}
                    Some(actual) => {
                        rec.state = ProcessState::Exited;
                        rec.memory_rss_kib = None;
                        rec.updated_at_unix_ms = unix_now_ms();
                        let _ = self.save(&rec);
                        return Err(RenvError::SecurityPolicyDenied {
                            reason: format!(
                                "[SEC-010] PID {} appears to have been recycled by OS (recorded identity '{}', live '{}'); refusing to terminate unrelated process",
                                pid, expected, actual
                            ),
                        });
                    }
                    None => {
                        return Err(RenvError::SecurityPolicyDenied {
                            reason: format!(
                                "[SEC-010] cannot verify live OS process identity for PID {} (recorded '{}'); refusing fail-open termination",
                                pid, expected
                            ),
                        });
                    }
                }
            }
        }

        let outcome = platform::terminate_pid(pid, grace, force_after_grace)?;
        if outcome.terminated {
            rec.state = if outcome.already_exited {
                ProcessState::Exited
            } else {
                ProcessState::Terminated
            };
            rec.memory_rss_kib = None;
            rec.updated_at_unix_ms = unix_now_ms();
            let _ = self.save(&rec);
        }

        Ok(TerminationReport {
            pid,
            terminated: outcome.terminated,
            graceful: outcome.graceful,
            forced: outcome.forced,
            already_exited: outcome.already_exited,
            target_path: rec.target_path,
            message: outcome.detail,
        })
    }

    fn record_path(&self, pid: u32) -> PathBuf {
        self.dir.join(format!("{}.rec", pid))
    }
}

/// Compares recorded and live OS process identities while accounting for legitimate in-place
/// `execve()` transitions from OS sandbox wrappers (`/usr/bin/sandbox-exec` on macOS and
/// `bwrap` on Linux) when the immutable kernel process start timestamp matches identically.
fn identities_match(expected: &str, actual: &str, canonical_path: &str) -> bool {
    if expected.eq_ignore_ascii_case(actual) {
        return true;
    }

    let matches_target = |live_img: &str| {
        live_img == canonical_path
            || Path::new(canonical_path)
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|fname| live_img.ends_with(fname))
    };

    if let (Some(exp_rest), Some(act_rest)) = (
        expected.strip_prefix("unix-lstart:"),
        actual.strip_prefix("unix-lstart:"),
    ) {
        let exp_parts: Vec<&str> = exp_rest.split_whitespace().collect();
        let act_parts: Vec<&str> = act_rest.split_whitespace().collect();
        if exp_parts.len() >= 6 && act_parts.len() >= 6 && exp_parts[..5] == act_parts[..5] {
            let exp_img = exp_parts[5..].join(" ");
            let act_img = act_parts[5..].join(" ");
            if exp_img == "/usr/bin/sandbox-exec" && matches_target(&act_img) {
                return true;
            }
        }
    }

    if let (Some(exp_rest), Some(act_rest)) = (
        expected.strip_prefix("linux-st:"),
        actual.strip_prefix("linux-st:"),
    ) {
        if let (Some((exp_st, exp_exe)), Some((act_st, act_exe))) =
            (exp_rest.split_once(':'), act_rest.split_once(':'))
        {
            if exp_st == act_st
                && (exp_exe.ends_with("/bwrap") || exp_exe == "<unreadable>")
                && matches_target(act_exe)
            {
                return true;
            }
        }
    }

    false
}

pub fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn escape_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

fn unescape_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn serialize_record(rec: &ManagedProcessRecord) -> String {
    let mut s = String::new();
    s.push_str(&format!("pid={}\n", rec.pid));
    s.push_str(&format!("target_path={}\n", escape_field(&rec.target_path)));
    s.push_str(&format!(
        "canonical_path={}\n",
        escape_field(&rec.canonical_path)
    ));
    s.push_str(&format!("runtime_id={}\n", escape_field(&rec.runtime_id)));
    s.push_str(&format!("state={}\n", rec.state.as_str()));
    s.push_str(&format!(
        "sandbox_enforcement={}\n",
        rec.sandbox_enforcement.as_str()
    ));
    if let Some(code) = rec.exit_code {
        s.push_str(&format!("exit_code={}\n", code));
    }
    if let Some(ref wd) = rec.working_dir {
        s.push_str(&format!("working_dir={}\n", escape_field(wd)));
    }
    if let Some(ref ident) = rec.os_process_identity {
        s.push_str(&format!("os_process_identity={}\n", escape_field(ident)));
    }
    s.push_str(&format!("started_at_unix_ms={}\n", rec.started_at_unix_ms));
    s.push_str(&format!("updated_at_unix_ms={}\n", rec.updated_at_unix_ms));
    for arg in &rec.args {
        s.push_str(&format!("arg={}\n", escape_field(arg)));
    }
    s
}

fn deserialize_record(text: &str) -> Option<ManagedProcessRecord> {
    let mut map = BTreeMap::new();
    let mut args = Vec::new();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if k == "arg" {
            args.push(unescape_field(v));
        } else {
            map.insert(k, unescape_field(v));
        }
    }
    let pid: u32 = map.get("pid")?.parse().ok()?;
    let sandbox_enforcement = match map.get("sandbox_enforcement").map(String::as_str) {
        Some("full") => SandboxEnforcementLevel::Full,
        Some("partial") => SandboxEnforcementLevel::Partial,
        _ => SandboxEnforcementLevel::None,
    };
    Some(ManagedProcessRecord {
        pid,
        target_path: map.get("target_path")?.clone(),
        canonical_path: map.get("canonical_path")?.clone(),
        args,
        working_dir: map.get("working_dir").cloned(),
        runtime_id: map.get("runtime_id")?.clone(),
        state: ProcessState::from_str_lossy(map.get("state")?.as_str()),
        exit_code: map.get("exit_code").and_then(|v| v.parse().ok()),
        started_at_unix_ms: map
            .get("started_at_unix_ms")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
        updated_at_unix_ms: map
            .get("updated_at_unix_ms")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
        memory_rss_kib: None,
        os_process_identity: map.get("os_process_identity").cloned(),
        sandbox_enforcement,
    })
}
