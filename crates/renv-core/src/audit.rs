//! Hardened append-only structured JSON-Lines execution audit logging.
//!
//! Phase 1 audit fixes (VULN-02 & VULN-06):
//! - Uses user-private state root (`default_user_state_root()`) instead of world-writable `/tmp`.
//! - Enforces `0o700` parent directory and `0o600` log file permissions on Unix.
//! - Rejects symlinked log paths to prevent symlink clobber / write redirection attacks.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use renv_common::json::ToJson;
use renv_common::{ExecutionLogEntry, Result};
use renv_runtime::platform;

/// Structured execution audit log writer.
#[derive(Debug, Clone)]
pub struct ExecutionLogger {
    log_path: PathBuf,
}

impl ExecutionLogger {
    pub fn default_logger() -> Self {
        Self::new(
            platform::default_user_state_root()
                .join("logs")
                .join("execution.jsonl"),
        )
    }

    pub fn new(log_path: PathBuf) -> Self {
        Self { log_path }
    }

    pub fn path(&self) -> &Path {
        &self.log_path
    }

    /// Validates before spawning that the audit log parent directory and log file are not
    /// symlinks/reparse points and can be opened for append (R2.1-09).
    pub fn preflight_check(&self) -> Result<()> {
        if let Some(parent) = self.log_path.parent() {
            platform::ensure_private_dir(parent)?;
        }
        platform::reject_if_symlink(&self.log_path)?;
        let _file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)?;
        let _ = platform::restrict_private_file(&self.log_path);
        Ok(())
    }

    /// Appends one JSON-Line entry to the execution audit log with symlink and permission hardening.
    pub fn record(&self, entry: &ExecutionLogEntry) -> Result<()> {
        if let Some(parent) = self.log_path.parent() {
            platform::ensure_private_dir(parent)?;
        }
        platform::reject_if_symlink(&self.log_path)?;

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)?;
        let _ = platform::restrict_private_file(&self.log_path);

        let line = entry.to_json_string();
        writeln!(file, "{}", line)?;
        file.flush()?;
        Ok(())
    }
}
