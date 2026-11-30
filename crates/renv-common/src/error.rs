use std::fmt;
use std::io;
use std::path::PathBuf;

/// Convenient result alias for Renv crates.
pub type Result<T> = std::result::Result<T, RenvError>;

/// Unified error type across Renv crates.
#[derive(Debug)]
pub enum RenvError {
    /// Target path does not exist or is not a regular readable file.
    FileNotFound(PathBuf),
    /// Target path is a directory where a file was expected.
    IsDirectory(PathBuf),
    /// Target path failed safety or canonicalization validation.
    InvalidPath {
        path: PathBuf,
        reason: String,
    },
    /// Underlying I/O error.
    Io {
        path: Option<PathBuf>,
        source: io::Error,
    },
    /// Malformed or truncated binary structure encountered during inspection.
    InvalidFormat {
        format: &'static str,
        detail: String,
    },
    /// Execution refused because no verified, implemented runtime supports this target.
    UnsupportedExecution {
        reason: String,
        required_module: Option<String>,
    },
    /// Execution blocked by security policy.
    SecurityPolicyDenied {
        reason: String,
    },
    /// Untrusted or unverified application requires explicit user confirmation before execution.
    ConfirmationRequired {
        path: PathBuf,
        trust_status: String,
        reason: String,
    },
    /// Tracked process ID was not found in the Renv process registry.
    ProcessNotFound(u32),
    /// OS process control or termination operation failed.
    ProcessControlFailed {
        pid: u32,
        detail: String,
    },
    /// Runtime execution failed after spawning.
    ExecutionFailed {
        detail: String,
    },
    /// Required sandbox protection could not be enforced in strict mode.
    SandboxUnsupported {
        reason: String,
        missing_protections: Vec<String>,
    },
    /// Invalid CLI invocation or configuration argument.
    InvalidArgument(String),
}

impl RenvError {
    pub fn io(path: impl Into<PathBuf>, source: io::Error) -> Self {
        Self::Io {
            path: Some(path.into()),
            source,
        }
    }
}

impl fmt::Display for RenvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FileNotFound(path) => write!(f, "file not found: {}", path.display()),
            Self::IsDirectory(path) => {
                write!(f, "path is a directory, not a file: {}", path.display())
            }
            Self::InvalidPath { path, reason } => {
                write!(f, "invalid path '{}': {}", path.display(), reason)
            }
            Self::Io {
                path: Some(path),
                source,
            } => write!(f, "I/O error reading '{}': {}", path.display(), source),
            Self::Io { path: None, source } => write!(f, "I/O error: {}", source),
            Self::InvalidFormat { format, detail } => {
                write!(f, "invalid {} structure: {}", format, detail)
            }
            Self::UnsupportedExecution {
                reason,
                required_module,
            } => {
                write!(f, "execution unsupported: {}", reason)?;
                if let Some(module) = required_module {
                    write!(f, " (required module: {})", module)?;
                }
                Ok(())
            }
            Self::SecurityPolicyDenied { reason } => {
                write!(f, "blocked by security policy: {}", reason)
            }
            Self::ConfirmationRequired {
                path,
                trust_status,
                reason,
            } => write!(
                f,
                "explicit execution confirmation required for '{}' [trust: {}]: {}",
                path.display(),
                trust_status,
                reason
            ),
            Self::ProcessNotFound(pid) => {
                write!(f, "tracked process PID {} not found in Renv registry", pid)
            }
            Self::ProcessControlFailed { pid, detail } => {
                write!(f, "process control failed for PID {}: {}", pid, detail)
            }
            Self::ExecutionFailed { detail } => write!(f, "execution failed: {}", detail),
            Self::SandboxUnsupported {
                reason,
                missing_protections,
            } => write!(
                f,
                "sandbox requirement not satisfied: {} (missing: {})",
                reason,
                missing_protections.join(", ")
            ),
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {}", msg),
        }
    }
}

impl std::error::Error for RenvError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl From<io::Error> for RenvError {
    fn from(source: io::Error) -> Self {
        Self::Io { path: None, source }
    }
}
