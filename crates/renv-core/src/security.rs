//! Pre-execution security policy evaluation, path & symlink validation, hardened runtime
//! executable verification, and explicit trust classification for Renv R2.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use renv_common::{
    ApplicationAnalysis, CompatibilityStatus, DetectionConfidence, ExecutionPlan, RenvError,
    Result, SecurityAssessment, SecurityFinding, SecurityRiskLevel, TrustStatus,
};
use renv_runtime::platform;

/// Configurable security policy controlling execution admission and confirmation.
#[derive(Debug, Clone)]
pub struct SecurityPolicy {
    /// Block execution when filename extension contradicts detected binary content.
    pub block_extension_mismatch: bool,
    /// Block execution when target path (or any ancestor directory) is a symlink/NTFS junction (default false: warn & resolve).
    pub block_symlinks: bool,
    /// Fail closed and refuse execution when the audit log cannot be written (R2.1-09).
    pub fail_closed_on_audit_error: bool,
    /// Block execution when no embedded signature tag is detected.
    pub require_code_signature: bool,
    /// Allow native and verified-adapter execution when permitted by trust & confirmation checks.
    pub allow_native_execution: bool,
    /// Require explicit user confirmation before executing untrusted or unverified binaries.
    pub require_confirmation_for_untrusted: bool,
    /// Optional SHA-256 hex allowlist of pre-trusted executables that do not require prompting.
    pub trusted_sha256: HashSet<String>,
}

impl Default for SecurityPolicy {
    fn default() -> Self {
        Self {
            block_extension_mismatch: true,
            block_symlinks: false,
            fail_closed_on_audit_error: false,
            require_code_signature: false,
            allow_native_execution: true,
            require_confirmation_for_untrusted: true,
            trusted_sha256: HashSet::new(),
        }
    }
}

/// Validated target path with explicit symlink detection metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedTargetPath {
    pub canonical: PathBuf,
    pub is_symlink: bool,
}

/// Validates a target application path before inspection or execution, reporting whether
/// the requested path was a symbolic link.
pub fn validate_target_path_detailed(path: &Path) -> Result<ValidatedTargetPath> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() {
        return Err(RenvError::InvalidPath {
            path: path.to_path_buf(),
            reason: "path is empty".to_string(),
        });
    }
    if raw.contains('\0') {
        return Err(RenvError::InvalidPath {
            path: path.to_path_buf(),
            reason: "path contains an embedded NUL byte".to_string(),
        });
    }

    let sym_meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(RenvError::FileNotFound(path.to_path_buf()));
        }
        Err(e) => return Err(RenvError::io(path, e)),
    };
    // R2.1-06: Detect BOTH leaf symlinks/reparse points AND ancestor symlinks/Windows junctions!
    let is_symlink = platform::is_symlink_or_reparse_point(&sym_meta)
        || platform::path_has_symlink_or_reparse_component(path);

    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(RenvError::FileNotFound(path.to_path_buf()));
        }
        Err(e) => return Err(RenvError::io(path, e)),
    };
    if meta.is_dir() {
        return Err(RenvError::IsDirectory(path.to_path_buf()));
    }
    if !meta.is_file() {
        return Err(RenvError::InvalidPath {
            path: path.to_path_buf(),
            reason: "target is not a regular file".to_string(),
        });
    }

    let canonical = fs::canonicalize(path).map_err(|e| RenvError::InvalidPath {
        path: path.to_path_buf(),
        reason: format!("cannot canonicalize path: {}", e),
    })?;

    Ok(ValidatedTargetPath {
        canonical,
        is_symlink,
    })
}

/// Backward-compatible path validator returning the canonicalized target file path.
pub fn validate_target_path(path: &Path) -> Result<PathBuf> {
    Ok(validate_target_path_detailed(path)?.canonical)
}

/// Verifies a runtime executable's filesystem safety before invocation (hardened for VULN-05).
pub fn verify_runtime_executable(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(RenvError::SecurityPolicyDenied {
            reason: format!(
                "runtime executable path '{}' must be absolute (relative PATH/CWD binaries are rejected)",
                path.display()
            ),
        });
    }
    if let Some(orig_parent) = path.parent() {
        if platform::is_dir_world_writable_unsticky(orig_parent) {
            return Err(RenvError::SecurityPolicyDenied {
                reason: format!(
                    "runtime executable '{}' resides in a world-writable non-sticky directory",
                    path.display()
                ),
            });
        }
    }
    let canonical = validate_target_path(path)?;
    if !platform::has_execute_permission(&canonical) {
        return Err(RenvError::SecurityPolicyDenied {
            reason: format!(
                "runtime executable '{}' lacks execute permission",
                canonical.display()
            ),
        });
    }
    if platform::is_world_writable(&canonical) {
        return Err(RenvError::SecurityPolicyDenied {
            reason: format!(
                "runtime executable '{}' is world-writable and untrusted",
                canonical.display()
            ),
        });
    }
    let mut cur = canonical.parent();
    while let Some(dir) = cur {
        if platform::is_dir_world_writable_unsticky(dir) {
            return Err(RenvError::SecurityPolicyDenied {
                reason: format!(
                    "runtime executable '{}' resides under a world-writable non-sticky directory '{}'",
                    canonical.display(),
                    dir.display()
                ),
            });
        }
        cur = dir.parent();
    }
    Ok(canonical)
}

/// Backward-compatible security assessment entry point.
pub fn assess_security(
    analysis: &ApplicationAnalysis,
    plan: &ExecutionPlan,
    policy: &SecurityPolicy,
) -> SecurityAssessment {
    assess_security_with_symlink(analysis, plan, policy, false)
}

/// Evaluates static security risks, symlink status, and trust classification before execution.
pub fn assess_security_with_symlink(
    analysis: &ApplicationAnalysis,
    plan: &ExecutionPlan,
    policy: &SecurityPolicy,
    is_symlink: bool,
) -> SecurityAssessment {
    let mut findings = Vec::new();
    let mut max_risk = SecurityRiskLevel::Low;

    let mut push_finding = |code: &str, severity: SecurityRiskLevel, message: String| {
        if severity > max_risk {
            max_risk = severity;
        }
        findings.push(SecurityFinding {
            code: code.to_string(),
            severity,
            message,
        });
    };

    if analysis.kernel_or_driver_binary {
        push_finding(
            "SEC-001",
            SecurityRiskLevel::Blocked,
            "Target is a kernel-mode driver or firmware binary and is blocked from user-space execution."
                .to_string(),
        );
    }

    if analysis.drm_or_encrypted {
        push_finding(
            "SEC-002",
            SecurityRiskLevel::Blocked,
            "Target binary is DRM-encrypted (e.g., FairPlay); cannot be inspected cleanly or executed."
                .to_string(),
        );
    }

    if analysis.extension_mismatch {
        let sev = if policy.block_extension_mismatch {
            SecurityRiskLevel::Blocked
        } else {
            SecurityRiskLevel::High
        };
        push_finding(
            "SEC-003",
            sev,
            "Filename extension contradicts actual binary content (possible masquerading)."
                .to_string(),
        );
    }

    if analysis.confidence == DetectionConfidence::Heuristic {
        push_finding(
            "SEC-004",
            SecurityRiskLevel::Medium,
            "Format identified via text heuristics without a definitive binary header.".to_string(),
        );
    }

    if analysis.signed_indicator == Some(false) {
        let sev = if policy.require_code_signature {
            SecurityRiskLevel::Blocked
        } else {
            SecurityRiskLevel::Low
        };
        push_finding(
            "SEC-005",
            sev,
            "No embedded code signature structure was detected (R2 does not perform cryptographic PKI chain validation)."
                .to_string(),
        );
    }

    if analysis.executable_permission == Some(false) {
        push_finding(
            "SEC-007",
            SecurityRiskLevel::Medium,
            "Target file does not have OS execute permission set.".to_string(),
        );
    }

    if is_symlink {
        let sev = if policy.block_symlinks {
            SecurityRiskLevel::Blocked
        } else {
            SecurityRiskLevel::Medium
        };
        push_finding(
            "SEC-009",
            sev,
            "Target path is a symbolic link; canonicalized destination will be hash-verified immediately prior to spawn."
                .to_string(),
        );
    }

    if plan.executable_now && plan.status == CompatibilityStatus::Implemented {
        push_finding(
            "SEC-006",
            SecurityRiskLevel::Low,
            "R2 applies OS sandbox controls per SandboxPolicy (`renv sandbox`) and re-verifies SHA-256 prior to launch; explicit confirmation is required for untrusted applications."
                .to_string(),
        );
    }

    let is_allowlisted = analysis
        .sha256
        .as_ref()
        .is_some_and(|h| policy.trusted_sha256.contains(h));

    let trust_status = if max_risk == SecurityRiskLevel::Blocked {
        TrustStatus::Blocked
    } else if is_allowlisted {
        TrustStatus::Trusted
    } else if analysis.signed_indicator == Some(true)
        && analysis.confidence == DetectionConfidence::Definitive
    {
        TrustStatus::Unverified
    } else {
        TrustStatus::Untrusted
    };

    let requires_confirmation =
        policy.require_confirmation_for_untrusted && trust_status != TrustStatus::Trusted;

    let execution_allowed_by_policy = max_risk != SecurityRiskLevel::Blocked
        && policy.allow_native_execution
        && plan.executable_now
        && plan.status == CompatibilityStatus::Implemented;

    SecurityAssessment {
        risk_level: max_risk,
        trust_status,
        requires_confirmation,
        execution_allowed_by_policy,
        findings,
    }
}
