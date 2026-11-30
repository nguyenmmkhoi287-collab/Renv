//! Renv Core: host environment detection, static analysis orchestration, dependency
//! diagnostics, security policy evaluation, hardened audit logging, sandbox probing,
//! and modular runtime dispatch.

pub mod audit;
pub mod diagnostics;
pub mod engine;
pub mod host;
pub mod security;

pub use audit::ExecutionLogger;
pub use diagnostics::diagnose_application;
pub use engine::{AdapterSummary, InspectionReport, NativeRunOptions, RenvEngine};
pub use host::detect_host;
pub use security::{
    SecurityPolicy, ValidatedTargetPath, assess_security, assess_security_with_symlink,
    validate_target_path, validate_target_path_detailed, verify_runtime_executable,
};
