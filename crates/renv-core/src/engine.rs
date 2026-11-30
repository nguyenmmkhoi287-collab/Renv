//! Renv Core Engine: coordinates host probing, content detection, parallel & cached runtime
//! discovery, Phase 4 compatibility adapters (Wine), Phase 5 five-state strategy planning,
//! OS sandboxing, dependency diagnostics, TOCTOU-protected execution admission, and hardened
//! audit logging.

use std::path::{Path, PathBuf};
use std::time::Duration;

use renv_common::json::{JsonObjectWriter, ToJson};
use renv_common::{
    ApplicationAnalysis, Architecture, DiagnosticReport, DiscoveredRuntime, Ecosystem,
    ExecutionLogEntry, ExecutionPlan, HostEnvironment, HostOs, ManagedProcessRecord, RenvError,
    Result, SandboxEnforcementLevel, SecurityAssessment, TrustStatus,
};
use renv_detect::{InspectOptions, inspect_file};
use renv_runtime::platform;
use renv_runtime::process::{
    DEFAULT_MAX_CAPTURE_BYTES, NativeSpawnOptions, ProcessHandle, ProcessRegistryStore,
    TerminationReport, unix_now_ms,
};
use renv_runtime::registry::{ModuleSummary, PlanningContext};
use renv_runtime::{
    AdapterRegistry, ExecutionRequest, ExecutionResult, RuntimeRegistry, discover_all_runtimes,
    discover_all_runtimes_with_cache, discover_runtime_by_name,
};
use renv_sandbox::{HostSandboxCapabilities, SandboxPolicy, probe_host_sandbox};

use crate::audit::ExecutionLogger;
use crate::diagnostics::diagnose_application;
use crate::host::detect_host;
use crate::security::{
    SecurityPolicy, assess_security, assess_security_with_symlink, validate_target_path_detailed,
};

/// Complete diagnostic report returned by `RenvEngine::inspect`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectionReport {
    pub host: HostEnvironment,
    pub application: ApplicationAnalysis,
    pub security: SecurityAssessment,
    pub execution_plan: ExecutionPlan,
}

impl ToJson for InspectionReport {
    fn write_json(&self, out: &mut String) {
        let mut obj = JsonObjectWriter::new(out);
        obj.field("host", &self.host);
        obj.field("application", &self.application);
        obj.field("security", &self.security);
        obj.field("execution_plan", &self.execution_plan);
        obj.finish();
    }
}

/// Summary of a Phase 4 compatibility adapter combined with its live discovery state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterSummary {
    pub id: String,
    pub name: String,
    pub execution_implemented: bool,
    pub supports_current_host: bool,
    pub ecosystems: Vec<Ecosystem>,
    pub discovered: DiscoveredRuntime,
}

impl ToJson for AdapterSummary {
    fn write_json(&self, out: &mut String) {
        let mut obj = JsonObjectWriter::new(out);
        obj.field("id", &self.id);
        obj.field("name", &self.name);
        obj.field("execution_implemented", &self.execution_implemented);
        obj.field("supports_current_host", &self.supports_current_host);
        obj.field("ecosystems", &self.ecosystems);
        obj.field("discovered", &self.discovered);
        obj.finish();
    }
}

/// High-level options for `RenvEngine::run_native` / `run_application` / `launch_native`.
#[derive(Debug, Clone)]
pub struct NativeRunOptions {
    pub args: Vec<String>,
    pub working_dir: Option<PathBuf>,
    pub env_vars: Vec<(String, String)>,
    pub clear_env: bool,
    pub strip_dangerous_env: bool,
    pub capture_output: bool,
    pub max_capture_bytes: usize,
    pub detach: bool,
    pub timeout_ms: Option<u64>,
    pub dry_run: bool,
    /// Must be `true` when the user has explicitly confirmed running an untrusted/unverified app.
    pub confirmed: bool,
    /// Optional SHA-256 hex digest bound at confirmation time (VULN-01 / VULN-08 TOCTOU protection).
    pub expected_sha256: Option<String>,
    /// Explicit sandbox policy governing execution.
    pub sandbox_policy: SandboxPolicy,
}

impl Default for NativeRunOptions {
    fn default() -> Self {
        Self {
            args: Vec::new(),
            working_dir: None,
            env_vars: Vec::new(),
            clear_env: false,
            strip_dangerous_env: true,
            capture_output: false,
            max_capture_bytes: DEFAULT_MAX_CAPTURE_BYTES,
            detach: false,
            timeout_ms: None,
            dry_run: false,
            confirmed: false,
            expected_sha256: None,
            sandbox_policy: SandboxPolicy::default(),
        }
    }
}

/// Top-level Renv runtime coordinator.
#[derive(Debug)]
pub struct RenvEngine {
    host: HostEnvironment,
    registry: RuntimeRegistry,
    adapters: AdapterRegistry,
    policy: SecurityPolicy,
    state_root: PathBuf,
    process_store: ProcessRegistryStore,
    logger: ExecutionLogger,
}

impl Default for RenvEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl RenvEngine {
    pub fn new() -> Self {
        let state_root = platform::default_user_state_root();
        Self {
            host: detect_host(),
            registry: RuntimeRegistry::with_builtin_modules(),
            adapters: AdapterRegistry::with_builtin_adapters(),
            policy: SecurityPolicy::default(),
            process_store: ProcessRegistryStore::new(state_root.join("state").join("processes")),
            logger: ExecutionLogger::new(state_root.join("logs").join("execution.jsonl")),
            state_root,
        }
    }

    /// Creates an engine with a custom simulated `HostEnvironment` (useful for cross-platform tests).
    pub fn with_host(host: HostEnvironment, policy: SecurityPolicy) -> Self {
        let state_root = platform::default_user_state_root();
        Self {
            host,
            registry: RuntimeRegistry::with_builtin_modules(),
            adapters: AdapterRegistry::with_builtin_adapters(),
            policy,
            process_store: ProcessRegistryStore::new(state_root.join("state").join("processes")),
            logger: ExecutionLogger::new(state_root.join("logs").join("execution.jsonl")),
            state_root,
        }
    }

    /// Creates an engine using an isolated state directory (ideal for portable deployments & tests).
    pub fn with_state_dir(state_root: PathBuf, policy: SecurityPolicy) -> Self {
        Self {
            host: detect_host(),
            registry: RuntimeRegistry::with_builtin_modules(),
            adapters: AdapterRegistry::with_builtin_adapters(),
            policy,
            process_store: ProcessRegistryStore::new(state_root.join("state").join("processes")),
            logger: ExecutionLogger::new(state_root.join("logs").join("execution.jsonl")),
            state_root,
        }
    }

    pub fn host(&self) -> &HostEnvironment {
        &self.host
    }

    pub fn policy(&self) -> &SecurityPolicy {
        &self.policy
    }

    pub fn policy_mut(&mut self) -> &mut SecurityPolicy {
        &mut self.policy
    }

    pub fn state_root(&self) -> &Path {
        &self.state_root
    }

    pub fn process_store(&self) -> &ProcessRegistryStore {
        &self.process_store
    }

    pub fn logger(&self) -> &ExecutionLogger {
        &self.logger
    }

    pub fn adapters(&self) -> &AdapterRegistry {
        &self.adapters
    }

    pub fn list_modules(&self) -> Vec<ModuleSummary> {
        self.registry.summaries(&self.host)
    }

    /// Probes live OS sandbox capabilities available on the current host.
    pub fn probe_sandbox(&self) -> HostSandboxCapabilities {
        probe_host_sandbox()
    }

    /// Lists all Phase 4 runtime adapters with their implementation status and live discovery.
    pub fn list_adapters(&self) -> Vec<AdapterSummary> {
        let discovered_all = self.discover_runtimes();
        self.adapters
            .adapters()
            .iter()
            .map(|a| {
                let discovered = discovered_all
                    .iter()
                    .find(|d| d.id == a.id())
                    .cloned()
                    .unwrap_or_else(|| a.discover(&self.host));
                AdapterSummary {
                    id: a.id().to_string(),
                    name: a.name().to_string(),
                    execution_implemented: a.is_execution_implemented(),
                    supports_current_host: a.supports_host_os(&self.host.os),
                    ecosystems: a.supported_ecosystems().to_vec(),
                    discovered,
                }
            })
            .collect()
    }

    /// Runs parallel operational runtime discovery using the validated TTL cache.
    pub fn discover_runtimes(&self) -> Vec<DiscoveredRuntime> {
        discover_all_runtimes(&self.host)
    }

    /// Runs fresh uncached parallel operational runtime discovery across all known runtimes.
    pub fn discover_runtimes_uncached(&self) -> Vec<DiscoveredRuntime> {
        discover_all_runtimes_with_cache(&self.host, false)
    }

    /// Runs operational runtime discovery and verification for one specific runtime name/alias.
    pub fn discover_runtime(&self, name: &str) -> Option<DiscoveredRuntime> {
        discover_runtime_by_name(name, &self.host)
    }

    /// Performs read-only static inspection, security risk assessment, and execution strategy
    /// planning for `path`. Never executes the target file.
    pub fn inspect(&self, path: &Path, options: &InspectOptions) -> Result<InspectionReport> {
        let application = inspect_file(path, options)?;
        let execution_plan = self.registry.select_plan(&application, &self.host);
        let security = assess_security(&application, &execution_plan, &self.policy);

        Ok(InspectionReport {
            host: self.host.clone(),
            application,
            security,
            execution_plan,
        })
    }

    /// Selects a strict verified-only execution strategy against operationally discovered runtimes.
    pub fn plan_verified(
        &self,
        analysis: &ApplicationAnalysis,
        discovered: &[DiscoveredRuntime],
    ) -> ExecutionPlan {
        self.registry
            .select_verified_plan(analysis, &self.host, discovered)
    }

    /// Selects a Phase 5 five-state execution strategy using runtime verification, sandbox
    /// capabilities, requested sandbox policy, and dependency findings.
    pub fn plan_verified_with_context(
        &self,
        analysis: &ApplicationAnalysis,
        ctx: &PlanningContext<'_>,
    ) -> ExecutionPlan {
        self.registry
            .select_verified_plan_with_context(analysis, &self.host, ctx)
    }

    /// Runs full dependency, architecture, ABI, permission, system API, and runtime diagnostics.
    pub fn diagnose(&self, path: &Path) -> Result<DiagnosticReport> {
        let application = inspect_file(path, &InspectOptions::default())?;
        let discovered = self.discover_runtimes();
        let verified_plan = self.plan_verified(&application, &discovered);
        Ok(diagnose_application(
            &application,
            &self.host,
            &verified_plan,
            &discovered,
        ))
    }

    /// Backward-compatible R0 execution entry point.
    pub fn execute(
        &self,
        path: &Path,
        args: Vec<String>,
        dry_run: bool,
    ) -> Result<(InspectionReport, ExecutionResult)> {
        let opts = NativeRunOptions {
            args,
            dry_run,
            confirmed: false,
            ..NativeRunOptions::default()
        };
        self.run_native(path, opts)
    }

    /// Validates, confirms, sandboxes, logs, and executes a verified application (native host
    /// executable or verified compatibility backend such as Wine on Linux x86_64).
    pub fn run_application(
        &self,
        path: &Path,
        options: NativeRunOptions,
    ) -> Result<(InspectionReport, ExecutionResult)> {
        self.run_native(path, options)
    }

    /// Validates, confirms, sandboxes, logs, and runs a native or verified-compatibility
    /// executable (synchronously, detached, or dry-run).
    pub fn run_native(
        &self,
        path: &Path,
        options: NativeRunOptions,
    ) -> Result<(InspectionReport, ExecutionResult)> {
        let validated = validate_target_path_detailed(path)?;
        let canonical = validated.canonical;

        let application = inspect_file(
            &canonical,
            &InspectOptions {
                compute_sha256: !options.dry_run || options.expected_sha256.is_some(),
            },
        )?;

        let static_plan = self.registry.select_plan(&application, &self.host);
        let mut selected_runtime: Option<DiscoveredRuntime> = None;

        // If the static strategy targets the R2 Linux x86_64 Wine backend, operationally verify
        // Wine via cached parallel discovery before permitting execution.
        let execution_plan = if static_plan.module_id == "renv.windows"
            && self.host.os == HostOs::Linux
            && self.host.arch == Architecture::X86_64
            && !static_plan.requires_arch_translation
        {
            let discovered = self.discover_runtimes();
            selected_runtime = discovered.iter().find(|r| r.id == "wine").cloned();
            self.registry.select_verified_plan_with_context(
                &application,
                &self.host,
                &PlanningContext {
                    discovered_runtimes: &discovered,
                    sandbox_caps: None,
                    sandbox_policy: None,
                    missing_libraries: &[],
                },
            )
        } else {
            static_plan
        };

        let security = assess_security_with_symlink(
            &application,
            &execution_plan,
            &self.policy,
            validated.is_symlink,
        );
        let report = InspectionReport {
            host: self.host.clone(),
            application,
            security,
            execution_plan,
        };

        if let Err(err) = self.admit_execution(&canonical, &report, &options) {
            self.log_event(
                "execution-denied",
                path,
                Some(&canonical),
                &report,
                &options,
                None,
                None,
                None,
                SandboxEnforcementLevel::None,
                "none",
                "denied",
                Some(err.to_string()),
            );
            return Err(err);
        }

        // R2.1-09: Preflight audit log integrity BEFORE spawning any process.
        // Always refuse symlink/reparse-point tampering (`SecurityPolicyDenied`), and refuse any
        // audit I/O failure when `policy.fail_closed_on_audit_error` is enabled.
        if !options.dry_run {
            if let Err(audit_err) = self.logger.preflight_check() {
                let is_tamper = matches!(audit_err, RenvError::SecurityPolicyDenied { .. });
                if is_tamper || self.policy.fail_closed_on_audit_error {
                    return Err(RenvError::SecurityPolicyDenied {
                        reason: format!(
                            "[SEC-012] audit log preflight failed ('{}'): {}",
                            self.logger.path().display(),
                            audit_err
                        ),
                    });
                }
                eprintln!(
                    "renv: warning: audit log '{}' unavailable before launch: {}",
                    self.logger.path().display(),
                    audit_err
                );
            }
        }

        // Bind TOCTOU integrity digest: caller-bound digest (VULN-08) takes precedence over
        // freshly inspected digest (VULN-01).
        let bound_sha256 = options
            .expected_sha256
            .clone()
            .or_else(|| report.application.sha256.clone());

        let req = ExecutionRequest {
            target_path: canonical.clone(),
            args: options.args.clone(),
            working_dir: options.working_dir.clone(),
            env_vars: options.env_vars.clone(),
            clear_env: options.clear_env,
            strip_dangerous_env: options.strip_dangerous_env,
            capture_output: options.capture_output,
            max_capture_bytes: options.max_capture_bytes,
            detach: options.detach,
            timeout_ms: options.timeout_ms,
            dry_run: options.dry_run,
            expected_sha256: bound_sha256,
            sandbox_policy: options.sandbox_policy.clone(),
            process_store: Some(self.process_store.clone()),
            state_root: Some(self.state_root.clone()),
            discovered_runtime: selected_runtime,
            host: Some(self.host.clone()),
        };

        match self
            .registry
            .execute(&report.application, &report.execution_plan, &req)
        {
            Ok(result) => {
                let event = if options.dry_run {
                    "execution-dry-run"
                } else if result.detached {
                    "process-detached"
                } else {
                    "process-completed"
                };
                self.log_event(
                    event,
                    path,
                    Some(&canonical),
                    &report,
                    &options,
                    result.runtime_executable.clone(),
                    result.pid,
                    result.exit_code,
                    result.sandbox_report.enforcement,
                    &result.sandbox_report.backend,
                    result.state.as_str(),
                    None,
                );
                Ok((report, result))
            }
            Err(err) => {
                self.log_event(
                    "execution-failed",
                    path,
                    Some(&canonical),
                    &report,
                    &options,
                    None,
                    None,
                    None,
                    SandboxEnforcementLevel::None,
                    "none",
                    "failed",
                    Some(err.to_string()),
                );
                Err(err)
            }
        }
    }

    /// Spawns a native executable and returns a non-blocking `ProcessHandle` immediately.
    ///
    /// Enforces path validation, TOCTOU SHA-256 verification, OS sandboxing, verified-native
    /// gating, trust confirmation, and hardened audit logging.
    pub fn launch_native(
        &self,
        path: &Path,
        options: NativeRunOptions,
    ) -> Result<(InspectionReport, ProcessHandle)> {
        let validated = validate_target_path_detailed(path)?;
        let canonical = validated.canonical;

        let application = inspect_file(
            &canonical,
            &InspectOptions {
                compute_sha256: true,
            },
        )?;
        let execution_plan = self.registry.select_plan(&application, &self.host);
        let security = assess_security_with_symlink(
            &application,
            &execution_plan,
            &self.policy,
            validated.is_symlink,
        );
        let report = InspectionReport {
            host: self.host.clone(),
            application,
            security,
            execution_plan,
        };

        if let Err(err) = self.admit_execution(&canonical, &report, &options) {
            self.log_event(
                "launch-denied",
                path,
                Some(&canonical),
                &report,
                &options,
                None,
                None,
                None,
                SandboxEnforcementLevel::None,
                "none",
                "denied",
                Some(err.to_string()),
            );
            return Err(err);
        }

        if let Err(audit_err) = self.logger.preflight_check() {
            let is_tamper = matches!(audit_err, RenvError::SecurityPolicyDenied { .. });
            if is_tamper || self.policy.fail_closed_on_audit_error {
                return Err(RenvError::SecurityPolicyDenied {
                    reason: format!(
                        "[SEC-012] audit log preflight failed ('{}'): {}",
                        self.logger.path().display(),
                        audit_err
                    ),
                });
            }
            eprintln!(
                "renv: warning: audit log '{}' unavailable before launch: {}",
                self.logger.path().display(),
                audit_err
            );
        }

        let bound_sha256 = options
            .expected_sha256
            .clone()
            .or_else(|| report.application.sha256.clone());

        let spawn_opts = NativeSpawnOptions {
            target_path: canonical.clone(),
            args: options.args.clone(),
            working_dir: options.working_dir.clone(),
            env_vars: options.env_vars.clone(),
            clear_env: options.clear_env,
            strip_dangerous_env: options.strip_dangerous_env,
            capture_output: options.capture_output,
            max_capture_bytes: options.max_capture_bytes,
            detach: options.detach,
            timeout_ms: options.timeout_ms,
            expected_sha256: bound_sha256,
            sandbox_policy: options.sandbox_policy.clone(),
        };

        match ProcessHandle::spawn(
            &spawn_opts,
            &report.execution_plan.module_id,
            Some(self.process_store.clone()),
        ) {
            Ok(handle) => {
                let sb = handle.sandbox_report().clone();
                self.log_event(
                    "process-launched",
                    path,
                    Some(&canonical),
                    &report,
                    &options,
                    None,
                    Some(handle.pid()),
                    None,
                    sb.enforcement,
                    &sb.backend,
                    "running",
                    None,
                );
                Ok((report, handle))
            }
            Err(err) => {
                self.log_event(
                    "launch-failed",
                    path,
                    Some(&canonical),
                    &report,
                    &options,
                    None,
                    None,
                    None,
                    SandboxEnforcementLevel::None,
                    "none",
                    "failed",
                    Some(err.to_string()),
                );
                Err(err)
            }
        }
    }

    /// Lists all Renv-tracked processes reconciled against real live OS state.
    pub fn list_processes(&self) -> Result<Vec<ManagedProcessRecord>> {
        self.process_store.list_reconciled()
    }

    /// Terminates a Renv-tracked process gracefully after verifying OS process identity
    /// (VULN-03 PID-reuse protection), escalating to forced kill when requested.
    pub fn terminate_process(
        &self,
        pid: u32,
        grace: Duration,
        force_after_grace: bool,
    ) -> Result<TerminationReport> {
        let report = self
            .process_store
            .terminate_tracked(pid, grace, force_after_grace)?;
        if let Err(err) = self.logger.record(&ExecutionLogEntry {
            timestamp_unix_ms: unix_now_ms(),
            event: "process-terminate".to_string(),
            target_path: report.target_path.clone(),
            canonical_path: Some(report.target_path.clone()),
            sha256: None,
            trust_status: TrustStatus::Trusted,
            confirmed: true,
            dry_run: false,
            runtime_id: "renv.native".to_string(),
            runtime_executable: None,
            sandbox_enforcement: SandboxEnforcementLevel::None,
            sandbox_backend: "none".to_string(),
            args: Vec::new(),
            working_dir: None,
            pid: Some(pid),
            exit_code: None,
            outcome: if report.terminated {
                "terminated".to_string()
            } else {
                "still-running".to_string()
            },
            error: if report.terminated {
                None
            } else {
                Some(report.message.clone())
            },
        }) {
            eprintln!(
                "renv: warning: failed to append execution audit log '{}': {}",
                self.logger.path().display(),
                err
            );
        }
        Ok(report)
    }

    fn admit_execution(
        &self,
        canonical: &Path,
        report: &InspectionReport,
        options: &NativeRunOptions,
    ) -> Result<()> {
        if !report.execution_plan.executable_now {
            return Err(RenvError::UnsupportedExecution {
                reason: format!(
                    "{} [status: {}, planner: {}]",
                    report.execution_plan.rationale,
                    report.execution_plan.status.display_label(),
                    report.execution_plan.planner_outcome.display_label()
                ),
                required_module: Some(report.execution_plan.module_id.clone()),
            });
        }

        if !report.security.execution_allowed_by_policy {
            let reason = report
                .security
                .findings
                .iter()
                .map(|f| format!("[{}] {}", f.code, f.message))
                .collect::<Vec<_>>()
                .join("; ");
            return Err(RenvError::SecurityPolicyDenied { reason });
        }

        if !options.dry_run && report.security.requires_confirmation && !options.confirmed {
            return Err(RenvError::ConfirmationRequired {
                path: canonical.to_path_buf(),
                trust_status: report.security.trust_status.as_str().to_string(),
                reason: "pass --yes (or confirm interactively) to execute an untrusted/unverified application"
                    .to_string(),
            });
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn log_event(
        &self,
        event: &str,
        path: &Path,
        canonical: Option<&Path>,
        report: &InspectionReport,
        options: &NativeRunOptions,
        runtime_executable: Option<String>,
        pid: Option<u32>,
        exit_code: Option<i32>,
        sandbox_enforcement: SandboxEnforcementLevel,
        sandbox_backend: &str,
        outcome: &str,
        error: Option<String>,
    ) {
        if let Err(err) = self.logger.record(&ExecutionLogEntry {
            timestamp_unix_ms: unix_now_ms(),
            event: event.to_string(),
            target_path: path.to_string_lossy().into_owned(),
            canonical_path: canonical.map(|p| p.to_string_lossy().into_owned()),
            sha256: report.application.sha256.clone(),
            trust_status: report.security.trust_status,
            confirmed: options.confirmed,
            dry_run: options.dry_run,
            runtime_id: report.execution_plan.module_id.clone(),
            runtime_executable,
            sandbox_enforcement,
            sandbox_backend: sandbox_backend.to_string(),
            args: options.args.clone(),
            working_dir: options
                .working_dir
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            pid,
            exit_code,
            outcome: outcome.to_string(),
            error,
        }) {
            eprintln!(
                "renv: warning: failed to append execution audit log '{}': {}",
                self.logger.path().display(),
                err
            );
        }
    }
}
