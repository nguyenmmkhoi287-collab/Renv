use std::path::PathBuf;

use renv_common::json::{JsonObjectWriter, ToJson};
use renv_common::{
    ApplicationAnalysis, CompatibilityStatus, DiscoveredRuntime, Ecosystem, ExecutionPlan,
    HostEnvironment, ProbedTool, ProcessState, Result, SandboxStatusReport,
};
use renv_sandbox::SandboxPolicy;

use crate::process::{DEFAULT_MAX_CAPTURE_BYTES, ProcessRegistryStore};

/// Static metadata describing a Renv compatibility runtime module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleDescriptor {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub status: CompatibilityStatus,
    pub ecosystems: Vec<Ecosystem>,
    pub external_backends: Vec<String>,
    pub license_boundary: String,
}

impl ToJson for ModuleDescriptor {
    fn write_json(&self, out: &mut String) {
        let mut obj = JsonObjectWriter::new(out);
        obj.field("id", &self.id);
        obj.field("name", &self.name);
        obj.field("version", &self.version);
        obj.field("description", &self.description);
        obj.field("status", &self.status);
        obj.field("status_label", self.status.display_label());
        obj.field("ecosystems", &self.ecosystems);
        obj.field("external_backends", &self.external_backends);
        obj.field("license_boundary", &self.license_boundary);
        obj.finish();
    }
}

/// Result of probing whether a module's dependencies exist on the current host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleAvailability {
    pub available_on_host: bool,
    pub ready_to_execute_in_r0: bool,
    pub detected_tools: Vec<ProbedTool>,
    pub notes: String,
}

impl ToJson for ModuleAvailability {
    fn write_json(&self, out: &mut String) {
        let mut obj = JsonObjectWriter::new(out);
        obj.field("available_on_host", &self.available_on_host);
        obj.field("ready_to_execute_in_r0", &self.ready_to_execute_in_r0);
        obj.field("detected_tools", &self.detected_tools);
        obj.field("notes", &self.notes);
        obj.finish();
    }
}

/// Request parameters for executing an analyzed application.
#[derive(Debug, Clone)]
pub struct ExecutionRequest {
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
    pub dry_run: bool,
    /// Optional SHA-256 hex digest of the target binary verified immediately before spawn (VULN-01).
    pub expected_sha256: Option<String>,
    /// Explicit OS sandbox policy applied to the launched process.
    pub sandbox_policy: SandboxPolicy,
    pub process_store: Option<ProcessRegistryStore>,
    /// Renv user-private state root (used by compatibility adapters such as Wine for isolated prefixes).
    pub state_root: Option<PathBuf>,
    /// Operationally verified runtime record supplied by the planner (e.g., Wine on Linux x86_64).
    pub discovered_runtime: Option<DiscoveredRuntime>,
    /// Host environment context for adapter dispatch.
    pub host: Option<HostEnvironment>,
}

impl ExecutionRequest {
    pub fn simple(target_path: PathBuf, args: Vec<String>, dry_run: bool) -> Self {
        Self {
            target_path,
            args,
            working_dir: None,
            env_vars: Vec::new(),
            clear_env: false,
            strip_dangerous_env: true,
            capture_output: false,
            max_capture_bytes: DEFAULT_MAX_CAPTURE_BYTES,
            detach: false,
            timeout_ms: None,
            dry_run,
            expected_sha256: None,
            sandbox_policy: SandboxPolicy::default(),
            process_store: None,
            state_root: None,
            discovered_runtime: None,
            host: None,
        }
    }
}

/// Outcome of an execution attempt, detached launch, or dry-run preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionResult {
    pub executed: bool,
    pub detached: bool,
    pub pid: Option<u32>,
    pub state: ProcessState,
    pub exit_code: Option<i32>,
    pub stdout: Option<String>,
    pub stderr: Option<String>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub duration_ms: u64,
    pub command_preview: String,
    pub runtime_executable: Option<String>,
    pub sandbox_report: SandboxStatusReport,
    pub message: String,
}

impl ToJson for ExecutionResult {
    fn write_json(&self, out: &mut String) {
        let mut obj = JsonObjectWriter::new(out);
        obj.field("executed", &self.executed);
        obj.field("detached", &self.detached);
        obj.field("pid", &self.pid);
        obj.field("state", &self.state);
        obj.field("exit_code", &self.exit_code);
        obj.field("stdout", &self.stdout);
        obj.field("stderr", &self.stderr);
        obj.field("stdout_truncated", &self.stdout_truncated);
        obj.field("stderr_truncated", &self.stderr_truncated);
        obj.field("duration_ms", &self.duration_ms);
        obj.field("command_preview", &self.command_preview);
        obj.field("runtime_executable", &self.runtime_executable);
        obj.field("sandbox_report", &self.sandbox_report);
        obj.field("message", &self.message);
        obj.finish();
    }
}

/// Core interface implemented by every Renv compatibility runtime module.
pub trait RuntimeModule: Send + Sync + std::fmt::Debug {
    fn descriptor(&self) -> ModuleDescriptor;

    fn probe(&self, host: &HostEnvironment) -> ModuleAvailability;

    fn plan(
        &self,
        analysis: &ApplicationAnalysis,
        host: &HostEnvironment,
    ) -> Option<ExecutionPlan>;

    fn execute(
        &self,
        analysis: &ApplicationAnalysis,
        plan: &ExecutionPlan,
        request: &ExecutionRequest,
    ) -> Result<ExecutionResult>;
}
