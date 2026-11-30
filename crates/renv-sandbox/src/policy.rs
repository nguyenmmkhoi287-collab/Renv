//! Explicit sandbox permission policies and host capability descriptions.

use std::path::PathBuf;

use renv_common::json::{JsonObjectWriter, ToJson};
use renv_common::SandboxMode;

/// Network isolation requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkPolicy {
    Allow,
    Deny,
}

impl NetworkPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

/// Filesystem access restriction policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilesystemPolicy {
    /// Inherit normal user filesystem permissions.
    Unrestricted,
    /// Restrict filesystem access strictly to system runtime paths plus explicitly granted paths.
    Restricted {
        read_only: Vec<PathBuf>,
        read_write: Vec<PathBuf>,
    },
}

/// Resource limits applied to the sandboxed process or process tree.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResourceLimits {
    /// Maximum virtual/commit memory per process in bytes.
    pub max_memory_bytes: Option<u64>,
    /// Maximum active processes inside the sandbox/job (fork-bomb guard).
    pub max_processes: Option<u32>,
    /// Maximum CPU execution time in seconds.
    pub max_cpu_time_secs: Option<u64>,
}

/// Declarative sandbox policy governing a process execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPolicy {
    pub mode: SandboxMode,
    pub filesystem: FilesystemPolicy,
    pub network: NetworkPolicy,
    pub resources: ResourceLimits,
    /// Terminate the entire child process tree when the sandbox handle closes.
    pub kill_on_close: bool,
    /// Drop elevated privileges (`CreateRestrictedToken` on Windows / `PR_SET_NO_NEW_PRIVS` on Linux).
    pub drop_privileges: bool,
    /// Attempt Windows AppContainer isolation when available.
    pub try_appcontainer: bool,
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self {
            mode: SandboxMode::BestEffort,
            filesystem: FilesystemPolicy::Unrestricted,
            network: NetworkPolicy::Allow,
            resources: ResourceLimits::default(),
            kill_on_close: true,
            drop_privileges: true,
            try_appcontainer: false,
        }
    }
}

impl SandboxPolicy {
    pub fn off() -> Self {
        Self {
            mode: SandboxMode::Off,
            kill_on_close: false,
            drop_privileges: false,
            ..Self::default()
        }
    }

    pub fn restricted_best_effort(
        read_only: Vec<PathBuf>,
        read_write: Vec<PathBuf>,
        deny_network: bool,
    ) -> Self {
        Self {
            mode: SandboxMode::BestEffort,
            filesystem: FilesystemPolicy::Restricted {
                read_only,
                read_write,
            },
            network: if deny_network {
                NetworkPolicy::Deny
            } else {
                NetworkPolicy::Allow
            },
            resources: ResourceLimits {
                max_memory_bytes: None,
                max_processes: Some(64),
                max_cpu_time_secs: None,
            },
            kill_on_close: true,
            drop_privileges: true,
            try_appcontainer: false,
        }
    }
}

/// Complete launch specification passed to `spawn_sandboxed`.
#[derive(Debug, Clone)]
pub struct SandboxedSpawnSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub working_dir: Option<PathBuf>,
    pub env_vars: Vec<(String, String)>,
    pub clear_env: bool,
    pub strip_dangerous_env: bool,
    pub capture_output: bool,
    pub detach: bool,
    /// Optional SHA-256 hex digest verified on a locked handle / open fd immediately across spawn (R2.1-01).
    pub expected_sha256: Option<String>,
    pub policy: SandboxPolicy,
}

/// Live probed sandbox mechanisms available on the current host OS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostSandboxCapabilities {
    pub os: String,
    pub supports_full_isolation: bool,
    pub available_mechanisms: Vec<String>,
    pub limitations: Vec<String>,
    pub landlock_abi_version: Option<u32>,
    pub bubblewrap_path: Option<String>,
    pub seccomp_available: bool,
    pub windows_job_objects: bool,
    pub windows_restricted_tokens: bool,
    pub windows_appcontainer_api: bool,
    pub macos_seatbelt_available: bool,
}

impl ToJson for HostSandboxCapabilities {
    fn write_json(&self, out: &mut String) {
        let mut obj = JsonObjectWriter::new(out);
        obj.field("os", &self.os);
        obj.field("supports_full_isolation", &self.supports_full_isolation);
        obj.field("available_mechanisms", &self.available_mechanisms);
        obj.field("limitations", &self.limitations);
        obj.field("landlock_abi_version", &self.landlock_abi_version);
        obj.field("bubblewrap_path", &self.bubblewrap_path);
        obj.field("seccomp_available", &self.seccomp_available);
        obj.field("windows_job_objects", &self.windows_job_objects);
        obj.field("windows_restricted_tokens", &self.windows_restricted_tokens);
        obj.field("windows_appcontainer_api", &self.windows_appcontainer_api);
        obj.field("macos_seatbelt_available", &self.macos_seatbelt_available);
        obj.finish();
    }
}
