//! Stable RuntimeAdapter interface (Phase 4) covering Wine, Proton, QEMU, FEX, Box64,
//! Box86, and Android runtime candidates.
//!
//! Wine (`adapters/wine.rs`) is fully implemented for Linux x86_64 -> Windows x86_64/x86.
//! Other adapters provide genuine discovery, compatibility assessment, and real prerequisite
//! validation while remaining explicitly unavailable for execution until implemented.

pub mod others;
pub mod wine;

use std::path::PathBuf;

use renv_common::{
    ApplicationAnalysis, DiscoveredRuntime, Ecosystem, HostEnvironment, HostOs, Result,
};

pub use others::{
    AndroidAdapter, Box64Adapter, Box86Adapter, FexAdapter, ProtonAdapter, QemuAdapter,
};
pub use wine::WineAdapter;

/// Honest compatibility assessment returned by a `RuntimeAdapter`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdapterCompatibility {
    /// Adapter is implemented, runtime is operationally verified, and target can launch now.
    Ready {
        with_limitations: Vec<String>,
    },
    /// Target fits this adapter on this host, but the runtime is missing or failed verification.
    RuntimeUnavailable {
        reason: String,
    },
    /// Adapter interface is defined and runtime may exist, but execution is not implemented in R2.
    AdapterNotImplemented {
        reason: String,
    },
    /// Target OS, architecture, or ABI is incompatible with this adapter on this host.
    Incompatible {
        reason: String,
    },
}

/// Request passed to `RuntimeAdapter::prepare_launch`.
#[derive(Debug, Clone)]
pub struct AdapterLaunchRequest {
    pub target_canonical_path: PathBuf,
    pub target_sha256: Option<String>,
    pub args: Vec<String>,
    pub working_dir: Option<PathBuf>,
    pub env_vars: Vec<(String, String)>,
    pub state_root: PathBuf,
}

/// Fully resolved, shell-free OS command prepared by a `RuntimeAdapter` for sandboxed launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedRuntimeCommand {
    pub adapter_id: String,
    pub runtime_executable: PathBuf,
    pub runtime_args: Vec<String>,
    pub env_vars: Vec<(String, String)>,
    pub working_dir: Option<PathBuf>,
    /// Extra read-only paths required by the runtime inside a restricted filesystem sandbox.
    pub sandbox_read_only_paths: Vec<PathBuf>,
    /// Extra read-write paths required by the runtime inside a restricted filesystem sandbox
    /// (e.g., an isolated Renv-managed `WINEPREFIX`).
    pub sandbox_read_write_paths: Vec<PathBuf>,
    pub notes: Vec<String>,
}

/// Stable compatibility runtime adapter contract.
pub trait RuntimeAdapter: Send + Sync + std::fmt::Debug {
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    fn is_execution_implemented(&self) -> bool;
    fn supports_host_os(&self, os: &HostOs) -> bool;
    fn supported_ecosystems(&self) -> &'static [Ecosystem];

    /// Discovers and operationally verifies the external runtime without installing anything.
    fn discover(&self, host: &HostEnvironment) -> DiscoveredRuntime;

    /// Evaluates whether this adapter can execute `analysis` given live discovery state `runtime`.
    fn evaluate(
        &self,
        analysis: &ApplicationAnalysis,
        host: &HostEnvironment,
        runtime: &DiscoveredRuntime,
    ) -> AdapterCompatibility;

    /// Prepares a verified, shell-free command to launch `analysis` through this runtime.
    fn prepare_launch(
        &self,
        analysis: &ApplicationAnalysis,
        host: &HostEnvironment,
        runtime: &DiscoveredRuntime,
        request: &AdapterLaunchRequest,
    ) -> Result<PreparedRuntimeCommand>;
}

/// Registry holding all Phase 4 runtime adapters.
#[derive(Debug)]
pub struct AdapterRegistry {
    adapters: Vec<Box<dyn RuntimeAdapter>>,
}

impl Default for AdapterRegistry {
    fn default() -> Self {
        Self::with_builtin_adapters()
    }
}

impl AdapterRegistry {
    pub fn with_builtin_adapters() -> Self {
        Self {
            adapters: vec![
                Box::new(WineAdapter),
                Box::new(ProtonAdapter),
                Box::new(QemuAdapter),
                Box::new(FexAdapter),
                Box::new(Box64Adapter),
                Box::new(Box86Adapter),
                Box::new(AndroidAdapter),
            ],
        }
    }

    pub fn adapters(&self) -> &[Box<dyn RuntimeAdapter>] {
        &self.adapters
    }

    pub fn get(&self, id: &str) -> Option<&dyn RuntimeAdapter> {
        self.adapters
            .iter()
            .find(|a| a.id().eq_ignore_ascii_case(id))
            .map(|b| b.as_ref())
    }
}
