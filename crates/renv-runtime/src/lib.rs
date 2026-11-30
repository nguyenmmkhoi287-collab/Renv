//! Modular runtime interface definitions, Phase 4 compatibility adapters (Wine implemented;
//! Proton/QEMU/FEX/Box64/Box86/Android defined with honest refusal), operational runtime
//! discovery with parallel probing & TTL caching, platform-isolated process lifecycle management,
//! and Phase 5 five-state verified strategy planning.

pub mod adapters;
pub mod discovery;
pub mod modules;
pub mod platform;
pub mod process;
pub mod registry;
pub mod traits;

pub use adapters::{
    AdapterCompatibility, AdapterLaunchRequest, AdapterRegistry, AndroidAdapter, Box64Adapter,
    Box86Adapter, FexAdapter, PreparedRuntimeCommand, ProtonAdapter, QemuAdapter, RuntimeAdapter,
    WineAdapter,
};
pub use discovery::{
    KNOWN_RUNTIME_IDS, clear_discovery_cache, discover_all_runtimes,
    discover_all_runtimes_parallel, discover_all_runtimes_sequential,
    discover_all_runtimes_with_cache, discover_runtime_by_name,
};
pub use process::{
    DEFAULT_MAX_CAPTURE_BYTES, NativeSpawnOptions, ProcessCompletion, ProcessHandle,
    ProcessRegistryStore, TerminationReport,
};
pub use registry::{PlanningContext, RuntimeRegistry};
pub use traits::{
    ExecutionRequest, ExecutionResult, ModuleAvailability, ModuleDescriptor, RuntimeModule,
};
