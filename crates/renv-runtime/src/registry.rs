//! Runtime registry and Phase 5 five-state strategy planner enforcing Renv's Native-First,
//! Zero-Unnecessary-Emulation, Verified-Only execution hierarchy.

use renv_common::json::{JsonObjectWriter, ToJson};
use renv_common::{
    Abi, ApplicationAnalysis, Architecture, CompatibilityStatus, DiscoveredRuntime,
    ExecutableFormat, ExecutionPlan, ExecutionStrategyKind, HostEnvironment, HostOs,
    PlannerOutcome, RenvError, Result, RuntimeAvailabilityStatus, SandboxMode,
};
use renv_sandbox::{FilesystemPolicy, HostSandboxCapabilities, NetworkPolicy, SandboxPolicy};

use crate::adapters::{AdapterCompatibility, RuntimeAdapter, WineAdapter};
use crate::modules::{
    AndroidCompatModule, AppleCompatModule, CpuTranslationModule, DotNetRuntimeModule,
    JavaRuntimeModule, LinuxCompatModule, NativeExecutionModule, WasmRuntimeModule,
    WebRuntimeModule, WindowsCompatModule,
};
use crate::traits::{
    ExecutionRequest, ExecutionResult, ModuleAvailability, ModuleDescriptor, RuntimeModule,
};

/// Combined descriptor + live host probe status for listing modules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleSummary {
    pub descriptor: ModuleDescriptor,
    pub availability: ModuleAvailability,
}

impl ToJson for ModuleSummary {
    fn write_json(&self, out: &mut String) {
        let mut obj = JsonObjectWriter::new(out);
        obj.field("descriptor", &self.descriptor);
        obj.field("availability", &self.availability);
        obj.finish();
    }
}

/// Complete Phase 5 planning inputs combining runtime verification, sandbox capabilities,
/// requested sandbox policy, and static dependency findings.
#[derive(Debug, Clone, Default)]
pub struct PlanningContext<'a> {
    pub discovered_runtimes: &'a [DiscoveredRuntime],
    pub sandbox_caps: Option<&'a HostSandboxCapabilities>,
    pub sandbox_policy: Option<&'a SandboxPolicy>,
    pub missing_libraries: &'a [String],
}

/// Manages registered compatibility runtime modules and resolves execution plans.
#[derive(Debug)]
pub struct RuntimeRegistry {
    modules: Vec<Box<dyn RuntimeModule>>,
}

impl Default for RuntimeRegistry {
    fn default() -> Self {
        Self::with_builtin_modules()
    }
}

impl RuntimeRegistry {
    pub fn empty() -> Self {
        Self {
            modules: Vec::new(),
        }
    }

    pub fn with_builtin_modules() -> Self {
        let mut reg = Self::empty();
        reg.register(Box::new(NativeExecutionModule));
        reg.register(Box::new(WasmRuntimeModule));
        reg.register(Box::new(JavaRuntimeModule));
        reg.register(Box::new(DotNetRuntimeModule));
        reg.register(Box::new(WebRuntimeModule));
        reg.register(Box::new(WindowsCompatModule));
        reg.register(Box::new(LinuxCompatModule));
        reg.register(Box::new(CpuTranslationModule));
        reg.register(Box::new(AndroidCompatModule));
        reg.register(Box::new(AppleCompatModule));
        reg
    }

    pub fn register(&mut self, module: Box<dyn RuntimeModule>) {
        self.modules.push(module);
    }

    pub fn summaries(&self, host: &HostEnvironment) -> Vec<ModuleSummary> {
        self.modules
            .iter()
            .map(|m| ModuleSummary {
                descriptor: m.descriptor(),
                availability: m.probe(host),
            })
            .collect()
    }

    /// Selects the theoretically optimal strategy for `analysis` on `host` (fast, zero-probe;
    /// preserved for R0 backward compatibility and static `renv --info` inspection).
    pub fn select_plan(
        &self,
        analysis: &ApplicationAnalysis,
        host: &HostEnvironment,
    ) -> ExecutionPlan {
        if let Some(blocked) = hard_unsupported_plan(analysis) {
            return blocked;
        }

        let mut candidates: Vec<ExecutionPlan> = self
            .modules
            .iter()
            .filter_map(|m| m.plan(analysis, host))
            .collect();

        candidates.sort_by_key(|p| {
            let status_rank = match p.status {
                CompatibilityStatus::Implemented => 0u8,
                CompatibilityStatus::FeasiblePlanned => 1u8,
                CompatibilityStatus::Experimental => 2u8,
                CompatibilityStatus::Unsupported => 3u8,
            };
            (p.strategy as u8, status_rank)
        });

        candidates
            .into_iter()
            .next()
            .unwrap_or_else(|| no_module_plan(analysis, host))
    }

    /// R1/R2 strict verified-only strategy selection (backward-compatible wrapper).
    pub fn select_verified_plan(
        &self,
        analysis: &ApplicationAnalysis,
        host: &HostEnvironment,
        discovered: &[DiscoveredRuntime],
    ) -> ExecutionPlan {
        self.select_verified_plan_with_context(
            analysis,
            host,
            &PlanningContext {
                discovered_runtimes: discovered,
                sandbox_caps: None,
                sandbox_policy: None,
                missing_libraries: &[],
            },
        )
    }

    /// Phase 5 five-state verified strategy planner incorporating host OS/arch, guest OS/arch,
    /// ABI, runtime availability/verification, security/sandbox capabilities, and dependencies.
    ///
    /// Explicitly distinguishes:
    /// 1. `PlannerOutcome::SupportedAndVerified`
    /// 2. `PlannerOutcome::SupportedWithLimitations`
    /// 3. `PlannerOutcome::RuntimeUnavailable`
    /// 4. `PlannerOutcome::Incompatible`
    /// 5. `PlannerOutcome::Unsupported`
    ///
    /// Never silently selects an unavailable or unverified runtime.
    pub fn select_verified_plan_with_context(
        &self,
        analysis: &ApplicationAnalysis,
        host: &HostEnvironment,
        ctx: &PlanningContext<'_>,
    ) -> ExecutionPlan {
        if let Some(blocked) = hard_unsupported_plan(analysis) {
            return blocked;
        }

        // Android Bionic ELF on desktop Linux is ABI-incompatible with glibc/musl host loader.
        if host.os == HostOs::Linux && analysis.abi == Abi::AndroidBionic {
            return ExecutionPlan {
                strategy: ExecutionStrategyKind::Unsupported,
                status: CompatibilityStatus::Unsupported,
                planner_outcome: PlannerOutcome::Incompatible,
                module_id: "renv.core".to_string(),
                module_name: "None (ABI Incompatible)".to_string(),
                can_execute_in_r0: false,
                executable_now: false,
                verified_runtime_status: RuntimeAvailabilityStatus::Unavailable,
                requires_os_translation: true,
                requires_arch_translation: !analysis
                    .architectures
                    .iter()
                    .any(|a| a.natively_runs_on(host.arch, &host.os)),
                recommended_backends: vec!["Waydroid (Android Bionic container)".to_string()],
                detected_host_backends: Vec::new(),
                rationale: "Binary links against Android Bionic (/system/bin/linker) and is ABI-incompatible with desktop Linux glibc/musl.".to_string(),
                limitations: vec!["Run inside an Android runtime container rather than launching natively.".to_string()],
            };
        }

        let mut candidates: Vec<ExecutionPlan> = self
            .modules
            .iter()
            .filter_map(|m| m.plan(analysis, host))
            .collect();

        candidates.sort_by_key(|p| p.strategy as u8);

        let mut rejected_notes = Vec::new();
        let mut recommended_missing = Vec::new();
        let mut saw_runtime_unavailable = false;
        let mut saw_incompatible = false;
        let mut saw_unsupported_only = false;

        for mut plan in candidates {
            if plan.strategy == ExecutionStrategyKind::Unsupported {
                if plan.planner_outcome == PlannerOutcome::Incompatible {
                    saw_incompatible = true;
                } else {
                    saw_unsupported_only = true;
                }
                rejected_notes.push(plan.rationale);
                continue;
            }

            // Tier 1: Native Direct Execution
            if plan.strategy == ExecutionStrategyKind::NativeDirect {
                if plan.module_id == "renv.native" {
                    if plan.verified_runtime_status != RuntimeAvailabilityStatus::Verified {
                        saw_incompatible = true;
                        rejected_notes.push(plan.rationale);
                        continue;
                    }
                    if !ctx.missing_libraries.is_empty() {
                        plan.executable_now = false;
                        plan.can_execute_in_r0 = false;
                        plan.planner_outcome = PlannerOutcome::Incompatible;
                        plan.rationale = format!(
                            "Native binary is missing required shared libraries on this host: {}",
                            ctx.missing_libraries.join(", ")
                        );
                        plan.limitations.push(format!(
                            "Missing libraries: {}",
                            ctx.missing_libraries.join(", ")
                        ));
                        return plan;
                    }
                    apply_sandbox_outcome(&mut plan, ctx.sandbox_caps, ctx.sandbox_policy, false);
                    return plan;
                }
                saw_unsupported_only = true;
                rejected_notes.push(plan.rationale);
                continue;
            }

            // Tiers 2..7: Non-native strategies require operationally Verified runtime(s).
            let verification = verify_plan_runtimes(&plan, ctx.discovered_runtimes);
            match verification {
                PlanVerification::Verified { verified_backends } => {
                    plan.verified_runtime_status = RuntimeAvailabilityStatus::Verified;
                    plan.detected_host_backends = verified_backends;

                    // R2 implemented compatibility backend: Linux x86_64 -> Windows x86_64/x86 PE via Wine.
                    let is_r2_wine = plan.module_id == "renv.windows"
                        && host.os == HostOs::Linux
                        && host.arch == Architecture::X86_64
                        && !plan.requires_arch_translation
                        && analysis.format == ExecutableFormat::PeExe;

                    if is_r2_wine {
                        if let Some(wine_rt) = find_rt(ctx.discovered_runtimes, "wine") {
                            match WineAdapter.evaluate(analysis, host, wine_rt) {
                                AdapterCompatibility::Ready { with_limitations } => {
                                    plan.status = CompatibilityStatus::Implemented;
                                    plan.executable_now = true;
                                    plan.can_execute_in_r0 = true;
                                    for lim in with_limitations {
                                        if !plan.limitations.contains(&lim) {
                                            plan.limitations.push(lim);
                                        }
                                    }
                                    apply_sandbox_outcome(
                                        &mut plan,
                                        ctx.sandbox_caps,
                                        ctx.sandbox_policy,
                                        true,
                                    );
                                    return plan;
                                }
                                AdapterCompatibility::RuntimeUnavailable { reason } => {
                                    saw_runtime_unavailable = true;
                                    rejected_notes.push(reason);
                                    continue;
                                }
                                AdapterCompatibility::Incompatible { reason }
                                | AdapterCompatibility::AdapterNotImplemented { reason } => {
                                    saw_incompatible = true;
                                    rejected_notes.push(reason);
                                    continue;
                                }
                            }
                        }
                    }

                    // Other runtimes may be verified on the host, while their execution adapter
                    // remains explicitly gated until post-R2.
                    plan.executable_now = false;
                    plan.can_execute_in_r0 = false;
                    plan.planner_outcome = PlannerOutcome::SupportedWithLimitations;
                    return plan;
                }
                PlanVerification::NotReady { status, reason } => {
                    saw_runtime_unavailable = true;
                    recommended_missing.extend(plan.recommended_backends.clone());
                    rejected_notes.push(format!("{} [{}]: {}", plan.module_name, status, reason));
                }
            }
        }

        let (outcome, module_name) = if saw_incompatible && !saw_runtime_unavailable {
            (
                PlannerOutcome::Incompatible,
                "None (Incompatible Target / Host Constraints)".to_string(),
            )
        } else if saw_runtime_unavailable {
            (
                PlannerOutcome::RuntimeUnavailable,
                "None (Required Runtime Unavailable or Unverified)".to_string(),
            )
        } else if saw_unsupported_only {
            (
                PlannerOutcome::Unsupported,
                "None (Unsupported on This Host)".to_string(),
            )
        } else {
            (
                PlannerOutcome::Unsupported,
                "None (No Verified Strategy Available)".to_string(),
            )
        };

        ExecutionPlan {
            strategy: ExecutionStrategyKind::Unsupported,
            status: CompatibilityStatus::Unsupported,
            planner_outcome: outcome,
            module_id: "renv.core".to_string(),
            module_name,
            can_execute_in_r0: false,
            executable_now: false,
            verified_runtime_status: RuntimeAvailabilityStatus::Unavailable,
            requires_os_translation: !analysis.guest_os.matches_host(&host.os),
            requires_arch_translation: !analysis
                .architectures
                .iter()
                .any(|a| a.natively_runs_on(host.arch, &host.os)),
            recommended_backends: recommended_missing,
            detected_host_backends: Vec::new(),
            rationale: if rejected_notes.is_empty() {
                format!(
                    "No verified execution strategy exists for {} ({}) on {} ({}).",
                    analysis.format.display_name(),
                    analysis.guest_os,
                    host.os,
                    host.arch
                )
            } else {
                format!(
                    "No verified runtime is ready on this host (refusing unverified fallback): {}",
                    rejected_notes.join(" | ")
                )
            },
            limitations: vec![
                "Renv will not silently fall back to an unavailable, unverified, or unsafe execution method."
                    .to_string(),
            ],
        }
    }

    /// Dispatches execution to the selected module, refusing unimplemented or unverified plans.
    pub fn execute(
        &self,
        analysis: &ApplicationAnalysis,
        plan: &ExecutionPlan,
        request: &ExecutionRequest,
    ) -> Result<ExecutionResult> {
        if !plan.executable_now || plan.status != CompatibilityStatus::Implemented {
            return Err(RenvError::UnsupportedExecution {
                reason: plan.rationale.clone(),
                required_module: Some(plan.module_id.clone()),
            });
        }

        let module = self
            .modules
            .iter()
            .find(|m| m.descriptor().id == plan.module_id)
            .ok_or_else(|| RenvError::UnsupportedExecution {
                reason: format!("runtime module '{}' is not loaded", plan.module_id),
                required_module: Some(plan.module_id.clone()),
            })?;

        module.execute(analysis, plan, request)
    }
}

/// Evaluates whether the host's sandbox capabilities satisfy the requested `SandboxPolicy`
/// and sets `planner_outcome` accurately (`SupportedAndVerified`, `SupportedWithLimitations`,
/// or `Incompatible`).
fn apply_sandbox_outcome(
    plan: &mut ExecutionPlan,
    caps: Option<&HostSandboxCapabilities>,
    policy: Option<&SandboxPolicy>,
    inherently_limited: bool,
) {
    let mut missing = Vec::new();
    if let (Some(c), Some(p)) = (caps, policy) {
        if p.mode != SandboxMode::Off {
            let wants_fs = matches!(p.filesystem, FilesystemPolicy::Restricted { .. });
            let wants_net = p.network == NetworkPolicy::Deny;
            let has_fs = c.bubblewrap_path.is_some()
                || c.landlock_abi_version.is_some()
                || c.macos_seatbelt_available
                || (c.windows_appcontainer_api && p.try_appcontainer);
            let has_net = c.bubblewrap_path.is_some()
                || c.landlock_abi_version.is_some_and(|v| v >= 4)
                || c.macos_seatbelt_available
                || (c.windows_appcontainer_api && p.try_appcontainer);
            let has_limits = c.windows_job_objects || c.os == "linux";

            if wants_fs && !has_fs {
                missing.push("filesystem-isolation".to_string());
            }
            if wants_net && !has_net {
                missing.push("network-isolation".to_string());
            }
            if (p.resources.max_memory_bytes.is_some()
                || p.resources.max_processes.is_some()
                || p.resources.max_cpu_time_secs.is_some())
                && !has_limits
            {
                missing.push("resource-limits".to_string());
            }
            if p.mode == SandboxMode::Strict && !missing.is_empty() {
                plan.executable_now = false;
                plan.can_execute_in_r0 = false;
                plan.planner_outcome = PlannerOutcome::Incompatible;
                plan.rationale = format!(
                    "Strict sandbox policy requires protections unavailable on this host ({}): {}",
                    c.os,
                    missing.join(", ")
                );
                plan.limitations.push(format!(
                    "Missing strict sandbox protections: {}",
                    missing.join(", ")
                ));
                return;
            }
        }
    }

    if !missing.is_empty() {
        plan.planner_outcome = PlannerOutcome::SupportedWithLimitations;
        plan.limitations.push(format!(
            "Sandbox enforcement will be Partial on this host (missing: {}).",
            missing.join(", ")
        ));
    } else if inherently_limited {
        plan.planner_outcome = PlannerOutcome::SupportedWithLimitations;
    } else {
        plan.planner_outcome = PlannerOutcome::SupportedAndVerified;
    }
}

enum PlanVerification {
    Verified { verified_backends: Vec<String> },
    NotReady {
        status: RuntimeAvailabilityStatus,
        reason: String,
    },
}

fn find_rt<'a>(discovered: &'a [DiscoveredRuntime], id: &str) -> Option<&'a DiscoveredRuntime> {
    discovered.iter().find(|r| r.id == id)
}

fn verify_any(discovered: &[DiscoveredRuntime], ids: &[&str]) -> PlanVerification {
    let mut verified = Vec::new();
    let mut best_status = RuntimeAvailabilityStatus::Unavailable;
    let mut reasons = Vec::new();

    for &id in ids {
        if let Some(rt) = find_rt(discovered, id) {
            if rt.status == RuntimeAvailabilityStatus::Verified {
                let label = match &rt.version {
                    Some(v) => format!("{} ({})", rt.id, v),
                    None => rt.id.clone(),
                };
                verified.push(label);
            } else {
                if rt.status == RuntimeAvailabilityStatus::Discovered {
                    best_status = RuntimeAvailabilityStatus::Discovered;
                }
                reasons.push(format!("{}: {}", rt.id, rt.operational_status));
            }
        } else {
            reasons.push(format!("{}: unavailable", id));
        }
    }

    if !verified.is_empty() {
        PlanVerification::Verified {
            verified_backends: verified,
        }
    } else {
        PlanVerification::NotReady {
            status: best_status,
            reason: reasons.join("; "),
        }
    }
}

fn verify_plan_runtimes(
    plan: &ExecutionPlan,
    discovered: &[DiscoveredRuntime],
) -> PlanVerification {
    match plan.module_id.as_str() {
        "renv.jvm" => verify_any(discovered, &["java"]),
        "renv.dotnet" => verify_any(discovered, &["dotnet"]),
        "renv.wasm" => verify_any(discovered, &["wasmtime"]),
        "renv.windows" => {
            let api = verify_any(discovered, &["wine", "proton"]);
            if !plan.requires_arch_translation {
                return api;
            }
            let trans = verify_any(discovered, &["fex", "box64", "box86", "qemu"]);
            match (api, trans) {
                (
                    PlanVerification::Verified { mut verified_backends },
                    PlanVerification::Verified {
                        verified_backends: t,
                    },
                ) => {
                    verified_backends.extend(t);
                    PlanVerification::Verified { verified_backends }
                }
                (PlanVerification::NotReady { status, reason }, _) => PlanVerification::NotReady {
                    status,
                    reason: format!("API layer not ready ({})", reason),
                },
                (_, PlanVerification::NotReady { status, reason }) => PlanVerification::NotReady {
                    status,
                    reason: format!("CPU translator not ready ({})", reason),
                },
            }
        }
        "renv.arch_translate" => verify_any(discovered, &["fex", "box64", "box86", "qemu"]),
        "renv.android" => verify_any(discovered, &["android"]),
        "renv.linux" => verify_any(discovered, &["wsl", "qemu"]),
        _ => PlanVerification::NotReady {
            status: RuntimeAvailabilityStatus::Unavailable,
            reason: "no verified backend adapter available".to_string(),
        },
    }
}

fn hard_unsupported_plan(analysis: &ApplicationAnalysis) -> Option<ExecutionPlan> {
    if analysis.kernel_or_driver_binary {
        return Some(ExecutionPlan {
            strategy: ExecutionStrategyKind::Unsupported,
            status: CompatibilityStatus::Unsupported,
            planner_outcome: PlannerOutcome::Unsupported,
            module_id: "renv.core".to_string(),
            module_name: "None (Unsupported Kernel/Driver Binary)".to_string(),
            can_execute_in_r0: false,
            executable_now: false,
            verified_runtime_status: RuntimeAvailabilityStatus::Unavailable,
            requires_os_translation: false,
            requires_arch_translation: false,
            recommended_backends: Vec::new(),
            detected_host_backends: Vec::new(),
            rationale: "Target binary uses a kernel-mode, native NT, or EFI subsystem and cannot be launched as a user-space application.".to_string(),
            limitations: vec!["Kernel drivers and firmware binaries require privileged OS/hardware environments outside Renv's scope.".to_string()],
        });
    }

    if analysis.format.is_library_only() {
        return Some(ExecutionPlan {
            strategy: ExecutionStrategyKind::Unsupported,
            status: CompatibilityStatus::Unsupported,
            planner_outcome: PlannerOutcome::Unsupported,
            module_id: "renv.core".to_string(),
            module_name: "None (Shared Library / Object)".to_string(),
            can_execute_in_r0: false,
            executable_now: false,
            verified_runtime_status: RuntimeAvailabilityStatus::Unavailable,
            requires_os_translation: false,
            requires_arch_translation: false,
            recommended_backends: Vec::new(),
            detected_host_backends: Vec::new(),
            rationale: format!(
                "{} is a shared library or object module without a standalone application entry point.",
                analysis.format.display_name()
            ),
            limitations: vec!["Libraries must be loaded by a host executable rather than launched directly.".to_string()],
        });
    }

    if matches!(
        analysis.format,
        ExecutableFormat::ZipArchive | ExecutableFormat::Ole2Compound | ExecutableFormat::Unknown
    ) {
        return Some(ExecutionPlan {
            strategy: ExecutionStrategyKind::Unsupported,
            status: CompatibilityStatus::Unsupported,
            planner_outcome: PlannerOutcome::Unsupported,
            module_id: "renv.core".to_string(),
            module_name: "None (Not an Executable Application)".to_string(),
            can_execute_in_r0: false,
            executable_now: false,
            verified_runtime_status: RuntimeAvailabilityStatus::Unavailable,
            requires_os_translation: false,
            requires_arch_translation: false,
            recommended_backends: Vec::new(),
            detected_host_backends: Vec::new(),
            rationale: format!(
                "{} is not a recognized executable application format.",
                analysis.format.display_name()
            ),
            limitations: vec!["Renv refuses to guess execution strategies for unrecognized files.".to_string()],
        });
    }

    None
}

fn no_module_plan(analysis: &ApplicationAnalysis, host: &HostEnvironment) -> ExecutionPlan {
    ExecutionPlan {
        strategy: ExecutionStrategyKind::Unsupported,
        status: CompatibilityStatus::Unsupported,
        planner_outcome: PlannerOutcome::Unsupported,
        module_id: "renv.core".to_string(),
        module_name: "None (No Compatible Module)".to_string(),
        can_execute_in_r0: false,
        executable_now: false,
        verified_runtime_status: RuntimeAvailabilityStatus::Unavailable,
        requires_os_translation: true,
        requires_arch_translation: false,
        recommended_backends: Vec::new(),
        detected_host_backends: Vec::new(),
        rationale: format!(
            "No registered runtime module supports {} ({}) on {} ({}).",
            analysis.format.display_name(),
            analysis.guest_os,
            host.os,
            host.arch
        ),
        limitations: vec!["Unsupported combination on this host.".to_string()],
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use renv_common::{DetectionConfidence, Ecosystem, Endianness, GuestOs};

    use super::*;

    fn sample_linux_app() -> ApplicationAnalysis {
        ApplicationAnalysis {
            path: "hello".to_string(),
            file_size_bytes: 1024,
            sha256: None,
            format: ExecutableFormat::ElfExecutable,
            ecosystem: Ecosystem::Linux,
            guest_os: GuestOs::Linux,
            architectures: vec![Architecture::X86_64],
            abi: Abi::GnuLinux,
            endianness: Endianness::Little,
            confidence: DetectionConfidence::Definitive,
            extension_mismatch: false,
            drm_or_encrypted: false,
            kernel_or_driver_binary: false,
            signed_indicator: None,
            executable_permission: Some(true),
            imported_libraries: Vec::new(),
            metadata: BTreeMap::new(),
            warnings: Vec::new(),
        }
    }

    #[test]
    fn native_first_beats_all_translation_strategies() {
        let registry = RuntimeRegistry::with_builtin_modules();
        let host = HostEnvironment {
            os: HostOs::Linux,
            os_family: "unix".to_string(),
            os_detail: "Test Linux".to_string(),
            arch: Architecture::X86_64,
            pointer_width_bits: 64,
            endianness: Endianness::Little,
            native_abi: Abi::GnuLinux,
            probed_tools: Vec::new(),
        };
        let app = sample_linux_app();

        let plan = registry.select_plan(&app, &host);
        assert_eq!(plan.strategy, ExecutionStrategyKind::NativeDirect);
        assert_eq!(plan.status, CompatibilityStatus::Implemented);
        assert_eq!(plan.planner_outcome, PlannerOutcome::SupportedAndVerified);
        assert!(plan.can_execute_in_r0);
        assert!(plan.executable_now);
    }

    #[test]
    fn verified_strategy_refuses_discovered_but_broken_runtime() {
        let registry = RuntimeRegistry::with_builtin_modules();
        let win_host = HostEnvironment {
            os: HostOs::Windows,
            os_family: "windows".to_string(),
            os_detail: "Test Windows".to_string(),
            arch: Architecture::X86_64,
            pointer_width_bits: 64,
            endianness: Endianness::Little,
            native_abi: Abi::Win64,
            probed_tools: Vec::new(),
        };
        let broken_wsl = DiscoveredRuntime {
            id: "wsl".to_string(),
            name: "WSL2".to_string(),
            status: RuntimeAvailabilityStatus::Discovered,
            executable_path: Some(r"C:\WINDOWS\system32\wsl.exe".to_string()),
            version: None,
            supported_architectures: vec![Architecture::X86_64],
            required_dependencies: vec!["WSL2 distro".to_string()],
            missing_dependencies: vec!["WSL2 distro".to_string()],
            operational_status: "wsl.exe stub not installed".to_string(),
            verification_error: Some("not installed".to_string()),
            probe_duration_us: 100,
        };

        let plan = registry.select_verified_plan(&sample_linux_app(), &win_host, &[broken_wsl]);
        assert_eq!(plan.strategy, ExecutionStrategyKind::Unsupported);
        assert_eq!(plan.planner_outcome, PlannerOutcome::RuntimeUnavailable);
        assert!(!plan.executable_now);
    }
}
