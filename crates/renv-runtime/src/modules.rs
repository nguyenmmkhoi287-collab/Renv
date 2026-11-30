//! Built-in R2 runtime module definitions.
//!
//! - `NativeExecutionModule`: full sandboxed, process-tracked native host execution.
//! - `WindowsCompatModule`: real Linux x86_64 -> Windows x86_64/x86 execution via the
//!   out-of-process `WineAdapter` (never bundles or auto-installs Wine).
//! - All other modules provide honest probing and strategy planning while refusing
//!   execution until their compatibility adapters are implemented.

use std::fs;
use std::time::Duration;

use renv_common::sha256::sha256_file;
use renv_common::{
    Abi, ApplicationAnalysis, Architecture, CompatibilityStatus, Ecosystem, Endianness,
    ExecutableFormat, ExecutionPlan, ExecutionStrategyKind, GuestOs, HostEnvironment, HostOs,
    PlannerOutcome, ProbedTool, ProcessState, RenvError, Result, RuntimeAvailabilityStatus,
    SandboxStatusReport,
};
use renv_sandbox::FilesystemPolicy;

use crate::adapters::{AdapterLaunchRequest, RuntimeAdapter, WineAdapter};
use crate::platform;
use crate::process::{NativeSpawnOptions, ProcessHandle};
use crate::traits::{
    ExecutionRequest, ExecutionResult, ModuleAvailability, ModuleDescriptor, RuntimeModule,
};

fn collect_tools(host: &HostEnvironment, names: &[&str]) -> Vec<ProbedTool> {
    names
        .iter()
        .filter_map(|n| host.has_tool(n).cloned())
        .collect()
}

fn tool_names(tools: &[ProbedTool]) -> Vec<String> {
    tools.iter().map(|t| t.name.clone()).collect()
}

fn refuse_unimplemented(module_id: &str, plan: &ExecutionPlan) -> Result<ExecutionResult> {
    Err(RenvError::UnsupportedExecution {
        reason: format!(
            "{} is not executable for this target/host in R2 (status: {}, planner: {})",
            plan.module_name,
            plan.status.display_label(),
            plan.planner_outcome.display_label()
        ),
        required_module: Some(module_id.to_string()),
    })
}

fn fallback_host_environment() -> HostEnvironment {
    let os = match std::env::consts::OS {
        "windows" => HostOs::Windows,
        "linux" => HostOs::Linux,
        "macos" => HostOs::MacOs,
        "freebsd" => HostOs::FreeBsd,
        other => HostOs::Other(other.to_string()),
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => Architecture::X86_64,
        "x86" => Architecture::X86,
        "aarch64" => Architecture::Arm64,
        "arm" => Architecture::Arm32,
        "riscv64" => Architecture::RiscV64,
        "riscv32" => Architecture::RiscV32,
        "powerpc64" => Architecture::PowerPc64,
        "powerpc" => Architecture::PowerPc32,
        _ => Architecture::Unknown,
    };
    HostEnvironment {
        os_family: std::env::consts::FAMILY.to_string(),
        os_detail: std::env::consts::OS.to_string(),
        os,
        arch,
        pointer_width_bits: usize::BITS,
        endianness: if cfg!(target_endian = "little") {
            Endianness::Little
        } else {
            Endianness::Big
        },
        native_abi: Abi::Unknown,
        probed_tools: Vec::new(),
    }
}

/// 1. Native Host Execution Module (Implemented in R1, sandbox-hardened in R2).
#[derive(Debug, Default)]
pub struct NativeExecutionModule;

impl RuntimeModule for NativeExecutionModule {
    fn descriptor(&self) -> ModuleDescriptor {
        ModuleDescriptor {
            id: "renv.native".to_string(),
            name: "Native Execution".to_string(),
            version: "0.2.0-r2".to_string(),
            description: "Executes host-native applications directly with OS sandbox isolation, TOCTOU hash verification, process lifecycle tracking, and zero emulation overhead."
                .to_string(),
            status: CompatibilityStatus::Implemented,
            ecosystems: vec![Ecosystem::Windows, Ecosystem::Linux, Ecosystem::Apple],
            external_backends: vec!["Host OS kernel loader + platform sandbox".to_string()],
            license_boundary: "In-process Rust std + isolated OS sandbox FFI (MIT OR Apache-2.0)"
                .to_string(),
        }
    }

    fn probe(&self, host: &HostEnvironment) -> ModuleAvailability {
        ModuleAvailability {
            available_on_host: true,
            ready_to_execute_in_r0: true,
            detected_tools: Vec::new(),
            notes: format!(
                "Host native loader verified and ready for {} ({})",
                host.os, host.arch
            ),
        }
    }

    fn plan(
        &self,
        analysis: &ApplicationAnalysis,
        host: &HostEnvironment,
    ) -> Option<ExecutionPlan> {
        if analysis.kernel_or_driver_binary
            || analysis.drm_or_encrypted
            || analysis.format.is_library_only()
        {
            return None;
        }

        // POSIX scripts on Unix hosts.
        if analysis.format == ExecutableFormat::ShellScript
            && matches!(host.os, HostOs::Linux | HostOs::MacOs | HostOs::FreeBsd)
        {
            let has_perm = if host.os == HostOs::Windows {
            true
        } else {
            analysis.executable_permission.unwrap_or(true)
        };
            let mut limitations = vec![
                "Requires the declared shebang interpreter to exist on the host.".to_string(),
                "Active sandbox enforcement depends on host OS capabilities (inspect via `renv sandbox`)."
                    .to_string(),
            ];
            if !has_perm {
                limitations.push("Target file lacks Unix execute permission (+x).".to_string());
            }
            return Some(ExecutionPlan {
                strategy: ExecutionStrategyKind::NativeDirect,
                status: CompatibilityStatus::Implemented,
                planner_outcome: if has_perm {
                    PlannerOutcome::SupportedAndVerified
                } else {
                    PlannerOutcome::Incompatible
                },
                module_id: "renv.native".to_string(),
                module_name: "Native Execution".to_string(),
                can_execute_in_r0: has_perm,
                executable_now: has_perm,
                verified_runtime_status: if has_perm {
                    RuntimeAvailabilityStatus::Verified
                } else {
                    RuntimeAvailabilityStatus::Discovered
                },
                requires_os_translation: false,
                requires_arch_translation: false,
                recommended_backends: vec!["Host OS shebang loader".to_string()],
                detected_host_backends: vec!["Host OS shebang loader".to_string()],
                rationale: if has_perm {
                    "Script targets POSIX hosts and can invoke its declared interpreter natively."
                } else {
                    "Script targets POSIX hosts, but lacks execute permission (chmod +x)."
                }
                .to_string(),
                limitations,
            });
        }

        let natively_launchable = match (&host.os, analysis.format) {
            (HostOs::Windows, ExecutableFormat::PeExe) => true,
            (HostOs::Linux, ExecutableFormat::ElfExecutable | ExecutableFormat::AppImage) => {
                analysis.guest_os == GuestOs::Linux
            }
            (
                HostOs::MacOs,
                ExecutableFormat::MachOExecutable | ExecutableFormat::MachOUniversal,
            ) => analysis.guest_os == GuestOs::MacOs,
            (HostOs::FreeBsd, ExecutableFormat::ElfExecutable) => {
                analysis.guest_os == GuestOs::FreeBsd
            }
            _ => false,
        };

        if !natively_launchable {
            return None;
        }

        let matching_arch = analysis
            .architectures
            .iter()
            .copied()
            .find(|a| a.natively_runs_on(host.arch, &host.os))?;

        let has_perm = if host.os == HostOs::Windows {
            true
        } else {
            analysis.executable_permission.unwrap_or(true)
        };
        let mut limitations = vec![
            "Sandbox isolation level (Full/Partial/None) is reported per launch based on host OS mechanisms (`renv sandbox`)."
                .to_string(),
        ];
        if !has_perm {
            limitations.push("Target binary lacks execute permission (chmod +x required).".to_string());
        }
        if analysis.format == ExecutableFormat::AppImage {
            limitations.push(
                "AppImage Type 2 requires FUSE or --appimage-extract-and-run on Linux hosts."
                    .to_string(),
            );
        }

        let wow64_note = if matching_arch == Architecture::X86
            && host.arch == Architecture::X86_64
            && host.os == HostOs::Windows
        {
            " (via Windows built-in WOW64 subsystem)"
        } else {
            ""
        };

        Some(ExecutionPlan {
            strategy: ExecutionStrategyKind::NativeDirect,
            status: CompatibilityStatus::Implemented,
            planner_outcome: if has_perm {
                PlannerOutcome::SupportedAndVerified
            } else {
                PlannerOutcome::Incompatible
            },
            module_id: "renv.native".to_string(),
            module_name: "Native Execution".to_string(),
            can_execute_in_r0: has_perm,
            executable_now: has_perm,
            verified_runtime_status: if has_perm {
                RuntimeAvailabilityStatus::Verified
            } else {
                RuntimeAvailabilityStatus::Discovered
            },
            requires_os_translation: false,
            requires_arch_translation: false,
            recommended_backends: vec!["Host OS native loader".to_string()],
            detected_host_backends: vec!["Host OS native loader".to_string()],
            rationale: format!(
                "Application targets {} ({}), which runs directly on this {} ({}) host{}.",
                analysis.guest_os, matching_arch, host.os, host.arch, wow64_note
            ),
            limitations,
        })
    }

    fn execute(
        &self,
        _analysis: &ApplicationAnalysis,
        plan: &ExecutionPlan,
        request: &ExecutionRequest,
    ) -> Result<ExecutionResult> {
        if !plan.executable_now {
            return refuse_unimplemented("renv.native", plan);
        }

        let preview = if request.args.is_empty() {
            format!("\"{}\"", request.target_path.display())
        } else {
            format!(
                "\"{}\" {}",
                request.target_path.display(),
                request.args.join(" ")
            )
        };

        if request.dry_run {
            return Ok(ExecutionResult {
                executed: false,
                detached: false,
                pid: None,
                state: ProcessState::Starting,
                exit_code: None,
                stdout: None,
                stderr: None,
                stdout_truncated: false,
                stderr_truncated: false,
                duration_ms: 0,
                command_preview: preview,
                runtime_executable: None,
                sandbox_report: SandboxStatusReport::none(
                    request.sandbox_policy.mode,
                    "Dry-run only: process was not spawned.",
                ),
                message: "Dry-run only: native execution validated but process was not spawned."
                    .to_string(),
            });
        }

        let spawn_opts = NativeSpawnOptions {
            target_path: request.target_path.clone(),
            args: request.args.clone(),
            working_dir: request.working_dir.clone(),
            env_vars: request.env_vars.clone(),
            clear_env: request.clear_env,
            strip_dangerous_env: request.strip_dangerous_env,
            capture_output: request.capture_output,
            max_capture_bytes: request.max_capture_bytes,
            detach: request.detach,
            timeout_ms: request.timeout_ms,
            expected_sha256: request.expected_sha256.clone(),
            sandbox_policy: request.sandbox_policy.clone(),
        };

        let mut handle =
            ProcessHandle::spawn(&spawn_opts, "renv.native", request.process_store.clone())?;

        if request.detach {
            let (rec, sandbox_report) = handle.detach();
            return Ok(ExecutionResult {
                executed: true,
                detached: true,
                pid: Some(rec.pid),
                state: ProcessState::Running,
                exit_code: None,
                stdout: None,
                stderr: None,
                stdout_truncated: false,
                stderr_truncated: false,
                duration_ms: 0,
                command_preview: preview,
                runtime_executable: None,
                sandbox_report,
                message: format!("Detached native process started (PID {}).", rec.pid),
            });
        }

        let completion = if let Some(timeout_ms) = request.timeout_ms {
            match handle.wait_timeout(Duration::from_millis(timeout_ms))? {
                Some(done) => done,
                None => handle.terminate_graceful(Duration::from_millis(500))?,
            }
        } else {
            handle.wait()?
        };

        let msg = match completion.state {
            ProcessState::Terminated => format!(
                "Native process (PID {}) terminated after timeout or signal.",
                completion.pid
            ),
            _ => format!(
                "Native process (PID {}) exited with code {:?}.",
                completion.pid, completion.exit_code
            ),
        };

        Ok(ExecutionResult {
            executed: true,
            detached: false,
            pid: Some(completion.pid),
            state: completion.state,
            exit_code: completion.exit_code,
            stdout: completion.stdout,
            stderr: completion.stderr,
            stdout_truncated: completion.stdout_truncated,
            stderr_truncated: completion.stderr_truncated,
            duration_ms: completion.duration_ms,
            command_preview: preview,
            runtime_executable: None,
            sandbox_report: completion.sandbox_report,
            message: msg,
        })
    }
}

/// 2. Windows Compatibility Module (Real Wine Backend implemented in R2 for Linux x86_64).
#[derive(Debug, Default)]
pub struct WindowsCompatModule;

impl RuntimeModule for WindowsCompatModule {
    fn descriptor(&self) -> ModuleDescriptor {
        ModuleDescriptor {
            id: "renv.windows".to_string(),
            name: "Windows Compatibility".to_string(),
            version: "0.2.0-r2".to_string(),
            description:
                "Runs Windows PE applications on Linux x86_64 via an operationally verified host Wine installation (out-of-process, never bundled or auto-installed)."
                    .to_string(),
            status: CompatibilityStatus::Implemented,
            ecosystems: vec![Ecosystem::Windows],
            external_backends: vec![
                "wine (Linux x86_64 implemented in R2)".to_string(),
                "proton (planned)".to_string(),
                "dxvk / vkd3d-proton (planned)".to_string(),
            ],
            license_boundary: "Out-of-process invocation (Wine LGPL-2.1, DXVK zlib, VKD3D-Proton LGPL-2.1)".to_string(),
        }
    }

    fn probe(&self, host: &HostEnvironment) -> ModuleAvailability {
        let tools = collect_tools(host, &["wine", "wine64", "proton"]);
        let available = host.os != HostOs::Windows && !tools.is_empty();
        let ready = host.os == HostOs::Linux
            && host.arch == Architecture::X86_64
            && !collect_tools(host, &["wine", "wine64"]).is_empty();
        ModuleAvailability {
            available_on_host: available,
            ready_to_execute_in_r0: ready,
            detected_tools: tools,
            notes: if host.os == HostOs::Windows {
                "Host is Windows; native execution handles compatible PE binaries directly."
                    .to_string()
            } else if host.os == HostOs::Linux && host.arch == Architecture::X86_64 {
                "R2 Wine execution backend implemented for Linux x86_64 -> Windows x86_64/x86 PE (requires verified host Wine)."
                    .to_string()
            } else {
                "Cross-architecture or non-Linux Wine execution requires additional backends planned post-R2."
                    .to_string()
            },
        }
    }

    fn plan(
        &self,
        analysis: &ApplicationAnalysis,
        host: &HostEnvironment,
    ) -> Option<ExecutionPlan> {
        if analysis.ecosystem != Ecosystem::Windows
            || analysis.format.is_library_only()
            || analysis.kernel_or_driver_binary
        {
            return None;
        }

        if host.os == HostOs::Windows {
            if analysis.format == ExecutableFormat::MsiInstaller {
                return Some(ExecutionPlan {
                    strategy: ExecutionStrategyKind::NativeDirect,
                    status: CompatibilityStatus::FeasiblePlanned,
                    planner_outcome: PlannerOutcome::Unsupported,
                    module_id: "renv.windows".to_string(),
                    module_name: "Windows Compatibility".to_string(),
                    can_execute_in_r0: false,
                    executable_now: false,
                    verified_runtime_status: RuntimeAvailabilityStatus::Discovered,
                    requires_os_translation: false,
                    requires_arch_translation: false,
                    recommended_backends: vec!["msiexec.exe (Windows Installer)".to_string()],
                    detected_host_backends: collect_tools(host, &["msiexec"])
                        .into_iter()
                        .map(|t| t.name)
                        .collect(),
                    rationale: "MSI is a Windows Installer database rather than a direct process image; installation requires msiexec orchestration (not executed in R2).".to_string(),
                    limitations: vec![
                        "MSI packages modify system state and require explicit installer staging post-R2.".to_string(),
                    ],
                });
            }

            let guest_arch = analysis
                .architectures
                .first()
                .copied()
                .unwrap_or(Architecture::Unknown);
            if !guest_arch.natively_runs_on(host.arch, &host.os) {
                if host.arch == Architecture::Arm64
                    && matches!(guest_arch, Architecture::X86 | Architecture::X86_64)
                {
                    return Some(ExecutionPlan {
                        strategy: ExecutionStrategyKind::ArchTranslation,
                        status: CompatibilityStatus::FeasiblePlanned,
                        planner_outcome: PlannerOutcome::SupportedWithLimitations,
                        module_id: "renv.windows".to_string(),
                        module_name: "Windows Compatibility".to_string(),
                        can_execute_in_r0: false,
                        executable_now: false,
                        verified_runtime_status: RuntimeAvailabilityStatus::Discovered,
                        requires_os_translation: false,
                        requires_arch_translation: true,
                        recommended_backends: vec!["Windows 11 Prism (OS-integrated x86/x64 emulation on ARM64)".to_string()],
                        detected_host_backends: Vec::new(),
                        rationale: "Windows 11 on ARM64 translates x86/x86_64 user-mode PE binaries via Prism.".to_string(),
                        limitations: vec!["Kernel drivers and certain AVX/anti-cheat binaries are unsupported under Prism.".to_string()],
                    });
                }
                return Some(ExecutionPlan {
                    strategy: ExecutionStrategyKind::Unsupported,
                    status: CompatibilityStatus::Unsupported,
                    planner_outcome: PlannerOutcome::Incompatible,
                    module_id: "renv.windows".to_string(),
                    module_name: "Windows Compatibility".to_string(),
                    can_execute_in_r0: false,
                    executable_now: false,
                    verified_runtime_status: RuntimeAvailabilityStatus::Unavailable,
                    requires_os_translation: false,
                    requires_arch_translation: true,
                    recommended_backends: Vec::new(),
                    detected_host_backends: Vec::new(),
                    rationale: format!(
                        "Windows ({}) cannot execute Windows ({}) PE binaries natively without full OS virtualization/emulation.",
                        host.arch, guest_arch
                    ),
                    limitations: vec!["No lightweight user-mode ARM64-on-x86_64 translator exists for Windows PE.".to_string()],
                });
            }
            return None;
        }

        let tools = collect_tools(host, &["wine", "wine64", "proton", "FEXInterpreter", "box64"]);
        let guest_arch = analysis
            .architectures
            .first()
            .copied()
            .unwrap_or(Architecture::X86_64);
        let needs_arch = !matches!(
            (guest_arch, host.arch),
            (Architecture::X86 | Architecture::X86_64, Architecture::X86_64)
                | (Architecture::Arm64, Architecture::Arm64)
                | (Architecture::X86, Architecture::X86)
        );

        let r2_wine_target = host.os == HostOs::Linux
            && host.arch == Architecture::X86_64
            && !needs_arch
            && analysis.format == ExecutableFormat::PeExe;

        let mut backends = vec!["Wine (WoW64)".to_string()];
        if host.os == HostOs::Linux {
            backends.push("Proton / DXVK / VKD3D-Proton (for Direct3D)".to_string());
        } else if host.os == HostOs::MacOs {
            backends.push("KosmicKrisp / MoltenVK or D3DMetal (for Direct3D -> Metal)".to_string());
        }
        if needs_arch {
            match (&host.os, host.arch) {
                (HostOs::Linux, Architecture::Arm64) => {
                    backends.push("FEX-Emu or Box64 (ARM64 -> x86/x86_64)".to_string())
                }
                (HostOs::Linux, Architecture::RiscV64) => {
                    backends.push("Box64 (RISC-V -> x86_64)".to_string())
                }
                (HostOs::MacOs, Architecture::Arm64) => {
                    backends.push("Rosetta 2 / Wine ARM64EC".to_string())
                }
                _ => backends.push("QEMU user-mode / system emulation".to_string()),
            }
        }

        let mut limitations = vec![
            "Kernel-mode anti-cheat, kernel drivers, and undocumented NT internals are not supported by Wine.".to_string(),
        ];
        if r2_wine_target {
            limitations.push(
                "Requires an operationally verified host Wine installation (`renv runtime-info wine`); Renv never auto-installs Wine."
                    .to_string(),
            );
        } else {
            limitations.push(
                "Execution for this host/architecture/format combination is planned post-R2."
                    .to_string(),
            );
        }

        let wine_tools_present = !collect_tools(host, &["wine", "wine64"]).is_empty();
        Some(ExecutionPlan {
            strategy: if needs_arch {
                ExecutionStrategyKind::ApiAndArchTranslation
            } else {
                ExecutionStrategyKind::ApiCompatibilityLayer
            },
            status: if r2_wine_target {
                CompatibilityStatus::Implemented
            } else {
                CompatibilityStatus::FeasiblePlanned
            },
            planner_outcome: if r2_wine_target {
                if wine_tools_present {
                    PlannerOutcome::SupportedWithLimitations
                } else {
                    PlannerOutcome::RuntimeUnavailable
                }
            } else if tools.is_empty() {
                PlannerOutcome::RuntimeUnavailable
            } else {
                PlannerOutcome::SupportedWithLimitations
            },
            module_id: "renv.windows".to_string(),
            module_name: "Windows Compatibility".to_string(),
            // Static `plan()` does not operationally verify Wine; `select_verified_plan` promotes
            // `executable_now = true` strictly when Wine is operationally `Verified`.
            can_execute_in_r0: false,
            executable_now: false,
            verified_runtime_status: if tools.is_empty() {
                RuntimeAvailabilityStatus::Unavailable
            } else {
                RuntimeAvailabilityStatus::Discovered
            },
            requires_os_translation: true,
            requires_arch_translation: needs_arch,
            recommended_backends: backends,
            detected_host_backends: tool_names(&tools),
            rationale: format!(
                "Windows {} ({}) requires Win32/NT API translation{} on {} ({}).",
                analysis.format.as_str(),
                guest_arch,
                if needs_arch {
                    " combined with CPU instruction translation"
                } else {
                    ""
                },
                host.os,
                host.arch
            ),
            limitations,
        })
    }

    fn execute(
        &self,
        analysis: &ApplicationAnalysis,
        plan: &ExecutionPlan,
        request: &ExecutionRequest,
    ) -> Result<ExecutionResult> {
        if !plan.executable_now {
            return refuse_unimplemented("renv.windows", plan);
        }

        let canonical_target =
            fs::canonicalize(&request.target_path).map_err(|e| RenvError::InvalidPath {
                path: request.target_path.clone(),
                reason: format!("cannot resolve Windows executable path: {}", e),
            })?;

        // VULN-01 / VULN-08 TOCTOU check on the target Windows PE before invoking Wine!
        if let Some(ref expected) = request.expected_sha256 {
            let actual =
                sha256_file(&canonical_target).map_err(|e| RenvError::io(&canonical_target, e))?;
            if !actual.eq_ignore_ascii_case(expected) {
                return Err(RenvError::SecurityPolicyDenied {
                    reason: format!(
                        "[SEC-008] TOCTOU integrity mismatch for Windows PE '{}': expected SHA-256 {} but observed {} immediately prior to Wine launch",
                        canonical_target.display(),
                        &expected[..16.min(expected.len())],
                        &actual[..16.min(actual.len())]
                    ),
                });
            }
        }

        let host = request
            .host
            .clone()
            .unwrap_or_else(fallback_host_environment);
        let wine_adapter = WineAdapter;
        let wine_runtime = match request.discovered_runtime.as_ref() {
            Some(rt) if rt.id == "wine" => rt.clone(),
            _ => wine_adapter.discover(&host),
        };

        let state_root = request
            .state_root
            .clone()
            .unwrap_or_else(platform::default_user_state_root);

        let prepared = wine_adapter.prepare_launch(
            analysis,
            &host,
            &wine_runtime,
            &AdapterLaunchRequest {
                target_canonical_path: canonical_target,
                target_sha256: request.expected_sha256.clone(),
                args: request.args.clone(),
                working_dir: request.working_dir.clone(),
                env_vars: request.env_vars.clone(),
                state_root,
            },
        )?;

        let runtime_exe_str = prepared.runtime_executable.to_string_lossy().into_owned();
        let preview = if prepared.runtime_args.is_empty() {
            format!("\"{}\"", runtime_exe_str)
        } else {
            format!(
                "\"{}\" {}",
                runtime_exe_str,
                prepared.runtime_args.join(" ")
            )
        };

        if request.dry_run {
            return Ok(ExecutionResult {
                executed: false,
                detached: false,
                pid: None,
                state: ProcessState::Starting,
                exit_code: None,
                stdout: None,
                stderr: None,
                stdout_truncated: false,
                stderr_truncated: false,
                duration_ms: 0,
                command_preview: preview,
                runtime_executable: Some(runtime_exe_str),
                sandbox_report: SandboxStatusReport::none(
                    request.sandbox_policy.mode,
                    "Dry-run only: Wine process was not spawned.",
                ),
                message: format!(
                    "Dry-run only: verified Wine execution prepared ({}).",
                    prepared.notes.join("; ")
                ),
            });
        }

        // Merge adapter-required Wine paths into restricted filesystem sandbox when active.
        let mut effective_sandbox = request.sandbox_policy.clone();
        if let FilesystemPolicy::Restricted {
            ref mut read_only,
            ref mut read_write,
        } = effective_sandbox.filesystem
        {
            for p in &prepared.sandbox_read_only_paths {
                if !read_only.contains(p) {
                    read_only.push(p.clone());
                }
            }
            for p in &prepared.sandbox_read_write_paths {
                if !read_write.contains(p) {
                    read_write.push(p.clone());
                }
            }
        }

        let wine_prefix_for_cleanup = prepared
            .env_vars
            .iter()
            .find(|(k, _)| k == "WINEPREFIX")
            .map(|(_, v)| v.clone());
        let wineserver_for_cleanup = WineAdapter::find_wineserver(&prepared.runtime_executable, &host);

        let spawn_opts = NativeSpawnOptions {
            target_path: prepared.runtime_executable.clone(),
            args: prepared.runtime_args,
            working_dir: prepared.working_dir,
            env_vars: prepared.env_vars,
            clear_env: request.clear_env,
            strip_dangerous_env: request.strip_dangerous_env,
            capture_output: request.capture_output,
            max_capture_bytes: request.max_capture_bytes,
            detach: request.detach,
            timeout_ms: request.timeout_ms,
            // Target PE SHA-256 already verified above; Wine binary already verified in prepare_launch.
            expected_sha256: None,
            sandbox_policy: effective_sandbox,
        };

        let mut handle =
            ProcessHandle::spawn(&spawn_opts, "renv.windows", request.process_store.clone())?;

        if request.detach {
            let (rec, sandbox_report) = handle.detach();
            return Ok(ExecutionResult {
                executed: true,
                detached: true,
                pid: Some(rec.pid),
                state: ProcessState::Running,
                exit_code: None,
                stdout: None,
                stderr: None,
                stdout_truncated: false,
                stderr_truncated: false,
                duration_ms: 0,
                command_preview: preview,
                runtime_executable: Some(runtime_exe_str),
                sandbox_report,
                message: format!("Detached Wine process started (PID {}).", rec.pid),
            });
        }

        let completion = if let Some(timeout_ms) = request.timeout_ms {
            match handle.wait_timeout(Duration::from_millis(timeout_ms))? {
                Some(done) => done,
                None => {
                    let done = handle.terminate_graceful(Duration::from_millis(750))?;
                    // R2.1-10: Scope `wineserver -k` strictly to this isolated WINEPREFIX on timeout
                    // so child Windows processes spawned inside the prefix are cleaned up cleanly.
                    if let (Some(ws), Some(prefix)) =
                        (wineserver_for_cleanup.as_ref(), wine_prefix_for_cleanup.as_ref())
                    {
                        let _ = std::process::Command::new(ws)
                            .arg("-k")
                            .env("WINEPREFIX", prefix)
                            .stdin(std::process::Stdio::null())
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .status();
                    }
                    done
                }
            }
        } else {
            handle.wait()?
        };

        let msg = match completion.state {
            ProcessState::Terminated => format!(
                "Wine process (PID {}) terminated after timeout or signal.",
                completion.pid
            ),
            _ => format!(
                "Wine process (PID {}) exited with code {:?}.",
                completion.pid, completion.exit_code
            ),
        };

        Ok(ExecutionResult {
            executed: true,
            detached: false,
            pid: Some(completion.pid),
            state: completion.state,
            exit_code: completion.exit_code,
            stdout: completion.stdout,
            stderr: completion.stderr,
            stdout_truncated: completion.stdout_truncated,
            stderr_truncated: completion.stderr_truncated,
            duration_ms: completion.duration_ms,
            command_preview: preview,
            runtime_executable: Some(runtime_exe_str),
            sandbox_report: completion.sandbox_report,
            message: msg,
        })
    }
}

/// 3. Linux Compatibility Module.
#[derive(Debug, Default)]
pub struct LinuxCompatModule;

impl RuntimeModule for LinuxCompatModule {
    fn descriptor(&self) -> ModuleDescriptor {
        ModuleDescriptor {
            id: "renv.linux".to_string(),
            name: "Linux Compatibility".to_string(),
            version: "0.2.0-r2".to_string(),
            description: "Executes Linux ELF, AppImage, DEB, and RPM applications via native Linux staging, WSL2/WSLg (Windows), or lightweight Linux VMs (macOS).".to_string(),
            status: CompatibilityStatus::FeasiblePlanned,
            ecosystems: vec![Ecosystem::Linux],
            external_backends: vec![
                "wsl (WSL2/WSLg on Windows)".to_string(),
                "Virtualization.framework (macOS)".to_string(),
                "bubblewrap / overlayfs (Linux package staging)".to_string(),
            ],
            license_boundary: "Out-of-process OS subsystem / container orchestration".to_string(),
        }
    }

    fn probe(&self, host: &HostEnvironment) -> ModuleAvailability {
        let tools = collect_tools(host, &["wsl", "bwrap", "qemu-system-x86_64"]);
        ModuleAvailability {
            available_on_host: host.os == HostOs::Linux || !tools.is_empty(),
            ready_to_execute_in_r0: false,
            detected_tools: tools,
            notes: "Planned post-R2 module for Linux packages and cross-OS Linux execution via verified WSL2 / Linux microVMs.".to_string(),
        }
    }

    fn plan(
        &self,
        analysis: &ApplicationAnalysis,
        host: &HostEnvironment,
    ) -> Option<ExecutionPlan> {
        if analysis.guest_os != GuestOs::Linux || analysis.format.is_library_only() {
            return None;
        }

        if host.os == HostOs::Linux
            && matches!(
                analysis.format,
                ExecutableFormat::DebPackage | ExecutableFormat::RpmPackage
            )
        {
            let bwrap = collect_tools(host, &["bwrap"]);
            return Some(ExecutionPlan {
                strategy: ExecutionStrategyKind::ContainerizedOs,
                status: CompatibilityStatus::FeasiblePlanned,
                planner_outcome: if bwrap.is_empty() {
                    PlannerOutcome::RuntimeUnavailable
                } else {
                    PlannerOutcome::SupportedWithLimitations
                },
                module_id: "renv.linux".to_string(),
                module_name: "Linux Compatibility".to_string(),
                can_execute_in_r0: false,
                executable_now: false,
                verified_runtime_status: RuntimeAvailabilityStatus::Discovered,
                requires_os_translation: false,
                requires_arch_translation: false,
                recommended_backends: vec![
                    "Isolated rootfs extraction + bubblewrap/user-namespaces".to_string(),
                ],
                detected_host_backends: tool_names(&bwrap),
                rationale: "DEB and RPM files are distribution packages requiring dependency resolution and isolated rootfs staging before launching contained binaries.".to_string(),
                limitations: vec![
                    "Requires matching shared libraries (glibc/distro ABI) inside a sandboxed rootfs.".to_string(),
                    "Package extraction and staging are planned post-R2.".to_string(),
                ],
            });
        }

        if host.os == HostOs::Linux {
            return None;
        }

        let guest_arch = analysis
            .architectures
            .first()
            .copied()
            .unwrap_or(Architecture::Unknown);
        let needs_arch = guest_arch.is_native_cpu_isa() && guest_arch != host.arch;

        match &host.os {
            HostOs::Windows => {
                let tools = collect_tools(host, &["wsl"]);
                let mut backends = vec!["WSL2 + WSLg (Hyper-V Linux utility VM)".to_string()];
                if needs_arch {
                    backends.push("QEMU user-mode (binfmt_misc inside WSL2)".to_string());
                }
                Some(ExecutionPlan {
                    strategy: ExecutionStrategyKind::HardwareVirtualizedVm,
                    status: CompatibilityStatus::FeasiblePlanned,
                    planner_outcome: if tools.is_empty() {
                        PlannerOutcome::RuntimeUnavailable
                    } else {
                        PlannerOutcome::SupportedWithLimitations
                    },
                    module_id: "renv.linux".to_string(),
                    module_name: "Linux Compatibility".to_string(),
                    can_execute_in_r0: false,
                    executable_now: false,
                    verified_runtime_status: if tools.is_empty() {
                        RuntimeAvailabilityStatus::Unavailable
                    } else {
                        RuntimeAvailabilityStatus::Discovered
                    },
                    requires_os_translation: true,
                    requires_arch_translation: needs_arch,
                    recommended_backends: backends,
                    detected_host_backends: tool_names(&tools),
                    rationale: "Windows cannot execute Linux ELF syscalls directly; WSL2 provides a hardware-accelerated Linux kernel with WSLg GUI/audio/GPU integration.".to_string(),
                    limitations: vec![
                        "Requires verified WSL2 installation with at least one Linux distribution.".to_string(),
                        "WSL2 dispatch is planned post-R2.".to_string(),
                    ],
                })
            }
            HostOs::MacOs => {
                let mut backends =
                    vec!["Apple Virtualization.framework (lightweight Linux VM)".to_string()];
                if needs_arch && host.arch == Architecture::Arm64 && guest_arch == Architecture::X86_64
                {
                    backends.push("Rosetta for Linux VMs (built into Virtualization.framework)".to_string());
                } else if needs_arch {
                    backends.push("QEMU user-mode inside Linux VM".to_string());
                }
                Some(ExecutionPlan {
                    strategy: ExecutionStrategyKind::HardwareVirtualizedVm,
                    status: CompatibilityStatus::FeasiblePlanned,
                    planner_outcome: PlannerOutcome::RuntimeUnavailable,
                    module_id: "renv.linux".to_string(),
                    module_name: "Linux Compatibility".to_string(),
                    can_execute_in_r0: false,
                    executable_now: false,
                    verified_runtime_status: RuntimeAvailabilityStatus::Unavailable,
                    requires_os_translation: true,
                    requires_arch_translation: needs_arch,
                    recommended_backends: backends,
                    detected_host_backends: Vec::new(),
                    rationale: "macOS uses the Darwin/XNU kernel and Mach-O ABI; Linux binaries require a lightweight Virtualization.framework Linux VM.".to_string(),
                    limitations: vec![
                        "Requires VirtioFS/GPU/Wayland forwarding for GUI Linux applications.".to_string(),
                        "Planned post-R2.".to_string(),
                    ],
                })
            }
            _ => None,
        }
    }

    fn execute(
        &self,
        _analysis: &ApplicationAnalysis,
        plan: &ExecutionPlan,
        _request: &ExecutionRequest,
    ) -> Result<ExecutionResult> {
        refuse_unimplemented("renv.linux", plan)
    }
}

/// 4. CPU Architecture Translation Module.
#[derive(Debug, Default)]
pub struct CpuTranslationModule;

impl RuntimeModule for CpuTranslationModule {
    fn descriptor(&self) -> ModuleDescriptor {
        ModuleDescriptor {
            id: "renv.arch_translate".to_string(),
            name: "CPU Architecture Translation".to_string(),
            version: "0.2.0-r2".to_string(),
            description: "User-mode ISA translation for same-OS binaries targeting a different CPU architecture (FEX, Box64, Box86, QEMU-user, Rosetta 2).".to_string(),
            status: CompatibilityStatus::FeasiblePlanned,
            ecosystems: vec![Ecosystem::Linux, Ecosystem::Apple],
            external_backends: vec![
                "FEX-Emu (MIT)".to_string(),
                "Box64 / Box86 (MIT)".to_string(),
                "QEMU user-mode (GPLv2)".to_string(),
                "Apple Rosetta 2 (macOS system component)".to_string(),
            ],
            license_boundary: "Out-of-process translator invocation (isolates GPLv2 QEMU from Renv Core)".to_string(),
        }
    }

    fn probe(&self, host: &HostEnvironment) -> ModuleAvailability {
        let tools = collect_tools(
            host,
            &[
                "FEXInterpreter",
                "box64",
                "box86",
                "qemu-x86_64",
                "qemu-aarch64",
                "qemu-riscv64",
            ],
        );
        ModuleAvailability {
            available_on_host: !tools.is_empty(),
            ready_to_execute_in_r0: false,
            detected_tools: tools,
            notes: "User-mode CPU translation applies only when guest OS matches host OS.".to_string(),
        }
    }

    fn plan(
        &self,
        analysis: &ApplicationAnalysis,
        host: &HostEnvironment,
    ) -> Option<ExecutionPlan> {
        if analysis.format.is_library_only()
            || analysis.kernel_or_driver_binary
            || analysis.drm_or_encrypted
        {
            return None;
        }
        if !analysis.guest_os.matches_host(&host.os) {
            return None;
        }
        if analysis
            .architectures
            .iter()
            .any(|a| a.natively_runs_on(host.arch, &host.os))
        {
            return None;
        }

        let guest_arch = analysis.architectures.first().copied()?;
        if !guest_arch.is_native_cpu_isa() {
            return None;
        }

        match (&host.os, host.arch, guest_arch) {
            (HostOs::Linux, Architecture::Arm64, Architecture::X86_64 | Architecture::X86) => {
                let tools = collect_tools(host, &["FEXInterpreter", "box64", "qemu-x86_64"]);
                Some(ExecutionPlan {
                    strategy: ExecutionStrategyKind::ArchTranslation,
                    status: CompatibilityStatus::FeasiblePlanned,
                    planner_outcome: if tools.is_empty() {
                        PlannerOutcome::RuntimeUnavailable
                    } else {
                        PlannerOutcome::SupportedWithLimitations
                    },
                    module_id: "renv.arch_translate".to_string(),
                    module_name: "CPU Architecture Translation".to_string(),
                    can_execute_in_r0: false,
                    executable_now: false,
                    verified_runtime_status: if tools.is_empty() {
                        RuntimeAvailabilityStatus::Unavailable
                    } else {
                        RuntimeAvailabilityStatus::Discovered
                    },
                    requires_os_translation: false,
                    requires_arch_translation: true,
                    recommended_backends: vec![
                        "FEX-Emu (ARM64 -> x86/x86_64)".to_string(),
                        "Box64 (ARM64 -> x86_64 with host lib wrapping)".to_string(),
                        "QEMU linux-user (fallback)".to_string(),
                    ],
                    detected_host_backends: tool_names(&tools),
                    rationale: format!(
                        "Same-OS Linux binary ({}) on Linux ARM64 can use user-mode binary translation without emulating an OS kernel.",
                        guest_arch
                    ),
                    limitations: vec![
                        "Requires matching guest rootfs/libraries (FEX RootFS) or host-library wrapping (Box64).".to_string(),
                        "Planned post-R2.".to_string(),
                    ],
                })
            }
            (HostOs::Linux, Architecture::RiscV64, Architecture::X86_64) => {
                let tools = collect_tools(host, &["box64", "qemu-x86_64"]);
                Some(ExecutionPlan {
                    strategy: ExecutionStrategyKind::ArchTranslation,
                    status: CompatibilityStatus::FeasiblePlanned,
                    planner_outcome: if tools.is_empty() {
                        PlannerOutcome::RuntimeUnavailable
                    } else {
                        PlannerOutcome::SupportedWithLimitations
                    },
                    module_id: "renv.arch_translate".to_string(),
                    module_name: "CPU Architecture Translation".to_string(),
                    can_execute_in_r0: false,
                    executable_now: false,
                    verified_runtime_status: if tools.is_empty() {
                        RuntimeAvailabilityStatus::Unavailable
                    } else {
                        RuntimeAvailabilityStatus::Discovered
                    },
                    requires_os_translation: false,
                    requires_arch_translation: true,
                    recommended_backends: vec![
                        "Box64 (RV64 DynaRec)".to_string(),
                        "QEMU linux-user (fallback)".to_string(),
                    ],
                    detected_host_backends: tool_names(&tools),
                    rationale: "Box64 provides a RISC-V 64-bit dynamic recompiler for x86_64 Linux binaries.".to_string(),
                    limitations: vec!["Planned post-R2.".to_string()],
                })
            }
            (HostOs::Linux, Architecture::Arm32, Architecture::X86) => {
                let tools = collect_tools(host, &["box86", "qemu-i386"]);
                Some(ExecutionPlan {
                    strategy: ExecutionStrategyKind::ArchTranslation,
                    status: CompatibilityStatus::FeasiblePlanned,
                    planner_outcome: if tools.is_empty() {
                        PlannerOutcome::RuntimeUnavailable
                    } else {
                        PlannerOutcome::SupportedWithLimitations
                    },
                    module_id: "renv.arch_translate".to_string(),
                    module_name: "CPU Architecture Translation".to_string(),
                    can_execute_in_r0: false,
                    executable_now: false,
                    verified_runtime_status: if tools.is_empty() {
                        RuntimeAvailabilityStatus::Unavailable
                    } else {
                        RuntimeAvailabilityStatus::Discovered
                    },
                    requires_os_translation: false,
                    requires_arch_translation: true,
                    recommended_backends: vec!["Box86 (ARM32 -> x86)".to_string()],
                    detected_host_backends: tool_names(&tools),
                    rationale: "Box86 translates 32-bit x86 Linux applications on 32-bit ARM hosts.".to_string(),
                    limitations: vec!["Planned post-R2.".to_string()],
                })
            }
            (HostOs::Linux, _, _) => {
                let tools = collect_tools(host, &["qemu-x86_64", "qemu-aarch64", "qemu-riscv64"]);
                Some(ExecutionPlan {
                    strategy: ExecutionStrategyKind::ArchTranslation,
                    status: CompatibilityStatus::FeasiblePlanned,
                    planner_outcome: if tools.is_empty() {
                        PlannerOutcome::RuntimeUnavailable
                    } else {
                        PlannerOutcome::SupportedWithLimitations
                    },
                    module_id: "renv.arch_translate".to_string(),
                    module_name: "CPU Architecture Translation".to_string(),
                    can_execute_in_r0: false,
                    executable_now: false,
                    verified_runtime_status: if tools.is_empty() {
                        RuntimeAvailabilityStatus::Unavailable
                    } else {
                        RuntimeAvailabilityStatus::Discovered
                    },
                    requires_os_translation: false,
                    requires_arch_translation: true,
                    recommended_backends: vec![format!("QEMU linux-user (qemu-{})", guest_arch)],
                    detected_host_backends: tool_names(&tools),
                    rationale: format!(
                        "Linux user-mode QEMU translates {} instructions while forwarding Linux syscalls to the host kernel.",
                        guest_arch
                    ),
                    limitations: vec![
                        "Requires target-architecture dynamic linker and shared libraries (sysroot) for dynamically linked ELF binaries.".to_string(),
                        "Planned post-R2.".to_string(),
                    ],
                })
            }
            (HostOs::MacOs, Architecture::Arm64, Architecture::X86_64) => Some(ExecutionPlan {
                strategy: ExecutionStrategyKind::ArchTranslation,
                status: CompatibilityStatus::FeasiblePlanned,
                planner_outcome: PlannerOutcome::SupportedWithLimitations,
                module_id: "renv.arch_translate".to_string(),
                module_name: "CPU Architecture Translation".to_string(),
                can_execute_in_r0: false,
                executable_now: false,
                verified_runtime_status: RuntimeAvailabilityStatus::Discovered,
                requires_os_translation: false,
                requires_arch_translation: true,
                recommended_backends: vec!["Apple Rosetta 2 (macOS <= 27)".to_string()],
                detected_host_backends: Vec::new(),
                rationale: "Intel x86_64 macOS binaries require Rosetta 2 on Apple Silicon.".to_string(),
                limitations: vec![
                    "Apple has scheduled deprecation/removal of general-purpose Rosetta 2 for macOS desktop apps after macOS 27.".to_string(),
                    "Planned post-R2.".to_string(),
                ],
            }),
            _ => None,
        }
    }

    fn execute(
        &self,
        _analysis: &ApplicationAnalysis,
        plan: &ExecutionPlan,
        _request: &ExecutionRequest,
    ) -> Result<ExecutionResult> {
        refuse_unimplemented("renv.arch_translate", plan)
    }
}

/// 5. Android Compatibility Module.
#[derive(Debug, Default)]
pub struct AndroidCompatModule;

impl RuntimeModule for AndroidCompatModule {
    fn descriptor(&self) -> ModuleDescriptor {
        ModuleDescriptor {
            id: "renv.android".to_string(),
            name: "Android Compatibility".to_string(),
            version: "0.2.0-r2".to_string(),
            description: "Runs Android APK/APKS/AAB applications via Waydroid LXC containers on Linux or hardware-accelerated Android VMs on Windows/macOS.".to_string(),
            status: CompatibilityStatus::FeasiblePlanned,
            ecosystems: vec![Ecosystem::Android],
            external_backends: vec![
                "Waydroid (GPLv3, Linux LXC container)".to_string(),
                "QEMU / Android Emulator with KVM/WHPX/HVF".to_string(),
            ],
            license_boundary: "Out-of-process container / VM orchestration".to_string(),
        }
    }

    fn probe(&self, host: &HostEnvironment) -> ModuleAvailability {
        let tools = collect_tools(host, &["waydroid", "qemu-system-x86_64"]);
        ModuleAvailability {
            available_on_host: !tools.is_empty(),
            ready_to_execute_in_r0: false,
            detected_tools: tools,
            notes: "Android apps depend on ART, Binder IPC, SurfaceFlinger, and Android Framework services.".to_string(),
        }
    }

    fn plan(
        &self,
        analysis: &ApplicationAnalysis,
        host: &HostEnvironment,
    ) -> Option<ExecutionPlan> {
        if analysis.ecosystem != Ecosystem::Android {
            return None;
        }

        let needs_arm_translation = host.arch == Architecture::X86_64
            && analysis
                .architectures
                .iter()
                .any(|a| matches!(a, Architecture::Arm32 | Architecture::Arm64))
            && !analysis.architectures.contains(&Architecture::X86_64)
            && !analysis.architectures.contains(&Architecture::X86);

        let mut limitations = vec![
            "Android applications require ART, Binder IPC, and Android Framework services; Google Play Services / Play Integrity apps may fail on AOSP/LineageOS images.".to_string(),
            "Planned post-R2.".to_string(),
        ];
        if analysis.format == ExecutableFormat::Aab {
            limitations.push("AAB bundles must be compiled into device-specific APKs before installation.".to_string());
        }
        if needs_arm_translation {
            limitations.push("APK ships ARM-only native libraries; x86_64 hosts additionally require ARM binary translation (libndk_translation / libhoudini).".to_string());
        }

        match &host.os {
            HostOs::Linux => {
                let tools = collect_tools(host, &["waydroid"]);
                let mut backends =
                    vec!["Waydroid (LXC Android container sharing host Linux kernel)".to_string()];
                if needs_arm_translation {
                    backends.push("libndk_translation / libhoudini (ARM -> x86_64)".to_string());
                }
                Some(ExecutionPlan {
                    strategy: ExecutionStrategyKind::ContainerizedOs,
                    status: CompatibilityStatus::FeasiblePlanned,
                    planner_outcome: if tools.is_empty() {
                        PlannerOutcome::RuntimeUnavailable
                    } else {
                        PlannerOutcome::SupportedWithLimitations
                    },
                    module_id: "renv.android".to_string(),
                    module_name: "Android Compatibility".to_string(),
                    can_execute_in_r0: false,
                    executable_now: false,
                    verified_runtime_status: if tools.is_empty() {
                        RuntimeAvailabilityStatus::Unavailable
                    } else {
                        RuntimeAvailabilityStatus::Discovered
                    },
                    requires_os_translation: true,
                    requires_arch_translation: needs_arm_translation,
                    recommended_backends: backends,
                    detected_host_backends: tool_names(&tools),
                    rationale: "On Linux, Waydroid avoids full OS emulation by running Android userspace inside an LXC container using host kernel binder and memfd.".to_string(),
                    limitations,
                })
            }
            HostOs::Windows => {
                limitations.push("Microsoft officially discontinued Windows Subsystem for Android (WSA) on March 5, 2025; a WHPX-accelerated Android VM is required on Windows.".to_string());
                let tools = collect_tools(host, &["qemu-system-x86_64"]);
                Some(ExecutionPlan {
                    strategy: ExecutionStrategyKind::HardwareVirtualizedVm,
                    status: CompatibilityStatus::FeasiblePlanned,
                    planner_outcome: PlannerOutcome::RuntimeUnavailable,
                    module_id: "renv.android".to_string(),
                    module_name: "Android Compatibility".to_string(),
                    can_execute_in_r0: false,
                    executable_now: false,
                    verified_runtime_status: RuntimeAvailabilityStatus::Unavailable,
                    requires_os_translation: true,
                    requires_arch_translation: needs_arm_translation,
                    recommended_backends: vec!["QEMU / Android Emulator with WHPX".to_string()],
                    detected_host_backends: tool_names(&tools),
                    rationale: "Windows lacks a native Linux/Binder kernel; Android apps require a hardware-accelerated Android VM via WHPX.".to_string(),
                    limitations,
                })
            }
            HostOs::MacOs => {
                let tools = collect_tools(host, &["qemu-system-x86_64", "qemu-system-aarch64"]);
                Some(ExecutionPlan {
                    strategy: ExecutionStrategyKind::HardwareVirtualizedVm,
                    status: CompatibilityStatus::FeasiblePlanned,
                    planner_outcome: PlannerOutcome::RuntimeUnavailable,
                    module_id: "renv.android".to_string(),
                    module_name: "Android Compatibility".to_string(),
                    can_execute_in_r0: false,
                    executable_now: false,
                    verified_runtime_status: RuntimeAvailabilityStatus::Unavailable,
                    requires_os_translation: true,
                    requires_arch_translation: needs_arm_translation,
                    recommended_backends: vec!["QEMU / Android Emulator with Hypervisor.framework (HVF)".to_string()],
                    detected_host_backends: tool_names(&tools),
                    rationale: "macOS requires a hardware-accelerated Linux/Android VM via Hypervisor.framework to host ART and Binder.".to_string(),
                    limitations,
                })
            }
            _ => None,
        }
    }

    fn execute(
        &self,
        _analysis: &ApplicationAnalysis,
        plan: &ExecutionPlan,
        _request: &ExecutionRequest,
    ) -> Result<ExecutionResult> {
        refuse_unimplemented("renv.android", plan)
    }
}

/// 6. Java Runtime Module (JVM).
#[derive(Debug, Default)]
pub struct JavaRuntimeModule;

impl RuntimeModule for JavaRuntimeModule {
    fn descriptor(&self) -> ModuleDescriptor {
        ModuleDescriptor {
            id: "renv.jvm".to_string(),
            name: "Java Runtime (JVM)".to_string(),
            version: "0.2.0-r2".to_string(),
            description: "Executes cross-platform Java JAR and CLASS bytecode on a verified host JVM without OS emulation.".to_string(),
            status: CompatibilityStatus::FeasiblePlanned,
            ecosystems: vec![Ecosystem::Java],
            external_backends: vec!["OpenJDK / Temurin JVM (java)".to_string()],
            license_boundary: "Out-of-process JVM invocation (GPLv2 with Classpath Exception)".to_string(),
        }
    }

    fn probe(&self, host: &HostEnvironment) -> ModuleAvailability {
        let tools = collect_tools(host, &["java"]);
        ModuleAvailability {
            available_on_host: !tools.is_empty(),
            ready_to_execute_in_r0: false,
            detected_tools: tools,
            notes: "Discovered and verified by `renv runtime-info java`; managed execution launches post-R2.".to_string(),
        }
    }

    fn plan(
        &self,
        analysis: &ApplicationAnalysis,
        host: &HostEnvironment,
    ) -> Option<ExecutionPlan> {
        if !matches!(
            analysis.format,
            ExecutableFormat::JavaJar | ExecutableFormat::JavaClass
        ) {
            return None;
        }
        let tools = collect_tools(host, &["java"]);
        let mut limitations = vec![
            "JARs bundling platform-specific JNI native libraries remain constrained to those platforms.".to_string(),
            "Managed JVM dispatch is planned post-R2.".to_string(),
        ];
        if analysis.format == ExecutableFormat::JavaJar
            && !analysis.metadata.contains_key("jar_main_class")
        {
            limitations.push("No Main-Class manifest entry was detected (may be a library JAR or compressed manifest).".to_string());
        }
        Some(ExecutionPlan {
            strategy: ExecutionStrategyKind::ManagedRuntime,
            status: CompatibilityStatus::FeasiblePlanned,
            planner_outcome: if tools.is_empty() {
                PlannerOutcome::RuntimeUnavailable
            } else {
                PlannerOutcome::SupportedWithLimitations
            },
            module_id: "renv.jvm".to_string(),
            module_name: "Java Runtime (JVM)".to_string(),
            can_execute_in_r0: false,
            executable_now: false,
            verified_runtime_status: if tools.is_empty() {
                RuntimeAvailabilityStatus::Unavailable
            } else {
                RuntimeAvailabilityStatus::Discovered
            },
            requires_os_translation: false,
            requires_arch_translation: false,
            recommended_backends: vec!["Host JVM (java -jar / java)".to_string()],
            detected_host_backends: tool_names(&tools),
            rationale: "Java bytecode is architecture-neutral and runs directly on a native host JVM with zero OS emulation.".to_string(),
            limitations,
        })
    }

    fn execute(
        &self,
        _analysis: &ApplicationAnalysis,
        plan: &ExecutionPlan,
        _request: &ExecutionRequest,
    ) -> Result<ExecutionResult> {
        refuse_unimplemented("renv.jvm", plan)
    }
}

/// 7. .NET Runtime Module.
#[derive(Debug, Default)]
pub struct DotNetRuntimeModule;

impl RuntimeModule for DotNetRuntimeModule {
    fn descriptor(&self) -> ModuleDescriptor {
        ModuleDescriptor {
            id: "renv.dotnet".to_string(),
            name: ".NET Runtime".to_string(),
            version: "0.2.0-r2".to_string(),
            description: "Executes cross-platform .NET CLR assemblies via verified host .NET runtime (CoreCLR) without OS emulation.".to_string(),
            status: CompatibilityStatus::FeasiblePlanned,
            ecosystems: vec![Ecosystem::DotNet],
            external_backends: vec![".NET Runtime (dotnet, MIT)".to_string()],
            license_boundary: "Out-of-process dotnet host invocation (MIT)".to_string(),
        }
    }

    fn probe(&self, host: &HostEnvironment) -> ModuleAvailability {
        let tools = collect_tools(host, &["dotnet"]);
        ModuleAvailability {
            available_on_host: !tools.is_empty(),
            ready_to_execute_in_r0: false,
            detected_tools: tools,
            notes: "Verified via `renv runtime-info dotnet`; managed execution launches post-R2.".to_string(),
        }
    }

    fn plan(
        &self,
        analysis: &ApplicationAnalysis,
        host: &HostEnvironment,
    ) -> Option<ExecutionPlan> {
        if analysis.format != ExecutableFormat::DotNetAssembly {
            return None;
        }
        let tools = collect_tools(host, &["dotnet"]);
        let is_pure_il = analysis.guest_os == GuestOs::CrossPlatform;
        let mut limitations = vec![
            "Assemblies using Windows-only APIs (WPF, WinForms, P/Invoke to user32.dll) require Windows or Wine+Mono even when IL-only.".to_string(),
            "Managed .NET dispatch is planned post-R2.".to_string(),
        ];
        if !is_pure_il && host.os != HostOs::Windows {
            limitations.push("Mixed-mode or 32-bit-pinned .NET assembly contains native Windows dependencies.".to_string());
        }

        Some(ExecutionPlan {
            strategy: if is_pure_il || host.os == HostOs::Windows {
                ExecutionStrategyKind::ManagedRuntime
            } else {
                ExecutionStrategyKind::ApiCompatibilityLayer
            },
            status: CompatibilityStatus::FeasiblePlanned,
            planner_outcome: if tools.is_empty() {
                PlannerOutcome::RuntimeUnavailable
            } else {
                PlannerOutcome::SupportedWithLimitations
            },
            module_id: "renv.dotnet".to_string(),
            module_name: ".NET Runtime".to_string(),
            can_execute_in_r0: false,
            executable_now: false,
            verified_runtime_status: if tools.is_empty() {
                RuntimeAvailabilityStatus::Unavailable
            } else {
                RuntimeAvailabilityStatus::Discovered
            },
            requires_os_translation: !is_pure_il && host.os != HostOs::Windows,
            requires_arch_translation: false,
            recommended_backends: if is_pure_il || host.os == HostOs::Windows {
                vec!["Host .NET Runtime (dotnet)".to_string()]
            } else {
                vec!["Wine + Mono / .NET Desktop Runtime".to_string()]
            },
            detected_host_backends: tool_names(&tools),
            rationale: if is_pure_il {
                "Pure-IL .NET CLR assembly can execute on a verified native host .NET runtime without OS emulation."
            } else {
                "Mixed-mode .NET assembly binds native PE code in addition to CIL bytecode."
            }
            .to_string(),
            limitations,
        })
    }

    fn execute(
        &self,
        _analysis: &ApplicationAnalysis,
        plan: &ExecutionPlan,
        _request: &ExecutionRequest,
    ) -> Result<ExecutionResult> {
        refuse_unimplemented("renv.dotnet", plan)
    }
}

/// 8. WebAssembly Runtime Module.
#[derive(Debug, Default)]
pub struct WasmRuntimeModule;

impl RuntimeModule for WasmRuntimeModule {
    fn descriptor(&self) -> ModuleDescriptor {
        ModuleDescriptor {
            id: "renv.wasm".to_string(),
            name: "WebAssembly Runtime".to_string(),
            version: "0.2.0-r2".to_string(),
            description: "Executes portable, capability-sandboxed WebAssembly modules and WASI components via Wasmtime.".to_string(),
            status: CompatibilityStatus::FeasiblePlanned,
            ecosystems: vec![Ecosystem::Web],
            external_backends: vec!["Wasmtime (Apache-2.0 with LLVM Exception)".to_string()],
            license_boundary: "Embeddable Rust crate or out-of-process CLI (Apache-2.0 compatible)".to_string(),
        }
    }

    fn probe(&self, host: &HostEnvironment) -> ModuleAvailability {
        let tools = collect_tools(host, &["wasmtime", "wasmer"]);
        ModuleAvailability {
            available_on_host: !tools.is_empty(),
            ready_to_execute_in_r0: false,
            detected_tools: tools,
            notes: "Verified via `renv runtime-info wasmtime`; execution adapter lands post-R2.".to_string(),
        }
    }

    fn plan(
        &self,
        analysis: &ApplicationAnalysis,
        host: &HostEnvironment,
    ) -> Option<ExecutionPlan> {
        if !matches!(
            analysis.format,
            ExecutableFormat::WebAssemblyModule | ExecutableFormat::WebAssemblyComponent
        ) {
            return None;
        }
        let tools = collect_tools(host, &["wasmtime", "wasmer"]);
        Some(ExecutionPlan {
            strategy: ExecutionStrategyKind::ManagedRuntime,
            status: CompatibilityStatus::FeasiblePlanned,
            planner_outcome: if tools.is_empty() {
                PlannerOutcome::RuntimeUnavailable
            } else {
                PlannerOutcome::SupportedWithLimitations
            },
            module_id: "renv.wasm".to_string(),
            module_name: "WebAssembly Runtime".to_string(),
            can_execute_in_r0: false,
            executable_now: false,
            verified_runtime_status: if tools.is_empty() {
                RuntimeAvailabilityStatus::Unavailable
            } else {
                RuntimeAvailabilityStatus::Discovered
            },
            requires_os_translation: false,
            requires_arch_translation: false,
            recommended_backends: vec!["Wasmtime (Cranelift JIT / Pulley interpreter)".to_string()],
            detected_host_backends: tool_names(&tools),
            rationale: "WebAssembly modules are portable and execute via JIT/AOT with strong linear-memory sandboxing and WASI capabilities.".to_string(),
            limitations: vec![
                "Browser-only Wasm modules importing DOM/WebGL JS glue require a WebView/browser host rather than bare WASI.".to_string(),
                "Wasmtime execution adapter is planned post-R2.".to_string(),
            ],
        })
    }

    fn execute(
        &self,
        _analysis: &ApplicationAnalysis,
        plan: &ExecutionPlan,
        _request: &ExecutionRequest,
    ) -> Result<ExecutionResult> {
        refuse_unimplemented("renv.wasm", plan)
    }
}

/// 9. Web Application Module.
#[derive(Debug, Default)]
pub struct WebRuntimeModule;

impl RuntimeModule for WebRuntimeModule {
    fn descriptor(&self) -> ModuleDescriptor {
        ModuleDescriptor {
            id: "renv.web".to_string(),
            name: "Web & Script Runtime".to_string(),
            version: "0.2.0-r2".to_string(),
            description: "Executes HTML web apps via host system WebView and JavaScript apps via Node/Deno/Bun.".to_string(),
            status: CompatibilityStatus::FeasiblePlanned,
            ecosystems: vec![Ecosystem::Web],
            external_backends: vec![
                "Host System WebView (WebView2 / WebKitGTK / WKWebView)".to_string(),
                "node / deno / bun".to_string(),
            ],
            license_boundary: "Host OS WebView API or out-of-process JS runtime".to_string(),
        }
    }

    fn probe(&self, host: &HostEnvironment) -> ModuleAvailability {
        let tools = collect_tools(host, &["node", "deno", "bun"]);
        ModuleAvailability {
            available_on_host: !tools.is_empty(),
            ready_to_execute_in_r0: false,
            detected_tools: tools,
            notes: "Planned post-R2 lightweight WebView/JS runtime module.".to_string(),
        }
    }

    fn plan(
        &self,
        analysis: &ApplicationAnalysis,
        host: &HostEnvironment,
    ) -> Option<ExecutionPlan> {
        match analysis.format {
            ExecutableFormat::HtmlDocument => Some(ExecutionPlan {
                strategy: ExecutionStrategyKind::ManagedRuntime,
                status: CompatibilityStatus::FeasiblePlanned,
                planner_outcome: PlannerOutcome::SupportedWithLimitations,
                module_id: "renv.web".to_string(),
                module_name: "Web & Script Runtime".to_string(),
                can_execute_in_r0: false,
                executable_now: false,
                verified_runtime_status: RuntimeAvailabilityStatus::Discovered,
                requires_os_translation: false,
                requires_arch_translation: false,
                recommended_backends: vec![match host.os {
                    HostOs::Windows => "System WebView2 (Edge Chromium)".to_string(),
                    HostOs::Linux => "WebKitGTK / host browser".to_string(),
                    HostOs::MacOs => "WKWebView (macOS WebKit)".to_string(),
                    _ => "Host web browser".to_string(),
                }],
                detected_host_backends: Vec::new(),
                rationale: "HTML documents run inside the host OS's native WebView without bundling a duplicate browser engine.".to_string(),
                limitations: vec!["WebView host integration is planned post-R2.".to_string()],
            }),
            ExecutableFormat::JavaScript => {
                let tools = collect_tools(host, &["node", "deno", "bun"]);
                Some(ExecutionPlan {
                    strategy: ExecutionStrategyKind::ManagedRuntime,
                    status: CompatibilityStatus::FeasiblePlanned,
                    planner_outcome: if tools.is_empty() {
                        PlannerOutcome::RuntimeUnavailable
                    } else {
                        PlannerOutcome::SupportedWithLimitations
                    },
                    module_id: "renv.web".to_string(),
                    module_name: "Web & Script Runtime".to_string(),
                    can_execute_in_r0: false,
                    executable_now: false,
                    verified_runtime_status: if tools.is_empty() {
                        RuntimeAvailabilityStatus::Unavailable
                    } else {
                        RuntimeAvailabilityStatus::Discovered
                    },
                    requires_os_translation: false,
                    requires_arch_translation: false,
                    recommended_backends: vec!["Deno / Node.js / Bun".to_string()],
                    detected_host_backends: tool_names(&tools),
                    rationale: "Standalone JavaScript executes in a lightweight JS runtime.".to_string(),
                    limitations: vec![
                        "Browser-DOM scripts require an HTML host page / WebView.".to_string(),
                        "Planned post-R2.".to_string(),
                    ],
                })
            }
            _ => None,
        }
    }

    fn execute(
        &self,
        _analysis: &ApplicationAnalysis,
        plan: &ExecutionPlan,
        _request: &ExecutionRequest,
    ) -> Result<ExecutionResult> {
        refuse_unimplemented("renv.web", plan)
    }
}

/// 10. Apple Application Compatibility Module.
#[derive(Debug, Default)]
pub struct AppleCompatModule;

impl RuntimeModule for AppleCompatModule {
    fn descriptor(&self) -> ModuleDescriptor {
        ModuleDescriptor {
            id: "renv.apple".to_string(),
            name: "Apple Application Compatibility".to_string(),
            version: "0.2.0-r2".to_string(),
            description: "Evaluates macOS Mach-O and iOS IPA binaries with strict honesty about Darling limitations, FairPlay DRM, and Apple EULA boundaries.".to_string(),
            status: CompatibilityStatus::Experimental,
            ecosystems: vec![Ecosystem::Apple],
            external_backends: vec!["Darling (GPLv3, Linux x86_64 CLI-focused experimental)".to_string()],
            license_boundary: "Out-of-process invocation only; never bundles proprietary Apple frameworks or macOS images".to_string(),
        }
    }

    fn probe(&self, host: &HostEnvironment) -> ModuleAvailability {
        let tools = collect_tools(host, &["darling"]);
        ModuleAvailability {
            available_on_host: host.os == HostOs::Linux && !tools.is_empty(),
            ready_to_execute_in_r0: false,
            detected_tools: tools,
            notes: "Experimental for x86_64 macOS CLI apps on Linux via Darling; GUI macOS apps and iOS IPAs are largely unsupported on non-Apple hosts.".to_string(),
        }
    }

    fn plan(
        &self,
        analysis: &ApplicationAnalysis,
        host: &HostEnvironment,
    ) -> Option<ExecutionPlan> {
        if analysis.ecosystem != Ecosystem::Apple || analysis.format.is_library_only() {
            return None;
        }

        if analysis.drm_or_encrypted {
            return Some(ExecutionPlan {
                strategy: ExecutionStrategyKind::Unsupported,
                status: CompatibilityStatus::Unsupported,
                planner_outcome: PlannerOutcome::Unsupported,
                module_id: "renv.apple".to_string(),
                module_name: "Apple Application Compatibility".to_string(),
                can_execute_in_r0: false,
                executable_now: false,
                verified_runtime_status: RuntimeAvailabilityStatus::Unavailable,
                requires_os_translation: true,
                requires_arch_translation: false,
                recommended_backends: Vec::new(),
                detected_host_backends: Vec::new(),
                rationale: "Binary is encrypted with Apple FairPlay DRM (LC_ENCRYPTION_INFO cryptid != 0), which requires hardware keys and Apple ID authorization.".to_string(),
                limitations: vec!["Renv will never attempt to bypass FairPlay DRM.".to_string()],
            });
        }

        if analysis.format == ExecutableFormat::Ipa || analysis.guest_os == GuestOs::Ios {
            if host.os == HostOs::MacOs && host.arch == Architecture::Arm64 {
                return Some(ExecutionPlan {
                    strategy: ExecutionStrategyKind::NativeDirect,
                    status: CompatibilityStatus::FeasiblePlanned,
                    planner_outcome: PlannerOutcome::SupportedWithLimitations,
                    module_id: "renv.apple".to_string(),
                    module_name: "Apple Application Compatibility".to_string(),
                    can_execute_in_r0: false,
                    executable_now: false,
                    verified_runtime_status: RuntimeAvailabilityStatus::Discovered,
                    requires_os_translation: false,
                    requires_arch_translation: false,
                    recommended_backends: vec!["macOS Apple Silicon native iOS app support".to_string()],
                    detected_host_backends: Vec::new(),
                    rationale: "Apple Silicon macOS supports authorized iOS ARM64 apps directly via Apple's native frameworks.".to_string(),
                    limitations: vec!["Requires valid code signing / provisioning.".to_string()],
                });
            }
            return Some(ExecutionPlan {
                strategy: ExecutionStrategyKind::Unsupported,
                status: CompatibilityStatus::Unsupported,
                planner_outcome: PlannerOutcome::Unsupported,
                module_id: "renv.apple".to_string(),
                module_name: "Apple Application Compatibility".to_string(),
                can_execute_in_r0: false,
                executable_now: false,
                verified_runtime_status: RuntimeAvailabilityStatus::Unavailable,
                requires_os_translation: true,
                requires_arch_translation: host.arch != Architecture::Arm64,
                recommended_backends: Vec::new(),
                detected_host_backends: Vec::new(),
                rationale: format!(
                    "iOS IPA / iOS Mach-O applications are unsupported on {} ({}): proprietary UIKit/SwiftUI frameworks, code signing, and lack of a viable clean-room iOS runtime prevent execution.",
                    host.os, host.arch
                ),
                limitations: vec![
                    "No open-source compatibility layer supports mainstream iOS GUI apps.".to_string(),
                ],
            });
        }

        if host.os == HostOs::Linux
            && host.arch == Architecture::X86_64
            && analysis.architectures.contains(&Architecture::X86_64)
        {
            let tools = collect_tools(host, &["darling"]);
            return Some(ExecutionPlan {
                strategy: ExecutionStrategyKind::ApiCompatibilityLayer,
                status: CompatibilityStatus::Experimental,
                planner_outcome: if tools.is_empty() {
                    PlannerOutcome::RuntimeUnavailable
                } else {
                    PlannerOutcome::SupportedWithLimitations
                },
                module_id: "renv.apple".to_string(),
                module_name: "Apple Application Compatibility".to_string(),
                can_execute_in_r0: false,
                executable_now: false,
                verified_runtime_status: if tools.is_empty() {
                    RuntimeAvailabilityStatus::Unavailable
                } else {
                    RuntimeAvailabilityStatus::Discovered
                },
                requires_os_translation: true,
                requires_arch_translation: false,
                recommended_backends: vec!["Darling (experimental Linux clean-room Darwin layer)".to_string()],
                detected_host_backends: tool_names(&tools),
                rationale: "x86_64 macOS CLI binaries have experimental clean-room compatibility on x86_64 Linux via Darling.".to_string(),
                limitations: vec![
                    "Darling GUI framework coverage is incomplete; complex commercial macOS apps generally fail.".to_string(),
                ],
            });
        }

        Some(ExecutionPlan {
            strategy: ExecutionStrategyKind::Unsupported,
            status: CompatibilityStatus::Unsupported,
            planner_outcome: PlannerOutcome::Unsupported,
            module_id: "renv.apple".to_string(),
            module_name: "Apple Application Compatibility".to_string(),
            can_execute_in_r0: false,
            executable_now: false,
            verified_runtime_status: RuntimeAvailabilityStatus::Unavailable,
            requires_os_translation: true,
            requires_arch_translation: !analysis.architectures.contains(&host.arch),
            recommended_backends: Vec::new(),
            detected_host_backends: Vec::new(),
            rationale: format!(
                "macOS Mach-O is unsupported on {} ({}): no viable clean-room compatibility layer exists and Apple's EULA restricts macOS virtualization to Apple hardware.",
                host.os, host.arch
            ),
            limitations: vec![
                "Proprietary Apple frameworks cannot be redistributed.".to_string(),
            ],
        })
    }

    fn execute(
        &self,
        _analysis: &ApplicationAnalysis,
        plan: &ExecutionPlan,
        _request: &ExecutionRequest,
    ) -> Result<ExecutionResult> {
        refuse_unimplemented("renv.apple", plan)
    }
}
