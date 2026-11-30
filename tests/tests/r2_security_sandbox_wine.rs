//! Comprehensive R2 test suite verifying:
//! - Phase 1 security audit fixes (TOCTOU hash check, PID reuse protection, env sanitization,
//!   NUL rejection, private state dir, relative runtime path refusal)
//! - Phase 2 platform OS sandboxing & honest Full/Partial/Strict enforcement reporting
//! - Phase 3 & 4 Wine backend & RuntimeAdapter registry (with real Linux Wine execution in CI)
//! - Phase 5 five-state execution planner classification
//! - Phase 6 parallel + validated cached runtime discovery

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use renv_common::sha256::sha256_file;
use renv_common::{
    Abi, Architecture, CompatibilityStatus, DiscoveredRuntime, Endianness,
    ExecutionStrategyKind, HostEnvironment, HostOs, ManagedProcessRecord, PlannerOutcome,
    ProcessState, RenvError, RuntimeAvailabilityStatus, SandboxEnforcementLevel, SandboxMode,
    split_args_no_shell,
};
use renv_core::{
    NativeRunOptions, RenvEngine, SecurityPolicy, verify_runtime_executable,
};
use renv_detect::inspect_reader;
use renv_runtime::{
    AdapterCompatibility, AdapterLaunchRequest, AdapterRegistry, PlanningContext, RuntimeAdapter,
    WineAdapter, clear_discovery_cache, discover_all_runtimes_parallel,
    discover_all_runtimes_sequential, discover_all_runtimes_with_cache,
};
#[cfg(any(windows, target_os = "linux"))]
use renv_sandbox::{FilesystemPolicy, NetworkPolicy, ResourceLimits};
use renv_sandbox::{
    HostSandboxCapabilities, SandboxPolicy, SandboxedSpawnSpec, build_sanitized_env,
    validate_env_vars,
};
use renv_tests::{build_elf_fixture, build_pe_fixture, build_zip_fixture, build_macho64_fixture};

fn helper_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_renv-test-helper"))
}

fn isolated_state_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "renv_r2_state_{}_{}_{}",
        std::process::id(),
        tag,
        nanos
    ));
    let _ = fs::create_dir_all(&dir);
    dir
}

fn sim_host(os: HostOs, arch: Architecture) -> HostEnvironment {
    HostEnvironment {
        os_family: if os == HostOs::Windows {
            "windows".to_string()
        } else {
            "unix".to_string()
        },
        os_detail: format!("Simulated {}", os),
        os,
        arch,
        pointer_width_bits: 64,
        endianness: Endianness::Little,
        native_abi: Abi::Unknown,
        probed_tools: Vec::new(),
    }
}

#[test]
fn phase1_security_toctou_pid_reuse_env_sanitization_and_private_state() {
    let state = isolated_state_dir("sec_audit");
    let engine = RenvEngine::with_state_dir(state.clone(), SecurityPolicy::default());
    let helper = helper_bin();

    // 1. VULN-01 / VULN-08: TOCTOU SHA-256 mismatch MUST refuse launch with [SEC-008].
    let fake_digest = "0".repeat(64);
    let toctou_err = engine.run_native(
        &helper,
        NativeRunOptions {
            args: vec!["--noop".to_string()],
            confirmed: true,
            expected_sha256: Some(fake_digest),
            ..NativeRunOptions::default()
        },
    );
    match toctou_err {
        Err(RenvError::SecurityPolicyDenied { reason }) => {
            assert!(
                reason.contains("[SEC-008]"),
                "expected [SEC-008] in error, got: {}",
                reason
            );
        }
        other => panic!("expected SecurityPolicyDenied([SEC-008]), got {:?}", other),
    }

    // Matching SHA-256 succeeds cleanly.
    let real_digest = sha256_file(&helper).expect("hash helper");
    let (_rep, ok_res) = engine
        .run_native(
            &helper,
            NativeRunOptions {
                args: vec!["--noop".to_string()],
                confirmed: true,
                expected_sha256: Some(real_digest),
                ..NativeRunOptions::default()
            },
        )
        .expect("matching SHA-256 should succeed");
    assert_eq!(ok_res.exit_code, Some(0));

    // 2. VULN-03: PID reuse protection refuses terminating an unrelated live process.
    let my_pid = std::process::id();
    let bogus_record = ManagedProcessRecord {
        pid: my_pid,
        target_path: "stale-target.exe".to_string(),
        canonical_path: "stale-target.exe".to_string(),
        args: Vec::new(),
        working_dir: None,
        runtime_id: "renv.native".to_string(),
        state: ProcessState::Running,
        exit_code: None,
        started_at_unix_ms: 1,
        updated_at_unix_ms: 1,
        memory_rss_kib: None,
        os_process_identity: Some("definitely_unrelated_recycled_image_999.exe".to_string()),
        sandbox_enforcement: SandboxEnforcementLevel::None,
    };
    engine.process_store().save(&bogus_record).expect("save synthetic record");
    let reuse_err = engine.terminate_process(my_pid, Duration::from_millis(50), true);
    match reuse_err {
        Err(RenvError::SecurityPolicyDenied { reason }) => {
            assert!(
                reason.contains("[SEC-010]"),
                "expected [SEC-010] PID reuse guard, got: {}",
                reason
            );
        }
        other => panic!("expected SecurityPolicyDenied([SEC-010]), got {:?}", other),
    }

    // 3. VULN-04: Environment validation & dangerous variable sanitization.
    assert!(validate_env_vars(&[("".to_string(), "v".to_string())]).is_err());
    assert!(validate_env_vars(&[("A=B".to_string(), "v".to_string())]).is_err());
    assert!(validate_env_vars(&[("A\0B".to_string(), "v".to_string())]).is_err());
    assert!(validate_env_vars(&[("KEY".to_string(), "val\0ue".to_string())]).is_err());

    let spec = SandboxedSpawnSpec {
        program: helper.clone(),
        args: Vec::new(),
        working_dir: None,
        env_vars: vec![("RENV_SAFE_CHECK".to_string(), "kept".to_string())],
        clear_env: false,
        strip_dangerous_env: true,
        capture_output: false,
        detach: false,
        expected_sha256: None,
        policy: SandboxPolicy::off(),
    };
    let sanitized = build_sanitized_env(&spec).expect("build sanitized env");
    assert!(!sanitized.iter().any(|(k, _)| k.eq_ignore_ascii_case("LD_PRELOAD")));
    assert!(!sanitized.iter().any(|(k, _)| k.eq_ignore_ascii_case("DYLD_INSERT_LIBRARIES")));
    assert!(sanitized.iter().any(|(k, v)| k == "RENV_SAFE_CHECK" && v == "kept"));

    // 4. VULN-06: Embedded NUL in `--args` rejected.
    assert!(split_args_no_shell("hello\0world").is_err());

    // 5. VULN-05: Relative runtime binary paths rejected.
    assert!(verify_runtime_executable(Path::new("relative/wine")).is_err());

    // 6. VULN-02: Default engine state root does not use world-writable `/tmp/renv-state`.
    let default_engine = RenvEngine::new();
    if std::env::var_os("RENV_HOME").is_none() {
        assert_ne!(
            default_engine.state_root(),
            std::env::temp_dir().join("renv-state")
        );
    }

    // 7. Audit log includes R2 sandbox metadata.
    let log_text = fs::read_to_string(engine.logger().path()).expect("read audit log");
    assert!(log_text.contains("\"sandbox_enforcement\":"));
    assert!(log_text.contains("\"sandbox_backend\":"));

    let _ = fs::remove_dir_all(&state);
}

#[test]
fn phase2_real_os_sandbox_enforcement_and_honest_reporting() {
    let state = isolated_state_dir("sandbox");
    let engine = RenvEngine::with_state_dir(state.clone(), SecurityPolicy::default());
    #[cfg(any(windows, target_os = "linux"))]
    let helper = helper_bin();

    // 1. Live sandbox capability probe returns real OS data.
    let caps = engine.probe_sandbox();
    assert!(!caps.os.is_empty());

    #[cfg(windows)]
    {
        assert!(caps.windows_job_objects);
        assert!(caps.windows_restricted_tokens);

        // 2a. Default BestEffort sandbox applies Windows Job Object + Restricted Token cleanly.
        let (_rep, res) = engine
            .run_native(
                &helper,
                NativeRunOptions {
                    args: vec!["--stdout".to_string(), "sandbox-ok".to_string()],
                    capture_output: true,
                    confirmed: true,
                    sandbox_policy: SandboxPolicy::default(),
                    ..NativeRunOptions::default()
                },
            )
            .expect("Windows BestEffort sandbox launch");
        assert_eq!(res.exit_code, Some(0));
        assert!(res.stdout.as_deref().unwrap_or("").contains("sandbox-ok"));
        assert!(
            res.sandbox_report.backend.contains("job-object"),
            "unexpected backend: {}",
            res.sandbox_report.backend
        );
        assert!(
            res.sandbox_report
                .active_protections
                .iter()
                .any(|p| p == "windows-job-kill-on-close"),
            "active protections: {:?}",
            res.sandbox_report.active_protections
        );
        assert_eq!(res.sandbox_report.enforcement, SandboxEnforcementLevel::Full);

        // 2b. REAL Job Object ActiveProcessLimit = 1 blocks spawning a child process!
        let mut proc_limit_policy = SandboxPolicy::default();
        proc_limit_policy.resources.max_processes = Some(1);
        let (_rep, fork_res) = engine
            .run_native(
                &helper,
                NativeRunOptions {
                    args: vec!["--spawn-child-sleep".to_string(), "100".to_string()],
                    capture_output: true,
                    confirmed: true,
                    sandbox_policy: proc_limit_policy,
                    ..NativeRunOptions::default()
                },
            )
            .expect("Windows Job Object process-limit launch");
        assert_eq!(
            fork_res.exit_code,
            Some(77),
            "expected ActiveProcessLimit=1 to block child spawn; stdout={:?} stderr={:?}",
            fork_res.stdout,
            fork_res.stderr
        );
        assert!(
            fork_res
                .stderr
                .as_deref()
                .unwrap_or("")
                .contains("SPAWN_FAILED")
        );

        // 2c. REAL Job Object ProcessMemoryLimit enforces commit memory ceiling!
        let mut mem_limit_policy = SandboxPolicy::default();
        mem_limit_policy.resources.max_memory_bytes = Some(32 * 1024 * 1024); // 32 MiB
        let (_rep, mem_res) = engine
            .run_native(
                &helper,
                NativeRunOptions {
                    args: vec!["--alloc-mb".to_string(), "256".to_string()],
                    capture_output: true,
                    confirmed: true,
                    sandbox_policy: mem_limit_policy,
                    ..NativeRunOptions::default()
                },
            )
            .expect("Windows Job Object memory-limit launch");
        assert_eq!(
            mem_res.exit_code,
            Some(78),
            "expected 32 MiB Job Object memory limit to deny 256 MiB alloc; stdout={:?} stderr={:?}",
            mem_res.stdout,
            mem_res.stderr
        );
        assert!(
            mem_res
                .stderr
                .as_deref()
                .unwrap_or("")
                .contains("ALLOC_FAILED")
        );

        // 2d. Honest Partial reporting: requesting FS + Network restriction without AppContainer
        // MUST report Partial and list missing protections explicitly (never falsely claim Full!).
        let partial_policy = SandboxPolicy {
            mode: SandboxMode::BestEffort,
            filesystem: FilesystemPolicy::Restricted {
                read_only: vec![state.clone()],
                read_write: Vec::new(),
            },
            network: NetworkPolicy::Deny,
            resources: ResourceLimits::default(),
            kill_on_close: true,
            drop_privileges: true,
            try_appcontainer: false,
        };
        let (_rep, partial_res) = engine
            .run_native(
                &helper,
                NativeRunOptions {
                    args: vec!["--noop".to_string()],
                    capture_output: true,
                    confirmed: true,
                    sandbox_policy: partial_policy.clone(),
                    ..NativeRunOptions::default()
                },
            )
            .expect("BestEffort partial sandbox launch");
        assert_eq!(
            partial_res.sandbox_report.enforcement,
            SandboxEnforcementLevel::Partial
        );
        assert!(
            partial_res
                .sandbox_report
                .missing_protections
                .iter()
                .any(|m| m.starts_with("filesystem-isolation"))
        );
        assert!(
            partial_res
                .sandbox_report
                .missing_protections
                .iter()
                .any(|m| m.starts_with("network-isolation"))
        );

        // 2e. Strict mode with FS + Network denial MUST either enforce real Windows AppContainer
        // kernel isolation (blocking writes with os error 5 & sockets with WSAEACCES 10013)
        // OR refuse launch with SandboxUnsupported (never run partially isolated!).
        let mut strict_policy = partial_policy;
        strict_policy.mode = SandboxMode::Strict;
        let blocked_file = state.join("appcontainer_must_not_write.txt");
        match engine.run_native(
            &helper,
            NativeRunOptions {
                args: vec![
                    "--write-file".to_string(),
                    blocked_file.to_string_lossy().into_owned(),
                    "forbidden".to_string(),
                ],
                capture_output: true,
                confirmed: true,
                sandbox_policy: strict_policy.clone(),
                ..NativeRunOptions::default()
            },
        ) {
            Ok((_rep, ac_res)) => {
                assert_eq!(ac_res.sandbox_report.backend, "windows-appcontainer+job-object");
                assert_eq!(ac_res.sandbox_report.enforcement, SandboxEnforcementLevel::Full);
                assert_eq!(
                    ac_res.exit_code,
                    Some(79),
                    "AppContainer must block file write outside container; stderr={:?}",
                    ac_res.stderr
                );
                assert!(!blocked_file.exists());

                // Verify AppContainer ALSO blocks network sockets at kernel level (WSAEACCES 10013).
                let (_r2, net_res) = engine
                    .run_native(
                        &helper,
                        NativeRunOptions {
                            args: vec!["--tcp-connect".to_string(), "1.1.1.1:80".to_string()],
                            capture_output: true,
                            confirmed: true,
                            sandbox_policy: strict_policy,
                            ..NativeRunOptions::default()
                        },
                    )
                    .expect("AppContainer network denial test");
                assert_eq!(net_res.sandbox_report.enforcement, SandboxEnforcementLevel::Full);
                assert_eq!(
                    net_res.exit_code,
                    Some(81),
                    "AppContainer must deny TCP socket; stderr={:?}",
                    net_res.stderr
                );
                assert!(
                    net_res
                        .stderr
                        .as_deref()
                        .unwrap_or("")
                        .contains("NET_FAILED")
                );
            }
            Err(RenvError::SandboxUnsupported { .. }) => {
                // Also valid if host target path lacks ALL APPLICATION PACKAGES ACLs.
            }
            Err(other) => panic!("unexpected Strict mode error on Windows: {:?}", other),
        }
    }

    #[cfg(target_os = "linux")]
    {
        let allowed_rw = state.join("allowed_rw");
        let disallowed_dir = state.join("disallowed");
        fs::create_dir_all(&allowed_rw).unwrap();
        fs::create_dir_all(&disallowed_dir).unwrap();
        let allowed_file = allowed_rw.join("ok.txt");
        let disallowed_file = disallowed_dir.join("blocked.txt");

        let helper_dir = helper.parent().unwrap().to_path_buf();
        let fs_policy = SandboxPolicy {
            mode: SandboxMode::BestEffort,
            filesystem: FilesystemPolicy::Restricted {
                read_only: vec![helper_dir],
                read_write: vec![allowed_rw.clone()],
            },
            network: NetworkPolicy::Deny,
            resources: ResourceLimits {
                max_memory_bytes: None,
                max_processes: Some(32),
                max_cpu_time_secs: Some(15),
            },
            kill_on_close: true,
            drop_privileges: true,
            try_appcontainer: false,
        };

        // Allowed write should succeed.
        let (_rep, ok_w) = engine
            .run_native(
                &helper,
                NativeRunOptions {
                    args: vec![
                        "--write-file".to_string(),
                        allowed_file.to_string_lossy().into_owned(),
                        "hello-sandbox".to_string(),
                    ],
                    capture_output: true,
                    confirmed: true,
                    sandbox_policy: fs_policy.clone(),
                    ..NativeRunOptions::default()
                },
            )
            .expect("Linux sandbox allowed write");
        assert_eq!(ok_w.exit_code, Some(0));

        // If Bubblewrap or Landlock is available on this Linux kernel, disallowed write MUST fail!
        let require_linux = std::env::var("RENV_REQUIRE_LINUX_SANDBOX").as_deref() == Ok("1");
        if require_linux {
            assert!(
                caps.bubblewrap_path.is_some() || caps.landlock_abi_version.is_some(),
                "RENV_REQUIRE_LINUX_SANDBOX=1 but neither bubblewrap nor Landlock is available"
            );
        }
        if caps.bubblewrap_path.is_some() || caps.landlock_abi_version.is_some() {
            let (_rep, blocked_w) = engine
                .run_native(
                    &helper,
                    NativeRunOptions {
                        args: vec![
                            "--write-file".to_string(),
                            disallowed_file.to_string_lossy().into_owned(),
                            "should-fail".to_string(),
                        ],
                        capture_output: true,
                        confirmed: true,
                        sandbox_policy: fs_policy,
                        ..NativeRunOptions::default()
                    },
                )
                .expect("Linux sandbox disallowed write invocation");
            assert_eq!(
                blocked_w.exit_code,
                Some(79),
                "expected Linux sandbox ({}) to block write outside allowed_rw; stdout={:?} stderr={:?}",
                blocked_w.sandbox_report.backend,
                blocked_w.stdout,
                blocked_w.stderr
            );
            assert!(!disallowed_file.exists());
        }
    }

    let _ = fs::remove_dir_all(&state);
}

#[test]
fn phase3_and_phase4_wine_adapter_and_registry_validation() {
    let registry = AdapterRegistry::with_builtin_adapters();
    let expected_ids = ["wine", "proton", "qemu", "fex", "box64", "box86", "android"];
    for id in expected_ids {
        assert!(
            registry.get(id).is_some(),
            "missing Phase 4 adapter '{}'",
            id
        );
    }

    let pe_x64_bytes = build_pe_fixture(0x8664, true, false, 3, false, false);
    let pe_x64 = inspect_reader(
        &mut Cursor::new(&pe_x64_bytes),
        "app.exe",
        pe_x64_bytes.len() as u64,
    )
    .unwrap();
    let pe_arm64_bytes = build_pe_fixture(0xAA64, true, false, 3, false, false);
    let pe_arm64 = inspect_reader(
        &mut Cursor::new(&pe_arm64_bytes),
        "arm64.exe",
        pe_arm64_bytes.len() as u64,
    )
    .unwrap();

    let linux_x64 = sim_host(HostOs::Linux, Architecture::X86_64);
    let linux_arm64 = sim_host(HostOs::Linux, Architecture::Arm64);
    let win_x64 = sim_host(HostOs::Windows, Architecture::X86_64);

    let verified_wine = DiscoveredRuntime {
        id: "wine".to_string(),
        name: "Wine".to_string(),
        status: RuntimeAvailabilityStatus::Verified,
        executable_path: Some("/usr/bin/wine".to_string()),
        version: Some("wine-10.0".to_string()),
        supported_architectures: vec![Architecture::X86_64, Architecture::X86],
        required_dependencies: Vec::new(),
        missing_dependencies: Vec::new(),
        operational_status: "verified".to_string(),
        verification_error: None,
        probe_duration_us: 100,
    };
    let broken_wine = DiscoveredRuntime {
        status: RuntimeAvailabilityStatus::Discovered,
        verification_error: Some("wineserver missing".to_string()),
        ..verified_wine.clone()
    };
    let missing_wine = DiscoveredRuntime {
        status: RuntimeAvailabilityStatus::Unavailable,
        executable_path: None,
        version: None,
        ..verified_wine.clone()
    };

    let wine = WineAdapter;
    assert!(wine.is_execution_implemented());
    assert!(matches!(
        wine.evaluate(&pe_x64, &linux_x64, &verified_wine),
        AdapterCompatibility::Ready { .. }
    ));
    assert!(matches!(
        wine.evaluate(&pe_x64, &linux_x64, &broken_wine),
        AdapterCompatibility::RuntimeUnavailable { .. }
    ));
    assert!(matches!(
        wine.evaluate(&pe_x64, &linux_x64, &missing_wine),
        AdapterCompatibility::RuntimeUnavailable { .. }
    ));
    assert!(matches!(
        wine.evaluate(&pe_x64, &win_x64, &verified_wine),
        AdapterCompatibility::Incompatible { .. }
    ));
    assert!(matches!(
        wine.evaluate(&pe_x64, &linux_arm64, &verified_wine),
        AdapterCompatibility::Incompatible { .. }
    ));
    assert!(matches!(
        wine.evaluate(&pe_arm64, &linux_x64, &verified_wine),
        AdapterCompatibility::Incompatible { .. }
    ));

    // Wine prepare_launch MUST reject relative/non-existent Wine binary paths.
    let mut bad_path_wine = verified_wine.clone();
    bad_path_wine.executable_path = Some("relative/wine".to_string());
    let launch_req = AdapterLaunchRequest {
        target_canonical_path: PathBuf::from("/tmp/app.exe"),
        target_sha256: None,
        args: vec!["--help".to_string()],
        working_dir: None,
        env_vars: Vec::new(),
        state_root: std::env::temp_dir(),
    };
    assert!(wine
        .prepare_launch(&pe_x64, &linux_x64, &bad_path_wine, &launch_req)
        .is_err());

    // All 6 non-Wine Phase 4 adapters MUST explicitly report unimplemented and refuse launch!
    for id in ["proton", "qemu", "fex", "box64", "box86", "android"] {
        let adapter = registry.get(id).unwrap();
        assert!(
            !adapter.is_execution_implemented(),
            "adapter '{}' must honestly report execution unimplemented in R2",
            id
        );
        let dummy_rt = DiscoveredRuntime {
            id: id.to_string(),
            name: adapter.name().to_string(),
            status: RuntimeAvailabilityStatus::Verified,
            executable_path: Some(format!("/usr/bin/{}", id)),
            version: Some("1.0".to_string()),
            supported_architectures: vec![Architecture::X86_64],
            required_dependencies: Vec::new(),
            missing_dependencies: Vec::new(),
            operational_status: "verified".to_string(),
            verification_error: None,
            probe_duration_us: 1,
        };
        assert!(matches!(
            adapter.prepare_launch(&pe_x64, &linux_x64, &dummy_rt, &launch_req),
            Err(RenvError::UnsupportedExecution { .. })
        ));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn phase3_real_linux_wine_execution_when_available() {
    let require_wine = std::env::var("RENV_REQUIRE_WINE_TEST").as_deref() == Ok("1");
    let Some(pe_env) = std::env::var_os("RENV_TEST_WINDOWS_PE") else {
        assert!(
            !require_wine,
            "RENV_REQUIRE_WINE_TEST=1 set but RENV_TEST_WINDOWS_PE is missing"
        );
        eprintln!("[skip] RENV_TEST_WINDOWS_PE not set; real Wine PE execution skipped locally.");
        return;
    };
    let pe_path = PathBuf::from(pe_env);
    assert!(
        pe_path.is_file(),
        "RENV_TEST_WINDOWS_PE '{}' does not exist",
        pe_path.display()
    );

    let state = isolated_state_dir("linux_wine_real");
    let engine = RenvEngine::with_state_dir(state.clone(), SecurityPolicy::default());
    let wine_rt = WineAdapter.discover(engine.host());
    if wine_rt.status != RuntimeAvailabilityStatus::Verified {
        assert!(
            !require_wine,
            "RENV_REQUIRE_WINE_TEST=1 set but Wine is not operationally verified: {:?}",
            wine_rt
        );
        eprintln!(
            "[skip] Wine not verified on this Linux host ({:?}); skipping real Wine launch.",
            wine_rt.operational_status
        );
        let _ = fs::remove_dir_all(&state);
        return;
    }

    let custom_cwd = state.join("wine_cwd");
    fs::create_dir_all(&custom_cwd).unwrap();

    let (report, res) = engine
        .run_application(
            &pe_path,
            NativeRunOptions {
                args: vec![
                    "--echo-env".to_string(),
                    "RENV_WINE_TEST_VAR".to_string(),
                    "--stdout".to_string(),
                    "hello-from-wine".to_string(),
                    "--stderr".to_string(),
                    "stderr-from-wine".to_string(),
                    "--exit".to_string(),
                    "42".to_string(),
                ],
                working_dir: Some(custom_cwd),
                env_vars: vec![(
                    "RENV_WINE_TEST_VAR".to_string(),
                    "wine_env_verified".to_string(),
                )],
                capture_output: true,
                confirmed: true,
                timeout_ms: Some(30_000),
                sandbox_policy: SandboxPolicy::off(),
                ..NativeRunOptions::default()
            },
        )
        .expect("real Linux Wine execution of Windows PE");

    assert_eq!(report.execution_plan.module_id, "renv.windows");
    assert_eq!(
        report.execution_plan.strategy,
        ExecutionStrategyKind::ApiCompatibilityLayer
    );
    assert!(report.execution_plan.executable_now);
    assert!(res.executed);
    assert!(res.runtime_executable.is_some());
    assert_eq!(res.exit_code, Some(42));
    let out = res.stdout.unwrap_or_default();
    let err = res.stderr.unwrap_or_default();
    assert!(
        out.contains("ENV:RENV_WINE_TEST_VAR=wine_env_verified"),
        "stdout was: {}",
        out
    );
    assert!(out.contains("hello-from-wine"), "stdout was: {}", out);
    assert!(err.contains("stderr-from-wine"), "stderr was: {}", err);

    let _ = fs::remove_dir_all(&state);
}

#[test]
fn phase5_five_state_execution_planner() {
    let linux_x64 = sim_host(HostOs::Linux, Architecture::X86_64);
    let win_x64 = sim_host(HostOs::Windows, Architecture::X86_64);
    let linux_engine = RenvEngine::with_host(linux_x64.clone(), SecurityPolicy::default());
    let win_engine = RenvEngine::with_host(win_x64.clone(), SecurityPolicy::default());

    let elf_bytes = build_elf_fixture(true, true, 2, 62, false, Some("/lib64/ld-linux-x86-64.so.2"));
    let elf = inspect_reader(&mut Cursor::new(&elf_bytes), "app", elf_bytes.len() as u64).unwrap();
    let pe_bytes = build_pe_fixture(0x8664, true, false, 3, false, false);
    let pe = inspect_reader(&mut Cursor::new(&pe_bytes), "app.exe", pe_bytes.len() as u64).unwrap();
    let drv_bytes = build_pe_fixture(0x8664, true, false, 1, false, false);
    let drv = inspect_reader(&mut Cursor::new(&drv_bytes), "drv.sys", drv_bytes.len() as u64).unwrap();
    let bionic_bytes = build_elf_fixture(true, true, 3, 62, false, Some("/system/bin/linker64"));
    let bionic = inspect_reader(
        &mut Cursor::new(&bionic_bytes),
        "bionic_bin",
        bionic_bytes.len() as u64,
    )
    .unwrap();
    let ios_macho = build_macho64_fixture(0x0100_000C, 2, true);
    let ipa_bytes = build_zip_fixture(
        &[
            ("Payload/App.app/Info.plist", b"plist"),
            ("Payload/App.app/App", &ios_macho),
        ],
        false,
    );
    let ipa = inspect_reader(&mut Cursor::new(&ipa_bytes), "App.ipa", ipa_bytes.len() as u64).unwrap();

    let full_linux_caps = HostSandboxCapabilities {
        os: "linux".to_string(),
        supports_full_isolation: true,
        available_mechanisms: vec!["bubblewrap".to_string()],
        limitations: Vec::new(),
        landlock_abi_version: Some(4),
        bubblewrap_path: Some("/usr/bin/bwrap".to_string()),
        seccomp_available: true,
        windows_job_objects: false,
        windows_restricted_tokens: false,
        windows_appcontainer_api: false,
        macos_seatbelt_available: false,
    };
    let win_partial_caps = HostSandboxCapabilities {
        os: "windows".to_string(),
        supports_full_isolation: false,
        available_mechanisms: vec!["windows-job-object".to_string()],
        limitations: Vec::new(),
        landlock_abi_version: None,
        bubblewrap_path: None,
        seccomp_available: false,
        windows_job_objects: true,
        windows_restricted_tokens: true,
        windows_appcontainer_api: true,
        macos_seatbelt_available: false,
    };

    // State 1: SupportedAndVerified
    let default_sb = SandboxPolicy::default();
    let p1 = linux_engine.plan_verified_with_context(
        &elf,
        &PlanningContext {
            discovered_runtimes: &[],
            sandbox_caps: Some(&full_linux_caps),
            sandbox_policy: Some(&default_sb),
            missing_libraries: &[],
        },
    );
    assert_eq!(p1.planner_outcome, PlannerOutcome::SupportedAndVerified);
    assert!(p1.executable_now);

    // State 2a: SupportedWithLimitations (Linux x64 + Verified Wine -> Windows PE runnable now!)
    let verified_wine = vec![DiscoveredRuntime {
        id: "wine".to_string(),
        name: "Wine".to_string(),
        status: RuntimeAvailabilityStatus::Verified,
        executable_path: Some("/usr/bin/wine".to_string()),
        version: Some("wine-10.0".to_string()),
        supported_architectures: vec![Architecture::X86_64, Architecture::X86],
        required_dependencies: Vec::new(),
        missing_dependencies: Vec::new(),
        operational_status: "verified".to_string(),
        verification_error: None,
        probe_duration_us: 10,
    }];
    let p2_wine = linux_engine.plan_verified_with_context(
        &pe,
        &PlanningContext {
            discovered_runtimes: &verified_wine,
            sandbox_caps: Some(&full_linux_caps),
            sandbox_policy: Some(&default_sb),
            missing_libraries: &[],
        },
    );
    assert_eq!(p2_wine.planner_outcome, PlannerOutcome::SupportedWithLimitations);
    assert_eq!(p2_wine.strategy, ExecutionStrategyKind::ApiCompatibilityLayer);
    assert_eq!(p2_wine.status, CompatibilityStatus::Implemented);
    assert!(p2_wine.executable_now);

    // State 2b: SupportedWithLimitations (Windows native with BestEffort FS+Net without AppContainer)
    let best_effort_fs = SandboxPolicy::restricted_best_effort(vec![], vec![], true);
    let p2_win = win_engine.plan_verified_with_context(
        &pe,
        &PlanningContext {
            discovered_runtimes: &[],
            sandbox_caps: Some(&win_partial_caps),
            sandbox_policy: Some(&best_effort_fs),
            missing_libraries: &[],
        },
    );
    assert_eq!(p2_win.planner_outcome, PlannerOutcome::SupportedWithLimitations);
    assert!(p2_win.executable_now);

    // State 3: RuntimeUnavailable (Linux x64 + Windows PE without verified Wine — NEVER silently selected!)
    let p3 = linux_engine.plan_verified_with_context(
        &pe,
        &PlanningContext {
            discovered_runtimes: &[],
            sandbox_caps: Some(&full_linux_caps),
            sandbox_policy: Some(&default_sb),
            missing_libraries: &[],
        },
    );
    assert_eq!(p3.planner_outcome, PlannerOutcome::RuntimeUnavailable);
    assert!(!p3.executable_now);

    // State 4a: Incompatible (missing shared library)
    let missing = vec!["libmissing_dep.so.1".to_string()];
    let p4_lib = linux_engine.plan_verified_with_context(
        &elf,
        &PlanningContext {
            discovered_runtimes: &[],
            sandbox_caps: Some(&full_linux_caps),
            sandbox_policy: Some(&default_sb),
            missing_libraries: &missing,
        },
    );
    assert_eq!(p4_lib.planner_outcome, PlannerOutcome::Incompatible);
    assert!(!p4_lib.executable_now);

    // State 4b: Incompatible (Strict sandbox unsupported on host)
    let mut strict_sb = best_effort_fs;
    strict_sb.mode = SandboxMode::Strict;
    let p4_strict = win_engine.plan_verified_with_context(
        &pe,
        &PlanningContext {
            discovered_runtimes: &[],
            sandbox_caps: Some(&win_partial_caps),
            sandbox_policy: Some(&strict_sb),
            missing_libraries: &[],
        },
    );
    assert_eq!(p4_strict.planner_outcome, PlannerOutcome::Incompatible);
    assert!(!p4_strict.executable_now);

    // State 4c: Incompatible (Android Bionic ABI on desktop Linux)
    let p4_abi = linux_engine.plan_verified(&bionic, &[]);
    assert_eq!(p4_abi.planner_outcome, PlannerOutcome::Incompatible);
    assert!(!p4_abi.executable_now);

    // State 5: Unsupported (kernel driver & FairPlay-encrypted IPA)
    let p5_drv = win_engine.plan_verified(&drv, &[]);
    assert_eq!(p5_drv.planner_outcome, PlannerOutcome::Unsupported);
    assert!(!p5_drv.executable_now);

    let p5_ipa = linux_engine.plan_verified(&ipa, &[]);
    assert_eq!(p5_ipa.planner_outcome, PlannerOutcome::Unsupported);
    assert!(!p5_ipa.executable_now);
}

#[test]
fn phase6_parallel_and_cached_runtime_discovery_consistency() {
    let engine = RenvEngine::new();
    clear_discovery_cache();

    let seq = discover_all_runtimes_sequential(engine.host());
    let par = discover_all_runtimes_parallel(engine.host());
    let cold_cached = discover_all_runtimes_with_cache(engine.host(), true);
    let warm_cached = discover_all_runtimes_with_cache(engine.host(), true);

    let seq_sig: Vec<(&str, RuntimeAvailabilityStatus)> =
        seq.iter().map(|r| (r.id.as_str(), r.status)).collect();
    let par_sig: Vec<(&str, RuntimeAvailabilityStatus)> =
        par.iter().map(|r| (r.id.as_str(), r.status)).collect();
    let cold_sig: Vec<(&str, RuntimeAvailabilityStatus)> = cold_cached
        .iter()
        .map(|r| (r.id.as_str(), r.status))
        .collect();
    let warm_sig: Vec<(&str, RuntimeAvailabilityStatus)> = warm_cached
        .iter()
        .map(|r| (r.id.as_str(), r.status))
        .collect();

    assert_eq!(seq_sig, par_sig);
    assert_eq!(par_sig, cold_sig);
    assert_eq!(cold_sig, warm_sig);
}
