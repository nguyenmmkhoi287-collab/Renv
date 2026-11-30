//! Real R1 execution, process lifecycle, security confirmation, dependency diagnostics,
//! runtime discovery, and verified strategy integration tests using `renv-test-helper`.

use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use renv_common::sha256::sha256_file;
use renv_common::{
    Abi, Architecture, DiagnosticCategory, DiscoveredRuntime, Endianness, ExecutableFormat,
    ExecutionStrategyKind, HostEnvironment, HostOs, ProcessState, RenvError,
    RuntimeAvailabilityStatus, TrustStatus, split_args_no_shell,
};
use renv_core::{NativeRunOptions, RenvEngine, SecurityPolicy, diagnose_application};
use renv_detect::{InspectOptions, inspect_reader};
use renv_tests::{
    build_elf_dynamic_fixture, build_pe_fixture, build_pe_with_imports_fixture,
};

fn helper_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_renv-test-helper"))
}

fn isolated_state_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = env_temp().join(format!(
        "renv_r1_state_{}_{}_{}",
        std::process::id(),
        tag,
        nanos
    ));
    let _ = fs::create_dir_all(&dir);
    dir
}

fn env_temp() -> PathBuf {
    std::env::temp_dir()
}

#[test]
fn real_native_execution_args_env_cwd_exit_code_and_streams() {
    let state = isolated_state_dir("exec_full");
    let engine = RenvEngine::with_state_dir(state.clone(), SecurityPolicy::default());
    let helper = helper_bin();

    // 1. Arguments without shell interpolation (shell metacharacters preserved literally!)
    let parsed = split_args_no_shell(
        r#"--echo-args "hello world" 'literal $PATH | & ; $(id)' plain-arg"#,
    )
    .unwrap();
    let (_rep, res) = engine
        .run_native(
            &helper,
            NativeRunOptions {
                args: parsed,
                capture_output: true,
                confirmed: true,
                ..NativeRunOptions::default()
            },
        )
        .expect("run helper with args");
    assert!(res.executed);
    assert_eq!(res.exit_code, Some(0));
    assert_eq!(res.state, ProcessState::Exited);
    let stdout = res.stdout.unwrap_or_default();
    assert!(stdout.contains("ARG:hello world"));
    assert!(stdout.contains("ARG:literal $PATH | & ; $(id)"));
    assert!(stdout.contains("ARG:plain-arg"));

    // 2. Environment variables + stdout & stderr capture + non-zero exit code
    let (_rep, res) = engine
        .run_native(
            &helper,
            NativeRunOptions {
                args: vec![
                    "--echo-env".to_string(),
                    "RENV_R1_TEST_VAR".to_string(),
                    "--stdout".to_string(),
                    "hello-out".to_string(),
                    "--stderr".to_string(),
                    "hello-err".to_string(),
                    "--exit".to_string(),
                    "42".to_string(),
                ],
                env_vars: vec![("RENV_R1_TEST_VAR".to_string(), "verified_value".to_string())],
                capture_output: true,
                confirmed: true,
                ..NativeRunOptions::default()
            },
        )
        .expect("run helper with env and exit code");
    assert_eq!(res.exit_code, Some(42));
    assert!(res.stdout.as_deref().unwrap_or("").contains("ENV:RENV_R1_TEST_VAR=verified_value"));
    assert!(res.stdout.as_deref().unwrap_or("").contains("hello-out"));
    assert!(res.stderr.as_deref().unwrap_or("").contains("hello-err"));

    // 3. Working directory verification
    let custom_cwd = state.join("workdir_check");
    fs::create_dir_all(&custom_cwd).unwrap();
    let expected_cwd = fs::canonicalize(&custom_cwd).unwrap();
    let (_rep, res) = engine
        .run_native(
            &helper,
            NativeRunOptions {
                args: vec!["--echo-cwd".to_string()],
                working_dir: Some(custom_cwd.clone()),
                capture_output: true,
                confirmed: true,
                ..NativeRunOptions::default()
            },
        )
        .expect("run helper with working dir");
    assert_eq!(res.exit_code, Some(0));
    let out = res.stdout.unwrap_or_default();
    let reported_cwd = out
        .lines()
        .find_map(|l| l.strip_prefix("CWD:"))
        .expect("CWD line present");
    assert_eq!(
        fs::canonicalize(reported_cwd).unwrap(),
        expected_cwd
    );

    // 4. Verify structured audit log was written
    let log_text = fs::read_to_string(engine.logger().path()).expect("read execution audit log");
    assert!(log_text.contains("\"process-completed\""));
    assert!(log_text.contains("\"confirmed\":true"));

    let _ = fs::remove_dir_all(&state);
}

#[test]
fn non_blocking_launch_tracking_and_real_termination() {
    let state = isolated_state_dir("lifecycle");
    let engine = RenvEngine::with_state_dir(state.clone(), SecurityPolicy::default());
    let helper = helper_bin();

    let (_rep, mut handle) = engine
        .launch_native(
            &helper,
            NativeRunOptions {
                args: vec!["--sleep-ms".to_string(), "15000".to_string()],
                capture_output: true,
                confirmed: true,
                ..NativeRunOptions::default()
            },
        )
        .expect("launch sleeping helper non-blocking");

    let pid = handle.pid();
    assert_eq!(handle.try_poll().unwrap(), ProcessState::Running);

    // Verify tracked process appears as running via ProcessRegistryStore reconciliation
    let tracked = engine.list_processes().unwrap();
    let found = tracked.iter().find(|p| p.pid == pid).expect("PID tracked");
    assert_eq!(found.state, ProcessState::Running);

    // Terminate via engine.terminate_process (same path as `renv terminate <PID>`)
    let term = engine
        .terminate_process(pid, Duration::from_millis(200), true)
        .expect("terminate tracked PID");
    assert!(term.terminated);

    // Reap child handle cleanly
    let done = handle.wait().expect("reap terminated child");
    assert_eq!(done.pid, pid);

    // Verify unknown PID termination is refused safely
    assert!(matches!(
        engine.terminate_process(u32::MAX - 1, Duration::from_millis(50), true),
        Err(RenvError::ProcessNotFound(_))
    ));

    let _ = fs::remove_dir_all(&state);
}

#[test]
fn security_confirmation_trust_allowlist_and_invalid_executables() {
    let state = isolated_state_dir("security");
    let mut engine = RenvEngine::with_state_dir(state.clone(), SecurityPolicy::default());
    let helper = helper_bin();

    // 1. Unconfirmed execution of untrusted binary MUST fail with ConfirmationRequired
    let denied = engine.run_native(
        &helper,
        NativeRunOptions {
            args: vec!["--noop".to_string()],
            confirmed: false,
            dry_run: false,
            ..NativeRunOptions::default()
        },
    );
    assert!(matches!(denied, Err(RenvError::ConfirmationRequired { .. })));

    // 2. Allowlisting SHA-256 upgrades trust to Trusted and permits execution without prompt
    let digest = sha256_file(&helper).unwrap();
    engine.policy_mut().trusted_sha256.insert(digest);
    let rep = engine
        .inspect(&helper, &InspectOptions { compute_sha256: true })
        .unwrap();
    assert_eq!(rep.security.trust_status, TrustStatus::Trusted);
    assert!(!rep.security.requires_confirmation);

    let (_rep, res) = engine
        .run_native(
            &helper,
            NativeRunOptions {
                args: vec!["--noop".to_string()],
                confirmed: false,
                ..NativeRunOptions::default()
            },
        )
        .expect("trusted binary executes without confirmation");
    assert!(res.executed);
    assert_eq!(res.exit_code, Some(0));

    // 3. Invalid paths and non-executables fail cleanly
    assert!(matches!(
        engine.run_native(&state, NativeRunOptions::default()),
        Err(RenvError::IsDirectory(_))
    ));
    assert!(matches!(
        engine.run_native(
            &state.join("does_not_exist.exe"),
            NativeRunOptions::default()
        ),
        Err(RenvError::FileNotFound(_))
    ));

    // Corrupt/random bytes file must be refused
    let bogus = state.join("corrupt.exe");
    fs::write(&bogus, b"NOT_A_VALID_EXECUTABLE_BINARY").unwrap();
    assert!(matches!(
        engine.run_native(
            &bogus,
            NativeRunOptions {
                confirmed: true,
                ..NativeRunOptions::default()
            }
        ),
        Err(RenvError::UnsupportedExecution { .. })
    ));

    let _ = fs::remove_dir_all(&state);
}

#[test]
fn detects_missing_shared_libraries_and_static_pie_elf() {
    // 1. Real PE import table extraction + missing DLL diagnostic
    let pe_bytes = build_pe_with_imports_fixture(&[
        "KERNEL32.dll",
        "renv_definitely_missing_lib_xyz999.dll",
    ]);
    let a_pe =
        inspect_reader(&mut Cursor::new(&pe_bytes), "missing_dep.exe", pe_bytes.len() as u64)
            .unwrap();
    assert!(a_pe
        .imported_libraries
        .iter()
        .any(|d| d.eq_ignore_ascii_case("KERNEL32.dll")));
    assert!(a_pe
        .imported_libraries
        .iter()
        .any(|d| d == "renv_definitely_missing_lib_xyz999.dll"));

    // Run diagnostics on a simulated Windows host (or real Windows host)
    let win_host = HostEnvironment {
        os: HostOs::Windows,
        os_family: "windows".to_string(),
        os_detail: "Windows".to_string(),
        arch: Architecture::X86_64,
        pointer_width_bits: 64,
        endianness: Endianness::Little,
        native_abi: Abi::Win64,
        probed_tools: Vec::new(),
    };
    let engine = RenvEngine::with_host(win_host.clone(), SecurityPolicy::default());
    let plan = engine.plan_verified(&a_pe, &[]);
    let diag = diagnose_application(&a_pe, &win_host, &plan, &[]);
    assert!(diag
        .missing_libraries
        .iter()
        .any(|m| m == "renv_definitely_missing_lib_xyz999.dll"));
    assert!(diag
        .diagnostics
        .iter()
        .any(|d| d.category == DiagnosticCategory::MissingSharedLibrary));

    // 2. Static-PIE ELF regression fix (DF_1_PIE without PT_INTERP MUST be ElfExecutable, not ElfSharedLibrary!)
    let static_pie = build_elf_dynamic_fixture(3, None, &[], true);
    let a_pie = inspect_reader(
        &mut Cursor::new(&static_pie),
        "static_pie_bin",
        static_pie.len() as u64,
    )
    .unwrap();
    assert_eq!(a_pie.format, ExecutableFormat::ElfExecutable);
    assert_eq!(a_pie.abi, Abi::LinuxStatic);
    assert_eq!(
        a_pie.metadata.get("elf_linkage").map(String::as_str),
        Some("static-pie")
    );

    // 3. Dynamic ELF DT_NEEDED extraction + missing .so diagnostic on simulated Linux host
    let dyn_elf = build_elf_dynamic_fixture(
        3,
        Some("/lib64/ld-linux-x86-64.so.2"),
        &["libc.so.6", "librenv_missing_999.so.1"],
        false,
    );
    let a_elf = inspect_reader(
        &mut Cursor::new(&dyn_elf),
        "dyn_app",
        dyn_elf.len() as u64,
    )
    .unwrap();
    assert_eq!(a_elf.format, ExecutableFormat::ElfExecutable);
    assert_eq!(
        a_elf.imported_libraries,
        vec!["libc.so.6", "librenv_missing_999.so.1"]
    );
    let linux_host = HostEnvironment {
        os: HostOs::Linux,
        os_family: "unix".to_string(),
        os_detail: "Linux".to_string(),
        arch: Architecture::X86_64,
        pointer_width_bits: 64,
        endianness: Endianness::Little,
        native_abi: Abi::GnuLinux,
        probed_tools: Vec::new(),
    };
    let linux_engine = RenvEngine::with_host(linux_host.clone(), SecurityPolicy::default());
    let elf_plan = linux_engine.plan_verified(&a_elf, &[]);
    let elf_diag = diagnose_application(&a_elf, &linux_host, &elf_plan, &[]);
    assert!(elf_diag
        .missing_libraries
        .iter()
        .any(|m| m == "librenv_missing_999.so.1"));
}

#[test]
fn runtime_discovery_and_verified_strategy_priority() {
    let engine = RenvEngine::new();
    let runtimes = engine.discover_runtimes();

    // All 10 required runtime categories must be probed.
    for id in [
        "wine", "proton", "qemu", "fex", "box64", "box86", "java", "dotnet", "android", "wasmtime",
    ] {
        assert!(
            runtimes.iter().any(|r| r.id == id),
            "expected runtime '{}' in discovery output",
            id
        );
    }

    // Verified strategy priority: when Wine is Verified on Linux ARM64 without a verified CPU
    // translator, combined API+Arch translation MUST NOT be selected (no silent unsafe fallback).
    let linux_arm_host = HostEnvironment {
        os: HostOs::Linux,
        os_family: "unix".to_string(),
        os_detail: "Linux ARM64".to_string(),
        arch: Architecture::Arm64,
        pointer_width_bits: 64,
        endianness: Endianness::Little,
        native_abi: Abi::GnuLinux,
        probed_tools: Vec::new(),
    };
    let arm_engine = RenvEngine::with_host(linux_arm_host, SecurityPolicy::default());
    let pe_x64 = build_pe_fixture(0x8664, true, false, 3, false, false);
    let app = inspect_reader(&mut Cursor::new(&pe_x64), "x64.exe", pe_x64.len() as u64).unwrap();

    let verified_wine_only = vec![DiscoveredRuntime {
        id: "wine".to_string(),
        name: "Wine".to_string(),
        status: RuntimeAvailabilityStatus::Verified,
        executable_path: Some("/usr/bin/wine".to_string()),
        version: Some("wine-11.0".to_string()),
        supported_architectures: vec![Architecture::X86_64],
        required_dependencies: Vec::new(),
        missing_dependencies: Vec::new(),
        operational_status: "verified".to_string(),
        verification_error: None,
        probe_duration_us: 10,
    }];

    // Missing verified FEX/Box64 -> refuses to select ApiAndArchTranslation!
    let plan_incomplete = arm_engine.plan_verified(&app, &verified_wine_only);
    assert_eq!(plan_incomplete.strategy, ExecutionStrategyKind::Unsupported);

    // With BOTH Wine and Box64 verified -> selects ApiAndArchTranslation!
    let mut both_verified = verified_wine_only;
    both_verified.push(DiscoveredRuntime {
        id: "box64".to_string(),
        name: "Box64".to_string(),
        status: RuntimeAvailabilityStatus::Verified,
        executable_path: Some("/usr/bin/box64".to_string()),
        version: Some("Box64 v0.3".to_string()),
        supported_architectures: vec![Architecture::X86_64],
        required_dependencies: Vec::new(),
        missing_dependencies: Vec::new(),
        operational_status: "verified".to_string(),
        verification_error: None,
        probe_duration_us: 10,
    });
    let plan_ready = arm_engine.plan_verified(&app, &both_verified);
    assert_eq!(
        plan_ready.strategy,
        ExecutionStrategyKind::ApiAndArchTranslation
    );
    assert_eq!(
        plan_ready.verified_runtime_status,
        RuntimeAvailabilityStatus::Verified
    );
}
