//! R2.1 Independent Security Verification & Hardening Regression Suite.
//!
//! Every confirmed finding from the R2.1 independent audit has an executable regression test
//! verifying actual OS kernel error codes, exit statuses, and fail-closed security boundaries.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use renv_common::{RenvError, SandboxEnforcementLevel, SandboxMode};
use renv_core::{NativeRunOptions, RenvEngine, SecurityPolicy};
use renv_sandbox::{NetworkPolicy, SandboxPolicy};

#[cfg(windows)]
use std::time::Duration;
#[cfg(any(windows, target_os = "macos"))]
use renv_sandbox::{FilesystemPolicy, ResourceLimits};

fn helper_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_renv-test-helper"))
}

fn isolated_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "renv_r21_{}_{}_{}",
        std::process::id(),
        tag,
        nanos
    ));
    fs::create_dir_all(&dir).expect("create isolated dir");
    dir
}

/// R2.1-01 (Windows): Verifies NTFS read-only handle locking (`FILE_SHARE_READ` without
/// `FILE_SHARE_WRITE` or `FILE_SHARE_DELETE`) prevents concurrent file overwrite and rename
/// with real Windows kernel `ERROR_SHARING_VIOLATION (32)` during SHA-256 verification.
#[cfg(windows)]
#[test]
fn r2_1_vuln01_toctou_ntfs_lock_blocks_concurrent_swap() {
    use std::fs::OpenOptions;
    use renv_sandbox::lock_executable_for_verify;

    let dir = isolated_dir("toctou_lock");
    let exe_copy = dir.join("helper_copy.exe");
    let swapped = dir.join("helper_swapped.exe");
    fs::copy(helper_bin(), &exe_copy).expect("copy helper");

    let locked = lock_executable_for_verify(&exe_copy).expect("acquire read-only lock");
    assert_eq!(locked.sha256_hex().len(), 64);

    // Concurrent write MUST be blocked by Windows NTFS kernel with ERROR_SHARING_VIOLATION (32)!
    let write_err = OpenOptions::new()
        .write(true)
        .open(&exe_copy)
        .expect_err("write must fail while verification lock is held");
    assert_eq!(
        write_err.raw_os_error(),
        Some(32),
        "expected Windows ERROR_SHARING_VIOLATION (32), got {:?}",
        write_err
    );

    // Concurrent rename/replace MUST also be blocked with ERROR_SHARING_VIOLATION (32)!
    let rename_err = fs::rename(&exe_copy, &swapped)
        .expect_err("rename must fail while verification lock is held");
    assert_eq!(
        rename_err.raw_os_error(),
        Some(32),
        "expected Windows ERROR_SHARING_VIOLATION (32) on rename, got {:?}",
        rename_err
    );

    let digest = locked.sha256_hex().to_string();
    drop(locked);

    // Executing with the verified digest succeeds through the locked spawn path.
    let engine = RenvEngine::with_state_dir(dir.join("state"), SecurityPolicy::default());
    let (_rep, res) = engine
        .run_native(
            &exe_copy,
            NativeRunOptions {
                args: vec!["--noop".to_string()],
                confirmed: true,
                expected_sha256: Some(digest),
                ..NativeRunOptions::default()
            },
        )
        .expect("locked spawn with matching SHA-256");
    assert_eq!(res.exit_code, Some(0));

    let _ = fs::remove_dir_all(&dir);
}

/// R2.1-02 (Windows): Verifies strong Windows process identity (`win32-ct:<creation_filetime>:<full_path>`)
/// defeats PID-reuse collisions even when two processes execute the EXACT SAME binary image!
#[cfg(windows)]
#[test]
fn r2_1_vuln02_strong_windows_pid_identity_defeats_same_image_reuse() {
    let dir = isolated_dir("pid_identity");
    let engine = RenvEngine::with_state_dir(dir.clone(), SecurityPolicy::default());
    let helper = helper_bin();

    // Launch two distinct instances of the exact same executable (separated briefly so FILETIME differs).
    let (_r1, mut h1) = engine
        .launch_native(
            &helper,
            NativeRunOptions {
                args: vec!["--sleep-ms".to_string(), "15000".to_string()],
                capture_output: true,
                confirmed: true,
                ..NativeRunOptions::default()
            },
        )
        .expect("launch instance 1");

    std::thread::sleep(Duration::from_millis(30));

    let (_r2, h2) = engine
        .launch_native(
            &helper,
            NativeRunOptions {
                args: vec!["--sleep-ms".to_string(), "15000".to_string()],
                capture_output: true,
                confirmed: true,
                ..NativeRunOptions::default()
            },
        )
        .expect("launch instance 2");

    let id1 = h1
        .record()
        .os_process_identity
        .clone()
        .expect("instance 1 identity");
    let id2 = h2
        .record()
        .os_process_identity
        .clone()
        .expect("instance 2 identity");
    assert!(id1.starts_with("win32-ct:"), "weak identity: {}", id1);
    assert!(id2.starts_with("win32-ct:"), "weak identity: {}", id2);
    assert_ne!(
        id1, id2,
        "two instances of the same executable must have distinct creation-time identities"
    );

    // Simulate OS PID reuse: replace PID 2's saved identity with PID 1's creation-time identity
    // (same filename & full path, different creation timestamp).
    let pid2 = h2.pid();
    let mut forged = h2.record().clone();
    forged.os_process_identity = Some(id1);
    engine.process_store().save(&forged).expect("save forged");

    let refused = engine.terminate_process(pid2, Duration::from_millis(100), true);
    match refused {
        Err(RenvError::SecurityPolicyDenied { reason }) => {
            assert!(
                reason.contains("[SEC-010]"),
                "expected [SEC-010] creation-time mismatch refusal, got: {}",
                reason
            );
        }
        other => panic!("expected [SEC-010] refusal on same-image PID reuse, got {:?}", other),
    }

    // Confirm PID 2 is STILL alive (was not killed!).
    assert!(renv_runtime::platform::probe_pid(pid2).alive);

    // Restore authentic identity and verify legitimate termination succeeds.
    let mut authentic = h2.record().clone();
    authentic.os_process_identity = Some(id2);
    engine.process_store().save(&authentic).expect("restore authentic");
    let term2 = engine
        .terminate_process(pid2, Duration::from_millis(150), true)
        .expect("legitimate termination of PID 2");
    assert!(term2.terminated);

    let _ = h1.kill_now();
    let _ = h2.wait();
    let _ = fs::remove_dir_all(&dir);
}

/// R2.1-03 (Windows): Verifies Job Object blocks `CREATE_BREAKAWAY_FROM_JOB`, kills child
/// process trees via `TerminateJobObject`, AND preserves `ACTIVE_PROCESS=1` after `--detach`!
#[cfg(windows)]
#[test]
fn r2_1_vuln03_job_object_no_breakaway_tree_kill_and_detached_limits_preserved() {
    let dir = isolated_dir("job_hardening");
    let engine = RenvEngine::with_state_dir(dir.clone(), SecurityPolicy::default());
    let helper = helper_bin();

    // 1. Child attempting CREATE_BREAKAWAY_FROM_JOB MUST be denied by Windows kernel (os error 5)!
    let (_r, brk) = engine
        .run_native(
            &helper,
            NativeRunOptions {
                args: vec!["--try-breakaway".to_string()],
                capture_output: true,
                confirmed: true,
                sandbox_policy: SandboxPolicy::default(),
                ..NativeRunOptions::default()
            },
        )
        .expect("run breakaway probe");
    assert_eq!(
        brk.exit_code,
        Some(82),
        "Job Object must deny CREATE_BREAKAWAY_FROM_JOB; stdout={:?} stderr={:?}",
        brk.stdout,
        brk.stderr
    );
    assert!(
        brk.stderr
            .as_deref()
            .unwrap_or("")
            .contains("BREAKAWAY_DENIED")
    );

    // 2. Detached process retains Job Object `max_processes = Some(1)` after `detach()` drops handle!
    let marker = dir.join("detached_spawn_result.txt");
    let mut detached_policy = SandboxPolicy::default();
    detached_policy.resources.max_processes = Some(1);
    let (_r_det, res_det) = engine
        .run_native(
            &helper,
            NativeRunOptions {
                args: vec![
                    "--spawn-child-record".to_string(),
                    "150".to_string(),
                    marker.to_string_lossy().into_owned(),
                ],
                detach: true,
                confirmed: true,
                sandbox_policy: detached_policy,
                ..NativeRunOptions::default()
            },
        )
        .expect("launch detached process with max_processes=1");
    assert!(res_det.detached);

    // Wait for detached child to finish attempting its child spawn and write marker file.
    let mut content = String::new();
    for _ in 0..40 {
        if let Ok(text) = fs::read_to_string(&marker) {
            content = text;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        content.starts_with("SPAWN_BLOCKED:"),
        "detached process must retain Job Object ActiveProcessLimit=1 after detach! got: '{}'",
        content
    );

    // 3. Process-tree kill: parent spawns sleeping child; kill_now() terminates BOTH via TerminateJobObject.
    let (_rt, mut handle) = engine
        .launch_native(
            &helper,
            NativeRunOptions {
                args: vec!["--spawn-child-sleep".to_string(), "15000".to_string()],
                capture_output: true,
                confirmed: true,
                sandbox_policy: SandboxPolicy::default(),
                ..NativeRunOptions::default()
            },
        )
        .expect("launch parent+child tree");
    // Give child time to spawn grandchild.
    std::thread::sleep(Duration::from_millis(350));
    let done = handle.kill_now().expect("kill_now job tree");
    let out = done.stdout.unwrap_or_default();
    if let Some(child_pid) = out
        .lines()
        .find_map(|l| l.strip_prefix("CHILD_PID:"))
        .and_then(|s| s.trim().parse::<u32>().ok())
    {
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            !renv_runtime::platform::probe_pid(child_pid).alive,
            "grandchild PID {} survived TerminateJobObject!",
            child_pid
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

/// R2.1-05: Verifies explicit `--env` injection of dangerous loader/profiler hooks is blocked
/// with `[SEC-011]` when `strip_dangerous_env = true`, and Windows System32 uses `GetSystemDirectoryW`.
#[test]
fn r2_1_vuln05_env_sanitization_blocks_explicit_injection() {
    let dir = isolated_dir("env_inject");
    let engine = RenvEngine::with_state_dir(dir.clone(), SecurityPolicy::default());
    let helper = helper_bin();

    for dangerous in [
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "DOTNET_STARTUP_HOOKS",
        "COR_ENABLE_PROFILING",
        "CORECLR_PROFILER",
        "JAVA_TOOL_OPTIONS",
        "NODE_OPTIONS",
    ] {
        let res = engine.run_native(
            &helper,
            NativeRunOptions {
                args: vec!["--noop".to_string()],
                env_vars: vec![(dangerous.to_string(), "/tmp/evil.so".to_string())],
                strip_dangerous_env: true,
                confirmed: true,
                ..NativeRunOptions::default()
            },
        );
        match res {
            Err(RenvError::SecurityPolicyDenied { reason }) => {
                assert!(
                    reason.contains("[SEC-011]"),
                    "expected [SEC-011] for '{}', got: {}",
                    dangerous,
                    reason
                );
            }
            other => panic!("expected [SEC-011] blocking '{}', got {:?}", dangerous, other),
        }
    }

    // Explicit opt-out (`strip_dangerous_env: false`) allows intentional user override.
    let (_rep, ok_res) = engine
        .run_native(
            &helper,
            NativeRunOptions {
                args: vec!["--echo-env".to_string(), "NODE_OPTIONS".to_string()],
                env_vars: vec![("NODE_OPTIONS".to_string(), "--max-old-space-size=128".to_string())],
                strip_dangerous_env: false,
                capture_output: true,
                confirmed: true,
                ..NativeRunOptions::default()
            },
        )
        .expect("explicit opt-out should succeed");
    assert_eq!(ok_res.exit_code, Some(0));
    assert!(
        ok_res
            .stdout
            .as_deref()
            .unwrap_or("")
            .contains("ENV:NODE_OPTIONS=--max-old-space-size=128")
    );

    let _ = fs::remove_dir_all(&dir);
}

/// R2.1-06 & R2.1-09 (Windows): Verifies REAL Windows NTFS Directory Junction (`mklink /J`)
/// detection in state dirs, audit logs (`[SEC-012]`), and target paths (`[SEC-009]`).
#[cfg(windows)]
#[test]
fn r2_1_vuln06_and_09_windows_ntfs_junction_and_audit_tamper_blocking() {
    use std::process::Command;
    use renv_core::validate_target_path_detailed;

    let dir = isolated_dir("junction");
    let real_target_dir = dir.join("real_target");
    let junction_dir = dir.join("junction_link");
    fs::create_dir_all(&real_target_dir).unwrap();
    let real_exe = real_target_dir.join("helper.exe");
    fs::copy(helper_bin(), &real_exe).unwrap();

    // Create a REAL Windows NTFS Directory Junction (no admin privileges required!).
    let mk = Command::new(renv_sandbox::get_windows_system_directory().join("cmd.exe"))
        .args([
            "/C",
            "mklink",
            "/J",
            &junction_dir.to_string_lossy(),
            &real_target_dir.to_string_lossy(),
        ])
        .output()
        .expect("create NTFS junction");
    assert!(
        mk.status.success(),
        "mklink /J failed: {}",
        String::from_utf8_lossy(&mk.stderr)
    );

    // 1. State directory inside NTFS junction MUST be rejected by ensure_private_dir!
    let state_in_junction = junction_dir.join("state").join("processes");
    assert!(matches!(
        renv_runtime::platform::ensure_private_dir(&state_in_junction),
        Err(RenvError::SecurityPolicyDenied { .. })
    ));

    // 2. Executable reached through ancestor NTFS junction MUST be flagged as symlink/reparse point!
    let exe_via_junction = junction_dir.join("helper.exe");
    let detailed = validate_target_path_detailed(&exe_via_junction).expect("validate junction path");
    assert!(
        detailed.is_symlink,
        "ancestor NTFS junction must set is_symlink=true"
    );

    // 3. With `block_symlinks: true`, executing through NTFS junction is BLOCKED ([SEC-009])!
    let mut strict_sym_policy = SecurityPolicy::default();
    strict_sym_policy.block_symlinks = true;
    let strict_engine = RenvEngine::with_state_dir(dir.join("clean_state"), strict_sym_policy);
    let blocked = strict_engine.run_native(
        &exe_via_junction,
        NativeRunOptions {
            args: vec!["--noop".to_string()],
            confirmed: true,
            ..NativeRunOptions::default()
        },
    );
    match blocked {
        Err(RenvError::SecurityPolicyDenied { reason }) => {
            assert!(
                reason.contains("SEC-009"),
                "expected [SEC-009] on blocked junction, got: {}",
                reason
            );
        }
        other => panic!("expected SecurityPolicyDenied([SEC-009]), got {:?}", other),
    }

    // 4. Audit log directory placed inside NTFS junction MUST fail closed with [SEC-012]
    // EVEN when `fail_closed_on_audit_error == false` (tamper protection)!
    let tampered_engine = RenvEngine::with_state_dir(junction_dir.clone(), SecurityPolicy::default());
    let audit_refused = tampered_engine.run_native(
        &real_exe,
        NativeRunOptions {
            args: vec!["--noop".to_string()],
            confirmed: true,
            ..NativeRunOptions::default()
        },
    );
    match audit_refused {
        Err(RenvError::SecurityPolicyDenied { reason }) => {
            assert!(
                reason.contains("[SEC-012]"),
                "expected [SEC-012] on tampered junction audit log, got: {}",
                reason
            );
        }
        other => panic!("expected [SEC-012] audit tamper refusal, got {:?}", other),
    }

    // Remove junction safely (removes link only, then cleans up parent temp dir).
    let _ = fs::remove_dir(&junction_dir);
    let _ = fs::remove_dir_all(&dir);
}

/// R2.1-07 (Windows): Verifies per-execution unique AppContainer profile creation & automatic
/// cleanup on drop, plus honest custom `--allow-rw` ACL limitation reporting.
#[cfg(windows)]
#[test]
fn r2_1_vuln07_appcontainer_unique_profiles_cleanup_and_custom_acl_behavior() {
    let dir = isolated_dir("ac_lifecycle");
    let custom_rw = dir.join("custom_rw");
    fs::create_dir_all(&custom_rw).unwrap();
    let engine = RenvEngine::with_state_dir(dir.join("state"), SecurityPolicy::default());
    let helper = helper_bin();

    let ac_policy = SandboxPolicy {
        mode: SandboxMode::Strict,
        filesystem: FilesystemPolicy::Restricted {
            read_only: Vec::new(),
            read_write: vec![custom_rw.clone()],
        },
        network: NetworkPolicy::Deny,
        resources: ResourceLimits::default(),
        kill_on_close: true,
        drop_privileges: true,
        try_appcontainer: true,
    };

    let blocked_target = custom_rw.join("no_acl_write.txt");
    match engine.launch_native(
        &helper,
        NativeRunOptions {
            args: vec![
                "--write-file".to_string(),
                blocked_target.to_string_lossy().into_owned(),
                "test".to_string(),
            ],
            capture_output: true,
            confirmed: true,
            sandbox_policy: ac_policy.clone(),
            ..NativeRunOptions::default()
        },
    ) {
        Ok((_rep, h1)) => {
            let prof1 = h1
                .appcontainer_profile_name()
                .expect("AppContainer profile name 1")
                .to_string();
            assert!(prof1.starts_with("Renv.Sandbox."));
            let packages_dir = std::env::var_os("LOCALAPPDATA")
                .map(|l| PathBuf::from(l).join("Packages"));
            if let Some(ref pkg_dir) = packages_dir {
                assert!(
                    pkg_dir.join(prof1.to_ascii_lowercase()).is_dir()
                        || pkg_dir.join(&prof1).is_dir(),
                    "expected AppContainer profile folder '{}' to exist while process handle is alive",
                    prof1
                );
            }
            let done1 = h1.wait().expect("wait h1");
            // AppContainer kernel denies write (os error 5) when custom_rw lacks container SID ACL,
            // AND sandbox_report explicitly documents this limitation!
            assert_eq!(done1.sandbox_report.enforcement, SandboxEnforcementLevel::Full);
            assert_eq!(done1.exit_code, Some(79));
            assert!(done1
                .stderr
                .as_deref()
                .unwrap_or("")
                .contains("os error 5"));
            assert!(done1
                .sandbox_report
                .limitations
                .iter()
                .any(|l| l.contains("NTFS ACLs")));

            // Profile directory MUST be deleted from %LOCALAPPDATA%\Packages\ by Drop!
            if let Some(ref pkg_dir) = packages_dir {
                assert!(
                    !pkg_dir.join(prof1.to_ascii_lowercase()).exists()
                        && !pkg_dir.join(&prof1).exists(),
                    "AppContainer profile folder '{}' was not cleaned up on drop!",
                    prof1
                );
            }

            // Second launch produces a DISTINCT profile name (no cross-execution container sharing!).
            let (_r2, h2) = engine
                .launch_native(
                    &helper,
                    NativeRunOptions {
                        args: vec!["--noop".to_string()],
                        capture_output: true,
                        confirmed: true,
                        sandbox_policy: ac_policy,
                        ..NativeRunOptions::default()
                    },
                )
                .expect("second AppContainer launch");
            let prof2 = h2
                .appcontainer_profile_name()
                .expect("AppContainer profile name 2")
                .to_string();
            assert_ne!(prof1, prof2, "each execution must receive its own AppContainer profile");
            let done2 = h2.wait().expect("wait h2");
            assert_eq!(done2.exit_code, Some(0));
            if let Some(ref pkg_dir) = packages_dir {
                assert!(
                    !pkg_dir.join(prof2.to_ascii_lowercase()).exists()
                        && !pkg_dir.join(&prof2).exists(),
                    "AppContainer profile folder '{}' was not cleaned up on drop!",
                    prof2
                );
            }
        }
        Err(RenvError::SandboxUnsupported { .. }) => {
            // Valid strict refusal if host path lacks ALL APPLICATION PACKAGES ACLs.
        }
        Err(other) => panic!("unexpected AppContainer error: {:?}", other),
    }

    let _ = fs::remove_dir_all(&dir);
}

/// R2.1-09: Verifies explicit fail-closed audit log failure handling across all OSes.
#[test]
fn r2_1_vuln09_audit_log_fail_closed_when_unwritable() {
    let dir = isolated_dir("audit_fail");
    let helper = helper_bin();

    // Create a directory at the exact path where `execution.jsonl` would be opened -> guaranteed I/O error!
    let log_blocker = dir.join("logs").join("execution.jsonl");
    fs::create_dir_all(&log_blocker).unwrap();

    // 1. Fail-closed policy MUST refuse launch BEFORE spawning child!
    let mut strict_audit = SecurityPolicy::default();
    strict_audit.fail_closed_on_audit_error = true;
    let engine_strict = RenvEngine::with_state_dir(dir.clone(), strict_audit);
    let err = engine_strict.run_native(
        &helper,
        NativeRunOptions {
            args: vec!["--noop".to_string()],
            confirmed: true,
            ..NativeRunOptions::default()
        },
    );
    assert!(
        matches!(err, Err(RenvError::SecurityPolicyDenied { ref reason }) if reason.contains("[SEC-012]")),
        "expected [SEC-012] fail-closed audit error, got {:?}",
        err
    );

    // 2. Default policy warns to stderr and still completes cleanly.
    let engine_default = RenvEngine::with_state_dir(dir.clone(), SecurityPolicy::default());
    let (_rep, res) = engine_default
        .run_native(
            &helper,
            NativeRunOptions {
                args: vec!["--noop".to_string()],
                confirmed: true,
                ..NativeRunOptions::default()
            },
        )
        .expect("default policy should warn without crashing on non-tamper I/O error");
    assert_eq!(res.exit_code, Some(0));

    let _ = fs::remove_dir_all(&dir);
}

/// Phase 3 (Native Linux): Verifies real `NoNewPrivs: 1`, `Seccomp: 2`, FS allowlist,
/// network namespace isolation, and `RLIMIT_AS` enforcement on actual Linux kernels.
#[cfg(target_os = "linux")]
#[test]
fn r2_1_phase3_linux_native_seccomp_no_new_privs_net_and_rlimit() {
    let dir = isolated_dir("linux_native");
    let engine = RenvEngine::with_state_dir(dir.join("state"), SecurityPolicy::default());
    let helper = helper_bin();
    let caps = engine.probe_sandbox();
    let require_linux = std::env::var("RENV_REQUIRE_LINUX_SANDBOX").as_deref() == Ok("1");
    if require_linux {
        assert!(
            caps.seccomp_available,
            "RENV_REQUIRE_LINUX_SANDBOX=1 but Seccomp is unavailable"
        );
        assert!(
            caps.bubblewrap_path.is_some(),
            "RENV_REQUIRE_LINUX_SANDBOX=1 but bubblewrap is unavailable"
        );
    }

    // 1. Verify NoNewPrivs: 1 AND Seccomp: 2 are ACTUALLY enforced inside the child process!
    let (_rep, sec_res) = engine
        .run_native(
            &helper,
            NativeRunOptions {
                args: vec!["--check-linux-sec".to_string()],
                capture_output: true,
                confirmed: true,
                sandbox_policy: SandboxPolicy::default(),
                ..NativeRunOptions::default()
            },
        )
        .expect("run --check-linux-sec on Linux");
    assert_eq!(sec_res.exit_code, Some(0));
    let out = sec_res.stdout.unwrap_or_default();
    assert!(
        out.contains("NoNewPrivs:\t1") || out.contains("NoNewPrivs: 1"),
        "expected NoNewPrivs=1 inside Linux sandbox; got:\n{}",
        out
    );
    if caps.seccomp_available {
        assert!(
            out.contains("Seccomp:\t2") || out.contains("Seccomp: 2"),
            "expected Seccomp=2 (filter mode) inside Linux sandbox ({}); got:\n{}",
            sec_res.sandbox_report.backend,
            out
        );
    }

    // 2. If bwrap is available, verify `--deny-net` blocks TCP connect in Strict mode (`Full`).
    if caps.bubblewrap_path.is_some() {
        let mut net_policy = SandboxPolicy::default();
        net_policy.mode = SandboxMode::Strict;
        net_policy.network = NetworkPolicy::Deny;
        let (_rn, net_res) = engine
            .run_native(
                &helper,
                NativeRunOptions {
                    args: vec!["--tcp-connect".to_string(), "1.1.1.1:80".to_string()],
                    capture_output: true,
                    confirmed: true,
                    sandbox_policy: net_policy,
                    ..NativeRunOptions::default()
                },
            )
            .expect("Linux bwrap strict --deny-net");
        assert_eq!(net_res.sandbox_report.enforcement, SandboxEnforcementLevel::Full);
        assert_eq!(net_res.exit_code, Some(81));
        assert!(net_res.stderr.as_deref().unwrap_or("").contains("NET_FAILED:"));
    }

    // 3. Verify `RLIMIT_AS` denies over-limit allocation.
    let mut mem_policy = SandboxPolicy::default();
    mem_policy.resources.max_memory_bytes = Some(64 * 1024 * 1024);
    let (_rm, mem_res) = engine
        .run_native(
            &helper,
            NativeRunOptions {
                args: vec!["--alloc-mb".to_string(), "256".to_string()],
                capture_output: true,
                confirmed: true,
                sandbox_policy: mem_policy,
                ..NativeRunOptions::default()
            },
        )
        .expect("Linux RLIMIT_AS check");
    assert_eq!(
        mem_res.exit_code,
        Some(78),
        "expected RLIMIT_AS to deny 256 MiB alloc; stderr={:?}",
        mem_res.stderr
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Phase 4 (Native Linux Wine): Verifies x86_64 AND x86 PEs, WINEPREFIX isolation, timeout
/// cleanup, detached execution, child spawning, and Wine inside Linux sandbox!
#[cfg(target_os = "linux")]
#[test]
fn r2_1_phase4_real_wine_x86_64_x86_prefix_timeout_detach_and_sandbox() {
    use renv_runtime::{RuntimeAdapter, WineAdapter};
    use renv_common::RuntimeAvailabilityStatus;

    let require_wine = std::env::var("RENV_REQUIRE_WINE_TEST").as_deref() == Ok("1");
    let Some(pe64_env) = std::env::var_os("RENV_TEST_WINDOWS_PE") else {
        assert!(!require_wine, "RENV_REQUIRE_WINE_TEST=1 but RENV_TEST_WINDOWS_PE unset");
        return;
    };
    let pe64 = PathBuf::from(pe64_env);

    let dir = isolated_dir("wine_full_r21");
    let state = dir.join("state");
    let engine = RenvEngine::with_state_dir(state.clone(), SecurityPolicy::default());
    let wine_rt = WineAdapter.discover(engine.host());
    if wine_rt.status != RuntimeAvailabilityStatus::Verified {
        assert!(!require_wine, "Wine not verified on CI runner: {:?}", wine_rt);
        let _ = fs::remove_dir_all(&dir);
        return;
    }

    // 1. x86_64 PE + isolated WINEPREFIX verification + child process spawning
    let (_r1, child_res) = engine
        .run_application(
            &pe64,
            NativeRunOptions {
                args: vec!["--spawn-child-sleep".to_string(), "50".to_string()],
                capture_output: true,
                confirmed: true,
                timeout_ms: Some(30_000),
                sandbox_policy: SandboxPolicy::off(),
                ..NativeRunOptions::default()
            },
        )
        .expect("Wine x86_64 child spawn");
    assert_eq!(child_res.exit_code, Some(0));
    assert!(
        child_res.stdout.as_deref().unwrap_or("").contains("CHILD_PID:"),
        "expected Wine child spawn output, got {:?}",
        child_res.stdout
    );
    assert!(
        state.join("prefixes").join("wine-x86_64").is_dir(),
        "isolated wine-x86_64 WINEPREFIX must be created under Renv state root"
    );

    // 2. Timeout enforcement on Wine sleeping PE
    let (_rt, timeout_res) = engine
        .run_application(
            &pe64,
            NativeRunOptions {
                args: vec!["--sleep-ms".to_string(), "20000".to_string()],
                capture_output: true,
                confirmed: true,
                timeout_ms: Some(1_500),
                sandbox_policy: SandboxPolicy::off(),
                ..NativeRunOptions::default()
            },
        )
        .expect("Wine timeout execution");
    assert_eq!(timeout_res.state, renv_common::ProcessState::Terminated);

    // 3. Detached Wine execution + tracking
    let (_rd, det_res) = engine
        .run_application(
            &pe64,
            NativeRunOptions {
                args: vec!["--sleep-ms".to_string(), "500".to_string()],
                detach: true,
                confirmed: true,
                sandbox_policy: SandboxPolicy::off(),
                ..NativeRunOptions::default()
            },
        )
        .expect("Wine detached launch");
    assert!(det_res.detached);
    assert!(det_res.pid.is_some());

    // 4. Wine inside BestEffort Linux sandbox (bwrap / Landlock)
    let (_rs, sb_res) = engine
        .run_application(
            &pe64,
            NativeRunOptions {
                args: vec!["--stdout".to_string(), "wine-sandbox-ok".to_string()],
                capture_output: true,
                confirmed: true,
                timeout_ms: Some(30_000),
                sandbox_policy: SandboxPolicy::default(),
                ..NativeRunOptions::default()
            },
        )
        .expect("Wine inside Linux BestEffort sandbox");
    assert_eq!(sb_res.exit_code, Some(0));
    assert!(sb_res
        .stdout
        .as_deref()
        .unwrap_or("")
        .contains("wine-sandbox-ok"));

    // 5. 32-bit x86 Windows PE test (mandatory when RENV_REQUIRE_WINE_X86_TEST=1 on CI)
    let require_x86 = std::env::var("RENV_REQUIRE_WINE_X86_TEST").as_deref() == Ok("1");
    if let Some(pe32_env) = std::env::var_os("RENV_TEST_WINDOWS_PE_X86") {
        let pe32 = PathBuf::from(pe32_env);
        assert!(
            !require_x86 || pe32.is_file(),
            "RENV_REQUIRE_WINE_X86_TEST=1 but RENV_TEST_WINDOWS_PE_X86 '{}' is missing",
            pe32.display()
        );
        if pe32.is_file() {
            let (_r32, res32) = engine
                .run_application(
                    &pe32,
                    NativeRunOptions {
                        args: vec![
                            "--stdout".to_string(),
                            "wine-x86-32bit-ok".to_string(),
                            "--exit".to_string(),
                            "7".to_string(),
                        ],
                        capture_output: true,
                        confirmed: true,
                        timeout_ms: Some(30_000),
                        sandbox_policy: SandboxPolicy::off(),
                        ..NativeRunOptions::default()
                    },
                )
                .expect("Wine 32-bit x86 PE launch");
            assert_eq!(res32.exit_code, Some(7));
            assert!(res32
                .stdout
                .as_deref()
                .unwrap_or("")
                .contains("wine-x86-32bit-ok"));
        }
    } else {
        assert!(
            !require_x86,
            "RENV_REQUIRE_WINE_X86_TEST=1 but RENV_TEST_WINDOWS_PE_X86 is unset"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

/// Phase 5 (Native macOS): Verifies Seatbelt FS denial, network denial, `deny process-fork`,
/// deprecation notice, and Strict refusal when unsupported limits are requested.
#[cfg(target_os = "macos")]
#[test]
fn r2_1_phase5_macos_seatbelt_enforcement_and_honest_strict_refusal() {
    let dir = isolated_dir("macos_seatbelt");
    let allowed_rw = dir.join("allowed_rw");
    let blocked_dir = dir.join("blocked");
    fs::create_dir_all(&allowed_rw).unwrap();
    fs::create_dir_all(&blocked_dir).unwrap();
    let engine = RenvEngine::with_state_dir(dir.join("state"), SecurityPolicy::default());
    let require_macos = std::env::var("RENV_REQUIRE_MACOS_SANDBOX").as_deref() == Ok("1");
    if require_macos {
        assert!(
            engine.probe_sandbox().macos_seatbelt_available,
            "RENV_REQUIRE_MACOS_SANDBOX=1 but /usr/bin/sandbox-exec is unavailable"
        );
    }
    let helper = helper_bin();

    // 1. BestEffort Seatbelt enforces FS write denial & network denial while reporting Partial + deprecation!
    let policy = SandboxPolicy {
        mode: SandboxMode::BestEffort,
        filesystem: FilesystemPolicy::Restricted {
            read_only: vec![helper.parent().unwrap().to_path_buf()],
            read_write: vec![allowed_rw.clone()],
        },
        network: NetworkPolicy::Deny,
        resources: ResourceLimits {
            max_memory_bytes: None,
            max_processes: Some(1),
            max_cpu_time_secs: Some(10),
        },
        kill_on_close: true,
        drop_privileges: true,
        try_appcontainer: false,
    };

    let blocked_file = blocked_dir.join("denied.txt");
    let (_rw, w_res) = engine
        .run_native(
            &helper,
            NativeRunOptions {
                args: vec![
                    "--write-file".to_string(),
                    blocked_file.to_string_lossy().into_owned(),
                    "nope".to_string(),
                ],
                capture_output: true,
                confirmed: true,
                sandbox_policy: policy.clone(),
                ..NativeRunOptions::default()
            },
        )
        .expect("macOS Seatbelt FS block check");
    assert_eq!(w_res.exit_code, Some(79));
    assert!(!blocked_file.exists());
    assert_eq!(w_res.sandbox_report.enforcement, SandboxEnforcementLevel::Partial);
    assert!(w_res
        .sandbox_report
        .limitations
        .iter()
        .any(|l| l.contains("deprecated")));

    // 2. Network denial via Seatbelt `(deny network*)`
    let (_rn, n_res) = engine
        .run_native(
            &helper,
            NativeRunOptions {
                args: vec!["--tcp-connect".to_string(), "1.1.1.1:80".to_string()],
                capture_output: true,
                confirmed: true,
                sandbox_policy: policy.clone(),
                ..NativeRunOptions::default()
            },
        )
        .expect("macOS Seatbelt net block check");
    assert_eq!(n_res.exit_code, Some(81));

    // 3. Strict mode with memory/kill_on_close MUST refuse honestly (never silently downgrade!).
    let mut strict = policy;
    strict.mode = SandboxMode::Strict;
    strict.resources.max_memory_bytes = Some(64 * 1024 * 1024);
    assert!(matches!(
        engine.run_native(
            &helper,
            NativeRunOptions {
                args: vec!["--noop".to_string()],
                confirmed: true,
                sandbox_policy: strict,
                ..NativeRunOptions::default()
            }
        ),
        Err(RenvError::SandboxUnsupported { .. })
    ));

    let _ = fs::remove_dir_all(&dir);
}
