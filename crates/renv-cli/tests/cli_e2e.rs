//! End-to-end CLI binary tests executing the compiled `renv` binary across R0 and R1 commands.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn renv_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_renv"))
}

fn temp_file(name: &str, bytes: &[u8]) -> PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!("renv_cli_e2e_{}_{}", std::process::id(), name));
    fs::write(&path, bytes).expect("write temp fixture");
    path
}

fn temp_home(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "renv_cli_home_{}_{}_{}",
        std::process::id(),
        tag,
        nanos
    ));
    let _ = fs::create_dir_all(&dir);
    dir
}

#[test]
fn cli_host_and_modules_succeed() {
    let host_out = Command::new(renv_bin())
        .args(["--host", "--json"])
        .output()
        .expect("run renv --host");
    assert!(host_out.status.success());
    let stdout = String::from_utf8_lossy(&host_out.stdout);
    assert!(stdout.contains("\"os\":"));
    assert!(stdout.contains("\"arch\":"));

    let mod_out = Command::new(renv_bin())
        .args(["modules", "--json"])
        .output()
        .expect("run renv modules");
    assert!(mod_out.status.success());
    let mod_stdout = String::from_utf8_lossy(&mod_out.stdout);
    assert!(mod_stdout.contains("\"renv.native\""));
    assert!(mod_stdout.contains("\"renv.windows\""));
    assert!(mod_stdout.contains("\"renv.android\""));
}

#[test]
fn cli_info_inspects_own_executable_and_hash() {
    let self_bin = renv_bin();
    let out = Command::new(&self_bin)
        .args(["--info", self_bin.to_str().unwrap(), "--hash", "--json"])
        .output()
        .expect("run renv --info on self");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"can_execute_in_r0\": true"));
    assert!(stdout.contains("\"executable_now\": true"));
    assert!(stdout.contains("\"strategy\": \"native-direct\""));
    assert!(stdout.contains("\"sha256\": \""));
}

#[test]
fn cli_run_dry_run_on_native_and_refuses_unsupported() {
    let self_bin = renv_bin();
    let dry = Command::new(&self_bin)
        .args(["run", self_bin.to_str().unwrap(), "--dry-run", "--", "--version"])
        .output()
        .expect("run renv run --dry-run");
    assert!(dry.status.success());
    let dry_stdout = String::from_utf8_lossy(&dry.stdout);
    assert!(dry_stdout.contains("Executed:       false"));

    let wasm = temp_file("sample.wasm", b"\x00asm\x01\x00\x00\x00");
    let refused = Command::new(&self_bin)
        .args(["run", wasm.to_str().unwrap()])
        .output()
        .expect("run renv run on wasm");
    let _ = fs::remove_file(&wasm);
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("execution unsupported"));
}

#[test]
fn cli_info_detects_appimage_and_extension_spoofing() {
    let mut appimage = vec![0u8; 64];
    appimage[0..4].copy_from_slice(b"\x7fELF");
    appimage[4] = 2;
    appimage[5] = 1;
    appimage[6] = 1;
    appimage[8..11].copy_from_slice(b"AI\x02");
    appimage[16..18].copy_from_slice(&2u16.to_le_bytes());
    appimage[18..20].copy_from_slice(&62u16.to_le_bytes());

    let path = temp_file("demo.AppImage", &appimage);
    let out = Command::new(renv_bin())
        .args(["--info", path.to_str().unwrap(), "--json"])
        .output()
        .expect("run renv --info appimage");
    let _ = fs::remove_file(&path);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"format\": \"appimage\""));
    assert!(stdout.contains("\"x86_64\""));
    assert!(stdout.contains("\"appimage_type\": \"Type 2\""));

    let mut elf_as_pdf = vec![0u8; 64];
    elf_as_pdf[0..4].copy_from_slice(b"\x7fELF");
    elf_as_pdf[4] = 2;
    elf_as_pdf[5] = 1;
    elf_as_pdf[16..18].copy_from_slice(&2u16.to_le_bytes());
    elf_as_pdf[18..20].copy_from_slice(&62u16.to_le_bytes());
    let spoof_path = temp_file("invoice.pdf", &elf_as_pdf);
    let spoof_out = Command::new(renv_bin())
        .args(["--info", spoof_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run renv --info spoofed");
    let _ = fs::remove_file(&spoof_path);
    assert!(spoof_out.status.success());
    let spoof_stdout = String::from_utf8_lossy(&spoof_out.stdout);
    assert!(spoof_stdout.contains("\"format\": \"elf-executable\""));
    assert!(spoof_stdout.contains("\"extension_mismatch\": true"));
    assert!(spoof_stdout.contains("\"SEC-003\""));
}

#[test]
fn cli_r1_commands_run_confirmation_runtimes_diagnose_and_processes() {
    let self_bin = renv_bin();
    let home = temp_home("r1_cli");

    // 1. Running native binary without --yes in non-interactive mode requires confirmation
    let unconfirmed = Command::new(&self_bin)
        .env("RENV_HOME", &home)
        .args(["run", self_bin.to_str().unwrap(), "--args", "--version"])
        .output()
        .expect("run unconfirmed");
    assert!(!unconfirmed.status.success());
    assert!(
        String::from_utf8_lossy(&unconfirmed.stderr).contains("explicit execution confirmation")
    );

    // 2. Running native binary with --yes, --capture, and --args executes cleanly
    let confirmed = Command::new(&self_bin)
        .env("RENV_HOME", &home)
        .args([
            "run",
            self_bin.to_str().unwrap(),
            "--yes",
            "--capture",
            "--args",
            "--version",
            "--json",
        ])
        .output()
        .expect("run confirmed");
    assert!(
        confirmed.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&confirmed.stderr)
    );
    let run_stdout = String::from_utf8_lossy(&confirmed.stdout);
    assert!(run_stdout.contains("\"executed\": true"));
    assert!(run_stdout.contains("\"exit_code\": 0"));
    assert!(run_stdout.contains("R2 Security Hardening"));
    assert!(run_stdout.contains("\"sandbox_report\":"));

    // 3. `renv processes` lists the tracked execution
    let procs = Command::new(&self_bin)
        .env("RENV_HOME", &home)
        .args(["processes", "--json"])
        .output()
        .expect("run renv processes");
    assert!(procs.status.success());
    let procs_stdout = String::from_utf8_lossy(&procs.stdout);
    assert!(procs_stdout.contains("\"runtime_id\": \"renv.native\""));

    // 4. `renv runtimes` and `renv runtime-info java`
    let runtimes = Command::new(&self_bin)
        .args(["runtimes", "--json"])
        .output()
        .expect("run renv runtimes");
    assert!(runtimes.status.success());
    let rt_stdout = String::from_utf8_lossy(&runtimes.stdout);
    assert!(rt_stdout.contains("\"id\": \"wine\""));
    assert!(rt_stdout.contains("\"id\": \"wasmtime\""));

    let rt_info = Command::new(&self_bin)
        .args(["runtime-info", "java", "--json"])
        .output()
        .expect("run renv runtime-info java");
    assert!(rt_info.status.success());
    assert!(String::from_utf8_lossy(&rt_info.stdout).contains("\"id\": \"java\""));

    // 5. `renv diagnose <self>`
    let diag = Command::new(&self_bin)
        .args(["diagnose", self_bin.to_str().unwrap(), "--json"])
        .output()
        .expect("run renv diagnose");
    assert!(diag.status.success());
    let diag_stdout = String::from_utf8_lossy(&diag.stdout);
    assert!(diag_stdout.contains("\"can_launch_now\": true"));

    let _ = fs::remove_dir_all(&home);
}

#[test]
fn cli_r2_sandbox_adapters_and_strict_mode_controls() {
    let self_bin = renv_bin();
    let home = temp_home("r2_cli");

    // 1. `renv sandbox --json` reports real host OS capabilities
    let sb = Command::new(&self_bin)
        .args(["sandbox", "--json"])
        .output()
        .expect("run renv sandbox");
    assert!(sb.status.success());
    let sb_out = String::from_utf8_lossy(&sb.stdout);
    assert!(sb_out.contains("\"available_mechanisms\":"));
    assert!(sb_out.contains("\"supports_full_isolation\":"));

    // 2. `renv adapters --json` lists all 7 Phase 4 adapters
    let ad = Command::new(&self_bin)
        .args(["adapters", "--json"])
        .output()
        .expect("run renv adapters");
    assert!(ad.status.success());
    let ad_out = String::from_utf8_lossy(&ad.stdout);
    for id in ["wine", "proton", "qemu", "fex", "box64", "box86", "android"] {
        assert!(
            ad_out.contains(&format!("\"id\": \"{}\"", id)),
            "missing adapter '{}' in CLI output",
            id
        );
    }

    // 3. `renv run --yes --sandbox best-effort --capture -- --version` succeeds with sandbox report
    let run_sb = Command::new(&self_bin)
        .env("RENV_HOME", &home)
        .args([
            "run",
            self_bin.to_str().unwrap(),
            "--yes",
            "--sandbox",
            "best-effort",
            "--capture",
            "--json",
            "--",
            "--version",
        ])
        .output()
        .expect("run sandboxed renv");
    assert!(
        run_sb.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&run_sb.stderr)
    );
    let run_out = String::from_utf8_lossy(&run_sb.stdout);
    assert!(run_out.contains("\"sandbox_report\":"));
    assert!(run_out.contains("\"executed\": true"));

    // 4. On Windows: BestEffort + --deny-net without --appcontainer reports Partial honestly,
    // while Strict + --deny-net must either enforce real AppContainer (Full) or refuse cleanly.
    #[cfg(windows)]
    {
        let partial = Command::new(&self_bin)
            .env("RENV_HOME", &home)
            .args([
                "run",
                self_bin.to_str().unwrap(),
                "--yes",
                "--sandbox",
                "best-effort",
                "--deny-net",
                "--capture",
                "--json",
                "--",
                "--version",
            ])
            .output()
            .expect("run best-effort deny-net on Windows");
        assert!(partial.status.success());
        let partial_out = String::from_utf8_lossy(&partial.stdout);
        assert!(partial_out.contains("\"enforcement\": \"partial\""));
        assert!(partial_out.contains("network-isolation"));

        let strict = Command::new(&self_bin)
            .env("RENV_HOME", &home)
            .args([
                "run",
                self_bin.to_str().unwrap(),
                "--yes",
                "--sandbox",
                "strict",
                "--deny-net",
                "--capture",
                "--json",
                "--",
                "--version",
            ])
            .output()
            .expect("run strict deny-net on Windows");
        if strict.status.success() {
            let strict_out = String::from_utf8_lossy(&strict.stdout);
            assert!(strict_out.contains("\"backend\": \"windows-appcontainer+job-object\""));
            assert!(strict_out.contains("\"enforcement\": \"full\""));
        } else {
            let strict_err = String::from_utf8_lossy(&strict.stderr);
            assert!(
                strict_err.contains("sandbox unsupported"),
                "expected strict sandbox refusal or Full AppContainer, got: {}",
                strict_err
            );
        }
    }

    let _ = fs::remove_dir_all(&home);
}
