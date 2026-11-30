//! Reproducible Renv R2.2 benchmark harness (Phase 7).
//!
//! Run with:
//!   cargo build --release -p renv-cli -p renv-tests
//!   cargo run --release -p renv-bench
//!
//! Measures live on the host (never fabricates skipped cross-OS numbers):
//! - Lightweight repeated ops with >= 500 samples (min / p50 / p95 / p99 / max)
//! - Cold-start vs warm-start separated honestly for launches, runtime discovery, and Wine
//! - Direct OS spawn, Renv Sandbox::Off, Renv Sandbox::BestEffort, Renv Sandbox::Strict
//! - Native vs Wine x86_64 AND Wine x86 execution (Linux x86_64 with verified Wine + PEs)
//! - Process termination latency, reliability, and concurrent sandboxed launches
//! - Idle RSS, post-workload RSS, and release binary footprint

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use renv_common::sha256::{sha256_file, sha256_hex};
use renv_common::{RuntimeAvailabilityStatus, SandboxMode};
use renv_core::{NativeRunOptions, RenvEngine, SecurityPolicy, detect_host};
use renv_detect::{InspectOptions, inspect_reader};
use renv_runtime::platform::current_process_rss_kib;
use renv_runtime::{
    RuntimeAdapter, WineAdapter, clear_discovery_cache, discover_all_runtimes_parallel,
    discover_all_runtimes_sequential, discover_all_runtimes_with_cache,
};
use renv_sandbox::{NetworkPolicy, SandboxPolicy, probe_host_sandbox};
use renv_tests::{
    build_deb_fixture, build_elf_fixture, build_fat_macho_fixture, build_ole2_fixture,
    build_pe_fixture, build_rpm_fixture, build_wasm_wasi_fixture, build_zip_fixture,
};

const LIGHTWEIGHT_SAMPLES: usize = 500;
const DETECT_ITERATIONS: usize = 2_000;
const LAUNCH_WARM_ITERATIONS: usize = 50;
const WINE_WARM_ITERATIONS: usize = 10;
const TERM_ITERATIONS: usize = 10;
const CONCURRENT_COUNT: usize = 8;

fn main() {
    println!("Renv R2.2 Reproducible Benchmark Harness");
    println!("========================================");

    let host = detect_host();
    let sandbox_caps = probe_host_sandbox();
    println!("Host OS:      {} ({})", host.os, host.os_detail);
    println!("Host Arch:    {} ({}-bit)", host.arch, host.pointer_width_bits);
    println!(
        "Build Mode:   release (CARGO_PKG_VERSION={})",
        env!("CARGO_PKG_VERSION")
    );
    println!(
        "Sandbox Caps: {} (full_isolation={})",
        sandbox_caps.available_mechanisms.join(", "),
        sandbox_caps.supports_full_isolation
    );

    let rss_start = current_process_rss_kib();
    if let Some(rss) = rss_start {
        println!(
            "Idle RSS (before workloads): {} KiB ({:.2} MiB)",
            rss,
            rss as f64 / 1024.0
        );
    }
    println!();

    let target_release = release_dir();
    let exe_suffix = if cfg!(windows) { ".exe" } else { "" };
    let cli_path = target_release.join(format!("renv{}", exe_suffix));
    let helper_path = target_release.join(format!("renv-test-helper{}", exe_suffix));

    // 1. Core Discovery & Sandbox Probe Baselines (>= 500 samples for host detect; 500 on Win/macOS, 50 on Linux bwrap fork probe)
    let mut host_samples = Vec::with_capacity(LIGHTWEIGHT_SAMPLES);
    for _ in 0..LIGHTWEIGHT_SAMPLES {
        let t0 = Instant::now();
        let _h = detect_host();
        host_samples.push(t0.elapsed());
    }
    let probe_count = if cfg!(target_os = "linux") { 50 } else { LIGHTWEIGHT_SAMPLES };
    let mut sb_probe_samples = Vec::with_capacity(probe_count);
    for _ in 0..probe_count {
        let t0 = Instant::now();
        let _c = probe_host_sandbox();
        sb_probe_samples.push(t0.elapsed());
    }
    println!("1. Host & Sandbox Probe Baselines:");
    print_stats_us("host::detect_host() [PATH stat]", &mut host_samples);
    print_stats_us("sandbox::probe_host_sandbox()", &mut sb_probe_samples);

    // 2. Runtime Discovery: Sequential Cold vs Parallel Cold vs Validated Cache Warm (>= 500 samples)
    println!("\n2. Runtime Discovery (Cold vs Parallel Cold vs Validated Cache Warm):");
    clear_discovery_cache();
    let t_seq = Instant::now();
    let seq_rts = discover_all_runtimes_sequential(&host);
    let seq_ms = t_seq.elapsed().as_secs_f64() * 1000.0;

    clear_discovery_cache();
    let t_par = Instant::now();
    let par_rts = discover_all_runtimes_parallel(&host);
    let par_ms = t_par.elapsed().as_secs_f64() * 1000.0;

    clear_discovery_cache();
    let _seed = discover_all_runtimes_with_cache(&host, true);
    let mut cache_samples = Vec::with_capacity(LIGHTWEIGHT_SAMPLES);
    for _ in 0..LIGHTWEIGHT_SAMPLES {
        let t0 = Instant::now();
        let _w = discover_all_runtimes_with_cache(&host, true);
        cache_samples.push(t0.elapsed());
    }

    println!(
        "  Sequential cold ({} runtimes, n=1): {:>8.2} ms",
        seq_rts.len(),
        seq_ms
    );
    println!(
        "  Parallel cold   ({} runtimes, n=1): {:>8.2} ms  (speedup vs seq: {:.2}x)",
        par_rts.len(),
        par_ms,
        if par_ms > 0.0 { seq_ms / par_ms } else { 1.0 }
    );
    let cache_p50_us = print_stats_us("Validated cache warm", &mut cache_samples);
    println!(
        "  => Warm cache speedup vs parallel cold: {:.0}x",
        if cache_p50_us > 0.0 {
            (par_ms * 1000.0) / cache_p50_us
        } else {
            1.0
        }
    );
    for rt in &par_rts {
        println!(
            "    {:<12} {:<11} {:>8.2} ms  ({})",
            rt.id,
            rt.status.as_str(),
            rt.probe_duration_us as f64 / 1000.0,
            rt.version.as_deref().unwrap_or("-")
        );
    }

    // 3. CLI Startup Latency (`renv --version`) — cold first sample separated from warm distribution
    println!(
        "\n3. CLI Startup, Native Launch & Sandbox Initialization (cold n=1 + warm n={}):",
        LAUNCH_WARM_ITERATIONS
    );
    if cli_path.is_file() {
        let t_cold = Instant::now();
        let st_cold = Command::new(&cli_path)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("spawn cold renv --version");
        assert!(st_cold.success());
        let cold_ms = t_cold.elapsed().as_secs_f64() * 1000.0;

        let mut startup_samples = Vec::with_capacity(LAUNCH_WARM_ITERATIONS);
        for _ in 0..LAUNCH_WARM_ITERATIONS {
            let t0 = Instant::now();
            let st = Command::new(&cli_path)
                .arg("--version")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .expect("spawn renv --version");
            assert!(st.success());
            startup_samples.push(t0.elapsed());
        }
        println!("  renv --version [cold first sample, n=1]: {:>6.2} ms", cold_ms);
        print_stats_ms("renv --version [warm]", &mut startup_samples);
    } else {
        println!("  [skipped] build release CLI first: cargo build --release -p renv-cli");
    }

    // 4. Direct Native vs Unsandboxed Renv vs Sandboxed Renv vs Strict vs CLI
    if helper_path.is_file() {
        let state_dir = temp_bench_state();
        let mut policy = SecurityPolicy::default();
        if let Ok(hash) = sha256_file(&helper_path) {
            policy.trusted_sha256.insert(hash);
        }
        let engine = RenvEngine::with_state_dir(state_dir.clone(), policy);

        // Cold sample separated for Direct OS spawn
        let t_direct_cold = Instant::now();
        let st_dc = Command::new(&helper_path)
            .arg("--noop")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("direct cold spawn");
        assert!(st_dc.success());
        let direct_cold_ms = t_direct_cold.elapsed().as_secs_f64() * 1000.0;

        let mut direct_samples = Vec::with_capacity(LAUNCH_WARM_ITERATIONS);
        for _ in 0..LAUNCH_WARM_ITERATIONS {
            let t0 = Instant::now();
            let st = Command::new(&helper_path)
                .arg("--noop")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .expect("direct spawn");
            assert!(st.success());
            direct_samples.push(t0.elapsed());
        }
        println!(
            "  Direct OS spawn [cold first sample, n=1]: {:>6.2} ms",
            direct_cold_ms
        );
        let direct_p50 = print_stats_ms("Direct OS spawn [warm]", &mut direct_samples);

        // Renv Sandbox::Off (cold + warm)
        let t_off_cold = Instant::now();
        let (_rc, res_off_cold) = engine
            .run_native(
                &helper_path,
                NativeRunOptions {
                    args: vec!["--noop".to_string()],
                    capture_output: false,
                    confirmed: true,
                    sandbox_policy: SandboxPolicy::off(),
                    ..NativeRunOptions::default()
                },
            )
            .expect("engine unsandboxed cold");
        assert_eq!(res_off_cold.exit_code, Some(0));
        let off_cold_ms = t_off_cold.elapsed().as_secs_f64() * 1000.0;

        let mut unsandboxed_samples = Vec::with_capacity(LAUNCH_WARM_ITERATIONS);
        for _ in 0..LAUNCH_WARM_ITERATIONS {
            let t0 = Instant::now();
            let (_rep, res) = engine
                .run_native(
                    &helper_path,
                    NativeRunOptions {
                        args: vec!["--noop".to_string()],
                        capture_output: false,
                        confirmed: true,
                        sandbox_policy: SandboxPolicy::off(),
                        ..NativeRunOptions::default()
                    },
                )
                .expect("engine unsandboxed");
            assert_eq!(res.exit_code, Some(0));
            unsandboxed_samples.push(t0.elapsed());
        }
        println!(
            "  RenvEngine [Sandbox::Off, cold n=1]:      {:>6.2} ms",
            off_cold_ms
        );
        let unsb_p50 = print_stats_ms("RenvEngine [Sandbox::Off, warm]", &mut unsandboxed_samples);

        // Renv Sandbox::BestEffort (cold + warm)
        let t_be_cold = Instant::now();
        let (_rbc, res_be_cold) = engine
            .run_native(
                &helper_path,
                NativeRunOptions {
                    args: vec!["--noop".to_string()],
                    capture_output: false,
                    confirmed: true,
                    sandbox_policy: SandboxPolicy::default(),
                    ..NativeRunOptions::default()
                },
            )
            .expect("engine best-effort cold");
        assert_eq!(res_be_cold.exit_code, Some(0));
        let be_cold_ms = t_be_cold.elapsed().as_secs_f64() * 1000.0;
        let mut last_sb_backend = res_be_cold.sandbox_report.backend;

        let mut sandboxed_samples = Vec::with_capacity(LAUNCH_WARM_ITERATIONS);
        for _ in 0..LAUNCH_WARM_ITERATIONS {
            let t0 = Instant::now();
            let (_rep, res) = engine
                .run_native(
                    &helper_path,
                    NativeRunOptions {
                        args: vec!["--noop".to_string()],
                        capture_output: false,
                        confirmed: true,
                        sandbox_policy: SandboxPolicy::default(),
                        ..NativeRunOptions::default()
                    },
                )
                .expect("engine sandboxed");
            assert_eq!(res.exit_code, Some(0));
            last_sb_backend = res.sandbox_report.backend;
            sandboxed_samples.push(t0.elapsed());
        }
        println!(
            "  RenvEngine [BestEffort, cold n=1]:        {:>6.2} ms",
            be_cold_ms
        );
        let sb_p50 = print_stats_ms("RenvEngine [BestEffort, warm]", &mut sandboxed_samples);
        let native_sandboxed_p50 = Some(sb_p50);
        println!("  => Active BestEffort backend: {}", last_sb_backend);
        println!(
            "  => Sandbox init overhead delta (BestEffort vs Off, warm p50): {:+.2} ms",
            sb_p50 - unsb_p50
        );
        println!(
            "  => Total Renv BestEffort delta vs direct OS spawn (warm p50): {:+.2} ms",
            sb_p50 - direct_p50
        );

        // Renv Sandbox::Strict (where supported)
        {
            let mut strict_policy = SandboxPolicy::default();
            strict_policy.mode = SandboxMode::Strict;
            strict_policy.network = NetworkPolicy::Deny;
            strict_policy.try_appcontainer = true;
            let mut strict_samples = Vec::with_capacity(LAUNCH_WARM_ITERATIONS);
            let mut strict_backend = String::new();
            let mut strict_cold_ms = None;
            let mut strict_ok = true;
            for i in 0..=LAUNCH_WARM_ITERATIONS {
                let t0 = Instant::now();
                match engine.run_native(
                    &helper_path,
                    NativeRunOptions {
                        args: vec!["--noop".to_string()],
                        capture_output: false,
                        confirmed: true,
                        sandbox_policy: strict_policy.clone(),
                        ..NativeRunOptions::default()
                    },
                ) {
                    Ok((_r, res)) => {
                        strict_backend = res.sandbox_report.backend;
                        if i == 0 {
                            strict_cold_ms = Some(t0.elapsed().as_secs_f64() * 1000.0);
                        } else {
                            strict_samples.push(t0.elapsed());
                        }
                    }
                    Err(_) => {
                        strict_ok = false;
                        break;
                    }
                }
            }
            if strict_ok && !strict_samples.is_empty() {
                if let Some(c) = strict_cold_ms {
                    println!("  RenvEngine [Strict, cold n=1]:            {:>6.2} ms", c);
                }
                let strict_p50 = print_stats_ms("RenvEngine [Strict, warm]", &mut strict_samples);
                println!("  => Strict sandbox backend: {}", strict_backend);
                println!(
                    "  => Strict init delta vs Sandbox::Off (warm p50):              {:+.2} ms",
                    strict_p50 - unsb_p50
                );
            } else {
                println!(
                    "  RenvEngine [Sandbox::Strict]:             [UNSUPPORTED / refused honestly by host OS]"
                );
            }
        }

        if cli_path.is_file() {
            let t_cli_cold = Instant::now();
            let st_c = Command::new(&cli_path)
                .env("RENV_HOME", &state_dir)
                .args(["run", helper_path.to_str().unwrap(), "--yes", "--", "--noop"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .expect("cli cold run");
            assert!(st_c.success());
            let cli_cold_ms = t_cli_cold.elapsed().as_secs_f64() * 1000.0;

            let mut cli_run_samples = Vec::with_capacity(LAUNCH_WARM_ITERATIONS);
            for _ in 0..LAUNCH_WARM_ITERATIONS {
                let t0 = Instant::now();
                let st = Command::new(&cli_path)
                    .env("RENV_HOME", &state_dir)
                    .args(["run", helper_path.to_str().unwrap(), "--yes", "--", "--noop"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .expect("cli run");
                assert!(st.success());
                cli_run_samples.push(t0.elapsed());
            }
            println!(
                "  CLI `renv run --yes` [cold n=1]:          {:>6.2} ms",
                cli_cold_ms
            );
            let cli_p50 = print_stats_ms("CLI `renv run --yes` [warm]", &mut cli_run_samples);
            println!(
                "  => Full CLI overhead delta vs direct launch (warm p50):       {:+.2} ms",
                cli_p50 - direct_p50
            );
        }

        // 4. Native vs Wine x86_64 AND Wine x86 Execution Benchmark (Linux x86_64 only)
        println!("\n4. Native vs Wine Execution Overhead (x86_64 and x86):");
        let wine_rt = WineAdapter.discover(&host);
        benchmark_wine_arch(
            "Wine x86_64",
            "RENV_TEST_WINDOWS_PE",
            &engine,
            &host,
            &wine_rt,
            native_sandboxed_p50,
        );
        benchmark_wine_arch(
            "Wine x86",
            "RENV_TEST_WINDOWS_PE_X86",
            &engine,
            &host,
            &wine_rt,
            native_sandboxed_p50,
        );

        // 5. Process Termination Latency & Concurrent Launches
        println!(
            "\n5. Process Termination, Tracking & Concurrent Launches ({} concurrent, {}x termination):",
            CONCURRENT_COUNT, TERM_ITERATIONS
        );
        let t_rec = Instant::now();
        let tracked = engine.list_processes().unwrap_or_default();
        println!(
            "  ProcessRegistryStore::list_reconciled() ({} records): {:.2} ms",
            tracked.len(),
            t_rec.elapsed().as_secs_f64() * 1000.0
        );

        let mut term_samples = Vec::with_capacity(TERM_ITERATIONS);
        let mut reliability_ok = 0usize;
        for _ in 0..TERM_ITERATIONS {
            let (_rep, h) = engine
                .launch_native(
                    &helper_path,
                    NativeRunOptions {
                        args: vec!["--sleep-ms".to_string(), "15000".to_string()],
                        capture_output: true,
                        confirmed: true,
                        sandbox_policy: SandboxPolicy::default(),
                        ..NativeRunOptions::default()
                    },
                )
                .expect("launch for termination bench");
            let pid = h.pid();
            let t0 = Instant::now();
            let rep = engine
                .terminate_process(pid, Duration::from_millis(50), true)
                .expect("terminate tracked PID");
            term_samples.push(t0.elapsed());
            let _ = h.wait();
            if rep.terminated {
                reliability_ok += 1;
            }
        }
        print_stats_ms("terminate_process() [grace=50ms]", &mut term_samples);
        println!(
            "  Repeated spawn+sandbox+terminate reliability: {}/{} passed",
            reliability_ok, TERM_ITERATIONS
        );

        let t_dir_conc = Instant::now();
        let mut direct_children = Vec::with_capacity(CONCURRENT_COUNT);
        for _ in 0..CONCURRENT_COUNT {
            direct_children.push(
                Command::new(&helper_path)
                    .args(["--sleep-ms", "50"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("direct concurrent spawn"),
            );
        }
        for mut c in direct_children {
            assert!(c.wait().unwrap().success());
        }
        let dir_conc_ms = t_dir_conc.elapsed().as_secs_f64() * 1000.0;

        let t_renv_conc = Instant::now();
        let mut handles = Vec::with_capacity(CONCURRENT_COUNT);
        for _ in 0..CONCURRENT_COUNT {
            let (_rep, h) = engine
                .launch_native(
                    &helper_path,
                    NativeRunOptions {
                        args: vec!["--sleep-ms".to_string(), "50".to_string()],
                        capture_output: true,
                        confirmed: true,
                        sandbox_policy: SandboxPolicy::default(),
                        ..NativeRunOptions::default()
                    },
                )
                .expect("renv sandboxed concurrent launch");
            handles.push(h);
        }
        for h in handles {
            let done = h.wait().unwrap();
            assert_eq!(done.exit_code, Some(0));
        }
        let renv_conc_ms = t_renv_conc.elapsed().as_secs_f64() * 1000.0;
        println!(
            "  {}x concurrent direct launch (50ms sleep):          {:.2} ms wall-clock",
            CONCURRENT_COUNT, dir_conc_ms
        );
        println!(
            "  {}x concurrent sandboxed Renv launch (50ms sleep):  {:.2} ms wall-clock (delta: {:+.2} ms)",
            CONCURRENT_COUNT,
            renv_conc_ms,
            renv_conc_ms - dir_conc_ms
        );

        let _ = fs::remove_dir_all(&state_dir);
    } else {
        println!("  [skipped] build release helper first: cargo build --release -p renv-tests");
    }

    // 6. Static Format Detection Baselines (2,000 samples each)
    let workloads: Vec<(&str, Vec<u8>)> = vec![
        ("PE32+ x86_64 EXE", build_pe_fixture(0x8664, true, false, 2, false, true)),
        (".NET CLR Pure-IL EXE", build_pe_fixture(0x014C, false, false, 3, true, false)),
        ("MSI OLE2 Installer", build_ole2_fixture(true)),
        (
            "ELF64 x86_64 PIE (glibc)",
            build_elf_fixture(true, true, 3, 62, false, Some("/lib64/ld-linux-x86-64.so.2")),
        ),
        ("AppImage Type 2 (x86_64)", build_elf_fixture(true, true, 2, 62, true, None)),
        ("Universal Fat Mach-O", build_fat_macho_fixture()),
        (
            "Android APK (2 ABIs + v2 sig)",
            build_zip_fixture(
                &[
                    ("AndroidManifest.xml", b"manifest"),
                    ("classes.dex", b"dex\n035\0"),
                    ("lib/arm64-v8a/libapp.so", b"\x7fELF"),
                    ("lib/x86_64/libapp.so", b"\x7fELF"),
                ],
                true,
            ),
        ),
        ("Debian DEB (control.tar)", build_deb_fixture("bench", "amd64")),
        ("RPM Package (header tags)", build_rpm_fixture("bench", "1.0", "x86_64")),
        ("WebAssembly WASI module", build_wasm_wasi_fixture()),
    ];

    println!("\n6. Static Format Detection ({} samples each):", DETECT_ITERATIONS);
    for (label, bytes) in &workloads {
        let mut samples = Vec::with_capacity(DETECT_ITERATIONS);
        for _ in 0..DETECT_ITERATIONS {
            let t0 = Instant::now();
            let mut cursor = Cursor::new(bytes.as_slice());
            let _ = inspect_reader(&mut cursor, label, bytes.len() as u64).unwrap();
            samples.push(t0.elapsed());
        }
        print_stats_us(label, &mut samples);
    }

    // 7. Disk inspection (>= 500 samples) + SHA-256 + Release Binary Footprint + Final RSS
    let engine_inspect = RenvEngine::new();
    let self_exe = std::env::current_exe().expect("current_exe");
    let mut disk_samples = Vec::with_capacity(LIGHTWEIGHT_SAMPLES);
    for _ in 0..LIGHTWEIGHT_SAMPLES {
        let t0 = Instant::now();
        let _ = engine_inspect
            .inspect(&self_exe, &InspectOptions { compute_sha256: false })
            .unwrap();
        disk_samples.push(t0.elapsed());
    }
    println!("\n7. Disk Inspection, Integrity Hashing, Binary Size & Memory:");
    print_stats_us("RenvEngine::inspect on disk (no hash)", &mut disk_samples);

    let payload = vec![0x5Au8; 4 * 1024 * 1024];
    let t0 = Instant::now();
    let digest = sha256_hex(&payload);
    let elapsed = t0.elapsed();
    println!(
        "  SHA-256 Throughput (4 MiB): {:.2} ms ({:.1} MiB/s) [{}]",
        elapsed.as_secs_f64() * 1000.0,
        4.0 / elapsed.as_secs_f64(),
        &digest[..12]
    );

    if let Ok(meta) = fs::metadata(&cli_path) {
        println!(
            "  Release CLI Binary Size ({}): {} bytes ({:.1} KiB)",
            cli_path.display(),
            meta.len(),
            meta.len() as f64 / 1024.0
        );
    }
    if let Some(rss_end) = current_process_rss_kib() {
        println!(
            "  Post-Workload RSS: {} KiB ({:.2} MiB)",
            rss_end,
            rss_end as f64 / 1024.0
        );
    }
}

fn benchmark_wine_arch(
    label: &str,
    env_var: &str,
    engine: &RenvEngine,
    host: &renv_common::HostEnvironment,
    wine_rt: &renv_common::DiscoveredRuntime,
    native_sandboxed_p50: Option<f64>,
) {
    let wine_pe = std::env::var_os(env_var).map(PathBuf::from);
    if cfg!(target_os = "linux")
        && wine_rt.status == RuntimeAvailabilityStatus::Verified
        && wine_pe.as_ref().is_some_and(|p| p.is_file())
    {
        let pe_path = wine_pe.unwrap();
        let t_cold = Instant::now();
        let (_r, cold_res) = engine
            .run_application(
                &pe_path,
                NativeRunOptions {
                    args: vec!["--noop".to_string()],
                    confirmed: true,
                    sandbox_policy: SandboxPolicy::off(),
                    ..NativeRunOptions::default()
                },
            )
            .unwrap_or_else(|e| panic!("{} cold launch failed: {}", label, e));
        assert_eq!(cold_res.exit_code, Some(0));
        let wine_cold_ms = t_cold.elapsed().as_secs_f64() * 1000.0;
        println!(
            "  {} cold prefix init + launch (n=1):       {:>8.2} ms",
            label, wine_cold_ms
        );

        let mut wine_samples = Vec::with_capacity(WINE_WARM_ITERATIONS);
        for _ in 0..WINE_WARM_ITERATIONS {
            let t0 = Instant::now();
            let (_r, res) = engine
                .run_application(
                    &pe_path,
                    NativeRunOptions {
                        args: vec!["--noop".to_string()],
                        confirmed: true,
                        sandbox_policy: SandboxPolicy::off(),
                        ..NativeRunOptions::default()
                    },
                )
                .unwrap_or_else(|e| panic!("{} warm launch failed: {}", label, e));
            assert_eq!(res.exit_code, Some(0));
            wine_samples.push(t0.elapsed());
        }
        let warm_label = format!("{} warm launch (--noop)", label);
        let wine_p50 = print_stats_ms(&warm_label, &mut wine_samples);
        if let Some(nat) = native_sandboxed_p50 {
            println!(
                "  => {} warm overhead vs native sandboxed (p50): {:+.2} ms ({:.1}x)",
                label,
                wine_p50 - nat,
                if nat > 0.0 { wine_p50 / nat } else { 0.0 }
            );
        }
    } else {
        println!(
            "  [NOT TESTED on this host] {} requires Linux x86_64 with verified Wine + {} (host: {} {}, wine status: {}).",
            label, env_var, host.os, host.arch, wine_rt.status
        );
    }
}

fn release_dir() -> PathBuf {
    let mut root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    root.pop();
    root.join("target").join("release")
}

fn temp_bench_state() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("renv_bench_state_{}_{}", std::process::id(), nanos));
    let _ = fs::create_dir_all(&p);
    p
}

fn print_stats_us(label: &str, samples: &mut [Duration]) -> f64 {
    samples.sort_unstable();
    let len = samples.len();
    let min = samples[0].as_secs_f64() * 1_000_000.0;
    let p50 = samples[len / 2].as_secs_f64() * 1_000_000.0;
    let p95 = samples[(len * 95) / 100].as_secs_f64() * 1_000_000.0;
    let p99 = samples[(len * 99) / 100].as_secs_f64() * 1_000_000.0;
    let max = samples[len - 1].as_secs_f64() * 1_000_000.0;
    println!(
        "  {:<38} n={:<4} min:{:7.1} us | p50:{:7.1} us | p95:{:7.1} us | p99:{:7.1} us | max:{:8.1} us",
        label, len, min, p50, p95, p99, max
    );
    p50
}

fn print_stats_ms(label: &str, samples: &mut [Duration]) -> f64 {
    samples.sort_unstable();
    let len = samples.len();
    let min = samples[0].as_secs_f64() * 1_000.0;
    let p50 = samples[len / 2].as_secs_f64() * 1_000.0;
    let p95 = samples[(len * 95) / 100].as_secs_f64() * 1_000.0;
    let p99 = samples[(len * 99) / 100].as_secs_f64() * 1_000.0;
    let max = samples[len - 1].as_secs_f64() * 1_000.0;
    println!(
        "  {:<38} n={:<4} min:{:6.2} ms | p50:{:6.2} ms | p95:{:6.2} ms | p99:{:6.2} ms | max:{:7.2} ms",
        label, len, min, p50, p95, p99, max
    );
    p50
}

#[allow(dead_code)]
fn _keep_path_import(_: &Path) {}
