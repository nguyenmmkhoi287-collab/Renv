# Renv Reproducible Benchmark Methodology (`benchmarks/`)

Renv prohibits fabricated or estimated performance claims. Every reported metric must be produced by running the reproducible benchmark suite on real hardware and recording the exact hardware, OS, compiler version, and build profile.

## Running the R2 Benchmark Suite

```bash
cargo build --release -p renv-cli -p renv-tests
cargo run --release -p renv-bench
```

On a Linux `x86_64` host with an operationally verified Wine installation, also set `RENV_TEST_WINDOWS_PE` to a compiled Windows `renv-test-helper.exe` to enable live Native vs. Wine measurements:

```bash
cargo build -p renv-tests --bin renv-test-helper --target x86_64-pc-windows-gnu
RENV_TEST_WINDOWS_PE=target/x86_64-pc-windows-gnu/debug/renv-test-helper.exe cargo run --release -p renv-bench
```

## What Is Measured in R2

1. **Host & Sandbox Capability Probe Latency**: Measures `host::detect_host()` (100 iterations) and live OS `sandbox::probe_host_sandbox()` (50 iterations).
2. **Runtime Discovery — Sequential vs. Parallel vs. Validated Cache**: Measures cold sequential discovery across all 11 runtimes, cold scoped-thread parallel discovery, and warm validated cache lookup (100 iterations, checking TTL, `PATH`, and per-binary `(size, mtime)` fingerprints).
3. **Sandbox Initialization & Native Launch Overhead**: Compares `renv-test-helper --noop` (25 iterations each) across:
   - Direct OS `Command::new` spawn
   - `RenvEngine::run_native` with `SandboxMode::Off`
   - `RenvEngine::run_native` with `SandboxMode::BestEffort` (Windows Restricted Token + Job Object; Linux `bwrap` or Landlock+Seccomp; macOS Seatbelt)
   - On Windows: `RenvEngine::run_native` with real **Windows AppContainer + Job Object**
   - Full CLI `renv run <helper> --yes -- --noop`
4. **Native vs. Wine Execution Overhead**: Measured live on Linux `x86_64` hosts when Wine is operationally verified and `RENV_TEST_WINDOWS_PE` is provided; honestly skipped with an explicit message on hosts without Wine.
5. **Process Tracking & Concurrent Sandboxed Launches**: Measures `ProcessRegistryStore::list_reconciled()` and 8× concurrent 50 ms direct launches vs. 8× sandboxed `RenvEngine::launch_native` launches.
6. **Memory Footprint, Binary Size, Format Detection & SHA-256**: Live idle & post-workload RSS (`current_process_rss_kib()`), release binary sizes on disk, 10-format in-memory parsing (2,000 iterations each), disk inspection (300 iterations), and 4 MiB SHA-256 throughput.

See [docs/roadmap.md](../docs/roadmap.md) for actual recorded measurements.
