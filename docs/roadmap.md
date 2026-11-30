# Renv Roadmap, Performance Objectives & Measured Baselines

---

## 1. Phased Engineering Roadmap

- **Milestone R0 — Foundation & Architecture:** *(Complete)* Zero-dependency Rust workspace, content-based detection across 20+ executable/package formats.
- **Milestone R1 — Native Execution & Runtime Foundation:** *(Complete)* Real native execution, process lifecycle tracking, operational discovery across 11 runtimes, dependency diagnostics, trust confirmation, and audit logs.
- **Milestone R2 — Security Hardening & Compatibility Backend:** *(Complete)* Platform OS sandbox architecture (`renv-sandbox`), Linux `x86_64` Wine compatibility backend, Phase 4 7-adapter interface, Phase 5 five-state planner, parallel + cached discovery.
- **Milestone R2.1 — Independent Security Verification & Hardening:** *(Windows verified locally; Linux/Wine/macOS CI-configured awaiting native runner execution)*
  - [x] Independent source audit across all crates uncovering 10 confirmed vulnerabilities (`R2.1-01`..`R2.1-10`).
  - [x] Windows NTFS `FILE_SHARE_READ` TOCTOU lock (`ERROR_SHARING_VIOLATION 32` verified live), strong Win32 creation-time + full-path PID identity, detached Job Object limit preservation + no-breakaway verification, per-execution ephemeral AppContainer profile cleanup, NTFS junction (`mklink /J`) & audit tamper blocking (`[SEC-012]`), explicit `--env` hijack blocking (`[SEC-011]`), `GetSystemDirectoryW` anti-spoofing.
  - [x] Linux arch-verified Seccomp-BPF (`AUDIT_ARCH` + `x32` guard) injected via `bwrap --seccomp <fd>`, Landlock `restrict_fs` fix, `x86` + `x86_64` Wine prefix/timeout hardening, and macOS Seatbelt canonicalization + injection hardening.
- **Milestone R3 — Additional Compatibility Backends & Cross-ISA Translation:** *(Planned)* Proton, Wasmtime, JVM, .NET, WSL2/WSLg, FEX/Box64/Box86/QEMU-user, Waydroid, signed manifests, full PKI chain verification.
- **Milestone R4 — Renv Shell (Unified Portable GUI) & Host Integration:** *(Planned)* Lightweight native desktop UI without bundled Chromium/Electron.

---

## 2. Actual Measured R2.1 Baseline Results (Windows 11 x64 — Verified Locally)

Measured live on **2026-11-28** via `cargo build --release -p renv-cli -p renv-tests && cargo run --release -p renv-bench`:

- **Hardware:** 13th Gen Intel Core i5-13400F (`x86_64`)
- **Host OS:** Microsoft Windows 11 Pro Insider Preview (`10.0.26320`, x64)
- **Toolchain:** `rustc 1.100.0 (0ef1bc386 2026-11-09)`, `cargo 1.100.0`
- **Build Profile:** `--release` (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = true`)

| Measurement | Samples | p50 / Value | p95 | p99 | Status |
|---|---:|---:|---:|---:|---|
| Release `renv.exe` (Windows x64) | 1 build | **642,560 bytes (627.5 KiB)** | — | — | Verified locally |
| Release `renv` (Linux x64 static musl ELF) | 1 build | **916,912 bytes (895.4 KiB)** | — | — | Cross-compiled only |
| Idle RSS (before workloads) | 1 sample | **5,324 KiB (5.20 MiB)** | — | — | Verified locally |
| Post-workload RSS | 1 sample | **14,180 KiB (13.85 MiB)** | — | — | Verified locally |
| `sandbox::probe_host_sandbox()` | 50 | **13.5 µs** | 25.8 µs | 60.8 µs | Verified locally |
| `host::detect_host()` (absolute PATH stat) | 100 | **2.34 ms** | 4.65 ms | 5.18 ms | Verified locally |
| Runtime discovery — sequential cold (11 runtimes) | 1 sweep | **133.38 ms** | — | — | Verified locally |
| Runtime discovery — parallel cold (11 runtimes) | 1 sweep | **90.91 ms** (**1.47×** vs seq) | — | — | Verified locally |
| Runtime discovery — validated cache warm (file + PATH dir mtimes) | 100 | **806.4 µs** (**113×** vs par) | — | — | Verified locally |
| `renv --version` CLI startup | 25 | **8.46 ms** | 10.62 ms | 494.41 ms | Verified locally |
| Direct OS spawn (`renv-test-helper --noop`) | 25 | **5.40 ms** | 9.60 ms | 757.06 ms | Verified locally |
| `RenvEngine::run_native [Sandbox::Off]` (locked NTFS SHA-256 + audit + track) | 25 | **10.37 ms** | 14.34 ms | 14.38 ms | Verified locally |
| `RenvEngine::run_native [Sandbox::BestEffort]` (Restricted Token + Job) | 25 | **15.99 ms** (**+5.62 ms** vs Off) | 18.42 ms | 19.16 ms | Verified locally |
| `RenvEngine::run_native [Sandbox::Strict]` (per-run AppContainer create+delete + Job) | 25 | **27.01 ms** (**+16.64 ms** vs Off) | 38.09 ms | 38.62 ms | Verified locally |
| CLI `renv run --yes -- --noop` (sandboxed E2E) | 25 | **26.44 ms** (**+21.04 ms** vs direct) | 34.45 ms | 39.78 ms | Verified locally |
| `terminate_process()` (grace=50ms, strong Win32 identity check) | 10 | **180.89 ms** (**10/10** passed) | 235.28 ms | 235.28 ms | Verified locally |
| `ProcessRegistryStore::list_reconciled()` (95 records) | 1 run | **15.32 ms** | — | — | Verified locally |
| 8× concurrent direct vs. sandboxed Renv (50 ms sleep) | 8 procs | **70.97 ms** vs. **145.36 ms** (+74.39 ms) | — | — | Verified locally |
| Native vs. Wine execution (Linux x64) | — | **Not tested on Windows host** | — | — | Not tested (CI configured) |
| `RenvEngine::inspect` on disk (no hash) | 300 | **61.1 µs** | 72.8 µs | 128.5 µs | Verified locally |
| Static format detection (10 formats) | 2,000 ea | **0.4 – 2.7 µs** | 0.5 – 2.8 µs | 0.5 – 2.9 µs | Verified locally |
| Pure-Rust SHA-256 (4 MiB payload) | 1 × 4 MiB | **13.74 ms (291.2 MiB/s)** | — | — | Verified locally |

---

## 3. Explicit Remaining Verification & Security Limitations

1. **Native Linux, Real Wine (x86_64 + x86), and Native macOS Execution Pending CI Runner:** The local workspace currently has no GitHub remote attached and this Windows 11 workstation has no WSL2 distribution, Docker, QEMU, or macOS host. Consequently, Linux sandbox & Wine code is **Cross-compiled only** (`x86_64-unknown-linux-gnu` `--tests` check + `x86_64-unknown-linux-musl` static release build, 0 warnings) and macOS Seatbelt is **Not tested** natively here. Connecting the repository to GitHub Actions will execute all native Linux, Wine x64/x86, and macOS tests defined in [.github/workflows/ci.yml](../.github/workflows/ci.yml).
2. **Linux Path-Based `bwrap` / Wine TOCTOU Boundary:** On Windows, NTFS `FILE_SHARE_READ` locks close the TOCTOU window across `CreateProcessW`/`CreateProcessAsUserW` at the kernel level. On Linux, `O_NOFOLLOW` verification holds the open descriptor across spawn, but `bwrap` and `wine` still receive a filesystem path string rather than executing via `execveat(AT_EMPTY_PATH)` — a local attacker with write permission on the parent directory could still race `rename` on Linux unless executing from a root/read-only directory.
3. **Windows AppContainer Custom Path ACLs:** AppContainer enforces global low-privilege filesystem & network isolation (`os error 5` / `WSAEACCES 10013`), but custom `--allow-ro` / `--allow-rw` directories on Windows additionally require explicit NTFS ACL grants for the AppContainer SID.
4. **Windows `taskkill.exe` Termination Latency:** Graceful-then-forced `taskkill.exe` adds ~180 ms p50 because console helpers without a message loop decline `/PID` and escalate to `/F`.
5. **macOS Seatbelt Deprecation:** `/usr/bin/sandbox-exec` is deprecated by Apple and cannot enforce memory or PID-tree kill-on-close ceilings (`Partial` enforcement only).
