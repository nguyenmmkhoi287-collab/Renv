# Renv — Universal Application Runtime

> **Run Anything, Naturally.**

Renv is a lightweight, portable, modular cross-platform application runtime designed to identify applications across operating systems, executable formats, software ecosystems, and CPU architectures, verify available runtimes, diagnose dependencies, enforce OS-native sandboxing, and execute applications safely through one unified interface.

---

## Current Status: R2 — Security Hardening & Compatibility Backend (`0.2.0-r2`)

Renv **R2** hardens the R0/R1 execution foundation against confirmed security vulnerabilities, introduces platform-native OS sandboxing (`crates/renv-sandbox`), implements Renv's first real non-native compatibility backend (**Linux `x86_64` → Windows `x86_64`/`x86` PE via out-of-process Wine**), defines a stable 7-adapter compatibility interface, upgrades strategy planning to a 5-state model, and accelerates runtime discovery with parallel probing and validated caching:

| Capability | R2 Status |
|---|---|
| Content-based binary & package detection (PE, .NET, MSI, ELF + static-PIE, AppImage, DEB, RPM, APK, APKS, AAB, Mach-O, Universal Mach-O, IPA, Java CLASS/JAR, WASM Core/Component, HTML, JS, scripts) | **Implemented & Tested** |
| Binary shared-library import extraction (PE `IMAGE_IMPORT_DESCRIPTOR`, ELF `DT_NEEDED`/`RPATH`/`RUNPATH`, Mach-O `LC_LOAD_DYLIB`) & Unix execute permission inspection | **Implemented & Tested** |
| Phase 1 security hardening: TOCTOU pre-spawn SHA-256 verification (`[SEC-008]`), PID-reuse identity guard (`[SEC-010]`), symlink detection (`[SEC-009]`), dangerous env var stripping, absolute/non-world-writable `PATH` runtime verification, user-private `0o700`/`0o600` state & audit logs, NUL-byte argument rejection | **Implemented & Tested** |
| Platform OS Sandbox (`crates/renv-sandbox`, FFI isolated outside zero-`unsafe` core): **Windows** Job Objects, Restricted Tokens & real AppContainer; **Linux** Bubblewrap (`bwrap`), Landlock LSM (v1–v4), `PR_SET_NO_NEW_PRIVS`, Seccomp-BPF & `setrlimit`; **macOS** Seatbelt SBPL (deprecated status reported honestly) | **Implemented (Windows live-tested; Linux/macOS CI-configured)** |
| Real **Wine Compatibility Backend** (`Linux x86_64 → Windows x86_64/x86 PE`): discovery, operational verification (`wine --version` + `wineserver`), WoW64 loader selection, isolated user-private `WINEPREFIX`, shell-free argv, cwd, stdout/stderr capture, exit codes, timeout/lifecycle tracking (never bundled or auto-installed) | **Implemented (unit/adapter-tested locally; real Linux Wine PE test CI-configured)** |
| Stable Phase 4 `RuntimeAdapter` interface (`wine`, `proton`, `qemu`, `fex`, `box64`, `box86`, `android`) with zero placeholder success implementations | **Implemented & Tested** |
| Phase 5 five-state Execution Planner (`SupportedAndVerified`, `SupportedWithLimitations`, `RuntimeUnavailable`, `Incompatible`, `Unsupported`) | **Implemented & Tested** |
| Parallel runtime discovery (`std::thread::scope`) + TTL/`PATH`/file-fingerprint validated cache | **Implemented & Tested** |
| Proton, QEMU, FEX, Box64, Box86, Android, managed runtimes (JVM/.NET/Wasmtime) execution dispatch | **Planned (R3; explicitly refused until implemented)** |

---

## Core Philosophy

1. **Native First** — Always execute directly on the host OS and CPU whenever possible.
2. **Zero Unnecessary Emulation** — Escalate strictly through verified tiers (`Native` → `Managed Runtime` → `API Layer` → `Architecture Translation` → `Combined API+Arch` → `Container` → `Hardware VM` → `Unsupported`).
3. **Lightweight** — Zero third-party crate dependencies, `#![forbid(unsafe_code)]` across all core crates (OS sandbox syscall FFI strictly isolated in `crates/renv-sandbox`), zero background daemons, **621.0 KiB** stripped release Windows `renv.exe`, **884.3 KiB** static Linux `x86_64-unknown-linux-musl` ELF binary, **5.49 MiB** idle RSS.
4. **Portable First** — Single standalone executable with user-private state (`$RENV_HOME`, `%LOCALAPPDATA%\Renv`, or `$XDG_STATE_HOME/renv`).
5. **Automatic Compatibility** — Inspects real binary contents, imports, ABIs, sandbox capabilities, and live runtime health rather than trusting filename extensions or stub binaries.
6. **Modular Architecture** — Platform-isolated process control (`platform/windows.rs`, `platform/unix.rs`), isolated sandbox crate (`renv-sandbox`), and independent `RuntimeAdapter` implementations.
7. **Honest Compatibility & Sandboxing** — Never claims `Full` sandboxing when only a subset of protections is active, never silently selects an unavailable runtime, and never fabricates cross-OS test validation.

---

## Quick Start

### Prerequisites
- Rust 1.85+ (`rustc` and `cargo`)

### Build, Test & Benchmark

```bash
# Run all unit, integration, security, sandbox, adapter, planner, and CLI E2E tests
cargo test --workspace

# Cross-check Linux GNU target from any host
cargo check --workspace --target x86_64-unknown-linux-gnu

# Build stripped, LTO-optimized portable release binaries
cargo build --release -p renv-cli -p renv-tests

# Run reproducible R2 benchmarks (sandbox init overhead, discovery cache, concurrency, RSS)
cargo run --release -p renv-bench

# Run multi-ecosystem programmatic API example
cargo run -p renv-examples
```

### CLI Usage

```bash
# Inspect live host OS sandbox capabilities and security limitations
renv sandbox

# List Phase 4 compatibility adapters (Wine implemented; others honestly unavailable)
renv adapters

# Execute a native application (or Windows PE via verified Wine on Linux x86_64)
renv run ./my-app
renv run ./my-app --dry-run
renv run ./my-app --yes --sandbox best-effort --max-mem-mb 256 --max-procs 16 --capture
renv run ./my-app --yes --sandbox strict --deny-net --allow-ro ./data --allow-rw ./out
renv run ./my-app --yes --appcontainer --deny-net         # Windows AppContainer opt-in
renv run ./windows-app.exe --yes --capture                # Linux x86_64 with verified Wine

# Inspect and manage Renv-tracked processes (PID-reuse protected)
renv processes
renv terminate <PID>

# Discover and operationally verify installed runtimes (parallel + cached)
renv runtimes
renv runtimes --no-cache
renv runtime-info wine

# Run actionable dependency, architecture, ABI, permission, and runtime diagnostics
renv diagnose ./my-app

# Inspect static binary metadata without executing
renv --info application.apk
renv --info application.exe --hash
renv --host
renv modules
```

---

## Repository Structure

```text
renv/
├── Cargo.toml                   # Workspace manifest (v0.2.0-r2; #![forbid(unsafe_code)] in core)
├── LICENSE                      # Dual-licensed MIT OR Apache-2.0
├── README.md
├── .github/workflows/ci.yml     # Windows, Linux (real bwrap + Wine + PE), and macOS CI matrix
├── docs/
│   ├── architecture.md          # Modular architecture, sandbox isolation, Wine backend & 5-state planner
│   ├── technology-evaluation.md # Language evaluation & verified engine research
│   ├── feasibility-matrix.md    # Format/OS/ISA matrices & 12 critical design challenges
│   ├── security-model.md        # Threat model, Phase 1 audit fixes (VULN-01..08) & OS sandbox matrix
│   └── roadmap.md               # Phased roadmap, performance targets & real R2 baselines
├── crates/
│   ├── renv-common/             # Shared domain types, 5-state planner/sandbox types, arg parser, JSON, SHA-256
│   ├── renv-detect/             # Content-based binary/package & import parsers
│   ├── renv-sandbox/            # Isolated OS sandbox adapters (Windows Job/Token/AppContainer, Linux bwrap/Landlock/Seccomp, macOS Seatbelt)
│   ├── renv-runtime/            # RuntimeModule, Phase 4 RuntimeAdapter (Wine + 6 defined), parallel/cached discovery, hardened process lifecycle
│   ├── renv-core/               # Host probing, diagnostics, TOCTOU/symlink security gate, hardened audit log, engine
│   └── renv-cli/                # Minimal portable `renv` CLI + E2E tests
├── modules/                     # Module manifest specification & future external modules
├── tests/                       # `renv-test-helper` binary, fixture builders & R0/R1/R2 test suites
├── benchmarks/                  # Reproducible R2 benchmark harness
└── examples/                    # Multi-ecosystem inspection example
```

---

## License

Dual-licensed under either **MIT** or **Apache-2.0** at your option. See [LICENSE](LICENSE).
