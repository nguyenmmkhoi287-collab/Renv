# Renv Architecture Specification (R2 Security Hardening & Compatibility Backend)

**Project:** Renv — Universal Application Runtime  
**Tagline:** Run Anything, Naturally.  
**Current Milestone:** R2 Security Hardening & Compatibility Backend (`0.2.0-r2`)

---

## 1. Architectural Principles Mapped to Design

1. **Native First:** `RuntimeRegistry` ranks `NativeDirect` (Tier 1) ahead of managed runtimes, API compatibility layers, CPU translators, containers, and virtual machines.
2. **Five-State Verified Strategy Planning (Phase 5):** `select_verified_plan_with_context()` evaluates host OS/arch, guest OS/arch, ABI, operational runtime verification, OS sandbox capabilities, and static library dependencies, explicitly distinguishing:
   1. `SupportedAndVerified` — runnable now with full requested capabilities.
   2. `SupportedWithLimitations` — runnable now with documented caveats (e.g., Linux Wine Win32 translation or `Partial` BestEffort sandboxing), or runtime verified with execution adapter pending post-R2.
   3. `RuntimeUnavailable` — feasible on host, but required runtime is absent or failed operational verification (never silently selected).
   4. `Incompatible` — architecture/ABI mismatch, missing shared libraries, missing execute bit, or `SandboxMode::Strict` requirements unsupported by host OS.
   5. `Unsupported` — kernel drivers/EFI, FairPlay DRM, shared libraries, unrecognized files, or Apple GUI/iOS binaries on non-Apple hosts.
3. **Zero-`unsafe` Core with Isolated Sandbox FFI:** All core workspace crates (`renv-common`, `renv-detect`, `renv-runtime`, `renv-core`, `renv-cli`) enforce `#![forbid(unsafe_code)]`. Direct OS kernel sandbox syscalls/Win32 APIs live exclusively inside `crates/renv-sandbox` with zero third-party crate dependencies.
4. **Portable & User-Private State:** Default state (`processes/*.rec`, `logs/execution.jsonl`, Wine prefixes `prefixes/wine-win64`) resolves to `$RENV_HOME`, `%LOCALAPPDATA%\Renv` (Windows), or `$XDG_STATE_HOME/renv` / `$HOME/.local/state/renv` (Unix) with `0o700`/`0o600` permissions and symlink rejection — never shared `/tmp/renv-state`.
5. **Out-of-Process Compatibility Boundaries:** Wine is discovered on the host and invoked strictly out-of-process — never bundled into Renv Core and never downloaded or installed automatically.

---

## 2. High-Level System Architecture

```mermaid
flowchart TD
    User["User / CLI (`renv-cli`)"] --> Core["Renv Core (`renv-core`)"]

    subgraph CoreBox["Zero-Unsafe Core Workspace (`#![forbid(unsafe_code)]`)"]
        Core --> Host["Host Prober\n(`renv-core::host`)"]
        Core --> Detect["Content & Import Detector\n(`renv-detect`)"]
        Core --> Discovery["Parallel + Cached Discovery\n(`renv-runtime::discovery`)"]
        Core --> Diag["Dependency Diagnostics\n(`renv-core::diagnostics`)"]
        Core --> Policy["TOCTOU, Symlink, Trust & Audit\n(`renv-core::security`, `audit`)"]
        Core --> Planner["5-State Strategy Planner\n(`renv-runtime::registry`)"]
        Core --> Adapters["Phase 4 RuntimeAdapter Registry\n(`Wine` live; `Proton/QEMU/FEX/Box64/Box86/Android` defined)"]
    end

    Detect --> Planner
    Discovery --> Planner
    Host --> Planner
    SandboxProbe["Live Sandbox Capability Probe"] --> Planner
    Planner --> Policy

    Policy -->|"Confirmed + SHA-256 Bound"| ProcMgr["Hardened Process Manager\n(`renv-runtime::process` + `platform/`)"]
    Policy -->|"Blocked / Unconfirmed / TOCTOU / Strict Fail"| Refuse["Safe Refusal + Audit Entry"]

    ProcMgr --> Sandbox["Isolated OS Sandbox Crate (`renv-sandbox`)\nWin: JobObj/RestrictedToken/AppContainer\nLinux: bwrap/Landlock/Seccomp/rlimit\nmacOS: Seatbelt SBPL"]
    Sandbox --> NativeApp["Host Native Process"]
    Sandbox --> WineProc["Out-of-Process Host Wine\n(Isolated WINEPREFIX -> Windows PE)"]

    ProcMgr --> Store["Private Process Registry\n(`state/processes/*.rec`, PID-reuse guarded)"]
    Policy --> AuditLog["Private Audit Log\n(`logs/execution.jsonl`, 0o600, no-symlink)"]
```

---

## 3. Subsystem Breakdown (R2)

### 3.1 Isolated OS Sandbox Architecture (`crates/renv-sandbox`)
- **Explicit Policy (`policy.rs`):** `SandboxMode` (`Off`, `BestEffort`, `Strict`), `FilesystemPolicy` (`Unrestricted` or `Restricted { read_only, read_write }`), `NetworkPolicy` (`Allow`, `Deny`), `ResourceLimits` (`max_memory_bytes`, `max_processes`, `max_cpu_time_secs`), `kill_on_close`, `drop_privileges`, `try_appcontainer`.
- **Honest Status (`SandboxStatusReport`):** Every launch returns `SandboxEnforcementLevel` (`Full`, `Partial`, `None`), the active `backend` string, `active_protections`, `missing_protections`, and `limitations`. `SandboxMode::Strict` refuses execution (`RenvError::SandboxUnsupported`) whenever any requested protection cannot be enforced.
- **Windows (`src/windows.rs`):**
  - Win32 **Job Objects** (`CreateJobObjectW`, `SetInformationJobObject`, `KILL_ON_JOB_CLOSE`, `PROCESS_MEMORY`, `ACTIVE_PROCESS`, `PROCESS_TIME`, `TerminateJobObject`).
  - Win32 **Restricted Tokens** (`CreateRestrictedToken(DISABLE_MAX_PRIVILEGE | LUA_TOKEN)` + `CreateProcessAsUserW`).
  - Win32 **AppContainer** (`CreateAppContainerProfile` / `DeriveAppContainerSidFromAppContainerName` + `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` with 0 capabilities -> kernel-enforced filesystem + network isolation).
  - Processes launch `CREATE_SUSPENDED`, attach via `AssignProcessToJobObject`, and then call `ResumeThread` for zero-race attachment.
- **Linux (`src/linux.rs`):**
  - **Bubblewrap (`bwrap`)** mount/PID/IPC/UTS/network (`--unshare-net`) namespace wrapper (live-verified via `bwrap --ro-bind / / -- /bin/true`, `--die-with-parent`, `--new-session`).
  - Native **Landlock LSM** (`SYS_landlock_create_ruleset=444`, `add_rule=445`, `restrict_self=446`, ABI v1–v4 filesystem + TCP connect/bind rules) + `PR_SET_NO_NEW_PRIVS` + **Seccomp-BPF** denylist filter (`ptrace`, `mount`, `umount2`, `reboot`, `init_module`, `finit_module`, `kexec_load`, `bpf` on `x86_64`/`aarch64`) + `setrlimit` (`RLIMIT_AS`, `RLIMIT_NPROC`, `RLIMIT_CPU`).
- **macOS (`src/macos.rs`):**
  - Seatbelt (`/usr/bin/sandbox-exec`) SBPL profile generator. Honestly reports Apple's deprecation of `sandbox-exec` and absence of kernel memory/PID ceilings (`Partial` enforcement; refuses `Strict` when resource limits are requested).

### 3.2 Real Wine Compatibility Backend (`crates/renv-runtime/src/adapters/wine.rs`)
- **Target:** Linux `x86_64` host → Windows `x86_64` and `x86` PE (`.exe`) executables.
- **Discovery & Operational Verification:** Searches absolute verified `PATH` entries and standard Linux roots (`/usr/bin/wine`, `/usr/local/bin/wine`, `/opt/wine-*/bin/wine`), verifies file/directory security (`verify_runtime_binary`), checks `wineserver`, parses `wine --version` (detecting unified WoW64 on Wine 10/11+), and selects sibling `wine64` on pre-Wine-10 hosts when launching 64-bit PEs.
- **Execution:** Re-verifies target PE SHA-256 (`[SEC-008]`) and Wine binary immediately before spawn, provisions an isolated user-private `WINEPREFIX` (`<state_root>/prefixes/wine-win64`), forwards shell-free argv (`wine <canonical_pe> <args...>`), merges Wine + prefix paths into restricted sandbox policies, tracks process lifecycle in `ProcessRegistryStore` under `runtime_id = "renv.windows"`, captures bounded stdout/stderr, honors timeouts/detach, and returns actual Windows exit codes.

### 3.3 Phase 4 Runtime Adapter Interface (`crates/renv-runtime/src/adapters/`)
- Stable `RuntimeAdapter` trait (`id`, `name`, `is_execution_implemented`, `supports_host_os`, `supported_ecosystems`, `discover`, `evaluate`, `prepare_launch`) registered in `AdapterRegistry` for all 7 targets:
  - `WineAdapter` — **implemented** (Linux `x86_64` → Windows PE).
  - `ProtonAdapter`, `QemuAdapter`, `FexAdapter`, `Box64Adapter`, `Box86Adapter`, `AndroidAdapter` — genuine discovery, compatibility assessment, and explicit `UnsupportedExecution` refusal on `prepare_launch` (zero fake/mock execution).

### 3.4 Parallel & Cached Runtime Discovery (`crates/renv-runtime/src/discovery.rs`)
- Uses `std::thread::scope` (zero async runtime bloat) to probe all 11 runtimes concurrently (`discover_all_runtimes_parallel`) alongside an in-memory cache (`discover_all_runtimes_with_cache`) validated on TTL (60s), `HostOs`, `Architecture`, `PATH`, and per-binary `(size, mtime)` fingerprints.
