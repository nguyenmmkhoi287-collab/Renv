# Renv Security Model (R2.1 Independently Audited & Hardened)

Executing applications from multiple operating systems, package formats, and untrusted sources makes **security a foundational architectural requirement**, not an afterthought.

---

## 1. R2.1 Independent Audit Findings & Remediations

An independent adversarial audit of the R2 codebase identified **10 confirmed vulnerabilities** beyond the original R2 Phase 1 audit (`VULN-01..08`). All 10 were fixed in source code and covered by regression tests:

| ID | Severity | Confirmed Finding | Affected Files | Fix | Verification Status |
|---|---|---|---|---|---|
| **R2.1-01** | **HIGH** | TOCTOU window remained between `sha256_file` close and `CreateProcessW`/`execve` | `renv-runtime/src/process.rs`, `renv-sandbox/src/{lib,windows,linux}.rs` | Windows locks canonical target with `CreateFileW(GENERIC_READ, FILE_SHARE_READ)` (no write/delete share), hashes the locked handle, and holds it across `CreateProcess*`. Unix hashes via `O_NOFOLLOW` descriptor held open across spawn. | **Verified locally (Windows 11: live `ERROR_SHARING_VIOLATION (32)` on write & rename)**; Linux **Cross-compiled only** |
| **R2.1-02** | **HIGH** | Windows PID identity used image filename alone (same-name PID reuse collision) & fail-open when live identity unreadable | `renv-sandbox/src/windows.rs`, `renv-runtime/src/platform/{windows,unix}.rs`, `renv-runtime/src/process.rs` | Strong Windows identity (`win32-ct:<100ns_FILETIME>:<full_path>`) via `GetProcessTimes` + `QueryFullProcessImageNameW` captured before `ResumeThread`. Linux adds `/proc/<pid>/exe`; macOS adds `ps -o lstart=`. `terminate_tracked` fails closed (`[SEC-010]`) on unreadable/mismatched identity. | **Verified locally (Windows 11: live 2-instance same-binary PID reuse test)**; Linux/macOS **Cross-compiled / Not tested** |
| **R2.1-03** | **HIGH** | Windows `detach_job_handle()` zeroed `limit_flags = 0`, stripping memory/process/CPU Job Object limits on `--detach` | `renv-sandbox/src/windows.rs` | Stores `job_limits` and clears ONLY `& !JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, preserving all resource limits for detached process lifetime. Verified no-breakaway (`CREATE_BREAKAWAY_FROM_JOB` denied with `os error 5`). | **Verified locally (Windows 11)** |
| **R2.1-04** | **HIGH** | Linux Seccomp-BPF lacked `AUDIT_ARCH` / `x32` check (32-bit syscall confusion bypass), ignored errors (`let _ =`), falsely reported active under `bwrap`, and Landlock ABI v4 TCP-only rules blocked unrestricted FS | `renv-sandbox/src/linux.rs` | Checks `seccomp_data.arch` (`AUDIT_ARCH_X86_64`/`AARCH64`) + rejects `x32` (`nr >= 0x4000_0000`), injects compiled BPF into `bwrap --seccomp <fd>` via `pipe2(O_CLOEXEC)`, fails closed in `Strict`, and fixes `restrict_fs` Landlock gating. | **Cross-compiled only** (BPF unit test & Linux Phase 3 tests configured in CI) |
| **R2.1-05** | **HIGH** | `--env` bypassed `DANGEROUS_ENV_VARS` stripping; Windows profiler/runtime hijack vars missing; `SystemRoot` env spoofing on `taskkill.exe`; unsanitized discovery probes | `renv-sandbox/src/{lib,windows}.rs`, `renv-runtime/src/{platform/windows,discovery}.rs` | Blocks `DANGEROUS_ENV_VARS` (28 cross-OS/CLR/JVM/Node/Python/Ruby/Perl vars) in explicit `--env` (`[SEC-011]`). Uses Win32 `GetSystemDirectoryW` instead of `SystemRoot` env var. Strips dangerous vars in `discovery::run_probe()`. | **Verified locally (Windows 11)** |
| **R2.1-06** | **HIGH** | Windows NTFS directory junctions / reparse points & ancestor symlinks bypassed leaf-only checks; writable symlink parent dir in runtime discovery; Windows `.cmd` PATH lookup; relative PATH in `host.rs` | `renv-runtime/src/platform/mod.rs`, `renv-runtime/src/discovery.rs`, `renv-core/src/{security,host}.rs` | Checks `FILE_ATTRIBUTE_REPARSE_POINT (0x0400)` + ancestor components in `ensure_private_dir`, `reject_if_symlink`, and `validate_target_path_detailed`. Checks original + canonical ancestors in `verify_runtime_binary`. Drops `.cmd` on Windows discovery; filters `d.is_absolute()` in `host.rs`; tracks `PATH` dir mtimes in discovery cache. | **Verified locally (Windows 11: live `mklink /J` junction tests)** |
| **R2.1-07** | **MEDIUM** | Shared single AppContainer profile (`Renv.Sandbox.Default`) leaked container storage across runs; `Strict` spawned suspended fallback before terminating | `renv-sandbox/src/windows.rs` | Unique per-execution profile (`Renv.Sandbox.<pid>.<seq>`) deleted via `DeleteAppContainerProfile` on `Drop` (verified removed from `%LOCALAPPDATA%\Packages\`). `Strict` fails closed before calling `CreateProcessW`. | **Verified locally (Windows 11)** |
| **R2.1-08** | **MEDIUM** | macOS Seatbelt lacked newline/NUL rejection, path canonicalization (`/var` -> `/private/var`), `--` separator, and `deny process-fork` / `RLIMIT_CPU` | `renv-sandbox/src/macos.rs` | Rejects `\0`/`\n`/`\r`, canonicalizes SBPL paths, adds `--`, emits `(deny process-fork)` when `max_processes=1`, and enforces POSIX `RLIMIT_CPU` while keeping `Partial` honesty. | **Not tested natively** (macOS CI configured) |
| **R2.1-09** | **MEDIUM** | Audit log tamper/symlink failure only warned to stderr instead of blocking execution | `renv-core/src/{audit,security,engine}.rs` | Preflight check (`[SEC-012]`) always blocks launch on symlink/junction tampering; configurable `fail_closed_on_audit_error` blocks on any audit I/O failure. | **Verified locally (Windows 11)** |
| **R2.1-10** | **MEDIUM** | Wine adapter lacked `x86` vs `x86_64` `WINEARCH`/prefix separation, symlink check on custom `WINEPREFIX`, 32-bit sandbox mounts, and `wineserver -k` timeout cleanup | `renv-runtime/src/adapters/wine.rs`, `renv-runtime/src/modules.rs` | Separates `wine-win64` / `wine-win32` + `WINEARCH`, validates custom `WINEPREFIX` via `ensure_private_dir`, adds 32/64-bit Wine lib mounts, and runs prefix-scoped `wineserver -k` on timeout. | **Cross-compiled only** (real Wine x64 + x86 CI configured) |

---

## 2. Sandbox Enforcement Classification Matrix

Explicitly distinguishing **Kernel-enforced**, **Application-level**, **Best-effort**, and **Unsupported** restrictions:

| Control | Windows 11 (`renv-sandbox/windows.rs`) | Linux (`renv-sandbox/linux.rs`) | macOS (`renv-sandbox/macos.rs`) |
|---|---|---|---|
| **Process-tree containment & no-breakaway** | **Kernel-enforced** (Job Object, `KILL_ON_JOB_CLOSE`, no breakaway — verified `os error 5`) | **Kernel-enforced** (`bwrap --unshare-pid --die-with-parent`); **Unsupported** without `bwrap` | **Unsupported** (Seatbelt has no PID tree kill) |
| **Memory & process count ceilings** | **Kernel-enforced** (Job Object `PROCESS_MEMORY` / `ACTIVE_PROCESS` — verified live, preserved after `--detach`) | **Kernel-enforced** (`setrlimit` `RLIMIT_AS` / `RLIMIT_NPROC` / `RLIMIT_CPU`) | **Best-effort / Partial** (`RLIMIT_CPU` + `(deny process-fork)` for `max_processes=1`; memory cap **Unsupported**) |
| **Privilege stripping** | **Kernel-enforced** (`CreateRestrictedToken(DISABLE_MAX_PRIVILEGE \| LUA_TOKEN)` or AppContainer SID) | **Kernel-enforced** (`PR_SET_NO_NEW_PRIVS` + arch-verified Seccomp-BPF, including inside `bwrap --seccomp`) | **Best-effort** (Seatbelt default-deny profile; deprecated by Apple) |
| **Filesystem isolation** | **Kernel-enforced** with AppContainer (`os error 5` verified live); **Unsupported** without AppContainer (`Partial`); custom `--allow-ro/--allow-rw` require NTFS ACLs | **Kernel-enforced** (`bwrap` mount ns allowlist or Landlock LSM ABI v1–v4) | **Kernel-enforced (deprecated)** (`sandbox-exec` SBPL) |
| **Network isolation** | **Kernel-enforced** with AppContainer 0 capabilities (`WSAEACCES 10013` verified live); **Unsupported** without AppContainer (`Partial`) | **Kernel-enforced** (`bwrap --unshare-net`); **Best-effort/Partial** with Landlock v4 TCP-only | **Kernel-enforced (deprecated)** (`(deny network*)`) |
| **TOCTOU binary integrity** | **Kernel-enforced** during spawn (`CreateFileW(FILE_SHARE_READ)` lock blocks write/rename with `ERROR_SHARING_VIOLATION (32)`) | **Application-level + Kernel `O_NOFOLLOW`** (open fd hash held across spawn; path-bound under `bwrap`/Wine) | **Application-level + Kernel `O_NOFOLLOW`** |
| **Path / Junction / Env / Audit checks** | **Application-level** (`FILE_ATTRIBUTE_REPARSE_POINT`, `[SEC-009]`, `[SEC-011]`, `[SEC-012]`) | **Application-level** | **Application-level** |

---

## 3. Policy Codes Reference

| Code | Default Severity | Trigger Condition |
|---|---|---|
| `SEC-001` | `Blocked` | Kernel-mode driver, native NT subsystem, or EFI firmware binary. |
| `SEC-002` | `Blocked` | DRM-encrypted binary (e.g., Apple FairPlay `cryptid != 0`). |
| `SEC-003` | `Blocked` (configurable) | Filename extension contradicts detected binary content. |
| `SEC-004` | `Medium` | Format inferred via text heuristics without binary magic header. |
| `SEC-005` | `Low` (Info; configurable to `Blocked`) | No embedded code-signature structure found. |
| `SEC-006` | `Low` (Info) | Summary of active sandbox & confirmation policy prior to launch. |
| `SEC-007` | `Medium` | Target file lacks OS execute permission. |
| `SEC-008` | `Blocked` (runtime error) | Pre-spawn TOCTOU SHA-256 integrity mismatch or failure to lock target file. |
| `SEC-009` | `Medium` (configurable to `Blocked`) | Target path or ancestor is a symbolic link or Windows NTFS junction/reparse point. |
| `SEC-010` | `Blocked` (runtime error) | PID-reuse guard: live OS process identity mismatches or is unreadable during `renv terminate <PID>`. |
| `SEC-011` | `Blocked` (runtime error) | Explicit `--env` injection of dangerous loader/profiler hook variable while `strip_dangerous_env` is enabled. |
| `SEC-012` | `Blocked` (runtime error) | Audit log preflight tampering (symlink/junction) or I/O failure under `fail_closed_on_audit_error`. |
