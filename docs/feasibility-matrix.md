# Renv Feasibility Matrix & Critical Design Challenges

## 1. Fundamental Distinction: Format ≠ OS API/ABI ≠ CPU ISA

A core engineering error in "universal runtime" proposals is conflating **executable container format**, **operating system API/ABI**, and **CPU instruction set architecture (ISA)**. All three dimensions must be satisfied independently:

| Dimension | What It Determines | Concrete Example of Why Separation Matters |
|---|---|---|
| **1. Executable Format** | How headers, sections, symbols, and entry points are laid out on disk (`PE`, `ELF`, `Mach-O`, `ZIP/APK`, `WASM`). | A Linux desktop binary and an Android native library (`.so`) are **both ELF64 ARM64**, yet a Linux glibc binary cannot run on Android Bionic (and vice versa) without ABI/library isolation. |
| **2. OS API, Syscall & Framework ABI** | Kernel syscalls (`ntdll`, Linux syscalls, Darwin Mach/BSD), dynamic linker (`ld-linux`, `musl`, `linker64`, `dyld`), windowing, IPC (`Binder`, COM/WinRT), and GUI toolkits (Win32, Cocoa/UIKit, Android Framework). | Reading an `.ipa` ZIP and parsing its ARM64 Mach-O header is trivial; running the app requires Apple's closed-source UIKit, SwiftUI, Metal, Grand Central Dispatch, and FairPlay entitlements. |
| **3. CPU ISA** | Machine instructions (`x86`, `x86_64`, `ARM32`, `ARM64`, `RISC-V`, `PowerPC`), memory ordering (x86 TSO vs. ARM/RISC-V weak ordering), and SIMD extensions (AVX/NEON). | Running Linux `x86_64` on Linux `ARM64` requires **zero OS emulation** — only user-mode ISA translation (FEX/Box64) + target libraries. |

---

## 2. Honesty Taxonomy Used Throughout Renv

Every matrix cell strictly uses one of four classifications:

- **`Implemented (R0)`**: Built, tested, and executable in R0 (native host executables only; format detection is implemented across all listed formats).
- **`Feasible (Planned)`**: Technically viable using mature, verified open-source or host-OS compatibility layers; planned for R1–R4, **not executed in R0**.
- **`Experimental`**: Partially possible only for narrow subsets (e.g., CLI-only or alpha translators) with major known breakage.
- **`Unsupported`**: Blocked by kernel requirements, proprietary closed frameworks, DRM/signing, or legal/EULA restrictions; Renv refuses to promise support.

---

## 3. Host OS × Application Ecosystem Feasibility Matrix

*(Assumes matching CPU ISA unless noted; see Section 4 for cross-ISA translation overlay.)*

| Ecosystem & Format | Windows 10/11 Host | Linux Host | macOS Host | Primary Technical Reality |
|---|---|---|---|---|
| **Windows `EXE` (User-mode PE)** | **Implemented (R0)** (Native; WOW64 for x86 on x64; Prism on ARM64) | **Feasible (R2)** via Wine (WoW64) / Proton + DXVK/VKD3D-Proton | **Feasible (R2)** via Wine (WoW64) + KosmicKrisp/D3DMetal | User-mode Win32/Direct3D works broadly via Wine; kernel drivers & kernel anti-cheat are **Unsupported**. |
| **Windows `MSI`** | **Feasible (R2)** via `msiexec` sandboxed staging | **Feasible (R2)** via Wine `msiexec` in isolated prefix | **Feasible (R2)** via Wine `msiexec` | Installer database, not a standalone binary; modifies registry/filesystem. |
| **Windows `DLL`** | **Unsupported (Standalone)** | **Unsupported (Standalone)** | **Unsupported (Standalone)** | Shared library without standalone entry point (inspected by `renv --info`). |
| **Linux `ELF` (Executable)** | **Feasible (R2)** via WSL2 + WSLg (Hyper-V Linux VM) | **Implemented (R0)** (Native when ISA/libc compatible) | **Feasible (R2)** via Apple `Virtualization.framework` Linux VM | Windows/macOS lack Linux kernel syscalls; lightweight hardware VMs avoid full OS emulation overhead. |
| **Linux `AppImage`** | **Feasible (R2)** inside WSL2 (`--appimage-extract-and-run` or FUSE) | **Implemented (R0)** (Native; requires FUSE or extract-and-run) | **Feasible (R2)** inside Linux VM | Self-contained ELF + SquashFS/ISO9660; best portable Linux app format. |
| **Linux `DEB` / `RPM`** | **Feasible (R3)** via staged rootfs in WSL2 | **Feasible (R2)** via isolated rootfs extraction + `bubblewrap` | **Feasible (R3)** via staged rootfs in Linux VM | Distribution packages depend on distro-specific shared libraries, postinst scripts, and services; not directly runnable like AppImage. |
| **Android `APK` / `APKS` / `AAB`** | **Feasible (R3)** via WHPX + QEMU/Android VM (**WSA discontinued Mar 2025**) | **Feasible (R3)** via Waydroid LXC container (`binder` + `memfd` + Wayland) | **Feasible (R3)** via Hypervisor.framework Android VM | Requires ART, Binder IPC, SurfaceFlinger, and Android Framework. `AAB` requires `bundletool` APK generation first. Play Integrity apps often fail. |
| **Apple `Mach-O` (macOS)** | **Unsupported** | **Experimental** (x86_64 CLI via Darling; GUI largely incomplete) | **Implemented (R0)** (Native; Rosetta 2 for x64 on ARM64 until macOS 27) | Closed AppKit/Metal/CoreServices frameworks + Apple EULA banning macOS VMs on non-Apple hardware prevent viable Windows/general Linux support. |
| **Apple `IPA` (iOS)** | **Unsupported** | **Unsupported** | **Feasible (R3, ARM64 Macs only, unencrypted/signed apps)**; **Unsupported** on Intel Macs | FairPlay DRM, UIKit/SwiftUI, hardware enclave entitlements, and zero viable clean-room iOS runtimes block non-Apple hosts. |
| **Java `JAR` / `CLASS`** | **Feasible (R1)** via host OpenJDK JVM | **Feasible (R1)** via host OpenJDK JVM | **Feasible (R1)** via host OpenJDK JVM | Pure bytecode runs cross-platform natively; JARs bundling OS-specific JNI native libs remain OS/ISA-bound. |
| **.NET `EXE` / `DLL` (CLR)** | **Feasible (R1)** via CoreCLR / .NET Framework | **Feasible (R1)** for cross-platform .NET Core/5+; WinForms/WPF requires Wine | **Feasible (R1)** for cross-platform .NET Core/5+; WinForms/WPF requires Wine | `renv-detect` distinguishes Pure-IL AnyCPU vs. mixed-mode native PE assemblies. |
| **Web `WASM` (Core / WASI)** | **Feasible (R1)** via Wasmtime | **Feasible (R1)** via Wasmtime | **Feasible (R1)** via Wasmtime | Highest-portability, strongest-sandbox target; browser-DOM Wasm needs a WebView host. |
| **Web `HTML` / `JS`** | **Feasible (R1–R2)** via System WebView2 / Deno / Node | **Feasible (R1–R2)** via WebKitGTK / Deno / Node | **Feasible (R1–R2)** via WKWebView / Deno / Node | Uses host system WebView rather than bundling Chromium. |

---

## 4. CPU Architecture Translation Matrix (Same-OS Linux & Cross-Host Feasibility)

| Host CPU \ Guest CPU | `x86` (32-bit) | `x86_64` | `ARM32` | `ARM64` | `RISC-V 32/64` | `PowerPC` (Future) |
|---|---|---|---|---|---|---|
| **`x86_64`** | **Native** (Windows WOW64; Linux multiarch / Wine WoW64); **Unsupported** on macOS | **Native** | **Feasible** (`qemu-arm` on Linux; VM elsewhere) | **Feasible** (`qemu-aarch64` on Linux); **Unsupported** lightweight native PE/Mach-O | **Feasible** (`qemu-riscv32/64` on Linux) | **Feasible (Future)** (`qemu-ppc/ppc64` on Linux) |
| **`ARM64` (`AArch64`)** | **Feasible** (Linux: FEX / Wine WoW64; Windows: Prism) | **Feasible** (Linux: **FEX / Box64**; Windows: **Prism**; macOS: Rosetta 2 until macOS 27, built-in Rosetta for Linux VMs) | **Feasible** (Native on ARMv8 CPUs with AArch32 EL0; `qemu-arm` on ARMv9/Apple Silicon lacking AArch32) | **Native** | **Feasible** (`qemu-riscv64` on Linux) | **Feasible (Future)** (`qemu-ppc64` on Linux) |
| **`ARM32`** | **Feasible** (Linux: **Box86** / `qemu-i386`) | **Unsupported** (64-bit guest address space impractical on 32-bit host) | **Native** | **Unsupported** (64-bit guest on 32-bit host) | **Experimental** (`qemu-riscv32` only) | **Experimental** (`qemu-ppc` 32-bit only) |
| **`RISC-V 64`** | **Feasible** (Linux: `qemu-i386` / Wine WoW64 + Box64) | **Feasible** (Linux: **Box64 RV64 DynaRec** / `qemu-x86_64`) | **Feasible** (`qemu-arm` on Linux) | **Feasible** (`qemu-aarch64` on Linux) | **Native** (RV64; RV32 via `qemu-riscv32`) | **Feasible (Future)** (`qemu-ppc64` on Linux) |
| **`x86` (32-bit)** | **Native** | **Unsupported** (64-bit guest on 32-bit host) | **Experimental** (`qemu-arm` on Linux) | **Unsupported** | **Experimental** (`qemu-riscv32` on Linux) | **Experimental** (`qemu-ppc` on Linux) |

---

## 5. Analysis of the 12 Critical Design Challenges

1. **Cross-OS Application Execution:** Operating systems differ far beyond binary headers — filesystem semantics (case sensitivity, drive letters vs. POSIX root, symlinks), IPC (`Binder`, Mach ports, Win32 HWND messages, D-Bus), process models (`fork/exec` vs. `CreateProcess`), and registry vs. XDG configs. Renv addresses this by delegating to mature OS-specific compatibility engines (Wine, WSL2, Waydroid) rather than attempting a thin universal syscall wrapper.
2. **CPU Instruction Set Translation:** Translating `x86`/`x86_64` to `ARM64` or `RISC-V` faces hardware semantics gaps: x86's **Total Store Order (TSO)** memory model vs. weak ARM/RISC-V ordering, 80-bit x87 floating point, AVX/AVX2/AVX-512 SIMD width mismatches, and 4 KiB page assumptions on 16 KiB/64 KiB ARM64 hosts (e.g., Apple Silicon Linux). FEX and Box64 invest heavily in mitigating these via hardware extensions (ARMv8.2 LRCPC/TSO) and host library wrapping.
3. **System Call & ABI Compatibility:** Even within Linux, `glibc` vs. `musl` vs. Android `Bionic` use incompatible dynamic linkers, struct layouts, and symbol versions; mixing host and guest shared libraries causes immediate crashes. Renv's `renv-detect` inspects `PT_INTERP` to identify the exact ABI before selecting a runtime or rootfs.
4. **Windows API Compatibility:** Win32 spans 30+ years of COM, DirectX, .NET Framework, WinRT, GDI/DirectWrite, and undocumented `ntdll` behaviors. Wine/Proton achieves high coverage for user-space Win32/Direct3D apps, but apps coupled to kernel drivers, protected media paths, or Microsoft Store packaging remain problematic.
5. **Android Framework Requirements:** An APK is not a self-contained native binary; it assumes Zygote/ART, `ActivityManager`, `Binder` kernel IPC, `SurfaceFlinger`, HALs, and often proprietary Google Play Services / Play Integrity attestation. On Linux, Waydroid shares the host kernel cleanly (requiring `binder` + `memfd`), whereas Windows (post-WSA discontinuation) and macOS unavoidably require a hardware-accelerated Android VM.
6. **Apple Ecosystem Restrictions:** Both technical (closed-source Cocoa/AppKit/UIKit/SwiftUI/Metal frameworks, Mach-O entitlements, FairPlay DRM, Rosetta 2 desktop deprecation) and legal (macOS Software License Agreement restricts running or virtualizing macOS to Apple-branded hardware). Renv strictly respects these boundaries and never redistributes Apple binaries or attempts DRM bypass.
7. **Graphics API Translation:** Modern applications target Direct3D 9/11/12, Vulkan, OpenGL, or Metal. Translation chains (e.g., D3D12 → VKD3D-Proton → Vulkan → KosmicKrisp → Metal) multiply driver bugs, shader compilation stutter, and missing extension gaps (such as geometry/tessellation shaders or sparse binding). Renv surfaces host GPU/Vulkan capabilities explicitly in diagnostics.
8. **Kernel-Dependent Applications:** Hardware device drivers (`.sys`, `.ko`, `.kext`), kernel-level anti-cheat (Riot Vanguard, FaceIT, kernel EAC/BattlEye without Linux user-mode opt-in), low-level disk/hypervisor utilities, and VPN TUN/TAP kernel hooks cannot execute in user-mode compatibility layers. Renv's `renv-detect` detects Windows Native/EFI subsystems (`SEC-001`) and blocks them up front.
9. **DRM and Application Signing:** FairPlay-encrypted `.ipa`/App Store binaries (`LC_ENCRYPTION_INFO cryptid != 0`), Denuvo anti-tamper hardware checks, Widevine L1 hardware-backed DRM, and Microsoft Store MSIX encryption fail under translation or unauthorized environments. Renv detects FairPlay flags (`SEC-002`) and honestly reports `Unsupported`.
10. **Security and Sandboxing:** Running downloaded cross-OS binaries without isolation exposes host files, credentials, and network interfaces. Compatibility layers like Wine by default expose `$HOME` and `Z:\` unless wrapped in an OS sandbox (`bubblewrap`/namespaces/seccomp on Linux, AppContainer on Windows). See [security-model.md](security-model.md).
11. **Shared Runtime Dependencies:** Dynamically linked Linux apps break across distros (`GLIBC_2.38 not found`); Windows apps expect Visual C++ redistributables or DirectX runtimes; Java/.NET apps expect specific major runtime versions. Renv isolates per-app prefixes/sysroots and probes host managed runtimes before launching.
12. **Runtime Installation and Updates:** Compatibility engines (Wine, Proton, FEX RootFS, Android images) range from tens of megabytes to 1.5+ GiB. Downloading them eagerly destroys Renv's lightweight/portable philosophy. Renv uses **lazy on-demand module installation**, version pinning, cryptographic verification, and clean uninstall/garbage collection.

---

## 6. Applications Explicitly Outside Renv's Reasonable Support Scope

Renv will **not** claim support for the following classes of software:

1. **Kernel-mode drivers, firmware, and OS extensions** (`.sys` kernel drivers, Linux `.ko` modules, macOS `.kext`/DriverKit extensions, EFI bootloaders).
2. **Kernel-mode anti-cheat games** whose anti-cheat refuses Wine/Proton or virtualized environments.
3. **FairPlay-encrypted Apple App Store / iOS `.ipa` applications** on non-Apple hardware (and commercial macOS GUI applications on Windows/Linux).
4. **Hardware-bound DRM and attestation apps** (Widevine L1, Play Integrity STRONG_INTEGRITY banking apps on non-certified containers, hardware-dongle drivers).
5. **Direct hardware-port legacy software** (16-bit real-mode DOS/Win16 apps requiring raw I/O ports without a dedicated emulator like DOSBox).
6. **Standalone shared libraries** (`.dll`, `.so`, `.dylib`) lacking an executable host entry point.
