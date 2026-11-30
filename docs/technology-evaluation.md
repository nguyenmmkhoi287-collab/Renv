# Renv Technology Evaluation & Existing Engine Research

This document records evidence-based decisions for Renv's implementation language strategy and evaluates mature upstream compatibility, translation, graphics, and virtualization technologies verified against official repositories and documentation.

---

## Part 1: Implementation Language Selection

### 1.1 Comparative Evaluation

| Criterion | Rust | C++ (20/23) | C# (.NET 8/9) | Java (OpenJDK 21+) | Go | Zig |
|---|---|---|---|---|---|---|
| **Native Performance** | Native machine code (LLVM); zero GC pauses; predictable latency. | Native machine code; highest ceiling for raw SIMD/JIT tuning. | Near-native steady-state (RyuJIT) or NativeAOT; GC pauses unless carefully tuned. | High steady-state throughput (C2/Graal JIT); warmup & GC overhead. | Fast native code; GC pauses; weaker SIMD/low-level control. | Native machine code; zero GC; explicit allocator control. |
| **Memory Consumption** | Very low (often < 2–5 MiB RSS for CLI/daemon). | Very low (< 2–5 MiB RSS). | Moderate–High (30–80+ MiB with CLR; ~10–25 MiB with NativeAOT). | High (50–150+ MiB typical JVM heap + metaspace). | Low–Moderate (5–15 MiB baseline with Go runtime). | Very low (< 2–4 MiB RSS). |
| **Binary Size** | Small (~300 KiB – 2 MiB stripped with `opt-level="z"` + LTO). | Very small (~100 KiB – 1 MiB) if dynamically linked to libc/CRT. | Large self-contained (15–70 MiB NativeAOT/single-file) or requires host .NET runtime. | Requires JRE (~50–200 MiB) or GraalVM Native Image (20–80+ MiB). | Moderate (2–10 MiB static with runtime). | Very small (~100 KiB – 1 MiB). |
| **Cross-Platform Support** | Tier-1 for Windows, Linux, macOS on `x86_64` & `aarch64`; strong `riscv64`/`arm`/`ppc` targets. | Universal; requires careful CMake/toolchain & ABI management per platform. | Good Windows/Linux/macOS (`x64`/`arm64`); weaker on `riscv64`/minimal portable targets. | Universal where JVM exists; poor fit for lightweight portable host tooling. | Excellent cross-compilation; weaker CGo cross-compile story. | Excellent cross-compilation including C cross-compiler; pre-1.0 language stability. |
| **System API Integration** | Direct Win32 (`windows-sys`), Linux (`libc`/`io_uring`/syscalls), macOS (`objc2`/CoreFoundation) without runtime glue. | First-class native headers on every OS. | P/Invoke works well on Windows; ergonomic friction for Linux namespaces/seccomp/Wayland. | JNI/FFM (Project Panama) adds ceremony and runtime overhead for deep OS integration. | Good Linux syscalls; CGo overhead/complexity for Windows/macOS GUI & system APIs. | Direct C header `@cImport`; very strong OS interop. |
| **FFI Capabilities** | Zero-cost `extern "C"` both directions; seamless interop with C/C++ engines. | Native C/C++ interop. | Good C FFI via P/Invoke / `LibraryImport`; reverse hosting complex. | FFM API (Java 22+) improved over JNI, still heavier than native C ABI. | CGo incurs per-call scheduler transition overhead. | Seamless C ABI interop and built-in C compilation. |
| **Plugin Architecture** | No stable Rust-to-Rust ABI → best paired with out-of-process IPC or `extern "C"` / WebAssembly plugins. | Stable C ABI plugins (C++ ABI fragile across compilers/stdlib versions). | Strong dynamic assembly loading (`AssemblyLoadContext`). | Strong dynamic classloading / JPMS. | Go `plugin` package is Linux-only and brittle; IPC preferred. | C ABI plugins or IPC. |
| **Development Complexity** | Moderate–High upfront (borrow checker, lifetimes); dramatically fewer memory/UB bugs in production. | High (manual memory safety, UB, build/package fragmentation, sanitizer burden). | Low–Moderate for app logic; higher for low-level Linux/macOS OS internals. | Low–Moderate for app logic; high friction for low-level binary/OS work. | Low for services; awkward for systems/binary/GUI work. | Moderate; pre-1.0 breaking changes add churn risk. |
| **Long-Term Maintainability** | High: `cargo`, reproducible workspaces, exhaustive pattern matching, memory safety enforced by compiler. | Moderate: requires strict static analysis, sanitizers, and discipline across contributors. | High for enterprise apps; runtime coupling on non-Windows targets. | High for server ecosystems; poor alignment with portable desktop runtimes. | High for networked daemons; limited expressiveness for systems code. | Medium currently (language & stdlib still evolving before 1.0). |

### 1.2 Evidence-Based Recommendation

1. **Renv Core (`renv-common`, `renv-detect`, `renv-runtime`, `renv-core`, `renv-cli`): Rust (Adopted)**
   - **Security rationale:** Renv's core parser (`renv-detect`) processes **untrusted, potentially malicious binary files** (PE, ELF, Mach-O, ZIP/APK/IPA, OLE2/MSI, RPM, DEB) directly on the host before any sandbox launches. In C++, a single out-of-bounds integer overflow in a PE/ELF/ZIP parser is a host-level remote code execution vulnerability. Rust lets Renv enforce `#![forbid(unsafe_code)]` across the entire R0 workspace with zero runtime garbage-collector overhead.
   - **Footprint rationale:** Stripped release binaries with LTO stay well under 1 MiB (verified on real builds in [roadmap.md](roadmap.md)) and start in milliseconds — directly serving Principles 1.3 (Lightweight) and 1.4 (Portable First).
   - **Acknowledged trade-off:** Because Rust lacks a stable Rust-to-Rust dynamic ABI, Renv does **not** use dynamic Rust `.so`/`.dll` plugins; instead, post-R0 compatibility modules will run as **out-of-process workers** (which simultaneously solves crash isolation and GPL/LGPL license boundaries).
2. **Existing Compatibility Engines & Low-Level Shims: C / C++ (Consumed Upstream, Not Rewritten)**
   - Wine, Proton, DXVK, VKD3D-Proton, QEMU, FEX, Box64, Box86, and Mesa represent hundreds of engineer-years of battle-tested C/C++ engineering. Renv orchestrates them as external/modular backends rather than rewriting them.
3. **C# and Java: Not Adopted for Renv Core or Shell**
   - Adopting C# or Java for core management tools or GUI would introduce multi-language toolchain fragmentation and either bundle a heavy runtime or require host runtime installation, violating Principles 1.3 and 1.4. Both ecosystems are instead first-class **guest targets** (`renv.dotnet`, `renv.jvm`).

---

## Part 2: Verified Existing Technology Research

All licensing, platform support, and capability details below were verified against official project repositories and documentation as of 2026.

### 2.1 Summary Comparison Matrix

| Technology | Primary Function | Host OS | Guest ISA / Target | License | Renv Integration Role |
|---|---|---|---|---|---|
| **Wine** | Win32/NT API compatibility layer (unified WoW64 standard in Wine 11.0+) | Linux, macOS, FreeBSD | Windows x86, x86_64, ARM64 (PE) | LGPL-2.1+ | Primary backend for `renv.windows` (out-of-process) |
| **Proton** | Gaming-focused Wine + DXVK + VKD3D-Proton + FAudio distribution | Linux (SteamOS / desktop) | Windows x86, x86_64 games/apps | BSD-3-Clause (wrapper) + LGPL-2.1 / zlib components | Optional gaming profile for `renv.windows` on Linux |
| **QEMU** | User-mode syscall/ISA translator (`linux-user`) & full-system VM/emulator (`qemu-system-*`) | System: Linux, Windows, macOS. User-mode: Linux, BSD | x86, x86_64, ARM32/64, RISC-V 32/64, PPC, MIPS, LoongArch, s390x+ | GPLv2 (TCG is BSD) | Fallback `renv.arch_translate` (`linux-user`) & last-resort hardware-accelerated VM |
| **FEX-Emu** | Fast user-mode x86/x86_64 JIT translator for ARM64 Linux | Linux (ARM64 primary) | Linux x86, x86_64 (and Wine x86/x64) | MIT | Primary `renv.arch_translate` on Linux ARM64 |
| **Box64** | User-mode x86_64 DynaRec + host native library wrapper | Linux (ARM64, RISC-V RV64, LoongArch64) | Linux x86_64 (and Wine64) | MIT | Primary `renv.arch_translate` on Linux ARM64 & RISC-V 64 |
| **Box86** | User-mode 32-bit x86 DynaRec + host native library wrapper | Linux (32-bit ARM32; requires 32-bit host libs) | Linux x86 (32-bit) | MIT | `renv.arch_translate` on 32-bit ARM Linux hosts |
| **Waydroid** | LXC-based Android userspace container sharing host Linux kernel | Linux (Wayland compositor) | Android (host ISA; ARM via `libndk_translation`/`libhoudini`) | GPLv3 (LineageOS/AOSP images separate) | Primary backend for `renv.android` on Linux |
| **Mesa** | Open-source 3D graphics stack (Vulkan, OpenGL, OpenCL, Zink, KosmicKrisp, D3D12 Gallium) | Linux, BSD, ChromeOS, Windows (D3D12), macOS (KosmicKrisp) | Graphics API driver/translation layer | MIT | Host/guest graphics substrate (Vulkan, OpenGL-over-Vulkan, Vulkan-to-Metal) |
| **DXVK** | Direct3D 8/9/10/11 → Vulkan translation layer | Linux (with Wine/Proton), Windows | Direct3D 8/9/10/11 apps | zlib | Graphics backend paired with `renv.windows` |
| **Wasmtime** | Fast, capability-sandboxed WebAssembly & WASI Preview 2 / Component Model runtime | Windows, Linux, macOS (`x86_64`, `aarch64`, `riscv64`, `s390x` JIT; Pulley interpreter elsewhere) | WebAssembly (Wasm32/64, WASI, Component Model) | Apache-2.0 (with LLVM Exception) | Prime R1 backend for `renv.wasm` (embeddable Rust or CLI) |
| **KVM** | Mainline Linux kernel hardware virtualization module | Linux | Same-ISA VMs on x86/64, ARM64, RISC-V (H-ext), PPC64, s390x, LoongArch | GPLv2 (Linux kernel) | Hardware VM accelerator on Linux (paired with WHPX on Windows, HVF on macOS) |

---

### 2.2 Detailed Technology Dossiers

#### 1. Wine (`winehq.org`)
- **What it actually does:** Reimplements Windows user-space DLLs (`kernel32`, `ntdll`, `user32`, `gdi32`, etc.) and translates Windows NT syscalls and Win32 calls into POSIX/Linux/macOS calls without emulating a CPU or Windows kernel. Starting with Wine 11.0, unified **WoW64** is standard: 32-bit Windows PE binaries execute inside a 64-bit host process via PE/Unix thunking without requiring 32-bit Linux `i386` multiarch libraries. Linux kernel 6.14+ integrates **NTSync** natively for low-overhead Win32 synchronization primitives.
- **Host / Guest:** Linux (`x86_64`, `aarch64`), macOS (`x86_64`, `aarch64`), FreeBSD; runs Windows `x86`, `x86_64`, and `ARM64` PE binaries (with external/integrated translator on ARM64).
- **Dependencies:** `wineserver`, X11 or Wayland display server (Wayland driver maturing), PulseAudio/PipeWire/CoreAudio, Vulkan/OpenGL drivers, optional `ntsync` kernel module.
- **Memory & Performance:** Typical idle `wineserver` + prefix overhead is ~20–60 MiB RAM; CPU-bound non-syscall workloads run near-native on matching ISA; syscall-heavy or unaccelerated GDI workloads incur measurable overhead.
- **Licensing:** LGPL v2.1+. Invoking Wine out-of-process satisfies LGPL cleanly without imposing copyleft on Renv Core.
- **Limitations:** Cannot run Windows kernel-mode drivers, kernel-level anti-cheat (e.g., Riot Vanguard, Easy Anti-Cheat kernel mode without developer opt-in), or applications relying on undocumented kernel internals or unsupported UWP/Store DRM.

#### 2. Proton (`ValveSoftware/Proton`)
- **What it actually does:** Valve's gaming-tuned distribution combining patched Wine, **DXVK** (D3D8–11 → Vulkan), **VKD3D-Proton** (D3D12 → Vulkan), **FAudio** (XAudio2), media/controller shims, and Steam Runtime containerization.
- **Host / Guest:** Linux (`x86_64`, growing ARM64 exploration with FEX); Windows `x86`/`x86_64` games.
- **Dependencies:** Vulkan 1.3+ capable GPU driver (Mesa RADV/ANV/NVK or NVIDIA proprietary), `glibc`/runtime container (`pressure-vessel` / Steam Runtime).
- **Memory & Performance:** Higher disk footprint (~1–1.5 GiB per Proton runtime version) and shader-cache RAM/disk usage; often matches or approaches native Windows GPU frame rates on Vulkan-capable GPUs after shader compilation.
- **Licensing:** Wrapper/scripts under BSD 3-Clause; bundled components include LGPL v2.1 (Wine, VKD3D-Proton) and zlib (DXVK).
- **Integration & Limitations:** Renv can support standalone Proton builds (e.g., via `umu-launcher`-style non-Steam runtime orchestration) as an optional gaming profile under `renv.windows`, isolated out-of-process. Requires Vulkan drivers and does not solve kernel anti-cheat.

#### 3. QEMU (`qemu.org`)
- **What it actually does:** Two distinct modes:
  - **User-mode (`qemu-<arch>`):** Translates guest CPU instructions via Tiny Code Generator (TCG) and translates guest Linux/BSD syscalls to host kernel syscalls for a single process. **Supported primarily on Linux (`linux-user`) and BSD (`bsd-user`) — not native Windows.**
  - **System-mode (`qemu-system-<arch>`):** Virtualizes or emulates an entire machine (CPU, chipset, RAM, virtual disks, VirtIO devices). Uses hardware accelerators (**KVM** on Linux, **WHPX** on Windows, **Hypervisor.framework** on macOS) when guest ISA == host ISA, falling back to software TCG for cross-ISA full-system emulation.
- **Host / Guest:** System mode runs on Linux, Windows, macOS, BSD; emulates x86/64, ARM32/64, RISC-V 32/64, PowerPC 32/64, MIPS, LoongArch, s390x, SPARC, and more.
- **Dependencies:** Host hypervisor API (optional for speed), GLib, Pixman, target sysroot libraries (for dynamically linked `linux-user` binaries), full guest OS image (for system mode).
- **Memory & Performance:** `linux-user` adds ~10–40 MiB overhead and typically runs ~3–10× slower than native (TCG prioritizes broad correctness over x86-specific gaming speed). System mode with KVM/WHPX/HVF runs CPU near-native (~90–98%) but incurs full guest kernel RAM overhead (256 MiB – 2+ GiB) and VM boot latency. System mode with software TCG is 10–30× slower and violates Principle 1.2 unless no alternative exists.
- **Licensing:** GPLv2 overall (TCG is BSD). **Must** be invoked strictly out-of-process by Renv.
- **Limitations:** Not a substitute for lightweight user-mode API layers; system-mode GUI performance requires VirtIO-GPU / Venus / VirGL setup.

#### 4. FEX-Emu (`FEX-Emu/FEX`)
- **What it actually does:** High-performance user-mode `x86` and `x86_64` dynamic binary translator targeting **Linux ARM64 (`aarch64`)** hosts, including first-class support for running x86/x64 Linux games and Wine/Proton.
- **Host / Guest:** Linux ARM64 host (plus testing x86_64 JIT host); Linux `x86` and `x86_64` guest binaries.
- **Dependencies:** Linux ARM64 kernel (4K page size strongly preferred; 16K/64K page hosts face compatibility caveats), FEX RootFS image (x86/x86_64 shared libraries), optional host library thunking (Vulkan/OpenGL/ALSA thunks).
- **Memory & Performance:** Higher JIT translation cache memory than native (~50–200 MiB for large apps), but significantly faster than QEMU TCG for x86/x64 workloads (especially with ARMv8.2+ TSO/LRCPC hardware memory-ordering extensions).
- **Licensing:** MIT License.
- **Limitations:** Linux-only; requires managing a RootFS squashfs/erofs image (~500 MiB – 2 GiB on disk); not supported on Windows or macOS hosts.

#### 5. Box64 & Box86 (`ptitSeb/box64`, `ptitSeb/box86`)
- **What they actually do:** User-mode x86_64 (`Box64`) and 32-bit x86 (`Box86`) Linux emulators with architecture-specific Dynamic Recompilers (**DynaRec**) and **host native library wrapping** (e.g., guest calls to `libc`, `libGL`, `libvulkan`, `SDL2` directly invoke the host's native ARM64/RISC-V libraries rather than emulating graphics/system libs!).
- **Host / Guest:**
  - `Box64`: Linux on **ARM64**, **RISC-V (RV64)**, and **LoongArch64** running `x86_64` Linux binaries (and Wine64).
  - `Box86`: Linux on **32-bit ARM32** running `x86` (32-bit) Linux binaries (requires a 32-bit ARM userspace/libs).
- **Memory & Performance:** Very lightweight footprint (~5–30 MiB binary + JIT cache) and minimal disk footprint (no giant x86 rootfs needed when host libraries are wrapped!). DynaRec yields 5–10× speedups over pure interpretation, and native library wrapping keeps GPU/audio overhead very low.
- **Licensing:** MIT License.
- **Limitations:** Linux-only; uncommon or non-wrapped libraries must be supplied as x86/x64 shared objects; 16K/64K host page sizes require special Box64 build flags (`BOX64_PAGE16K`).

#### 6. Waydroid (`waydro.id`)
- **What it actually does:** Runs a complete Android userspace (LineageOS/AOSP) inside an **LXC container** sharing the host Linux kernel — avoiding full hardware virtualization overhead. Maps Android windows seamlessly onto a host **Wayland** compositor.
- **Host / Guest:** Linux with Wayland compositor (not X11-native without a nested Wayland compositor like `cage`/`weston`). Runs Android matching host ISA (`x86_64` or `arm64`); running ARM-only APKs on `x86_64` requires installing a binary translator inside the container (`libndk_translation` or proprietary `libhoudini`).
- **Dependencies:** LXC, Wayland, Python host controller, Linux kernel with **`binder`** (`binder_linux` / `rust_binder` providing `binder`, `hwbinder`, `vndbinder`) and **`memfd`** (modern mainline kernels replaced legacy `ashmem` with `memfd`), plus ~1–2 GiB Android system/vendor squashfs images.
- **Memory & Performance:** Near-native CPU/GPU performance on Linux (via Mesa GBM/DMA-BUF sharing), but boots a full Android Framework (`system_server`, SurfaceFlinger, ART), consuming ~400 MiB – 1.2 GiB RAM while running.
- **Licensing:** GPLv3 (controller/scripts); Android images carry AOSP/LineageOS Apache-2.0/GPLv2 licenses (Google Mobile Services / GAPPS are proprietary and optional).
- **Limitations:** Linux-only (requires Linux kernel Binder + LXC); cannot run on Windows or macOS without a Linux VM; apps enforcing hardware-backed Google Play Integrity / SafetyNet often fail.

#### 7. Mesa 3D (`mesa3d.org`)
- **What it actually does:** Open-source implementation of OpenGL, OpenGL ES, Vulkan, and OpenCL (Rusticl), providing hardware GPU drivers (AMD RADV/RadeonSI, Intel ANV/Iris, NVIDIA NVK, Qualcomm Freedreno/Turnip, Apple Asahi) AND critical cross-API translation drivers:
  - **Zink:** Translates desktop OpenGL (up to 4.6) to Vulkan.
  - **KosmicKrisp:** Conformant **Vulkan 1.4 → Apple Metal** driver built directly inside Mesa for Apple Silicon (superseding MoltenVK for contemporary macOS/Metal workflows).
  - **D3D12 Gallium3D:** Translates OpenGL/OpenCL to Direct3D 12 (powers GPU acceleration inside Windows WSL2/WSLg!).
- **Licensing:** MIT License (core & Gallium3D).
- **Integration Role:** Renv does not replace host GPU drivers; it relies on Mesa's Vulkan, Zink, KosmicKrisp, and D3D12 layers as the portable graphics substrate beneath Wine/DXVK, Waydroid, and WSL2.

#### 8. DXVK (`doitsujin/dxvk`) & Companion VKD3D-Proton
- **What it actually does:** Implements Direct3D 8, 9, 10, and 11 (and DXGI) as Vulkan translation libraries (DLLs loaded into Wine/Proton prefixes). Paired with **VKD3D-Proton** (LGPL-2.1) for Direct3D 12 → Vulkan.
- **Host / Guest:** Linux (inside Wine/Proton) and optionally Windows; requires Vulkan 1.3+ GPU drivers.
- **Memory & Performance:** Low CPU overhead after pipeline state caching; initial shader compilation causes brief stutter unless graphics pipeline libraries (`VK_EXT_graphics_pipeline_library`) or precompiled caches are active.
- **Licensing:** DXVK is **zlib License** (permissive); VKD3D-Proton is **LGPL v2.1**.

#### 9. Wasmtime (`bytecodealliance/wasmtime`)
- **What it actually does:** Production-grade standalone & embeddable Rust WebAssembly runtime supporting **WASI Preview 2** and the **Component Model**, backed by the **Cranelift** optimizing compiler.
- **Host / Guest:** Windows, Linux, macOS. Native Cranelift JIT/AOT on 64-bit **`x86_64`**, **`aarch64`**, **`riscv64`**, and **`s390x`**. 32-bit and other hosts are supported via **Pulley**, Wasmtime's portable bytecode interpreter.
- **Memory & Performance:** Fast startup (sub-millisecond for precompiled/small modules), near-native compute speed (~1.1–1.5× native). Note on virtual vs. physical memory: on 64-bit hosts, Wasmtime's default static linear memory strategy reserves ~6–8 GiB of *uncommitted virtual address space* (including guard pages) to eliminate software bounds checks — **actual physical RAM committed is only what the Wasm module touches** (and `Config` can switch to dynamic memories for tight virtual-address environments).
- **Licensing:** Apache-2.0 (with LLVM Exception) — fully compatible with embedding directly in Renv or invoking as a module in R1!
- **Limitations:** WASI does not provide a native desktop GUI standard yet; browser-centric Wasm modules expecting JavaScript DOM/WebGL imports require a WebView host.

#### 10. KVM (`linux-kvm.org`) & Cross-Platform Hypervisor Equivalents
- **What it actually does:** Turns the mainline Linux kernel into a Type-1/hybrid hypervisor (`kvm.ko`) exposing hardware CPU virtualization extensions (`Intel VT-x`, `AMD-V`, `ARM64 EL2`, `RISC-V H-extension`, `PowerPC`, `s390x`, `LoongArch`).
- **Non-Linux Equivalents (Important Clarification):** KVM is strictly Linux-only. On Windows, hardware virtualization uses **WHPX (Windows Hypervisor Platform / Hyper-V)**; on macOS, it uses Apple's **Hypervisor.framework** and higher-level **Virtualization.framework**.
- **Licensing:** KVM is **GPLv2** (interacted with purely via Linux kernel `ioctl` ABI or through out-of-process VMMs like QEMU / Cloud Hypervisor / crosvm).
- **Integration Role:** Renv treats hardware-accelerated microVMs (WSL2 on Windows, Virtualization.framework on macOS, KVM on Linux) as a **targeted fallback** exclusively when OS kernels cannot be bridged in user space (e.g., running Linux ELF on Windows/macOS, or Android on Windows/macOS — especially since Microsoft **discontinued Windows Subsystem for Android (WSA) on March 5, 2025**).

#### 11. Companion Research: Darling & Apple Rosetta 2
- **Darling (`darlinghq.org`, GPLv3):** Clean-room macOS/Darwin compatibility layer for Linux (`x86_64`). Runs many CLI Darwin binaries via `mldr` Mach-O loader and `darlingserver` Mach/BSD syscall translation, but GUI frameworks (AppKit, SwiftUI, Metal) remain incomplete and complex commercial macOS apps fail. Cannot run FairPlay-encrypted App Store binaries or mainstream iOS `.ipa` apps.
- **Apple Rosetta 2:** Translates `x86_64` binaries on Apple Silicon macOS. Importantly, Apple has initiated a **deprecation timeline for general-purpose Rosetta 2 for macOS Intel desktop apps** (deprecation alerts in macOS 26.4, final full release in macOS 27, removed in macOS 28+ aside from narrow legacy gaming provisions), whereas **Rosetta for Linux VMs inside `Virtualization.framework`** has been natively integrated into macOS for `linux/amd64` container/VM workloads.
