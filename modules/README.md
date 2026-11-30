# Renv Compatibility Modules (`modules/`)

This directory holds runtime module specifications, manifests, and future out-of-process / dynamically loadable compatibility module implementations.

## Module Architecture Principle

In Renv, **core detection and orchestration (`renv-core`, `renv-detect`, `renv-runtime`) remain lightweight and MIT/Apache-2.0 licensed**, while external compatibility backends are isolated behind explicit module boundaries:

| Module ID | Name | Primary Backends | R0 Status | Execution Boundary |
|---|---|---|---|---|
| `renv.native` | Native Execution | Host OS kernel loader | **Implemented** | Direct host process (`std::process`) |
| `renv.wasm` | WebAssembly Runtime | Wasmtime (Cranelift / Pulley) | Feasible / Planned (R1) | Embeddable Rust or isolated process |
| `renv.jvm` | Java Runtime | Host OpenJDK / Temurin JVM | Feasible / Planned (R1) | Out-of-process JVM |
| `renv.dotnet` | .NET Runtime | Host CoreCLR (`dotnet`) | Feasible / Planned (R1) | Out-of-process `.NET` host |
| `renv.web` | Web & Script Runtime | Host WebView2/WebKitGTK/WKWebView, Deno/Node | Feasible / Planned (R1–R2) | Out-of-process WebView / JS runtime |
| `renv.windows` | Windows Compatibility | Wine (WoW64), Proton, DXVK, VKD3D-Proton | Feasible / Planned (R2) | Out-of-process isolated prefix (LGPL/zlib boundary) |
| `renv.linux` | Linux Compatibility | WSL2/WSLg, Virtualization.framework, bubblewrap | Feasible / Planned (R2) | Out-of-process OS subsystem / container |
| `renv.arch_translate` | CPU Architecture Translation | FEX-Emu, Box64, Box86, QEMU-user, Rosetta 2 | Feasible / Planned (R3) | Out-of-process translator (GPLv2/MIT boundary) |
| `renv.android` | Android Compatibility | Waydroid (Linux), WHPX/HVF Android VM | Feasible / Planned (R3) | Out-of-process LXC container / VM (GPLv3/GPLv2 boundary) |
| `renv.apple` | Apple Application Compatibility | Darling (experimental Linux x86_64 CLI only) | Experimental / Mostly Unsupported | Out-of-process clean-room layer; never bundles Apple IP |

## Future Dynamic Module Manifest Schema (R1+)

Post-R0, externally installable runtime modules placed under `modules/<module-id>/module.toml` will conform to a signed manifest declaring:
- `id`, `version`, `api_version`
- `supported_hosts` (`os`, `arch`)
- `supported_formats`, `supported_guest_os`, `supported_guest_archs`
- `entrypoint` (out-of-process JSON-RPC / stdio worker binary)
- `sha256` & cryptographic publisher signature
- `sandbox_profile` (minimum required filesystem/network/GPU capabilities)

See [docs/architecture.md](../docs/architecture.md) and [docs/security-model.md](../docs/security-model.md) for details.
