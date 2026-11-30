//! Phase 4 RuntimeAdapter definitions for Proton, QEMU, FEX, Box64, Box86, and Android.
//!
//! Each adapter implements real operational discovery and genuine host/guest/dependency
//! evaluation while remaining explicitly unavailable for execution in R2 (zero mock success).

use renv_common::{
    ApplicationAnalysis, Architecture, DiscoveredRuntime, Ecosystem, ExecutableFormat, GuestOs,
    HostEnvironment, HostOs, RenvError, Result, RuntimeAvailabilityStatus,
};

use crate::adapters::{
    AdapterCompatibility, AdapterLaunchRequest, PreparedRuntimeCommand, RuntimeAdapter,
};
use crate::discovery;

fn unimplemented_adapter_launch(id: &str, name: &str) -> Result<PreparedRuntimeCommand> {
    Err(RenvError::UnsupportedExecution {
        reason: format!(
            "{} execution adapter is defined (interface & operational discovery implemented) but process launch is not implemented in R2",
            name
        ),
        required_module: Some(format!("renv.{}", id)),
    })
}

/// Valve Proton compatibility adapter (Linux x86_64 -> Windows games/apps).
#[derive(Debug, Default)]
pub struct ProtonAdapter;

impl RuntimeAdapter for ProtonAdapter {
    fn id(&self) -> &'static str {
        "proton"
    }
    fn name(&self) -> &'static str {
        "Proton (Valve Windows Game Compatibility)"
    }
    fn is_execution_implemented(&self) -> bool {
        false
    }
    fn supports_host_os(&self, os: &HostOs) -> bool {
        *os == HostOs::Linux
    }
    fn supported_ecosystems(&self) -> &'static [Ecosystem] {
        &[Ecosystem::Windows]
    }
    fn discover(&self, host: &HostEnvironment) -> DiscoveredRuntime {
        discovery::probe_proton(host)
    }
    fn evaluate(
        &self,
        analysis: &ApplicationAnalysis,
        host: &HostEnvironment,
        runtime: &DiscoveredRuntime,
    ) -> AdapterCompatibility {
        if host.os != HostOs::Linux || analysis.ecosystem != Ecosystem::Windows {
            return AdapterCompatibility::Incompatible {
                reason: "Proton requires a Linux host and Windows target.".to_string(),
            };
        }
        if runtime.status != RuntimeAvailabilityStatus::Verified {
            return AdapterCompatibility::RuntimeUnavailable {
                reason: runtime.operational_status.clone(),
            };
        }
        AdapterCompatibility::AdapterNotImplemented {
            reason: "Proton operational discovery is verified, but Steam Runtime/umu launch orchestration is deferred to R3.".to_string(),
        }
    }
    fn prepare_launch(
        &self,
        _analysis: &ApplicationAnalysis,
        _host: &HostEnvironment,
        _runtime: &DiscoveredRuntime,
        _request: &AdapterLaunchRequest,
    ) -> Result<PreparedRuntimeCommand> {
        unimplemented_adapter_launch(self.id(), self.name())
    }
}

/// QEMU user-mode & hardware-accelerated system VM adapter.
#[derive(Debug, Default)]
pub struct QemuAdapter;

impl RuntimeAdapter for QemuAdapter {
    fn id(&self) -> &'static str {
        "qemu"
    }
    fn name(&self) -> &'static str {
        "QEMU (User-Mode & System Emulation)"
    }
    fn is_execution_implemented(&self) -> bool {
        false
    }
    fn supports_host_os(&self, os: &HostOs) -> bool {
        matches!(os, HostOs::Linux | HostOs::Windows | HostOs::MacOs | HostOs::FreeBsd)
    }
    fn supported_ecosystems(&self) -> &'static [Ecosystem] {
        &[Ecosystem::Linux, Ecosystem::Windows, Ecosystem::Android]
    }
    fn discover(&self, host: &HostEnvironment) -> DiscoveredRuntime {
        discovery::probe_qemu(host)
    }
    fn evaluate(
        &self,
        analysis: &ApplicationAnalysis,
        host: &HostEnvironment,
        runtime: &DiscoveredRuntime,
    ) -> AdapterCompatibility {
        if analysis.format.is_library_only() || analysis.kernel_or_driver_binary {
            return AdapterCompatibility::Incompatible {
                reason: "Target is not a standalone user-mode application.".to_string(),
            };
        }
        if runtime.status != RuntimeAvailabilityStatus::Verified {
            return AdapterCompatibility::RuntimeUnavailable {
                reason: runtime.operational_status.clone(),
            };
        }
        let target_ok = analysis
            .architectures
            .iter()
            .any(|a| runtime.supported_architectures.contains(a));
        if !target_ok && host.os == HostOs::Linux {
            return AdapterCompatibility::Incompatible {
                reason: "Installed QEMU binaries do not include the target CPU architecture."
                    .to_string(),
            };
        }
        AdapterCompatibility::AdapterNotImplemented {
            reason: "QEMU launch orchestration (sysroot/KVM/WHPX/HVF configuration) is planned for R3.".to_string(),
        }
    }
    fn prepare_launch(
        &self,
        _analysis: &ApplicationAnalysis,
        _host: &HostEnvironment,
        _runtime: &DiscoveredRuntime,
        _request: &AdapterLaunchRequest,
    ) -> Result<PreparedRuntimeCommand> {
        unimplemented_adapter_launch(self.id(), self.name())
    }
}

/// FEX-Emu adapter (Linux ARM64 -> x86/x86_64).
#[derive(Debug, Default)]
pub struct FexAdapter;

impl RuntimeAdapter for FexAdapter {
    fn id(&self) -> &'static str {
        "fex"
    }
    fn name(&self) -> &'static str {
        "FEX-Emu (ARM64 Linux x86/x86_64 Translator)"
    }
    fn is_execution_implemented(&self) -> bool {
        false
    }
    fn supports_host_os(&self, os: &HostOs) -> bool {
        *os == HostOs::Linux
    }
    fn supported_ecosystems(&self) -> &'static [Ecosystem] {
        &[Ecosystem::Linux]
    }
    fn discover(&self, host: &HostEnvironment) -> DiscoveredRuntime {
        discovery::probe_fex(host)
    }
    fn evaluate(
        &self,
        analysis: &ApplicationAnalysis,
        host: &HostEnvironment,
        runtime: &DiscoveredRuntime,
    ) -> AdapterCompatibility {
        if host.os != HostOs::Linux
            || host.arch != Architecture::Arm64
            || analysis.guest_os != GuestOs::Linux
            || !analysis
                .architectures
                .iter()
                .any(|a| matches!(a, Architecture::X86 | Architecture::X86_64))
        {
            return AdapterCompatibility::Incompatible {
                reason: "FEX-Emu targets x86/x86_64 Linux binaries on ARM64 Linux hosts."
                    .to_string(),
            };
        }
        if runtime.status != RuntimeAvailabilityStatus::Verified {
            return AdapterCompatibility::RuntimeUnavailable {
                reason: runtime.operational_status.clone(),
            };
        }
        AdapterCompatibility::AdapterNotImplemented {
            reason: "FEX-Emu launch adapter with RootFS management is planned for R3.".to_string(),
        }
    }
    fn prepare_launch(
        &self,
        _analysis: &ApplicationAnalysis,
        _host: &HostEnvironment,
        _runtime: &DiscoveredRuntime,
        _request: &AdapterLaunchRequest,
    ) -> Result<PreparedRuntimeCommand> {
        unimplemented_adapter_launch(self.id(), self.name())
    }
}

/// Box64 adapter (Linux ARM64/RISC-V 64/LoongArch64 -> x86_64).
#[derive(Debug, Default)]
pub struct Box64Adapter;

impl RuntimeAdapter for Box64Adapter {
    fn id(&self) -> &'static str {
        "box64"
    }
    fn name(&self) -> &'static str {
        "Box64 (x86_64 Linux DynaRec Translator)"
    }
    fn is_execution_implemented(&self) -> bool {
        false
    }
    fn supports_host_os(&self, os: &HostOs) -> bool {
        *os == HostOs::Linux
    }
    fn supported_ecosystems(&self) -> &'static [Ecosystem] {
        &[Ecosystem::Linux]
    }
    fn discover(&self, host: &HostEnvironment) -> DiscoveredRuntime {
        discovery::probe_box64(host)
    }
    fn evaluate(
        &self,
        analysis: &ApplicationAnalysis,
        host: &HostEnvironment,
        runtime: &DiscoveredRuntime,
    ) -> AdapterCompatibility {
        let host_ok = host.os == HostOs::Linux
            && matches!(
                host.arch,
                Architecture::Arm64 | Architecture::RiscV64 | Architecture::LoongArch64
            );
        if !host_ok
            || analysis.guest_os != GuestOs::Linux
            || !analysis.architectures.contains(&Architecture::X86_64)
        {
            return AdapterCompatibility::Incompatible {
                reason: "Box64 targets x86_64 Linux binaries on ARM64/RV64/LoongArch64 Linux."
                    .to_string(),
            };
        }
        if runtime.status != RuntimeAvailabilityStatus::Verified {
            return AdapterCompatibility::RuntimeUnavailable {
                reason: runtime.operational_status.clone(),
            };
        }
        AdapterCompatibility::AdapterNotImplemented {
            reason: "Box64 execution adapter is planned for R3.".to_string(),
        }
    }
    fn prepare_launch(
        &self,
        _analysis: &ApplicationAnalysis,
        _host: &HostEnvironment,
        _runtime: &DiscoveredRuntime,
        _request: &AdapterLaunchRequest,
    ) -> Result<PreparedRuntimeCommand> {
        unimplemented_adapter_launch(self.id(), self.name())
    }
}

/// Box86 adapter (Linux ARM32 -> 32-bit x86).
#[derive(Debug, Default)]
pub struct Box86Adapter;

impl RuntimeAdapter for Box86Adapter {
    fn id(&self) -> &'static str {
        "box86"
    }
    fn name(&self) -> &'static str {
        "Box86 (32-bit x86 Linux DynaRec Translator)"
    }
    fn is_execution_implemented(&self) -> bool {
        false
    }
    fn supports_host_os(&self, os: &HostOs) -> bool {
        *os == HostOs::Linux
    }
    fn supported_ecosystems(&self) -> &'static [Ecosystem] {
        &[Ecosystem::Linux]
    }
    fn discover(&self, host: &HostEnvironment) -> DiscoveredRuntime {
        discovery::probe_box86(host)
    }
    fn evaluate(
        &self,
        analysis: &ApplicationAnalysis,
        host: &HostEnvironment,
        runtime: &DiscoveredRuntime,
    ) -> AdapterCompatibility {
        if host.os != HostOs::Linux
            || host.arch != Architecture::Arm32
            || analysis.guest_os != GuestOs::Linux
            || !analysis.architectures.contains(&Architecture::X86)
        {
            return AdapterCompatibility::Incompatible {
                reason: "Box86 targets 32-bit x86 Linux binaries on 32-bit ARM Linux hosts."
                    .to_string(),
            };
        }
        if runtime.status != RuntimeAvailabilityStatus::Verified {
            return AdapterCompatibility::RuntimeUnavailable {
                reason: runtime.operational_status.clone(),
            };
        }
        AdapterCompatibility::AdapterNotImplemented {
            reason: "Box86 execution adapter is planned for R3.".to_string(),
        }
    }
    fn prepare_launch(
        &self,
        _analysis: &ApplicationAnalysis,
        _host: &HostEnvironment,
        _runtime: &DiscoveredRuntime,
        _request: &AdapterLaunchRequest,
    ) -> Result<PreparedRuntimeCommand> {
        unimplemented_adapter_launch(self.id(), self.name())
    }
}

/// Android compatibility runtime adapter (Waydroid on Linux; Android Emulator VM on Windows/macOS).
#[derive(Debug, Default)]
pub struct AndroidAdapter;

impl RuntimeAdapter for AndroidAdapter {
    fn id(&self) -> &'static str {
        "android"
    }
    fn name(&self) -> &'static str {
        "Android Runtime (Waydroid / Android Emulator)"
    }
    fn is_execution_implemented(&self) -> bool {
        false
    }
    fn supports_host_os(&self, os: &HostOs) -> bool {
        matches!(os, HostOs::Linux | HostOs::Windows | HostOs::MacOs)
    }
    fn supported_ecosystems(&self) -> &'static [Ecosystem] {
        &[Ecosystem::Android]
    }
    fn discover(&self, host: &HostEnvironment) -> DiscoveredRuntime {
        discovery::probe_android(host)
    }
    fn evaluate(
        &self,
        analysis: &ApplicationAnalysis,
        _host: &HostEnvironment,
        runtime: &DiscoveredRuntime,
    ) -> AdapterCompatibility {
        if !matches!(
            analysis.format,
            ExecutableFormat::Apk | ExecutableFormat::Apks | ExecutableFormat::Aab
        ) && analysis.ecosystem != Ecosystem::Android
        {
            return AdapterCompatibility::Incompatible {
                reason: "Android adapter applies only to Android packages/binaries.".to_string(),
            };
        }
        if runtime.status != RuntimeAvailabilityStatus::Verified {
            return AdapterCompatibility::RuntimeUnavailable {
                reason: runtime.operational_status.clone(),
            };
        }
        AdapterCompatibility::AdapterNotImplemented {
            reason: "Android container/AVD installation and launch orchestration is planned for R3."
                .to_string(),
        }
    }
    fn prepare_launch(
        &self,
        _analysis: &ApplicationAnalysis,
        _host: &HostEnvironment,
        _runtime: &DiscoveredRuntime,
        _request: &AdapterLaunchRequest,
    ) -> Result<PreparedRuntimeCommand> {
        unimplemented_adapter_launch(self.id(), self.name())
    }
}
