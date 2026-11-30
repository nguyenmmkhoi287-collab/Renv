use std::collections::BTreeMap;
use std::fmt;

use crate::json::{JsonObjectWriter, ToJson, write_json_str};

/// Operating system running Renv.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HostOs {
    Windows,
    Linux,
    MacOs,
    FreeBsd,
    Other(String),
}

impl HostOs {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Windows => "windows",
            Self::Linux => "linux",
            Self::MacOs => "macos",
            Self::FreeBsd => "freebsd",
            Self::Other(s) => s.as_str(),
        }
    }
}

impl fmt::Display for HostOs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Windows => write!(f, "Windows"),
            Self::Linux => write!(f, "Linux"),
            Self::MacOs => write!(f, "macOS"),
            Self::FreeBsd => write!(f, "FreeBSD"),
            Self::Other(s) => write!(f, "{}", s),
        }
    }
}

impl ToJson for HostOs {
    fn write_json(&self, out: &mut String) {
        write_json_str(out, self.as_str());
    }
}

/// Target operating system expected by an application binary or package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GuestOs {
    Windows,
    Linux,
    Android,
    MacOs,
    Ios,
    FreeBsd,
    CrossPlatform,
    Unknown,
}

impl GuestOs {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Linux => "linux",
            Self::Android => "android",
            Self::MacOs => "macos",
            Self::Ios => "ios",
            Self::FreeBsd => "freebsd",
            Self::CrossPlatform => "cross-platform",
            Self::Unknown => "unknown",
        }
    }

    pub fn matches_host(&self, host: &HostOs) -> bool {
        matches!(
            (self, host),
            (Self::Windows, HostOs::Windows)
                | (Self::Linux, HostOs::Linux)
                | (Self::MacOs, HostOs::MacOs)
                | (Self::FreeBsd, HostOs::FreeBsd)
        )
    }
}

impl fmt::Display for GuestOs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Windows => write!(f, "Windows"),
            Self::Linux => write!(f, "Linux"),
            Self::Android => write!(f, "Android"),
            Self::MacOs => write!(f, "macOS"),
            Self::Ios => write!(f, "iOS"),
            Self::FreeBsd => write!(f, "FreeBSD"),
            Self::CrossPlatform => write!(f, "Cross-platform"),
            Self::Unknown => write!(f, "Unknown"),
        }
    }
}

impl ToJson for GuestOs {
    fn write_json(&self, out: &mut String) {
        write_json_str(out, self.as_str());
    }
}

/// CPU or virtual machine instruction set architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Architecture {
    X86,
    X86_64,
    Arm32,
    Arm64,
    RiscV32,
    RiscV64,
    PowerPc32,
    PowerPc64,
    LoongArch64,
    Mips,
    S390x,
    Wasm32,
    Wasm64,
    JvmBytecode,
    CilBytecode,
    DalvikBytecode,
    WebScript,
    ArchIndependent,
    Unknown,
}

impl Architecture {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X86_64 => "x86_64",
            Self::Arm32 => "arm32",
            Self::Arm64 => "arm64",
            Self::RiscV32 => "riscv32",
            Self::RiscV64 => "riscv64",
            Self::PowerPc32 => "powerpc32",
            Self::PowerPc64 => "powerpc64",
            Self::LoongArch64 => "loongarch64",
            Self::Mips => "mips",
            Self::S390x => "s390x",
            Self::Wasm32 => "wasm32",
            Self::Wasm64 => "wasm64",
            Self::JvmBytecode => "jvm-bytecode",
            Self::CilBytecode => "cil-bytecode",
            Self::DalvikBytecode => "dalvik-bytecode",
            Self::WebScript => "web-script",
            Self::ArchIndependent => "noarch",
            Self::Unknown => "unknown",
        }
    }

    pub fn is_native_cpu_isa(&self) -> bool {
        matches!(
            self,
            Self::X86
                | Self::X86_64
                | Self::Arm32
                | Self::Arm64
                | Self::RiscV32
                | Self::RiscV64
                | Self::PowerPc32
                | Self::PowerPc64
                | Self::LoongArch64
                | Self::Mips
                | Self::S390x
        )
    }

    /// Returns whether a host CPU can directly execute binaries of `self` architecture
    /// without a software CPU translator (exact match or hardware-supported 32-bit compatibility
    /// on Windows x86_64 WoW64).
    pub fn natively_runs_on(&self, host_arch: Architecture, host_os: &HostOs) -> bool {
        if *self == host_arch {
            return true;
        }
        matches!(
            (self, host_arch, host_os),
            (Self::X86, Self::X86_64, HostOs::Windows)
        )
    }
}

impl fmt::Display for Architecture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl ToJson for Architecture {
    fn write_json(&self, out: &mut String) {
        write_json_str(out, self.as_str());
    }
}

/// Byte order of a binary format or host CPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endianness {
    Little,
    Big,
    NotApplicable,
    Unknown,
}

impl Endianness {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Little => "little",
            Self::Big => "big",
            Self::NotApplicable => "n/a",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for Endianness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl ToJson for Endianness {
    fn write_json(&self, out: &mut String) {
        write_json_str(out, self.as_str());
    }
}

/// Application Binary Interface / runtime linkage convention.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Abi {
    Win32,
    Win64,
    WindowsNativeKernel,
    DotNetClr,
    GnuLinux,
    MuslLinux,
    LinuxStatic,
    AndroidBionic,
    AndroidDalvikArt,
    DarwinMachO,
    Jvm,
    Wasi,
    WasmCore,
    WebBrowser,
    PosixScript,
    Unknown,
}

impl Abi {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Win32 => "win32",
            Self::Win64 => "win64",
            Self::WindowsNativeKernel => "windows-native-kernel",
            Self::DotNetClr => "dotnet-clr",
            Self::GnuLinux => "gnu-linux",
            Self::MuslLinux => "musl-linux",
            Self::LinuxStatic => "linux-static",
            Self::AndroidBionic => "android-bionic",
            Self::AndroidDalvikArt => "android-dalvik-art",
            Self::DarwinMachO => "darwin-macho",
            Self::Jvm => "jvm",
            Self::Wasi => "wasi",
            Self::WasmCore => "wasm-core",
            Self::WebBrowser => "web-browser",
            Self::PosixScript => "posix-script",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for Abi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl ToJson for Abi {
    fn write_json(&self, out: &mut String) {
        write_json_str(out, self.as_str());
    }
}

/// Software ecosystem classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ecosystem {
    Windows,
    Linux,
    Android,
    Apple,
    Java,
    DotNet,
    Web,
    Unknown,
}

impl Ecosystem {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Linux => "linux",
            Self::Android => "android",
            Self::Apple => "apple",
            Self::Java => "java",
            Self::DotNet => "dotnet",
            Self::Web => "web",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for Ecosystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Windows => write!(f, "Windows"),
            Self::Linux => write!(f, "Linux"),
            Self::Android => write!(f, "Android"),
            Self::Apple => write!(f, "Apple"),
            Self::Java => write!(f, "Java"),
            Self::DotNet => write!(f, ".NET"),
            Self::Web => write!(f, "Web"),
            Self::Unknown => write!(f, "Unknown"),
        }
    }
}

impl ToJson for Ecosystem {
    fn write_json(&self, out: &mut String) {
        write_json_str(out, self.as_str());
    }
}

/// Identified executable or package format based on real binary/content inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutableFormat {
    PeExe,
    PeDll,
    DotNetAssembly,
    MsiInstaller,
    ElfExecutable,
    ElfSharedLibrary,
    ElfRelocatable,
    AppImage,
    DebPackage,
    RpmPackage,
    Apk,
    Apks,
    Aab,
    MachOExecutable,
    MachODylib,
    MachOUniversal,
    Ipa,
    JavaClass,
    JavaJar,
    WebAssemblyModule,
    WebAssemblyComponent,
    HtmlDocument,
    JavaScript,
    ShellScript,
    ZipArchive,
    Ole2Compound,
    Unknown,
}

impl ExecutableFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PeExe => "pe-exe",
            Self::PeDll => "pe-dll",
            Self::DotNetAssembly => "dotnet-assembly",
            Self::MsiInstaller => "msi-installer",
            Self::ElfExecutable => "elf-executable",
            Self::ElfSharedLibrary => "elf-shared-library",
            Self::ElfRelocatable => "elf-relocatable",
            Self::AppImage => "appimage",
            Self::DebPackage => "deb-package",
            Self::RpmPackage => "rpm-package",
            Self::Apk => "apk",
            Self::Apks => "apks",
            Self::Aab => "aab",
            Self::MachOExecutable => "macho-executable",
            Self::MachODylib => "macho-dylib",
            Self::MachOUniversal => "macho-universal",
            Self::Ipa => "ipa",
            Self::JavaClass => "java-class",
            Self::JavaJar => "java-jar",
            Self::WebAssemblyModule => "wasm-module",
            Self::WebAssemblyComponent => "wasm-component",
            Self::HtmlDocument => "html",
            Self::JavaScript => "javascript",
            Self::ShellScript => "shell-script",
            Self::ZipArchive => "zip-archive",
            Self::Ole2Compound => "ole2-compound",
            Self::Unknown => "unknown",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::PeExe => "Windows PE Executable (EXE)",
            Self::PeDll => "Windows PE Dynamic-Link Library (DLL)",
            Self::DotNetAssembly => ".NET CLR Assembly (PE/CLI)",
            Self::MsiInstaller => "Windows Installer Package (MSI)",
            Self::ElfExecutable => "ELF Executable",
            Self::ElfSharedLibrary => "ELF Shared Library",
            Self::ElfRelocatable => "ELF Relocatable Object",
            Self::AppImage => "Linux AppImage",
            Self::DebPackage => "Debian Package (DEB)",
            Self::RpmPackage => "RPM Package (RPM)",
            Self::Apk => "Android Package (APK)",
            Self::Apks => "Android Split APK Set (APKS)",
            Self::Aab => "Android App Bundle (AAB)",
            Self::MachOExecutable => "Apple Mach-O Executable",
            Self::MachODylib => "Apple Mach-O Dynamic Library",
            Self::MachOUniversal => "Apple Universal (Fat) Mach-O Binary",
            Self::Ipa => "Apple iOS Application Archive (IPA)",
            Self::JavaClass => "Java Class Bytecode (CLASS)",
            Self::JavaJar => "Java Archive (JAR)",
            Self::WebAssemblyModule => "WebAssembly Core Module (WASM)",
            Self::WebAssemblyComponent => "WebAssembly Component (WASM)",
            Self::HtmlDocument => "HTML Document",
            Self::JavaScript => "JavaScript Source",
            Self::ShellScript => "Executable Script (Shebang)",
            Self::ZipArchive => "Generic ZIP Archive",
            Self::Ole2Compound => "Generic OLE2 Compound Document",
            Self::Unknown => "Unknown Binary / Data",
        }
    }

    pub fn is_library_only(&self) -> bool {
        matches!(
            self,
            Self::PeDll | Self::ElfSharedLibrary | Self::ElfRelocatable | Self::MachODylib
        )
    }
}

impl fmt::Display for ExecutableFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.display_name())
    }
}

impl ToJson for ExecutableFormat {
    fn write_json(&self, out: &mut String) {
        write_json_str(out, self.as_str());
    }
}

/// Confidence level of the content-based detector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectionConfidence {
    Definitive,
    High,
    Medium,
    Heuristic,
    None,
}

impl DetectionConfidence {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Definitive => "definitive",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Heuristic => "heuristic",
            Self::None => "none",
        }
    }
}

impl fmt::Display for DetectionConfidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl ToJson for DetectionConfidence {
    fn write_json(&self, out: &mut String) {
        write_json_str(out, self.as_str());
    }
}

/// Honest compatibility classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompatibilityStatus {
    Implemented,
    Experimental,
    FeasiblePlanned,
    Unsupported,
}

impl CompatibilityStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Implemented => "implemented",
            Self::Experimental => "experimental",
            Self::FeasiblePlanned => "feasible-planned",
            Self::Unsupported => "unsupported",
        }
    }

    pub fn display_label(&self) -> &'static str {
        match self {
            Self::Implemented => "Implemented",
            Self::Experimental => "Experimental",
            Self::FeasiblePlanned => "Theoretically Feasible / Planned",
            Self::Unsupported => "Unsupported",
        }
    }
}

impl fmt::Display for CompatibilityStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.display_label())
    }
}

impl ToJson for CompatibilityStatus {
    fn write_json(&self, out: &mut String) {
        write_json_str(out, self.as_str());
    }
}

/// Verification state of an external compatibility runtime on the current host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RuntimeAvailabilityStatus {
    /// Executable verified, operational probe succeeded, and core prerequisites met.
    Verified,
    /// Executable found on disk, but operational check failed, returned stub error, or lacks prerequisites.
    Discovered,
    /// Executable not found on this host.
    Unavailable,
}

impl RuntimeAvailabilityStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Discovered => "discovered",
            Self::Unavailable => "unavailable",
        }
    }
}

impl fmt::Display for RuntimeAvailabilityStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Verified => write!(f, "Verified"),
            Self::Discovered => write!(f, "Discovered (Unverified / Incomplete)"),
            Self::Unavailable => write!(f, "Unavailable"),
        }
    }
}

impl ToJson for RuntimeAvailabilityStatus {
    fn write_json(&self, out: &mut String) {
        write_json_str(out, self.as_str());
    }
}

/// Result of discovering and operationally verifying a runtime on the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredRuntime {
    pub id: String,
    pub name: String,
    pub status: RuntimeAvailabilityStatus,
    pub executable_path: Option<String>,
    pub version: Option<String>,
    pub supported_architectures: Vec<Architecture>,
    pub required_dependencies: Vec<String>,
    pub missing_dependencies: Vec<String>,
    pub operational_status: String,
    pub verification_error: Option<String>,
    pub probe_duration_us: u64,
}

impl ToJson for DiscoveredRuntime {
    fn write_json(&self, out: &mut String) {
        let mut obj = JsonObjectWriter::new(out);
        obj.field("id", &self.id);
        obj.field("name", &self.name);
        obj.field("status", &self.status);
        obj.field("executable_path", &self.executable_path);
        obj.field("version", &self.version);
        obj.field("supported_architectures", &self.supported_architectures);
        obj.field("required_dependencies", &self.required_dependencies);
        obj.field("missing_dependencies", &self.missing_dependencies);
        obj.field("operational_status", &self.operational_status);
        obj.field("verification_error", &self.verification_error);
        obj.field("probe_duration_us", &self.probe_duration_us);
        obj.finish();
    }
}

/// Strategy category ordered strictly by Renv's Native-First hierarchy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExecutionStrategyKind {
    NativeDirect = 0,
    ManagedRuntime = 1,
    ApiCompatibilityLayer = 2,
    ArchTranslation = 3,
    ApiAndArchTranslation = 4,
    ContainerizedOs = 5,
    HardwareVirtualizedVm = 6,
    Unsupported = 7,
}

impl ExecutionStrategyKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NativeDirect => "native-direct",
            Self::ManagedRuntime => "managed-runtime",
            Self::ApiCompatibilityLayer => "api-compatibility-layer",
            Self::ArchTranslation => "arch-translation",
            Self::ApiAndArchTranslation => "api-and-arch-translation",
            Self::ContainerizedOs => "containerized-os",
            Self::HardwareVirtualizedVm => "hardware-virtualized-vm",
            Self::Unsupported => "unsupported",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::NativeDirect => "Native Direct Execution",
            Self::ManagedRuntime => "Managed Cross-Platform Runtime",
            Self::ApiCompatibilityLayer => "OS API Compatibility Layer",
            Self::ArchTranslation => "User-Mode CPU Architecture Translation",
            Self::ApiAndArchTranslation => "OS API Layer + CPU Architecture Translation",
            Self::ContainerizedOs => "Kernel-Shared OS Container",
            Self::HardwareVirtualizedVm => "Hardware-Accelerated Virtual Machine / Subsystem",
            Self::Unsupported => "Unsupported",
        }
    }
}

impl fmt::Display for ExecutionStrategyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.display_name())
    }
}

impl ToJson for ExecutionStrategyKind {
    fn write_json(&self, out: &mut String) {
        write_json_str(out, self.as_str());
    }
}

/// Probe result for an external runtime tool detected on the host PATH.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbedTool {
    pub name: String,
    pub path: String,
}

impl ToJson for ProbedTool {
    fn write_json(&self, out: &mut String) {
        let mut obj = JsonObjectWriter::new(out);
        obj.field("name", &self.name);
        obj.field("path", &self.path);
        obj.finish();
    }
}

/// Detected properties of the host machine running Renv.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostEnvironment {
    pub os: HostOs,
    pub os_family: String,
    pub os_detail: String,
    pub arch: Architecture,
    pub pointer_width_bits: u32,
    pub endianness: Endianness,
    pub native_abi: Abi,
    pub probed_tools: Vec<ProbedTool>,
}

impl HostEnvironment {
    pub fn has_tool(&self, name: &str) -> Option<&ProbedTool> {
        self.probed_tools.iter().find(|t| t.name == name)
    }
}

impl ToJson for HostEnvironment {
    fn write_json(&self, out: &mut String) {
        let mut obj = JsonObjectWriter::new(out);
        obj.field("os", &self.os);
        obj.field("os_family", &self.os_family);
        obj.field("os_detail", &self.os_detail);
        obj.field("arch", &self.arch);
        obj.field("pointer_width_bits", &self.pointer_width_bits);
        obj.field("endianness", &self.endianness);
        obj.field("native_abi", &self.native_abi);
        obj.field("probed_tools", &self.probed_tools);
        obj.finish();
    }
}

/// Complete static inspection output for an application file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationAnalysis {
    pub path: String,
    pub file_size_bytes: u64,
    pub sha256: Option<String>,
    pub format: ExecutableFormat,
    pub ecosystem: Ecosystem,
    pub guest_os: GuestOs,
    pub architectures: Vec<Architecture>,
    pub abi: Abi,
    pub endianness: Endianness,
    pub confidence: DetectionConfidence,
    pub extension_mismatch: bool,
    pub drm_or_encrypted: bool,
    pub kernel_or_driver_binary: bool,
    pub signed_indicator: Option<bool>,
    pub executable_permission: Option<bool>,
    pub imported_libraries: Vec<String>,
    pub metadata: BTreeMap<String, String>,
    pub warnings: Vec<String>,
}

impl ToJson for ApplicationAnalysis {
    fn write_json(&self, out: &mut String) {
        let mut obj = JsonObjectWriter::new(out);
        obj.field("path", &self.path);
        obj.field("file_size_bytes", &self.file_size_bytes);
        obj.field("sha256", &self.sha256);
        obj.field("format", &self.format);
        obj.field("format_name", self.format.display_name());
        obj.field("ecosystem", &self.ecosystem);
        obj.field("guest_os", &self.guest_os);
        obj.field("architectures", &self.architectures);
        obj.field("abi", &self.abi);
        obj.field("endianness", &self.endianness);
        obj.field("confidence", &self.confidence);
        obj.field("extension_mismatch", &self.extension_mismatch);
        obj.field("drm_or_encrypted", &self.drm_or_encrypted);
        obj.field("kernel_or_driver_binary", &self.kernel_or_driver_binary);
        obj.field("signed_indicator", &self.signed_indicator);
        obj.field("executable_permission", &self.executable_permission);
        obj.field("imported_libraries", &self.imported_libraries);
        obj.field("metadata", &self.metadata);
        obj.field("warnings", &self.warnings);
        obj.finish();
    }
}

/// Explicit trust classification governing execution confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TrustStatus {
    /// Explicitly pre-approved (e.g., SHA-256 allowlist match in policy).
    Trusted,
    /// Valid binary with embedded signature tag present (not full PKI-validated); requires confirmation.
    Unverified,
    /// Unsigned or heuristically detected executable; requires explicit confirmation before execution.
    Untrusted,
    /// Denied by policy (kernel driver, DRM, spoofing, invalid path).
    Blocked,
}

impl TrustStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Trusted => "trusted",
            Self::Unverified => "unverified",
            Self::Untrusted => "untrusted",
            Self::Blocked => "blocked",
        }
    }
}

impl fmt::Display for TrustStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl ToJson for TrustStatus {
    fn write_json(&self, out: &mut String) {
        write_json_str(out, self.as_str());
    }
}

/// Security risk classification from static pre-execution inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SecurityRiskLevel {
    Low,
    Medium,
    High,
    Blocked,
}

impl SecurityRiskLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Blocked => "blocked",
        }
    }
}

impl fmt::Display for SecurityRiskLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl ToJson for SecurityRiskLevel {
    fn write_json(&self, out: &mut String) {
        write_json_str(out, self.as_str());
    }
}

/// Individual security finding discovered during static analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityFinding {
    pub code: String,
    pub severity: SecurityRiskLevel,
    pub message: String,
}

impl ToJson for SecurityFinding {
    fn write_json(&self, out: &mut String) {
        let mut obj = JsonObjectWriter::new(out);
        obj.field("code", &self.code);
        obj.field("severity", &self.severity);
        obj.field("message", &self.message);
        obj.finish();
    }
}

/// Aggregated pre-execution security assessment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityAssessment {
    pub risk_level: SecurityRiskLevel,
    pub trust_status: TrustStatus,
    pub requires_confirmation: bool,
    pub execution_allowed_by_policy: bool,
    pub findings: Vec<SecurityFinding>,
}

impl ToJson for SecurityAssessment {
    fn write_json(&self, out: &mut String) {
        let mut obj = JsonObjectWriter::new(out);
        obj.field("risk_level", &self.risk_level);
        obj.field("trust_status", &self.trust_status);
        obj.field("requires_confirmation", &self.requires_confirmation);
        obj.field(
            "execution_allowed_by_policy",
            &self.execution_allowed_by_policy,
        );
        obj.field("findings", &self.findings);
        obj.finish();
    }
}

/// Selected strategy and diagnostic plan produced by the runtime dispatch layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionPlan {
    pub strategy: ExecutionStrategyKind,
    pub status: CompatibilityStatus,
    /// Explicit 5-state R2 planner classification.
    pub planner_outcome: PlannerOutcome,
    pub module_id: String,
    pub module_name: String,
    /// Preserved from R0 for backward compatibility; equals `executable_now`.
    pub can_execute_in_r0: bool,
    /// True only when an implemented AND verified execution backend can launch this app now.
    pub executable_now: bool,
    pub verified_runtime_status: RuntimeAvailabilityStatus,
    pub requires_os_translation: bool,
    pub requires_arch_translation: bool,
    pub recommended_backends: Vec<String>,
    pub detected_host_backends: Vec<String>,
    pub rationale: String,
    pub limitations: Vec<String>,
}

impl ToJson for ExecutionPlan {
    fn write_json(&self, out: &mut String) {
        let mut obj = JsonObjectWriter::new(out);
        obj.field("strategy", &self.strategy);
        obj.field("strategy_name", self.strategy.display_name());
        obj.field("status", &self.status);
        obj.field("status_label", self.status.display_label());
        obj.field("planner_outcome", &self.planner_outcome);
        obj.field("planner_outcome_label", self.planner_outcome.display_label());
        obj.field("module_id", &self.module_id);
        obj.field("module_name", &self.module_name);
        obj.field("can_execute_in_r0", &self.can_execute_in_r0);
        obj.field("executable_now", &self.executable_now);
        obj.field("verified_runtime_status", &self.verified_runtime_status);
        obj.field("requires_os_translation", &self.requires_os_translation);
        obj.field("requires_arch_translation", &self.requires_arch_translation);
        obj.field("recommended_backends", &self.recommended_backends);
        obj.field("detected_host_backends", &self.detected_host_backends);
        obj.field("rationale", &self.rationale);
        obj.field("limitations", &self.limitations);
        obj.finish();
    }
}

/// Explicit 5-state R2 execution planner classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlannerOutcome {
    /// 1. Supported and operationally verified with full requested capabilities.
    SupportedAndVerified,
    /// 2. Supported and runnable, with documented limitations (e.g., partial sandbox or Wine caveats).
    SupportedWithLimitations,
    /// 3. Technically feasible on this host, but the required runtime is missing or failed verification.
    RuntimeUnavailable,
    /// 4. Incompatible with host OS/arch/ABI/dependencies/permissions or strict security policy.
    Incompatible,
    /// 5. Fundamentally unsupported (kernel driver, DRM, standalone library, Apple GUI on Windows, etc.).
    Unsupported,
}

impl PlannerOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SupportedAndVerified => "supported-and-verified",
            Self::SupportedWithLimitations => "supported-with-limitations",
            Self::RuntimeUnavailable => "runtime-unavailable",
            Self::Incompatible => "incompatible",
            Self::Unsupported => "unsupported",
        }
    }

    pub fn display_label(&self) -> &'static str {
        match self {
            Self::SupportedAndVerified => "Supported and Verified",
            Self::SupportedWithLimitations => "Supported with Limitations",
            Self::RuntimeUnavailable => "Runtime Unavailable",
            Self::Incompatible => "Incompatible",
            Self::Unsupported => "Unsupported",
        }
    }
}

impl fmt::Display for PlannerOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.display_label())
    }
}

impl ToJson for PlannerOutcome {
    fn write_json(&self, out: &mut String) {
        write_json_str(out, self.as_str());
    }
}

/// Requested sandbox enforcement mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxMode {
    /// No OS sandbox applied (explicit opt-out).
    Off,
    /// Apply all available OS sandbox layers; report `Partial` honestly if only a subset is active.
    BestEffort,
    /// Refuse execution unless every requested protection is actively enforced by the host OS.
    Strict,
}

impl SandboxMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::BestEffort => "best-effort",
            Self::Strict => "strict",
        }
    }
}

impl fmt::Display for SandboxMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl ToJson for SandboxMode {
    fn write_json(&self, out: &mut String) {
        write_json_str(out, self.as_str());
    }
}

/// Honest runtime sandbox enforcement classification.
///
/// Renv NEVER reports `Full` when only a subset of requested protections is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxEnforcementLevel {
    /// All requested protections (FS, network, privilege drop, process-tree, limits) are actively enforced.
    Full,
    /// Only a verified subset of requested protections is active; missing layers are listed explicitly.
    Partial,
    /// No sandbox isolation is active.
    None,
}

impl SandboxEnforcementLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Partial => "partial",
            Self::None => "none",
        }
    }

    pub fn display_label(&self) -> &'static str {
        match self {
            Self::Full => "Full (All Requested Protections Enforced)",
            Self::Partial => "Partial (Subset of Protections Enforced)",
            Self::None => "None (Unsandboxed)",
        }
    }
}

impl fmt::Display for SandboxEnforcementLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.display_label())
    }
}

impl ToJson for SandboxEnforcementLevel {
    fn write_json(&self, out: &mut String) {
        write_json_str(out, self.as_str());
    }
}

/// Explicit status report of sandbox protections applied to a process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxStatusReport {
    pub requested_mode: SandboxMode,
    pub enforcement: SandboxEnforcementLevel,
    pub backend: String,
    pub active_protections: Vec<String>,
    pub missing_protections: Vec<String>,
    pub limitations: Vec<String>,
}

impl SandboxStatusReport {
    pub fn none(requested_mode: SandboxMode, reason: impl Into<String>) -> Self {
        Self {
            requested_mode,
            enforcement: SandboxEnforcementLevel::None,
            backend: "none".to_string(),
            active_protections: Vec::new(),
            missing_protections: vec![
                "filesystem-isolation".to_string(),
                "network-isolation".to_string(),
                "privilege-restriction".to_string(),
                "resource-limits".to_string(),
            ],
            limitations: vec![reason.into()],
        }
    }
}

impl ToJson for SandboxStatusReport {
    fn write_json(&self, out: &mut String) {
        let mut obj = JsonObjectWriter::new(out);
        obj.field("requested_mode", &self.requested_mode);
        obj.field("enforcement", &self.enforcement);
        obj.field("enforcement_label", self.enforcement.display_label());
        obj.field("backend", &self.backend);
        obj.field("active_protections", &self.active_protections);
        obj.field("missing_protections", &self.missing_protections);
        obj.field("limitations", &self.limitations);
        obj.finish();
    }
}

/// Severity of a dependency or compatibility diagnostic item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl DiagnosticSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

impl fmt::Display for DiagnosticSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl ToJson for DiagnosticSeverity {
    fn write_json(&self, out: &mut String) {
        write_json_str(out, self.as_str());
    }
}

/// Actionable diagnostic category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticCategory {
    MissingSharedLibrary,
    MissingRuntime,
    ArchitectureMismatch,
    AbiIncompatibility,
    MissingPermission,
    MissingSystemApi,
    RuntimeConfigError,
    InspectionLimitation,
}

impl DiagnosticCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MissingSharedLibrary => "missing-shared-library",
            Self::MissingRuntime => "missing-runtime",
            Self::ArchitectureMismatch => "architecture-mismatch",
            Self::AbiIncompatibility => "abi-incompatibility",
            Self::MissingPermission => "missing-permission",
            Self::MissingSystemApi => "missing-system-api",
            Self::RuntimeConfigError => "runtime-config-error",
            Self::InspectionLimitation => "inspection-limitation",
        }
    }
}

impl fmt::Display for DiagnosticCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl ToJson for DiagnosticCategory {
    fn write_json(&self, out: &mut String) {
        write_json_str(out, self.as_str());
    }
}

/// Individual actionable diagnostic finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependencyDiagnostic {
    pub code: String,
    pub severity: DiagnosticSeverity,
    pub category: DiagnosticCategory,
    pub subject: String,
    pub message: String,
    pub remediation: String,
}

impl ToJson for DependencyDiagnostic {
    fn write_json(&self, out: &mut String) {
        let mut obj = JsonObjectWriter::new(out);
        obj.field("code", &self.code);
        obj.field("severity", &self.severity);
        obj.field("category", &self.category);
        obj.field("subject", &self.subject);
        obj.field("message", &self.message);
        obj.field("remediation", &self.remediation);
        obj.finish();
    }
}

/// Complete dependency & readiness diagnostic report for an application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticReport {
    pub target_path: String,
    pub format: ExecutableFormat,
    pub host_os: HostOs,
    pub host_arch: Architecture,
    pub selected_strategy: ExecutionStrategyKind,
    pub can_launch_now: bool,
    pub analysis_complete: bool,
    pub inspected_libraries: Vec<String>,
    pub resolved_libraries: Vec<String>,
    pub missing_libraries: Vec<String>,
    pub diagnostics: Vec<DependencyDiagnostic>,
    pub limitations: Vec<String>,
}

impl ToJson for DiagnosticReport {
    fn write_json(&self, out: &mut String) {
        let mut obj = JsonObjectWriter::new(out);
        obj.field("target_path", &self.target_path);
        obj.field("format", &self.format);
        obj.field("host_os", &self.host_os);
        obj.field("host_arch", &self.host_arch);
        obj.field("selected_strategy", &self.selected_strategy);
        obj.field("can_launch_now", &self.can_launch_now);
        obj.field("analysis_complete", &self.analysis_complete);
        obj.field("inspected_libraries", &self.inspected_libraries);
        obj.field("resolved_libraries", &self.resolved_libraries);
        obj.field("missing_libraries", &self.missing_libraries);
        obj.field("diagnostics", &self.diagnostics);
        obj.field("limitations", &self.limitations);
        obj.finish();
    }
}

/// Lifecycle state of a Renv-managed child process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessState {
    Starting,
    Running,
    Exited,
    Terminated,
    Failed,
}

impl ProcessState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Exited => "exited",
            Self::Terminated => "terminated",
            Self::Failed => "failed",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s {
            "starting" => Self::Starting,
            "running" => Self::Running,
            "exited" => Self::Exited,
            "terminated" => Self::Terminated,
            "failed" => Self::Failed,
            _ => Self::Failed,
        }
    }
}

impl fmt::Display for ProcessState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl ToJson for ProcessState {
    fn write_json(&self, out: &mut String) {
        write_json_str(out, self.as_str());
    }
}

/// Persistent + live metadata record for a Renv-managed process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedProcessRecord {
    pub pid: u32,
    pub target_path: String,
    pub canonical_path: String,
    pub args: Vec<String>,
    pub working_dir: Option<String>,
    pub runtime_id: String,
    pub state: ProcessState,
    pub exit_code: Option<i32>,
    pub started_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
    pub memory_rss_kib: Option<u64>,
    /// OS-level identity token (e.g., Windows image name or Linux `/proc/<pid>/stat` starttime)
    /// used to guard against PID reuse races during `renv terminate <PID>`.
    pub os_process_identity: Option<String>,
    /// Honest sandbox enforcement level active on this process.
    pub sandbox_enforcement: SandboxEnforcementLevel,
}

impl ToJson for ManagedProcessRecord {
    fn write_json(&self, out: &mut String) {
        let mut obj = JsonObjectWriter::new(out);
        obj.field("pid", &self.pid);
        obj.field("target_path", &self.target_path);
        obj.field("canonical_path", &self.canonical_path);
        obj.field("args", &self.args);
        obj.field("working_dir", &self.working_dir);
        obj.field("runtime_id", &self.runtime_id);
        obj.field("state", &self.state);
        obj.field("exit_code", &self.exit_code);
        obj.field("started_at_unix_ms", &self.started_at_unix_ms);
        obj.field("updated_at_unix_ms", &self.updated_at_unix_ms);
        obj.field("memory_rss_kib", &self.memory_rss_kib);
        obj.field("os_process_identity", &self.os_process_identity);
        obj.field("sandbox_enforcement", &self.sandbox_enforcement);
        obj.finish();
    }
}

/// Structured audit log entry emitted for every execution decision or lifecycle event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionLogEntry {
    pub timestamp_unix_ms: u64,
    pub event: String,
    pub target_path: String,
    pub canonical_path: Option<String>,
    pub sha256: Option<String>,
    pub trust_status: TrustStatus,
    pub confirmed: bool,
    pub dry_run: bool,
    pub runtime_id: String,
    pub runtime_executable: Option<String>,
    pub sandbox_enforcement: SandboxEnforcementLevel,
    pub sandbox_backend: String,
    pub args: Vec<String>,
    pub working_dir: Option<String>,
    pub pid: Option<u32>,
    pub exit_code: Option<i32>,
    pub outcome: String,
    pub error: Option<String>,
}

impl ToJson for ExecutionLogEntry {
    fn write_json(&self, out: &mut String) {
        let mut obj = JsonObjectWriter::new(out);
        obj.field("timestamp_unix_ms", &self.timestamp_unix_ms);
        obj.field("event", &self.event);
        obj.field("target_path", &self.target_path);
        obj.field("canonical_path", &self.canonical_path);
        obj.field("sha256", &self.sha256);
        obj.field("trust_status", &self.trust_status);
        obj.field("confirmed", &self.confirmed);
        obj.field("dry_run", &self.dry_run);
        obj.field("runtime_id", &self.runtime_id);
        obj.field("runtime_executable", &self.runtime_executable);
        obj.field("sandbox_enforcement", &self.sandbox_enforcement);
        obj.field("sandbox_backend", &self.sandbox_backend);
        obj.field("args", &self.args);
        obj.field("working_dir", &self.working_dir);
        obj.field("pid", &self.pid);
        obj.field("exit_code", &self.exit_code);
        obj.field("outcome", &self.outcome);
        obj.field("error", &self.error);
        obj.finish();
    }
}
