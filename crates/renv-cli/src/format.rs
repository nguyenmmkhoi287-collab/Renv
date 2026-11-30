//! Human-readable terminal rendering for Renv CLI reports.

use renv_common::{
    DiagnosticReport, DiagnosticSeverity, DiscoveredRuntime, HostEnvironment, ManagedProcessRecord,
    RuntimeAvailabilityStatus, SecurityRiskLevel,
};
use renv_core::{AdapterSummary, InspectionReport};
use renv_runtime::ExecutionResult;
use renv_runtime::process::TerminationReport;
use renv_runtime::registry::ModuleSummary;
use renv_sandbox::HostSandboxCapabilities;

pub fn format_host(host: &HostEnvironment) -> String {
    let mut out = String::new();
    out.push_str("Host Environment\n");
    out.push_str("----------------\n");
    out.push_str(&format!("  OS:             {} ({})\n", host.os, host.os_detail));
    out.push_str(&format!("  OS Family:      {}\n", host.os_family));
    out.push_str(&format!(
        "  Architecture:   {} ({}-bit, {}-endian)\n",
        host.arch, host.pointer_width_bits, host.endianness
    ));
    out.push_str(&format!("  Native ABI:     {}\n", host.native_abi));
    if host.probed_tools.is_empty() {
        out.push_str("  PATH Tools:     none detected on PATH\n");
    } else {
        out.push_str("  PATH Tools (unverified file presence; use `renv runtimes` to verify):\n");
        for tool in &host.probed_tools {
            out.push_str(&format!("    - {:<18} {}\n", tool.name, tool.path));
        }
    }
    out
}

pub fn format_sandbox_capabilities(caps: &HostSandboxCapabilities) -> String {
    let mut out = String::new();
    out.push_str("Host Sandbox Capabilities\n");
    out.push_str("=========================\n");
    out.push_str(&format!("  Host OS:              {}\n", caps.os));
    out.push_str(&format!(
        "  Full Isolation Ready: {}\n",
        if caps.supports_full_isolation { "yes" } else { "no (partial only)" }
    ));
    if let Some(abi) = caps.landlock_abi_version {
        out.push_str(&format!("  Linux Landlock ABI:   v{}\n", abi));
    }
    if let Some(ref bwrap) = caps.bubblewrap_path {
        out.push_str(&format!("  Bubblewrap (bwrap):   {}\n", bwrap));
    }
    if caps.seccomp_available {
        out.push_str("  Linux Seccomp-BPF:    available\n");
    }
    if caps.windows_job_objects {
        out.push_str("  Windows Job Objects:  available\n");
    }
    if caps.windows_restricted_tokens {
        out.push_str("  Restricted Tokens:    available\n");
    }
    if caps.windows_appcontainer_api {
        out.push_str("  AppContainer API:     available (opt-in via --appcontainer)\n");
    }
    if caps.macos_seatbelt_available {
        out.push_str("  macOS Seatbelt:       available (deprecated by Apple)\n");
    }
    out.push_str("\nActive Mechanisms\n-----------------\n");
    if caps.available_mechanisms.is_empty() {
        out.push_str("  None\n");
    } else {
        for m in &caps.available_mechanisms {
            out.push_str(&format!("  + {}\n", m));
        }
    }
    if !caps.limitations.is_empty() {
        out.push_str("\nHonest Platform Security Limitations\n------------------------------------\n");
        for l in &caps.limitations {
            out.push_str(&format!("  ! {}\n", l));
        }
    }
    out
}

pub fn format_adapters(adapters: &[AdapterSummary]) -> String {
    let mut out = String::new();
    out.push_str("Phase 4 Compatibility Runtime Adapters\n");
    out.push_str("======================================\n");
    for a in adapters {
        let impl_tag = if a.execution_implemented {
            "IMPLEMENTED"
        } else {
            "UNAVAILABLE"
        };
        let rt_tag = match a.discovered.status {
            RuntimeAvailabilityStatus::Verified => "VERIFIED   ",
            RuntimeAvailabilityStatus::Discovered => "DISCOVERED ",
            RuntimeAvailabilityStatus::Unavailable => "NOT FOUND  ",
        };
        out.push_str(&format!(
            "  [{} | {}] {:<10} {}\n",
            impl_tag, rt_tag, a.id, a.name
        ));
        out.push_str(&format!(
            "                           Host Match: {} | Version: {}\n",
            if a.supports_current_host { "yes" } else { "no" },
            a.discovered.version.as_deref().unwrap_or("-")
        ));
        if let Some(ref p) = a.discovered.executable_path {
            out.push_str(&format!("                           Executable: {}\n", p));
        }
        out.push_str(&format!(
            "                           Status:     {}\n",
            a.discovered.operational_status
        ));
    }
    out
}

pub fn format_modules(modules: &[ModuleSummary]) -> String {
    let mut out = String::new();
    out.push_str("Renv Compatibility Modules\n");
    out.push_str("--------------------------\n");
    for m in modules {
        out.push_str(&format!(
            "  {} [{}]\n",
            m.descriptor.name, m.descriptor.id
        ));
        out.push_str(&format!(
            "    Status:       {}\n",
            m.descriptor.status.display_label()
        ));
        out.push_str(&format!(
            "    Runnable Now: {}\n",
            if m.availability.ready_to_execute_in_r0 {
                "yes"
            } else {
                "no"
            }
        ));
        out.push_str(&format!(
            "    Host Ready:   {}\n",
            if m.availability.available_on_host {
                "yes"
            } else {
                "no"
            }
        ));
        if !m.availability.detected_tools.is_empty() {
            let names: Vec<&str> = m
                .availability
                .detected_tools
                .iter()
                .map(|t| t.name.as_str())
                .collect();
            out.push_str(&format!("    Found Tools:  {}\n", names.join(", ")));
        }
        out.push_str(&format!(
            "    Backends:     {}\n",
            m.descriptor.external_backends.join(", ")
        ));
        out.push_str(&format!("    Notes:        {}\n\n", m.availability.notes));
    }
    out
}

pub fn format_runtimes(runtimes: &[DiscoveredRuntime]) -> String {
    let mut out = String::new();
    out.push_str("Discovered & Verified Runtimes\n");
    out.push_str("==============================\n");
    for rt in runtimes {
        let badge = match rt.status {
            RuntimeAvailabilityStatus::Verified => "VERIFIED   ",
            RuntimeAvailabilityStatus::Discovered => "DISCOVERED ",
            RuntimeAvailabilityStatus::Unavailable => "UNAVAILABLE",
        };
        let ver = rt.version.as_deref().unwrap_or("-");
        out.push_str(&format!(
            "  [{}] {:<10} {} (version: {})\n",
            badge, rt.id, rt.name, ver
        ));
        if let Some(ref p) = rt.executable_path {
            out.push_str(&format!("               Path:   {}\n", p));
        }
        out.push_str(&format!("               Status: {}\n", rt.operational_status));
        if !rt.missing_dependencies.is_empty() {
            out.push_str(&format!(
                "               Missing: {}\n",
                rt.missing_dependencies.join(", ")
            ));
        }
    }
    out
}

pub fn format_runtime_detail(rt: &DiscoveredRuntime) -> String {
    let archs = rt
        .supported_architectures
        .iter()
        .map(|a| a.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let mut out = String::new();
    out.push_str("Runtime Information\n");
    out.push_str("===================\n");
    out.push_str(&format!("  ID:             {}\n", rt.id));
    out.push_str(&format!("  Name:           {}\n", rt.name));
    out.push_str(&format!("  Status:         {}\n", rt.status));
    out.push_str(&format!(
        "  Executable:     {}\n",
        rt.executable_path.as_deref().unwrap_or("not found")
    ));
    out.push_str(&format!(
        "  Version:        {}\n",
        rt.version.as_deref().unwrap_or("unknown")
    ));
    out.push_str(&format!("  Architectures:  {}\n", archs));
    out.push_str(&format!("  Operational:    {}\n", rt.operational_status));
    out.push_str(&format!("  Probe Time:     {} us\n", rt.probe_duration_us));
    if !rt.required_dependencies.is_empty() {
        out.push_str("  Dependencies:\n");
        for dep in &rt.required_dependencies {
            out.push_str(&format!("    - {}\n", dep));
        }
    }
    if !rt.missing_dependencies.is_empty() {
        out.push_str("  Missing Prerequisites:\n");
        for dep in &rt.missing_dependencies {
            out.push_str(&format!("    ! {}\n", dep));
        }
    }
    if let Some(ref err) = rt.verification_error {
        out.push_str(&format!("  Verify Error:   {}\n", err));
    }
    out
}

pub fn format_diagnostics(rep: &DiagnosticReport) -> String {
    let mut out = String::new();
    out.push_str("Renv Dependency & Readiness Diagnostics\n");
    out.push_str("=======================================\n");
    out.push_str(&format!("  Target:            {}\n", rep.target_path));
    out.push_str(&format!(
        "  Format:            {} [{}]\n",
        rep.format.display_name(),
        rep.format.as_str()
    ));
    out.push_str(&format!(
        "  Host:              {} ({})\n",
        rep.host_os, rep.host_arch
    ));
    out.push_str(&format!(
        "  Verified Strategy: {}\n",
        rep.selected_strategy.display_name()
    ));
    out.push_str(&format!(
        "  Can Launch Now:    {}\n",
        if rep.can_launch_now { "yes" } else { "no" }
    ));
    out.push_str(&format!(
        "  Analysis Scope:    {}\n",
        if rep.analysis_complete {
            "static binary imports inspected"
        } else {
            "partial (see limitations)"
        }
    ));

    if !rep.inspected_libraries.is_empty() {
        out.push_str(&format!(
            "\nImported Shared Libraries ({} total, {} resolved, {} missing)\n",
            rep.inspected_libraries.len(),
            rep.resolved_libraries.len(),
            rep.missing_libraries.len()
        ));
        out.push_str("------------------------------------------------------------\n");
        for lib in &rep.inspected_libraries {
            let mark = if rep.missing_libraries.contains(lib) {
                "MISSING"
            } else if rep.resolved_libraries.contains(lib) {
                "OK     "
            } else {
                "UNCHECK"
            };
            out.push_str(&format!("  [{}] {}\n", mark, lib));
        }
    }

    out.push_str("\nDiagnostics\n");
    out.push_str("-----------\n");
    if rep.diagnostics.is_empty() {
        out.push_str("  No dependency or compatibility errors detected.\n");
    } else {
        for d in &rep.diagnostics {
            let sev = match d.severity {
                DiagnosticSeverity::Error => "ERROR",
                DiagnosticSeverity::Warning => "WARN ",
                DiagnosticSeverity::Info => "INFO ",
            };
            out.push_str(&format!(
                "  - [{} | {} | {}] {}\n",
                d.code,
                sev,
                d.category.as_str(),
                d.message
            ));
            out.push_str(&format!("      Action: {}\n", d.remediation));
        }
    }

    if !rep.limitations.is_empty() {
        out.push_str("\nAnalysis Limitations\n");
        out.push_str("--------------------\n");
        for lim in &rep.limitations {
            out.push_str(&format!("  * {}\n", lim));
        }
    }
    out
}

pub fn format_processes(procs: &[ManagedProcessRecord]) -> String {
    let mut out = String::new();
    out.push_str("Renv Managed Processes\n");
    out.push_str("======================\n");
    if procs.is_empty() {
        out.push_str("  No tracked processes recorded.\n");
        return out;
    }
    out.push_str(&format!(
        "  {:<8} {:<11} {:<7} {:<10} {:<9} {:<12} {}\n",
        "PID", "STATE", "EXIT", "RSS (KiB)", "SANDBOX", "RUNTIME", "TARGET"
    ));
    out.push_str(
        "  --------------------------------------------------------------------------------\n",
    );
    for p in procs {
        let exit = p
            .exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "-".to_string());
        let rss = p
            .memory_rss_kib
            .map(|k| k.to_string())
            .unwrap_or_else(|| "-".to_string());
        out.push_str(&format!(
            "  {:<8} {:<11} {:<7} {:<10} {:<9} {:<12} {}\n",
            p.pid,
            p.state.as_str(),
            exit,
            rss,
            p.sandbox_enforcement.as_str(),
            p.runtime_id,
            p.target_path
        ));
    }
    out
}

pub fn format_termination(rep: &TerminationReport) -> String {
    let mut out = String::new();
    out.push_str("Process Termination\n");
    out.push_str("-------------------\n");
    out.push_str(&format!("  PID:            {}\n", rep.pid));
    out.push_str(&format!("  Target:         {}\n", rep.target_path));
    out.push_str(&format!("  Terminated:     {}\n", rep.terminated));
    out.push_str(&format!("  Graceful:       {}\n", rep.graceful));
    out.push_str(&format!("  Forced:         {}\n", rep.forced));
    out.push_str(&format!("  Already Exited: {}\n", rep.already_exited));
    out.push_str(&format!("  Detail:         {}\n", rep.message));
    out
}

pub fn format_inspection(report: &InspectionReport) -> String {
    let app = &report.application;
    let plan = &report.execution_plan;
    let sec = &report.security;
    let host = &report.host;

    let archs = app
        .architectures
        .iter()
        .map(|a| a.as_str())
        .collect::<Vec<_>>()
        .join(", ");

    let mut out = String::new();
    out.push_str("Renv Application Analysis\n");
    out.push_str("=========================\n");
    out.push_str(&format!("  File:           {}\n", app.path));
    out.push_str(&format!("  Size:           {} bytes\n", app.file_size_bytes));
    if let Some(ref hash) = app.sha256 {
        out.push_str(&format!("  SHA-256:        {}\n", hash));
    }
    out.push_str(&format!(
        "  Format:         {} [{}]\n",
        app.format.display_name(),
        app.format.as_str()
    ));
    out.push_str(&format!("  Ecosystem:      {}\n", app.ecosystem));
    out.push_str(&format!("  Target OS:      {}\n", app.guest_os));
    out.push_str(&format!("  Architecture:   {}\n", archs));
    out.push_str(&format!("  ABI:            {}\n", app.abi));
    out.push_str(&format!("  Endianness:     {}\n", app.endianness));
    out.push_str(&format!("  Confidence:     {}\n", app.confidence));
    if let Some(exec_perm) = app.executable_permission {
        out.push_str(&format!("  Executable Bit: {}\n", exec_perm));
    }
    if let Some(signed) = app.signed_indicator {
        out.push_str(&format!(
            "  Signature Tag:  {}\n",
            if signed {
                "structure present (not chain-verified in R2)"
            } else {
                "not detected"
            }
        ));
    }
    if !app.imported_libraries.is_empty() {
        out.push_str(&format!(
            "  Imported Libs:  {} ({})\n",
            app.imported_libraries.len(),
            app.imported_libraries
                .iter()
                .take(8)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    if !app.metadata.is_empty() {
        out.push_str("\nDetected Metadata\n");
        out.push_str("-----------------\n");
        for (k, v) in &app.metadata {
            out.push_str(&format!("  {:<26} {}\n", format!("{}:", k), v));
        }
    }

    out.push_str("\nExecution Strategy (vs. Current Host)\n");
    out.push_str("-------------------------------------\n");
    out.push_str(&format!("  Host System:    {} ({})\n", host.os, host.arch));
    out.push_str(&format!("  Strategy:       {}\n", plan.strategy.display_name()));
    out.push_str(&format!("  Planner State:  {}\n", plan.planner_outcome.display_label()));
    out.push_str(&format!("  Compatibility:  {}\n", plan.status.display_label()));
    out.push_str(&format!(
        "  Module:         {} ({})\n",
        plan.module_name, plan.module_id
    ));
    out.push_str(&format!(
        "  Runnable Now:   {}\n",
        if plan.executable_now { "yes" } else { "no" }
    ));
    out.push_str(&format!(
        "  Runtime Verify: {}\n",
        plan.verified_runtime_status
    ));
    out.push_str(&format!(
        "  OS Translation: {}\n",
        if plan.requires_os_translation {
            "required"
        } else {
            "not required"
        }
    ));
    out.push_str(&format!(
        "  ISA Translation:{}\n",
        if plan.requires_arch_translation {
            " required"
        } else {
            " not required"
        }
    ));
    if !plan.recommended_backends.is_empty() {
        out.push_str(&format!(
            "  Backends:       {}\n",
            plan.recommended_backends.join("; ")
        ));
    }
    if !plan.detected_host_backends.is_empty() {
        out.push_str(&format!(
            "  Host Detected:  {}\n",
            plan.detected_host_backends.join(", ")
        ));
    }
    out.push_str(&format!("  Rationale:      {}\n", plan.rationale));
    if !plan.limitations.is_empty() {
        out.push_str("  Limitations:\n");
        for lim in &plan.limitations {
            out.push_str(&format!("    - {}\n", lim));
        }
    }

    out.push_str("\nSecurity Assessment\n");
    out.push_str("-------------------\n");
    out.push_str(&format!("  Trust Status:   {}\n", sec.trust_status));
    out.push_str(&format!("  Risk Level:     {}\n", sec.risk_level));
    out.push_str(&format!(
        "  Confirmation:   {}\n",
        if sec.requires_confirmation {
            "required before execution"
        } else {
            "pre-trusted"
        }
    ));
    out.push_str(&format!(
        "  Policy Admit:   {}\n",
        if sec.execution_allowed_by_policy {
            "allowed"
        } else {
            "denied / analysis-only"
        }
    ));
    if sec.findings.is_empty() {
        out.push_str("  Findings:       none\n");
    } else {
        for finding in &sec.findings {
            let tag = match finding.severity {
                SecurityRiskLevel::Blocked => "BLOCKED",
                SecurityRiskLevel::High => "HIGH",
                SecurityRiskLevel::Medium => "MEDIUM",
                SecurityRiskLevel::Low => "INFO",
            };
            out.push_str(&format!(
                "  - [{} | {}] {}\n",
                finding.code, tag, finding.message
            ));
        }
    }

    if !app.warnings.is_empty() {
        out.push_str("\nInspector Warnings\n");
        out.push_str("------------------\n");
        for w in &app.warnings {
            out.push_str(&format!("  ! {}\n", w));
        }
    }

    out
}

pub fn format_execution_result(res: &ExecutionResult) -> String {
    let mut out = String::new();
    out.push_str("Execution Result\n");
    out.push_str("----------------\n");
    out.push_str(&format!("  Executed:       {}\n", res.executed));
    if let Some(pid) = res.pid {
        out.push_str(&format!("  PID:            {}\n", pid));
    }
    out.push_str(&format!("  State:          {}\n", res.state));
    if let Some(ref rt_exe) = res.runtime_executable {
        out.push_str(&format!("  Runtime Exe:    {}\n", rt_exe));
    }
    out.push_str(&format!("  Command:        {}\n", res.command_preview));
    if let Some(code) = res.exit_code {
        out.push_str(&format!("  Exit Code:      {}\n", code));
    }
    if res.executed && !res.detached {
        out.push_str(&format!("  Duration:       {} ms\n", res.duration_ms));
    }
    out.push_str(&format!(
        "  Sandbox:        {} [backend: {}]\n",
        res.sandbox_report.enforcement.display_label(),
        res.sandbox_report.backend
    ));
    if !res.sandbox_report.active_protections.is_empty() {
        out.push_str(&format!(
            "  Protections:    {}\n",
            res.sandbox_report.active_protections.join(", ")
        ));
    }
    if !res.sandbox_report.missing_protections.is_empty() {
        out.push_str(&format!(
            "  Missing Sandbox:{}\n",
            format!(" {}", res.sandbox_report.missing_protections.join(", "))
        ));
    }
    out.push_str(&format!("  Message:        {}\n", res.message));
    if let Some(ref stdout) = res.stdout {
        if !stdout.is_empty() {
            out.push_str("\nCaptured Stdout\n---------------\n");
            out.push_str(stdout);
            if !stdout.ends_with('\n') {
                out.push('\n');
            }
        }
    }
    if let Some(ref stderr) = res.stderr {
        if !stderr.is_empty() {
            out.push_str("\nCaptured Stderr\n---------------\n");
            out.push_str(stderr);
            if !stderr.ends_with('\n') {
                out.push('\n');
            }
        }
    }
    out
}
