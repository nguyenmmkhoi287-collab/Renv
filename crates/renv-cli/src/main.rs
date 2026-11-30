//! Minimal, portable Renv CLI (R2 — Security Hardening & Compatibility Backend).
//!
//! Uses a dedicated, zero-dependency argument parser with shell-free `--args "..."`
//! tokenization, TOCTOU-bound interactive confirmation (VULN-08), explicit OS sandbox
//! controls, and Wine compatibility dispatch.

mod format;

use std::env;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use renv_common::json::ToJson;
use renv_common::{
    CompatibilityStatus, RenvError, SandboxMode, SecurityRiskLevel, split_args_no_shell,
};
use renv_core::{NativeRunOptions, RenvEngine};
use renv_detect::InspectOptions;
use renv_runtime::KNOWN_RUNTIME_IDS;
use renv_sandbox::{FilesystemPolicy, NetworkPolicy};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug)]
enum Command {
    Info {
        path: PathBuf,
        json: bool,
        hash: bool,
    },
    Host {
        json: bool,
    },
    Sandbox {
        json: bool,
    },
    Adapters {
        json: bool,
    },
    Modules {
        json: bool,
    },
    Runtimes {
        json: bool,
        no_cache: bool,
    },
    RuntimeInfo {
        name: String,
        json: bool,
    },
    Diagnose {
        path: PathBuf,
        json: bool,
    },
    Processes {
        json: bool,
    },
    Terminate {
        pid: u32,
        grace_ms: u64,
        force_after_grace: bool,
        json: bool,
    },
    Run {
        path: PathBuf,
        options: NativeRunOptions,
        json: bool,
    },
    Help,
    Version,
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match parse_args(&args) {
        Ok(cmd) => match dispatch(cmd) {
            Ok(code) => code,
            Err(err) => {
                eprintln!("renv: error: {}", err);
                ExitCode::from(1)
            }
        },
        Err(err) => {
            eprintln!("renv: {}", err);
            eprintln!("Run `renv --help` for usage.");
            ExitCode::from(2)
        }
    }
}

fn dispatch(cmd: Command) -> renv_common::Result<ExitCode> {
    match cmd {
        Command::Help => {
            print_help();
            Ok(ExitCode::SUCCESS)
        }
        Command::Version => {
            println!("renv {} (R2 Security Hardening & Compatibility Backend)", VERSION);
            Ok(ExitCode::SUCCESS)
        }
        Command::Host { json } => {
            let engine = RenvEngine::new();
            if json {
                println!("{}", engine.host().to_json_pretty());
            } else {
                print!("{}", format::format_host(engine.host()));
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Sandbox { json } => {
            let engine = RenvEngine::new();
            let caps = engine.probe_sandbox();
            if json {
                println!("{}", caps.to_json_pretty());
            } else {
                print!("{}", format::format_sandbox_capabilities(&caps));
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Adapters { json } => {
            let engine = RenvEngine::new();
            let adapters = engine.list_adapters();
            if json {
                println!("{}", adapters.to_json_pretty());
            } else {
                print!("{}", format::format_adapters(&adapters));
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Modules { json } => {
            let engine = RenvEngine::new();
            let modules = engine.list_modules();
            if json {
                println!("{}", modules.to_json_pretty());
            } else {
                print!("{}", format::format_modules(&modules));
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Runtimes { json, no_cache } => {
            let engine = RenvEngine::new();
            let runtimes = if no_cache {
                engine.discover_runtimes_uncached()
            } else {
                engine.discover_runtimes()
            };
            if json {
                println!("{}", runtimes.to_json_pretty());
            } else {
                print!("{}", format::format_runtimes(&runtimes));
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::RuntimeInfo { name, json } => {
            let engine = RenvEngine::new();
            let Some(rt) = engine.discover_runtime(&name) else {
                return Err(RenvError::InvalidArgument(format!(
                    "unknown runtime '{}'. Known runtimes: {}",
                    name,
                    KNOWN_RUNTIME_IDS.join(", ")
                )));
            };
            if json {
                println!("{}", rt.to_json_pretty());
            } else {
                print!("{}", format::format_runtime_detail(&rt));
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Diagnose { path, json } => {
            let engine = RenvEngine::new();
            let report = engine.diagnose(&path)?;
            if json {
                println!("{}", report.to_json_pretty());
            } else {
                print!("{}", format::format_diagnostics(&report));
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Processes { json } => {
            let engine = RenvEngine::new();
            let procs = engine.list_processes()?;
            if json {
                println!("{}", procs.to_json_pretty());
            } else {
                print!("{}", format::format_processes(&procs));
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Terminate {
            pid,
            grace_ms,
            force_after_grace,
            json,
        } => {
            let engine = RenvEngine::new();
            let rep = engine.terminate_process(
                pid,
                Duration::from_millis(grace_ms),
                force_after_grace,
            )?;
            if json {
                println!("{}", rep.to_json_pretty());
            } else {
                print!("{}", format::format_termination(&rep));
            }
            if rep.terminated {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        Command::Info { path, json, hash } => {
            let engine = RenvEngine::new();
            let report = engine.inspect(&path, &InspectOptions { compute_sha256: hash })?;
            if json {
                println!("{}", report.to_json_pretty());
            } else {
                print!("{}", format::format_inspection(&report));
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Run {
            path,
            mut options,
            json,
        } => {
            let engine = RenvEngine::new();

            // Interactive confirmation prompt when running an untrusted/unverified app on a TTY.
            // VULN-08 fix: bind `options.expected_sha256` to the confirmed digest so any TOCTOU
            // swap between user prompt and spawn is rejected with [SEC-008].
            if !options.dry_run && !options.confirmed && io::stdin().is_terminal() {
                if let Ok(preview) = engine.inspect(&path, &InspectOptions { compute_sha256: true })
                {
                    if preview.execution_plan.status == CompatibilityStatus::Implemented
                        && preview.security.risk_level != SecurityRiskLevel::Blocked
                        && preview.security.requires_confirmation
                    {
                        let hash_short = preview
                            .application
                            .sha256
                            .as_deref()
                            .map(|h| &h[..16.min(h.len())])
                            .unwrap_or("unknown");
                        eprint!(
                            "Renv Security Confirmation\n  Target:  {}\n  Backend: {} ({})\n  Trust:   {}\n  Sandbox: {}\n  SHA-256: {}...\n  Args:    {:?}\nExecute this application? [y/N]: ",
                            path.display(),
                            preview.execution_plan.module_name,
                            preview.execution_plan.strategy.display_name(),
                            preview.security.trust_status,
                            options.sandbox_policy.mode,
                            hash_short,
                            options.args
                        );
                        let _ = io::stderr().flush();
                        let mut answer = String::new();
                        if io::stdin().read_line(&mut answer).is_ok() {
                            let norm = answer.trim().to_ascii_lowercase();
                            if norm == "y" || norm == "yes" {
                                options.confirmed = true;
                                options.expected_sha256 = preview.application.sha256.clone();
                            }
                        }
                    }
                }
            }

            let (_report, result) = engine.run_application(&path, options)?;
            if json {
                println!("{}", result.to_json_pretty());
            } else {
                print!("{}", format::format_execution_result(&result));
            }
            if let Some(code) = result.exit_code {
                if code != 0 {
                    return Ok(ExitCode::from((code & 0xFF) as u8));
                }
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn parse_args(args: &[String]) -> renv_common::Result<Command> {
    if args.is_empty() {
        return Ok(Command::Help);
    }

    let first = args[0].as_str();
    match first {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "-V" | "--version" | "version" => Ok(Command::Version),
        "--host" | "host" => Ok(Command::Host {
            json: parse_json_only(&args[1..], "host")?,
        }),
        "sandbox" => Ok(Command::Sandbox {
            json: parse_json_only(&args[1..], "sandbox")?,
        }),
        "adapters" => Ok(Command::Adapters {
            json: parse_json_only(&args[1..], "adapters")?,
        }),
        "--modules" | "modules" => Ok(Command::Modules {
            json: parse_json_only(&args[1..], "modules")?,
        }),
        "runtimes" => {
            let mut json = false;
            let mut no_cache = false;
            for arg in &args[1..] {
                match arg.as_str() {
                    "--json" => json = true,
                    "--no-cache" => no_cache = true,
                    other => {
                        return Err(RenvError::InvalidArgument(format!(
                            "unexpected option '{}' for runtimes command",
                            other
                        )));
                    }
                }
            }
            Ok(Command::Runtimes { json, no_cache })
        }
        "processes" => Ok(Command::Processes {
            json: parse_json_only(&args[1..], "processes")?,
        }),
        "runtime-info" => {
            let mut json = false;
            let mut name: Option<String> = None;
            for arg in &args[1..] {
                match arg.as_str() {
                    "--json" => json = true,
                    s if s.starts_with('-') => {
                        return Err(RenvError::InvalidArgument(format!(
                            "unknown option '{}' for runtime-info",
                            s
                        )));
                    }
                    s => {
                        if name.is_some() {
                            return Err(RenvError::InvalidArgument(format!(
                                "unexpected extra argument '{}' for runtime-info",
                                s
                            )));
                        }
                        name = Some(s.to_string());
                    }
                }
            }
            let name = name.ok_or_else(|| {
                RenvError::InvalidArgument(
                    "missing runtime name for `renv runtime-info <NAME>`".to_string(),
                )
            })?;
            Ok(Command::RuntimeInfo { name, json })
        }
        "diagnose" => {
            let mut json = false;
            let mut target: Option<PathBuf> = None;
            for arg in &args[1..] {
                match arg.as_str() {
                    "--json" => json = true,
                    s if s.starts_with('-') => {
                        return Err(RenvError::InvalidArgument(format!(
                            "unknown option '{}' for diagnose",
                            s
                        )));
                    }
                    s => {
                        if target.is_some() {
                            return Err(RenvError::InvalidArgument(format!(
                                "unexpected extra path '{}' for diagnose",
                                s
                            )));
                        }
                        target = Some(PathBuf::from(s));
                    }
                }
            }
            let path = target.ok_or_else(|| {
                RenvError::InvalidArgument("missing file path for `renv diagnose <FILE>`".to_string())
            })?;
            Ok(Command::Diagnose { path, json })
        }
        "terminate" => {
            let mut json = false;
            let mut grace_ms: u64 = 1_500;
            let mut force_after_grace = true;
            let mut pid: Option<u32> = None;

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--json" => json = true,
                    "--force" => {
                        grace_ms = 50;
                        force_after_grace = true;
                    }
                    "--graceful-only" => {
                        force_after_grace = false;
                    }
                    "--grace-ms" => {
                        i += 1;
                        let val = args.get(i).ok_or_else(|| {
                            RenvError::InvalidArgument("--grace-ms requires a millisecond value".to_string())
                        })?;
                        grace_ms = val.parse().map_err(|_| {
                            RenvError::InvalidArgument(format!("invalid --grace-ms value '{}'", val))
                        })?;
                    }
                    s if s.starts_with('-') => {
                        return Err(RenvError::InvalidArgument(format!(
                            "unknown option '{}' for terminate",
                            s
                        )));
                    }
                    s => {
                        let parsed: u32 = s.parse().map_err(|_| {
                            RenvError::InvalidArgument(format!("invalid PID '{}'", s))
                        })?;
                        pid = Some(parsed);
                    }
                }
                i += 1;
            }
            let pid = pid.ok_or_else(|| {
                RenvError::InvalidArgument("missing PID for `renv terminate <PID>`".to_string())
            })?;
            Ok(Command::Terminate {
                pid,
                grace_ms,
                force_after_grace,
                json,
            })
        }
        "--info" | "-i" | "info" => {
            let mut json = false;
            let mut hash = false;
            let mut target: Option<PathBuf> = None;
            for arg in &args[1..] {
                match arg.as_str() {
                    "--json" => json = true,
                    "--hash" | "--sha256" => hash = true,
                    s if s.starts_with('-') => {
                        return Err(RenvError::InvalidArgument(format!(
                            "unknown option '{}' for info command",
                            s
                        )));
                    }
                    s => {
                        if target.is_some() {
                            return Err(RenvError::InvalidArgument(format!(
                                "unexpected extra path argument '{}'",
                                s
                            )));
                        }
                        target = Some(PathBuf::from(s));
                    }
                }
            }
            let path = target.ok_or_else(|| {
                RenvError::InvalidArgument("missing file path for --info / info".to_string())
            })?;
            Ok(Command::Info { path, json, hash })
        }
        "run" => parse_run_args(&args[1..]),
        other => Err(RenvError::InvalidArgument(format!(
            "unrecognized command '{}'",
            other
        ))),
    }
}

fn parse_run_args(rest: &[String]) -> renv_common::Result<Command> {
    let mut options = NativeRunOptions::default();
    let mut json = false;
    let mut target: Option<PathBuf> = None;
    let mut in_passthrough = false;
    let mut allow_ro: Vec<PathBuf> = Vec::new();
    let mut allow_rw: Vec<PathBuf> = Vec::new();

    let mut i = 0;
    while i < rest.len() {
        let arg = &rest[i];
        if in_passthrough {
            options.args.push(arg.clone());
            i += 1;
            continue;
        }
        match arg.as_str() {
            "--" => in_passthrough = true,
            "--dry-run" => options.dry_run = true,
            "--json" => json = true,
            "--yes" | "-y" | "--confirm" => options.confirmed = true,
            "--capture" => options.capture_output = true,
            "--detach" => options.detach = true,
            "--clear-env" => options.clear_env = true,
            "--no-strip-env" => options.strip_dangerous_env = false,
            "--deny-net" => options.sandbox_policy.network = NetworkPolicy::Deny,
            "--appcontainer" => options.sandbox_policy.try_appcontainer = true,
            "--sandbox" => {
                i += 1;
                let mode_str = rest.get(i).ok_or_else(|| {
                    RenvError::InvalidArgument(
                        "--sandbox requires one of: off, best-effort, strict".to_string(),
                    )
                })?;
                options.sandbox_policy.mode = match mode_str.to_ascii_lowercase().as_str() {
                    "off" | "none" => SandboxMode::Off,
                    "best-effort" | "default" => SandboxMode::BestEffort,
                    "strict" => SandboxMode::Strict,
                    other => {
                        return Err(RenvError::InvalidArgument(format!(
                            "invalid --sandbox mode '{}': expected off, best-effort, or strict",
                            other
                        )));
                    }
                };
            }
            "--allow-ro" => {
                i += 1;
                let p = rest.get(i).ok_or_else(|| {
                    RenvError::InvalidArgument("--allow-ro requires a directory or file path".to_string())
                })?;
                allow_ro.push(PathBuf::from(p));
            }
            "--allow-rw" => {
                i += 1;
                let p = rest.get(i).ok_or_else(|| {
                    RenvError::InvalidArgument("--allow-rw requires a directory or file path".to_string())
                })?;
                allow_rw.push(PathBuf::from(p));
            }
            "--max-mem-mb" => {
                i += 1;
                let val = rest.get(i).ok_or_else(|| {
                    RenvError::InvalidArgument("--max-mem-mb requires a MiB integer".to_string())
                })?;
                let mb: u64 = val.parse().map_err(|_| {
                    RenvError::InvalidArgument(format!("invalid --max-mem-mb value '{}'", val))
                })?;
                options.sandbox_policy.resources.max_memory_bytes = Some(mb.saturating_mul(1024 * 1024));
            }
            "--max-procs" => {
                i += 1;
                let val = rest.get(i).ok_or_else(|| {
                    RenvError::InvalidArgument("--max-procs requires an integer".to_string())
                })?;
                let n: u32 = val.parse().map_err(|_| {
                    RenvError::InvalidArgument(format!("invalid --max-procs value '{}'", val))
                })?;
                options.sandbox_policy.resources.max_processes = Some(n);
            }
            "--max-cpu-secs" => {
                i += 1;
                let val = rest.get(i).ok_or_else(|| {
                    RenvError::InvalidArgument("--max-cpu-secs requires a seconds integer".to_string())
                })?;
                let secs: u64 = val.parse().map_err(|_| {
                    RenvError::InvalidArgument(format!("invalid --max-cpu-secs value '{}'", val))
                })?;
                options.sandbox_policy.resources.max_cpu_time_secs = Some(secs);
            }
            "--args" => {
                i += 1;
                let raw = rest.get(i).ok_or_else(|| {
                    RenvError::InvalidArgument("--args requires a quoted argument string".to_string())
                })?;
                let parsed = split_args_no_shell(raw)?;
                options.args.extend(parsed);
            }
            "--cwd" | "--workdir" => {
                i += 1;
                let dir = rest.get(i).ok_or_else(|| {
                    RenvError::InvalidArgument("--cwd requires a directory path".to_string())
                })?;
                options.working_dir = Some(PathBuf::from(dir));
            }
            "--env" | "-e" => {
                i += 1;
                let pair = rest.get(i).ok_or_else(|| {
                    RenvError::InvalidArgument("--env requires KEY=VALUE".to_string())
                })?;
                let (k, v) = pair.split_once('=').ok_or_else(|| {
                    RenvError::InvalidArgument(format!(
                        "invalid --env '{}': expected KEY=VALUE",
                        pair
                    ))
                })?;
                if k.is_empty() {
                    return Err(RenvError::InvalidArgument(
                        "environment variable name in --env cannot be empty".to_string(),
                    ));
                }
                options.env_vars.push((k.to_string(), v.to_string()));
            }
            "--timeout-ms" => {
                i += 1;
                let val = rest.get(i).ok_or_else(|| {
                    RenvError::InvalidArgument("--timeout-ms requires a millisecond value".to_string())
                })?;
                let ms: u64 = val.parse().map_err(|_| {
                    RenvError::InvalidArgument(format!("invalid --timeout-ms value '{}'", val))
                })?;
                options.timeout_ms = Some(ms);
            }
            s if s.starts_with('-') && target.is_none() => {
                return Err(RenvError::InvalidArgument(format!(
                    "unknown option '{}' for run command",
                    s
                )));
            }
            s if target.is_none() => target = Some(PathBuf::from(s)),
            _ => options.args.push(arg.clone()),
        }
        i += 1;
    }

    if !allow_ro.is_empty() || !allow_rw.is_empty() {
        options.sandbox_policy.filesystem = FilesystemPolicy::Restricted {
            read_only: allow_ro,
            read_write: allow_rw,
        };
    }

    let path = target.ok_or_else(|| {
        RenvError::InvalidArgument("missing application path for `renv run <FILE>`".to_string())
    })?;

    Ok(Command::Run {
        path,
        options,
        json,
    })
}

fn parse_json_only(rest: &[String], cmd: &str) -> renv_common::Result<bool> {
    let mut json = false;
    for arg in rest {
        match arg.as_str() {
            "--json" => json = true,
            other => {
                return Err(RenvError::InvalidArgument(format!(
                    "unexpected option '{}' for {} command",
                    other, cmd
                )));
            }
        }
    }
    Ok(json)
}

fn print_help() {
    println!(
        "\
Renv {VERSION} — Universal Application Runtime (R2 Security Hardening & Compatibility Backend)
Run Anything, Naturally.

USAGE:
  renv run <FILE> [RUN_OPTIONS] [-- <ARGS>...]
  renv --info <FILE> [--json] [--hash]
  renv diagnose <FILE> [--json]
  renv sandbox [--json]
  renv adapters [--json]
  renv runtimes [--no-cache] [--json]
  renv runtime-info <NAME> [--json]
  renv processes [--json]
  renv terminate <PID> [--force | --graceful-only] [--grace-ms <MS>] [--json]
  renv --host [--json]
  renv modules [--json]
  renv --version
  renv --help

COMMANDS:
  run <FILE>            Validate, confirm, sandbox, and execute a verified native
                        or compatibility-backed application (Linux x86_64 Wine).
  --info, info <FILE>   Inspect real binary contents, format, architecture,
                        imports, trust posture, and 5-state planner classification.
  diagnose <FILE>       Inspect missing shared libraries, runtime gaps, arch/ABI
                        mismatches, permissions, and configuration errors.
  sandbox               Probe live OS sandbox mechanisms and security limitations.
  adapters              List Phase 4 compatibility adapters (Wine, Proton, QEMU,
                        FEX, Box64, Box86, Android) and live verification state.
  runtimes              Discover and operationally verify host runtimes in parallel
                        with validated caching (`--no-cache` forces fresh probe).
  runtime-info <NAME>   Inspect detailed verification status for one runtime.
  processes             List Renv-tracked processes with live OS liveness & sandbox.
  terminate <PID>       Gracefully shut down (or forcefully terminate) a tracked PID
                        with OS identity verification against PID reuse.
  --host, host          Display host OS, CPU architecture, ABI, and PATH tools.
  --modules, modules    List compatibility modules and implementation status.

RUN OPTIONS:
  --sandbox <MODE>      Sandbox mode: off | best-effort (default) | strict.
  --deny-net            Deny network access inside the sandbox.
  --allow-ro <PATH>     Restrict filesystem and grant read-only path (repeatable).
  --allow-rw <PATH>     Restrict filesystem and grant read-write path (repeatable).
  --max-mem-mb <MB>     Enforce per-process memory limit in MiB.
  --max-procs <N>       Enforce active process limit (fork-bomb guard).
  --max-cpu-secs <S>    Enforce CPU time limit in seconds.
  --appcontainer        Attempt Windows AppContainer isolation when available.
  --dry-run             Validate execution plan without spawning a process.
  --args \"...\"          Tokenize arguments without shell interpolation.
  --cwd <DIR>           Set process working directory.
  --env <KEY=VALUE>     Set environment variable (repeatable).
  --clear-env           Clear inherited environment before applying --env.
  --no-strip-env        Disable stripping of dangerous loader env vars.
  --capture             Capture stdout and stderr safely (bounded).
  --detach              Launch process non-blocking in background and track PID.
  --timeout-ms <MS>     Terminate process if still running after timeout.
  -y, --yes             Explicitly confirm executing an untrusted/unverified app.
  --json                Emit machine-readable JSON output."
    );
}
