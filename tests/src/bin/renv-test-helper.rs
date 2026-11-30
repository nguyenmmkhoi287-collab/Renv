//! Safe, deterministic, cross-platform native test binary used exclusively by Renv's
//! automated execution, security verification, sandbox enforcement, Wine compatibility,
//! and benchmark suites.

use std::env;
use std::fs;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, ExitCode, Stdio};
use std::thread;
use std::time::Duration;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut exit_code: u8 = 0;
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "--noop" => return ExitCode::SUCCESS,
            "--marker" => {
                i += 1;
                if let Some(m) = args.get(i) {
                    println!("MARKER:{}", m);
                }
            }
            "--check-pid" => {
                println!("PID:{}", std::process::id());
            }
            "--check-linux-ns" => {
                #[cfg(target_os = "linux")]
                {
                    for ns in ["pid", "ipc", "uts", "net"] {
                        if let Ok(link) = fs::read_link(format!("/proc/self/ns/{}", ns)) {
                            println!("NS:{}:{}", ns, link.display());
                        }
                    }
                }
            }
            "--burn-cpu-secs" => {
                i += 1;
                let secs: u64 = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(3);
                let deadline = std::time::Instant::now() + Duration::from_secs(secs);
                let mut acc: u64 = 1;
                while std::time::Instant::now() < deadline {
                    for _ in 0..500_000u32 {
                        acc = std::hint::black_box(
                            acc.wrapping_mul(6364136223846793005).wrapping_add(1),
                        );
                    }
                }
                println!("CPU_DONE:{}", acc);
            }
            "--exit" => {
                i += 1;
                if let Some(code_str) = args.get(i) {
                    exit_code = code_str.parse::<u8>().unwrap_or(1);
                }
            }
            "--stdout" => {
                i += 1;
                if let Some(text) = args.get(i) {
                    println!("{}", text);
                }
            }
            "--stderr" => {
                i += 1;
                if let Some(text) = args.get(i) {
                    eprintln!("{}", text);
                }
            }
            "--echo-cwd" => {
                if let Ok(cwd) = env::current_dir() {
                    println!("CWD:{}", cwd.display());
                }
            }
            "--echo-env" => {
                i += 1;
                if let Some(name) = args.get(i) {
                    match env::var(name) {
                        Ok(val) => println!("ENV:{}={}", name, val),
                        Err(_) => println!("ENV:{}=<UNSET>", name),
                    }
                }
            }
            "--echo-args" => {
                for remaining in &args[i + 1..] {
                    println!("ARG:{}", remaining);
                }
                break;
            }
            "--sleep-ms" => {
                i += 1;
                let ms: u64 = args
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(100);
                println!("READY:{}", std::process::id());
                let _ = io::stdout().flush();
                thread::sleep(Duration::from_millis(ms));
            }
            "--spawn-child-sleep" => {
                i += 1;
                let ms = args.get(i).cloned().unwrap_or_else(|| "50".to_string());
                let exe = match env::current_exe() {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("SPAWN_FAILED:current_exe:{}", e);
                        return ExitCode::from(77);
                    }
                };
                match Command::new(&exe)
                    .args(["--sleep-ms", &ms])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                {
                    Ok(mut child) => {
                        println!("CHILD_PID:{}", child.id());
                        let _ = io::stdout().flush();
                        let _ = child.wait();
                    }
                    Err(e) => {
                        eprintln!("SPAWN_FAILED:{}", e);
                        return ExitCode::from(77);
                    }
                }
            }
            "--spawn-child-record" => {
                // Sleeps `delay_ms`, then attempts spawning a child and writes outcome to `out_file`.
                // Used to verify detached processes retain Job Object ActiveProcessLimit after parent closes handle.
                i += 1;
                let delay_ms: u64 = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(150);
                i += 1;
                let out_file = args.get(i).cloned().unwrap_or_default();
                thread::sleep(Duration::from_millis(delay_ms));
                let exe = match env::current_exe() {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = fs::write(&out_file, format!("ERR:{}", e));
                        return ExitCode::from(77);
                    }
                };
                match Command::new(&exe)
                    .arg("--noop")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                {
                    Ok(st) => {
                        let _ = fs::write(&out_file, format!("SPAWN_OK:{:?}", st.code()));
                    }
                    Err(e) => {
                        let _ = fs::write(&out_file, format!("SPAWN_BLOCKED:{}", e));
                        return ExitCode::from(77);
                    }
                }
            }
            "--try-breakaway" => {
                // Windows Job Object escape probe: attempts CREATE_BREAKAWAY_FROM_JOB (0x01000000).
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
                    let exe = match env::current_exe() {
                        Ok(p) => p,
                        Err(e) => {
                            eprintln!("BREAKAWAY_FAILED:current_exe:{}", e);
                            return ExitCode::from(82);
                        }
                    };
                    match Command::new(&exe)
                        .arg("--noop")
                        .creation_flags(CREATE_BREAKAWAY_FROM_JOB)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                    {
                        Ok(mut c) => {
                            let _ = c.wait();
                            println!("BREAKAWAY_ALLOWED");
                        }
                        Err(e) => {
                            eprintln!("BREAKAWAY_DENIED:{}", e);
                            return ExitCode::from(82);
                        }
                    }
                }
                #[cfg(not(windows))]
                {
                    println!("BREAKAWAY_NA");
                }
            }
            "--check-linux-sec" => {
                #[cfg(target_os = "linux")]
                {
                    if let Ok(status) = fs::read_to_string("/proc/self/status") {
                        for line in status.lines() {
                            if line.starts_with("NoNewPrivs:") || line.starts_with("Seccomp:") {
                                println!("{}", line.trim());
                            }
                        }
                    }
                }
            }
            "--alloc-mb" => {
                i += 1;
                let mb: usize = args
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(64);
                let bytes = mb.saturating_mul(1024 * 1024);
                let mut buf: Vec<u8> = Vec::new();
                if let Err(e) = buf.try_reserve_exact(bytes) {
                    eprintln!("ALLOC_FAILED:{}", e);
                    return ExitCode::from(78);
                }
                buf.resize(bytes, 0xA5);
                let mut checksum: u64 = 0;
                for idx in (0..buf.len()).step_by(4096) {
                    buf[idx] = (idx & 0xFF) as u8;
                    checksum = checksum.wrapping_add(buf[idx] as u64);
                }
                println!("ALLOC_OK:{}:{}", mb, checksum);
            }
            "--write-file" => {
                i += 1;
                let path = args.get(i).cloned().unwrap_or_default();
                i += 1;
                let content = args.get(i).cloned().unwrap_or_default();
                match fs::write(&path, content.as_bytes()) {
                    Ok(()) => println!("WRITE_OK:{}", path),
                    Err(e) => {
                        eprintln!("WRITE_FAILED:{}", e);
                        return ExitCode::from(79);
                    }
                }
            }
            "--read-file" => {
                i += 1;
                let path = args.get(i).cloned().unwrap_or_default();
                match fs::read_to_string(&path) {
                    Ok(text) => println!("READ_OK:{}", text.trim()),
                    Err(e) => {
                        eprintln!("READ_FAILED:{}", e);
                        return ExitCode::from(80);
                    }
                }
            }
            "--tcp-connect" => {
                i += 1;
                let raw = args.get(i).cloned().unwrap_or_default();
                match raw.parse::<SocketAddr>() {
                    Ok(addr) => match TcpStream::connect_timeout(&addr, Duration::from_millis(400)) {
                        Ok(_) => println!("NET_OK:{}", raw),
                        Err(e) => {
                            eprintln!("NET_FAILED:{}", e);
                            return ExitCode::from(81);
                        }
                    },
                    Err(e) => {
                        eprintln!("NET_FAILED:invalid_addr:{}", e);
                        return ExitCode::from(81);
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }

    let _ = io::stdout().flush();
    let _ = io::stderr().flush();
    ExitCode::from(exit_code)
}
