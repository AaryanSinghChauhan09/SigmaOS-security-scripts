#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! sigmaos-sudolint — sudoers security linter.
//!
//! Usage:
//!   sigmaos-sudolint lint <file> [file...]
//!   sigmaos-sudolint check            # lint /etc/sudoers + sudoers.d
//!   sigmaos-sudolint syntax <file>    # visudo -c backend
//!
//! Env SIGMAOS_SUDOERS, SIGMAOS_SUDOERS_D, SIGMAOS_VISUDO override paths.

use security_scripts as lib;
use std::io::Read;
use std::process::{Command, ExitCode};

fn usage() -> ! {
    eprintln!("usage: sigmaos-sudolint <lint|check|syntax> [files...]");
    std::process::exit(2);
}

fn read_file(path: &str) -> Result<String, String> {
    let mut buf = String::new();
    std::fs::File::open(path)
        .and_then(|mut f| f.read_to_string(&mut buf))
        .map_err(|e| format!("read {path}: {e}"))?;
    Ok(buf)
}

fn lint_file(path: &str, findings: &mut usize) -> bool {
    match read_file(path) {
        Ok(text) => {
            let report = lib::lint(&text);
            let local = report.findings.len();
            *findings += local;
            if local == 0 {
                println!("{path}: clean ({} rules)", report.rules.len());
            } else {
                println!("{path}: {} finding(s)", local);
                for f in &report.findings {
                    println!("  line {:<4} {}", f.line_no, f.risk);
                    println!("           {}", f.text);
                }
            }
            true
        }
        Err(e) => {
            eprintln!("{e}");
            false
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        usage();
    }
    match args[1].as_str() {
        "lint" => {
            if args.len() < 3 {
                usage();
            }
            let mut findings = 0;
            let mut ok = true;
            for f in &args[2..] {
                ok &= lint_file(f, &mut findings);
            }
            eprintln!("{findings} total finding(s)");
            if findings > 0 || !ok {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        "check" => {
            let sudoers =
                std::env::var("SIGMAOS_SUDOERS").unwrap_or_else(|_| "/etc/sudoers".into());
            let d = std::env::var("SIGMAOS_SUDOERS_D").unwrap_or_else(|_| "/etc/sudoers.d".into());
            let mut findings = 0;
            let mut ok = lint_file(&sudoers, &mut findings);
            if let Ok(rd) = std::fs::read_dir(&d) {
                let mut files: Vec<_> = rd
                    .filter_map(|e| e.ok())
                    .map(|e| e.path().display().to_string())
                    .filter(|p| !p.ends_with("README"))
                    .collect();
                files.sort();
                for f in files {
                    ok &= lint_file(&f, &mut findings);
                }
            }
            eprintln!("{findings} total finding(s)");
            if findings > 0 || !ok {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        "syntax" => {
            let visudo =
                std::env::var("SIGMAOS_VISUDO").unwrap_or_else(|_| "/usr/sbin/visudo".into());
            let files: Vec<&str> = if args.len() > 2 {
                args[2..].iter().map(|s| s.as_str()).collect()
            } else {
                vec!["/etc/sudoers"]
            };
            let mut code = ExitCode::SUCCESS;
            for f in files {
                let out = Command::new(&visudo).args(["-c", "-f", f]).output();
                match out {
                    Ok(o) => {
                        print!("{}", String::from_utf8_lossy(&o.stdout));
                        eprint!("{}", String::from_utf8_lossy(&o.stderr));
                        if !o.status.success() {
                            code = ExitCode::FAILURE;
                        }
                    }
                    Err(e) => {
                        eprintln!("{visudo}: {e}");
                        code = ExitCode::FAILURE;
                    }
                }
            }
            code
        }
        _ => usage(),
    }
}
