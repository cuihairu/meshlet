#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
//! meshlet-agent executable entry point ([ADR-007](../../docs/decisions/adr-007-linux-network-backend.md)).
//!
//! Business logic lives in the library layer ([`meshlet_agent`]): this file only enforces **startup discipline** - read config,
//! validate dataplane preconditions (keep hands off the kernel when all is off by default), **take the single-instance lock**
//! ([`meshlet_agent::instance_lock`], exit if already locked so two processes never fight over the same
//! device identity), inject this machine's private key (ADR-010), then enter the reconcile loop.
//!
//! Dataplane discipline: the agent only consumes structured config objects sent by the server (§16.4),
//! and **never executes any shell command delivered by the server**.

use meshlet_agent::runner;

/// TRAY-TF-01: if a release build stays in the CONSOLE subsystem and is launched by Task Scheduler / a startup chain,
/// Windows attaches a terminal host process - that is exactly the "first run pops a terminal, then it flashes and exits"
/// users see (field evidence on imac: a resident Windows Terminal window, subsys=3 confirmed).
/// Once release switches to the GUI subsystem, logs must reattach to the parent console to keep landing on disk.
#[cfg(all(windows, not(debug_assertions)))]
fn attach_parent_console() -> bool {
    use windows_sys::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
    // SAFETY: called once at process startup; the argument is the documented parent-console handle constant;
    // failure only means there is no parent console to attach (Explorer double-click, S4U session), with no side effects.
    unsafe { AttachConsole(ATTACH_PARENT_PROCESS) != 0 }
}

fn main() -> std::process::ExitCode {
    #[cfg(all(windows, not(debug_assertions)))]
    attach_parent_console();

    // Handle `--version`/`--help` first so they are not mistaken for a config path and error out
    // (field acceptance NIGHTLY-MSI-1 caught: `meshlet-agent --help` used to exit 1).
    if let Some(flag) = std::env::args().nth(1).as_deref() {
        match flag {
            "--version" | "-V" => {
                println!("meshlet-agent {}", meshlet_domain::build_version());
                return std::process::ExitCode::SUCCESS;
            }
            "--help" | "-h" => {
                println!("meshlet-agent {}", meshlet_domain::build_version());
                println!();
                println!("Usage: meshlet-agent [--service] [agent.toml]");
                println!("       meshlet-agent --init-config <path> --server-url <url> --state-dir <dir> [options]");
                return std::process::ExitCode::SUCCESS;
            }
            // The agent generates and owns its own config file; installers pass
            // launch parameters only and never write TOML themselves.
            "--register-device" => {
                let Some(path) = std::env::args().nth(2) else {
                    return std::process::ExitCode::FAILURE;
                };
                return match meshlet_agent::init_config::register_from_stdin(&path) {
                    Ok(public_key) => {
                        println!("{public_key}");
                        std::process::ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        std::process::ExitCode::FAILURE
                    }
                };
            }
            "--init-config" => {
                use meshlet_agent::init_config::{init_config, parse_init_args, InitOutcome};
                let argv: Vec<String> = std::env::args().skip(1).collect();
                return match parse_init_args(&argv)
                    .and_then(|(path, opts)| init_config(&path, &opts))
                {
                    Ok(outcome) => {
                        let action = match outcome {
                            InitOutcome::Created => "created",
                            InitOutcome::Preserved => "preserved existing",
                            InitOutcome::Relocated => "relocated existing paths",
                        };
                        println!("meshlet-agent: {action} agent config");
                        std::process::ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("meshlet-agent: {e}");
                        std::process::ExitCode::FAILURE
                    }
                };
            }
            _ => {}
        }
    }

    // Opt-in Windows service mode. SCM requires StartServiceCtrlDispatcherW to
    // be called from the main thread before any other work, so this check must
    // come first. Default launches (HKCU Run / schtasks) never pass --service.
    #[cfg(windows)]
    if std::env::args().any(|arg| arg == "--service") {
        return match meshlet_agent::service_mode::run() {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("meshlet-agent: {e}");
                std::process::ExitCode::FAILURE
            }
        };
    }

    // Normal path: share the exact same startup sequence as service mode.
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config_path = args.into_iter().next();
    match runner::run(config_path, None, || {}) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("meshlet-agent: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
