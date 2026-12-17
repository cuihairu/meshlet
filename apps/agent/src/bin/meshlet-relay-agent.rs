#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
//! `meshlet-relay-agent`: standalone ADR-018 relay data-plane daemon.
//!
//! Usage: `meshlet-relay-agent <relay-agent.toml>`
//!
//! The Controller never operates this host's kernel: this process pulls its
//! own [`meshlet_domain::networking::relay::RelayPlan`] with an `mlr_` Bearer
//! credential, reconciles the local WireGuard interface, verifies the kernel
//! read-back, and posts an apply receipt with per-peer handshake ages.

use meshlet_agent::relay_agent;

#[cfg(all(windows, not(debug_assertions)))]
fn attach_parent_console() -> bool {
    use windows_sys::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
    // SAFETY: called once at process startup with the documented constant.
    unsafe { AttachConsole(ATTACH_PARENT_PROCESS) != 0 }
}

fn run() -> Result<(), String> {
    #[cfg(windows)]
    if std::env::args().any(|arg| arg == "--service") {
        return meshlet_agent::service_mode::run_relay();
    }
    let config_path = std::env::args().nth(1);
    relay_agent::run(config_path, None, || {})
}

fn main() -> std::process::ExitCode {
    #[cfg(all(windows, not(debug_assertions)))]
    attach_parent_console();

    if let Some(flag) = std::env::args().nth(1).as_deref() {
        match flag {
            "--version" | "-V" => {
                println!("meshlet-relay-agent {}", meshlet_domain::build_version());
                return std::process::ExitCode::SUCCESS;
            }
            "--help" | "-h" => {
                println!("meshlet-relay-agent {}", meshlet_domain::build_version());
                println!();
                println!("Usage: meshlet-relay-agent [--service] [relay-agent.toml]");
                return std::process::ExitCode::SUCCESS;
            }
            _ => {}
        }
    }
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("meshlet-relay-agent: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
