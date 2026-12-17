#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
//! `meshlet-relay-agent`: standalone ADR-018 relay data-plane daemon.
//!
//! Usage: `meshlet-relay-agent <relay-agent.toml>`
//!
//! The Controller never operates this host's kernel: this process pulls its
//! own [`meshlet_domain::networking::relay::RelayPlan`] with an `mlr_` Bearer
//! credential, reconciles the local WireGuard interface, verifies the kernel
//! read-back, and posts an apply receipt with per-peer handshake ages.

use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use meshlet_agent::instance_lock;
use meshlet_agent::relay_agent::{build_relay_backend, RelayAgent};
use meshlet_config::RelayAgentConfig;

#[cfg(all(windows, not(debug_assertions)))]
fn attach_parent_console() -> bool {
    use windows_sys::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
    // SAFETY: called once at process startup with the documented constant.
    unsafe { AttachConsole(ATTACH_PARENT_PROCESS) != 0 }
}

fn init_logging(state_dir: &str) {
    let log_dir = Path::new(state_dir).join("logs");
    if std::fs::create_dir_all(&log_dir).is_ok() {
        let file_appender = tracing_appender::rolling::daily(&log_dir, "meshlet-relay-agent.log");
        let (log_writer, log_guard) = tracing_appender::non_blocking(file_appender);
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| "info".into()),
            )
            .with_writer(log_writer)
            .with_ansi(false)
            .init();
        std::mem::forget(log_guard);
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| "info".into()),
            )
            .init();
    }
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let Some(first) = args.next() else {
        return Err("usage: meshlet-relay-agent <relay-agent.toml>".into());
    };
    let config = RelayAgentConfig::load_from_file(Path::new(&first))
        .map_err(|e| format!("invalid config {first}: {e}"))?;
    init_logging(&config.state_dir);
    tracing::info!(
        version = meshlet_domain::build_version(),
        server_url = %config.server_url,
        state_dir = %config.state_dir,
        interface = %config.interface,
        poll_interval_secs = config.poll_interval_secs,
        "relay-agent starting"
    );

    let state_dir = Path::new(&config.state_dir);
    let _lock = instance_lock::try_acquire(state_dir).map_err(|e| {
        format!(
            "acquire relay-agent instance lock in {}: {e}",
            state_dir.display()
        )
    })?;

    // ADR-010: the private key is read locally and injected into the kernel;
    // it never travels to or from the Controller. An empty key file is an
    // explicit error, never treated as "keep existing key" on a relay.
    let private_key = match &config.private_key_file {
        Some(path) => {
            let raw = std::fs::read_to_string(path)
                .map_err(|e| format!("read private_key_file {path}: {e}"))?;
            let key = raw.trim().to_string();
            if key.is_empty() {
                return Err(format!("private_key_file {path} is empty"));
            }
            Some(key)
        }
        None => None,
    };

    let backend = build_relay_backend(&config)?;
    let agent = RelayAgent::new(config, private_key, backend)?;
    let shutdown = Arc::new(AtomicBool::new(false));
    agent.run_until(Some(Arc::clone(&shutdown)));
    Ok(())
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
                println!("Usage: meshlet-relay-agent <relay-agent.toml>");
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
