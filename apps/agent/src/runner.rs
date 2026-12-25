//! Shared agent startup sequence.
//!
//! Both the normal console entry point and the Windows SCM service host call
//! this one function, so the two launch modes cannot drift apart on logging,
//! IPC handoff, the single-instance lock or credential resolution. The only
//! difference is the optional shutdown flag (SCM STOP) and an `on_ready`
//! callback used to report SERVICE_RUNNING at the correct point.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use meshlet_config::AgentConfig;

use crate::{read_private_key, resolve_device_token, Agent};

/// Load configuration from an optional TOML path (no argument = defaults).
pub fn load_config(path: Option<&str>) -> Result<AgentConfig, String> {
    let Some(path) = path else {
        return Ok(AgentConfig::default());
    };
    let raw = std::fs::read_to_string(path).map_err(|e| format!("read config {path}: {e}"))?;
    AgentConfig::from_toml(&raw).map_err(|e| format!("invalid config: {e}"))
}

/// Dual logging: stdout plus daily rolling files under `<state_dir>/logs/`.
/// Services have no console receiver, so the file sink is the durable surface.
fn init_logging(config: &AgentConfig) {
    let log_dir = PathBuf::from(&config.state_dir).join("logs");
    if std::fs::create_dir_all(&log_dir).is_ok() {
        let file_appender = tracing_appender::rolling::daily(&log_dir, "meshlet-agent.log");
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

/// Wait for an SCM STOP while no reconcile loop is running (dataplane-off
/// status-only mode). Keeps the local IPC guard alive so tray clients still
/// have an honest endpoint until the service is stopped.
fn wait_for_shutdown(flag: &AtomicBool) {
    while !flag.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Run the full startup sequence and reconcile loop.
///
/// - `shutdown = None`: normal path; the loop never returns.
/// - `shutdown = Some(flag)`: SCM path; the loop exits promptly when the flag
///   is set so the instance lock and IPC endpoint are released cleanly.
/// - `on_ready` fires once, after all startup work and immediately before the
///   loop, letting the service host report SERVICE_RUNNING only when the agent
///   is actually about to reconcile.
pub fn run<F: FnOnce()>(
    config_path: Option<String>,
    shutdown: Option<Arc<AtomicBool>>,
    on_ready: F,
) -> Result<(), String> {
    let config = load_config(config_path.as_deref())?;
    init_logging(&config);

    let state_dir = PathBuf::from(&config.state_dir);
    tracing::info!(version = meshlet_domain::build_version(), "agent starting");
    tracing::info!(
        server_url = %config.server_url,
        state_dir = %config.state_dir,
        dataplane_enabled = config.dataplane.enabled,
        interface = %config.dataplane.interface,
        poll_interval_secs = config.dataplane.poll_interval_secs,
        "agent config loaded"
    );

    // Dataplane off by default: do not touch the kernel, only report status (§16.4).
    // SCM hosting must still report SERVICE_RUNNING and keep the local IPC
    // endpoint available until STOP; the plain CLI keeps its old one-shot exit.
    if !config.dataplane.enabled {
        let _local_ipc = log_local_ipc_start(crate::local_ipc::start(
            &state_dir,
            &config.dataplane.interface,
        ));
        tracing::info!("dataplane disabled: agent does not touch the kernel (see ADR-007)");
        on_ready();
        if let Some(flag) = shutdown {
            wait_for_shutdown(&flag);
        }
        return Ok(());
    }

    let lock_display = crate::instance_lock::lock_path(&state_dir)
        .display()
        .to_string();
    let _instance_lock = match crate::instance_lock::try_acquire(&state_dir) {
        Ok(lock) => lock,
        Err(e) => {
            if e.kind() == std::io::ErrorKind::WouldBlock {
                return Err(format!(
                    "another instance is already running (lock {lock_display} held); stop the other meshlet-agent before starting a new one"
                ));
            }
            return Err(format!(
                "cannot acquire {lock_display} ({e}); refusing to start while another instance cannot be ruled out"
            ));
        }
    };
    tracing::info!(instance_lock = %lock_display, "single-instance lock held");

    let config = resolve_device_token(config)?;
    let private_key = read_private_key(&config.dataplane)?;
    let mut agent = match Agent::new(config, private_key) {
        Ok(agent) => agent,
        Err(e) => {
            tracing::error!(error = %e, "agent startup failed");
            return Err(e);
        }
    };

    // Pre-warm the in-memory doctor before the IPC endpoint opens so the
    // first `doctor_check` / tray health panel has a real report.
    agent.observe_doctor();
    let _local_ipc = log_local_ipc_start(crate::local_ipc::start_with_backend(
        &state_dir,
        agent.local_ipc_backend(),
        agent.status_cache(),
        agent.versions_cache(),
        agent.doctor_runtime(),
        agent.host_info_cache(),
    ));
    on_ready();
    match shutdown {
        Some(flag) => agent.run_until(flag),
        None => agent.run(),
    }
    Ok(())
}

fn log_local_ipc_start(
    result: Result<meshlet_local_ipc::Server, String>,
) -> Option<meshlet_local_ipc::Server> {
    match result {
        Ok(server) => {
            tracing::info!(socket = %server.socket_path().display(), "local IPC listening");
            Some(server)
        }
        Err(error) => {
            tracing::warn!(%error, "local IPC unavailable; local clients will fall back to state files");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_config_without_path_uses_defaults() {
        let config = load_config(None).expect("defaults must load");
        assert!(
            !config.dataplane.enabled,
            "dataplane stays off by default (ADR-007)"
        );
    }

    #[test]
    fn load_config_rejects_a_missing_file() {
        assert!(load_config(Some("definitely-not-a-real-meshlet-config.toml")).is_err());
    }

    #[test]
    fn a_pre_set_shutdown_flag_returns_immediately() {
        let flag = AtomicBool::new(true);
        wait_for_shutdown(&flag);
    }
}
