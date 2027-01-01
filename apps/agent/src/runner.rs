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
fn wait_for_shutdown(flag: Option<&AtomicBool>) {
    let Some(flag) = flag else {
        // No stop mechanism (a foreground agent): there is nothing to wait for.
        return;
    };
    while !flag.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn awaiting_registration(config: &AgentConfig) -> bool {
    let missing = |token: &Option<String>| token.as_deref().unwrap_or("").trim().is_empty();
    missing(&config.device_token)
        && missing(&config.bootstrap_token)
        && matches!(
            crate::bootstrap::device_token_path(&config.state_dir).try_exists(),
            Ok(false)
        )
}

fn service_defaults(config: &mut AgentConfig) {
    if config
        .device_name
        .as_deref()
        .unwrap_or_default()
        .trim()
        .is_empty()
    {
        config.device_name = crate::ssh_sync::local_hostname();
    }
    // A server-specified endpoint or plan hub_port still takes precedence.
    if config.dataplane.hub_endpoints().is_empty() {
        if let Ok(url) = url::Url::parse(&config.server_url) {
            config.dataplane.hub_endpoint = url.host_str().map(|host| format!("{host}:51820"));
        }
    }
}

/// A never-stopped flag: a foreground agent has no stop request, and the wait
/// loop must still have something to poll.
static NO_SHUTDOWN: AtomicBool = AtomicBool::new(false);

fn wait_for_approval(
    config: &AgentConfig,
    shutdown: Option<&AtomicBool>,
    cache: &crate::tray::StatusCache,
) -> bool {
    use crate::bootstrap::Enrollment;
    use crate::tray::{TrayState, TrayStatus};
    let mut delay = 5;
    let publish = |tooltip: String| {
        cache.publish(&TrayStatus {
            state: TrayState::Offline,
            tooltip,
            details: Vec::new(),
            accessible_name: "Meshlet offline: registering",
        })
    };
    publish("正在向控制中心提交设备申请 / Registering device".into());
    // `None` shutdown (a foreground agent) means "no one is stopping this", so the
    // loop simply never sees a stop request.
    let shutdown_flag = shutdown.unwrap_or(&NO_SHUTDOWN);
    let stopped = || shutdown_flag.load(Ordering::SeqCst);
    while !stopped() {
        match crate::bootstrap::automatic_registration(config) {
            Ok(Enrollment::Active) => return true,
            Ok(Enrollment::Denied) => {
                publish("管理员已拒绝此申请，请联系管理员 / Registration denied".into());
                wait_for_shutdown(shutdown);
                return false;
            }
            Ok(Enrollment::Pending {
                request_id,
                public_key,
            }) => {
                publish(format!(
                    "等待管理员审批 / Pending approval · {request_id} · {public_key}"
                ));
                delay = 10;
            }
            Err(error) => {
                tracing::warn!(%error,"automatic registration unavailable; will retry");
                publish(format!(
                    "自动注册暂未成功，{delay} 秒后重试 / Registration retry in {delay}s"
                ));
            }
        }
        for _ in 0..delay * 5 {
            if stopped() {
                return false;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        delay = (delay * 2).min(120);
    }
    false
}

/// Retry credential resolution while the service stays up.
///
/// A control center that is unreachable at boot (fresh install while the hub
/// is down or restarting) must not turn `Start-Service` into a failure: the
/// caller reports SERVICE_RUNNING and opens the status IPC first, then this
/// loop publishes the retry state to the tray and keeps trying until SCM STOP.
fn resolve_credential_or_wait(
    config: AgentConfig,
    shutdown: &AtomicBool,
    cache: &crate::tray::StatusCache,
) -> Option<AgentConfig> {
    use crate::tray::{TrayState, TrayStatus};
    let mut delay = 5;
    loop {
        if shutdown.load(Ordering::SeqCst) {
            return None;
        }
        cache.publish(&TrayStatus {
            state: TrayState::Offline,
            tooltip: format!("控制中心暂不可达，{delay} 秒后重试 / Registration retry in {delay}s"),
            details: Vec::new(),
            accessible_name: "Meshlet offline: registering",
        });
        for _ in 0..delay * 5 {
            if shutdown.load(Ordering::SeqCst) {
                return None;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        match resolve_device_token(config.clone()) {
            Ok(resolved) => return Some(resolved),
            Err(error) => {
                tracing::warn!(%error, "credential resolution failed; will retry");
                delay = (delay * 2).min(120);
            }
        }
    }
}

/// Run the full startup sequence and reconcile loop.
///
/// - `shutdown = None`: normal path; the loop never returns.
/// - `shutdown = Some(flag)`: SCM path; the loop exits promptly when the flag
///   is set so the instance lock and IPC endpoint are released cleanly.
/// - `on_ready` fires once, after all startup work and immediately before the
///   loop, letting the service host report SERVICE_RUNNING only when the agent
///   is actually about to reconcile (or, when the control center is currently
///   unreachable, as soon as the status-only IPC endpoint is up so installers
///   and `Start-Service` see an honest Running service while registration
///   retries in the background).
pub fn run<F: FnOnce()>(
    config_path: Option<String>,
    shutdown: Option<Arc<AtomicBool>>,
    on_ready: F,
) -> Result<(), String> {
    let mut config = load_config(config_path.as_deref())?;
    if shutdown.is_some() {
        service_defaults(&mut config);
    }
    let mut on_ready = Some(on_ready);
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
        on_ready.take().expect("first ready")();
        if let Some(flag) = shutdown {
            wait_for_shutdown(Some(&flag));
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

    // Keep local diagnostics available during approval, then replace the
    // temporary IPC server with the live backend without restarting SCM.
    //
    // This is not a service-only path: an unattended agent has no way to hand
    // its operator a temporary credential, so every path without a credential
    // (service *or* foreground) must be able to auto-enroll and wait.
    if awaiting_registration(&config) {
        let cache = crate::tray::StatusCache::default();
        let _ipc = crate::local_ipc::start_with_status(
            &state_dir,
            &config.dataplane.interface,
            cache.clone(),
        )?;
        on_ready.take().expect("first ready")();
        let flag = shutdown.as_ref().map(|arc| arc.as_ref());
        if !wait_for_approval(&config, flag, &cache) {
            return Ok(());
        }
        // Approved (Enrollment::Active): fall through to the normal run loop,
        // which resolves the credential saved by the registration above.
    }

    // The control center may be unreachable at boot (fresh install while the
    // hub is down): a service reports SERVICE_RUNNING with the status-only IPC
    // above and keeps retrying instead of failing `Start-Service`; a foreground
    // agent keeps the historical fail-fast semantics.
    let config = match resolve_device_token(config.clone()) {
        Ok(resolved) => resolved,
        Err(first_error) => {
            let Some(shutdown_flag) = shutdown.as_ref().map(|arc| arc.as_ref()) else {
                return Err(first_error);
            };
            tracing::warn!(
                error = %first_error,
                "control center unreachable at boot; serving status while registration retries"
            );
            let cache = crate::tray::StatusCache::default();
            let _ipc = crate::local_ipc::start_with_status(
                &state_dir,
                &config.dataplane.interface,
                cache.clone(),
            )?;
            if let Some(ready) = on_ready.take() {
                ready();
            }
            let Some(resolved) = resolve_credential_or_wait(config, shutdown_flag, &cache) else {
                return Ok(());
            };
            resolved
        }
    };
    let private_key = read_private_key(&config.dataplane)?;
    let mut agent = match Agent::new(config, private_key) {
        Ok(agent) => agent,
        Err(e) => {
            tracing::error!(error = %e, "agent startup failed");
            return Err(e);
        }
    };

    // Only trust the administrator's config directory, never the user-writable
    // tray state directory or IPC messages, for local proxy targets.
    if let Some(path) = &config_path {
        agent.start_local_proxies(
            PathBuf::from(path).with_file_name(meshlet_publish::proxy::PROXY_FILE),
        );
    }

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
    if let Some(ready) = on_ready {
        ready();
    }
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
    fn only_an_unclaimed_config_can_wait_for_registration() {
        let dir = std::env::temp_dir().join(format!("meshlet-unclaimed-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let mut config = AgentConfig {
            state_dir: dir.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let key = dir.join("agent.key");
        config.dataplane.private_key_file = Some(key.to_string_lossy().into_owned());
        assert!(awaiting_registration(&config));
        config.bootstrap_token = Some("bootstrap".into());
        assert!(!awaiting_registration(&config));
        config.bootstrap_token = None;
        config.device_token = Some("device".into());
        assert!(!awaiting_registration(&config));
        config.device_token = None;
        std::fs::write(&key, "test").unwrap();
        // A failed first request leaves the key for a safe retry.
        assert!(awaiting_registration(&config));
        std::fs::remove_file(key).unwrap();
        std::fs::write(dir.join("device_token"), "test").unwrap();
        assert!(!awaiting_registration(&config));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn service_infers_hub_without_overriding_explicit_endpoint() {
        let mut config = AgentConfig {
            server_url: "https://mesh.example:8443/".into(),
            ..Default::default()
        };
        service_defaults(&mut config);
        assert_eq!(
            config.dataplane.hub_endpoint.as_deref(),
            Some("mesh.example:51820")
        );
        config.dataplane.hub_endpoint = Some("custom.example:1234".into());
        service_defaults(&mut config);
        assert_eq!(
            config.dataplane.hub_endpoint.as_deref(),
            Some("custom.example:1234")
        );
    }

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
        wait_for_shutdown(Some(&flag));
    }
}
