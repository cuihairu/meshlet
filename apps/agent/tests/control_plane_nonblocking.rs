//! Architecture review 2026-12-15 §3/§7.2 (P1 agent coordinator):
//! "可取消异步控制面 + 唯一数据面 writer".
//!
//! Cross-platform black-box pin (no kernel writes — the mock stalls before
//! any plan is delivered): `run_until` (the SCM service path) must cancel an
//! in-flight stalled plan fetch as soon as the shutdown flag flips, instead of
//! waiting out the 15s HTTP timeout.

use std::io::Read;
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use meshlet_agent::Agent;
use meshlet_config::{AgentConfig, DataplaneConfig, TrayConfig};
use meshlet_network::SystemBackend;

fn agent_config(server_url: &str, state_dir: &std::path::Path) -> AgentConfig {
    AgentConfig {
        server_url: server_url.into(),
        state_dir: state_dir.to_string_lossy().into_owned(),
        device_token: Some("tok".into()),
        bootstrap_token: None,
        device_name: None,
        tray: TrayConfig::OFF,
        upgrade: meshlet_config::UpgradeConfig::default(),
        dataplane: DataplaneConfig {
            enabled: true,
            poll_interval_secs: 1,
            ..DataplaneConfig::default()
        },
        ssh_config_sync: meshlet_config::SshConfigSyncConfig::OFF,
        mcp: meshlet_config::McpConfig::OFF,
        services: meshlet_config::ServicesConfig::OFF,
    }
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "meshlet-cp-it-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn scm_stop_cancels_a_stalled_plan_fetch_promptly() {
    // Accepts the connection, reads the request, and never answers.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            std::thread::sleep(Duration::from_secs(6));
        }
    });

    let dir = temp_dir("scm-cancel");
    let agent = Agent::with_backend(
        agent_config(&format!("http://{addr}"), &dir),
        None,
        SystemBackend::new(),
    );
    let flag = Arc::new(AtomicBool::new(false));
    let flip = Arc::clone(&flag);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(150));
        flip.store(true, Ordering::SeqCst);
    });

    let start = Instant::now();
    agent.run_until(flag);
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(4),
        "SCM stop must cancel the stalled plan fetch well before the 15s HTTP timeout: {elapsed:?}"
    );
    let _ = std::fs::remove_dir_all(dir);
}
