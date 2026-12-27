//! Exercise the same stdin protocol as the Windows registration dialog.
#![cfg(any(windows, target_os = "linux"))]

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn failed_registration_restores_config_and_reuses_secrets() {
    let root = std::env::temp_dir().join(meshlet_domain::generate_token());
    fs::create_dir(&root).unwrap();
    let cfg = root.join("agent.toml");
    let state = root.join("state");
    let key = root.join("agent.key");
    let agent = env!("CARGO_BIN_EXE_meshlet-agent");
    let init = Command::new(agent)
        .arg("--init-config")
        .arg(&cfg)
        .args(["--server-url", "https://example.invalid", "--state-dir"])
        .arg(&state)
        .arg("--private-key-file")
        .arg(&key)
        .output()
        .unwrap();
    assert!(init.status.success());
    let original = fs::read(&cfg).unwrap();
    let fail = || {
        let mut child = Command::new(agent)
            .arg("--register-device")
            .arg(&cfg)
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(
            br#"{"server_url":"https://127.0.0.1:9","device_name":"test","hub_endpoint":"127.0.0.1:9","bootstrap_token":"test-only"}"#,
        ).unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(!result.status.success());
        assert_eq!(fs::read(&cfg).unwrap(), original);
        assert!(!state.join("device_token").exists());
        let secret = fs::read_dir(&root)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| {
                p.extension()
                    .is_some_and(|extension| extension == "enrollment")
            })
            .expect("missing registration retry secret");
        (fs::read(&key).unwrap(), fs::read(secret).unwrap())
    };
    let first = fail();
    assert!(first == fail(), "retry changed the local identity");
    fs::remove_dir_all(root).unwrap();
}
