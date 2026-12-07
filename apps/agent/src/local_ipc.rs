//! Agent side of the local IPC service.
//!
//! The tray used to read status/direct-peer files itself and spawn `wg.exe`
//! every few seconds. It now asks this machine's agent over a local socket;
//! the agent is the single owner of dataplane observation and can answer from
//! one coherent snapshot. Everything here is read-only and secret-free.

use std::path::Path;

use meshlet_local_ipc::{Request, Response, Server};
use meshlet_network::SystemBackend;
use serde_json::{json, Value};

/// Start the IPC listener; the returned guard owns the socket and handoff file.
///
/// `interface` is the managed tunnel name from the agent config (`dataplane.
/// interface`). The diagnostics snapshot must read the *same* interface the
/// dataplane manages — a default-named backend silently answers an empty peer
/// list (the tray showed "no peers" while the heartbeat's wg readings were
/// fine, because only this path constructed `SystemBackend::new()` without
/// `with_interface`).
pub fn start(state_dir: &Path, interface: &str) -> Result<Server, String> {
    let owned = state_dir.to_path_buf();
    let interface = interface.to_string();
    meshlet_local_ipc::start_server(state_dir, move |request| {
        handle(&owned, &interface, request)
    })
}

fn handle(state_dir: &Path, interface: &str, request: Request) -> Response {
    match request {
        Request::Ping => Response::success(json!({"ok": true})),
        Request::Status => Response::success(read_status(state_dir)),
        Request::Peers => match peers(state_dir, interface) {
            Ok(value) => Response::success(value),
            Err(error) => Response::failure(error),
        },
        Request::DirectPeers => Response::success(
            read_json(&state_dir.join("direct-peers.json"))
                .unwrap_or_else(|| Value::Array(Vec::new())),
        ),
        // Build versions of the hub and every node (`{state_dir}/versions.json`,
        // written with each heartbeat). An older agent never wrote the file
        // and the first heartbeat has not landed yet: an empty object, which
        // the tray shows as "no version information" rather than inventing one.
        Request::Versions => Response::success(
            read_json(&crate::agent::versions::versions_path(state_dir))
                .unwrap_or_else(|| Value::Object(Default::default())),
        ),
        Request::Diagnostics => match diagnostics(interface) {
            Ok(value) => Response::success(value),
            Err(error) => Response::failure(error),
        },
        Request::Config => Response::success(read_config_top(state_dir)),
    }
}

fn read_status(state_dir: &Path) -> Value {
    read_json(&state_dir.join("tray").join("status.json"))
        .unwrap_or_else(|| json!({"state": "unknown", "tooltip": "Meshlet"}))
}

fn peers(state_dir: &Path, interface: &str) -> Result<Value, String> {
    let diagnostics = diagnostics(interface)?;
    let wg = diagnostics
        .get("wg")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let rows: Vec<Value> = wg
        .into_iter()
        .map(|peer| {
            let public_key = peer.get("public_key").and_then(Value::as_str).unwrap_or("");
            let short_key: String = public_key.chars().take(16).collect();
            let handshake = peer
                .get("last_handshake")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            json!({
                "public_key": format!("{short_key}…"),
                "endpoint": peer.get("endpoint").and_then(Value::as_str).unwrap_or(""),
                "allowed_ips": peer.get("allowed_ips").and_then(Value::as_str).unwrap_or(""),
                "last_handshake": handshake,
                "rx_bytes": peer.get("rx_bytes").and_then(Value::as_u64).unwrap_or(0),
                "tx_bytes": peer.get("tx_bytes").and_then(Value::as_u64).unwrap_or(0),
                "connected": handshake > 0 && now.saturating_sub(handshake) < 180,
            })
        })
        .collect();
    // The interface name is useful context but the tray only needs peers.
    let _ = state_dir;
    Ok(Value::Array(rows))
}

fn diagnostics(interface: &str) -> Result<Value, String> {
    let snapshot = SystemBackend::new()
        .with_interface(interface)
        .diagnostics_sync()
        .map_err(|error| format!("diagnostics unavailable: {error}"))?;
    serde_json::to_value(snapshot).map_err(|error| format!("encode diagnostics: {error}"))
}

fn read_json(path: &Path) -> Option<Value> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
}

/// Top-level `agent.toml` keys only. Secret fields never cross this boundary.
fn read_config_top(state_dir: &Path) -> Value {
    let parent = state_dir.parent().unwrap_or_else(|| Path::new("."));
    let mut map = serde_json::Map::new();
    for name in ["agent.toml", "config.toml"] {
        let Ok(text) = std::fs::read_to_string(parent.join(name)) else {
            continue;
        };
        let mut in_section = false;
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with('[') {
                in_section = true;
                continue;
            }
            if in_section || line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((key, value)) = line.split_once('=') {
                let key = key.trim();
                if matches!(key, "device_token" | "bootstrap_token") {
                    continue;
                }
                let value = value.trim().trim_matches('"').to_string();
                if !value.is_empty() {
                    map.insert(key.to_string(), Value::String(value));
                }
            }
        }
        if !map.is_empty() {
            break;
        }
    }
    Value::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A unique root per call: tests run on parallel threads and every one of
    /// them wipes and rebuilds this directory — a shared pid-keyed root makes
    /// one test's `remove_dir_all` delete another test's `agent.toml` mid-run.
    fn state_dir() -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("meshlet-ipc-test-{}-{n}", std::process::id()));
        let state = root.join("state");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&state).unwrap();
        state
    }

    #[test]
    fn status_reports_unknown_when_the_file_is_missing() {
        let dir = state_dir();
        let value = read_status(&dir);
        assert_eq!(value["state"], "unknown");
    }

    #[test]
    fn config_never_emits_secret_fields_or_section_keys() {
        let dir = state_dir();
        let root = dir.parent().unwrap();
        std::fs::write(
            root.join("agent.toml"),
            "server_url = \"https://example.test\"\ndevice_token = \"secret\"\n\n[dataplane]\ninterface = \"wg-meshlet\"\n",
        )
        .unwrap();
        let config = read_config_top(&dir);
        assert_eq!(config["server_url"], "https://example.test");
        assert!(config.get("device_token").is_none());
        assert!(config.get("interface").is_none());
    }

    #[test]
    fn response_for_direct_peers_is_always_an_array() {
        let dir = state_dir();
        let response = handle(&dir, "wg-meshlet", Request::DirectPeers);
        assert!(response.ok);
        assert!(response.data.as_array().is_some());
    }

    #[test]
    fn response_for_versions_is_an_object_even_before_the_first_heartbeat() {
        let dir = state_dir();
        let response = handle(&dir, "wg-meshlet", Request::Versions);
        assert!(response.ok);
        assert_eq!(
            response.data,
            json!({}),
            "no file yet: an empty object, never an error"
        );

        let snapshot = crate::agent::versions::build_snapshot(
            "alpha",
            "2026-12-04T00:00:00Z".into(),
            &crate::server::HeartbeatReceipt::default(),
        );
        crate::agent::versions::write_snapshot(&dir, &snapshot).unwrap();
        let response = handle(&dir, "wg-meshlet", Request::Versions);
        assert_eq!(response.data["self_name"], "alpha");
        assert_eq!(
            response.data["self_version"],
            meshlet_domain::build_version()
        );
    }
}
