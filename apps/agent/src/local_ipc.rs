//! Agent side of the local IPC service.
//!
//! The tray used to read status/direct-peer files itself and spawn `wg.exe`
//! every few seconds. It now asks this machine's agent over a local socket;
//! the agent is the single owner of dataplane observation and can answer from
//! one coherent snapshot. Everything here is read-only and secret-free.

use std::path::Path;

use crate::agent::versions::{reconcile_self_version, VersionsCache};
use crate::tray::StatusCache;
use meshlet_local_ipc::{Request, Response, Server};
use meshlet_network::{NetworkBackend, SystemBackend};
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
    start_with_status(state_dir, interface, StatusCache::default())
}

pub(crate) fn start_with_status(
    state_dir: &Path,
    interface: &str,
    cache: StatusCache,
) -> Result<Server, String> {
    start_with_backend(
        state_dir,
        SystemBackend::new().with_interface(interface),
        cache,
        VersionsCache::default(),
        crate::doctor::DoctorRuntime::new(),
        crate::host_info::HostInfoCache::default(),
    )
}

/// Start IPC with the Agent's backend (including its shared WireGuardNT
/// runtime), live tray status cache, build-version cache and doctor runtime.
pub(crate) fn start_with_backend(
    state_dir: &Path,
    backend: SystemBackend,
    status_cache: StatusCache,
    versions_cache: VersionsCache,
    doctor: crate::doctor::DoctorRuntime,
    host_info_cache: crate::host_info::HostInfoCache,
) -> Result<Server, String> {
    let owned = state_dir.to_path_buf();
    meshlet_local_ipc::start_server(state_dir, move |request| {
        handle(
            &owned,
            &backend,
            &status_cache,
            &versions_cache,
            &doctor,
            &host_info_cache,
            request,
        )
    })
}

fn handle(
    state_dir: &Path,
    backend: &SystemBackend,
    status_cache: &StatusCache,
    versions_cache: &VersionsCache,
    doctor: &crate::doctor::DoctorRuntime,
    host_info_cache: &crate::host_info::HostInfoCache,
    request: Request,
) -> Response {
    match request {
        Request::Ping => Response::success(json!({"ok": true})),
        Request::Status => Response::success(
            status_cache
                .document()
                .unwrap_or_else(|| read_status(state_dir)),
        ),
        Request::Peers => match peers(backend) {
            Ok(value) => Response::success(value),
            Err(error) => Response::failure(error),
        },
        Request::DirectPeers => {
            let mut peers = read_json(&state_dir.join("direct-peers.json"))
                .and_then(|value| serde_json::from_value(value).ok())
                .unwrap_or_default();
            host_info_cache.proxies.merge_peers(&mut peers);
            Response::success(json!(peers))
        }
        Request::ProxyStatus => Response::success(json!(host_info_cache.proxies.status())),
        // Build versions of the hub and every node: prefer the Agent's live
        // in-memory snapshot (updated on each heartbeat), fall back to the
        // published file. This node's own version is always reconciled with
        // the running binary so a self-update shows up even when the control
        // plane is unreachable and no heartbeat receipt can land.
        Request::Versions => {
            let snapshot = versions_cache.snapshot().or_else(|| {
                read_json(&crate::agent::versions::versions_path(state_dir))
                    .and_then(|value| serde_json::from_value(value).ok())
            });
            match snapshot.map(|value| serde_json::to_value(reconcile_self_version(value))) {
                Some(Ok(value)) => Response::success(value),
                Some(Err(error)) => Response::failure(format!("encode versions snapshot: {error}")),
                None => Response::success(Value::Object(Default::default())),
            }
        }
        Request::Diagnostics => match diagnostics(backend) {
            Ok(value) => Response::success(value),
            Err(error) => Response::failure(error),
        },
        Request::Config => Response::success(read_config_top(state_dir)),
        // Coexistence health check: the same five verdicts the Linux backend
        // collects (Windows returns the honest all-not_assessed report).
        Request::Doctor => {
            let report = backend.doctor();
            match serde_json::to_value(&report) {
                Ok(value) => Response::success(value),
                Err(error) => Response::failure(format!("encode doctor report: {error}")),
            }
        }
        // Built-in host doctor: in-memory report from the agent's latest round.
        Request::DoctorCheck => match doctor.report() {
            Some(report) => match serde_json::to_value(&report) {
                Ok(value) => Response::success(value),
                Err(error) => Response::failure(format!("encode doctor check: {error}")),
            },
            None => Response::failure("doctor has not completed a check yet".to_string()),
        },
        // Bounded, idempotent repair request (never runs arbitrary commands).
        Request::DoctorRepair { code } => match doctor.request_repair(&code) {
            Ok(outcome) => match serde_json::to_value(&outcome) {
                Ok(value) => Response::success(value),
                Err(error) => Response::failure(format!("encode doctor repair: {error}")),
            },
            Err(error) => Response::failure(error),
        },
        // Full netcheck pipeline (snapshot + gateway/public/DNS probes +
        // classify) run here so the CLI never spawns ping/wg/sc itself — it
        // only asks the agent over IPC and prints the verdict.
        Request::Netcheck => match netcheck(backend) {
            Ok(value) => Response::success(value),
            Err(error) => Response::failure(error),
        },
        Request::HostInfo => {
            let snapshot = host_info_cache.snapshot().unwrap_or_else(|| {
                let services = crate::host_info::load_services_config(state_dir);
                crate::host_info::collect(&services).1
            });
            match serde_json::to_value(snapshot) {
                Ok(value) => Response::success(value),
                Err(error) => Response::failure(format!("encode host info: {error}")),
            }
        }
        Request::RefreshHostInfo => {
            let services = crate::host_info::load_services_config(state_dir);
            let (_info, mut snapshot) = crate::host_info::collect(&services);
            host_info_cache.proxies.exclude_reserved(&mut snapshot);
            host_info_cache.set(snapshot.clone());
            match serde_json::to_value(snapshot) {
                Ok(value) => Response::success(value),
                Err(error) => Response::failure(format!("encode host info: {error}")),
            }
        }
    }
}

fn read_status(state_dir: &Path) -> Value {
    read_json(&state_dir.join("tray").join("status.json"))
        .unwrap_or_else(|| json!({"state": "unknown", "tooltip": "Meshlet"}))
}

fn peers(backend: &SystemBackend) -> Result<Value, String> {
    let wg = backend
        .wg_peer_diagnostics_sync()
        .map_err(|error| format!("WireGuard peers unavailable: {error}"))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let rows: Vec<Value> = wg
        .into_iter()
        .map(|peer| {
            let short_key: String = peer.public_key.chars().take(16).collect();
            let handshake = peer.last_handshake;
            json!({
                "public_key": format!("{short_key}…"),
                "endpoint": peer.endpoint,
                "allowed_ips": peer.allowed_ips,
                "last_handshake": handshake,
                "rx_bytes": peer.rx_bytes,
                "tx_bytes": peer.tx_bytes,
                "connected": handshake > 0 && now.saturating_sub(handshake) < 180,
            })
        })
        .collect();
    Ok(Value::Array(rows))
}

fn diagnostics(backend: &SystemBackend) -> Result<Value, String> {
    let snapshot = backend
        .diagnostics_sync()
        .map_err(|error| format!("diagnostics unavailable: {error}"))?;
    serde_json::to_value(snapshot).map_err(|error| format!("encode diagnostics: {error}"))
}

/// One full netcheck run: fresh diagnostics snapshot → three probe legs →
/// classification. The probe legs are sequential and cheap (≤1.5 s per ping),
/// so this stays well inside the IPC read timeout.
fn netcheck(backend: &SystemBackend) -> Result<Value, String> {
    let diag = backend
        .diagnostics_sync()
        .map_err(|error| format!("诊断快照采集失败: {error}"))?;
    let probes = meshlet_network::netcheck_probe::probe_connectivity(&diag);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let verdict = meshlet_network::classify_netcheck(&diag, Some(&probes), now);
    serde_json::to_value(&verdict).map_err(|error| format!("encode netcheck verdict: {error}"))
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
    // The config file may legitimately omit device_name — registration falls
    // back to the machine hostname, so the display faces (tray / `meshlet
    // info`) must apply the same default instead of showing "unknown".
    if !map.contains_key("device_name") {
        if let Some(hostname) = crate::ssh_sync::local_hostname() {
            map.insert("device_name".into(), Value::String(hostname));
        }
    }
    Value::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tray::{StatusCache, TrayState, TrayStatus};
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
    fn status_falls_back_to_the_file_before_the_first_publish() {
        let dir = state_dir();
        std::fs::create_dir_all(dir.join("tray")).unwrap();
        std::fs::write(
            dir.join("tray").join("status.json"),
            json!({"state": "Meshlet offline", "tooltip": "cached"}).to_string(),
        )
        .unwrap();
        let response = handle(
            &dir,
            &SystemBackend::new().with_interface("wg-meshlet"),
            &StatusCache::default(),
            &VersionsCache::default(),
            &crate::doctor::DoctorRuntime::default(),
            &crate::host_info::HostInfoCache::default(),
            Request::Status,
        );
        assert!(response.ok);
        assert_eq!(response.data["state"], "Meshlet offline");
        assert_eq!(response.data["tooltip"], "cached");
    }

    #[test]
    fn status_prefers_the_live_cache_over_a_stale_file() {
        let dir = state_dir();
        std::fs::create_dir_all(dir.join("tray")).unwrap();
        std::fs::write(
            dir.join("tray").join("status.json"),
            json!({"state": "Meshlet online", "tooltip": "stale", "updated_at": "2026-12-22T09:50:36Z"})
                .to_string(),
        )
        .unwrap();
        let cache = StatusCache::default();
        cache.publish(&TrayStatus::new(
            TrayState::TunnelDrift,
            Some("cuihaitao"),
            Some(std::net::Ipv4Addr::new(10, 240, 0, 8)),
            "wg-meshlet",
        ));
        let response = handle(
            &dir,
            &SystemBackend::new().with_interface("wg-meshlet"),
            &cache,
            &VersionsCache::default(),
            &crate::doctor::DoctorRuntime::default(),
            &crate::host_info::HostInfoCache::default(),
            Request::Status,
        );
        assert!(response.ok);
        assert_eq!(response.data["state"], "Meshlet tunnel drift");
        assert_ne!(response.data["tooltip"], "stale");
        assert!(response.data.get("updated_at").is_some());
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
    fn config_falls_back_to_hostname_when_device_name_is_absent() {
        let dir = state_dir();
        let root = dir.parent().unwrap();
        std::fs::write(
            root.join("agent.toml"),
            "server_url = \"https://example.test\"\n",
        )
        .unwrap();
        let config = read_config_top(&dir);
        assert_eq!(
            config["device_name"].as_str(),
            crate::ssh_sync::local_hostname().as_deref()
        );
        // An explicit device_name in the file always wins over the fallback.
        std::fs::write(
            root.join("agent.toml"),
            "server_url = \"https://example.test\"\ndevice_name = \"explicit-box\"\n",
        )
        .unwrap();
        let config = read_config_top(&dir);
        assert_eq!(config["device_name"], "explicit-box");
    }

    #[test]
    fn response_for_direct_peers_is_always_an_array() {
        let dir = state_dir();
        let response = handle(
            &dir,
            &SystemBackend::new().with_interface("wg-meshlet"),
            &StatusCache::default(),
            &VersionsCache::default(),
            &crate::doctor::DoctorRuntime::default(),
            &crate::host_info::HostInfoCache::default(),
            Request::DirectPeers,
        );
        assert!(response.ok);
        assert!(response.data.as_array().is_some());
    }

    #[test]
    fn response_for_versions_is_an_object_even_before_the_first_heartbeat() {
        let dir = state_dir();
        let response = handle(
            &dir,
            &SystemBackend::new().with_interface("wg-meshlet"),
            &StatusCache::default(),
            &VersionsCache::default(),
            &crate::doctor::DoctorRuntime::default(),
            &crate::host_info::HostInfoCache::default(),
            Request::Versions,
        );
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
        let response = handle(
            &dir,
            &SystemBackend::new().with_interface("wg-meshlet"),
            &StatusCache::default(),
            &VersionsCache::default(),
            &crate::doctor::DoctorRuntime::default(),
            &crate::host_info::HostInfoCache::default(),
            Request::Versions,
        );
        assert_eq!(response.data["self_name"], "alpha");
        assert_eq!(
            response.data["self_version"],
            meshlet_domain::build_version()
        );
    }

    #[test]
    fn versions_prefer_the_live_cache_over_a_stale_file() {
        let dir = state_dir();
        let mut stale = crate::agent::versions::build_snapshot(
            "alpha",
            "t1".into(),
            &crate::server::HeartbeatReceipt::default(),
        );
        stale.self_version = "0.1.0+1111111.20200101".into();
        stale.self_outdated = true;
        crate::agent::versions::write_snapshot(&dir, &stale).unwrap();

        // No heartbeat has landed in this process yet: the file fallback still
        // reports the running binary's own version, not the stale one.
        let response = handle(
            &dir,
            &SystemBackend::new().with_interface("wg-meshlet"),
            &StatusCache::default(),
            &VersionsCache::default(),
            &crate::doctor::DoctorRuntime::default(),
            &crate::host_info::HostInfoCache::default(),
            Request::Versions,
        );
        assert!(response.ok);
        assert_eq!(
            response.data["self_version"],
            meshlet_domain::build_version()
        );
        assert_eq!(response.data["self_outdated"], false);

        // Once the heartbeat lands, memory wins over the stale file.
        let mut fresh = stale.clone();
        fresh.updated_at = "t2".into();
        fresh.self_name = "fresh".into();
        let cache = VersionsCache::default();
        cache.set(fresh);
        let response = handle(
            &dir,
            &SystemBackend::new().with_interface("wg-meshlet"),
            &StatusCache::default(),
            &cache,
            &crate::doctor::DoctorRuntime::default(),
            &crate::host_info::HostInfoCache::default(),
            Request::Versions,
        );
        assert_eq!(response.data["self_name"], "fresh");
        assert_eq!(response.data["updated_at"], "t2");
    }

    #[test]
    fn doctor_check_and_repair_ride_the_shared_in_memory_runtime() {
        use crate::doctor::{DoctorInput, DoctorRuntime, InterfaceObservation};

        let dir = state_dir();
        let doctor = DoctorRuntime::default();
        let backend = SystemBackend::new().with_interface("wg-meshlet");
        let check = |doctor: &DoctorRuntime, request: Request| {
            handle(
                &dir,
                &backend,
                &StatusCache::default(),
                &VersionsCache::default(),
                doctor,
                &crate::host_info::HostInfoCache::default(),
                request,
            )
        };
        assert!(!check(&doctor, Request::DoctorCheck).ok);

        doctor.observe(DoctorInput {
            now_ms: crate::slo::now_ms(),
            interface: "wg-mlt-wg-mdc44".to_string(),
            interfaces: vec![InterfaceObservation {
                name: "wg-mlt-wg-mdc44".to_string(),
                oper_state: "connected".to_string(),
                ipv4: Some("10.240.0.8/16".to_string()),
            }],
            apply_failure: None,
            stats_handle_error: Some("open adapter: 1168".to_string()),
            socket_present: true,
            control_plane_failures: 0,
            ui_diagnostics: Vec::new(),
        });
        let report = check(&doctor, Request::DoctorCheck);
        assert!(report.ok);
        assert_eq!(report.data["data_plane_reachable"], true);
        assert_eq!(report.data["stats_handle_available"], false);

        let repair = check(
            &doctor,
            Request::DoctorRepair {
                code: "UNKNOWN_CODE".to_string(),
            },
        );
        assert!(repair.ok);
        assert_eq!(repair.data["accepted"], false);
    }
}
