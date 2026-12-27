//! NET-STAB-03 netns acceptance: the `fail_transition` last-good gate against
//! a real 401-answering control plane and a real kernel apply failure
//! ([todo.md](../../../todo.md) NET-STAB-03 residual).
//!
//! The lib pins cover the classification (`decide_local_trust` over
//! Transport/404/408/429/5xx/401/403/410); this pin drives the **executor
//! chain end to end** in a netns: apply the good plan (it becomes the
//! ledger's last-good), reconcile a plan the kernel preflight rejects (H3:
//! a route overlapping a foreign connected route — rejected before any
//! kernel write), and watch the gate from both sides:
//!
//! | Step | Control plane | Reconcile result | Kernel evidence |
//! |---|---|---|---|
//! | apply-failure chain | (none yet) | `restored last good plan` | readback matches the good plan |
//! | 401 loopback → void | answers 401 | tick errors `server returned 401` | — |
//! | gate closed | (voided) | `last good restore withheld: authorization voided` | readback still matches the good plan |
//! | healthy contact | answers 200 + good plan | tick Ok (lifts the void) | — |
//! | gate reopens | (healthy) | `restored last good plan` again | readback matches the good plan |
//!
//! The withheld message is the only observable of `auth_voided` — nothing
//! else produces it — so the string plus the kernel readback pin the gate
//! without exposing agent internals. Prerequisites follow
//! [common::prerequisites] (missing → `SKIP:`, `MESHLET_REQUIRE_DATAPLANE=1`
//! hard-fails); objects go through [common::tag] like every other suite.

#![cfg(target_os = "linux")]

use std::collections::BTreeSet;
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use meshlet_config::{AgentConfig, DataplaneConfig};
use meshlet_network::linux::LinuxNetworkBackend;
use meshlet_network::{DevicePlan, RouteConfig, TunnelConfig};

use meshlet_agent::Agent;

use crate::common::{temp_state_dir, Node, Topology};

// ---------------------------------------------------------------- control-plane mock

/// Hot-swappable control-plane answer for the plan-fetch endpoint.
#[derive(Clone)]
enum Mode {
    /// 401 on the desired-plan endpoint (explicit revocation).
    Voided,
    /// 200 + the good plan's JSON (a healthy contact).
    Healthy(String),
}

fn http_response(status: u16, reason: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
        body.len(),
        body
    )
}

/// A loopback server that answers the desired-plan endpoint per the current
/// mode (401 or the plan JSON) and `{}`-acknowledges everything else
/// (apply receipts, heartbeat, tasks — connection semantics like the
/// endpoints mock in common.rs).
fn spawn_trust_server(initial: Mode) -> (String, Arc<Mutex<Mode>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind trust mock");
    let addr = listener.local_addr().unwrap();
    let shared = Arc::new(Mutex::new(initial));
    let worker = Arc::clone(&shared);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let n = std::io::Read::read(&mut stream, &mut chunk).unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let wants_plan =
                String::from_utf8_lossy(&buf).contains("GET /api/v1/agent/device/desired");
            let current = worker.lock().unwrap().clone();
            let resp = if !wants_plan {
                http_response(200, "OK", "[]")
            } else {
                match &current {
                    Mode::Voided => http_response(401, "Unauthorized", "authorization expired"),
                    Mode::Healthy(body) => http_response(200, "OK", body),
                }
            };
            std::io::Write::write_all(&mut stream, resp.as_bytes()).ok();
        }
    });
    (format!("http://{addr}"), shared)
}

// ---------------------------------------------------------------- agent assembly

/// [common::agent_in] with a server URL parameter (the trust test needs a
/// live mock, not the dead-port default).
fn agent_with_url(node: &Node, state_dir: &str, server_url: &str) -> Agent {
    let config = AgentConfig {
        server_url: server_url.into(),
        state_dir: state_dir.into(),
        device_token: Some("test-token".into()),
        bootstrap_token: None,
        device_name: None,
        services: meshlet_config::ServicesConfig::default(),
        tray: meshlet_config::TrayConfig::OFF,
        upgrade: meshlet_config::UpgradeConfig::default(),
        dataplane: DataplaneConfig {
            enabled: true,
            ..DataplaneConfig::default()
        },
        ssh_config_sync: meshlet_config::SshConfigSyncConfig::OFF,
        mcp: meshlet_config::McpConfig::OFF,
    };
    let backend = LinuxNetworkBackend::new()
        .with_netns(&node.netns)
        .with_sudo()
        .with_interface("wg0");
    Agent::with_backend(config, Some(node.private_key.clone()), backend)
}

// ---------------------------------------------------------------- plans

/// The kernel-clean plan the ledger will hold as last-good: a bare wg0
/// (address only, no peers/routes/nat) inside the netns.
fn good_plan() -> DevicePlan {
    DevicePlan {
        desired_revision: 0,
        hub_port: None,
        tunnel: TunnelConfig {
            name: "wg0".into(),
            address: "10.240.30.2".parse().unwrap(),
            address_prefix: 24,
            listen_port: None,
            peers: Vec::new(),
            mtu: None,
            private_key: None,
        },
        routes: Vec::new(),
        nat_rules: Vec::new(),
        hub_address: Some("10.240.30.1".parse().unwrap()),
        publish: None,
        ssh_config: None,
        relays: Vec::new(),
        relay_tcp_paths: Default::default(),
        desired_config_hash: "ns03-good".into(),
    }
}

/// Same tunnel, one route the kernel preflight rejects: the netns' underlay
/// connected route is foreign (it belongs to the veth leg), and a planned
/// route overlapping it is an H3 rejection **before any kernel write** —
/// the deterministic apply-failure input for the gate.
fn bad_plan() -> DevicePlan {
    let mut plan = good_plan();
    plan.desired_config_hash = "ns03-bad".into();
    plan.routes = vec![RouteConfig {
        destination: "10.98.0.0/24".parse().unwrap(),
        interface: "wg0".into(),
        gateway: Some("10.240.30.1".parse().unwrap()),
    }];
    plan
}

#[test]
fn netstab03_voided_authorization_withholds_last_good_restore() {
    let topo = match Topology::setup("3t") {
        Some(t) => t,
        None => return, // SKIP printed
    };
    let keys: BTreeSet<String> = BTreeSet::new();
    let readback = LinuxNetworkBackend::new()
        .with_netns(&topo.a.netns)
        .with_sudo()
        .with_interface("wg0");

    let good = good_plan();
    let bad = bad_plan();

    // ---- apply-failure chain with NO void: a rejected apply restores the
    // last-good plan and says so.
    let (server_url, mode) =
        spawn_trust_server(Mode::Healthy(serde_json::to_string(&good).unwrap()));
    let state_dir = temp_state_dir("ns03-trust");
    let mut agent = agent_with_url(&topo.a, &state_dir, &server_url);
    agent.reconcile(&good).expect("good plan applies");
    assert!(
        readback
            .device_plan_matches_sync(&good, &keys)
            .expect("readback after good apply"),
        "kernel does not match the good plan after its apply"
    );

    let error = agent.reconcile(&bad).expect_err("bad plan must fail apply");
    assert!(
        error.contains("H3: route 10.98.0.0/24"),
        "apply failed for the wrong reason: {error}"
    );
    assert!(
        error.contains("restored last good plan"),
        "apply-failure chain did not restore last good: {error}"
    );
    assert!(
        readback
            .device_plan_matches_sync(&good, &keys)
            .expect("readback after restore"),
        "kernel does not match the good plan after the restore"
    );

    // ---- 401 loopback: the tick classifies Revoked; from now on the same
    // rejected apply must NOT restore.
    *mode.lock().unwrap() = Mode::Voided;
    let error = agent.tick().expect_err("tick against a 401 control plane");
    assert!(
        error.starts_with("server returned 401: "),
        "401 did not surface as the classified fetch error: {error}"
    );

    let error = agent.reconcile(&bad).expect_err("bad plan must fail apply");
    assert!(
        error.contains("last good restore withheld: authorization voided"),
        "voided authorization did not withhold the restore: {error}"
    );
    assert!(
        readback
            .device_plan_matches_sync(&good, &keys)
            .expect("readback after withheld restore"),
        "kernel drifted while the restore was withheld"
    );

    // ---- a healthy contact lifts the void: the gate reopens.
    *mode.lock().unwrap() = Mode::Healthy(serde_json::to_string(&good).unwrap());
    agent.tick().expect("healthy tick");

    let error = agent.reconcile(&bad).expect_err("bad plan must fail apply");
    assert!(
        error.contains("restored last good plan"),
        "gate did not reopen after the healthy contact: {error}"
    );
    assert!(
        readback
            .device_plan_matches_sync(&good, &keys)
            .expect("readback after reopened gate"),
        "kernel does not match the good plan after the reopened restore"
    );
}
