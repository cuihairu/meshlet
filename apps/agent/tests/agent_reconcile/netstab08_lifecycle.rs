//! NET-STAB-08 netns acceptance slice: crash restart and corrupted state in
//! the executor chain ([todo.md](../../../todo.md) NET-STAB-08 local rows —
//! "崩溃重启 / 损坏状态"; the Windows SCM / auto-start / backend-switch rows
//! stay real-machine).
//!
//! The unit pins already cover the decision layer (`corrupt_state_file_reads_
//! as_empty_ledger`) and the task ledger (`ledger_corrupt_file_starts_empty_
//! without_panic`); this pin drives the **executor chain end to end** in a
//! netns against real kernel state, one loopback control plane per node:
//!
//! | Fault | Restart behavior | Evidence |
//! |---|---|---|
//! | crash restart, ledgers intact | tick converges `UpToDate`: no re-apply | `applied.json` byte-identical (every apply rewrites `applied_at`, so byte equality proves no save happened) |
//! | `applied.json` corrupt + leftover `applied.json.tmp` (killed between write and rename) | replay, ledger rewritten valid | readback matches, last-good re-persisted, no private key in the file, `.tmp` consumed, netns link set unchanged |
//! | both ledgers corrupt + a foreign peer injected into the kernel | replay sweeps the peer as drift | `wg show wg0 peers` empty (the corrupt direct ledger must not resurrect a keep set), readback matches |
//!
//! The private-key assertion pins the apply-path hygiene
//! ([`AgentState`] carries `last_good_plan` with `tunnel.private_key`
//! stripped at reconcile.rs) from the outside: the persisted state file never
//! contains key material, so corrupted state cannot leak it. Prerequisites
//! follow [common::prerequisites] (missing → `SKIP:`,
//! `MESHLET_REQUIRE_DATAPLANE=1` hard-fails); objects go through
//! [common::tag].

#![cfg(target_os = "linux")]

use std::collections::BTreeSet;
use std::net::TcpListener;
use std::path::Path;

use meshlet_config::{AgentConfig, DataplaneConfig};
use meshlet_network::linux::LinuxNetworkBackend;
use meshlet_network::{DevicePlan, TunnelConfig};

use meshlet_agent::reconcile::{state_path, AgentState};
use meshlet_agent::Agent;

use crate::common::{netns_exec, require_ok, temp_state_dir, wg_genkey, wg_pubkey, Node, Topology};

// ---------------------------------------------------------------- control-plane mock

fn http_response(status: u16, reason: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
        body.len(),
        body
    )
}

/// A loopback server that always answers the desired-plan endpoint with the
/// one plan JSON and `{}`/`[]`-acknowledges everything else (apply receipts,
/// heartbeat, tasks, peer endpoints — connection semantics like the
/// endpoints mock in common.rs). Static by design: every row below needs a
/// control plane whose answer never changes.
fn spawn_lifecycle_server(plan_json: String) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind lifecycle mock");
    let addr = listener.local_addr().unwrap();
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
            let resp = if wants_plan {
                http_response(200, "OK", &plan_json)
            } else {
                http_response(200, "OK", "[]")
            };
            std::io::Write::write_all(&mut stream, resp.as_bytes()).ok();
        }
    });
    format!("http://{addr}")
}

// ---------------------------------------------------------------- agent assembly

/// The test boot of the agent: same shape as [common::agent_in] but with a
/// live mock URL. A fresh `Agent` on the same `state_dir` IS a restart —
/// every ledger is reloaded from disk in the constructor, exactly what a new
/// process does.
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

fn readback_backend(ns: &str) -> LinuxNetworkBackend {
    LinuxNetworkBackend::new()
        .with_netns(ns)
        .with_sudo()
        .with_interface("wg0")
}

/// The netns link inventory (`ip -o link show`, sorted names): the fault
/// matrix must never take over or create an extra interface.
fn netns_links(ns: &str) -> Vec<String> {
    let out = netns_exec(ns, &["ip", "-o", "link", "show"]);
    require_ok(&out, "ip -o link show");
    let mut names: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| line.split(':').nth(1).map(|n| n.trim().to_string()))
        .collect();
    names.sort();
    names
}

/// The kernel's wg0 peer public keys (one per line; empty = none).
fn wg_peers(ns: &str) -> String {
    let out = netns_exec(ns, &["wg", "show", "wg0", "peers"]);
    require_ok(&out, "wg show wg0 peers");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

// ---------------------------------------------------------------- plan

/// The kernel-clean plan: a bare wg0 (address only, no peers/routes/nat)
/// inside the netns — trivial to read back and to sweep.
fn good_plan() -> DevicePlan {
    DevicePlan {
        desired_revision: 0,
        hub_port: None,
        tunnel: TunnelConfig {
            name: "wg0".into(),
            address: "10.240.40.2".parse().unwrap(),
            address_prefix: 24,
            listen_port: None,
            peers: Vec::new(),
            mtu: None,
            private_key: None,
        },
        routes: Vec::new(),
        nat_rules: Vec::new(),
        hub_address: Some("10.240.40.1".parse().unwrap()),
        publish: None,
        ssh_config: None,
        relays: Vec::new(),
        relay_tcp_paths: Default::default(),
        desired_config_hash: "ns08-good".into(),
    }
}

#[test]
fn netstab08_restart_converges_without_replay() {
    let Some(topo) = Topology::setup("8a") else {
        return; // SKIP printed
    };
    let keys: BTreeSet<String> = BTreeSet::new();
    let good = good_plan();
    let server_url = spawn_lifecycle_server(serde_json::to_string(&good).unwrap());
    let state_dir = temp_state_dir("ns08-restart");

    // First boot: the plan applies and the ledger records it.
    let mut first = agent_with_url(&topo.a, &state_dir, &server_url);
    first.tick().expect("first boot applies the plan");
    let ledger_before = std::fs::read(state_path(&state_dir)).expect("applied.json written");
    assert!(
        readback_backend(&topo.a.netns)
            .device_plan_matches_sync(&good, &keys)
            .expect("readback after the first boot"),
        "kernel does not match the plan after the first boot"
    );

    // Crash restart: a fresh agent on the same state dir (the constructor
    // reloads every ledger from disk). The unchanged plan must converge
    // UpToDate — no kernel write, no ledger rewrite (byte equality proves
    // it: every save rewrites `applied_at`).
    drop(first);
    let mut second = agent_with_url(&topo.a, &state_dir, &server_url);
    second.tick().expect("restarted agent tick");
    let ledger_after = std::fs::read(state_path(&state_dir)).expect("ledger still present");
    assert_eq!(
        ledger_before, ledger_after,
        "revision convergence failed: an unchanged plan re-applied on restart"
    );
    assert!(
        readback_backend(&topo.a.netns)
            .device_plan_matches_sync(&good, &keys)
            .expect("readback after the restart"),
        "kernel drifted across a no-op restart"
    );
}

#[test]
fn netstab08_corrupt_state_replays_clean() {
    let Some(topo) = Topology::setup("8b") else {
        return; // SKIP printed
    };
    let keys: BTreeSet<String> = BTreeSet::new();
    let good = good_plan();
    let server_url = spawn_lifecycle_server(serde_json::to_string(&good).unwrap());
    let state_dir = temp_state_dir("ns08-corrupt");

    let mut first = agent_with_url(&topo.a, &state_dir, &server_url);
    first.tick().expect("first boot applies the plan");
    let links_before = netns_links(&topo.a.netns);
    assert!(
        readback_backend(&topo.a.netns)
            .device_plan_matches_sync(&good, &keys)
            .expect("readback after the first boot"),
        "kernel does not match the plan after the first boot"
    );

    // The crash window: the ledger garbled on disk AND a half-written temp
    // file left behind (killed between write and rename).
    let ledger = state_path(&state_dir);
    std::fs::write(&ledger, "{\"desired_config_hash\": \"half-writ").unwrap();
    let tmp = ledger.with_extension("json.tmp");
    std::fs::write(&tmp, "unrenamed temp from the killed process").unwrap();

    let mut second = agent_with_url(&topo.a, &state_dir, &server_url);
    second
        .tick()
        .expect("restarted agent replays over the corrupt ledger");

    let body = std::fs::read_to_string(&ledger).expect("ledger rewritten by the replay");
    let entry: AgentState = serde_json::from_str(&body).expect("rewritten ledger is valid JSON");
    assert!(
        entry.last_good_plan.is_some(),
        "the replay re-persisted the last-good plan"
    );
    assert!(
        !body.contains(&topo.a.private_key),
        "the persisted state file must never carry the private key"
    );
    assert!(
        !tmp.exists(),
        "the atomic swap must consume the leftover temp file"
    );
    assert!(
        readback_backend(&topo.a.netns)
            .device_plan_matches_sync(&good, &keys)
            .expect("readback after the replay"),
        "kernel does not match the plan after the corrupt-ledger replay"
    );
    assert_eq!(
        links_before,
        netns_links(&topo.a.netns),
        "corrupt state must not take over or create extra interfaces"
    );
}

#[test]
fn netstab08_corrupt_ledgers_sweep_foreign_peer() {
    let Some(topo) = Topology::setup("8c") else {
        return; // SKIP printed
    };
    let keys: BTreeSet<String> = BTreeSet::new();
    let good = good_plan();
    let server_url = spawn_lifecycle_server(serde_json::to_string(&good).unwrap());
    let state_dir = temp_state_dir("ns08-sweep");

    let mut first = agent_with_url(&topo.a, &state_dir, &server_url);
    first.tick().expect("first boot applies the plan");

    // A foreign peer appears in the kernel (the shape a lost direct ledger
    // can no longer describe — injected here with its own keypair).
    let foreign_private = wg_genkey().expect("generate the foreign keypair");
    let foreign_public = wg_pubkey(&foreign_private).expect("derive the foreign public key");
    require_ok(
        &netns_exec(
            &topo.a.netns,
            &[
                "wg",
                "set",
                "wg0",
                "peer",
                &foreign_public,
                "allowed-ips",
                "10.240.40.99/32",
            ],
        ),
        "inject the foreign peer",
    );
    assert!(
        wg_peers(&topo.a.netns).contains(&foreign_public),
        "foreign peer not present in the kernel before the restart"
    );

    // Crash with BOTH ledgers garbled: the applied ledger (no baseline →
    // full replay) and the direct ledger (no keep set → nothing survives
    // the replay by memory).
    std::fs::write(state_path(&state_dir), "{{{ not json").unwrap();
    std::fs::write(Path::new(&state_dir).join("direct.json"), "not json").unwrap();

    let mut second = agent_with_url(&topo.a, &state_dir, &server_url);
    second
        .tick()
        .expect("restarted agent replays over both corrupt ledgers");

    // The replay sweeps the foreign peer as drift (the plan has no peers),
    // and the corrupt direct ledger must not resurrect it as a keep set.
    let peers = wg_peers(&topo.a.netns);
    assert!(
        !peers.contains(&foreign_public),
        "leftover foreign peer survived the replay: {peers}"
    );
    assert!(
        peers.is_empty(),
        "the plan has no peers — kernel must end with none: {peers}"
    );
    assert!(
        readback_backend(&topo.a.netns)
            .device_plan_matches_sync(&good, &keys)
            .expect("readback after the sweep replay"),
        "kernel does not match the plan after the sweep"
    );
    let body =
        std::fs::read_to_string(state_path(&state_dir)).expect("ledger rewritten by the replay");
    assert!(
        serde_json::from_str::<AgentState>(&body)
            .expect("rewritten ledger is valid JSON")
            .last_good_plan
            .is_some(),
        "the replay re-persisted the last-good plan"
    );
    assert!(
        !body.contains(&topo.a.private_key),
        "the persisted state file must never carry the private key"
    );
}

/// P0 offline-restart (architecture review 2026-12-15 §3): a fresh process
/// start while the control plane is unreachable must replay the persisted
/// last-good plan — the kernel lost the tunnel across the restart and nothing
/// else would bring it back until the control plane returns.
///
/// The tick still surfaces the transport error (backoff + SLO visibility are
/// unchanged); the observable is the **kernel**: the tunnel is back after the
/// first failed tick. The replay is one-shot — a second offline round of the
/// same process must leave the ledger byte-identical (a converged process
/// never re-applies mid-outage).
#[test]
fn netstab08_offline_restart_replays_last_good_once() {
    let Some(topo) = Topology::setup("8d") else {
        return; // SKIP printed
    };
    let keys: BTreeSet<String> = BTreeSet::new();
    let good = good_plan();
    let server_url = spawn_lifecycle_server(serde_json::to_string(&good).unwrap());
    let state_dir = temp_state_dir("ns08-offline");

    // Boot 1: a healthy control plane establishes the tunnel and persists
    // the last-good plan.
    let mut first = agent_with_url(&topo.a, &state_dir, &server_url);
    first.tick().expect("first boot applies the plan");
    assert!(
        readback_backend(&topo.a.netns)
            .device_plan_matches_sync(&good, &keys)
            .expect("readback after the first boot"),
        "kernel does not match the plan after the first boot"
    );

    // The restart shape: the tunnel vanished across the restart (host reboot
    // analog) AND the control plane is unreachable (dead loopback port —
    // connection refused = Transport classification).
    drop(first);
    require_ok(
        &netns_exec(&topo.a.netns, &["ip", "link", "del", "wg0"]),
        "remove tunnel across the restart",
    );

    let mut second = agent_with_url(&topo.a, &state_dir, "http://127.0.0.1:1");
    let error = second
        .tick()
        .expect_err("the dead control plane must still surface as an error");
    assert!(
        error.starts_with("transport failure: "),
        "unexpected fetch classification: {error}"
    );
    assert!(
        readback_backend(&topo.a.netns)
            .device_plan_matches_sync(&good, &keys)
            .expect("readback after the offline replay"),
        "P0 regression: the offline restart did not replay the last-good plan"
    );

    // One-shot gate: the next offline round must not replay — the ledger is
    // rewritten on every apply (applied_at), so byte equality proves no
    // second replay happened.
    let ledger_before = std::fs::read(state_path(&state_dir)).expect("ledger present");
    let error = second
        .tick()
        .expect_err("still offline on the second round");
    assert!(
        error.starts_with("transport failure: "),
        "unexpected fetch classification: {error}"
    );
    let ledger_after = std::fs::read(state_path(&state_dir)).expect("ledger still present");
    assert_eq!(
        ledger_before, ledger_after,
        "a converged process re-applied mid-outage: the one-shot gate did not hold"
    );
    assert!(
        readback_backend(&topo.a.netns)
            .device_plan_matches_sync(&good, &keys)
            .expect("readback after the second offline round"),
        "kernel drifted on the second offline round"
    );
}
