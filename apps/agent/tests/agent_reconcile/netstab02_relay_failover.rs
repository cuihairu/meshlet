//! NET-STAB-02 / ADR-018 netns acceptance slice: multi-relay peer-table
//! arrangement, local evidence-driven failover onto a warm backup, no
//! gratuitous failback when the primary recovers, and re-anchoring when a
//! plan revision drops the active relay.
//!
//! Real kernel WireGuard interfaces run in three namespaces:
//! - relay-1 = `topo.hub` (`10.98.0.10:51820`, overlay `10.240.0.1`)
//! - client  = `topo.a`    (`10.98.0.20`, overlay `10.240.0.2`)
//! - relay-2 = `topo.b`    (`10.98.0.30:51820`, overlay `10.240.0.3`)
//!
//! Both relays are present in the client's kernel peer table from the start
//! (backup holds only its `/32` + keepalive), so relay-2 handshakes while
//! relay-1 is down. Once relay-2's handshake is observed, the next reconcile
//! promotes relay-2 to `peers[0]` (taking over `10.240.0.0/24`) without any
//! control-plane failover call. Stale-handshake (240s window) and cooldown
//! timing are covered by the pure unit tests in `agent/relay_failover.rs`.

#![cfg(target_os = "linux")]

use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use meshlet_agent::reconcile::Reason;
use meshlet_agent::Agent;
use meshlet_config::{AgentConfig, DataplaneConfig};
use meshlet_domain::networking::relay_set::RelayDescriptor;
use meshlet_network::linux::LinuxNetworkBackend;
use meshlet_network::{DevicePlan, PeerConfig, TunnelConfig};

use crate::common::{netns_exec, require_ok, temp_state_dir, wg_set_private_key, Node, Topology};

fn http_response(status: u16, reason: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
        body.len(),
        body
    )
}

/// Loopback control plane serving the current plan JSON (swappable to model a
/// plan revision); all other agent calls get a `200 []`.
fn spawn_plan_server(plan: Arc<Mutex<DevicePlan>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind relay mock");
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
                let body = serde_json::to_string(&*plan.lock().unwrap()).unwrap();
                http_response(200, "OK", &body)
            } else {
                http_response(200, "OK", "[]")
            };
            std::io::Write::write_all(&mut stream, resp.as_bytes()).ok();
        }
    });
    format!("http://{addr}")
}

fn agent_for(node: &Node, state_dir: &str, server_url: &str) -> Agent {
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

fn start_relay(relay: &Node, client_pub: &str) {
    let ns = &relay.netns;
    require_ok(
        &netns_exec(ns, &["ip", "link", "add", "wg0", "type", "wireguard"]),
        "relay wg0 add",
    );
    // The key rides stdin (`<(cat)`), never a path: wg's fopen of a key file
    // is denied even under sudo (the netdriver operations.rs trap), and the
    // key must not land on disk in a world-readable /tmp either.
    wg_set_private_key(ns, "wg0", &relay.private_key);
    // private-key and peers are two separate `wg set` calls — a merged call
    // silently drops the peer (measured; see tests/wg_forwarding.rs).
    require_ok(
        &netns_exec(ns, &["wg", "set", "wg0", "listen-port", "51820"]),
        "relay wg0 listen-port",
    );
    require_ok(
        &netns_exec(
            ns,
            &[
                "wg",
                "set",
                "wg0",
                "peer",
                client_pub,
                "allowed-ips",
                "10.240.0.2/32",
            ],
        ),
        "relay wg0 peer",
    );
    require_ok(
        &netns_exec(
            ns,
            &[
                "ip",
                "addr",
                "add",
                &format!("{}/24", relay.overlay),
                "dev",
                "wg0",
            ],
        ),
        "relay wg0 addr",
    );
    require_ok(
        &netns_exec(ns, &["ip", "link", "set", "wg0", "up"]),
        "relay up",
    );
}

fn descriptor(node: &Node) -> RelayDescriptor {
    RelayDescriptor {
        public_key: node.public_key.clone(),
        overlay_address: node.overlay.parse().unwrap(),
        endpoints: vec![format!("{}:51820", node.underlay).parse().unwrap()],
    }
}

fn two_relay_plan(relay1: &Node, relay2: &Node) -> DevicePlan {
    let relays = vec![descriptor(relay1), descriptor(relay2)];
    let peers = vec![
        PeerConfig {
            public_key: relay1.public_key.clone(),
            allowed_ips: vec!["10.240.0.0/24".parse().unwrap()],
            endpoint: Some(format!("{}:51820", relay1.underlay)),
            persistent_keepalive_secs: Some(25),
        },
        PeerConfig {
            public_key: relay2.public_key.clone(),
            allowed_ips: vec!["10.240.0.3/32".parse().unwrap()],
            endpoint: Some(format!("{}:51820", relay2.underlay)),
            persistent_keepalive_secs: Some(25),
        },
    ];
    let mut plan = DevicePlan {
        desired_revision: 1,
        hub_port: Some(51820),
        tunnel: TunnelConfig {
            name: "wg0".into(),
            address: "10.240.0.2".parse().unwrap(),
            address_prefix: 24,
            listen_port: None,
            peers,
            mtu: None,
            private_key: None,
        },
        routes: Vec::new(),
        nat_rules: Vec::new(),
        hub_address: Some(relay1.overlay.parse().unwrap()),
        publish: None,
        ssh_config: None,
        relays,
        // No TCP fallback carriers in this slice: the failover evidence runs
        // over plain WireGuard UDP (`TransportProtocol::WgUdp` relays above).
        relay_tcp_paths: Default::default(),
        desired_config_hash: String::new(),
    };
    use sha2::{Digest, Sha256};
    plan.desired_config_hash = format!("{:x}", Sha256::digest(serde_json::to_vec(&plan).unwrap()));
    plan
}

/// The kernel peer currently owning `10.240.0.0/24` (`wg show wg0 allowed-ips`).
fn owner_of_overlay(ns: &str) -> String {
    let out = netns_exec(ns, &["wg", "show", "wg0", "allowed-ips"]);
    require_ok(&out, "wg show allowed-ips");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find(|l| l.contains("10.240.0.0/24"))
        .and_then(|l| l.split_whitespace().next())
        .unwrap_or_default()
        .to_string()
}

#[test]
fn netstab02_warm_backup_takes_over_and_recovered_primary_does_not_preempt() {
    let Some(topo) = Topology::setup("2r") else {
        return; // SKIP printed
    };
    // Only relay-2 starts listening; relay-1 is down (Never handshakes).
    start_relay(&topo.b, &topo.a.public_key);

    let initial = two_relay_plan(&topo.hub, &topo.b);
    let plan_cell = Arc::new(Mutex::new(initial.clone()));
    let server_url = spawn_plan_server(Arc::clone(&plan_cell));
    let state_dir = temp_state_dir("ns02-relay-fo");
    let mut agent = agent_for(&topo.a, &state_dir, &server_url);

    // Round 1: applies the two-relay table; relay-1 is down, relay-2 handshakes.
    let d1 = agent.reconcile(&initial).expect("initial reconcile");
    assert_eq!(d1.reason, Reason::NoLocalLedger);
    assert!(
        topo.wait_handshake(&topo.a.netns),
        "backup relay must handshake while installed as a /32 peer"
    );
    assert_eq!(owner_of_overlay(&topo.a.netns), topo.hub.public_key);

    // Round 2: relay-1 has Never handshook, relay-2 is verified → promote relay-2.
    let d2 = agent.reconcile(&initial).expect("failover reconcile");
    assert_eq!(d2.reason, Reason::RelayFailedOver);
    assert!(d2.needs_apply);
    assert_eq!(
        owner_of_overlay(&topo.a.netns),
        topo.b.public_key,
        "verified backup takes over the shared overlay prefix"
    );
    assert!(topo.ping_within(
        &topo.a.netns,
        "10.240.0.3",
        std::time::Duration::from_secs(5)
    ));

    let ledger_raw =
        std::fs::read_to_string(std::path::Path::new(&state_dir).join("relay-set.json"))
            .expect("relay-set ledger written");
    let ledger: serde_json::Value = serde_json::from_str(&ledger_raw).unwrap();
    assert_eq!(
        ledger["active_public_key"],
        serde_json::json!(topo.b.public_key)
    );
    assert!(!ledger_raw.contains(&topo.a.private_key));

    // Round 3: bring relay-1 up; it handshakes too, but the healthy incumbent
    // (relay-2) is NOT preempted.
    start_relay(&topo.hub, &topo.a.public_key);
    std::thread::sleep(std::time::Duration::from_millis(500));
    let d3 = agent.reconcile(&initial).expect("no-preemption reconcile");
    assert_eq!(d3.reason, Reason::UpToDate);
    assert!(!d3.needs_apply);
    assert_eq!(owner_of_overlay(&topo.a.netns), topo.b.public_key);

    // Round 4: a plan revision drops relay-2 (maintenance/drain): the agent
    // re-anchors onto the verified relay-1 and hands the overlay prefix back.
    let mut revised = two_relay_plan(&topo.hub, &topo.b);
    revised.relays.truncate(1);
    revised.tunnel.peers.truncate(1);
    revised.hub_address = Some(topo.hub.overlay.parse().unwrap());
    {
        use sha2::{Digest, Sha256};
        revised.desired_config_hash.clear();
        revised.desired_config_hash = format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&revised).unwrap())
        );
    }
    *plan_cell.lock().unwrap() = revised.clone();
    let d4 = agent.reconcile(&revised).expect("re-anchor reconcile");
    // The revision itself is a kernel-slice change (the peer table is truncated
    // with the relay set), so the decision log names it `DesiredConfigChanged`;
    // a revision that only shrank `relays` would leave the kernel sub-plan hash
    // alone and be reported as `RelayFailedOver`. Either way the re-anchor runs,
    // and the assertions below are what actually prove it.
    assert!(d4.needs_apply, "a relay-set revision must apply: {d4:?}");
    assert!(
        matches!(
            d4.reason,
            Reason::DesiredConfigChanged | Reason::RelayFailedOver
        ),
        "unexpected cause for the re-anchor: {d4:?}"
    );
    assert_eq!(owner_of_overlay(&topo.a.netns), topo.hub.public_key);
    assert!(topo.ping_within(
        &topo.a.netns,
        "10.240.0.1",
        std::time::Duration::from_secs(5)
    ));

    let _ = std::fs::remove_dir_all(&state_dir);
}
