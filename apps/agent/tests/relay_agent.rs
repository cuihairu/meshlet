//! Standalone `meshlet-relay-agent` tests (ADR-018):
//! - Cross-platform CLI / cleartext-HTTP config guard (never touches the kernel);
//! - Linux netns end-to-end: real WireGuard relay + client namespaces, full
//!   reconcile + MASQUERADE egress NAT + idempotent re-check + switch-off
//!   cleanup + HTTP receipt with real kernel handshake ages.

use std::process::Command;

#[test]
fn relay_agent_cli_and_cleartext_guard() {
    let bin = env!("CARGO_BIN_EXE_meshlet-relay-agent");
    let help = Command::new(bin).arg("--help").output().unwrap();
    assert!(help.status.success());
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(help_text.contains("Usage: meshlet-relay-agent"));
    assert!(help_text.contains("--service"));

    let version = Command::new(bin).arg("--version").output().unwrap();
    assert!(version.status.success());
    assert!(String::from_utf8_lossy(&version.stdout).contains("meshlet-relay-agent"));

    let no_args = Command::new(bin).output().unwrap();
    assert_eq!(no_args.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&no_args.stderr).contains("usage:"));

    let dir = std::env::temp_dir().join(format!("mra-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("insecure.toml");
    std::fs::write(
        &cfg,
        "server_url = \"http://203.0.113.10:8080\"\nrelay_token = \"mlr_x\"\n",
    )
    .unwrap();
    let out = Command::new(bin).arg(&cfg).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("allow_insecure_http"), "{stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(target_os = "linux")]
mod netns_e2e {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::process::Command;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use meshlet_agent::relay_agent::RelayAgent;
    use meshlet_config::RelayAgentConfig;
    use meshlet_domain::networking::relay::{
        BackbonePeer, RelayApplyReceipt, RelayDevicePeer, RelayPlan, TransportProtocol,
    };
    use meshlet_network::linux::LinuxNetworkBackend;

    fn sudo(args: &[&str]) -> std::process::Output {
        Command::new("sudo")
            .arg("-n")
            .args(args)
            .output()
            .expect("spawn sudo")
    }

    fn prerequisites() -> bool {
        for (cmd, args) in [
            ("wg", &["--version"][..]),
            ("sudo", &["-n", "true"][..]),
            ("sudo", &["-n", "ip", "netns", "list"][..]),
        ] {
            if !Command::new(cmd)
                .args(args)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
            {
                assert!(
                    std::env::var_os("MESHLET_REQUIRE_DATAPLANE").is_none(),
                    "required dataplane prerequisite failed"
                );
                eprintln!("SKIP: {cmd} unavailable");
                return false;
            }
        }
        true
    }

    fn netns(ns: &str, args: &[&str]) -> std::process::Output {
        let mut full = vec!["ip", "netns", "exec", ns];
        full.extend_from_slice(args);
        sudo(&full)
    }

    fn require_ok(out: &std::process::Output, what: &str) {
        assert!(
            out.status.success(),
            "{what} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// `wg set <iface> private-key <(cat)` with the key piped on stdin: on
    /// this machine wg's fopen of a key *path* is denied even under sudo (the
    /// trap the Linux backend documents in netdriver operations.rs), so only
    /// the bash process-substitution pipe is readable. The key goes in alone —
    /// private-key and peers must be two separate `wg set` calls, a merged
    /// call silently drops the peer (tests/wg_forwarding.rs).
    fn wg_set_private_key(ns: &str, ifname: &str, key: &str) {
        let mut cmd = Command::new("sudo");
        cmd.arg("-n");
        cmd.args(["ip", "netns", "exec", ns]);
        cmd.args(["bash", "-c", &format!("wg set {ifname} private-key <(cat)")]);
        let mut child = cmd
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn wg key bash");
        child
            .stdin
            .take()
            .expect("piped stdin")
            .write_all(format!("{key}\n").as_bytes())
            .expect("pipe the private key");
        let out = child.wait_with_output().expect("wg key wait");
        require_ok(&out, "wg set private-key");
    }

    fn genkey() -> (String, String) {
        let priv_out = Command::new("wg").arg("genkey").output().unwrap();
        let private = String::from_utf8_lossy(&priv_out.stdout).trim().to_string();
        let mut child = Command::new("wg")
            .arg("pubkey")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(private.as_bytes())
            .unwrap();
        let public = String::from_utf8_lossy(&child.wait_with_output().unwrap().stdout)
            .trim()
            .to_string();
        (private, public)
    }

    struct Cleanup {
        ns: Vec<String>,
        veth: String,
        dir: std::path::PathBuf,
    }

    impl Drop for Cleanup {
        fn drop(&mut self) {
            for ns in &self.ns {
                let _ = sudo(&["ip", "netns", "del", ns]);
            }
            let _ = sudo(&["ip", "link", "del", &self.veth]);
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn spawn_controller(
        plan: Arc<Mutex<RelayPlan>>,
        receipts: Arc<Mutex<Vec<RelayApplyReceipt>>>,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let plan = Arc::clone(&plan);
                let receipts = Arc::clone(&receipts);
                std::thread::spawn(move || {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 1024];
                    loop {
                        let n = stream.read(&mut chunk).unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(he) =
                            buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
                        {
                            let headers = String::from_utf8_lossy(&buf[..he]).to_ascii_lowercase();
                            if headers.contains("transfer-encoding:") && headers.contains("chunked")
                            {
                                if buf[he..].windows(5).any(|w| w == b"0\r\n\r\n") {
                                    break;
                                }
                            } else {
                                let len = headers
                                    .lines()
                                    .filter_map(|l| l.split_once(':'))
                                    .find(|(k, _)| k.trim() == "content-length")
                                    .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                                    .unwrap_or(0);
                                if buf.len() >= he + len {
                                    break;
                                }
                            }
                        }
                    }
                    let req = String::from_utf8_lossy(&buf);
                    let (status, body) = if req.starts_with("GET /api/v1/agent/relay/desired") {
                        assert!(req.contains("authorization: Bearer mlr_test-token"));
                        (
                            "200 OK",
                            serde_json::to_string(&*plan.lock().unwrap()).unwrap(),
                        )
                    } else if req.starts_with("POST /api/v1/agent/relay/applied") {
                        let payload = req.split("\r\n\r\n").nth(1).unwrap_or("{}");
                        let receipt: RelayApplyReceipt =
                            serde_json::from_str(payload.trim_end_matches('\0')).unwrap();
                        receipts.lock().unwrap().push(receipt);
                        ("204 No Content", String::new())
                    } else {
                        ("404 Not Found", "{}".to_string())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                });
            }
        });
        format!("http://{addr}")
    }

    #[test]
    fn standalone_relay_agent_reconciles_real_kernel_and_reports_receipt() {
        if !prerequisites() {
            return;
        }
        let pid = std::process::id();
        let relay_ns = format!("mra{pid}r");
        let client_ns = format!("mra{pid}c");
        let veth_r = format!("mra{pid}vr");
        let veth_c = format!("mra{pid}vc");
        let dir = std::env::temp_dir().join(format!("mra-e2e-{pid}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _cleanup = Cleanup {
            ns: vec![relay_ns.clone(), client_ns.clone()],
            veth: veth_r.clone(),
            dir: dir.clone(),
        };

        require_ok(&sudo(&["ip", "netns", "add", &relay_ns]), "add relay ns");
        require_ok(&sudo(&["ip", "netns", "add", &client_ns]), "add client ns");
        require_ok(
            &sudo(&[
                "ip", "link", "add", &veth_r, "type", "veth", "peer", "name", &veth_c,
            ]),
            "add veth",
        );
        require_ok(
            &sudo(&["ip", "link", "set", &veth_r, "netns", &relay_ns]),
            "move veth_r",
        );
        require_ok(
            &sudo(&["ip", "link", "set", &veth_c, "netns", &client_ns]),
            "move veth_c",
        );
        for (ns, dev, ip) in [
            (&relay_ns, &veth_r, "10.98.50.1/24"),
            (&client_ns, &veth_c, "10.98.50.2/24"),
        ] {
            require_ok(&netns(ns, &["ip", "link", "set", "lo", "up"]), "lo up");
            require_ok(
                &netns(ns, &["ip", "addr", "add", ip, "dev", dev]),
                "underlay ip",
            );
            require_ok(&netns(ns, &["ip", "link", "set", dev, "up"]), "veth up");
        }

        let (relay_priv, relay_pub) = genkey();
        let (client_priv, client_pub) = genkey();
        // The backbone peer is asserted by its public key only (the
        // readback below); the private key never enters this test.
        let (_backbone_priv, backbone_pub) = genkey();

        // Client wg0 dials the relay (10.98.50.1:51820) with keepalive 25s.
        // The key rides stdin (`<(cat)`), never a path — wg's fopen of a key
        // file is denied even under sudo (netdriver operations.rs), and
        // private-key / peers are two separate `wg set` calls (a merged call
        // silently drops the peer; tests/wg_forwarding.rs).
        require_ok(
            &netns(
                &client_ns,
                &["ip", "link", "add", "wg0", "type", "wireguard"],
            ),
            "client wg0 add",
        );
        wg_set_private_key(&client_ns, "wg0", &client_priv);
        require_ok(
            &netns(
                &client_ns,
                &[
                    "wg",
                    "set",
                    "wg0",
                    "listen-port",
                    "51820",
                    "peer",
                    &relay_pub,
                    "endpoint",
                    "10.98.50.1:51820",
                    "allowed-ips",
                    "10.240.60.0/24,192.168.90.0/24",
                    "persistent-keepalive",
                    "25",
                ],
            ),
            "client wg0 set",
        );
        require_ok(
            &netns(
                &client_ns,
                &["ip", "addr", "add", "10.240.60.2/24", "dev", "wg0"],
            ),
            "client wg0 addr",
        );
        require_ok(
            &netns(&client_ns, &["ip", "link", "set", "wg0", "up"]),
            "client wg0 up",
        );

        let plan = RelayPlan {
            network_id: "net-1".into(),
            relay_id: "relay-1".into(),
            relay_public_key: "self-relay".into(),
            revision: 1,
            listen_port: 51820,
            overlay_cidr: "10.240.60.0/24".parse().unwrap(),
            relay_overlay_address: "10.240.60.1".parse().unwrap(),
            mtu: Some(1420),
            full_tunnel: true,
            backbone_peers: vec![BackbonePeer {
                // Cloned: the same pubkey is asserted against the relay's
                // `wg show wg0 peers` readback after this plan is built.
                public_key: backbone_pub.clone(),
                overlay_address: "10.240.60.9".parse().unwrap(),
                endpoint: Some("10.98.50.2:51820".into()),
                transport: TransportProtocol::WgUdp,
                allowed_ips: vec![
                    "10.240.60.9/32".parse().unwrap(),
                    "192.168.90.0/24".parse().unwrap(),
                ],
            }],
            transport_ingress: None,
            path_tickets: Default::default(),
            udp_probe_targets: Default::default(),
            peer_transports: Default::default(),
            device_peers: vec![RelayDevicePeer {
                device_id: "client-1".into(),
                public_key: client_pub.clone(),
                overlay_address: "10.240.60.2".parse().unwrap(),
                is_home: true,
                allowed_ips: vec!["10.240.60.2/32".parse().unwrap()],
            }],
            desired_config_hash: "relay-e2e-hash-1".into(),
        };
        let plan_cell = Arc::new(Mutex::new(plan.clone()));
        let receipts = Arc::new(Mutex::new(Vec::<RelayApplyReceipt>::new()));
        let server_url = spawn_controller(Arc::clone(&plan_cell), Arc::clone(&receipts));

        let cfg = RelayAgentConfig::from_toml(&format!(
            "server_url = \"{server_url}\"\nrelay_token = \"mlr_test-token\"\nstate_dir = \"{}\"\npoll_interval_secs = 1\n",
            dir.display()
        ))
        .unwrap();
        let backend = LinuxNetworkBackend::new()
            .with_netns(&relay_ns)
            .with_sudo()
            .with_interface("wg0");
        let mut agent = RelayAgent::new(cfg, Some(relay_priv.clone()), backend).unwrap();

        // Round 1: real kernel apply + readback + receipt.
        let r1 = agent.reconcile_once(&plan);
        assert_eq!(r1.error, None, "first relay reconcile must succeed");
        agent.post_receipt(&r1).expect("post first receipt");
        assert_eq!(receipts.lock().unwrap().len(), 1);

        let peers =
            String::from_utf8_lossy(&netns(&relay_ns, &["wg", "show", "wg0", "peers"]).stdout)
                .into_owned();
        assert!(
            peers.contains(&client_pub) && peers.contains(&backbone_pub),
            "{peers}"
        );
        let nat = String::from_utf8_lossy(
            &netns(&relay_ns, &["iptables", "-t", "nat", "-S", "POSTROUTING"]).stdout,
        )
        .into_owned();
        assert!(
            nat.contains("-s 10.240.60.0/24") && nat.contains("MASQUERADE"),
            "full-tunnel MASQUERADE installed: {nat}"
        );
        // Wait for the client's first handshake to land on the relay.
        let deadline = Instant::now() + Duration::from_secs(10);
        let r2 = loop {
            let r = agent.reconcile_once(&plan);
            assert_eq!(r.error, None);
            if r.peer_handshakes.contains_key(&client_pub) || Instant::now() >= deadline {
                break r;
            }
            std::thread::sleep(Duration::from_millis(250));
        };
        assert!(
            r2.peer_handshakes.contains_key(&client_pub),
            "relay observed the client handshake: {:?}",
            r2.peer_handshakes
        );
        agent.post_receipt(&r2).unwrap();
        assert_eq!(receipts.lock().unwrap().len(), 2);
        assert_eq!(receipts.lock().unwrap()[1].plan_hash, "relay-e2e-hash-1");

        // Idempotency: ledger applied_at unchanged on an UpToDate round.
        let ledger_path = dir.join("relay-applied.json");
        let before = std::fs::read_to_string(&ledger_path).unwrap();
        assert!(!before.contains(&relay_priv));
        let r3 = agent.reconcile_once(&plan);
        assert_eq!(r3.error, None);
        assert_eq!(std::fs::read_to_string(&ledger_path).unwrap(), before);

        // Turn full_tunnel OFF: MASQUERADE removed, no stale NAT left behind.
        let mut off = plan.clone();
        off.revision = 2;
        off.full_tunnel = false;
        off.desired_config_hash = "relay-e2e-hash-2".into();
        *plan_cell.lock().unwrap() = off.clone();
        let r4 = agent.reconcile_once(&off);
        assert_eq!(r4.error, None);
        let nat_after = String::from_utf8_lossy(
            &netns(&relay_ns, &["iptables", "-t", "nat", "-S", "POSTROUTING"]).stdout,
        )
        .into_owned();
        assert!(
            !nat_after.contains("meshlet hub-egress"),
            "hub-egress MASQUERADE removed when full_tunnel turns off: {nat_after}"
        );
    }
}
