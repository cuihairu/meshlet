//! NET-STAB-06 netns acceptance: the multi-signal health arbitration against
//! **real kernel evidence** ([todo.md](../../../todo.md) NET-STAB-06).
//!
//! Three fault rows, one topology (host `wg0` ↔ netns `wg1` over a veth pair,
//! no persistent keepalive — exactly what the Linux direct promote installs):
//!
//! | Row                            | Injected fault                              | Deterministic result                                    |
//! |--------------------------------|---------------------------------------------|---------------------------------------------------------|
//! | ICMP blackhole + live traffic  | underlay ICMP dropped both ways, tunnel up  | probes dead, handshake fresh, bytes advancing → no demote, arbitration says `up` |
//! | handshake frozen + live tx     | inbound UDP from the peer dropped (one-way) | handshake freezes (ages grow), tx keeps advancing → demote **withheld** |
//! | handshake frozen + silence     | same drop, no traffic between samples       | counters frozen → demote **proceeds** carrying `path arbitration` evidence |
//!
//! The direct health window is 240s, so the frozen-handshake rows reach the
//! stale branch by a single explicit time shift at the decision boundary
//! (`real_age + 300`); the fault itself is real — the handshake genuinely
//! stops renewing under the blackhole (its raw growth is asserted) and the
//! traffic evidence comes from real cumulative counter deltas.
//!
//! Prerequisites follow [common::prerequisites] — missing them prints `SKIP:`
//! and returns (unprivileged CI stays green); `MESHLET_REQUIRE_DATAPLANE=1`
//! requires them. Object names go through [common::tag] (`mlg<pid>6*`), so
//! crash leftovers are reaped by the shared preflight without touching
//! concurrently running tests.

#![cfg(target_os = "linux")]

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::process::Command;
use std::time::{Duration, Instant};

use meshlet_domain::{
    arbitrate_path_health, DeviceId, EndpointCandidate, HandshakeEvidence, Ipv4Cidr, PathSignals,
    PeerEndpoints, ProbeEvidence, TrafficEvidence,
};
use meshlet_network::linux::LinuxNetworkBackend;
use meshlet_network::{NetworkDiagnostics, WgPeerDiagnostic};

use meshlet_agent::direct::{DirectManager, DirectUpdate, PathHealthContext};

use crate::common::{
    netns_exec, preflight_cleanup, prerequisites, require_ok, sudo, tag, wg_genkey, wg_pubkey,
};

/// Underlay addressing: the host-side veth leg faces the namespace.
const NS_UNDERLAY: &str = "10.199.9.2";
const HOST_UNDERLAY: &str = "10.199.9.1";
/// Overlay VIPs (the wg tunnel addresses).
const HOST_VIP: Ipv4Addr = Ipv4Addr::new(10, 240, 9, 1);
const NS_VIP: Ipv4Addr = Ipv4Addr::new(10, 240, 9, 2);
const HOST_PORT: u16 = 16281;
const NS_PORT: u16 = 16282;

// ---------------------------------------------------------------- harness

struct Harness {
    ns: String,
    ns_public_key: String,
    wg_host: String,
    veth_host: String,
    /// The namespace-side underlay leg; row 1's ICMP rules are scoped to it so
    /// decapsulated overlay ICMP (which arrives on the wg link) stays alive.
    veth_ns: String,
    backend: LinuxNetworkBackend,
    /// Host-side iptables rules to remove on drop (netns rules die with the ns).
    host_rules: Vec<Vec<String>>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        for rule in &self.host_rules {
            let mut full = vec!["iptables", "-D"];
            full.extend(rule.iter().map(String::as_str));
            let _ = sudo(&full);
        }
        let _ = sudo(&["ip", "netns", "del", &self.ns]);
        let _ = sudo(&["ip", "link", "del", &self.wg_host]);
        let _ = sudo(&["ip", "link", "del", &self.veth_host]);
    }
}

fn ping(to: Ipv4Addr, count: u8) -> bool {
    Command::new("ping")
        .args(["-c", &count.to_string(), "-W", "2", &to.to_string()])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// `wg set <iface> private-key <(cat)` with the key piped on stdin.
///
/// On this machine wg's fopen of a key *path* is denied even under sudo —
/// the trap the Linux backend documents in netdriver operations.rs; only the
/// bash process-substitution /dev/fd pipe is readable. The key never enters
/// argv nor lands on disk.
fn wg_set_private_key(ns: Option<&str>, ifname: &str, key: &str) {
    use std::io::Write;
    use std::process::Stdio;
    let script = format!("wg set {ifname} private-key <(cat)");
    let mut cmd = Command::new("sudo");
    cmd.arg("-n");
    if let Some(ns) = ns {
        cmd.args(["ip", "netns", "exec", ns]);
    }
    cmd.args(["bash", "-c", &script]);
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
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

impl Harness {
    fn add_host_rule(&mut self, args: &[&str]) {
        let mut full = vec!["iptables", "-I"];
        full.extend_from_slice(args);
        require_ok(&sudo(&full), "host iptables add");
        self.host_rules
            .push(args.iter().map(|s| s.to_string()).collect());
    }

    /// The peer's kernel snapshot on the host side (counters + handshake).
    fn peer_diag(&self) -> WgPeerDiagnostic {
        let net: NetworkDiagnostics = self.backend.diagnostics_sync().expect("diagnostics");
        net.wg
            .into_iter()
            .find(|p| p.public_key == self.ns_public_key)
            .expect("peer entry in host wg dump")
    }

    fn handshake_age(&self) -> u64 {
        self.backend
            .handshake_ages_sync()
            .expect("handshake ages")
            .get(&self.ns_public_key)
            .copied()
            .expect("peer handshake age")
    }
}

/// Bring up host wg0 ↔ ns wg1 over one veth pair and complete a handshake
/// with a real overlay ping. `None` (after a SKIP print) when the dataplane
/// prerequisites are missing.
fn setup() -> Option<Harness> {
    prerequisites()?;
    preflight_cleanup();
    let ns = tag("6x");
    let veth_host = tag("6v");
    let veth_ns = tag("6u");
    let wg_host = tag("6h");
    let wg_ns = tag("6i");
    let _ = sudo(&["ip", "netns", "del", &ns]);
    let _ = sudo(&["ip", "link", "del", &wg_host]);
    let _ = sudo(&["ip", "link", "del", &veth_host]);

    let host_private = wg_genkey()?;
    let ns_private = wg_genkey()?;
    let host_public = wg_pubkey(&host_private)?;
    let ns_public_key = wg_pubkey(&ns_private)?;

    // Underlay veth pair.
    require_ok(&sudo(&["ip", "netns", "add", &ns]), "netns add");
    require_ok(
        &sudo(&[
            "ip", "link", "add", &veth_host, "type", "veth", "peer", "name", &veth_ns,
        ]),
        "veth add",
    );
    require_ok(
        &sudo(&["ip", "link", "set", &veth_ns, "netns", &ns]),
        "veth into ns",
    );
    require_ok(
        &sudo(&[
            "ip",
            "addr",
            "add",
            &format!("{HOST_UNDERLAY}/24"),
            "dev",
            &veth_host,
        ]),
        "host underlay addr",
    );
    require_ok(
        &netns_exec(
            &ns,
            &[
                "ip",
                "addr",
                "add",
                &format!("{NS_UNDERLAY}/24"),
                "dev",
                &veth_ns,
            ],
        ),
        "ns underlay addr",
    );
    require_ok(
        &sudo(&["ip", "link", "set", &veth_host, "up"]),
        "veth host up",
    );
    require_ok(
        &netns_exec(&ns, &["ip", "link", "set", &veth_ns, "up"]),
        "veth ns up",
    );
    require_ok(
        &netns_exec(&ns, &["ip", "link", "set", "lo", "up"]),
        "ns lo up",
    );

    // wg pair, no persistent keepalive (exactly the Linux direct promote shape).
    // The private key goes through `wg set ... private-key <(cat)` + piped
    // stdin — on this machine wg's fopen of a key *path* is denied, the same
    // trap the Linux backend works around (netdriver operations.rs).
    require_ok(
        &sudo(&["ip", "link", "add", &wg_host, "type", "wireguard"]),
        "host wg add",
    );
    wg_set_private_key(None, &wg_host, &host_private);
    require_ok(
        &sudo(&["wg", "set", &wg_host, "listen-port", &HOST_PORT.to_string()]),
        "host wg listen-port",
    );
    require_ok(
        &sudo(&[
            "wg",
            "set",
            &wg_host,
            "peer",
            &ns_public_key,
            "allowed-ips",
            &format!("{NS_VIP}/32"),
            "endpoint",
            &format!("{NS_UNDERLAY}:{NS_PORT}"),
        ]),
        "host wg peer",
    );
    require_ok(
        &sudo(&[
            "ip",
            "addr",
            "add",
            &format!("{HOST_VIP}/24"),
            "dev",
            &wg_host,
        ]),
        "host wg addr",
    );
    require_ok(&sudo(&["ip", "link", "set", &wg_host, "up"]), "host wg up");
    require_ok(
        &netns_exec(&ns, &["ip", "link", "add", &wg_ns, "type", "wireguard"]),
        "ns wg add",
    );
    wg_set_private_key(Some(&ns), &wg_ns, &ns_private);
    require_ok(
        &netns_exec(
            &ns,
            &["wg", "set", &wg_ns, "listen-port", &NS_PORT.to_string()],
        ),
        "ns wg listen-port",
    );
    require_ok(
        &netns_exec(
            &ns,
            &[
                "wg",
                "set",
                &wg_ns,
                "peer",
                &host_public,
                "allowed-ips",
                &format!("{HOST_VIP}/32"),
                "endpoint",
                &format!("{HOST_UNDERLAY}:{HOST_PORT}"),
            ],
        ),
        "ns wg peer",
    );
    require_ok(
        &netns_exec(
            &ns,
            &["ip", "addr", "add", &format!("{NS_VIP}/24"), "dev", &wg_ns],
        ),
        "ns wg addr",
    );
    require_ok(
        &netns_exec(&ns, &["ip", "link", "set", &wg_ns, "up"]),
        "ns wg up",
    );

    // A real overlay ping completes the handshake.
    let start = Instant::now();
    let handshook = loop {
        if ping(NS_VIP, 2) {
            break true;
        }
        if start.elapsed() > Duration::from_secs(30) {
            break false;
        }
        std::thread::sleep(Duration::from_millis(500));
    };
    assert!(handshook, "overlay ping across the wg pair did not come up");

    let backend = LinuxNetworkBackend::new()
        .with_sudo()
        .with_interface(&wg_host);
    Some(Harness {
        ns,
        ns_public_key,
        wg_host,
        veth_host,
        veth_ns,
        backend,
        host_rules: Vec::new(),
    })
}

// ---------------------------------------------------------------- manager drive

fn wanted_peer(ns_public_key: &str) -> PeerEndpoints {
    PeerEndpoints {
        device_id: DeviceId("mlt6-ns".into()),
        public_key: ns_public_key.to_string(),
        virtual_ipv4: NS_VIP,
        name: "mlt6-ns-name".into(),
        endpoints: vec![EndpointCandidate::lan(
            NS_UNDERLAY.parse().unwrap(),
            NS_PORT,
        )],
        punch_suitability: None,
        candidate_origins: vec![],
    }
}

fn plan_inputs() -> [Ipv4Cidr; 2] {
    [
        "10.199.9.0/24".parse().unwrap(),
        "10.240.9.0/24".parse().unwrap(),
    ]
}

/// Establish the managed peer as `Direct` in a fresh manager (Relay ->
/// DirectPending -> Direct is one cycle each; the state machine itself is
/// pinned in-crate).
fn establish_direct(manager: &mut DirectManager, ns_public_key: &str) {
    let wanted = vec![wanted_peer(ns_public_key)];
    let [lan_subnets, scope] = plan_inputs();
    for _ in 0..2 {
        let (updates, _) = manager.apply_plan(
            &wanted,
            &[lan_subnets],
            scope,
            HOST_VIP,
            &BTreeMap::from([(ns_public_key.to_string(), 5u64)]),
            &BTreeMap::new(),
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeMap::new(),
            &PathHealthContext::inert(),
        );
        assert!(
            !updates
                .iter()
                .any(|u| matches!(u, DirectUpdate::Demote { .. })),
            "establish produced demotes: {updates:?}"
        );
    }
    assert_eq!(
        manager.status_of(ns_public_key).map(|p| p.state),
        Some(meshlet_domain::PeerLinkState::Direct)
    );
}

fn record_sample(manager: &mut DirectManager, key: &str, sample: &WgPeerDiagnostic) {
    manager.record_peer_status(
        key,
        None,
        None,
        (sample.last_handshake > 0).then_some(sample.last_handshake),
        sample.rx_bytes,
        sample.tx_bytes,
    );
}

#[test]
fn netstab06_arbitration_under_real_blackholes() {
    let mut topo = match setup() {
        Some(t) => t,
        None => return, // SKIP printed
    };
    let mut manager = DirectManager::new();
    establish_direct(&mut manager, &topo.ns_public_key);
    let key = topo.ns_public_key.clone();
    let [lan_subnets, scope] = plan_inputs();
    let wanted = vec![wanted_peer(&key)];

    // ---- Row 1: underlay ICMP blackhole + live tunnel traffic + fresh
    // handshake. The probes die (real underlay ping fails), the tunnel keeps
    // carrying traffic (real overlay ping succeeds) and the counters really
    // advance. Nothing may demote the fresh link, and the arbitration verdict
    // on the collected signals is `up` — ICMP total loss never overrides a
    // fresh handshake / advancing traffic.
    // Scoped to the underlay leg only: iptables INPUT would otherwise also see
    // the *decapsulated* overlay ICMP arriving on the wg link and kill the
    // very tunnel traffic this row keeps alive.
    require_ok(
        &netns_exec(
            &topo.ns,
            &[
                "iptables",
                "-I",
                "INPUT",
                "-i",
                &topo.veth_ns,
                "-p",
                "icmp",
                "-j",
                "DROP",
            ],
        ),
        "ns icmp in drop",
    );
    require_ok(
        &netns_exec(
            &topo.ns,
            &[
                "iptables",
                "-I",
                "OUTPUT",
                "-o",
                &topo.veth_ns,
                "-p",
                "icmp",
                "-j",
                "DROP",
            ],
        ),
        "ns icmp out drop",
    );
    assert!(
        !ping(NS_UNDERLAY.parse().unwrap(), 2),
        "underlay ICMP blackhole did not take effect"
    );
    assert!(
        ping(NS_VIP, 3),
        "overlay traffic died under the ICMP blackhole"
    );
    let before = topo.peer_diag();
    assert!(
        ping(NS_VIP, 3),
        "overlay traffic died under the ICMP blackhole"
    );
    let after = topo.peer_diag();
    assert!(
        after.tx_bytes > before.tx_bytes && after.rx_bytes > before.rx_bytes,
        "tunnel counters did not advance under live traffic"
    );
    record_sample(&mut manager, &key, &before);
    record_sample(&mut manager, &key, &after);
    assert_eq!(
        manager.traffic_evidence(&key),
        TrafficEvidence::Advancing {
            rx_bytes: after.rx_bytes,
            tx_bytes: after.tx_bytes
        }
    );
    let ages = topo.handshake_age();
    assert!(ages < 60, "handshake unexpectedly stale in row 1: {ages}s");
    let signals = PathSignals {
        handshake: HandshakeEvidence::Observed { age_secs: ages },
        // The SEL-001 probe window under a total ICMP blackhole reads 100% loss.
        probe: ProbeEvidence::Window {
            loss_rate: 1.0,
            samples: 4,
        },
        traffic: manager.traffic_evidence(&key),
        control_plane_online: Some(true),
        underlay_changed: false,
    };
    let verdict = arbitrate_path_health(&signals);
    assert_eq!(
        verdict.as_str(),
        "up",
        "blackholed probes flipped a live link: {}",
        verdict.reason()
    );
    let (updates, _) = manager.apply_plan(
        &wanted,
        &[lan_subnets],
        scope,
        HOST_VIP,
        &BTreeMap::from([(key.clone(), ages)]),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    assert!(
        !updates
            .iter()
            .any(|u| matches!(u, DirectUpdate::Demote { .. })),
        "row 1 demoted a live link: {updates:?}"
    );

    // ---- Row 2: one-way UDP blackhole freezes the handshake while tx keeps
    // advancing. The overlay ping now really fails (the peer's replies die),
    // yet the demote of the established link must be withheld on the
    // advancing-tx evidence. The time shift reaches the 240s window without a
    // wall-clock wait; the freeze itself is asserted from the raw ages.
    topo.add_host_rule(&[
        "INPUT",
        "-p",
        "udp",
        "--sport",
        &NS_PORT.to_string(),
        "-j",
        "DROP",
    ]);
    assert!(
        !ping(NS_VIP, 2),
        "overlay ping still succeeded under the one-way UDP drop"
    );
    let frozen_1 = topo.handshake_age();
    std::thread::sleep(Duration::from_secs(3));
    let frozen_2 = topo.handshake_age();
    assert!(
        frozen_2 > frozen_1,
        "handshake kept renewing under the UDP blackhole ({frozen_1} -> {frozen_2})"
    );
    // Real traffic push: packets are sent (tx advances) even though replies die.
    let _ = ping(NS_VIP, 3);
    let sample1 = topo.peer_diag();
    let _ = ping(NS_VIP, 3);
    let sample2 = topo.peer_diag();
    assert!(
        sample2.tx_bytes > sample1.tx_bytes,
        "tx did not advance under the UDP blackhole (data not being sent)"
    );
    record_sample(&mut manager, &key, &sample1);
    record_sample(&mut manager, &key, &sample2);
    let stale_age = topo.handshake_age() + 300;
    let (updates, records) = manager.apply_plan(
        &wanted,
        &[lan_subnets],
        scope,
        HOST_VIP,
        &BTreeMap::from([(key.clone(), stale_age)]),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        // Empty context maps: the traffic evidence is merged from the manager
        // inside apply_plan; no probe window — the tx evidence alone must
        // carry the withhold.
        &PathHealthContext {
            probe: &BTreeMap::new(),
            traffic: &BTreeMap::new(),
            control_plane_online: Some(true),
            underlay_changed: false,
        },
    );
    assert!(
        !updates
            .iter()
            .any(|u| matches!(u, DirectUpdate::Demote { .. })),
        "row 2 demoted a link with advancing tx: {updates:?}"
    );
    assert!(
        records
            .iter()
            .any(|r| r.reason.contains("withheld by path health arbitration")),
        "withhold decision not recorded: {records:?}"
    );
    assert_eq!(
        manager.status_of(&key).map(|p| p.state),
        Some(meshlet_domain::PeerLinkState::Direct),
        "row 2 left the direct state"
    );

    // ---- Row 3: the same frozen handshake with a silent path (no traffic
    // between the two samples). The demote proceeds and carries the
    // arbitration evidence (unknown: no probe window, traffic frozen).
    std::thread::sleep(Duration::from_secs(2));
    let sample3 = topo.peer_diag();
    std::thread::sleep(Duration::from_secs(2));
    let sample4 = topo.peer_diag();
    assert_eq!(
        (sample3.rx_bytes, sample3.tx_bytes),
        (sample4.rx_bytes, sample4.tx_bytes),
        "counters moved without any traffic (keepalive present?)"
    );
    record_sample(&mut manager, &key, &sample3);
    record_sample(&mut manager, &key, &sample4);
    let stale_age = topo.handshake_age() + 300;
    let (updates, records) = manager.apply_plan(
        &wanted,
        &[lan_subnets],
        scope,
        HOST_VIP,
        &BTreeMap::from([(key.clone(), stale_age)]),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    assert!(
        updates
            .iter()
            .any(|u| matches!(u, DirectUpdate::Demote { .. })),
        "row 3 did not demote a dead-silent path: {updates:?}"
    );
    assert!(
        records
            .iter()
            .any(|r| r.reason.contains("path arbitration")),
        "demote record lost its arbitration evidence: {records:?}"
    );
    assert_eq!(
        manager.status_of(&key).map(|p| p.state),
        Some(meshlet_domain::PeerLinkState::Relay),
        "row 3 did not fall back to relay"
    );
}
