//! DirectManager cases: the link_statuses report contract, ledger save/load round trips and
//! self-healing, and the record_*/clear_endpoint enrichment boundary (R-DIAG-2).

use super::*;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};

#[test]
fn link_statuses_report_active_direct_links_only() {
    let mut manager = DirectManager::new();
    // No peers under management -> an empty report (the UI renders it as relay by default).
    assert!(manager.link_statuses().is_empty());

    // Pending (cycle 1): state direct_pending, with no handshake reading.
    let wanted = vec![peer("peer-b", "10.240.0.3", &[lan("192.168.1.50", 51821)])];
    manager.apply_plan(
        &wanted,
        &[cidr(HOME)],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    assert_eq!(
        manager.link_statuses(),
        vec![DirectLinkStatus {
            public_key: "peer-b".into(),
            virtual_ipv4: "10.240.0.3".parse().unwrap(),
            link_state: "direct_pending".into(),
            last_handshake_age_secs: None,
            peer_name: "peer-b-name".into(),
            connection_mode: "direct_pending".into(),
            endpoint: String::new(),
            rtt_ms: None,
            rtt_source: None,
            last_handshake_at: None,
            rx_bytes: 0,
            tx_bytes: 0,
            candidates: vec![],
            punch: None,
        }]
    );

    // A healthy handshake -> Direct, carrying the handshake-age snapshot taken at probe time.
    let mut ages = BTreeMap::new();
    ages.insert("peer-b".into(), 7u64);
    manager.apply_plan(
        &wanted,
        &[cidr(HOME)],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &ages,
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    assert_eq!(
        manager.link_statuses(),
        vec![DirectLinkStatus {
            public_key: "peer-b".into(),
            virtual_ipv4: "10.240.0.3".parse().unwrap(),
            link_state: "direct".into(),
            last_handshake_age_secs: Some(7),
            peer_name: "peer-b-name".into(),
            connection_mode: "p2p_direct".into(),
            endpoint: String::new(),
            rtt_ms: None,
            rtt_source: None,
            last_handshake_at: None,
            rx_bytes: 0,
            tx_bytes: 0,
            candidates: vec![],
            punch: None,
        }]
    );

    // Fallback (candidate revoked) -> the peer is no longer reported.
    manager.apply_plan(
        &[],
        &[cidr(HOME)],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    assert!(manager.link_statuses().is_empty());
}

#[test]
fn configured_underlay_reaches_the_manager_and_promotes() {
    let mut manager = DirectManager::new().with_trusted_underlays(vec![cidr("10.147.19.0/24")]);
    let underlay = EndpointCandidate::underlay("10.147.19.97".parse().unwrap(), 51820);
    let wanted = vec![peer("peer-b", "10.240.0.3", &[underlay])];

    let (updates, _) = manager.apply_plan(
        &wanted,
        &[],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );

    assert_eq!(updates.len(), 1, "{updates:?}");
    assert!(matches!(
        &updates[0],
        DirectUpdate::Promote { endpoint, verified: false, .. }
            if *endpoint == underlay.socket()
    ));
}

#[test]
fn ledger_round_trips_the_keep_set_and_restores_as_direct() {
    let root = std::env::temp_dir().join(format!("meshlet-direct-ledger-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("direct.json");

    let mut manager = DirectManager::new();
    let _updates = manager.apply_plan(
        &[peer("peer-a", "10.240.0.3", &[lan("192.168.1.50", 51821)])],
        &[cidr(HOME)],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    manager.save(&path).expect("ledger write");

    // Restored from the ledger: the keep set is intact and the peer is held as "established".
    let restored = DirectManager::load(&path);
    assert_eq!(restored.keep_keys(), manager.keep_keys());
    assert!(restored.is_direct("peer-a"));

    // A corrupt/missing file -> an empty manager (self-healing: the probe cycle rebuilds it, without guessing).
    assert_eq!(
        DirectManager::load(&root.join("missing.json"))
            .keep_keys()
            .len(),
        0
    );
    std::fs::write(&path, "not json").unwrap();
    assert_eq!(DirectManager::load(&path).keep_keys().len(), 0);

    let _ = std::fs::remove_dir_all(root);
}

/// R-DIAG-2: record_*/clear_endpoint only touch the matched peer, and a missing peer is a no-op;
/// direct_candidates lists only non-Relay peers.
#[test]
fn direct_peer_status_records_only_managed_non_relay() {
    let mut manager = DirectManager::new();
    manager.peers.insert(
        "peer-a".into(),
        direct_peer("peer-a", "10.240.0.3", PeerLinkState::Direct),
    );
    manager.peers.insert(
        "peer-b".into(),
        direct_peer("peer-b", "10.240.0.4", PeerLinkState::Relay),
    );

    // Enrichment: written for a matched direct peer; a Relay/missing peer is a no-op.
    manager.record_endpoint("peer-a", "192.168.1.50:51821".into());
    manager.record_peer_status(
        "peer-a",
        Some(42),
        Some("overlay"),
        Some(1_700_000_000),
        111,
        222,
    );
    manager.record_endpoint("peer-b", "192.168.1.60:51821".into());
    manager.record_peer_status("ghost", Some(1), Some("overlay"), Some(1), 1, 1);

    let a = &manager.peers["peer-a"];
    assert_eq!(a.endpoint, "192.168.1.50:51821");
    assert_eq!(a.rtt_ms, Some(42));
    assert_eq!(a.last_handshake_at, Some(1_700_000_000));
    assert_eq!((a.rx_bytes, a.tx_bytes), (111, 222));
    // A Relay peer does not take part in direct state recording (it has no direct link).
    assert_eq!(manager.peers["peer-b"].endpoint, "");

    // direct_candidates lists only non-Relay.
    let candidates = manager.direct_candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].0, "peer-a");
    assert_eq!(candidates[0].1, "10.240.0.3".parse::<Ipv4Addr>().unwrap());

    // Clearing: the endpoint and the RTT reset together, while the other readings are retained.
    manager.clear_endpoint("peer-a");
    assert_eq!(manager.peers["peer-a"].endpoint, "");
    assert_eq!(manager.peers["peer-a"].rtt_ms, None);
    assert_eq!(
        manager.peers["peer-a"].last_handshake_at,
        Some(1_700_000_000)
    );
}

/// The memory surface (last_direct) read/write boundary: record_endpoint refreshes it with the kernel's actual
/// situation (including out-of-table faces from wg roaming), and clear_endpoint clears the current value without
/// clearing the memory (a later re-promotion after falling back to relay depends on it to pick the same face back);
/// a Relay peer has no direct link, so both paths are a no-op.
#[test]
fn record_endpoint_refreshes_memory_and_clear_keeps_it() {
    let mut manager = DirectManager::new();
    manager.peers.insert(
        "peer-a".into(),
        direct_peer("peer-a", "10.240.0.3", PeerLinkState::Direct),
    );
    manager.record_endpoint("peer-a", "192.168.5.11:51820".into());
    assert_eq!(
        manager.peers["peer-a"].last_direct,
        Some(lan("192.168.5.11", 51820))
    );
    // The kernel roams to a new face (outside the table) -> the memory follows the actual situation.
    manager.record_endpoint("peer-a", "192.168.5.117:51821".into());
    assert_eq!(
        manager.peers["peer-a"].last_direct,
        Some(lan("192.168.5.117", 51821))
    );
    // The fallback clears the current value, keeping the memory.
    manager.clear_endpoint("peer-a");
    assert_eq!(manager.peers["peer-a"].endpoint, "");
    assert_eq!(
        manager.peers["peer-a"].last_direct,
        Some(lan("192.168.5.117", 51821)),
        "demote clears the endpoint but keeps the remembered face"
    );
    // A Relay peer is a no-op (the memory is maintained by plan_updates's degradation branch).
    manager.peers.insert(
        "peer-b".into(),
        direct_peer("peer-b", "10.240.0.4", PeerLinkState::Relay),
    );
    manager.record_endpoint("peer-b", "192.168.5.11:51820".into());
    assert_eq!(manager.peers["peer-b"].last_direct, None);
}

/// NET-STAB-06: cumulative wg-dump byte counters turn into per-sample traffic
/// evidence — the first sample has no delta (no evidence), an advancing total
/// is the strongest liveness evidence, an unchanged total is silence (not
/// failure).
#[test]
fn traffic_evidence_tracks_sample_deltas() {
    let mut manager = DirectManager::new();
    manager.apply_plan(
        &[peer("peer-a", "10.240.0.3", &[lan("192.168.1.50", 51821)])],
        &[cidr(HOME)],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::from([("peer-a".to_string(), 5u64)]),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    // First sample: no previous delta, no traffic evidence.
    manager.record_peer_status("peer-a", None, None, Some(1), 100, 200);
    assert_eq!(
        manager.traffic_evidence("peer-a"),
        TrafficEvidence::NoCounters
    );
    // Counters moved: real application data flowed.
    manager.record_peer_status("peer-a", None, None, Some(1), 1100, 700);
    assert_eq!(
        manager.traffic_evidence("peer-a"),
        TrafficEvidence::Advancing {
            rx_bytes: 1100,
            tx_bytes: 700
        }
    );
    // Counters unchanged: silence, not failure.
    manager.record_peer_status("peer-a", None, None, Some(1), 1100, 700);
    assert_eq!(
        manager.traffic_evidence("peer-a"),
        TrafficEvidence::Frozen {
            rx_bytes: 1100,
            tx_bytes: 700
        }
    );
    // An unmanaged peer has no evidence at all.
    assert_eq!(
        manager.traffic_evidence("peer-ghost"),
        TrafficEvidence::NoCounters
    );
}

/// NET-STAB-06 demote guard, alive case: an established direct link whose
/// handshake went stale but whose overlay counters keep advancing must NOT
/// fall back — real traffic is the strongest liveness evidence and the demote
/// is withheld with a diagnosable record.
#[test]
fn advancing_traffic_withholds_the_handshake_stale_demote() {
    let mut manager = DirectManager::new();
    let wanted = vec![peer("peer-a", "10.240.0.3", &[lan("192.168.1.50", 51821)])];
    // Establish: fresh handshake -> Direct.
    manager.apply_plan(
        &wanted,
        &[cidr(HOME)],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::from([("peer-a".to_string(), 5u64)]),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    // Second cycle: the fresh handshake verifies -> Direct (Relay ->
    // DirectPending -> Direct is one cycle each).
    manager.apply_plan(
        &wanted,
        &[cidr(HOME)],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::from([("peer-a".to_string(), 5u64)]),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    // Two samples with advancing bytes, then the handshake goes stale while
    // the probe window is all-lost (middlebox swallows ICMP) — the evidence
    // converges on "the path demonstrably works".
    manager.record_peer_status("peer-a", None, None, Some(1), 100, 100);
    manager.record_peer_status("peer-a", None, None, Some(1), 900, 900);
    let stale = BTreeMap::from([(
        "peer-a".to_string(),
        meshlet_domain::DIRECT_HEALTH_WINDOW_SECS + 60,
    )]);
    let probe = BTreeMap::from([(
        "peer-a".to_string(),
        ProbeEvidence::Window {
            loss_rate: 1.0,
            samples: 12,
        },
    )]);
    let traffic = manager.traffic_evidences();
    let health = PathHealthContext {
        probe: &probe,
        traffic: &traffic,
        control_plane_online: Some(true),
        underlay_changed: false,
    };
    let (updates, records) = manager.apply_plan(
        &wanted,
        &[cidr(HOME)],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &stale,
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &health,
    );
    assert!(
        !updates
            .iter()
            .any(|u| matches!(u, DirectUpdate::Demote { .. })),
        "advancing traffic must withhold the demote: {updates:?}"
    );
    assert!(manager.is_direct("peer-a"));
    let kept = records
        .iter()
        .find(|r| r.action == "keep" && r.reason.contains("demote withheld"))
        .expect("withheld demote leaves a diagnosable record");
    assert!(kept.reason.contains("traffic advancing"), "{}", kept.reason);
}

/// NET-STAB-06 demote guard, dead case: stale handshake + total probe loss +
/// frozen counters converge on down — the demote proceeds and the decision
/// record carries the arbitration evidence. Without any probe window (SEL-001
/// off) the legacy handshake-only fallback is untouched.
#[test]
fn silent_path_demote_proceeds_with_arbitration_evidence() {
    let mut manager = DirectManager::new();
    let wanted = vec![peer("peer-a", "10.240.0.3", &[lan("192.168.1.50", 51821)])];
    manager.apply_plan(
        &wanted,
        &[cidr(HOME)],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::from([("peer-a".to_string(), 5u64)]),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    // Second cycle: the fresh handshake verifies -> Direct (Relay ->
    // DirectPending -> Direct is one cycle each).
    manager.apply_plan(
        &wanted,
        &[cidr(HOME)],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::from([("peer-a".to_string(), 5u64)]),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    manager.record_peer_status("peer-a", None, None, Some(1), 100, 100);
    manager.record_peer_status("peer-a", None, None, Some(1), 100, 100); // frozen
    let stale = BTreeMap::from([(
        "peer-a".to_string(),
        meshlet_domain::DIRECT_HEALTH_WINDOW_SECS + 120,
    )]);
    let probe = BTreeMap::from([(
        "peer-a".to_string(),
        ProbeEvidence::Window {
            loss_rate: 1.0,
            samples: 12,
        },
    )]);
    let traffic = manager.traffic_evidences();
    let health = PathHealthContext {
        probe: &probe,
        traffic: &traffic,
        control_plane_online: Some(false),
        underlay_changed: true,
    };
    let (updates, records) = manager.apply_plan(
        &wanted,
        &[cidr(HOME)],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &stale,
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &health,
    );
    assert!(matches!(
        updates.as_slice(),
        [DirectUpdate::Demote { public_key }] if public_key == "peer-a"
    ));
    let demoted = records.last().expect("demote record");
    assert!(
        demoted.reason.contains("path arbitration"),
        "{}",
        demoted.reason
    );
    assert!(
        demoted.reason.contains("control plane offline"),
        "context rides in the reason: {}",
        demoted.reason
    );
    assert!(demoted.reason.contains("underlay path changed"));

    // SEL-001 off (no probe evidence at all): the legacy handshake-only
    // demote is kept — unknown never *confirms* a death, but it also does
    // not overturn the classifier, so probe-off deployments keep true-death
    // fallback.
    let mut manager = DirectManager::new();
    manager.apply_plan(
        &wanted,
        &[cidr(HOME)],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::from([("peer-a".to_string(), 5u64)]),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    // Second cycle: the fresh handshake verifies -> Direct (Relay ->
    // DirectPending -> Direct is one cycle each).
    manager.apply_plan(
        &wanted,
        &[cidr(HOME)],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::from([("peer-a".to_string(), 5u64)]),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    let (updates, records) = manager.apply_plan(
        &wanted,
        &[cidr(HOME)],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &stale,
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    assert!(matches!(
        updates.as_slice(),
        [DirectUpdate::Demote { public_key }] if public_key == "peer-a"
    ));
    let demoted = records.last().expect("legacy demote record");
    assert!(
        demoted.reason.contains("path arbitration"),
        "{}",
        demoted.reason
    );
}

#[test]
fn managed_vips_cover_relay_peers_direct_candidates_do_not() {
    let mut manager = DirectManager::new();
    let wanted = vec![peer("peer-a", "10.240.0.3", &[lan("192.168.1.50", 51821)])];
    // Two cycles: Relay -> DirectPending -> Direct (one step per cycle).
    for _ in 0..2 {
        manager.apply_plan(
            &wanted,
            &[cidr(HOME)],
            cidr(OVERLAY),
            "10.240.0.2".parse().unwrap(),
            &BTreeMap::from([("peer-a".to_string(), 5u64)]),
            &BTreeMap::new(),
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeMap::new(),
            &PathHealthContext::inert(),
        );
    }
    assert_eq!(
        manager.direct_candidates(),
        vec![(
            "peer-a".to_string(),
            "10.240.0.3".parse::<std::net::Ipv4Addr>().unwrap()
        )]
    );

    // A silent path demotes (handshake dead, probe dead, traffic frozen) —
    // the peer stays managed in the Relay state with its VIP kept.
    manager.record_peer_status("peer-a", None, None, Some(1), 100, 100);
    manager.record_peer_status("peer-a", None, None, Some(1), 100, 100);
    let stale = BTreeMap::from([(
        "peer-a".to_string(),
        meshlet_domain::DIRECT_HEALTH_WINDOW_SECS + 120,
    )]);
    let probe = BTreeMap::from([(
        "peer-a".to_string(),
        ProbeEvidence::Window {
            loss_rate: 1.0,
            samples: 12,
        },
    )]);
    let traffic = manager.traffic_evidences();
    let health = PathHealthContext {
        probe: &probe,
        traffic: &traffic,
        control_plane_online: None,
        underlay_changed: false,
    };
    manager.apply_plan(
        &wanted,
        &[cidr(HOME)],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &stale,
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &health,
    );
    assert_eq!(
        manager.status_of("peer-a").map(|peer| peer.state),
        Some(PeerLinkState::Relay)
    );

    // NET-STAB-04: the RTT candidate set must keep covering the relayed peer
    // (the overlay ping is the only relay-path measurement there is).
    assert!(manager.direct_candidates().is_empty());
    assert_eq!(
        manager.managed_vips(),
        vec![("peer-a".to_string(), "10.240.0.3".parse().unwrap())]
    );
}

// ------------------------------------------------------ nat evidence ----

/// XOR-MAPPED-ADDRESS framing for a fixed mapped address: echoes the request's
/// type/cookie/txid so the client accepts the answer (NET-STAB-11).
fn binding_response(req: &[u8], mapped: SocketAddrV4) -> Vec<u8> {
    const COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
    const PORT_KEY: u16 = 0x2112;
    let mut m = Vec::with_capacity(32);
    m.extend_from_slice(&0x0101u16.to_be_bytes());
    m.extend_from_slice(&12u16.to_be_bytes());
    m.extend_from_slice(&req[4..8]); // cookie echo
    m.extend_from_slice(&req[8..20]); // txid echo
    m.extend_from_slice(&0x0020u16.to_be_bytes());
    m.extend_from_slice(&8u16.to_be_bytes());
    m.push(0x00);
    m.push(0x01); // IPv4 family
    m.extend_from_slice(&(mapped.port() ^ PORT_KEY).to_be_bytes());
    for (i, octet) in mapped.ip().octets().into_iter().enumerate() {
        m.push(octet ^ COOKIE[i]);
    }
    m
}

/// A loopback STUN-ish server: every entry of `reply` is its own datagram
/// (UDP keeps message boundaries); an empty list is real silence.
fn spawn_stun_mock(
    reply: impl Fn(&[u8], SocketAddr) -> Vec<Vec<u8>> + Send + 'static,
) -> SocketAddrV4 {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 64];
        while let Ok((len, from)) = socket.recv_from(&mut buf) {
            for bytes in reply(&buf[..len], from) {
                if socket.send_to(&bytes, from).is_err() {
                    return;
                }
            }
        }
    });
    SocketAddrV4::new(Ipv4Addr::LOCALHOST, addr.port())
}

/// The fixed public mapping the mocks report (TEST-NET-3, never a real packet).
fn fixed_mapped() -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 50), 41000)
}

fn answering_mock() -> SocketAddrV4 {
    spawn_stun_mock(|req, _from| vec![binding_response(req, fixed_mapped())])
}

#[test]
fn nat_evidence_round_caches_a_suitable_verdict() {
    let mut manager =
        DirectManager::new().with_stun_servers(vec![answering_mock(), answering_mock()]);
    assert_eq!(manager.stun_server_count(), 2);
    manager.record_nat_evidence();
    assert_eq!(
        manager.nat_verdict(),
        Some(&meshlet_domain::PunchSuitability::Suitable {
            mapping: fixed_mapped()
        })
    );
}

#[test]
fn nat_evidence_cadence_gate_skips_the_immediate_reprobe() {
    // Answer only the first request, then fall silent: an ungated second round
    // would turn the verdict into NoEvidence(Timeout).
    let asked = AtomicUsize::new(0);
    let server = spawn_stun_mock(move |req, _from| {
        if asked.fetch_add(1, Ordering::Relaxed) == 0 {
            vec![binding_response(req, fixed_mapped())]
        } else {
            Vec::new()
        }
    });
    let mut manager = DirectManager::new().with_stun_servers(vec![server, server]);
    manager.record_nat_evidence();
    assert!(matches!(
        manager.nat_verdict(),
        Some(&meshlet_domain::PunchSuitability::Undetermined { .. })
    ));
    manager.record_nat_evidence(); // inside the cadence window: no re-probe
    assert!(
        matches!(
            manager.nat_verdict(),
            Some(&meshlet_domain::PunchSuitability::Undetermined { .. })
        ),
        "the cadence gate must keep the cached verdict, not re-probe into NoEvidence"
    );
}

#[test]
fn nat_evidence_with_silent_servers_names_the_timeout() {
    let silent = spawn_stun_mock(|_req, _from| Vec::new());
    let mut manager = DirectManager::new().with_stun_servers(vec![silent]);
    manager.record_nat_evidence();
    assert_eq!(
        manager.nat_verdict(),
        Some(&meshlet_domain::PunchSuitability::NoEvidence {
            failure: Some(meshlet_domain::StunFailure::Timeout)
        })
    );
}

#[test]
fn nat_evidence_without_servers_never_probes() {
    let mut manager = DirectManager::new();
    manager.record_nat_evidence();
    assert_eq!(manager.nat_verdict(), None);
    assert_eq!(manager.stun_server_count(), 0);
}

#[test]
fn punch_exhausted_demote_reason_carries_nat_evidence() {
    // Two mocks answering different fixed mappings → per-destination (Costly).
    let m1 = spawn_stun_mock(|req, _from| vec![binding_response(req, fixed_mapped())]);
    let m2 = spawn_stun_mock(|req, _from| {
        vec![binding_response(
            req,
            SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 99), 42001),
        )]
    });
    let mut manager = DirectManager::new().with_stun_servers(vec![m1, m2]);
    manager.record_nat_evidence();
    assert!(
        matches!(
            manager.nat_verdict(),
            Some(meshlet_domain::PunchSuitability::Costly { .. })
        ),
        "two disagreeing mappings must classify as per-destination"
    );

    // A peer whose punch budget is exhausted (direct_pending at max attempts,
    // handshake long dead) falls back with the NAT annotation on its reason.
    manager.peers.insert(
        "dev-b".into(),
        direct_peer(
            "dev-b",
            "10.240.0.3",
            PeerLinkState::DirectPending {
                attempts: MAX_PROMOTE_ATTEMPTS,
            },
        ),
    );
    let wanted = vec![peer("dev-b", "10.240.0.3", &[lan("192.168.1.50", 51821)])];
    let mut ages = BTreeMap::new();
    ages.insert("dev-b".into(), DIRECT_HEALTH_WINDOW_SECS.saturating_add(1));
    let (_, records) = manager.apply_plan(
        &wanted,
        &[cidr("192.168.1.0/24")],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &ages,
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    let demote = records
        .iter()
        .find(|r| r.action == "demote")
        .expect("exhausted punch must demote");
    assert!(
        demote.reason.contains("nat evidence"),
        "{:?}",
        demote.reason
    );
    assert!(
        demote.reason.contains("address_and_port_dependent"),
        "{:?}",
        demote.reason
    );
}

#[test]
fn both_ends_costly_manager_defers_the_public_promote() {
    // Manager-level wiring: the cached local verdict (two disagreeing mocks →
    // Costly) meets the peer's shared verdict riding PeerEndpoints — a fresh
    // public promote is deferred (no punch round spent), while the same peer
    // via a LAN face is untouched.
    let m1 = spawn_stun_mock(|req, _from| vec![binding_response(req, fixed_mapped())]);
    let m2 = spawn_stun_mock(|req, _from| {
        vec![binding_response(
            req,
            SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 99), 42001),
        )]
    });
    let mut manager = DirectManager::new().with_stun_servers(vec![m1, m2]);
    manager.record_nat_evidence();

    let mut public_peer = peer("dev-b", "10.240.0.3", &[public("203.0.113.7", 51821)]);
    public_peer.punch_suitability = Some(meshlet_domain::PunchSuitability::Costly {
        behavior: meshlet_domain::NatMappingBehavior::AddressAndPortDependent,
    });
    let (updates, records) = manager.apply_plan(
        &[public_peer],
        &[],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    assert!(
        updates.is_empty(),
        "both-Costly must not spend a public punch round"
    );
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].action, "defer");
    assert!(records[0].reason.contains("nat evidence"));
}

#[test]
fn punch_demote_reason_stays_clean_without_a_costly_verdict() {
    // No STUN servers → no verdict → no note (the red line: STUN evidence
    // must not colour the IPv4/relay story when it has nothing to assert).
    let mut manager = DirectManager::new();
    manager.peers.insert(
        "dev-b".into(),
        direct_peer(
            "dev-b",
            "10.240.0.3",
            PeerLinkState::DirectPending {
                attempts: MAX_PROMOTE_ATTEMPTS,
            },
        ),
    );
    let wanted = vec![peer("dev-b", "10.240.0.3", &[lan("192.168.1.50", 51821)])];
    let mut ages = BTreeMap::new();
    ages.insert("dev-b".into(), DIRECT_HEALTH_WINDOW_SECS.saturating_add(1));
    let (_, records) = manager.apply_plan(
        &wanted,
        &[cidr("192.168.1.0/24")],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &ages,
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    let demote = records
        .iter()
        .find(|r| r.action == "demote")
        .expect("exhausted punch must demote");
    assert!(
        !demote.reason.contains("nat evidence"),
        "no verdict must leave the reason untouched: {:?}",
        demote.reason
    );
}

// ----------------------------------------------------- punch sessions ----

/// P1 打洞事务 ②: one PunchSession per public promote — the first public
/// dial opens it (one budget slot), a pending keep refreshes the idle clock,
/// the pending→direct verification closes it as `handshake` (the spend
/// landed), and the next round reaps the terminal record.
#[test]
fn punch_session_opens_on_public_promote_and_closes_on_handshake() {
    let mut manager = DirectManager::new();
    let wanted = vec![peer("dev-b", "10.240.0.3", &[public("203.0.113.7", 51821)])];

    // Round 1: Relay → DirectPending through the public face = the NAT spend.
    let (updates, _) = manager.apply_plan(
        &wanted,
        &[],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    assert!(matches!(
        &updates[0],
        DirectUpdate::Promote { endpoint, .. } if *endpoint == public("203.0.113.7", 51821).socket()
    ));
    assert_eq!(
        manager.open_punch_sessions(),
        1,
        "one public dial = one spend"
    );
    let session = manager.punch_session("dev-b").expect("session opened");
    assert_eq!(session.target, public("203.0.113.7", 51821));
    assert!(!session.peer_initiated);

    // Round 2: still pending (no handshake yet) — PendingKeep refreshes the
    // idle clock, the session survives.
    manager.apply_plan(
        &wanted,
        &[],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    assert_eq!(
        manager.open_punch_sessions(),
        1,
        "pending keeps the spend open"
    );
    assert!(manager.punch_session("dev-b").is_some());

    // Round 3: fresh handshake verifies → Direct; the pending→direct /32
    // Promote closes the session with the `handshake` label (the evidence
    // chain contract).
    let mut ages = BTreeMap::new();
    ages.insert("dev-b".into(), 5u64);
    let (_, records) = manager.apply_plan(
        &wanted,
        &[],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &ages,
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    assert_eq!(
        manager.open_punch_sessions(),
        0,
        "handshake lands the spend"
    );
    assert!(
        manager.punch_session("dev-b").is_none(),
        "closed sessions leave the live set"
    );
    let closed = records
        .iter()
        .find(|r| r.public_key == "dev-b" && r.action == "promote")
        .expect("pending-verified promote record");
    assert!(
        closed.reason.contains("punch session: handshake"),
        "the decision log carries the end label: {}",
        closed.reason
    );

    // Round 4: the terminal record was reaped by the tick; steady state.
    let (_, records) = manager.apply_plan(
        &wanted,
        &[],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &ages,
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    assert!(
        !records.iter().any(|r| r.reason.contains("punch session")),
        "the closed session is visible for exactly one round: {records:?}"
    );
}

/// P1 打洞事务 ②: at MAX_OPEN_PUNCH_SESSIONS the next Relay→public promote
/// is deferred (decision-log verdict, peer stays on relay) while pending /
/// established links are never yanked; a demote closes one spend and frees
/// exactly one slot for the next round.
#[test]
fn punch_session_budget_defers_new_promotes_and_demote_frees_a_slot() {
    let mut manager = DirectManager::new();
    let wanted: Vec<PeerEndpoints> = (0..MAX_OPEN_PUNCH_SESSIONS)
        .map(|i| {
            peer(
                &format!("peer-{i}"),
                &format!("10.240.0.{}", 10 + i),
                &[public("203.0.113.7", 51820 + i as u16)],
            )
        })
        .collect();
    // Fill the budget: four peer-initiated punches mirrored while we sit on
    // relay (the bidirectional rendezvous half) — one open session each, no
    // local promote needed.
    for p in &wanted {
        manager.note_peer_punch(&p.public_key, p.endpoints[0]);
    }
    assert_eq!(manager.open_punch_sessions(), MAX_OPEN_PUNCH_SESSIONS);

    // Budget full: a fresh peer on a public face is deferred — no promote
    // update, Relay stays, and the decision log names the budget. The four
    // existing peers ride along in `wanted` (an absent peer would be evicted
    // by retain_live, closing its session).
    let fresh = peer("peer-x", "10.240.0.99", &[public("198.51.100.9", 51999)]);
    let mut all = wanted.clone();
    all.push(fresh);
    let (updates, records) = manager.apply_plan(
        &all,
        &[],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    assert!(
        updates.is_empty(),
        "budget-full must not promote: {updates:?}"
    );
    assert_eq!(
        manager.status_of("peer-x").map(|p| p.state),
        Some(PeerLinkState::Relay)
    );
    let defer = records
        .iter()
        .find(|r| r.public_key == "peer-x" && r.action == "defer")
        .expect("budget defer verdict");
    assert!(
        defer.reason.contains("open punch sessions at budget"),
        "{}",
        defer.reason
    );
    assert_eq!(
        manager.open_punch_sessions(),
        MAX_OPEN_PUNCH_SESSIONS,
        "a defer spends nothing"
    );

    // One in-flight pending peer is never yanked by the budget (it keeps its
    // own evidence clock): attempts still advance, no demote.
    let pending_key = "peer-0";
    manager.peers.get_mut(pending_key).unwrap().state =
        PeerLinkState::DirectPending { attempts: 1 };
    let (_, records) = manager.apply_plan(
        &all,
        &[],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    assert!(
        records.iter().all(|r| r.action != "demote"),
        "budget never yanks a pending link: {records:?}"
    );
    assert_eq!(
        manager.status_of(pending_key).map(|p| p.state),
        Some(PeerLinkState::DirectPending { attempts: 2 })
    );
    assert_eq!(manager.open_punch_sessions(), MAX_OPEN_PUNCH_SESSIONS);

    // The pending peer's handshake dies with attempts exhausted → demote
    // closes its session (`demote` label) and frees exactly one slot.
    manager.peers.get_mut(pending_key).unwrap().state = PeerLinkState::DirectPending {
        attempts: MAX_PROMOTE_ATTEMPTS,
    };
    let mut ages = BTreeMap::new();
    ages.insert(
        pending_key.to_string(),
        DIRECT_HEALTH_WINDOW_SECS.saturating_add(1),
    );
    let (_, records) = manager.apply_plan(
        &all,
        &[],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &ages,
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    let demote = records
        .iter()
        .find(|r| r.action == "demote")
        .expect("exhausted pending must demote");
    assert!(
        demote.reason.contains("punch session: demote"),
        "the demote record carries the end label: {}",
        demote.reason
    );
    assert_eq!(
        manager.open_punch_sessions(),
        MAX_OPEN_PUNCH_SESSIONS - 1,
        "a demote frees exactly one slot"
    );
}

/// P1 打洞事务 ②: a LAN / underlay face never opens a session (no NAT
/// mapping is spent) — and a pending keep on a LAN face mints nothing.
#[test]
fn lan_promote_opens_no_punch_session() {
    let mut manager = DirectManager::new();
    let wanted = vec![peer("dev-b", "10.240.0.3", &[lan("192.168.1.50", 51821)])];
    manager.apply_plan(
        &wanted,
        &[cidr(HOME)],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    assert!(
        manager.open_punch_sessions() == 0 && manager.punch_session("dev-b").is_none(),
        "a LAN dial spends no NAT mapping"
    );
    // Still pending through the same LAN face: PendingKeep mints nothing.
    manager.apply_plan(
        &wanted,
        &[cidr(HOME)],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    assert_eq!(manager.open_punch_sessions(), 0);
}

/// P1 打洞事务 ②: the TTL safety net — a session left open with no verdict
/// (peer parked on relay, no promote / no state change) goes stale after
/// PUNCH_SESSION_TTL_ROUNDS idle rounds, gets one `punch_stale` diagnostic
/// record, and frees its slot; a stale session is not a lock-out (the next
/// public promote reopens).
#[test]
fn punch_session_goes_stale_after_ttl_and_frees_the_slot() {
    let mut manager = DirectManager::new();
    // The peer-initiated half mirrors a session while we sit on relay with
    // no direct path at all — the exact "open, no verdict" shape the TTL net
    // exists for.
    let face = public("203.0.113.7", 51821);
    manager.note_peer_punch("dev-b", face);
    assert_eq!(manager.open_punch_sessions(), 1);
    // Wanted with no viable face: the planner emits no record and no update
    // for the peer (decision = Relay, steady state), so the registry only
    // sees StaleCheck every round.
    let idle_wanted = vec![peer("dev-b", "10.240.0.3", &[])];

    // Idle rounds 1..=TTL: StaleCheck keeps the session.
    for _ in 0..PUNCH_SESSION_TTL_ROUNDS {
        manager.apply_plan(
            &idle_wanted,
            &[],
            cidr(OVERLAY),
            "10.240.0.2".parse().unwrap(),
            &BTreeMap::new(),
            &BTreeMap::new(),
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeMap::new(),
            &PathHealthContext::inert(),
        );
        assert_eq!(
            manager.open_punch_sessions(),
            1,
            "idle within TTL must keep the session"
        );
    }

    // One round further: idle > TTL → stale close with its diagnostic
    // record, slot freed; the terminal record reaps on the next tick.
    let (_, records) = manager.apply_plan(
        &idle_wanted,
        &[],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    let stale = records
        .iter()
        .find(|r| r.action == "punch_stale")
        .expect("stale close leaves a diagnostic record");
    assert!(stale.reason.contains("stale"), "{}", stale.reason);
    assert_eq!(manager.open_punch_sessions(), 0, "stale frees the slot");
    let (_, records) = manager.apply_plan(
        &idle_wanted,
        &[],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    assert!(
        !records.iter().any(|r| r.action == "punch_stale"),
        "the terminal record is visible for exactly one round"
    );

    // Not a lock-out: a public promote reopens a session from scratch.
    let wanted = vec![peer("dev-b", "10.240.0.3", &[face])];
    let (updates, _) = manager.apply_plan(
        &wanted,
        &[],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    assert!(matches!(&updates[0], DirectUpdate::Promote { .. }));
    assert_eq!(manager.open_punch_sessions(), 1, "a stale face reopens");
}

/// P1 打洞事务 ②: administrative closes — demote_all (direct toggle off)
/// cancels every open session; a peer leaving the candidate set cancels
/// through retain_live and its demote record carries the `cancel` label.
#[test]
fn demote_all_and_candidate_eviction_cancel_punch_sessions() {
    let mut manager = DirectManager::new();
    let wanted = vec![peer("dev-b", "10.240.0.3", &[public("203.0.113.7", 51821)])];
    manager.apply_plan(
        &wanted,
        &[],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    assert_eq!(manager.open_punch_sessions(), 1);

    // Direct toggle off: every session cancelled, budget empty.
    let updates = manager.demote_all();
    assert_eq!(updates.len(), 1);
    assert_eq!(
        manager.open_punch_sessions(),
        0,
        "toggle off cancels the spend"
    );

    // Eviction: the peer is re-established, then leaves the candidate set —
    // its demote record carries the `cancel` end label.
    manager.apply_plan(
        &wanted,
        &[],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    assert_eq!(manager.open_punch_sessions(), 1);
    let (updates, records) = manager.apply_plan(
        &[],
        &[],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    assert!(matches!(&updates[0], DirectUpdate::Demote { .. }));
    let demote = records
        .iter()
        .find(|r| r.action == "demote")
        .expect("eviction demote record");
    assert!(
        demote.reason.starts_with("peer left the candidate set")
            && demote.reason.contains("punch session: cancel"),
        "eviction demote carries the cancel end label: {}",
        demote.reason
    );
    assert_eq!(
        manager.open_punch_sessions(),
        0,
        "eviction cancels the spend"
    );
}

/// P1 打洞事务: the bidirectional rendezvous half — a punch the *peer*
/// landed toward us is mirrored as a peer-initiated session (the peer spends
/// its own budget; we only track the evidence), refreshed by a pending keep
/// and closed by the handshake verdict.
#[test]
fn peer_initiated_punch_is_mirrored_and_closed_on_handshake() {
    let mut manager = DirectManager::new();
    let face = public("203.0.113.7", 51821);
    manager.note_peer_punch("dev-b", face);
    assert_eq!(manager.open_punch_sessions(), 1);
    let session = manager.punch_session("dev-b").expect("mirrored session");
    assert!(session.peer_initiated);

    // Our planner sees the peer pending on that face: PendingKeep refreshes
    // the mirrored session instead of minting a second one.
    let mut entry = direct_peer(
        "dev-b",
        "10.240.0.3",
        PeerLinkState::DirectPending { attempts: 1 },
    );
    entry.last_direct = Some(face);
    manager.peers.insert("dev-b".into(), entry);
    let wanted = vec![peer("dev-b", "10.240.0.3", &[face])];
    manager.apply_plan(
        &wanted,
        &[],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    assert_eq!(manager.open_punch_sessions(), 1, "one session per peer");

    // Handshake verifies → the mirrored session closes like any other.
    let mut ages = BTreeMap::new();
    ages.insert("dev-b".into(), 5u64);
    let (_, records) = manager.apply_plan(
        &wanted,
        &[],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &ages,
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    assert_eq!(manager.open_punch_sessions(), 0);
    let promote = records
        .iter()
        .find(|r| r.action == "promote")
        .expect("pending-verified record");
    assert!(
        promote.reason.contains("punch session: handshake"),
        "{}",
        promote.reason
    );
}

// ------------------------------------------- unified evidence chain (P1 ③) ----

/// P1 ③ unified punch evidence chain: hub read-back provenance + peer NAT
/// verdict → promote decision record → heartbeat `link_statuses` → handshake
/// close → cumulative counters. One vocabulary across all four surfaces.
#[test]
fn unified_evidence_chain_links_origin_nat_session_and_counters() {
    use meshlet_domain::{CandidateOrigin, CandidateOriginEntry, PunchSuitability};

    let mut manager = DirectManager::new();
    let face = public("203.0.113.7", 41337); // real NAT port (≠ listen_port)
    let mut wanted = vec![peer("dev-b", "10.240.0.3", &[face])];
    wanted[0].candidate_origins = vec![CandidateOriginEntry {
        candidate: face,
        origin: CandidateOrigin::WgReadback,
    }];
    wanted[0].punch_suitability = Some(PunchSuitability::Suitable {
        mapping: "203.0.113.7:41337".parse().unwrap(),
    });

    // Round 1: Relay → DirectPending (public spend).
    let (_, records) = manager.apply_plan(
        &wanted,
        &[],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    let promote = records
        .iter()
        .find(|r| r.action == "promote")
        .expect("promote record");
    let ev = promote
        .punch
        .as_ref()
        .expect("promote carries punch evidence");
    assert_eq!(ev.origin, Some(CandidateOrigin::WgReadback));
    assert_eq!(ev.can_punch, Some(true));
    assert_eq!(
        ev.peer_nat,
        Some(PunchSuitability::Suitable {
            mapping: "203.0.113.7:41337".parse().unwrap()
        })
    );
    let snap = ev.session.as_ref().expect("session snapshot attached");
    assert_eq!(snap.target, face);
    assert_eq!(snap.origin, Some(CandidateOrigin::WgReadback));
    assert_eq!(snap.ended, None);
    assert_eq!(
        (ev.open_sessions, ev.max_sessions),
        (1, MAX_OPEN_PUNCH_SESSIONS)
    );

    // Heartbeat surface: `link_statuses` carries the same open session +
    // provenance + both-ended NAT verdicts.
    let statuses = manager.link_statuses();
    assert_eq!(statuses.len(), 1);
    let hb = statuses[0]
        .punch
        .as_ref()
        .expect("heartbeat carries punch evidence");
    assert_eq!(hb.origin, Some(CandidateOrigin::WgReadback));
    assert!(hb.session.as_ref().is_some_and(|s| s.ended.is_none()));
    assert_eq!(hb.peer_nat, ev.peer_nat);

    // Round 2: fresh handshake verifies → Direct; session closes as handshake.
    let mut ages = BTreeMap::new();
    ages.insert("dev-b".into(), 4u64);
    let (_, records) = manager.apply_plan(
        &wanted,
        &[],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &ages,
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    let verified = records
        .iter()
        .find(|r| r.action == "promote")
        .expect("pending-verified record");
    let closed_ev = verified.punch.as_ref().expect("verification evidence");
    assert_eq!(
        closed_ev.session.as_ref().and_then(|s| s.ended),
        Some(meshlet_domain::PunchSessionEnd::HandshakeVerified)
    );
    assert_eq!(closed_ev.open_sessions, 0, "handshake frees the slot");
    let counters = manager.punch_counters();
    assert_eq!(counters.public_promotes, 1);
    assert_eq!(counters.handshake_verified, 1);
    assert_eq!(counters.handshake_rate_pct(), Some(100.0));
}

/// P1 ③: a both-Costly defer names both NAT verdicts and `can_punch = false`
/// in the structured evidence, and increments `nat_defers`.
#[test]
fn both_costly_defer_records_two_ended_nat_evidence_and_counter() {
    use meshlet_domain::{CandidateOrigin, CandidateOriginEntry, PunchSuitability};

    let mut manager = DirectManager::new();
    let face = public("203.0.113.7", 51820);
    let mut wanted = vec![peer("dev-b", "10.240.0.3", &[face])];
    wanted[0].candidate_origins = vec![CandidateOriginEntry {
        candidate: face,
        origin: CandidateOrigin::HeartbeatGuess,
    }];
    wanted[0].punch_suitability = Some(PunchSuitability::Costly {
        behavior: meshlet_domain::NatMappingBehavior::AddressAndPortDependent,
    });
    manager.nat_verdict = Some(PunchSuitability::Costly {
        behavior: meshlet_domain::NatMappingBehavior::AddressDependent,
    });

    let (updates, records) = manager.apply_plan(
        &wanted,
        &[],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &PathHealthContext::inert(),
    );
    assert!(updates.is_empty());
    let defer = records
        .iter()
        .find(|r| r.action == "defer")
        .expect("both-Costly defer record");
    let ev = defer.punch.as_ref().expect("defer carries punch evidence");
    assert_eq!(ev.origin, Some(CandidateOrigin::HeartbeatGuess));
    assert_eq!(ev.can_punch, Some(false));
    assert!(matches!(
        ev.local_nat,
        Some(PunchSuitability::Costly { .. })
    ));
    assert!(matches!(ev.peer_nat, Some(PunchSuitability::Costly { .. })));
    assert_eq!(manager.punch_counters().nat_defers, 1);
    assert_eq!(manager.punch_counters().public_promotes, 0);
}
