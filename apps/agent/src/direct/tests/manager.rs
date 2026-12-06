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
