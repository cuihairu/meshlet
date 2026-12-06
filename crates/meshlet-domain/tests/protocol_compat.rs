//! Golden JSON fixtures + wire-compatibility matrix for the server↔agent direct-connect
//! protocol (2026-12-03 review, recommendation #2).
//!
//! The wire format evolved three times:
//!   - v1: `PeerEndpoints` had no `name`; `DirectEndpointReport` had no `underlay_addrs`;
//!     `EndpointKind` only had `lan`/`public`.
//!   - v2: added `name` (serde default), `underlay_addrs` (serde default), and the
//!     `underlay` kind variant.
//!   - v3 (NET-STAB-11): added `punch_suitability` (serde default) to both — the STUN
//!     verdict shared over the presence channel for the punch-budget gate. `None`
//!     (absent) never suppresses a punch.
//!
//! These tests pin the exact on-the-wire strings so a future refactor cannot silently
//! break a mixed-version fleet. The compatibility matrix is documented in
//! `docs/design/protocol-compatibility-matrix.md`.

use std::net::Ipv4Addr;

use meshlet_domain::{
    DirectEndpointReport, EndpointCandidate, EndpointKind, NatMappingBehavior, PeerEndpoints,
    PunchSuitability,
};

const PEER_V1: &str = include_str!("fixtures/peer_endpoints_v1.json");
const PEER_V2: &str = include_str!("fixtures/peer_endpoints_v2.json");
const PEER_V3: &str = include_str!("fixtures/peer_endpoints_v3.json");
const REPORT_V1: &str = include_str!("fixtures/direct_endpoint_report_v1.json");
const REPORT_V2: &str = include_str!("fixtures/direct_endpoint_report_v2.json");
const REPORT_V3: &str = include_str!("fixtures/direct_endpoint_report_v3.json");

// ------------------------------------------------- new code reads old wire ----

#[test]
fn new_agent_reads_v1_server_peer_endpoints() {
    // A server build before the A/B/C rollout omits `name` and never sends an
    // `underlay` kind. `#[serde(default)]` on `name` must keep the new agent able
    // to decode it.
    let list: Vec<PeerEndpoints> = serde_json::from_str(PEER_V1).expect("v1 peers must decode");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].device_id.0, "dev-a");
    assert_eq!(list[0].name, ""); // default filled in
    assert_eq!(list[0].endpoints.len(), 2);
    assert!(list[0]
        .endpoints
        .iter()
        .all(|c| c.kind != EndpointKind::Underlay));
}

#[test]
fn new_server_reads_v1_agent_report() {
    // An agent build before underlay support never sends `underlay_addrs`.
    // `#[serde(default)]` must keep the new server able to decode it.
    let report: DirectEndpointReport =
        serde_json::from_str(REPORT_V1).expect("v1 report must decode");
    assert_eq!(report.listen_port, 51821);
    assert_eq!(report.lan_addrs.len(), 2);
    assert!(report.underlay_addrs.is_empty()); // default filled in
}

// ------------------------------------------------- v2 wire round-trip --------

#[test]
fn v2_peer_endpoints_round_trip_preserves_underlay_kind() {
    let list: Vec<PeerEndpoints> = serde_json::from_str(PEER_V2).expect("v2 peers must decode");
    assert_eq!(list[0].name, "edge-a");
    // v2 servers never send the NAT verdict: the new agent reads it as no
    // evidence — which never suppresses a punch.
    assert_eq!(list[0].punch_suitability, None);
    let kinds: Vec<_> = list[0].endpoints.iter().map(|c| c.kind).collect();
    assert_eq!(
        kinds,
        vec![
            EndpointKind::Lan,
            EndpointKind::Underlay,
            EndpointKind::Public
        ]
    );
    // Re-serialising must reproduce the same semantic payload (golden stability).
    let encoded = serde_json::to_string(&list).unwrap();
    assert!(encoded.contains(r#""kind":"underlay""#));
    let decoded_again: Vec<PeerEndpoints> = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded_again, list);
}

#[test]
fn v2_report_round_trip_preserves_underlay_addrs() {
    let report: DirectEndpointReport =
        serde_json::from_str(REPORT_V2).expect("v2 report must decode");
    assert_eq!(
        report.underlay_addrs,
        vec!["10.147.19.166".parse::<Ipv4Addr>().unwrap()]
    );
    let encoded = serde_json::to_string(&report).unwrap();
    assert!(encoded.contains("underlay_addrs"));
    assert_eq!(
        serde_json::from_str::<DirectEndpointReport>(&encoded).unwrap(),
        report
    );
}

// ------------------------------------------------- v3 wire round-trip --------

#[test]
fn new_agent_reads_v2_server_peer_endpoints_without_verdict() {
    // A v2 hub never sends `punch_suitability`; `#[serde(default)]` keeps the
    // new agent decoding it (evidence absent = punch as usual).
    let list: Vec<PeerEndpoints> = serde_json::from_str(PEER_V2).expect("v2 peers must decode");
    assert_eq!(list[0].punch_suitability, None);
}

#[test]
fn new_server_reads_v2_agent_report_without_verdict() {
    let report: DirectEndpointReport =
        serde_json::from_str(REPORT_V2).expect("v2 report must decode");
    assert_eq!(report.punch_suitability, None);
}

#[test]
fn v3_peer_endpoints_round_trip_preserves_the_shared_verdict() {
    let list: Vec<PeerEndpoints> = serde_json::from_str(PEER_V3).expect("v3 peers must decode");
    assert_eq!(
        list[0].punch_suitability,
        Some(PunchSuitability::Costly {
            behavior: NatMappingBehavior::AddressAndPortDependent
        })
    );
    let encoded = serde_json::to_string(&list).unwrap();
    assert!(encoded.contains(r#""punch_suitability":{"costly""#));
    assert_eq!(
        serde_json::from_str::<Vec<PeerEndpoints>>(&encoded).unwrap(),
        list
    );
}

#[test]
fn v3_report_round_trip_preserves_the_shared_verdict() {
    let report: DirectEndpointReport =
        serde_json::from_str(REPORT_V3).expect("v3 report must decode");
    assert_eq!(
        report.punch_suitability,
        Some(PunchSuitability::Suitable {
            mapping: "203.0.113.7:51821".parse().unwrap()
        })
    );
    let encoded = serde_json::to_string(&report).unwrap();
    assert!(encoded.contains(r#""punch_suitability":{"suitable""#));
    assert_eq!(
        serde_json::from_str::<DirectEndpointReport>(&encoded).unwrap(),
        report
    );
}

// ------------------------------------------------- wire-format snapshot ------

#[test]
fn endpoint_kind_wire_spelling_is_stable() {
    // These exact strings are consumed by the console/tray and by older peers.
    // Renaming them is a breaking wire change and must fail this test.
    let cases = [
        (
            EndpointCandidate::lan("192.168.1.1".parse().unwrap(), 1),
            r#""kind":"lan""#,
        ),
        (
            EndpointCandidate::public("8.8.8.8".parse().unwrap(), 2),
            r#""kind":"public""#,
        ),
        (
            EndpointCandidate::underlay("10.147.19.1".parse().unwrap(), 3),
            r#""kind":"underlay""#,
        ),
    ];
    for (candidate, expected) in cases {
        let json = serde_json::to_string(&candidate).unwrap();
        assert!(json.contains(expected), "wire drift: {json}");
    }
}

// ------------------------------------------------- forward-compat note -------

#[test]
fn unknown_kind_is_rejected_by_legacy_agent_documenting_downgrade() {
    // A pre-v2 agent binary has a 2-variant `EndpointKind` (lan/public) with no
    // `#[serde(other)]`: decoding a v2 `underlay` candidate fails that single
    // `fetch_peer_endpoints` call. The orchestrator treats the failure as a gain
    // (log + keep hub relay, retry next cycle), so this is a direct-connect
    // *downgrade*, never a network outage. See the compatibility matrix doc.
    // This test asserts our current decoder still rejects truly unknown kinds —
    // if forward-compat is added later, update the matrix together with this test.
    let rogue = r#"{ "ip": "10.1.1.1", "port": 1, "kind": "future_kind" }"#;
    assert!(serde_json::from_str::<EndpointCandidate>(rogue).is_err());
}
