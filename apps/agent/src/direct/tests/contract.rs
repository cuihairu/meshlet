//! Orchestration-level end-to-end contract tests for the A/B/C direct-connect
//! schemes (2026-12-03 review, recommendation #3). Each test stitches the real
//! pure-function pipeline together — server report → candidate classification →
//! AGENT-ISO-3 + trusted filtering ([DirectContext]) → domain decision →
//! `DirectUpdate` — with no IO or privileges, locking the invariants that a
//! per-function unit test cannot see across boundaries.
//!
//! - A (LAN self-discovery): a discovered LAN face reaches a SameLan promote.
//! - B (trusted underlay): a server-reported underlay survives filtering and
//!   wins a TrustedUnderlay promote, but is dropped when not trusted.
//! - C (same-NAT suppression): a peer's futile same-public-IP face is stripped
//!   at distribution so the planner emits no promote for it.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use meshlet_domain::{
    endpoint_candidates, peer_endpoints_for, Device, DeviceDirectState, DeviceId, DeviceStatus,
    DirectEndpointReport, DirectLinkStatus, EndpointCandidate, EndpointKind, Ipv4Cidr, NetworkId,
    PeerEndpoints, Platform, SegmentId,
};

use super::*;
use crate::agent::endpoint::DirectContext;

const OVERLAY: &str = "10.240.0.0/16";
const HOME: &str = "192.168.1.0/24";

fn cidr(s: &str) -> Ipv4Cidr {
    s.parse().unwrap()
}

fn device(id: &str, ip: &str) -> Device {
    Device {
        id: DeviceId(id.into()),
        network_id: NetworkId("net-1".into()),
        name: id.into(),
        virtual_ipv4: ip.parse().unwrap(),
        public_key: format!("pub-{id}"),
        platform: Platform::Linux,
        status: DeviceStatus::Active,
        last_seen_at: None,
        last_handshake_at: None,
        last_report_at: None,
        dataplane_evidence: None,
        created_at: "2026-12-03T00:00:00Z".into(),
        approved_at: None,
        revoked_at: None,
        segment_id: SegmentId("seg-net-1".into()),
        labels: BTreeMap::new(),
    }
}

/// The agent-side filter+decision stage shared by all three contracts.
fn filter_and_plan(
    wanted: &[PeerEndpoints],
    ctx: &DirectContext,
) -> Vec<crate::direct::DirectUpdate> {
    let mut filtered: Vec<PeerEndpoints> = wanted.to_vec();
    for peer in &mut filtered {
        peer.endpoints.retain(|c| ctx.is_viable(c));
    }
    let mut current = BTreeMap::new();
    plan_updates_logged_with_trust(
        &filtered,
        &ctx.lan_subnets,
        &ctx.trusted_underlays,
        ctx.scope,
        ctx.self_vip,
        &mut current,
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &crate::direct::PathHealthContext::inert(),
        None,
        usize::MAX,
    )
    .0
}

fn promote_to(update: &crate::direct::DirectUpdate) -> EndpointCandidate {
    match update {
        crate::direct::DirectUpdate::Promote { endpoint, .. } => EndpointCandidate {
            ip: *endpoint.ip(),
            port: endpoint.port(),
            kind: EndpointKind::Public, // kind irrelevant here; compare ip/port
        },
        other => panic!("expected Promote, got {other:?}"),
    }
}

// ------------------------------------------------------------------ A ------

#[test]
fn contract_a_discovered_lan_face_reaches_samelan_promote() {
    // A discovered face (LAN beacon) is merged into an authorized peer's
    // candidate list; it must survive filtering and produce a SameLan promote.
    let discovered = EndpointCandidate::lan("192.168.1.77".parse().unwrap(), 51821);
    let wanted = vec![peer("peer-a", "10.240.0.3", &[discovered])];
    let ctx = DirectContext::new(
        vec![],
        vec![cidr(HOME)],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
    );
    let updates = filter_and_plan(&wanted, &ctx);
    assert_eq!(updates.len(), 1, "a reachable LAN face must promote");
    let target = promote_to(&updates[0]);
    assert_eq!(target.ip, "192.168.1.77".parse::<Ipv4Addr>().unwrap());
    assert_eq!(target.port, 51821);

    // A discovered face outside the local LAN subnet is dropped (foreign LAN).
    let foreign = vec![peer(
        "peer-a",
        "10.240.0.3",
        &[EndpointCandidate::lan("10.99.1.2".parse().unwrap(), 51821)],
    )];
    assert!(
        filter_and_plan(&foreign, &ctx).is_empty(),
        "off-subnet LAN face must never promote"
    );
}

// ------------------------------------------------------------------ B ------

#[test]
fn contract_b_trusted_underlay_survives_filter_and_wins_promote() {
    // Server report carries an underlay address → endpoint_candidates tags it
    // Underlay → trusted context keeps it → planner picks TrustedUnderlay.
    let report = DirectEndpointReport {
        listen_port: 51821,
        lan_addrs: vec![],
        underlay_addrs: vec!["10.147.19.166".parse().unwrap()],
        punch_suitability: None,
    };
    let cands = endpoint_candidates(None, &report);
    assert_eq!(cands.len(), 1);
    assert_eq!(cands[0].kind, EndpointKind::Underlay);

    let wanted = vec![PeerEndpoints {
        device_id: DeviceId("peer-b".into()),
        public_key: "pub-peer-b".into(),
        virtual_ipv4: "10.240.0.3".parse().unwrap(),
        name: "peer-b".into(),
        endpoints: cands.clone(),
        punch_suitability: None,
        candidate_origins: vec![],
        host_info: None,
    }];
    let trusted = vec![cidr("10.147.19.0/24")];
    let ctx = DirectContext::new(
        trusted,
        vec![],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
    );
    let updates = filter_and_plan(&wanted, &ctx);
    assert_eq!(updates.len(), 1, "trusted underlay must promote");
    assert_eq!(
        promote_to(&updates[0]).ip,
        "10.147.19.166".parse::<Ipv4Addr>().unwrap()
    );

    // Same underlay face under an EMPTY trusted list is filtered out — the
    // exact B-plan regression (a trusted ZT face rebuilt/dropped every tick).
    let no_trust = DirectContext::new(vec![], vec![], cidr(OVERLAY), "10.240.0.2".parse().unwrap());
    assert!(
        filter_and_plan(&wanted, &no_trust).is_empty(),
        "untrusted underlay must stay relay"
    );

    // Even if listed as trusted, a face inside the meshlet overlay is rejected.
    let overlay_ctx = DirectContext::new(
        vec![cidr(OVERLAY)],
        vec![],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
    );
    let overlay_wanted = vec![PeerEndpoints {
        endpoints: vec![EndpointCandidate::underlay(
            "10.240.0.9".parse().unwrap(),
            51821,
        )],
        ..wanted[0].clone()
    }];
    assert!(
        filter_and_plan(&overlay_wanted, &overlay_ctx).is_empty(),
        "overlay-scope hairpin must be rejected even when trusted"
    );
}

// ------------------------------------------------------------------ C ------

#[test]
fn contract_c_same_nat_public_face_never_reaches_planner() {
    // Self and peer share a public IP (same NAT). The hub strips the peer's
    // Public candidate at distribution; with no other face it emits no peer at
    // all, so the planner can never churn on an unreachable hairpin endpoint.
    let mut direct = BTreeMap::new();
    direct.insert(
        DeviceId("self".into()),
        DeviceDirectState {
            observed_ip: Some("180.152.54.66".parse().unwrap()),
            report: Some(report(51820, &[])),
            links: Vec::<DirectLinkStatus>::new(),
        },
    );
    direct.insert(
        DeviceId("peer-c".into()),
        DeviceDirectState {
            observed_ip: Some("180.152.54.66".parse().unwrap()), // same NAT
            report: Some(report(51820, &[])),
            links: Vec::new(),
        },
    );
    let devices = vec![device("self", "10.240.0.2"), device("peer-c", "10.240.0.3")];
    let distributed =
        peer_endpoints_for(cidr(OVERLAY), &DeviceId("self".into()), &devices, &direct);
    assert!(
        distributed.is_empty(),
        "same-NAT peer with no other face must be dropped at distribution"
    );
    let ctx = DirectContext::new(
        vec![],
        vec![cidr(HOME)],
        cidr(OVERLAY),
        "10.240.0.2".parse().unwrap(),
    );
    assert!(filter_and_plan(&distributed, &ctx).is_empty());

    // Control: a peer at a DIFFERENT public IP keeps its face and promotes.
    direct.insert(
        DeviceId("peer-c".into()),
        DeviceDirectState {
            observed_ip: Some("203.0.113.9".parse().unwrap()),
            report: Some(report(51820, &[])),
            links: Vec::new(),
        },
    );
    let distributed =
        peer_endpoints_for(cidr(OVERLAY), &DeviceId("self".into()), &devices, &direct);
    assert_eq!(distributed.len(), 1);
    assert!(distributed[0]
        .endpoints
        .iter()
        .any(|c| c.kind == EndpointKind::Public));
    let updates = filter_and_plan(&distributed, &ctx);
    assert_eq!(updates.len(), 1, "a distinct public IP is hole-punchable");
}

fn report(port: u16, lan_addrs: &[&str]) -> DirectEndpointReport {
    DirectEndpointReport {
        listen_port: port,
        lan_addrs: lan_addrs.iter().map(|a| a.parse().unwrap()).collect(),
        underlay_addrs: Vec::new(),
        punch_suitability: None,
    }
}
