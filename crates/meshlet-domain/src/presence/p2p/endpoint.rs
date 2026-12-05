//! Candidate endpoints and direct-path decisions: public / LAN candidate
//! classification, plus the deterministic choice between same-LAN direct, public hole-punch, or keeping hub relay.

use std::net::{Ipv4Addr, SocketAddrV4};

use crate::cidr::Ipv4Cidr;

/// Candidate endpoint classification (spec: two kinds, public ip:port and LAN ip:port).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum EndpointKind {
    /// RFC1918 private address (used for same-subnet direct connect).
    Lan,
    /// Public address (agent source address + UDP port as observed by the hub; used for hole punching).
    Public,
    /// A third-party underlay address (e.g. ZeroTier/Tailscale) that the operator has
    /// explicitly marked trusted via `[dataplane.direct_connect] trusted_underlays`.
    /// Only eligible when it falls inside one of those trusted CIDRs — never inferred
    /// from the address alone (2026-11-23 tunnel-in-tunnel incident).
    Underlay,
}

impl EndpointKind {
    /// Lowercase snake_case identifier for API display (contract field `kind`).
    pub fn as_str(self) -> &'static str {
        match self {
            EndpointKind::Lan => "lan",
            EndpointKind::Public => "public",
            EndpointKind::Underlay => "underlay",
        }
    }
}

/// One candidate direct-connect endpoint (ip:port + classification).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub struct EndpointCandidate {
    pub ip: Ipv4Addr,
    pub port: u16,
    pub kind: EndpointKind,
}

impl EndpointCandidate {
    pub fn lan(ip: Ipv4Addr, port: u16) -> Self {
        Self {
            ip,
            port,
            kind: EndpointKind::Lan,
        }
    }

    pub fn public(ip: Ipv4Addr, port: u16) -> Self {
        Self {
            ip,
            port,
            kind: EndpointKind::Public,
        }
    }

    pub fn underlay(ip: Ipv4Addr, port: u16) -> Self {
        Self {
            ip,
            port,
            kind: EndpointKind::Underlay,
        }
    }

    /// Socket address used for hole punching / `wg set peer endpoint`.
    pub fn socket(&self) -> SocketAddrV4 {
        SocketAddrV4::new(self.ip, self.port)
    }
}

/// Whether the IP is an RFC1918 private address (the basis for LAN candidate
/// classification; link-local 169.254/16 does not count, as it is not routable across hosts).
pub fn is_private_ip(ip: Ipv4Addr) -> bool {
    match ip.octets() {
        [10, ..] => true,
        [172, b, ..] => (16..=31).contains(&b),
        [192, 168, ..] => true,
        _ => false,
    }
}

/// Whether the peer candidate falls inside any of this host's LAN subnets (same-subnet check).
pub fn is_lan_reachable(my_lan_subnets: &[Ipv4Cidr], candidate: &EndpointCandidate) -> bool {
    candidate.kind == EndpointKind::Lan && my_lan_subnets.iter().any(|c| c.contains(candidate.ip))
}

/// Outcome of the direct-path decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectDecision {
    /// No direct path - keep hub relay (current behaviour, not an error).
    Relay,
    /// Same LAN: use the peer's private endpoint directly (no NAT, handshake at once).
    SameLan(EndpointCandidate),
    /// Trusted underlay: use the peer's third-party overlay address (e.g. ZeroTier)
    /// that falls inside an operator-trusted CIDR. The two tunnels run on different
    /// interfaces; the agent must keep the meshlet overlay and the underlay routes
    /// isolated so neither encapsulates the other.
    TrustedUnderlay(EndpointCandidate),
    /// Public hole punch: use the peer's public endpoint; both sides send packets to open their NAT mappings, then handshake.
    HolePunch(EndpointCandidate),
}

/// Decide the direct path (pure function, no IO). Delegates to
/// [decide_direct_path_with_trust] with no trusted underlays — the legacy
/// behaviour (same LAN / public hole punch / relay), unchanged.
pub fn decide_direct_path(
    my_lan_subnets: &[Ipv4Cidr],
    peer_candidates: &[EndpointCandidate],
) -> DirectDecision {
    decide_direct_path_with_trust(my_lan_subnets, &[], peer_candidates)
}

/// Whether a candidate is a trusted underlay face: explicitly tagged `Underlay`
/// **and** its address falls inside one of the operator-configured CIDRs. The
/// kind tag alone never suffices (a peer could label an arbitrary address).
pub fn is_trusted_underlay(trusted_underlays: &[Ipv4Cidr], candidate: &EndpointCandidate) -> bool {
    candidate.kind == EndpointKind::Underlay
        && trusted_underlays.iter().any(|c| c.contains(candidate.ip))
}

/// Decide the direct path with operator-trusted underlay faces:
/// 1. same-LAN candidate (smallest address wins, deterministically);
/// 2. trusted-underlay candidate (same CIDR on both ends, operator opted in);
/// 3. public hole punch;
/// 4. relay.
pub fn decide_direct_path_with_trust(
    my_lan_subnets: &[Ipv4Cidr],
    trusted_underlays: &[Ipv4Cidr],
    peer_candidates: &[EndpointCandidate],
) -> DirectDecision {
    let mut lan: Vec<_> = peer_candidates
        .iter()
        .copied()
        .filter(|c| is_lan_reachable(my_lan_subnets, c))
        .collect();
    lan.sort_by_key(|c| (c.ip, c.port));
    if let Some(c) = lan.first() {
        return DirectDecision::SameLan(*c);
    }
    if !trusted_underlays.is_empty() {
        let mut underlay: Vec<_> = peer_candidates
            .iter()
            .copied()
            .filter(|c| is_trusted_underlay(trusted_underlays, c))
            .collect();
        underlay.sort_by_key(|c| (c.ip, c.port));
        if let Some(c) = underlay.first() {
            return DirectDecision::TrustedUnderlay(*c);
        }
    }
    let mut public: Vec<_> = peer_candidates
        .iter()
        .copied()
        .filter(|c| c.kind == EndpointKind::Public)
        .collect();
    public.sort_by_key(|c| (c.ip, c.port));
    if let Some(c) = public.first() {
        return DirectDecision::HolePunch(*c);
    }
    DirectDecision::Relay
}

#[cfg(test)]
mod tests {
    use super::{
        decide_direct_path, decide_direct_path_with_trust, is_private_ip, is_trusted_underlay,
        DirectDecision, EndpointCandidate, EndpointKind,
    };
    use crate::p2p::test_support::{cidr, lan, public, HOME};
    use std::net::Ipv4Addr;

    fn underlay(ip: &str, port: u16) -> EndpointCandidate {
        EndpointCandidate {
            ip: ip.parse().unwrap(),
            port,
            kind: EndpointKind::Underlay,
        }
    }

    // ------------------------------------------------------- path decision ----

    #[test]
    fn same_lan_wins_over_public() {
        let my = [cidr(HOME)];
        let cands = vec![public("203.0.113.5", 51820), lan("192.168.1.50", 51821)];
        assert_eq!(
            decide_direct_path(&my, &cands),
            DirectDecision::SameLan(lan("192.168.1.50", 51821))
        );
    }

    #[test]
    fn public_candidate_punches_when_lan_is_outside_my_subnets() {
        let my = [cidr(HOME)];
        let cands = vec![
            lan("10.0.0.9", 51820), // peer is private but on a different subnet than me
            public("203.0.113.5", 51820),
        ];
        assert_eq!(
            decide_direct_path(&my, &cands),
            DirectDecision::HolePunch(public("203.0.113.5", 51820))
        );
    }

    #[test]
    fn no_candidates_means_relay() {
        assert_eq!(
            decide_direct_path(&[cidr(HOME)], &[]),
            DirectDecision::Relay
        );
    }

    #[test]
    fn peer_lan_without_reach_and_without_public_stays_relay() {
        let my = [cidr(HOME)];
        let cands = vec![lan("10.0.0.9", 51820)];
        assert_eq!(decide_direct_path(&my, &cands), DirectDecision::Relay);
    }

    #[test]
    fn empty_lan_subnets_never_pick_peer_lan() {
        let cands = vec![lan("192.168.1.50", 51820)];
        assert_eq!(decide_direct_path(&[], &cands), DirectDecision::Relay);
    }

    #[test]
    fn multiple_lan_candidates_pick_lowest_ip_deterministically() {
        let my = [cidr("192.168.0.0/16")];
        let cands = vec![lan("192.168.1.9", 51820), lan("192.168.1.2", 51820)];
        assert_eq!(
            decide_direct_path(&my, &cands),
            DirectDecision::SameLan(lan("192.168.1.2", 51820))
        );
    }

    // ----------------------------------------------- trusted underlay path ----

    #[test]
    fn trusted_underlay_wins_when_no_same_lan() {
        let trusted = [cidr("10.147.19.0/24")];
        let cands = vec![
            public("203.0.113.5", 51820),
            underlay("10.147.19.166", 52931),
        ];
        assert_eq!(
            decide_direct_path_with_trust(&[], &trusted, &cands),
            DirectDecision::TrustedUnderlay(underlay("10.147.19.166", 52931))
        );
    }

    #[test]
    fn underlay_outside_trusted_cidrs_is_not_used() {
        let trusted = [cidr("10.147.19.0/24")];
        let cands = vec![underlay("10.200.5.9", 52931)];
        assert_eq!(
            decide_direct_path_with_trust(&[], &trusted, &cands),
            DirectDecision::Relay
        );
    }

    #[test]
    fn same_lan_still_precedes_trusted_underlay() {
        let my = [cidr("192.168.1.0/24")];
        let trusted = [cidr("10.147.19.0/24")];
        let cands = vec![underlay("10.147.19.166", 52931), lan("192.168.1.50", 51820)];
        assert_eq!(
            decide_direct_path_with_trust(&my, &trusted, &cands),
            DirectDecision::SameLan(lan("192.168.1.50", 51820))
        );
    }

    #[test]
    fn no_trust_config_preserves_legacy_public_hole_punch() {
        let cands = vec![
            underlay("10.147.19.166", 52931),
            public("203.0.113.5", 51820),
        ];
        assert_eq!(
            decide_direct_path_with_trust(&[], &[], &cands),
            DirectDecision::HolePunch(public("203.0.113.5", 51820))
        );
    }

    #[test]
    fn underlay_kind_alone_does_not_grant_trust() {
        let trusted = [cidr("10.147.19.0/24")];
        assert!(!is_trusted_underlay(
            &trusted,
            &underlay("10.200.5.9", 52931)
        ));
        assert!(!is_trusted_underlay(&[], &underlay("10.147.19.166", 52931)));
        assert!(is_trusted_underlay(
            &trusted,
            &underlay("10.147.19.166", 52931)
        ));
    }

    // ------------------------------------------------------- private check ----

    #[test]
    fn rfc1918_classification() {
        let p = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        assert!(is_private_ip(p("10.0.0.1")));
        assert!(is_private_ip(p("172.16.0.1")));
        assert!(is_private_ip(p("172.31.255.255")));
        assert!(is_private_ip(p("192.168.1.1")));
        assert!(!is_private_ip(p("172.32.0.1")));
        assert!(!is_private_ip(p("8.8.8.8")));
        assert!(!is_private_ip(p("169.254.1.1")));
        assert!(!is_private_ip(p("127.0.0.1")));
    }
}
