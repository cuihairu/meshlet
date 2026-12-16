//! Candidate endpoints and direct-path decisions: public / LAN candidate
//! classification, plus the deterministic choice between same-LAN direct, public hole-punch, or keeping hub relay.

use std::net::{Ipv4Addr, SocketAddrV4};

use crate::cidr::Ipv4Cidr;

/// Candidate endpoint classification (spec: two kinds, public ip:port and LAN ip:port).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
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
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct EndpointCandidate {
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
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
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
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

impl DirectDecision {
    /// The candidate carried by this decision (`None` for
    /// [`DirectDecision::Relay`]) — the face a `Promote` would dial, used by
    /// the punch-session ledger to key sessions on the dialed face.
    pub fn candidate(self) -> Option<EndpointCandidate> {
        match self {
            DirectDecision::SameLan(c)
            | DirectDecision::TrustedUnderlay(c)
            | DirectDecision::HolePunch(c) => Some(c),
            DirectDecision::Relay => None,
        }
    }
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

/// Consecutive rounds a competing direct face must win before it replaces the
/// committed face (2026-12-07 task #84). At the 30s probe cadence, 3 rounds = 90s.
pub const FACE_SWITCH_CONFIRM_ROUNDS: u8 = 3;
/// Minimum rounds between two face switches (prevents LAN↔ZeroTier ping-pong).
pub const FACE_SWITCH_COOLDOWN_ROUNDS: u8 = 6;

/// Sticky face selection for one peer (task #84, 2026-12-07). The plain
/// [decide_direct_path_with_trust] re-picks the highest-priority face on every
/// round: when candidates jitter (a same-LAN face appears/disappears), the
/// endpoint flips between LAN and trusted-underlay even though the current path
/// is healthy. Observed on cuihaitao/work-runner: the endpoint drifted from the
/// LAN face to the ZeroTier face without any link failure.
///
/// This stateful wrapper keeps the last committed face until a challenger has
/// been selected by [decide_direct_path_with_trust] for `confirm_rounds`
/// consecutive rounds AND `cooldown_rounds` have elapsed since the last switch.
/// It is pure (no IO, no clock — callers drive rounds), so the hysteresis policy
/// is unit-testable. Two escape hatches keep it from stranding a peer:
///
/// - a [DirectDecision::Relay] decision is passed through immediately (no
///   stickiness to a face the selector itself gave up);
/// - a committed face that disappears from the candidate set entirely is
///   released immediately (no stickiness to a face that can no longer be dialed).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct FaceStabilizer {
    /// The committed path, kept with its exact decision variant (SameLan /
    /// TrustedUnderlay / HolePunch) so sticking never changes the face kind.
    committed: Option<DirectDecision>,
    challenger: Option<EndpointCandidate>,
    challenger_rounds: u8,
    cooldown_rounds: u8,
}

impl FaceStabilizer {
    pub fn new() -> Self {
        Self::default()
    }

    /// The face currently committed (for diagnostics/tests).
    pub fn committed(&self) -> Option<EndpointCandidate> {
        decision_candidate(self.committed?)
    }

    /// Drop stickiness to a face the probe window has confirmed degraded. A
    /// degraded face is a hard signal (same class as Relay / face vanished):
    /// never hold the link on a face the caller says is bad. Idempotent.
    pub fn release(&mut self, face: EndpointCandidate) {
        let is_committed = self
            .committed
            .and_then(decision_candidate)
            .map(|c| c == face)
            .unwrap_or(false);
        if is_committed {
            self.committed = None;
            self.challenger = None;
            self.challenger_rounds = 0;
        }
    }

    /// Feed one round's freshly-decided path and return the path to actually use.
    /// `available` is the candidate set of this round: a committed face that is
    /// no longer present is released (it cannot be dialed). Defaults to the
    /// decided face when the caller has no candidate set to hand in.
    pub fn observe(
        &mut self,
        fresh: DirectDecision,
        available: &[EndpointCandidate],
        confirm_rounds: u8,
        cooldown_rounds: u8,
    ) -> DirectDecision {
        let fresh_face = match fresh {
            DirectDecision::SameLan(c)
            | DirectDecision::TrustedUnderlay(c)
            | DirectDecision::HolePunch(c) => Some(c),
            DirectDecision::Relay => {
                // No path: release stickiness, never hold a dead face.
                self.committed = None;
                self.challenger = None;
                self.challenger_rounds = 0;
                return fresh;
            }
        };
        let Some(fresh_face) = fresh_face else {
            return fresh;
        };

        // Release a committed face that vanished from the candidate set.
        let committed = match self.committed {
            Some(d) => match decision_candidate(d) {
                Some(c) if !available.contains(&c) => {
                    self.committed = None;
                    self.challenger = None;
                    self.challenger_rounds = 0;
                    None
                }
                Some(_) => Some(d),
                None => None,
            },
            None => None,
        };

        // Tick down the cooldown once per round.
        if self.cooldown_rounds > 0 {
            self.cooldown_rounds -= 1;
        }

        let Some(committed) = committed else {
            // First direct decision commits immediately (nothing to switch from).
            self.committed = Some(fresh);
            self.challenger = None;
            self.challenger_rounds = 0;
            return fresh;
        };

        if decision_candidate(committed) == Some(fresh_face) {
            // Fresh agrees with the committed face: clear any pending challenger.
            self.challenger = None;
            self.challenger_rounds = 0;
            return fresh;
        }

        // A different face is preferred this round. Count consecutive rounds.
        if self.challenger == Some(fresh_face) {
            self.challenger_rounds = self.challenger_rounds.saturating_add(1);
        } else {
            self.challenger = Some(fresh_face);
            self.challenger_rounds = 1;
        }

        if self.challenger_rounds >= confirm_rounds.max(1) && self.cooldown_rounds == 0 {
            self.committed = Some(fresh);
            self.challenger = None;
            self.challenger_rounds = 0;
            self.cooldown_rounds = cooldown_rounds;
            fresh
        } else {
            // Stick to the committed path, with its exact decision variant.
            committed
        }
    }
}

/// The candidate carried by a direct decision (`None` for relay).
fn decision_candidate(decision: DirectDecision) -> Option<EndpointCandidate> {
    match decision {
        DirectDecision::SameLan(c)
        | DirectDecision::TrustedUnderlay(c)
        | DirectDecision::HolePunch(c) => Some(c),
        DirectDecision::Relay => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        decide_direct_path, decide_direct_path_with_trust, is_private_ip, is_trusted_underlay,
        DirectDecision, EndpointCandidate, EndpointKind, FaceStabilizer,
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

    // ------------------------------------------------------ face stability ----

    #[test]
    fn stabilizer_commits_first_face_immediately() {
        let mut stab = FaceStabilizer::new();
        let lan_decision = DirectDecision::SameLan(lan("192.168.1.50", 51820));
        let available = [lan("192.168.1.50", 51820)];
        let out = stab.observe(lan_decision, &available, 3, 6);
        assert_eq!(out, lan_decision);
        assert_eq!(stab.committed(), Some(lan("192.168.1.50", 51820)));
    }

    #[test]
    fn stabilizer_holds_committed_face_until_confirm_rounds() {
        let mut stab = FaceStabilizer::new();
        let lan_face = lan("192.168.1.50", 51820);
        let zt_face = underlay("10.147.19.166", 51820);
        let available = [lan_face, zt_face];
        let lan_decision = DirectDecision::SameLan(lan_face);
        let zt_decision = DirectDecision::TrustedUnderlay(zt_face);

        stab.observe(lan_decision, &available, 3, 6); // commit LAN
                                                      // One round preferring ZT: still hold LAN.
        assert_eq!(stab.observe(zt_decision, &available, 3, 6), lan_decision);
        assert_eq!(stab.observe(zt_decision, &available, 3, 6), lan_decision);
        // Third consecutive round: switch to ZT.
        assert_eq!(stab.observe(zt_decision, &available, 3, 6), zt_decision);
        assert_eq!(stab.committed(), Some(zt_face));
    }

    #[test]
    fn stabilizer_resets_streak_on_a_different_challenger() {
        let mut stab = FaceStabilizer::new();
        let a = lan("192.168.1.50", 51820);
        let b = underlay("10.147.19.166", 51820);
        let c = underlay("10.147.19.167", 51820);
        let available = [a, b, c];
        let dec_a = DirectDecision::SameLan(a);
        let dec_b = DirectDecision::TrustedUnderlay(b);
        let dec_c = DirectDecision::TrustedUnderlay(c);

        stab.observe(dec_a, &available, 3, 6);
        stab.observe(dec_b, &available, 3, 6); // b streak = 1
        assert_eq!(stab.observe(dec_c, &available, 3, 6), dec_a); // challenger changed -> c=1
        stab.observe(dec_b, &available, 3, 6); // b streak = 1 again (not carried)
        assert_eq!(stab.observe(dec_b, &available, 3, 6), dec_a); // b streak = 2, still held
    }

    #[test]
    fn stabilizer_cooldown_blocks_another_switch() {
        let mut stab = FaceStabilizer::new();
        let a = lan("192.168.1.50", 51820);
        let b = underlay("10.147.19.166", 51820);
        let available = [a, b];
        let dec_a = DirectDecision::SameLan(a);
        let dec_b = DirectDecision::TrustedUnderlay(b);

        stab.observe(dec_a, &available, 3, 6);
        for _ in 0..3 {
            stab.observe(dec_b, &available, 3, 6);
        }
        assert_eq!(stab.committed(), Some(b), "switched to b");

        // Immediately prefer A again for 3 rounds: cooldown still active -> hold B.
        for _ in 0..3 {
            assert_eq!(stab.observe(dec_a, &available, 3, 6), dec_b);
        }
        // Once cooldown elapses, A wins after confirm rounds.
        for _ in 0..6 {
            stab.observe(dec_a, &available, 3, 6);
        }
        assert_eq!(stab.committed(), Some(a));
    }

    #[test]
    fn stabilizer_relay_releases_stickiness_immediately() {
        let mut stab = FaceStabilizer::new();
        let a = lan("192.168.1.50", 51820);
        let available = [a];
        stab.observe(DirectDecision::SameLan(a), &available, 3, 6);
        assert_eq!(
            stab.observe(DirectDecision::Relay, &available, 3, 6),
            DirectDecision::Relay
        );
        assert_eq!(stab.committed(), None);
    }

    #[test]
    fn stabilizer_releases_committed_face_gone_from_candidates() {
        let mut stab = FaceStabilizer::new();
        let a = lan("192.168.1.50", 51820);
        let b = underlay("10.147.19.166", 51820);
        stab.observe(DirectDecision::SameLan(a), &[a, b], 3, 6);
        // 'a' disappeared: only 'b' available -> 'a' released, 'b' commits at once.
        let out = stab.observe(DirectDecision::TrustedUnderlay(b), &[b], 3, 6);
        assert_eq!(out, DirectDecision::TrustedUnderlay(b));
        assert_eq!(stab.committed(), Some(b));
    }

    #[test]
    fn stabilizer_preserves_holepunch_variant_when_sticking() {
        let mut stab = FaceStabilizer::new();
        let pub_face = public("203.0.113.5", 51820);
        let zt_face = underlay("10.147.19.166", 51820);
        let available = [pub_face, zt_face];
        let dec_pub = DirectDecision::HolePunch(pub_face);
        let dec_zt = DirectDecision::TrustedUnderlay(zt_face);
        stab.observe(dec_pub, &available, 3, 6);
        assert_eq!(stab.observe(dec_zt, &available, 3, 6), dec_pub);
        assert_eq!(stab.observe(dec_zt, &available, 3, 6), dec_pub);
        assert_eq!(stab.observe(dec_zt, &available, 3, 6), dec_zt);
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
