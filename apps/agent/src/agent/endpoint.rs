//! Endpoint parsing.

use std::net::Ipv4Addr;

use meshlet_domain::{EndpointCandidate, Ipv4Cidr};

/// Direct-decision runtime context (2026-12-03 review, recommendation #1):
/// aggregates every input that direct filtering / endpoint restoration depends
/// on into one owned snapshot, so no call site can silently omit a field.
///
/// The B-plan incident was exactly such an omission: three orchestration
/// filters called the legacy two-argument parser with an empty trusted list,
/// so a trusted ZeroTier face was rebuilt as `Lan` and dropped every tick.
/// Routing all filtering and parsing through [`Self::is_viable`] /
/// [`Self::parse`] makes the trusted CIDRs structurally unavoidable.
///
/// Owned (not borrowed) on purpose: the agent mutates itself while applying a
/// plan, so a context borrowing `&self` would trip the borrow checker. These
/// are small value lists cloned once per 30s reconcile round.
#[derive(Debug, Clone)]
pub struct DirectContext {
    /// Operator-trusted third-party underlay CIDRs (Plan B).
    pub trusted_underlays: Vec<Ipv4Cidr>,
    /// Local LAN subnets (same-subnet reachability check).
    pub lan_subnets: Vec<Ipv4Cidr>,
    /// The meshlet overlay routable range (never a valid direct face).
    pub scope: Ipv4Cidr,
    /// This device's overlay address (AllowedIPs `/32` conflict check).
    pub self_vip: Ipv4Addr,
}

impl DirectContext {
    pub fn new(
        trusted_underlays: Vec<Ipv4Cidr>,
        lan_subnets: Vec<Ipv4Cidr>,
        scope: Ipv4Cidr,
        self_vip: Ipv4Addr,
    ) -> Self {
        Self {
            trusted_underlays,
            lan_subnets,
            scope,
            self_vip,
        }
    }

    /// Whether a candidate is a usable direct face — the single source of
    /// truth for AGENT-ISO-3 + trusted-underlay viability.
    pub fn is_viable(&self, candidate: &EndpointCandidate) -> bool {
        crate::direct::is_viable_endpoint_with_trust(
            candidate,
            &self.lan_subnets,
            &self.trusted_underlays,
            self.scope,
        )
    }

    /// Restore an `ip:port` string to an [`EndpointCandidate`], tag trusted
    /// underlay addresses with the correct kind (see the note below).
    pub fn parse(&self, endpoint: &str) -> Option<EndpointCandidate> {
        parse_endpoint_candidate_with_trust(endpoint, &self.trusted_underlays)
    }
}

/// SEL-002: parse a candidate from a direct endpoint string (`ip:port`).
/// Unparseable (empty / malformed) -> `None` (the caller treats it as "no direct candidate delivered" and does not switch).
/// An address inside one of `trusted` CIDRs is classified as `Underlay`: the
/// kernel/wg dump only carries an `ip:port` string, and without this a trusted
/// ZeroTier face is rebuilt as `Lan`, fails `is_viable_endpoint_with_trust`,
/// and is Point 2-corrected every tick — the trusted underlay never settles.
pub(crate) fn parse_endpoint_candidate_with_trust(
    endpoint: &str,
    trusted: &[Ipv4Cidr],
) -> Option<EndpointCandidate> {
    let (ip, port) = endpoint.rsplit_once(':')?;
    let ip = ip.parse::<Ipv4Addr>().ok()?;
    let port = port.parse::<u16>().ok()?;
    let kind = if trusted.iter().any(|cidr| cidr.contains(ip)) {
        meshlet_domain::EndpointKind::Underlay
    } else if meshlet_domain::is_private_ip(ip) {
        meshlet_domain::EndpointKind::Lan
    } else {
        meshlet_domain::EndpointKind::Public
    };
    Some(EndpointCandidate { ip, port, kind })
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshlet_domain::EndpointKind;

    #[test]
    fn trusted_underlay_address_is_tagged_underlay() {
        let trusted = vec!["10.147.19.0/24".parse::<Ipv4Cidr>().unwrap()];
        let c = parse_endpoint_candidate_with_trust("10.147.19.166:51821", &trusted).unwrap();
        assert_eq!(c.kind, EndpointKind::Underlay);
        // Without the trusted list, the legacy RFC1918 classification remains.
        assert_eq!(
            parse_endpoint_candidate_with_trust("10.147.19.166:51821", &[])
                .unwrap()
                .kind,
            EndpointKind::Lan
        );
    }

    /// The context must be the single source for both parsing and viability:
    /// a trusted underlay face is tagged correctly AND passes the filter, while
    /// the same face under an empty context is neither. This is the exact
    /// invariant whose omission caused the B-plan orchestration bug.
    #[test]
    fn direct_context_unifies_parse_and_viability() {
        let scope = "10.240.0.0/16".parse::<Ipv4Cidr>().unwrap();
        let trusted = vec!["10.147.19.0/24".parse::<Ipv4Cidr>().unwrap()];
        let ctx = DirectContext::new(
            trusted.clone(),
            vec![],
            scope,
            "10.240.0.2".parse().unwrap(),
        );
        let face = ctx.parse("10.147.19.166:51821").unwrap();
        assert_eq!(face.kind, EndpointKind::Underlay);
        assert!(ctx.is_viable(&face), "trusted underlay must be viable");

        // An empty context (legacy) rebuilds the same face as Lan and rejects it.
        let legacy = DirectContext::new(vec![], vec![], scope, "10.240.0.2".parse().unwrap());
        let face2 = legacy.parse("10.147.19.166:51821").unwrap();
        assert_eq!(face2.kind, EndpointKind::Lan);
        assert!(!legacy.is_viable(&face2));

        // overlay-scope faces are never viable even if trusted-listed.
        let overlay_face = ctx.parse("10.240.0.9:51821").unwrap();
        assert!(!ctx.is_viable(&overlay_face));
    }
}
