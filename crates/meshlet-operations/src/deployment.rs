//! Hub deployment records (moved here from the server's revision backend in
//! module-split step ①): [`MeshState`] stores the last confirmed hub plan per
//! network, and this crate's persistence mirror restores and re-filters it at
//! boot. The apply/rollback wiring that constructs them stays in the server
//! crate (`revision/backend.rs`), which imports these types.

use meshlet_domain::AliasMapping;
use meshlet_network::nat::NatRule;
use meshlet_network::{RouteConfig, TunnelConfig};

use crate::MeshState;

/// Hub-side desired snapshot for one application (translated from [`MeshState`] during reconciliation, §10.1).
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct HubPlan {
    pub tunnel: TunnelConfig,
    pub routes: Vec<RouteConfig>,
    /// Hub-side NAT (ADR-015 full tunnel): the overlay-source egress
    /// `MASQUERADE` rule, present only when the network's `full_tunnel`
    /// switch is on; empty = the hub does no translation. `serde(default)` so
    /// deployments persisted by an older server deserialize unchanged.
    #[serde(default)]
    pub nat_rules: Vec<NatRule>,
}

/// Last confirmed hub plan, stored without private keys for restart/rollback.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Deployment {
    pub revision: u64,
    pub hub: HubPlan,
    pub routes: Vec<meshlet_domain::LanRoute>,
    pub aliases: Vec<AliasMapping>,
}

/// The revocation set outranks mechanical recovery: a saved hub deployment must be
/// re-filtered against the current authorization snapshot before it is pushed into
/// the kernel or written back into the recovery log — security semantics win over
/// mechanical recovery. The filter order is the priority order: peers of revoked
/// devices go first, then routes whose gateway is no longer active, then aliases
/// whose owning route is gone, and finally hub forwarding routes that lost their
/// peer allowed-ips basis (gateway-side NAT converges with the route set on the
/// agent side and needs no separate filtering).
pub fn enforce_authorization(mesh: &MeshState, network_id: &str, saved: &mut Deployment) {
    let active_keys: std::collections::HashSet<_> = mesh
        .registry
        .devices()
        .iter()
        .filter(|d| d.is_active() && d.network_id.0 == network_id)
        .map(|d| d.public_key.as_str())
        .collect();
    saved
        .hub
        .tunnel
        .peers
        .retain(|p| active_keys.contains(p.public_key.as_str()));
    saved.routes.retain(|r| {
        mesh.registry
            .find_by_id(&r.gateway_device_id)
            .is_some_and(|d| d.is_active())
    });
    saved
        .aliases
        .retain(|a| saved.routes.iter().any(|r| r.id == a.lan_route_id));
    saved.hub.routes.retain(|r| {
        saved
            .hub
            .tunnel
            .peers
            .iter()
            .any(|p| p.allowed_ips.contains(&r.destination))
    });
}
