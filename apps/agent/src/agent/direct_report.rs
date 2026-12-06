//! Direct endpoint report.

use std::net::Ipv4Addr;

use meshlet_domain::{DirectEndpointReport, PunchSuitability};

/// §12 P2P direct-connect candidate (pure logic): `listen_port` is `None` (direct
/// connect off, effective port unresolved, or all candidates blocked -- the
/// WIN-PORT-1 B2 gate-closed state) -> `None` (omitted from the report: reporting a
/// port this machine cannot bind just points the peer at a dead port); with an
/// effective port, carry it plus the enumerated RFC1918 LAN addresses (may be empty;
/// empty candidates are still legal -- the peer can still try publicly observed
/// addresses). The effective port, the conf `ListenPort`, and the firewall allow
/// all share one source (hard invariant, resolution in [`super::direct_port`]).
/// NET-STAB-11: the local STUN punch-suitability verdict rides along (`None` =
/// no STUN servers configured / no evidence round yet) so peers can weigh both
/// ends' NAT behavior in their punch budget.
pub(super) fn direct_report_from(
    listen_port: Option<u16>,
    lan_addrs: Vec<Ipv4Addr>,
    underlay_addrs: Vec<Ipv4Addr>,
    punch_suitability: Option<PunchSuitability>,
) -> Option<DirectEndpointReport> {
    Some(DirectEndpointReport {
        listen_port: listen_port?,
        lan_addrs,
        underlay_addrs,
        punch_suitability,
    })
}
