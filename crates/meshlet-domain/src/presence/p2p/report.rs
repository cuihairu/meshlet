//! Hub-side reporting and distribution (pure logic): merges "heartbeat-observed source
//! address + agent report" into a candidate endpoint list, and aggregates direct-connect
//! info of the other Active devices on the network for `GET .../peers/endpoints`. The
//! public address comes from the hub observing the HTTP source address; the agent never self-reports it (self-reports behind NAT are untrustworthy).

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddrV4};

use crate::cidr::Ipv4Cidr;
use crate::entities::{Device, DeviceId};
use crate::p2p::endpoint::{is_private_ip, EndpointCandidate, EndpointKind};
use crate::p2p::evidence::{CandidateOrigin, CandidateOriginEntry};
use crate::p2p::link::DirectLinkStatus;
use crate::p2p::nat::PunchSuitability;

/// Local direct-connect entry points reported in the agent heartbeat: this host's wg UDP
/// listen port plus a list of RFC1918 LAN addresses. The public address comes from the
/// hub observing the HTTP source address; the agent never self-reports it (self-reports behind NAT are untrustworthy).
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DirectEndpointReport {
    /// UDP listen port of this host's wg interface (direct peers send packets to it).
    pub listen_port: u16,
    /// RFC1918 addresses of this host's interfaces (no port; the port is always `listen_port`).
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub lan_addrs: Vec<Ipv4Addr>,
    /// Addresses of third-party overlay interfaces (ZeroTier/Tailscale) that this host
    /// has explicitly marked trusted in its config. `#[serde(default)]` keeps older
    /// agents (which never send this field) compatible with newer hubs.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub underlay_addrs: Vec<Ipv4Addr>,
    /// NET-STAB-11: this host's own STUN punch-suitability verdict, shared with
    /// peers over the presence channel so the punch budget can weigh both ends'
    /// NAT behavior ([punch_worth_attempting]). `#[serde(default)]` = older
    /// agents never sent it (`None` = no evidence, never suppresses a punch).
    /// Advisory only: it carries no candidate and never mints or withdraws one.
    #[serde(default)]
    pub punch_suitability: Option<PunchSuitability>,
}

/// Per-device direct-connect state recorded by the hub: the most recently observed agent
/// source address plus the most recent report. If either is missing, the device has no usable candidates for now.
#[derive(Debug, Clone, PartialEq, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DeviceDirectState {
    /// Source address of the heartbeat HTTP request (observed by the hub; `None` = no heartbeat seen yet).
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub observed_ip: Option<Ipv4Addr>,
    /// Most recent [DirectEndpointReport] (`None` = this agent version does not report).
    pub report: Option<DirectEndpointReport>,
    /// §12.3 link status report: this device's direct links to each peer (empty = all relay / not reported).
    pub links: Vec<DirectLinkStatus>,
}

impl DeviceDirectState {
    /// Hub-observed endpoint (P2P-⑤): `observed_ip:listen_port`, i.e. the observed source
    /// address plus the wg listen port reported by the agent. `None` if either is missing.
    /// **No** private-range filtering - this is the raw observation; see [DeviceDirectState::public_endpoint] for the public check.
    pub fn observed_endpoint(&self) -> Option<(Ipv4Addr, u16)> {
        let report = self.report.as_ref()?;
        Some((self.observed_ip?, report.listen_port))
    }

    /// Public endpoint: exists only when the observed address is not private (same source as
    /// the agent's dial candidates, same rule as [public_candidate]). `None` = no observation, no report, or the observed address is not public.
    pub fn public_endpoint(&self) -> Option<EndpointCandidate> {
        let report = self.report.as_ref()?;
        public_candidate(self.observed_ip, report.listen_port)
    }
}

/// Public candidate: combined with the wg listen port only when the hub-observed source
/// address is **not private** (when hub and agent share a LAN, the observed address is a LAN
/// address, and labelling it public would only mislead hole punching). `None` = no observation or the observed address is not public.
pub fn public_candidate(
    observed_ip: Option<Ipv4Addr>,
    listen_port: u16,
) -> Option<EndpointCandidate> {
    let ip = observed_ip?;
    if !is_private_ip(ip) && !ip.is_loopback() && !ip.is_unspecified() {
        Some(EndpointCandidate::public(ip, listen_port))
    } else {
        None
    }
}

/// Merge "hub-observed source address + agent report" into a candidate endpoint list (pure function):
/// - LAN candidates = every RFC1918 address in the report (port always `listen_port`),
///   dropping unspecified / loopback / non-private addresses;
/// - public candidate = [public_candidate] (built only when the observed source address is not private);
/// - the result is sorted and deduplicated deterministically by (ip, port).
pub fn endpoint_candidates(
    observed_ip: Option<Ipv4Addr>,
    report: &DirectEndpointReport,
) -> Vec<EndpointCandidate> {
    let mut lan: Vec<_> = report
        .lan_addrs
        .iter()
        .copied()
        .filter(|ip| is_private_ip(*ip) && !ip.is_loopback() && !ip.is_unspecified())
        .map(|ip| EndpointCandidate::lan(ip, report.listen_port))
        .collect();
    lan.sort_by_key(|c| (c.ip, c.port));
    lan.dedup();
    // Trusted-underlay candidates carry their own kind tag, so the agent can tell
    // them apart from LAN faces and apply the trusted-CIDR gate at decision time.
    // Only the addresses the agent itself classified as trusted are listed here.
    let mut underlay: Vec<_> = report
        .underlay_addrs
        .iter()
        .copied()
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
        .map(|ip| EndpointCandidate {
            ip,
            port: report.listen_port,
            kind: EndpointKind::Underlay,
        })
        .collect();
    underlay.sort_by_key(|c| (c.ip, c.port));
    underlay.dedup();
    let mut out = lan;
    out.extend(underlay);
    if let Some(c) = public_candidate(observed_ip, report.listen_port) {
        out.push(c);
    }
    out
}

/// One service a node publishes to the mesh (advertised only when the local
/// opt-in switch is on and the port is actually listening).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PublishedService {
    /// Display/service name (e.g. `SSH`, `RDP`, `HTTP`, `Gitea`).
    pub name: String,
    /// TCP port on the publisher's overlay address.
    pub port: u16,
    /// Transport protocol (`tcp` by default).
    #[serde(default = "default_service_protocol")]
    pub protocol: String,
    /// How a peer opens this service: `ssh` | `rdp` | `http` | `copy`.
    #[serde(default)]
    pub launch: String,
    /// Allowed client IPs / CIDRs (overlay or underlay). Empty = any mesh peer.
    #[serde(default)]
    pub allow_ips: Vec<String>,
    /// Local proxies additionally pin exact IP grants to a device identity.
    /// The hub strips this map after checking it; never a proxy target.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bindings: BTreeMap<String, String>,
}

fn default_service_protocol() -> String {
    "tcp".into()
}

impl Default for PublishedService {
    fn default() -> Self {
        Self {
            name: String::new(),
            port: 0,
            protocol: default_service_protocol(),
            launch: String::new(),
            allow_ips: Vec::new(),
            bindings: BTreeMap::new(),
        }
    }
}

/// The registry, not a peer's self-report, supplies the address, key and identity.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ServicePeer {
    pub device_id: DeviceId,
    pub name: String,
    pub public_key: String,
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub virtual_ipv4: Ipv4Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_info: Option<HostInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ServiceDirectory {
    pub network_id: String,
    pub device_id: DeviceId,
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub address: Ipv4Addr,
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub scope: Ipv4Cidr,
    pub peers: Vec<ServicePeer>,
}

impl From<&Device> for ServicePeer {
    fn from(device: &Device) -> Self {
        Self {
            device_id: device.id.clone(),
            name: device.name.clone(),
            public_key: device.public_key.clone(),
            virtual_ipv4: device.virtual_ipv4,
            host_info: None,
        }
    }
}

impl ServiceDirectory {
    /// Include active members even without P2P candidates, but expire their
    /// services using the same evidence window as the presence indicator.
    pub fn for_device(
        viewer: &Device,
        scope: Ipv4Cidr,
        devices: &[Device],
        hosts: &BTreeMap<DeviceId, HostInfo>,
        now: &str,
        window: std::time::Duration,
    ) -> Option<Self> {
        if !viewer.is_active() || !scope.contains(viewer.virtual_ipv4) {
            return None;
        }
        let peers = devices
            .iter()
            .filter(|d| {
                d.is_active()
                    && d.id != viewer.id
                    && d.network_id == viewer.network_id
                    && d.segment_id == viewer.segment_id
                    && scope.contains(d.virtual_ipv4)
            })
            .map(|d| {
                let host_info = hosts
                    .get(&d.id)
                    .filter(|_| {
                        d.last_report_at
                            .as_deref()
                            .is_some_and(|at| crate::presence::fresh(at, now, window))
                    })
                    .and_then(|h| h.visible_to(viewer));
                ServicePeer {
                    host_info,
                    ..ServicePeer::from(d)
                }
            })
            .collect();
        Some(Self {
            network_id: viewer.network_id.to_string(),
            device_id: viewer.id.clone(),
            address: viewer.virtual_ipv4,
            scope,
            peers,
        })
    }
}

/// Node OS identity and exposed services, reported by the agent in its
/// heartbeat and registered in the hub's in-memory state so other nodes can
/// display the peer's system/version and launch allowed services directly.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct HostInfo {
    /// Human-readable OS label (e.g. `Windows 11 Pro`, `macOS`, `Ubuntu`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub os: String,
    /// OS version / build (e.g. `10.0.22631`, `15.3`, `24.04`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub os_version: String,
    /// Services this node currently publishes to the mesh.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<PublishedService>,
}

impl HostInfo {
    /// Return only entries intended for this recipient, without disclosing
    /// the identities or addresses of other authorized consumers.
    pub fn visible_to(&self, viewer: &Device) -> Option<Self> {
        if !viewer.is_active() {
            return None;
        }
        let ip = viewer.virtual_ipv4;
        let mut info = self.clone();
        info.services.retain_mut(|svc| {
            let allowed = svc.allow_ips.is_empty()
                || svc.allow_ips.iter().any(|entry| {
                    let entry = entry.trim();
                    if let Some((base, prefix)) = entry.split_once('/') {
                        let (Ok(base), Ok(prefix)) = (base.parse(), prefix.parse()) else {
                            return false;
                        };
                        Ipv4Cidr::from_host_address(base, prefix).is_ok_and(|net| net.contains(ip))
                    } else {
                        entry.parse::<Ipv4Addr>() == Ok(ip)
                    }
                });
            if !allowed
                || svc
                    .bindings
                    .get(&ip.to_string())
                    .is_some_and(|id| id != &viewer.id.0)
            {
                return false;
            }
            svc.allow_ips.clear();
            svc.bindings.clear();
            true
        });
        (!info.is_empty()).then_some(info)
    }

    /// An empty value means "not reported" (legacy agent / no observation yet).
    pub fn is_empty(&self) -> bool {
        self.os.is_empty() && self.os_version.is_empty() && self.services.is_empty()
    }
}

/// Per-node direct-connect info the hub sends to the agent (item of `GET .../peers/endpoints`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PeerEndpoints {
    pub device_id: DeviceId,
    /// Peer wg public key (the agent runs `wg set peer` with it).
    pub public_key: String,
    /// Peer overlay address (the source of the AllowedIPs `/32`).
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub virtual_ipv4: Ipv4Addr,
    /// Peer device name (for console/CLI direct-connect peers display; empty by default on older servers).
    #[serde(default)]
    pub name: String,
    /// Candidate endpoint list (public + LAN).
    pub endpoints: Vec<EndpointCandidate>,
    /// NET-STAB-11: the peer's own STUN punch-suitability verdict (from its
    /// heartbeat report), so the local punch budget can weigh both ends' NAT
    /// behavior ([`crate::p2p::punch_worth_attempting`]). `#[serde(default)]`
    /// keeps the channel open in both directions: older hubs omit it, older
    /// agents ignore it (`None` = no evidence, never suppresses a punch).
    #[serde(default)]
    pub punch_suitability: Option<PunchSuitability>,
    /// P1 ③ unified punch evidence chain: provenance of every surviving face
    /// in `endpoints` (kernel read-back vs HTTP source-IP guess vs self-report
    /// vs trusted underlay). Carried alongside `endpoints` — never changes
    /// [`EndpointCandidate`]'s wire shape or adds an `EndpointKind` variant
    /// (older agents reject unknown enum variants). Empty = older hub / no
    /// provenance tracked; never a switching input on its own.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidate_origins: Vec<CandidateOriginEntry>,
    /// Peer OS / version / SSH / RDP status registered with the hub by that
    /// peer's agent. `None` for a node that has not reported host info yet;
    /// `#[serde(default)]` keeps both old hubs and old agents compatible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_info: Option<HostInfo>,
}
/// One node's reported build version (item of the heartbeat response's
/// `peers` list). `agent_version` is `None` for an agent that did not report
/// one - an older build, or one that just restarted - and that absence is kept
/// as `None` rather than filled in: "not reported" and "reported" are different
/// facts for the tray's outdated marker.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PeerVersion {
    pub device_id: DeviceId,
    pub name: String,
    #[serde(default)]
    pub agent_version: Option<String>,
}

/// Versions of the other Active devices on this device's network (pure
/// function). The caller passes a device list already filtered by network;
/// this function only excludes self and non-Active devices, then sorts by
/// device name so the display order is stable whatever the heartbeat order.
///
/// Unlike [`peer_endpoints_for`] a node without any data is still listed: a
/// node whose version is unknown is exactly the node an operator needs to see.
pub fn peer_versions_for(
    self_id: &DeviceId,
    devices: &[Device],
    versions: &BTreeMap<DeviceId, String>,
) -> Vec<PeerVersion> {
    let mut out: Vec<PeerVersion> = devices
        .iter()
        .filter(|device| &device.id != self_id && device.is_active())
        .map(|device| PeerVersion {
            device_id: device.id.clone(),
            name: device.name.clone(),
            agent_version: versions.get(&device.id).cloned(),
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name).then(a.device_id.cmp(&b.device_id)));
    out
}

/// Hub-side aggregation (pure function): collects direct-connect candidates of the other Active devices
/// on the same network from `self_id`'s perspective. The caller passes a device list already
/// filtered by network; this function only:
/// - excludes devices that are not self, not Active, without a report, or whose virtual IP falls outside the routable range (scope);
/// - drops candidate-less devices (no report / missing observation), then sorts the output deterministically by device_id.
///
/// `scope_cidr` = the routable range for the device (the whole overlay on a single-segment
/// network; the owning segment prefix on a segmented one, same rule as peer AllowedIPs derivation).
pub fn peer_endpoints_for(
    scope_cidr: Ipv4Cidr,
    self_id: &DeviceId,
    devices: &[Device],
    direct: &BTreeMap<DeviceId, DeviceDirectState>,
) -> Vec<PeerEndpoints> {
    peer_endpoints_for_with_observed(scope_cidr, self_id, devices, direct, &BTreeMap::new())
}

/// Hub-side aggregation with the **kernel's real peer-endpoint read-back**
/// merged in (P1 打洞引擎弱 ①, 2026-12-15 architecture review: "hub 已能看到
/// 真实 WG 来源端点，是比 STUN 更便宜的候选源").
///
/// `observed` = the hub's own `wg show <if> dump` endpoint table (peer wg
/// public key -> the address WireGuard last received packets from), read by the
/// caller. It is strictly better evidence than the heartbeat guess
/// (`observed_ip` + self-reported `listen_port`), so where it covers an
/// address it **replaces** the guess for that IP; the merged list then flows
/// through the same AGENT-ISO overlay filter and same-NAT suppression as every
/// other candidate. An empty map (dataplane off / read failed / never
/// handshaked) degrades to exactly [peer_endpoints_for]'s behaviour — absence
/// of evidence never invents a candidate and never fails the distribution.
pub fn peer_endpoints_for_with_observed(
    scope_cidr: Ipv4Cidr,
    self_id: &DeviceId,
    devices: &[Device],
    direct: &BTreeMap<DeviceId, DeviceDirectState>,
    observed: &BTreeMap<String, SocketAddrV4>,
) -> Vec<PeerEndpoints> {
    peer_endpoints_for_with_hosts(
        scope_cidr,
        self_id,
        devices,
        direct,
        observed,
        &BTreeMap::new(),
    )
}

/// Same aggregation as [`peer_endpoints_for_with_observed`], additionally
/// attaching each peer's registered [`HostInfo`] (OS / version / SSH / RDP) so
/// the receiving agent's tray can show peer systems and launch remote tools.
/// An empty map degrades to the exact previous behaviour.
pub fn peer_endpoints_for_with_hosts(
    scope_cidr: Ipv4Cidr,
    self_id: &DeviceId,
    devices: &[Device],
    direct: &BTreeMap<DeviceId, DeviceDirectState>,
    observed: &BTreeMap<String, SocketAddrV4>,
    host_info: &BTreeMap<DeviceId, HostInfo>,
) -> Vec<PeerEndpoints> {
    // Plan C (same-NAT suppression): the hub observed this device's own public
    // IP at heartbeat time. A peer whose public candidate shares that IP is
    // behind the same NAT — two endpoints on one public address cannot hairpin
    // to each other (the router would have to send a packet back out the same
    // interface it arrived on, which most NATs do not do). Such a candidate can
    // never produce a handshake, yet every probe round promotes to it and then
    // demotes, churning the state machine. Drop it here, at distribution time,
    // so the agent only ever sees reachable candidates (LAN / trusted underlay
    // survive; only the futile Public face is removed).
    let self_public_ip = direct
        .get(self_id)
        .and_then(|s| s.observed_ip)
        .filter(|ip| !is_private_ip(*ip))
        // P1 ①: prefer the kernel's own reading of *this* host's public address
        // (the hub's real WG endpoint) over the heartbeat source-IP guess —
        // both are hub observations, the WG one is the mapping peers actually dial.
        .or_else(|| {
            devices
                .iter()
                .find(|d| &d.id == self_id)
                .and_then(|d| observed.get(&d.public_key))
                .map(|addr| *addr.ip())
                .filter(|ip| !is_private_ip(*ip))
        });

    let viewer = devices.iter().find(|d| &d.id == self_id);
    let mut out = Vec::new();
    for device in devices {
        if &device.id == self_id
            || !device.is_active()
            || viewer.is_some_and(|v| {
                v.network_id != device.network_id || v.segment_id != device.segment_id
            })
        {
            continue;
        }
        let Some(state) = direct.get(&device.id) else {
            continue;
        };
        let Some(report) = state.report.as_ref() else {
            continue;
        };
        if !scope_cidr.contains(device.virtual_ipv4) {
            continue;
        }
        let mut endpoints = endpoint_candidates(state.observed_ip, report);
        // P1 ③ evidence chain: tag every candidate's provenance alongside the
        // merge. Endpoints never carry an extra enum variant (wire compat), so
        // provenance rides in a parallel table filtered by the exact same rules.
        let origin_of = |c: &EndpointCandidate| match c.kind {
            EndpointKind::Lan => CandidateOrigin::SelfReportLan,
            EndpointKind::Underlay => CandidateOrigin::TrustedUnderlay,
            EndpointKind::Public => CandidateOrigin::HeartbeatGuess,
        };
        let mut origins: BTreeMap<EndpointCandidate, CandidateOrigin> =
            endpoints.iter().map(|c| (*c, origin_of(c))).collect();
        // P1 打洞引擎弱 ①: merge the kernel's real endpoint read-back. The two
        // sources can describe *different* paths (a peer on the hub's LAN sends
        // WG via the LAN address while its HTTP egress shows the WAN address),
        // so supersession is per face class, never blanket:
        // - a real **public** mapping replaces the heartbeat-derived public
        //   guess entirely — same face, but the true NAT mapping incl. port
        //   (the HTTP source port is only a guess at it);
        // - a real **private** address supersedes the guessed LAN candidate on
        //   that IP (port may differ) but leaves the public guess alone — they
        //   are different paths and a third-party peer may only reach one.
        // A trusted Underlay face is operator config, not re-labelled by a
        // kernel reading (and not duplicated beside it).
        if let Some(real) = observed.get(&device.public_key) {
            let real_ip = *real.ip();
            if is_private_ip(real_ip) {
                endpoints.retain(|c| !(c.kind == EndpointKind::Lan && c.ip == real_ip));
            } else {
                endpoints.retain(|c| c.kind != EndpointKind::Public);
            }
            let covered_by_underlay = endpoints
                .iter()
                .any(|c| c.ip == real_ip && c.kind == EndpointKind::Underlay);
            if !covered_by_underlay {
                let kind = if is_private_ip(real_ip) {
                    EndpointKind::Lan
                } else {
                    EndpointKind::Public
                };
                let real_candidate = EndpointCandidate {
                    ip: real_ip,
                    port: real.port(),
                    kind,
                };
                if !endpoints.contains(&real_candidate) {
                    endpoints.push(real_candidate);
                }
                // Even when the kernel reading matches a reported face's
                // exact ip:port, `WgReadback` is the stronger provenance:
                // the hub's WireGuard actually received packets from it.
                origins.insert(real_candidate, CandidateOrigin::WgReadback);
            }
        }
        // Defence in depth for AGENT-ISO-2/3: never hand a candidate that sits
        // inside the meshlet overlay itself (tunnel-in-tunnel hairpin). The
        // agent filters this too, but a stale/buggy agent must not receive it.
        endpoints.retain(|c| !scope_cidr.contains(c.ip));
        if let Some(own_ip) = self_public_ip {
            endpoints.retain(|c| !(c.kind == EndpointKind::Public && c.ip == own_ip));
        }
        if endpoints.is_empty() {
            continue;
        }
        let candidate_origins = endpoints
            .iter()
            .map(|c| CandidateOriginEntry {
                candidate: *c,
                origin: origins.remove(c).unwrap_or_else(|| origin_of(c)),
            })
            .collect();
        let host_info = host_info
            .get(&device.id)
            .and_then(|info| viewer.and_then(|v| info.visible_to(v)));
        out.push(PeerEndpoints {
            device_id: device.id.clone(),
            public_key: device.public_key.clone(),
            virtual_ipv4: device.virtual_ipv4,
            name: device.name.clone(),
            endpoints,
            punch_suitability: report.punch_suitability,
            candidate_origins,
            host_info,
        });
    }
    out.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    out
}

#[cfg(test)]
mod tests {
    use super::{
        endpoint_candidates, peer_endpoints_for, peer_endpoints_for_with_observed,
        peer_versions_for, DeviceDirectState, DirectEndpointReport, PeerEndpoints, PeerVersion,
    };
    use crate::entities::{Device, DeviceId, DeviceStatus, NetworkId, Platform, SegmentId};
    use crate::p2p::test_support::{cidr, lan, public, OVERLAY};
    use crate::EndpointKind;
    use std::collections::BTreeMap;
    use std::net::SocketAddrV4;

    fn device(id: &str, ip: &str, status: DeviceStatus) -> Device {
        Device {
            id: DeviceId(id.into()),
            network_id: NetworkId("net-1".into()),
            name: id.into(),
            virtual_ipv4: ip.parse().unwrap(),
            public_key: format!("pub-{id}"),
            platform: Platform::Linux,
            status,
            last_seen_at: None,
            last_handshake_at: None,
            last_report_at: None,
            dataplane_evidence: None,
            created_at: "2026-10-31T00:00:00Z".into(),
            approved_at: None,
            revoked_at: None,
            segment_id: SegmentId("seg-net-1".into()),
            labels: BTreeMap::new(),
        }
    }

    fn report(port: u16, addrs: &[&str]) -> DirectEndpointReport {
        DirectEndpointReport {
            listen_port: port,
            lan_addrs: addrs.iter().map(|a| a.parse().unwrap()).collect(),
            underlay_addrs: Vec::new(),
            punch_suitability: None,
        }
    }

    // ------------------------------------------------- candidate merge (hub) ----

    #[test]
    fn candidates_merge_lan_report_and_public_observation() {
        let cands = endpoint_candidates(
            Some("203.0.113.7".parse().unwrap()),
            &report(51821, &["192.168.1.10", "10.8.0.5"]),
        );
        assert_eq!(
            cands,
            vec![
                lan("10.8.0.5", 51821),
                lan("192.168.1.10", 51821),
                public("203.0.113.7", 51821),
            ]
        );
    }

    #[test]
    fn same_lan_observation_yields_no_public_candidate() {
        // Hub and agent share a LAN: the observed source address is private, so it must not be labelled public.
        let cands = endpoint_candidates(
            Some("192.168.1.10".parse().unwrap()),
            &report(51821, &["192.168.1.10"]),
        );
        assert_eq!(cands, vec![lan("192.168.1.10", 51821)]);
    }

    #[test]
    fn candidates_drop_loopback_unspecified_and_non_private_lan_addrs() {
        let cands = endpoint_candidates(
            None,
            &report(51820, &["127.0.0.1", "0.0.0.0", "8.8.8.8", "192.168.1.10"]),
        );
        assert_eq!(cands, vec![lan("192.168.1.10", 51820)]);
    }

    #[test]
    fn candidates_dedup_and_sort_deterministically() {
        let cands = endpoint_candidates(
            None,
            &report(51820, &["192.168.1.20", "192.168.1.10", "192.168.1.20"]),
        );
        assert_eq!(
            cands,
            vec![lan("192.168.1.10", 51820), lan("192.168.1.20", 51820)]
        );
    }

    #[test]
    fn observed_endpoint_pairs_observed_ip_with_wg_listen_port() {
        let state = DeviceDirectState {
            observed_ip: Some("203.0.113.7".parse().unwrap()),
            report: Some(report(51821, &["192.168.1.10"])),
            links: Vec::new(),
        };
        assert_eq!(
            state.observed_endpoint(),
            Some(("203.0.113.7".parse().unwrap(), 51821))
        );
        assert_eq!(state.public_endpoint(), Some(public("203.0.113.7", 51821)));
    }

    #[test]
    fn observed_endpoint_requires_both_observation_and_report() {
        let no_report = DeviceDirectState {
            observed_ip: Some("203.0.113.7".parse().unwrap()),
            report: None,
            links: Vec::new(),
        };
        assert_eq!(no_report.observed_endpoint(), None);
        assert_eq!(no_report.public_endpoint(), None);
        let no_observation = DeviceDirectState {
            observed_ip: None,
            report: Some(report(51821, &["192.168.1.10"])),
            links: Vec::new(),
        };
        assert_eq!(no_observation.observed_endpoint(), None);
        assert_eq!(no_observation.public_endpoint(), None);
    }

    #[test]
    fn private_observation_has_no_public_endpoint_but_keeps_observed() {
        // Hub and agent share a LAN: observed address is private -> the observed endpoint
        // still exists (raw observation), the public endpoint is absent (same rule as endpoint_candidates; labelling it public would mislead).
        let state = DeviceDirectState {
            observed_ip: Some("192.168.1.10".parse().unwrap()),
            report: Some(report(51821, &["192.168.1.10"])),
            links: Vec::new(),
        };
        assert_eq!(
            state.observed_endpoint(),
            Some(("192.168.1.10".parse().unwrap(), 51821))
        );
        assert_eq!(state.public_endpoint(), None);
    }

    // --------------------------------------------- distribution (hub) --------

    #[test]
    fn peer_endpoints_lists_active_peers_with_reports_sorted_by_id() {
        let devices = vec![
            device("dev-a", "10.240.0.2", DeviceStatus::Active),
            device("dev-b", "10.240.0.3", DeviceStatus::Active),
            device("dev-c", "10.240.0.4", DeviceStatus::Pending),
        ];
        let mut direct = BTreeMap::new();
        direct.insert(
            DeviceId("dev-a".into()),
            DeviceDirectState {
                observed_ip: Some("203.0.113.1".parse().unwrap()),
                report: Some(report(51820, &["192.168.1.2"])),
                links: Vec::new(),
            },
        );
        direct.insert(
            DeviceId("dev-c".into()),
            DeviceDirectState {
                observed_ip: Some("203.0.113.3".parse().unwrap()),
                report: Some(report(51820, &[])),
                links: Vec::new(),
            },
        );

        let list = peer_endpoints_for(cidr(OVERLAY), &DeviceId("dev-b".into()), &devices, &direct);

        // dev-a is listed (Active + has a report); dev-c is Pending and excluded; dev-b is self.
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].device_id, DeviceId("dev-a".into()));
        assert_eq!(list[0].public_key, "pub-dev-a");
        assert_eq!(
            list[0].virtual_ipv4,
            "10.240.0.2".parse::<std::net::Ipv4Addr>().unwrap()
        );
        assert_eq!(list[0].endpoints.len(), 2);
    }

    #[test]
    fn peer_endpoints_carries_the_reported_punch_verdict_through() {
        use crate::p2p::{NatMappingBehavior, PunchSuitability};
        let devices = vec![
            device("dev-a", "10.240.0.2", DeviceStatus::Active),
            device("dev-b", "10.240.0.3", DeviceStatus::Active),
        ];
        let mut verdict = report(51820, &["192.168.1.2"]);
        verdict.punch_suitability = Some(PunchSuitability::Costly {
            behavior: NatMappingBehavior::AddressAndPortDependent,
        });
        let mut direct = BTreeMap::new();
        direct.insert(
            DeviceId("dev-a".into()),
            DeviceDirectState {
                observed_ip: Some("203.0.113.1".parse().unwrap()),
                report: Some(verdict),
                links: Vec::new(),
            },
        );

        let list = peer_endpoints_for(cidr(OVERLAY), &DeviceId("dev-b".into()), &devices, &direct);

        assert_eq!(list.len(), 1);
        assert_eq!(
            list[0].punch_suitability,
            Some(PunchSuitability::Costly {
                behavior: NatMappingBehavior::AddressAndPortDependent
            })
        );
    }

    #[test]
    fn peer_endpoints_excludes_self_out_of_scope_and_reportless() {
        let devices = vec![
            device("dev-a", "10.240.0.2", DeviceStatus::Active),
            device("dev-out", "10.250.0.9", DeviceStatus::Active), // out of scope
            device("dev-x", "10.240.0.5", DeviceStatus::Revoked),
        ];
        let mut direct = BTreeMap::new();
        direct.insert(
            DeviceId("dev-a".into()),
            DeviceDirectState {
                observed_ip: None,
                report: Some(report(51820, &["192.168.1.2"])),
                links: Vec::new(),
            },
        );
        direct.insert(
            DeviceId("dev-out".into()),
            DeviceDirectState {
                observed_ip: None,
                report: Some(report(51820, &["192.168.1.9"])),
                links: Vec::new(),
            },
        );

        // Self (dev-a) is excluded; out-of-scope and revoked devices are excluded too.
        let list = peer_endpoints_for(cidr(OVERLAY), &DeviceId("dev-a".into()), &devices, &direct);
        assert!(list.is_empty());
    }

    #[test]
    fn peer_endpoints_drops_candidates_inside_the_overlay() {
        let devices = vec![device("dev-a", "10.240.0.2", DeviceStatus::Active)];
        let mut direct = BTreeMap::new();
        direct.insert(
            DeviceId("dev-a".into()),
            DeviceDirectState {
                observed_ip: None,
                report: Some(DirectEndpointReport {
                    listen_port: 51820,
                    lan_addrs: vec![],
                    // Same CIDR as the meshlet overlay: must never be
                    // distributed as a direct face (AGENT-ISO-2/3).
                    underlay_addrs: vec!["10.240.0.9".parse().unwrap()],
                    punch_suitability: None,
                }),
                links: Vec::new(),
            },
        );
        let list = peer_endpoints_for(cidr(OVERLAY), &DeviceId("dev-b".into()), &devices, &direct);
        assert!(
            list.is_empty(),
            "overlay-scope underlay candidate must be dropped at distribution"
        );
    }

    #[test]
    fn peer_endpoints_skips_devices_without_usable_candidates() {
        let devices = vec![device("dev-a", "10.240.0.2", DeviceStatus::Active)];
        let mut direct = BTreeMap::new();
        // Observation missing: the LAN candidate still stands -> listed.
        direct.insert(
            DeviceId("dev-a".into()),
            DeviceDirectState {
                observed_ip: None,
                report: Some(report(51820, &["192.168.1.2"])),
                links: Vec::new(),
            },
        );
        let list = peer_endpoints_for(cidr(OVERLAY), &DeviceId("dev-b".into()), &devices, &direct);
        assert_eq!(list.len(), 1);

        // No report at all -> not in the list.
        let mut direct = BTreeMap::new();
        direct.insert(DeviceId("dev-a".into()), DeviceDirectState::default());
        let list = peer_endpoints_for(cidr(OVERLAY), &DeviceId("dev-b".into()), &devices, &direct);
        assert!(list.is_empty());
    }

    #[test]
    fn peer_endpoints_drops_same_nat_public_candidate() {
        // Self and dev-a are observed at the same public IP -> same NAT. The
        // futile Public face must be stripped so no promote/demote churn occurs;
        // dev-b at a different public IP keeps its face.
        let devices = vec![
            device("dev-a", "10.240.0.2", DeviceStatus::Active),
            device("dev-b", "10.240.0.3", DeviceStatus::Active),
            device("dev-c", "10.240.0.4", DeviceStatus::Active),
        ];
        let mut direct = BTreeMap::new();
        // Self observation (same public IP as dev-a).
        direct.insert(
            DeviceId("dev-self".into()),
            DeviceDirectState {
                observed_ip: Some("180.152.54.66".parse().unwrap()),
                report: Some(report(51820, &[])),
                links: Vec::new(),
            },
        );
        // dev-a: same public IP + a private LAN address.
        direct.insert(
            DeviceId("dev-a".into()),
            DeviceDirectState {
                observed_ip: Some("180.152.54.66".parse().unwrap()),
                report: Some(report(51820, &["10.147.19.166"])),
                links: Vec::new(),
            },
        );
        // dev-b: a different public IP.
        direct.insert(
            DeviceId("dev-b".into()),
            DeviceDirectState {
                observed_ip: Some("203.0.113.9".parse().unwrap()),
                report: Some(report(51820, &[])),
                links: Vec::new(),
            },
        );
        // dev-c: same public IP but no other face -> no candidates at all.
        direct.insert(
            DeviceId("dev-c".into()),
            DeviceDirectState {
                observed_ip: Some("180.152.54.66".parse().unwrap()),
                report: Some(report(51820, &[])),
                links: Vec::new(),
            },
        );

        let list = peer_endpoints_for(
            cidr(OVERLAY),
            &DeviceId("dev-self".into()),
            &devices,
            &direct,
        );
        // dev-a survives (LAN face kept, public stripped); dev-b keeps public;
        // dev-c is dropped entirely (no reachable face remains).
        assert_eq!(list.len(), 2, "{list:?}");
        let a = list.iter().find(|p| p.device_id.0 == "dev-a").unwrap();
        assert!(a.endpoints.iter().all(|c| c.kind != EndpointKind::Public));
        assert!(a.endpoints.iter().any(|c| c.kind == EndpointKind::Lan));
        let b = list.iter().find(|p| p.device_id.0 == "dev-b").unwrap();
        assert!(b
            .endpoints
            .iter()
            .any(|c| c.kind == EndpointKind::Public && c.ip.to_string() == "203.0.113.9"));
        assert!(list.iter().all(|p| p.device_id.0 != "dev-c"));
    }

    // --------------------------------- real WG endpoint merge (P1 ①) ----

    /// Helper: build `observed` maps from `key -> "ip:port"` strings.
    fn observed(map: &[(&str, &str)]) -> BTreeMap<String, SocketAddrV4> {
        map.iter()
            .map(|(k, addr)| (k.to_string(), addr.parse().unwrap()))
            .collect()
    }

    #[test]
    fn with_observed_empty_map_is_identical_to_the_legacy_distribution() {
        // The dataplane-off / read-failed path must be byte-for-byte the old
        // behaviour: absence of evidence never invents a candidate.
        let devices = vec![
            device("dev-a", "10.240.0.2", DeviceStatus::Active),
            device("dev-b", "10.240.0.3", DeviceStatus::Active),
        ];
        let mut direct = BTreeMap::new();
        direct.insert(
            DeviceId("dev-a".into()),
            DeviceDirectState {
                observed_ip: Some("203.0.113.1".parse().unwrap()),
                report: Some(report(51821, &["192.168.1.10"])),
                links: Vec::new(),
            },
        );
        let legacy =
            peer_endpoints_for(cidr(OVERLAY), &DeviceId("dev-b".into()), &devices, &direct);
        let merged = peer_endpoints_for_with_observed(
            cidr(OVERLAY),
            &DeviceId("dev-b".into()),
            &devices,
            &direct,
            &BTreeMap::new(),
        );
        assert_eq!(legacy, merged);
    }

    #[test]
    fn with_observed_public_mapping_replaces_the_heartbeat_public_guess() {
        // The real NAT mapping (true port) supersedes the HTTP-source-IP +
        // listen_port guess on the same face; LAN faces are untouched.
        let devices = vec![
            device("dev-a", "10.240.0.2", DeviceStatus::Active),
            device("dev-b", "10.240.0.3", DeviceStatus::Active),
        ];
        let mut direct = BTreeMap::new();
        direct.insert(
            DeviceId("dev-a".into()),
            DeviceDirectState {
                observed_ip: Some("203.0.113.1".parse().unwrap()),
                report: Some(report(51821, &["192.168.1.10"])),
                links: Vec::new(),
            },
        );
        let obs = observed(&[("pub-dev-a", "198.51.100.7:40001")]);
        let list = peer_endpoints_for_with_observed(
            cidr(OVERLAY),
            &DeviceId("dev-b".into()),
            &devices,
            &direct,
            &obs,
        );
        assert_eq!(list.len(), 1);
        let eps = &list[0].endpoints;
        assert!(
            eps.contains(&public("198.51.100.7", 40001)),
            "real mapping must be present: {eps:?}"
        );
        assert!(
            !eps.contains(&public("203.0.113.1", 51821)),
            "heartbeat public guess must be superseded: {eps:?}"
        );
        assert!(
            eps.contains(&lan("192.168.1.10", 51821)),
            "LAN face is a different path and survives: {eps:?}"
        );
    }

    #[test]
    fn with_observed_private_mapping_supersedes_only_the_same_ip_lan_guess() {
        // A real private address tops the guessed LAN candidate on that IP
        // (the port may differ) but leaves the public guess alone — the two
        // describe different paths.
        let devices = vec![
            device("dev-a", "10.240.0.2", DeviceStatus::Active),
            device("dev-b", "10.240.0.3", DeviceStatus::Active),
        ];
        let mut direct = BTreeMap::new();
        direct.insert(
            DeviceId("dev-a".into()),
            DeviceDirectState {
                observed_ip: Some("203.0.113.1".parse().unwrap()),
                report: Some(report(51820, &["192.168.1.10"])),
                links: Vec::new(),
            },
        );
        // Real kernel mapping: same LAN IP, different port.
        let obs = observed(&[("pub-dev-a", "192.168.1.10:51877")]);
        let list = peer_endpoints_for_with_observed(
            cidr(OVERLAY),
            &DeviceId("dev-b".into()),
            &devices,
            &direct,
            &obs,
        );
        assert_eq!(list.len(), 1);
        let eps = &list[0].endpoints;
        assert!(
            eps.contains(&lan("192.168.1.10", 51877)),
            "real LAN endpoint with true port must be present: {eps:?}"
        );
        assert!(
            !eps.contains(&lan("192.168.1.10", 51820)),
            "same-IP guessed LAN candidate must be superseded: {eps:?}"
        );
        assert!(
            eps.contains(&public("203.0.113.1", 51820)),
            "public guess is a different path and survives: {eps:?}"
        );
    }

    #[test]
    fn with_observed_does_not_relabel_a_trusted_underlay_face() {
        // A trusted underlay address is operator config, not kernel evidence:
        // the read-back must neither duplicate nor re-label it.
        let devices = vec![
            device("dev-a", "10.240.0.2", DeviceStatus::Active),
            device("dev-b", "10.240.0.3", DeviceStatus::Active),
        ];
        let mut direct = BTreeMap::new();
        direct.insert(
            DeviceId("dev-a".into()),
            DeviceDirectState {
                observed_ip: None,
                report: Some(DirectEndpointReport {
                    listen_port: 51820,
                    lan_addrs: vec![],
                    underlay_addrs: vec!["100.64.0.9".parse().unwrap()],
                    punch_suitability: None,
                }),
                links: Vec::new(),
            },
        );
        // Kernel read-back reports the underlay IP as the WG endpoint source.
        let obs = observed(&[("pub-dev-a", "100.64.0.9:51820")]);
        let list = peer_endpoints_for_with_observed(
            cidr(OVERLAY),
            &DeviceId("dev-b".into()),
            &devices,
            &direct,
            &obs,
        );
        assert_eq!(list.len(), 1);
        let eps = &list[0].endpoints;
        let underlay_hits = eps
            .iter()
            .filter(|c| c.ip.to_string() == "100.64.0.9")
            .count();
        assert_eq!(
            underlay_hits, 1,
            "underlay face must appear exactly once: {eps:?}"
        );
        assert_eq!(eps[0].kind, EndpointKind::Underlay);
    }

    #[test]
    fn with_observed_self_public_ip_falls_back_to_the_real_wg_reading() {
        // Same-NAT suppression: when the hub never observed a public HTTP
        // source for *itself*, the real WG read-back of its own endpoint
        // supplies the public IP that must be suppressed on peers.
        let devices = vec![
            device("dev-a", "10.240.0.2", DeviceStatus::Active),
            device("dev-self", "10.240.0.3", DeviceStatus::Active),
        ];
        let mut direct = BTreeMap::new();
        // dev-a's heartbeat guess points at the same public IP as self's WG mapping.
        direct.insert(
            DeviceId("dev-a".into()),
            DeviceDirectState {
                observed_ip: Some("180.152.54.66".parse().unwrap()),
                report: Some(report(51820, &[])),
                links: Vec::new(),
            },
        );
        // Self has no public HTTP observation (private observed_ip) — only the
        // kernel reading knows its public address.
        direct.insert(
            DeviceId("dev-self".into()),
            DeviceDirectState {
                observed_ip: Some("192.168.1.5".parse().unwrap()),
                report: Some(report(51820, &[])),
                links: Vec::new(),
            },
        );
        let obs = observed(&[("pub-dev-self", "180.152.54.66:40001")]);
        let list = peer_endpoints_for_with_observed(
            cidr(OVERLAY),
            &DeviceId("dev-self".into()),
            &devices,
            &direct,
            &obs,
        );
        assert!(
            list.is_empty(),
            "same-NAT public face must be suppressed via the real self reading: {list:?}"
        );
    }

    #[test]
    fn peer_endpoints_round_trips_as_json() {
        let list = vec![PeerEndpoints {
            device_id: DeviceId("dev-a".into()),
            public_key: "pub-a".into(),
            virtual_ipv4: "10.240.0.2".parse().unwrap(),
            name: "edge-a".into(),
            endpoints: vec![lan("192.168.1.2", 51821), public("203.0.113.1", 51821)],
            punch_suitability: None,
            candidate_origins: vec![],

            host_info: None,
        }];
        let json = serde_json::to_string(&list).unwrap();
        assert_eq!(
            serde_json::from_str::<Vec<PeerEndpoints>>(&json).unwrap(),
            list
        );
        assert!(json.contains(r#""kind":"lan""#));
        assert!(json.contains(r#""kind":"public""#));
    }

    // ------------------------------------------- candidate provenance (P1 ③) ----

    #[test]
    fn candidate_origins_track_readback_guess_and_lan_without_orphans() {
        use crate::p2p::CandidateOrigin;
        let mut direct = BTreeMap::new();
        direct.insert(
            DeviceId("dev-a".into()),
            DeviceDirectState {
                observed_ip: Some("203.0.113.1".parse().unwrap()),
                report: Some(report(51820, &["192.168.1.2"])),
                links: Vec::new(),
            },
        );
        direct.insert(
            DeviceId("dev-b".into()),
            DeviceDirectState {
                observed_ip: Some("198.51.100.9".parse().unwrap()),
                report: Some(report(51820, &["10.0.0.2"])),
                links: Vec::new(),
            },
        );
        let devices = vec![
            device("dev-a", "10.240.0.2", DeviceStatus::Active),
            device("dev-b", "10.240.0.3", DeviceStatus::Active),
        ];
        // Without a kernel read-back: LAN is self-reported, public is a guess.
        let plain = peer_endpoints_for(cidr(OVERLAY), &DeviceId("dev-a".into()), &devices, &direct);
        assert_eq!(plain[0].candidate_origins.len(), 2);
        assert_eq!(
            plain[0].candidate_origins[0],
            crate::p2p::CandidateOriginEntry {
                candidate: lan("10.0.0.2", 51820),
                origin: CandidateOrigin::SelfReportLan,
            }
        );
        assert_eq!(
            plain[0].candidate_origins[1],
            crate::p2p::CandidateOriginEntry {
                candidate: public("198.51.100.9", 51820),
                origin: CandidateOrigin::HeartbeatGuess,
            }
        );

        // With a real WG read-back on a different port: the guess is replaced
        // and tagged `WgReadback`, with no orphan origin left behind.
        let obs = observed(&[("pub-dev-b", "198.51.100.9:41337")]);
        let merged = peer_endpoints_for_with_observed(
            cidr(OVERLAY),
            &DeviceId("dev-a".into()),
            &devices,
            &direct,
            &obs,
        );
        assert_eq!(merged[0].endpoints.len(), 2);
        assert_eq!(merged[0].candidate_origins.len(), 2);
        assert_eq!(
            merged[0]
                .candidate_origins
                .iter()
                .find(|e| e.candidate.kind == EndpointKind::Public)
                .map(|e| e.origin),
            Some(CandidateOrigin::WgReadback)
        );
        assert!(merged[0]
            .candidate_origins
            .iter()
            .all(|e| merged[0].endpoints.contains(&e.candidate)));

        // Same-NAT suppression removes the face *and* its origin (no orphans).
        direct
            .get_mut(&DeviceId("dev-b".into()))
            .unwrap()
            .observed_ip = Some("203.0.113.1".parse().unwrap());
        let same_nat =
            peer_endpoints_for(cidr(OVERLAY), &DeviceId("dev-a".into()), &devices, &direct);
        assert_eq!(same_nat.len(), 1);
        assert_eq!(same_nat[0].endpoints.len(), 1);
        assert_eq!(same_nat[0].candidate_origins.len(), 1);
        assert_eq!(
            same_nat[0].candidate_origins[0].origin,
            CandidateOrigin::SelfReportLan
        );
    }

    // ------------------------------------------------ peer versions (hub) ----

    #[test]
    fn peer_versions_list_other_active_nodes_sorted_by_name() {
        let mut versions = BTreeMap::new();
        versions.insert(
            DeviceId("dev-b".into()),
            "0.1.0+2222222.20261204".to_string(),
        );
        // `dev-c` is active but reported no version: still listed, as `None`.
        let devices = vec![
            device("dev-a", "10.240.0.2", DeviceStatus::Active),
            device("dev-c", "10.240.0.4", DeviceStatus::Active),
            device("dev-b", "10.240.0.3", DeviceStatus::Active),
            device("dev-r", "10.240.0.5", DeviceStatus::Revoked),
        ];
        let list = peer_versions_for(&DeviceId("dev-a".into()), &devices, &versions);
        assert_eq!(
            list.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
            ["dev-b", "dev-c"]
        );
        assert_eq!(
            list[0].agent_version.as_deref(),
            Some("0.1.0+2222222.20261204")
        );
        assert_eq!(list[1].agent_version, None);
    }

    #[test]
    fn peer_version_omits_an_unreported_version_on_the_wire() {
        let json = serde_json::to_string(&PeerVersion {
            device_id: DeviceId("dev-b".into()),
            name: "edge-b".into(),
            agent_version: None,
        })
        .unwrap();
        assert!(json.contains(r#""agent_version":null"#));
        // An older hub that sends no `agent_version` still parses for a newer agent.
        let parsed: PeerVersion =
            serde_json::from_str(r#"{"device_id":"dev-b","name":"edge-b"}"#).unwrap();
        assert_eq!(parsed.agent_version, None);
    }

    #[test]
    fn service_directory_scopes_members_and_expires_advertisements() {
        use crate::{HostInfo, PublishedService, ServiceDirectory};
        let me = device("me", "10.240.0.2", DeviceStatus::Active);
        let mut host = device("jump", "10.240.0.3", DeviceStatus::Active);
        host.last_report_at = Some("2026-12-31T00:00:00Z".into());
        let mut other_net = device("other-net", "10.240.0.4", DeviceStatus::Active);
        other_net.network_id = NetworkId("other".into());
        let mut other_segment = device("other-segment", "10.240.0.5", DeviceStatus::Active);
        other_segment.segment_id = SegmentId("other".into());
        let hosts = BTreeMap::from([(
            host.id.clone(),
            HostInfo {
                services: vec![PublishedService {
                    name: "private".into(),
                    port: 13000,
                    allow_ips: vec!["10.240.0.2".into()],
                    bindings: BTreeMap::from([("10.240.0.2".into(), "me".into())]),
                    ..Default::default()
                }],
                ..Default::default()
            },
        )]);
        let members = [me.clone(), host, other_net, other_segment];
        let visible = |viewer: &Device, now| {
            ServiceDirectory::for_device(
                viewer,
                cidr(OVERLAY),
                &members,
                &hosts,
                now,
                std::time::Duration::from_secs(60),
            )
            .unwrap()
            .peers
        };
        let peers = visible(&me, "2026-12-31T00:01:00Z");
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].host_info.as_ref().unwrap().services[0].port, 13000);
        assert!(visible(&me, "2026-12-31T00:01:01Z")[0].host_info.is_none());
        let replacement = device("replacement", "10.240.0.2", DeviceStatus::Active);
        assert!(visible(&replacement, "2026-12-31T00:00:01Z")
            .iter()
            .all(|p| p.host_info.is_none()));
    }

    #[test]
    fn peer_endpoints_attaches_host_info_only_to_reporting_peers() {
        use super::peer_endpoints_for_with_hosts;
        use crate::{HostInfo, PublishedService};
        let devices = vec![
            device("dev-self", "10.240.0.4", DeviceStatus::Active),
            device("dev-a", "10.240.0.2", DeviceStatus::Active),
            device("dev-b", "10.240.0.3", DeviceStatus::Active),
        ];
        let mut hosts = BTreeMap::new();
        hosts.insert(
            DeviceId("dev-a".into()),
            HostInfo {
                os: "Windows 11 Pro".into(),
                os_version: "24H2 (22631)".into(),
                services: vec![PublishedService {
                    name: "SSH".into(),
                    port: 22,
                    protocol: "tcp".into(),
                    launch: "ssh".into(),
                    allow_ips: vec!["10.240.0.0/16".into()],
                    bindings: Default::default(),
                }],
            },
        );
        let mut direct = BTreeMap::new();
        direct.insert(
            DeviceId("dev-a".into()),
            DeviceDirectState {
                observed_ip: Some("203.0.113.1".parse().unwrap()),
                report: Some(report(51820, &["192.168.1.2"])),
                links: Vec::new(),
            },
        );
        direct.insert(
            DeviceId("dev-b".into()),
            DeviceDirectState {
                observed_ip: Some("203.0.113.2".parse().unwrap()),
                report: Some(report(51820, &["192.168.1.3"])),
                links: Vec::new(),
            },
        );
        let list = peer_endpoints_for_with_hosts(
            cidr(OVERLAY),
            &DeviceId("dev-self".into()),
            &devices,
            &direct,
            &BTreeMap::new(),
            &hosts,
        );
        assert_eq!(list.len(), 2);
        let a = list
            .iter()
            .find(|p| p.device_id == DeviceId("dev-a".into()))
            .unwrap();
        let b = list
            .iter()
            .find(|p| p.device_id == DeviceId("dev-b".into()))
            .unwrap();
        assert_eq!(a.host_info.as_ref().unwrap().os, "Windows 11 Pro");
        assert_eq!(a.host_info.as_ref().unwrap().services[0].port, 22);
        assert!(b.host_info.is_none());
        let json = serde_json::to_string(&list).unwrap();
        assert!(
            !json.contains("10.240.0.0/16"),
            "do not forward private ACLs"
        );
        assert!(json.contains("Windows 11 Pro"));
    }
}
