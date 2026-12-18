//! ADR-018: Controller / Relay / Connector / Transport / Path domain split,
//! backbone full-mesh planning, sticky home-relay failover, and the
//! WG-UDP → WSS/TLS-443 transport-fallback closed loop.
//!
//! Boundaries (pure logic, no IO):
//! - A **Relay** is an overlay forwarding node inside one Network with its own
//!   WireGuard identity — never an Account and never fleet-wide policy;
//! - a **Connector** is one ingress `(transport, host, port)` of a Relay —
//!   never the Relay's identity;
//! - a **Transport** carries WG underneath (WG-UDP → QUIC → WSS / TLS-443);
//!   TCP-based carriers are explicitly marked so TCP-over-TCP is never
//!   mistaken for a healthy path;
//! - a **Path** fallback changes only the carrier — device identity, VIP and
//!   routes never move;
//! - cross-relay reachability is a **Controller-computed full mesh** (no OSPF
//!   / no distributed routing protocol);
//! - single-hub deployments are the one-relay case and keep working unchanged.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cidr::Ipv4Cidr;
use crate::health::HandshakeEvidence;
use crate::networking::relay_set::is_wg_public_key;
use crate::p2p::DIRECT_HEALTH_WINDOW_SECS;

// ---------------------------------------------------------------------------
// Transport & Connector & Relay vocabulary
// ---------------------------------------------------------------------------

/// Carrier protocol underneath WireGuard (ADR-018 fallback order).
/// `Hash` supports the server-side relay-plan cache key
/// `(network_id, relay_id, transport_override)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum TransportProtocol {
    #[serde(rename = "wg_udp", alias = "udp")]
    WgUdp,
    Quic,
    Wss,
    #[serde(rename = "tls_443", alias = "tls443", alias = "tls")]
    Tls443,
}

impl TransportProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            TransportProtocol::WgUdp => "wg_udp",
            TransportProtocol::Quic => "quic",
            TransportProtocol::Wss => "wss",
            TransportProtocol::Tls443 => "tls_443",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "wg_udp" | "udp" => Some(TransportProtocol::WgUdp),
            "quic" => Some(TransportProtocol::Quic),
            "wss" => Some(TransportProtocol::Wss),
            "tls_443" | "tls" => Some(TransportProtocol::Tls443),
            _ => None,
        }
    }

    /// TCP-based carriers (WSS / TLS-443) carry TCP-over-TCP meltdown risk and
    /// are never treated as equivalent to a healthy UDP path.
    pub fn is_tcp_carrier(self) -> bool {
        matches!(self, TransportProtocol::Wss | TransportProtocol::Tls443)
    }

    /// Lower rank = preferred carrier (WG-UDP → QUIC → WSS → TLS-443).
    pub fn preference_rank(self) -> u8 {
        match self {
            TransportProtocol::WgUdp => 0,
            TransportProtocol::Quic => 1,
            TransportProtocol::Wss => 2,
            TransportProtocol::Tls443 => 3,
        }
    }
}

/// Operational status of a Relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum RelayStatus {
    Active,
    Draining,
    Down,
}

impl RelayStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            RelayStatus::Active => "active",
            RelayStatus::Draining => "draining",
            RelayStatus::Down => "down",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "active" => Some(RelayStatus::Active),
            "draining" => Some(RelayStatus::Draining),
            "down" => Some(RelayStatus::Down),
            _ => None,
        }
    }
}

/// One ingress address `(transport, host, port)` of a Relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Connector {
    pub id: String,
    pub transport: TransportProtocol,
    pub host: String,
    pub port: u16,
}

impl Connector {
    pub fn validate(&self) -> Result<(), RelayError> {
        if self.host.trim().is_empty() {
            return Err(RelayError::InvalidConnector("host is required".into()));
        }
        if self.port == 0 {
            return Err(RelayError::InvalidConnector(
                "port must be 1..=65535".into(),
            ));
        }
        Ok(())
    }

    pub fn authority(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// An overlay forwarding node inside one Network, with its own WG identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RelayNode {
    pub id: String,
    pub network_id: String,
    pub name: String,
    pub public_key: String,
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub overlay_address: Ipv4Addr,
    pub status: RelayStatus,
    pub connectors: Vec<Connector>,
}

impl RelayNode {
    pub fn validate(&self) -> Result<(), RelayError> {
        if !is_wg_public_key(&self.public_key) {
            return Err(RelayError::BadPublicKey(self.public_key.clone()));
        }
        if self.connectors.is_empty() {
            return Err(RelayError::NoConnector(self.id.clone()));
        }
        for c in &self.connectors {
            c.validate()?;
        }
        Ok(())
    }

    /// Best available connector for `transport`, or the preferred connector
    /// (`WG-UDP` first) when `transport` is `None`.
    pub fn select_connector(&self, transport: Option<TransportProtocol>) -> Option<&Connector> {
        match transport {
            Some(t) => self.connectors.iter().find(|c| c.transport == t),
            None => self
                .connectors
                .iter()
                .min_by_key(|c| (c.transport.preference_rank(), c.port, &c.host)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RelayError {
    #[error("relay public key is not a valid WireGuard public key: {0}")]
    BadPublicKey(String),
    #[error("relay {0} has no connector")]
    NoConnector(String),
    #[error("invalid connector: {0}")]
    InvalidConnector(String),
    #[error("relay {0} not found")]
    RelayNotFound(String),
    #[error("relay {0} has no connector for transport {1:?}")]
    TransportUnavailable(String, TransportProtocol),
    #[error("invalid relay plan: {0}")]
    InvalidPlan(String),
}

// ---------------------------------------------------------------------------
// Backbone full-mesh plan (Controller-computed; no distributed routing)
// ---------------------------------------------------------------------------

/// One WireGuard peer in a relay's backbone plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct BackbonePeer {
    pub public_key: String,
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub overlay_address: Ipv4Addr,
    pub endpoint: Option<String>,
    pub transport: TransportProtocol,
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    pub allowed_ips: Vec<Ipv4Cidr>,
}

/// Desired dataplane plan for one relay-agent (ADR-018 `HubPlan → RelayPlan`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackbonePlan {
    pub network_id: String,
    pub revision: u64,
    pub relay_id: String,
    pub listen_port: u16,
    pub peers: Vec<BackbonePeer>,
    pub desired_config_hash: String,
}

/// Compute the full-mesh backbone plan for `self_relay` across `all_relays`
/// (no OSPF / no distributed routing — Controller computes the whole mesh).
///
/// - Every other relay becomes one peer with its `/32` overlay plus any device
///   subnet CIDRs homed to that peer (sorted, deduplicated);
/// - `transport_override` selects a specific carrier (e.g. `Wss` fallback);
///   a peer lacking that carrier fails closed with `TransportUnavailable`;
/// - the domain-separated hash (`meshlet-relay-backbone-v1`) covers the
///   transport/connector choice so a Path fallback is a recorded, rollback-able
///   revision (ADR-009 / ADR-018).
pub fn compute_backbone_plan(
    network_id: &str,
    revision: u64,
    self_relay: &RelayNode,
    all_relays: &[RelayNode],
    device_subnets_by_relay: &BTreeMap<String, Vec<Ipv4Cidr>>,
    listen_port: u16,
    transport_override: Option<TransportProtocol>,
) -> Result<BackbonePlan, RelayError> {
    self_relay.validate()?;
    if listen_port == 0 {
        return Err(RelayError::InvalidConnector(
            "listen_port must be 1..=65535".into(),
        ));
    }
    let mut others: Vec<&RelayNode> = all_relays
        .iter()
        .filter(|r| r.id != self_relay.id)
        .collect();
    others.sort_by(|a, b| a.public_key.cmp(&b.public_key));
    let mut peers = Vec::with_capacity(others.len());
    for peer in others {
        peer.validate()?;
        let connector = peer.select_connector(transport_override).ok_or_else(|| {
            RelayError::TransportUnavailable(
                peer.id.clone(),
                transport_override.unwrap_or(TransportProtocol::WgUdp),
            )
        })?;
        let mut allowed_ips = vec![Ipv4Cidr::new(peer.overlay_address, 32).expect("/32 valid")];
        if let Some(subnets) = device_subnets_by_relay.get(&peer.id) {
            for s in subnets {
                if !allowed_ips.contains(s) {
                    allowed_ips.push(*s);
                }
            }
        }
        allowed_ips.sort_by_key(|c| (u32::from(c.network()), c.prefix_len()));
        peers.push(BackbonePeer {
            public_key: peer.public_key.clone(),
            overlay_address: peer.overlay_address,
            endpoint: Some(connector.authority()),
            transport: connector.transport,
            allowed_ips,
        });
    }
    let mut plan = BackbonePlan {
        network_id: network_id.to_string(),
        revision,
        relay_id: self_relay.id.clone(),
        listen_port,
        peers,
        desired_config_hash: String::new(),
    };
    let canonical = serde_json::to_vec(&(
        "meshlet-relay-backbone-v1",
        &plan.network_id,
        plan.revision,
        &plan.relay_id,
        plan.listen_port,
        &plan.peers,
    ))
    .expect("serializable backbone plan");
    plan.desired_config_hash = format!("{:x}", Sha256::digest(canonical));
    Ok(plan)
}

// ---------------------------------------------------------------------------
// Standalone relay-agent plan (backbone + homed/backup device peers)
// ---------------------------------------------------------------------------

/// One device peer terminated by a relay (home or designated backup).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RelayDevicePeer {
    pub device_id: String,
    pub public_key: String,
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub overlay_address: Ipv4Addr,
    /// `true` = this relay is the device's sticky home (carries its published
    /// LAN/alias prefixes); `false` = designated backup (carries only `/32` so
    /// the device can pre-handshake before a local failover).
    pub is_home: bool,
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    pub allowed_ips: Vec<Ipv4Cidr>,
}

/// Relay-local TLS-443 ingress admission key (delivered ONLY to the owning
/// relay's authenticated `GET /agent/relay/desired`, never in console views).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RelayTransportIngress {
    /// 64 lowercase hex chars (32-byte HMAC key for `PathAuth` verification).
    pub hmac_key_hex: String,
}

/// Native `wg_udp` recovery-probe target for a `tls_443` backbone peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RelayUdpProbeTarget {
    pub relay_id: String,
    /// `host:port` of the peer relay's preferred `wg_udp` connector.
    pub endpoint: String,
}

/// TCP fallback carrier facts for one relay delivered to a **device agent**
/// (ADR-018 §6.2 device-side WG-UDP → WSS/TLS-443 → WG-UDP loop).
///
/// Minted per `GET /agent/device/desired` **after** the device-plan cache
/// lookup so cached plans never serve expired tickets, and excluded from
/// `DevicePlan.desired_config_hash` (attached after hashing) so hourly ticket
/// refresh never rebuilds the device's WireGuard tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RelayTcpPathDescriptor {
    pub relay_id: String,
    /// This device's WireGuard public key (`PathAuth.peer_public_key`).
    pub device_public_key: String,
    /// TCP carriers this relay actually advertises (`wss` then `tls_443`).
    pub transports: Vec<TransportProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wss_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_endpoint: Option<String>,
    /// Native `wg_udp` endpoint mirrored for cryptographic UDP recovery probes.
    pub udp_endpoint: String,
    /// `meshlet-transport-ticket-v1` bound to `(relay_id, device_public_key, expires_at_unix)`.
    pub ticket: String,
    pub expires_at_unix: i64,
}

/// Full desired dataplane plan for a **standalone relay-agent** (ADR-018):
/// the relay↔relay backbone peers plus every device homed (or backed up) to
/// this relay. Never carries any WireGuard private key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RelayPlan {
    pub network_id: String,
    pub relay_id: String,
    /// Owning relay's WireGuard public key (used as `PathAuth.peer_public_key`
    /// when dialing a peer's TLS-443 ingress; public, never hashed).
    #[serde(default)]
    pub relay_public_key: String,
    pub revision: u64,
    pub listen_port: u16,
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub overlay_cidr: Ipv4Cidr,
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub relay_overlay_address: Ipv4Addr,
    pub mtu: Option<u32>,
    pub full_tunnel: bool,
    pub backbone_peers: Vec<BackbonePeer>,
    pub device_peers: Vec<RelayDevicePeer>,
    /// Present only on the owning relay's authenticated agent endpoint: the
    /// HMAC key for verifying TLS-443 `PathAuth` tickets on this relay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_ingress: Option<RelayTransportIngress>,
    /// Target backbone relay WireGuard public key → short-lived TLS-443 path
    /// ticket. **Excluded from `desired_config_hash`** so hourly ticket
    /// rotation never rebuilds the kernel tunnel.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub path_tickets: BTreeMap<String, String>,
    /// Target backbone relay WireGuard public key → native `wg_udp` recovery
    /// probe target (excluded from `desired_config_hash`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub udp_probe_targets: BTreeMap<String, RelayUdpProbeTarget>,
    /// Target backbone relay WireGuard public key → TCP fallback carriers the
    /// peer actually advertises (`wss` preferred over `tls_443`; excluded from
    /// `desired_config_hash` so carrier capability refreshes never rebuild WG).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub peer_transports: BTreeMap<String, Vec<TransportProtocol>>,
    pub desired_config_hash: String,
}

/// Pure device facts needed to compute a [`RelayPlan`] (decoupled from the
/// server's `DeviceRegistry`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayDeviceInput {
    pub device_id: String,
    pub public_key: String,
    pub overlay_address: Ipv4Addr,
    pub is_active: bool,
    /// Tunnel prefixes published by this device as a gateway (Direct
    /// destination CIDRs + Alias alias-CIDRs); empty for leaf devices.
    pub published_prefixes: Vec<Ipv4Cidr>,
}

/// Inputs for [`compute_relay_plan`] (bundled to keep the signature small).
#[derive(Debug, Clone)]
pub struct RelayPlanInputs<'a> {
    pub network_id: &'a str,
    pub revision: u64,
    pub overlay_cidr: Ipv4Cidr,
    pub full_tunnel: bool,
    pub listen_port: u16,
    pub mtu: Option<u32>,
    /// Fallback home for Active devices that have no `device_home_relays` row
    /// yet (must match the client plan's first dialable relay).
    pub primary_relay_id: Option<&'a str>,
    pub devices: &'a [RelayDeviceInput],
    pub home_assignments: &'a [HomeRelayAssignment],
    pub transport_override: Option<TransportProtocol>,
    /// Owning relay's TLS-443 ingress admission key (not hashed).
    pub transport_ingress: Option<RelayTransportIngress>,
    /// Pre-minted TLS-443 path tickets keyed by target relay public key
    /// (not hashed; minted by the server using `meshlet-transport`).
    pub path_tickets: BTreeMap<String, String>,
    /// Native `wg_udp` probe targets keyed by target relay public key (not hashed).
    pub udp_probe_targets: BTreeMap<String, RelayUdpProbeTarget>,
    /// TCP fallback carriers advertised by each target relay (not hashed).
    pub peer_transports: BTreeMap<String, Vec<TransportProtocol>>,
}

/// Compute the complete standalone relay-agent plan (ADR-018 `HubPlan →
/// RelayPlan`): relay↔relay full mesh + homed/backup device peers.
///
/// - **Home devices** get `/32` + their published LAN/alias prefixes so the
///   relay's cryptokey routing forwards LAN-bound packets into their tunnel;
/// - **Backup-only devices** get `/32` so the device can keep a warm handshake
///   with its backup relay (required by NET-STAB-02 no-blind-switching);
/// - **Unassigned Active devices** fall back to `primary_relay_id` (matching
///   the client plan before `assign-home` runs);
/// - Domain-separated `meshlet-relay-plan-v1` hash covers the backbone
///   (including carrier selection) and the device peer table (ADR-009).
pub fn compute_relay_plan(
    self_relay: &RelayNode,
    all_relays: &[RelayNode],
    inputs: RelayPlanInputs<'_>,
) -> Result<RelayPlan, RelayError> {
    if !all_relays.iter().any(|r| r.id == self_relay.id) {
        return Err(RelayError::RelayNotFound(self_relay.id.clone()));
    }
    let assignment_for = |device_id: &str| {
        inputs
            .home_assignments
            .iter()
            .find(|a| a.device_id == device_id)
    };
    let home_of = |device_id: &str| -> Option<&str> {
        match assignment_for(device_id) {
            Some(a) => Some(a.home_relay_id.as_str()),
            None => inputs.primary_relay_id,
        }
    };

    let mut subnets_by_relay: BTreeMap<String, Vec<Ipv4Cidr>> = BTreeMap::new();
    let mut device_peers = Vec::new();
    for dev in inputs.devices.iter().filter(|d| d.is_active) {
        if !is_wg_public_key(&dev.public_key) {
            return Err(RelayError::InvalidPlan(format!(
                "device {} has a malformed WireGuard public key",
                dev.device_id
            )));
        }
        let Some(home_id) = home_of(&dev.device_id) else {
            continue;
        };
        if !dev.published_prefixes.is_empty() {
            let entry = subnets_by_relay.entry(home_id.to_string()).or_default();
            for prefix in &dev.published_prefixes {
                if !entry.contains(prefix) {
                    entry.push(*prefix);
                }
            }
        }
        let is_home = home_id == self_relay.id;
        let is_backup = assignment_for(&dev.device_id).and_then(|a| a.backup_relay_id.as_deref())
            == Some(self_relay.id.as_str());
        if !is_home && !is_backup {
            continue;
        }
        let mut allowed_ips =
            vec![Ipv4Cidr::new(dev.overlay_address, 32).expect("/32 is always valid")];
        if is_home {
            for prefix in &dev.published_prefixes {
                if !allowed_ips.contains(prefix) {
                    allowed_ips.push(*prefix);
                }
            }
        }
        allowed_ips.sort_by_key(|c| (u32::from(c.network()), c.prefix_len()));
        device_peers.push(RelayDevicePeer {
            device_id: dev.device_id.clone(),
            public_key: dev.public_key.clone(),
            overlay_address: dev.overlay_address,
            is_home,
            allowed_ips,
        });
    }
    device_peers.sort_by(|a, b| a.public_key.cmp(&b.public_key));

    let backbone = compute_backbone_plan(
        inputs.network_id,
        inputs.revision,
        self_relay,
        all_relays,
        &subnets_by_relay,
        inputs.listen_port,
        inputs.transport_override,
    )?;
    let mut plan = RelayPlan {
        network_id: inputs.network_id.to_string(),
        relay_id: self_relay.id.clone(),
        relay_public_key: self_relay.public_key.clone(),
        revision: inputs.revision,
        listen_port: inputs.listen_port,
        overlay_cidr: inputs.overlay_cidr,
        relay_overlay_address: self_relay.overlay_address,
        mtu: inputs.mtu,
        full_tunnel: inputs.full_tunnel,
        backbone_peers: backbone.peers,
        device_peers,
        transport_ingress: inputs.transport_ingress,
        path_tickets: inputs.path_tickets,
        udp_probe_targets: inputs.udp_probe_targets,
        peer_transports: inputs.peer_transports,
        desired_config_hash: String::new(),
    };
    let canonical = serde_json::to_vec(&(
        "meshlet-relay-plan-v1",
        &plan.network_id,
        &plan.relay_id,
        plan.revision,
        plan.listen_port,
        plan.overlay_cidr,
        plan.relay_overlay_address,
        plan.mtu,
        plan.full_tunnel,
        &plan.backbone_peers,
        &plan.device_peers,
    ))
    .map_err(|e| RelayError::InvalidPlan(e.to_string()))?;
    plan.desired_config_hash = format!("{:x}", Sha256::digest(canonical));
    Ok(plan)
}

/// Apply receipt posted by a standalone relay-agent after reconciling its
/// local data plane (`POST /api/v1/agent/relay/applied`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RelayApplyReceipt {
    pub revision: u64,
    pub plan_hash: String,
    pub error: Option<String>,
    /// Backbone carrier this receipt was applied under (`None` = default
    /// preferred carrier `wg_udp`, keeping pre-026 agents compatible).
    /// Validated against the plan rebuilt with the same transport override
    /// (ADR-018/009: a Path fallback is a distinct recorded revision hash).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<TransportProtocol>,
    /// Peer WireGuard public key → latest kernel handshake age in seconds.
    #[serde(default)]
    pub peer_handshakes: BTreeMap<String, u64>,
}

// ---------------------------------------------------------------------------
// Sticky home-relay assignment & verified-backup failover (no preemption)
// ---------------------------------------------------------------------------

/// A device's sticky home relay + designated backup (VIP never moves).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct HomeRelayAssignment {
    pub device_id: String,
    pub home_relay_id: String,
    pub backup_relay_id: Option<String>,
    pub assigned_at: String,
}

/// Assign new/unhomed devices to the least-loaded active relay while keeping
/// every existing sticky assignment whose home relay is still active.
/// Deterministic: ties break by `relay_id`.
pub fn plan_home_assignments(
    device_ids: &[String],
    active_relay_ids: &[String],
    existing: &[HomeRelayAssignment],
    now: &str,
) -> Vec<HomeRelayAssignment> {
    let mut relays: Vec<String> = active_relay_ids.to_vec();
    relays.sort();
    relays.dedup();
    if relays.is_empty() {
        return Vec::new();
    }
    let mut load: BTreeMap<String, usize> = relays.iter().map(|r| (r.clone(), 0)).collect();
    let mut kept = Vec::new();
    let mut unassigned = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for dev in device_ids {
        if !seen.insert(dev) {
            continue;
        }
        let prior = existing.iter().find(|a| &a.device_id == dev);
        match prior.filter(|a| load.contains_key(&a.home_relay_id)) {
            Some(a) => {
                *load.get_mut(&a.home_relay_id).unwrap() += 1;
                kept.push(a.clone());
            }
            None => unassigned.push(dev.clone()),
        }
    }
    for dev in unassigned {
        let home = relays
            .iter()
            .min_by_key(|r| (load[*r], r.as_str()))
            .expect("non-empty relays")
            .clone();
        *load.get_mut(&home).unwrap() += 1;
        let backup = relays.iter().find(|r| **r != home).cloned();
        kept.push(HomeRelayAssignment {
            device_id: dev,
            home_relay_id: home,
            backup_relay_id: backup,
            assigned_at: now.to_string(),
        });
    }
    kept.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    kept
}

/// Failover decision for a device's relay path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HomeFailoverDecision {
    /// Keep the current active relay. Notably: when already running on the
    /// backup and the original home relay recovers, **stay on the backup**
    /// (ADR-018: the original does not preempt after recovery).
    Stay {
        active_relay_id: String,
        reason: &'static str,
    },
    /// Promote the backup only because it already has a fresh handshake.
    PromoteVerifiedBackup {
        backup_relay_id: String,
        reason: String,
    },
}

/// Decide whether to fail over from `home` to `backup`.
/// A backup without a fresh handshake (`age <= DIRECT_HEALTH_WINDOW_SECS`)
/// is never promoted (no blind failover).
pub fn decide_home_failover(
    home_relay_id: &str,
    backup_relay_id: Option<&str>,
    current_active_relay_id: &str,
    home_handshake: HandshakeEvidence,
    backup_handshake: HandshakeEvidence,
) -> HomeFailoverDecision {
    let home_fresh = matches!(
        home_handshake,
        HandshakeEvidence::Observed { age_secs } if age_secs <= DIRECT_HEALTH_WINDOW_SECS
    );
    let backup_fresh = matches!(
        backup_handshake,
        HandshakeEvidence::Observed { age_secs } if age_secs <= DIRECT_HEALTH_WINDOW_SECS
    );
    if current_active_relay_id != home_relay_id {
        // Already failed over: never preempt back to the recovered original.
        return HomeFailoverDecision::Stay {
            active_relay_id: current_active_relay_id.to_string(),
            reason: "sticky backup stays active; recovered home does not preempt",
        };
    }
    if home_fresh {
        return HomeFailoverDecision::Stay {
            active_relay_id: home_relay_id.to_string(),
            reason: "home relay handshake is fresh",
        };
    }
    let Some(backup) = backup_relay_id else {
        return HomeFailoverDecision::Stay {
            active_relay_id: home_relay_id.to_string(),
            reason: "no backup relay assigned",
        };
    };
    if !backup_fresh {
        return HomeFailoverDecision::Stay {
            active_relay_id: home_relay_id.to_string(),
            reason: "backup relay has no verified handshake; refusing blind failover",
        };
    }
    HomeFailoverDecision::PromoteVerifiedBackup {
        backup_relay_id: backup.to_string(),
        reason: format!(
            "home relay {} failed; backup {backup} handshake verified",
            home_relay_id
        ),
    }
}

// ---------------------------------------------------------------------------
// Transport fallback closed loop (WG-UDP → WSS/TLS-443 → UDP recovery)
// ---------------------------------------------------------------------------

/// Consecutive confirmed UDP failures before falling back to WSS/TLS-443.
pub const UDP_FAIL_CONFIRM_ROUNDS: u32 = 3;
/// Consecutive confirmed healthy UDP probes before switching back from WSS/TLS-443.
pub const UDP_RECOVERY_CONFIRM_ROUNDS: u32 = 5;
/// Minimum spacing between transport switches (seconds).
pub const TRANSPORT_SWITCH_COOLDOWN_SECS: i64 = 60;

/// Mutable per-peer transport Path state (never persistent config; VIP/keys fixed).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TransportPathState {
    pub current: Option<TransportProtocol>,
    pub consecutive_udp_failures: u32,
    pub consecutive_udp_recoveries: u32,
    pub last_switch_at_unix: Option<i64>,
}

/// One round of carrier observations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportObservation {
    /// Handshake evidence on the current path.
    pub handshake: HandshakeEvidence,
    /// `Some(true)` = UDP probe answered; `Some(false)` = confirmed UDP failure;
    /// `None` = no probe evidence (never counted as a failure!).
    pub udp_probe_ok: Option<bool>,
    /// Path exhibits TCP-over-TCP meltdown symptoms (retransmission stalls).
    /// On TCP carriers this marks degradation, never "healthy UDP recovery".
    pub tcp_over_tcp_suspect: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportDecision {
    Hold {
        reason: String,
    },
    Switch {
        from: TransportProtocol,
        to: TransportProtocol,
        reason: String,
    },
}

fn cooldown_elapsed(state: &TransportPathState, now_unix: i64) -> bool {
    state
        .last_switch_at_unix
        .is_none_or(|last| now_unix.saturating_sub(last) >= TRANSPORT_SWITCH_COOLDOWN_SECS)
}

/// ADR-018 first closed loop:
/// `WG-UDP → UDP blocked/sustained degradation (3 confirmed rounds) →
///  WSS/TLS-443 → UDP recovery confirmed across 5 consecutive probes → WG-UDP`.
///
/// Missing evidence (`udp_probe_ok = None` + unreadable handshake) never
/// triggers a switch; TCP-over-TCP suspicion blocks counting a recovery round.
pub fn decide_transport_fallback(
    state: &mut TransportPathState,
    obs: &TransportObservation,
    available: &[TransportProtocol],
    now_unix: i64,
) -> TransportDecision {
    let Some(current) = state.current else {
        let initial = available
            .iter()
            .copied()
            .min_by_key(|t| t.preference_rank())
            .unwrap_or(TransportProtocol::WgUdp);
        state.current = Some(initial);
        return TransportDecision::Hold {
            reason: format!("bootstrap transport {}", initial.as_str()),
        };
    };
    let handshake_fresh = matches!(
        obs.handshake,
        HandshakeEvidence::Observed { age_secs } if age_secs <= DIRECT_HEALTH_WINDOW_SECS
    );

    if !current.is_tcp_carrier() {
        // UDP carrier: count only *confirmed* failures (probe answered false
        // AND no fresh WG handshake carrying real traffic).
        if obs.udp_probe_ok == Some(false) && !handshake_fresh {
            state.consecutive_udp_failures = state.consecutive_udp_failures.saturating_add(1);
            state.consecutive_udp_recoveries = 0;
        } else if handshake_fresh || obs.udp_probe_ok == Some(true) {
            state.consecutive_udp_failures = 0;
            state.consecutive_udp_recoveries = 0;
        } else {
            // Missing evidence (no probe + unreadable handshake): hold, never
            // fabricate a failure.
            return TransportDecision::Hold {
                reason: "insufficient UDP evidence; holding current transport".into(),
            };
        }
        if state.consecutive_udp_failures < UDP_FAIL_CONFIRM_ROUNDS {
            return TransportDecision::Hold {
                reason: format!(
                    "udp failure {}/{} confirmed rounds",
                    state.consecutive_udp_failures, UDP_FAIL_CONFIRM_ROUNDS
                ),
            };
        }
        if !cooldown_elapsed(state, now_unix) {
            return TransportDecision::Hold {
                reason: "transport switch cooldown active".into(),
            };
        }
        let fallback = [
            TransportProtocol::Wss,
            TransportProtocol::Tls443,
            TransportProtocol::Quic,
        ]
        .into_iter()
        .find(|t| *t != current && available.contains(t));
        let Some(to) = fallback else {
            return TransportDecision::Hold {
                reason: "udp degraded but no fallback carrier is configured".into(),
            };
        };
        let failures = state.consecutive_udp_failures;
        state.current = Some(to);
        state.consecutive_udp_failures = 0;
        state.consecutive_udp_recoveries = 0;
        state.last_switch_at_unix = Some(now_unix);
        return TransportDecision::Switch {
            from: current,
            to,
            reason: format!(
                "udp failed {failures} consecutive confirmed rounds; falling back to {}",
                to.as_str()
            ),
        };
    }

    // TCP-based carrier (WSS / TLS-443): watch for confirmed UDP recovery.
    let udp_healthy =
        obs.udp_probe_ok == Some(true) && handshake_fresh && !obs.tcp_over_tcp_suspect;
    if udp_healthy {
        state.consecutive_udp_recoveries = state.consecutive_udp_recoveries.saturating_add(1);
    } else {
        state.consecutive_udp_recoveries = 0;
        if obs.tcp_over_tcp_suspect {
            return TransportDecision::Hold {
                reason: "tcp-over-tcp meltdown suspected; recovery counter held at zero".into(),
            };
        }
        return TransportDecision::Hold {
            reason: "udp recovery not yet confirmed".into(),
        };
    }
    if state.consecutive_udp_recoveries < UDP_RECOVERY_CONFIRM_ROUNDS {
        return TransportDecision::Hold {
            reason: format!(
                "udp recovery {}/{} confirmed rounds",
                state.consecutive_udp_recoveries, UDP_RECOVERY_CONFIRM_ROUNDS
            ),
        };
    }
    if !cooldown_elapsed(state, now_unix) {
        return TransportDecision::Hold {
            reason: "transport switch cooldown active".into(),
        };
    }
    let Some(&back) = [TransportProtocol::WgUdp, TransportProtocol::Quic]
        .iter()
        .find(|t| available.contains(t))
    else {
        return TransportDecision::Hold {
            reason: "udp recovered but no UDP carrier is available".into(),
        };
    };
    state.current = Some(back);
    state.consecutive_udp_failures = 0;
    state.consecutive_udp_recoveries = 0;
    state.last_switch_at_unix = Some(now_unix);
    TransportDecision::Switch {
        from: current,
        to: back,
        reason: format!(
            "udp recovery confirmed across {UDP_RECOVERY_CONFIRM_ROUNDS} consecutive probes; switching back to {}",
            back.as_str()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> String {
        data_encoding::BASE64.encode(&[b; 32])
    }

    fn relay(id: &str, kb: u8, octet: u8, transports: &[TransportProtocol]) -> RelayNode {
        RelayNode {
            id: id.into(),
            network_id: "net-1".into(),
            name: id.into(),
            public_key: key(kb),
            overlay_address: Ipv4Addr::new(10, 240, 0, octet),
            status: RelayStatus::Active,
            connectors: transports
                .iter()
                .enumerate()
                .map(|(i, t)| Connector {
                    id: format!("conn-{id}-{i}"),
                    transport: *t,
                    host: format!("203.0.113.{octet}"),
                    port: if t.is_tcp_carrier() { 443 } else { 51820 },
                })
                .collect(),
        }
    }

    #[test]
    fn connector_and_relay_validation() {
        assert!(relay("r1", 1, 1, &[TransportProtocol::WgUdp])
            .validate()
            .is_ok());
        assert!(relay("r2", 1, 2, &[]).validate().is_err());
        let mut bad = relay("r3", 1, 3, &[TransportProtocol::WgUdp]);
        bad.connectors[0].port = 0;
        assert!(bad.validate().is_err());
        assert!(TransportProtocol::Wss.is_tcp_carrier());
        assert!(TransportProtocol::Tls443.is_tcp_carrier());
        assert!(!TransportProtocol::WgUdp.is_tcp_carrier());
        assert!(!TransportProtocol::Quic.is_tcp_carrier());
        assert!(
            TransportProtocol::WgUdp.preference_rank() < TransportProtocol::Wss.preference_rank()
        );
    }

    #[test]
    fn backbone_full_mesh_is_deterministic_and_transport_sensitive() {
        let r1 = relay(
            "r1",
            1,
            1,
            &[TransportProtocol::WgUdp, TransportProtocol::Wss],
        );
        let r2 = relay(
            "r2",
            2,
            2,
            &[TransportProtocol::WgUdp, TransportProtocol::Wss],
        );
        let r3 = relay("r3", 3, 3, &[TransportProtocol::WgUdp]);
        let mut homed = BTreeMap::new();
        homed.insert("r2".to_string(), vec!["10.99.2.0/24".parse().unwrap()]);
        let p1 = compute_backbone_plan(
            "net-1",
            1,
            &r1,
            &[r3.clone(), r2.clone(), r1.clone()],
            &homed,
            51820,
            None,
        )
        .unwrap();
        assert_eq!(p1.peers.len(), 2);
        assert_eq!(p1.peers[0].public_key, key(2));
        assert_eq!(
            p1.peers[0].allowed_ips,
            vec![
                "10.99.2.0/24".parse().unwrap(),
                "10.240.0.2/32".parse().unwrap()
            ]
        );
        assert_eq!(p1.peers[0].transport, TransportProtocol::WgUdp);
        assert_eq!(p1.peers[0].endpoint.as_deref(), Some("203.0.113.2:51820"));

        // Input order does not change the hash; changing carrier DOES (ADR-009).
        let p2 = compute_backbone_plan(
            "net-1",
            1,
            &r1,
            &[r1.clone(), r2.clone(), r3.clone()],
            &homed,
            51820,
            None,
        )
        .unwrap();
        assert_eq!(p1.desired_config_hash, p2.desired_config_hash);
        let p3 = compute_backbone_plan(
            "net-1",
            1,
            &r1,
            &[r1.clone(), r2.clone(), r3.clone()],
            &homed,
            51820,
            Some(TransportProtocol::Wss),
        )
        .unwrap_err();
        assert!(matches!(
            p3,
            RelayError::TransportUnavailable(_, TransportProtocol::Wss)
        ));
        let p4 = compute_backbone_plan(
            "net-1",
            1,
            &r1,
            &[r1.clone(), r2.clone()],
            &homed,
            51820,
            Some(TransportProtocol::Wss),
        )
        .unwrap();
        assert_eq!(p4.peers[0].endpoint.as_deref(), Some("203.0.113.2:443"));
        assert_ne!(p1.desired_config_hash, p4.desired_config_hash);
    }

    #[test]
    fn sticky_assignment_balances_and_failover_requires_verified_backup_no_preempt() {
        let devs = vec!["d1".into(), "d2".into(), "d3".into(), "d4".into()];
        let relays = vec!["r2".into(), "r1".into()];
        let a1 = plan_home_assignments(&devs, &relays, &[], "t0");
        assert_eq!(a1.len(), 4);
        assert_eq!(a1.iter().filter(|a| a.home_relay_id == "r1").count(), 2);
        assert_eq!(a1.iter().filter(|a| a.home_relay_id == "r2").count(), 2);
        // Existing assignments stick even when new devices arrive.
        let mut more = devs.clone();
        more.push("d5".into());
        let a2 = plan_home_assignments(&more, &relays, &a1, "t1");
        for old in &a1 {
            let now = a2.iter().find(|a| a.device_id == old.device_id).unwrap();
            assert_eq!(now.home_relay_id, old.home_relay_id);
            assert_eq!(now.assigned_at, "t0");
        }

        let fresh = HandshakeEvidence::Observed { age_secs: 5 };
        let stale = HandshakeEvidence::Observed { age_secs: 999 };
        // Home fresh → stay.
        assert!(matches!(
            decide_home_failover("r1", Some("r2"), "r1", fresh, fresh),
            HomeFailoverDecision::Stay { .. }
        ));
        // Home stale + backup verified → promote backup.
        assert!(matches!(
            decide_home_failover("r1", Some("r2"), "r1", stale, fresh),
            HomeFailoverDecision::PromoteVerifiedBackup { .. }
        ));
        // Home stale + backup never handshook → refuse blind failover.
        assert!(matches!(
            decide_home_failover("r1", Some("r2"), "r1", stale, HandshakeEvidence::Never),
            HomeFailoverDecision::Stay { .. }
        ));
        // Already on backup + home recovered → NO preemption.
        assert!(matches!(
            decide_home_failover("r1", Some("r2"), "r2", fresh, fresh),
            HomeFailoverDecision::Stay { active_relay_id, .. } if active_relay_id == "r2"
        ));
    }

    #[test]
    fn transport_fallback_closed_loop_and_tcp_over_tcp_guard() {
        let avail = [TransportProtocol::WgUdp, TransportProtocol::Wss];
        let mut st = TransportPathState::default();
        let fresh = HandshakeEvidence::Observed { age_secs: 3 };
        let stale = HandshakeEvidence::Observed { age_secs: 300 };

        // Bootstrap picks WG-UDP.
        let d = decide_transport_fallback(
            &mut st,
            &TransportObservation {
                handshake: fresh,
                udp_probe_ok: Some(true),
                tcp_over_tcp_suspect: false,
            },
            &avail,
            1_000,
        );
        assert!(matches!(d, TransportDecision::Hold { .. }));
        assert_eq!(st.current, Some(TransportProtocol::WgUdp));

        // Two failed rounds: not yet; missing evidence round does not count as failure.
        for round in 1..=2 {
            let d = decide_transport_fallback(
                &mut st,
                &TransportObservation {
                    handshake: stale,
                    udp_probe_ok: Some(false),
                    tcp_over_tcp_suspect: false,
                },
                &avail,
                1_000 + round,
            );
            assert!(matches!(d, TransportDecision::Hold { .. }));
        }
        let d = decide_transport_fallback(
            &mut st,
            &TransportObservation {
                handshake: HandshakeEvidence::Unreadable,
                udp_probe_ok: None,
                tcp_over_tcp_suspect: false,
            },
            &avail,
            1_010,
        );
        assert!(matches!(d, TransportDecision::Hold { .. }));
        assert_eq!(
            st.consecutive_udp_failures, 2,
            "missing evidence never counts as failure"
        );

        // Third confirmed failure → switch to WSS.
        let d = decide_transport_fallback(
            &mut st,
            &TransportObservation {
                handshake: stale,
                udp_probe_ok: Some(false),
                tcp_over_tcp_suspect: false,
            },
            &avail,
            1_020,
        );
        assert!(matches!(
            d,
            TransportDecision::Switch {
                from: TransportProtocol::WgUdp,
                to: TransportProtocol::Wss,
                ..
            }
        ));

        // On WSS: 4 healthy UDP probes + 1 TCP-over-TCP-suspect round → counter resets.
        for i in 0..4 {
            let d = decide_transport_fallback(
                &mut st,
                &TransportObservation {
                    handshake: fresh,
                    udp_probe_ok: Some(true),
                    tcp_over_tcp_suspect: false,
                },
                &avail,
                1_100 + i,
            );
            assert!(matches!(d, TransportDecision::Hold { .. }));
        }
        let d = decide_transport_fallback(
            &mut st,
            &TransportObservation {
                handshake: fresh,
                udp_probe_ok: Some(true),
                tcp_over_tcp_suspect: true,
            },
            &avail,
            1_110,
        );
        assert!(matches!(d, TransportDecision::Hold { .. }));
        assert_eq!(
            st.consecutive_udp_recoveries, 0,
            "TCP-over-TCP suspicion never counts as recovery"
        );

        // Cooldown still active at t=1150 (last switch at 1020 + 60 = 1080? 1150 > 1080 ok;
        // test cooldown explicitly by probing at t=1050).
        st.consecutive_udp_recoveries = UDP_RECOVERY_CONFIRM_ROUNDS - 1;
        let d = decide_transport_fallback(
            &mut st,
            &TransportObservation {
                handshake: fresh,
                udp_probe_ok: Some(true),
                tcp_over_tcp_suspect: false,
            },
            &avail,
            1_050,
        );
        assert!(
            matches!(d, TransportDecision::Hold { .. }),
            "cooldown blocks early switch-back"
        );

        // 5th confirmed recovery after cooldown → switch back to WG-UDP.
        let d = decide_transport_fallback(
            &mut st,
            &TransportObservation {
                handshake: fresh,
                udp_probe_ok: Some(true),
                tcp_over_tcp_suspect: false,
            },
            &avail,
            1_200,
        );
        assert!(matches!(
            d,
            TransportDecision::Switch {
                from: TransportProtocol::Wss,
                to: TransportProtocol::WgUdp,
                ..
            }
        ));
    }

    #[test]
    fn relay_plan_covers_home_backup_unassigned_and_backbone_subnets() {
        let r1 = relay(
            "r1",
            1,
            11,
            &[TransportProtocol::WgUdp, TransportProtocol::Wss],
        );
        let r2 = relay(
            "r2",
            2,
            12,
            &[TransportProtocol::WgUdp, TransportProtocol::Wss],
        );
        let all = vec![r1.clone(), r2.clone()];
        let devs = vec![
            RelayDeviceInput {
                device_id: "gw-a".into(),
                public_key: key(11),
                overlay_address: "10.240.0.2".parse().unwrap(),
                is_active: true,
                published_prefixes: vec!["192.168.10.0/24".parse().unwrap()],
            },
            RelayDeviceInput {
                device_id: "leaf-b".into(),
                public_key: key(12),
                overlay_address: "10.240.0.3".parse().unwrap(),
                is_active: true,
                published_prefixes: Vec::new(),
            },
            RelayDeviceInput {
                device_id: "unhomed".into(),
                public_key: key(13),
                overlay_address: "10.240.0.4".parse().unwrap(),
                is_active: true,
                published_prefixes: vec!["172.16.0.0/24".parse().unwrap()],
            },
            RelayDeviceInput {
                device_id: "pending".into(),
                public_key: key(14),
                overlay_address: "10.240.0.5".parse().unwrap(),
                is_active: false,
                published_prefixes: Vec::new(),
            },
        ];
        let homes = vec![
            HomeRelayAssignment {
                device_id: "gw-a".into(),
                home_relay_id: "r1".into(),
                backup_relay_id: Some("r2".into()),
                assigned_at: "2026-12-17T00:00:00Z".into(),
            },
            HomeRelayAssignment {
                device_id: "leaf-b".into(),
                home_relay_id: "r2".into(),
                backup_relay_id: None,
                assigned_at: "2026-12-17T00:00:00Z".into(),
            },
        ];
        let overlay = "10.240.0.0/24".parse().unwrap();
        let mk = |transport| RelayPlanInputs {
            network_id: "net-1",
            revision: 3,
            overlay_cidr: overlay,
            full_tunnel: true,
            listen_port: 51820,
            mtu: Some(1420),
            primary_relay_id: Some("r1"),
            devices: &devs,
            home_assignments: &homes,
            transport_override: transport,
            transport_ingress: None,
            path_tickets: BTreeMap::new(),
            udp_probe_targets: BTreeMap::new(),
            peer_transports: BTreeMap::new(),
        };

        let p1 = compute_relay_plan(&r1, &all, mk(None)).unwrap();
        assert_eq!(p1.device_peers.len(), 2, "gw-a (home) + unhomed (fallback)");
        let gw = p1
            .device_peers
            .iter()
            .find(|p| p.device_id == "gw-a")
            .unwrap();
        assert!(gw.is_home);
        assert_eq!(
            gw.allowed_ips,
            vec![
                "10.240.0.2/32".parse().unwrap(),
                "192.168.10.0/24".parse().unwrap()
            ]
        );
        // Backbone to r2 carries r2/32 + leaf-b's home presence (no LAN) — and
        // when r2 homes a LAN it appears on r1's backbone peer.
        assert_eq!(p1.backbone_peers.len(), 1);
        assert_eq!(p1.backbone_peers[0].public_key, key(2));
        assert_eq!(
            p1.backbone_peers[0].allowed_ips,
            vec!["10.240.0.12/32".parse().unwrap()]
        );

        let p2 = compute_relay_plan(&r2, &all, mk(None)).unwrap();
        // r2 is backup for gw-a (/32 only) and home for leaf-b.
        let gw_on_r2 = p2
            .device_peers
            .iter()
            .find(|p| p.device_id == "gw-a")
            .unwrap();
        assert!(!gw_on_r2.is_home);
        assert_eq!(
            gw_on_r2.allowed_ips,
            vec!["10.240.0.2/32".parse().unwrap()],
            "backup peer pre-handshakes on /32 only"
        );
        // r1's backbone peer on r2 carries unhomed's published LAN (homed to r1).
        assert!(p2.backbone_peers[0]
            .allowed_ips
            .contains(&"172.16.0.0/24".parse().unwrap()));

        // Transport override changes the backbone carrier AND the plan hash (ADR-009).
        let p1_wss = compute_relay_plan(&r1, &all, mk(Some(TransportProtocol::Wss))).unwrap();
        assert_eq!(p1_wss.backbone_peers[0].transport, TransportProtocol::Wss);
        assert_ne!(p1.desired_config_hash, p1_wss.desired_config_hash);
        let json = serde_json::to_string(&p1).unwrap().to_lowercase();
        assert!(!json.contains("private") && !json.contains("secret"));

        // Unknown self relay fails closed.
        let ghost = relay("ghost", 9, 99, &[TransportProtocol::WgUdp]);
        assert!(matches!(
            compute_relay_plan(&ghost, &all, mk(None)),
            Err(RelayError::RelayNotFound(_))
        ));
    }
}
