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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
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
}

// ---------------------------------------------------------------------------
// Backbone full-mesh plan (Controller-computed; no distributed routing)
// ---------------------------------------------------------------------------

/// One WireGuard peer in a relay's backbone plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackbonePeer {
    pub public_key: String,
    pub overlay_address: Ipv4Addr,
    pub endpoint: Option<String>,
    pub transport: TransportProtocol,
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
}
