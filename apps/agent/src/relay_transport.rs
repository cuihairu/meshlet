//! Relay-local ADR-018 §6.2 carrier runtime: authenticated TLS-443 ingress,
//! per-peer UDP↔TLS dialer pumps, and `decide_transport_fallback` observations.
//!
//! The Controller computes a relay-wide plan override; `decide_transport_fallback`
//! is per-peer. Aggregation is deliberately conservative: every backbone peer
//! must independently confirm UDP failure before the relay switches to TLS-443,
//! and every TCP-carried peer must confirm cryptographic UDP recovery before the
//! relay returns to native WG-UDP.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use meshlet_config::RelayTransportConfig;
use meshlet_domain::networking::relay::{
    decide_transport_fallback, BackbonePeer, RelayPlan, TransportDecision, TransportObservation,
    TransportPathState, TransportProtocol,
};
use meshlet_domain::{HandshakeEvidence, DIRECT_HEALTH_WINDOW_SECS};
use meshlet_transport::{
    decode_hmac_key, run_tls_udp_ingress, run_udp_over_tls_client_probed,
    run_udp_over_wss_client_probed, PathAuth, PeerAuthorizer, TlsClientConfig, TlsIngressAuth,
    TlsServerConfig, UdpRecoveryProbe,
};
use tokio::net::{TcpListener, UdpSocket};
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use meshlet_network::DevicePlan;

/// Grace period before a readable "never handshaked" observation on a native
/// WG-UDP path counts as a confirmed negative active probe. The first packet
/// from the kernel is a WireGuard Handshake Initiation; keepalive is 25s, so
/// 30s leaves room for scheduling while still bounding failover detection.
const UDP_PROBE_GRACE: Duration = Duration::from_secs(30);

struct PumpHandle {
    endpoint: SocketAddr,
    cancel: CancellationToken,
    handle: JoinHandle<()>,
    signature: PumpSignature,
}

#[derive(Clone, PartialEq, Eq)]
struct PumpSignature {
    remote: SocketAddr,
    probe_remote: Option<SocketAddr>,
    server_name: String,
    target_relay_id: String,
    transport: TransportProtocol,
    ticket: String,
}

struct IngressHandle {
    handle: JoinHandle<()>,
}

/// Owns all non-kernel TLS transport tasks for one [`crate::relay_agent::RelayAgent`].
/// Kernel mutations still go exclusively through `DataPlaneWriter`.
pub(crate) struct RelayTransport {
    enabled: bool,
    listen: String,
    server_tls: Option<TlsServerConfig>,
    server_name: Option<String>,
    pinned_cert_pem: Option<String>,
    ws_path: String,
    cancel: CancellationToken,
    override_transport: Option<TransportProtocol>,
    ingress: Option<IngressHandle>,
    pumps: BTreeMap<String, PumpHandle>,
    response_counters: BTreeMap<String, Arc<AtomicU64>>,
    paths: BTreeMap<String, TransportPathState>,
    observed_since: BTreeMap<String, Instant>,
    last_responses: BTreeMap<String, u64>,
    authorized_peers: Arc<RwLock<BTreeSet<String>>>,
}

impl RelayTransport {
    pub fn new(config: &RelayTransportConfig) -> Result<Self, String> {
        let mut pinned_cert_pem = None;
        let server_tls = if config.enabled {
            let cert_path = config
                .tls_cert_file
                .as_ref()
                .ok_or_else(|| "transport.enabled requires tls_cert_file".to_string())?;
            let key_path = config
                .tls_key_file
                .as_ref()
                .ok_or_else(|| "transport.enabled requires tls_key_file".to_string())?;
            let tls = TlsServerConfig {
                cert_chain_pem: std::fs::read_to_string(cert_path)
                    .map_err(|e| format!("read transport.tls_cert_file {cert_path}: {e}"))?,
                private_key_pem: std::fs::read_to_string(key_path)
                    .map_err(|e| format!("read transport.tls_key_file {key_path}: {e}"))?,
            };
            tls.acceptor()
                .map_err(|e| format!("invalid relay TLS certificate/key: {e}"))?;
            if let Some(pin_path) = &config.pinned_cert_file {
                pinned_cert_pem = Some(
                    std::fs::read_to_string(pin_path)
                        .map_err(|e| format!("read transport.pinned_cert_file {pin_path}: {e}"))?,
                );
            }
            Some(tls)
        } else {
            None
        };
        Ok(Self {
            enabled: config.enabled,
            listen: config.listen.clone(),
            server_tls,
            server_name: config.server_name.clone(),
            pinned_cert_pem,
            ws_path: config.ws_path.clone(),
            cancel: CancellationToken::new(),
            override_transport: None,
            ingress: None,
            pumps: BTreeMap::new(),
            response_counters: BTreeMap::new(),
            paths: BTreeMap::new(),
            observed_since: BTreeMap::new(),
            last_responses: BTreeMap::new(),
            authorized_peers: Arc::new(RwLock::new(BTreeSet::new())),
        })
    }

    pub fn current_override(&self) -> Option<TransportProtocol> {
        self.override_transport
    }

    pub fn shutdown(&self) {
        self.cancel.cancel();
    }

    /// Start (or refresh the authorization set of) this relay's authenticated
    /// TLS-443 ingress. Native WG-UDP continues working if ingress setup fails;
    /// only an actual TLS plan requires dialer pumps.
    pub fn ensure_ingress(&mut self, runtime: &Runtime, plan: &RelayPlan) -> Result<(), String> {
        let Some(server_tls) = &self.server_tls else {
            return Ok(());
        };
        let Some(ingress) = &plan.transport_ingress else {
            return Ok(());
        };
        {
            let mut allowed = self
                .authorized_peers
                .write()
                .unwrap_or_else(|e| e.into_inner());
            allowed.clear();
            allowed.extend(plan.backbone_peers.iter().map(|p| p.public_key.clone()));
            allowed.extend(plan.device_peers.iter().map(|p| p.public_key.clone()));
        }
        if let Some(existing) = &self.ingress {
            if !existing.handle.is_finished() {
                return Ok(());
            }
            tracing::warn!("relay TLS-443 ingress task exited; restarting");
            self.ingress = None;
        }

        let key = decode_hmac_key(&ingress.hmac_key_hex)
            .map_err(|e| format!("decode relay ingress key: {e}"))?;
        let listener = runtime
            .block_on(async { TcpListener::bind(&self.listen).await })
            .map_err(|e| format!("bind relay TLS-443 ingress {}: {e}", self.listen))?;
        let bound = listener
            .local_addr()
            .map_err(|e| format!("relay TLS-443 local_addr: {e}"))?;
        let allowed = Arc::clone(&self.authorized_peers);
        let authorizer: PeerAuthorizer = Arc::new(move |_relay_id, peer_public_key| {
            allowed
                .read()
                .map(|set| set.contains(peer_public_key))
                .unwrap_or(false)
        });
        let auth = TlsIngressAuth {
            hmac_key: Arc::new(key),
            relay_id: plan.relay_id.clone(),
            authorizer,
        };
        let tls = server_tls.clone();
        let cancel = self.cancel.child_token();
        let wg_target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), plan.listen_port);
        let ws_path = self.ws_path.clone();
        let handle = runtime.spawn(async move {
            if let Err(error) =
                run_tls_udp_ingress(listener, tls, auth, ws_path, wg_target, cancel).await
            {
                if !matches!(error, meshlet_transport::TransportError::Cancelled) {
                    tracing::warn!(%error, "relay TLS/WSS ingress stopped");
                }
            }
        });
        self.ingress = Some(IngressHandle { handle });
        tracing::info!(%bound, relay_id = %plan.relay_id, "relay TLS-443/WSS ingress listening");
        Ok(())
    }

    /// Ensure every TLS-carried backbone peer has a live loopback UDP↔TLS pump
    /// and return `peer_public_key -> 127.0.0.1:port` endpoint overrides.
    pub fn prepare_pumps(
        &mut self,
        runtime: &Runtime,
        plan: &RelayPlan,
        fallback_local_public_key: Option<&str>,
    ) -> Result<BTreeMap<String, String>, String> {
        let tls_peers: Vec<&BackbonePeer> = plan
            .backbone_peers
            .iter()
            .filter(|p| p.transport.is_tcp_carrier())
            .collect();
        if tls_peers.is_empty() {
            self.clear_pumps();
            return Ok(BTreeMap::new());
        }
        if !self.enabled {
            return Err(
                "plan selects a TCP carrier (tls_443/wss) but [transport] is disabled".into(),
            );
        }

        self.reap_finished_pumps();
        let desired: BTreeSet<&str> = tls_peers.iter().map(|p| p.public_key.as_str()).collect();
        let stale: Vec<String> = self
            .pumps
            .keys()
            .filter(|key| !desired.contains(key.as_str()))
            .cloned()
            .collect();
        for key in stale {
            self.remove_pump(&key);
        }

        let mut endpoints = BTreeMap::new();
        for peer in tls_peers {
            let result = self.ensure_peer_pump(runtime, plan, peer, fallback_local_public_key);
            match result {
                Ok(endpoint) => {
                    endpoints.insert(peer.public_key.clone(), endpoint.to_string());
                }
                Err(error) => {
                    self.clear_pumps();
                    return Err(error);
                }
            }
        }
        Ok(endpoints)
    }

    fn ensure_peer_pump(
        &mut self,
        runtime: &Runtime,
        plan: &RelayPlan,
        peer: &BackbonePeer,
        fallback_local_public_key: Option<&str>,
    ) -> Result<SocketAddr, String> {
        let key = &peer.public_key;
        if let Some(existing) = self.pumps.get(key) {
            if !existing.handle.is_finished() {
                // Tickets are refreshed by the Controller; an unchanged ticket
                // and endpoint keep the established TLS stream (and kernel
                // loopback endpoint) stable across reconcile rounds.
                let current_remote = peer
                    .endpoint
                    .as_deref()
                    .and_then(|s| s.parse::<SocketAddr>().ok());
                let current_ticket = plan.path_tickets.get(key);
                let current_target = plan.udp_probe_targets.get(key);
                let unchanged = current_remote == Some(existing.signature.remote)
                    && current_ticket == Some(&existing.signature.ticket)
                    && peer.transport == existing.signature.transport
                    && current_target.map(|t| &t.relay_id)
                        == Some(&existing.signature.target_relay_id);
                if unchanged {
                    return Ok(existing.endpoint);
                }
            }
            self.remove_pump(key);
        }

        let remote_authority = peer
            .endpoint
            .as_deref()
            .ok_or_else(|| format!("TLS backbone peer {key} has no endpoint"))?;
        let ticket = plan
            .path_tickets
            .get(key)
            .ok_or_else(|| format!("TLS backbone peer {key} has no path ticket"))?;
        let target = plan.udp_probe_targets.get(key).ok_or_else(|| {
            format!("TLS backbone peer {key} has no target relay_id / UDP probe target")
        })?;
        let self_public_key = if plan.relay_public_key.is_empty() {
            fallback_local_public_key.ok_or_else(|| {
                "legacy RelayPlan lacks relay_public_key and kernel public key is unreadable"
                    .to_string()
            })?
        } else {
            plan.relay_public_key.as_str()
        };
        let expires_at_unix = ticket
            .split_once('.')
            .and_then(|(exp, _)| exp.parse::<i64>().ok())
            .ok_or_else(|| format!("malformed path ticket for TLS backbone peer {key}"))?;
        let auth = PathAuth {
            relay_id: target.relay_id.clone(),
            peer_public_key: self_public_key.to_string(),
            expires_at_unix,
            ticket: ticket.clone(),
        };

        let (remote, probe_remote) = runtime.block_on(async {
            let remote = resolve_authority(remote_authority).await?;
            let probe_remote = resolve_authority(&target.endpoint).await?;
            Ok::<_, String>((remote, probe_remote))
        })?;
        let server_name = self
            .server_name
            .clone()
            .unwrap_or_else(|| authority_host(remote_authority));
        let signature = PumpSignature {
            remote,
            probe_remote: Some(probe_remote),
            server_name: server_name.clone(),
            target_relay_id: target.relay_id.clone(),
            transport: peer.transport,
            ticket: ticket.clone(),
        };
        let local_udp = runtime
            .block_on(async { UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await })
            .map_err(|e| format!("bind local TLS pump UDP for {key}: {e}"))?;
        let endpoint = local_udp
            .local_addr()
            .map_err(|e| format!("local TLS pump addr for {key}: {e}"))?;
        let responses = Arc::new(AtomicU64::new(0));
        let probe = UdpRecoveryProbe {
            remote_udp: probe_remote,
            bind_addr: if probe_remote.ip().is_loopback() {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            },
            responses: Arc::clone(&responses),
        };
        let tls = TlsClientConfig {
            server_name,
            pinned_cert_pem: self.pinned_cert_pem.clone(),
        };
        let cancel = self.cancel.child_token();
        let task_cancel = cancel.clone();
        let pump_key = key.clone();
        let carrier = peer.transport;
        let ws_path = self.ws_path.clone();
        let handle = runtime.spawn(async move {
            let result = match carrier {
                TransportProtocol::Wss => {
                    run_udp_over_wss_client_probed(
                        local_udp,
                        remote,
                        tls,
                        &ws_path,
                        auth,
                        Some(probe),
                        task_cancel,
                    )
                    .await
                }
                _ => {
                    run_udp_over_tls_client_probed(
                        local_udp,
                        remote,
                        tls,
                        auth,
                        Some(probe),
                        task_cancel,
                    )
                    .await
                }
            };
            if let Err(error) = result {
                if !matches!(error, meshlet_transport::TransportError::Cancelled) {
                    tracing::warn!(peer = %pump_key, carrier = %carrier.as_str(), %error, "relay TCP dialer pump stopped");
                }
            }
        });
        self.response_counters.insert(key.clone(), responses);
        self.last_responses.insert(key.clone(), 0);
        self.pumps.insert(
            key.clone(),
            PumpHandle {
                endpoint,
                cancel,
                handle,
                signature,
            },
        );
        tracing::info!(peer = %key, carrier = %carrier.as_str(), %endpoint, %remote, "relay TCP dialer pump started");
        Ok(endpoint)
    }

    /// Rewrite TLS backbone peers to their live loopback pump endpoints before
    /// the single data-plane writer compares/applies the kernel plan.
    pub fn rewrite_endpoints(&self, local_plan: &mut DevicePlan) {
        for peer in &mut local_plan.tunnel.peers {
            if let Some(pump) = self.pumps.get(&peer.public_key) {
                peer.endpoint = Some(pump.endpoint.to_string());
            }
        }
    }

    /// Record one round of kernel handshake + authentic UDP-probe evidence and
    /// update the relay-wide `?transport=` override for the next plan pull.
    pub fn observe_and_decide(
        &mut self,
        plan: &RelayPlan,
        handshake_ages: &Result<BTreeMap<String, u64>, String>,
        now_unix: i64,
        now: Instant,
    ) {
        let planned: BTreeSet<&str> = plan
            .backbone_peers
            .iter()
            .map(|p| p.public_key.as_str())
            .collect();
        self.paths.retain(|k, _| planned.contains(k.as_str()));
        self.observed_since
            .retain(|k, _| planned.contains(k.as_str()));
        self.last_responses
            .retain(|k, _| planned.contains(k.as_str()));

        let mut fallback_ready = BTreeMap::new();
        for peer in &plan.backbone_peers {
            let key = &peer.public_key;
            let reset = self.paths.get(key).and_then(|s| s.current) != Some(peer.transport);
            if reset {
                self.paths.insert(
                    key.clone(),
                    TransportPathState {
                        current: Some(peer.transport),
                        ..Default::default()
                    },
                );
                self.observed_since.insert(key.clone(), now);
                self.last_responses.insert(
                    key.clone(),
                    self.response_counters
                        .get(key)
                        .map(|c| c.load(Ordering::Relaxed))
                        .unwrap_or(0),
                );
            }
            let peer_carriers = plan.peer_transports.get(key);
            let tcp_ready = self.enabled
                && plan.path_tickets.contains_key(key)
                && plan.udp_probe_targets.contains_key(key)
                && peer.endpoint.is_some()
                && peer_carriers.is_some_and(|c| c.iter().any(|t| t.is_tcp_carrier()));
            fallback_ready.insert(key.clone(), tcp_ready);
            let mut available = vec![TransportProtocol::WgUdp];
            if tcp_ready {
                if let Some(carriers) = peer_carriers {
                    for carrier in carriers.iter().copied().filter(|t| t.is_tcp_carrier()) {
                        if !available.contains(&carrier) {
                            available.push(carrier);
                        }
                    }
                }
            }

            let handshake = match handshake_ages {
                Err(_) => HandshakeEvidence::Unreadable,
                Ok(ages) => ages
                    .get(key)
                    .copied()
                    .map(|age_secs| HandshakeEvidence::Observed { age_secs })
                    .unwrap_or(HandshakeEvidence::Never),
            };
            let udp_probe_ok = match peer.transport {
                TransportProtocol::WgUdp => match handshake_ages {
                    Err(_) => None,
                    Ok(_) if matches!(handshake, HandshakeEvidence::Observed { age_secs } if age_secs <= DIRECT_HEALTH_WINDOW_SECS) => {
                        Some(true)
                    }
                    Ok(_) => {
                        let since = self.observed_since.get(key).copied().unwrap_or(now);
                        if now.saturating_duration_since(since) >= UDP_PROBE_GRACE {
                            // Readable kernel + no handshake response after the
                            // grace window is a confirmed negative active WG
                            // handshake probe (not missing evidence).
                            Some(false)
                        } else {
                            None
                        }
                    }
                },
                TransportProtocol::Tls443 | TransportProtocol::Wss => {
                    let current = self
                        .response_counters
                        .get(key)
                        .map(|c| c.load(Ordering::Relaxed))
                        .unwrap_or(0);
                    let previous = self.last_responses.get(key).copied().unwrap_or(current);
                    self.last_responses.insert(key.clone(), current);
                    if current > previous {
                        Some(true)
                    } else {
                        None
                    }
                }
                // QUIC is a UDP-path enhancement (not a UDP-blocked fallback);
                // never fabricate UDP probe evidence for it.
                TransportProtocol::Quic => None,
            };
            let observation = TransportObservation {
                handshake,
                udp_probe_ok,
                tcp_over_tcp_suspect: false,
            };
            let state = self.paths.get_mut(key).expect("path state initialized");
            if let TransportDecision::Switch { from, to, reason } =
                decide_transport_fallback(state, &observation, &available, now_unix)
            {
                tracing::info!(peer = %key, from = %from.as_str(), to = %to.as_str(), %reason, "relay path transport decision");
            }
        }

        if plan.backbone_peers.is_empty() {
            return;
        }
        let plan_transport = plan.backbone_peers[0].transport;
        let next = if plan_transport.is_tcp_carrier() {
            let all_udp = plan.backbone_peers.iter().all(|p| {
                self.paths.get(&p.public_key).and_then(|s| s.current)
                    == Some(TransportProtocol::WgUdp)
            });
            if all_udp {
                None
            } else {
                self.override_transport
            }
        } else {
            let target = self
                .paths
                .get(&plan.backbone_peers[0].public_key)
                .and_then(|s| s.current);
            let all_tcp = target.is_some_and(|t| t.is_tcp_carrier())
                && plan.backbone_peers.iter().all(|p| {
                    self.paths.get(&p.public_key).and_then(|s| s.current) == target
                        && fallback_ready.get(&p.public_key).copied().unwrap_or(false)
                });
            if all_tcp {
                target
            } else {
                self.override_transport
            }
        };
        if next != self.override_transport {
            tracing::info!(
                from = ?self.override_transport.map(TransportProtocol::as_str),
                to = ?next.map(TransportProtocol::as_str),
                "relay-wide transport override updated"
            );
            self.override_transport = next;
        }
    }

    fn reap_finished_pumps(&mut self) {
        let finished: Vec<String> = self
            .pumps
            .iter()
            .filter(|(_, pump)| pump.handle.is_finished())
            .map(|(key, _)| key.clone())
            .collect();
        for key in finished {
            self.remove_pump(&key);
        }
    }

    fn remove_pump(&mut self, key: &str) {
        if let Some(pump) = self.pumps.remove(key) {
            pump.cancel.cancel();
        }
        self.response_counters.remove(key);
        self.last_responses.remove(key);
    }

    fn clear_pumps(&mut self) {
        for pump in self.pumps.values() {
            pump.cancel.cancel();
        }
        self.pumps.clear();
        self.response_counters.clear();
        self.last_responses.clear();
    }
}

impl Drop for RelayTransport {
    fn drop(&mut self) {
        self.shutdown();
        self.clear_pumps();
    }
}

async fn resolve_authority(authority: &str) -> Result<SocketAddr, String> {
    if let Ok(addr) = authority.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let mut resolved = tokio::net::lookup_host(authority)
        .await
        .map_err(|e| format!("resolve {authority}: {e}"))?;
    resolved
        .next()
        .ok_or_else(|| format!("resolve {authority}: no addresses"))
}

fn authority_host(authority: &str) -> String {
    authority
        .rsplit_once(':')
        .map(|(host, _)| host.trim_matches(['[', ']']).to_string())
        .unwrap_or_else(|| authority.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshlet_domain::networking::relay::{RelayDevicePeer, RelayUdpProbeTarget};
    use meshlet_transport::{mint_ticket, run_tls_udp_ingress};
    use std::time::{SystemTime, UNIX_EPOCH};

    const CERT_PEM: &str =
        include_str!("../../../crates/meshlet-transport/tests/fixtures/localhost-cert.pem");
    const KEY_PEM: &str =
        include_str!("../../../crates/meshlet-transport/tests/fixtures/localhost-key.pem");
    const HMAC_KEY: [u8; 32] = [42u8; 32];

    fn enabled_transport() -> RelayTransport {
        let mut transport = RelayTransport::new(&RelayTransportConfig::default()).unwrap();
        transport.enabled = true;
        transport
    }

    fn plan(transport: TransportProtocol, peer_count: usize) -> RelayPlan {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let backbone_peers = (0..peer_count)
            .map(|i| BackbonePeer {
                public_key: format!("peer-{i}"),
                overlay_address: Ipv4Addr::new(10, 240, 0, 12 + i as u8),
                endpoint: Some(format!(
                    "203.0.113.{}:{}",
                    12 + i,
                    if transport.is_tcp_carrier() {
                        443
                    } else {
                        51820
                    }
                )),
                transport,
                allowed_ips: vec![format!("10.240.0.{}/32", 12 + i).parse().unwrap()],
            })
            .collect();
        let mut path_tickets = BTreeMap::new();
        let mut udp_probe_targets = BTreeMap::new();
        let mut peer_transports = BTreeMap::new();
        for i in 0..peer_count {
            let peer_key = format!("peer-{i}");
            path_tickets.insert(
                peer_key.clone(),
                mint_ticket(&HMAC_KEY, &format!("r-{i}"), "self-relay", now + 600).unwrap(),
            );
            udp_probe_targets.insert(
                peer_key.clone(),
                RelayUdpProbeTarget {
                    relay_id: format!("r-{i}"),
                    endpoint: format!("203.0.113.{}:51820", 12 + i),
                },
            );
            peer_transports.insert(
                peer_key,
                vec![TransportProtocol::Wss, TransportProtocol::Tls443],
            );
        }
        RelayPlan {
            network_id: "net-1".into(),
            relay_id: "r1".into(),
            relay_public_key: "self-relay".into(),
            revision: 1,
            listen_port: 51820,
            overlay_cidr: "10.240.0.0/24".parse().unwrap(),
            relay_overlay_address: "10.240.0.11".parse().unwrap(),
            mtu: Some(1420),
            full_tunnel: false,
            backbone_peers,
            device_peers: Vec::<RelayDevicePeer>::new(),
            transport_ingress: None,
            path_tickets,
            udp_probe_targets,
            peer_transports,
            desired_config_hash: "hash".into(),
        }
    }

    #[test]
    fn native_udp_failures_switch_relay_wide_only_when_every_peer_fails() {
        let mut transport = enabled_transport();
        let mixed = plan(TransportProtocol::WgUdp, 2);
        let t0 = Instant::now();
        let empty = Ok(BTreeMap::new());
        transport.observe_and_decide(&mixed, &empty, 1_000, t0);
        assert_eq!(transport.current_override(), None);

        // Peer 0 keeps fresh WG handshakes; peer 1 has never handshaked.
        let mut ages = BTreeMap::new();
        ages.insert("peer-0".to_string(), 0u64);
        let ages = Ok(ages);
        for round in 1..=3 {
            transport.observe_and_decide(
                &mixed,
                &ages,
                1_000 + (round * 15) as i64,
                t0 + Duration::from_secs(30 + round * 15),
            );
        }
        assert_eq!(
            transport.current_override(),
            None,
            "one healthy peer blocks relay-wide TLS fallback"
        );

        let single = plan(TransportProtocol::WgUdp, 1);
        let mut transport = enabled_transport();
        transport.observe_and_decide(&single, &empty, 2_000, t0);
        for round in 1..=3 {
            transport.observe_and_decide(
                &single,
                &empty,
                2_000 + (round * 15) as i64,
                t0 + Duration::from_secs(30 + round * 15),
            );
        }
        assert_eq!(
            transport.current_override(),
            Some(TransportProtocol::Wss),
            "three confirmed rounds select WSS when both TCP carriers are advertised"
        );

        // A TLS-only peer must NOT be switched to WSS even though a ticket exists.
        let mut tls_only = plan(TransportProtocol::WgUdp, 1);
        tls_only
            .peer_transports
            .insert("peer-0".into(), vec![TransportProtocol::Tls443]);
        let mut transport = enabled_transport();
        transport.observe_and_decide(&tls_only, &empty, 4_000, t0);
        for round in 1..=3 {
            transport.observe_and_decide(
                &tls_only,
                &empty,
                4_000 + (round * 15) as i64,
                t0 + Duration::from_secs(30 + round * 15),
            );
        }
        assert_eq!(
            transport.current_override(),
            Some(TransportProtocol::Tls443),
            "TLS-only peer capability selects tls_443"
        );
    }

    #[test]
    fn five_authentic_udp_recoveries_return_to_native_wg_udp() {
        let mut transport = enabled_transport();
        transport.override_transport = Some(TransportProtocol::Tls443);
        let tls_plan = plan(TransportProtocol::Tls443, 1);
        let mut ages = BTreeMap::new();
        ages.insert("peer-0".to_string(), 0u64);
        let ages = Ok(ages);
        let t0 = Instant::now();
        let counter = {
            // Initialize path state and baseline before injecting responses.
            transport.observe_and_decide(&tls_plan, &ages, 3_000, t0);
            let counter = Arc::new(AtomicU64::new(0));
            transport
                .response_counters
                .insert("peer-0".into(), Arc::clone(&counter));
            counter
        };
        for round in 1..=5 {
            counter.fetch_add(1, Ordering::Relaxed);
            transport.observe_and_decide(
                &tls_plan,
                &ages,
                3_000 + (round * 15) as i64,
                t0 + Duration::from_secs(round * 15),
            );
            if round < 5 {
                assert_eq!(
                    transport.current_override(),
                    Some(TransportProtocol::Tls443)
                );
            }
        }
        assert_eq!(
            transport.current_override(),
            None,
            "five consecutive authentic UDP responses + fresh WG handshake restore WG-UDP"
        );
    }

    #[test]
    fn tls_pump_forwards_datagrams_and_mirrors_wg_probe() {
        pump_forwards_datagrams_and_mirrors_wg_probe(TransportProtocol::Tls443);
    }

    #[test]
    fn wss_pump_uses_shared_ingress_and_mirrors_wg_probe() {
        pump_forwards_datagrams_and_mirrors_wg_probe(TransportProtocol::Wss);
    }

    fn pump_forwards_datagrams_and_mirrors_wg_probe(carrier: TransportProtocol) {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let wg_remote =
            runtime.block_on(async { UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap() });
        let probe_remote =
            runtime.block_on(async { UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap() });
        let wg_target = wg_remote.local_addr().unwrap();
        let listener =
            runtime.block_on(async { TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap() });
        let ingress_addr = listener.local_addr().unwrap();
        let ingress_cancel = CancellationToken::new();
        let child = ingress_cancel.child_token();
        let authorizer: PeerAuthorizer =
            Arc::new(|relay_id, peer_key| relay_id == "r-0" && peer_key == "self-relay");
        runtime.spawn(async move {
            let _ = run_tls_udp_ingress(
                listener,
                TlsServerConfig {
                    cert_chain_pem: CERT_PEM.to_string(),
                    private_key_pem: KEY_PEM.to_string(),
                },
                TlsIngressAuth {
                    hmac_key: Arc::new(HMAC_KEY),
                    relay_id: "r-0".into(),
                    authorizer,
                },
                "/meshlet-transport".to_string(),
                wg_target,
                child,
            )
            .await;
        });

        let mut tls_plan = plan(carrier, 1);
        tls_plan.backbone_peers[0].endpoint = Some(ingress_addr.to_string());
        tls_plan
            .udp_probe_targets
            .get_mut("peer-0")
            .unwrap()
            .endpoint = probe_remote.local_addr().unwrap().to_string();
        let mut transport = enabled_transport();
        transport.server_name = Some("localhost".into());
        transport.pinned_cert_pem = Some(CERT_PEM.to_string());
        let endpoints = transport.prepare_pumps(&runtime, &tls_plan, None).unwrap();
        let pump_addr: SocketAddr = endpoints["peer-0"].parse().unwrap();
        assert!(pump_addr.ip().is_loopback());

        let kernel =
            runtime.block_on(async { UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap() });
        let mut initiation = [0u8; 148];
        initiation[0] = 1;
        runtime
            .block_on(kernel.send_to(&initiation, pump_addr))
            .unwrap();

        let mut buf = [0u8; 2048];
        let (tls_n, _) = runtime
            .block_on(async {
                tokio::time::timeout(Duration::from_secs(3), wg_remote.recv_from(&mut buf)).await
            })
            .expect("TLS-carried initiation arrives")
            .unwrap();
        assert_eq!(&buf[..tls_n], &initiation);
        let (probe_n, probe_src) = runtime
            .block_on(async {
                tokio::time::timeout(Duration::from_secs(3), probe_remote.recv_from(&mut buf)).await
            })
            .expect("mirrored UDP initiation arrives")
            .unwrap();
        assert_eq!(&buf[..probe_n], &initiation);

        let mut response = [0u8; 92];
        response[0] = 2;
        runtime
            .block_on(probe_remote.send_to(&response, probe_src))
            .unwrap();
        let (reply_n, reply_src) = runtime
            .block_on(async {
                tokio::time::timeout(Duration::from_secs(3), kernel.recv_from(&mut buf)).await
            })
            .expect("authentic UDP response injected back to kernel")
            .unwrap();
        assert_eq!(reply_src, pump_addr);
        assert_eq!(&buf[..reply_n], &response);
        assert_eq!(
            transport.response_counters["peer-0"].load(Ordering::Relaxed),
            1
        );

        transport.shutdown();
        ingress_cancel.cancel();
    }
}
