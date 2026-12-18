//! ADR-018 §6.2 device-side WG-UDP → WSS/TLS-443 → WG-UDP carrier runtime.
//!
//! Native `wg_udp` steady state spawns **zero** background tasks. When the
//! active relay's [`decide_transport_fallback`] state machine confirms UDP
//! failure across consecutive rounds (after a 30s active-handshake grace
//! window), the device starts loopback UDP↔TCP pumps on the existing
//! `ControlPlane` runtime for every relay advertising the selected TCP carrier
//! (keeping backups warm), rewrites their kernel peer endpoints to
//! `127.0.0.1:<pump>`, and forces one replay. While riding TCP, outbound WG
//! Handshake Initiations (`type = 1`) are mirrored to each relay's native
//! `wg_udp` socket; authentic Handshake Responses (`type = 2`) prove end-to-end
//! UDP recovery and feed `decide_transport_fallback` until 5 consecutive
//! healthy rounds switch the device back to native `wg_udp` and tear the pumps
//! down. SCM STOP cancels every pump through the shared `CancellationToken`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use meshlet_config::DeviceTransportConfig;
use meshlet_domain::networking::relay::{
    decide_transport_fallback, TransportDecision, TransportObservation, TransportPathState,
    TransportProtocol,
};
use meshlet_domain::{HandshakeEvidence, DIRECT_HEALTH_WINDOW_SECS};
use meshlet_network::DevicePlan;
use meshlet_transport::{
    run_udp_over_tls_client_probed, run_udp_over_wss_client_probed, PathAuth, TlsClientConfig,
    UdpRecoveryProbe,
};
use tokio::net::UdpSocket;
use tokio::runtime::Handle;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const UDP_PROBE_GRACE: Duration = Duration::from_secs(30);

/// Borrowed runtime + shutdown token used to spawn loopback carrier pumps.
#[derive(Clone, Copy)]
pub(super) struct TransportRuntime<'a> {
    pub handle: &'a Handle,
    pub cancel: &'a CancellationToken,
}

struct DevicePump {
    endpoint: SocketAddr,
    carrier: TransportProtocol,
    ticket: String,
    cancel: CancellationToken,
    handle: JoinHandle<()>,
    responses: Arc<AtomicU64>,
}

pub(super) struct DeviceTransport {
    enabled: bool,
    server_name: Option<String>,
    pinned_cert_pem: Option<String>,
    ws_path: String,
    override_transport: Option<TransportProtocol>,
    paths: BTreeMap<String, TransportPathState>,
    observed_since: BTreeMap<String, Instant>,
    last_responses: BTreeMap<String, u64>,
    pumps: BTreeMap<String, DevicePump>,
}

impl DeviceTransport {
    /// Disabled fallback used when a test injects an unreadable pinned cert
    /// directly through `with_backend` (production `Agent::new` fails closed).
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            server_name: None,
            pinned_cert_pem: None,
            ws_path: meshlet_transport::DEFAULT_WS_PATH.to_string(),
            override_transport: None,
            paths: BTreeMap::new(),
            observed_since: BTreeMap::new(),
            last_responses: BTreeMap::new(),
            pumps: BTreeMap::new(),
        }
    }

    pub fn new(config: &DeviceTransportConfig) -> Result<Self, String> {
        let pinned_cert_pem =
            match (config.enabled, &config.pinned_cert_file) {
                (true, Some(path)) => Some(std::fs::read_to_string(path).map_err(|e| {
                    format!("read dataplane.transport.pinned_cert_file {path}: {e}")
                })?),
                _ => None,
            };
        Ok(Self {
            enabled: config.enabled,
            server_name: config.server_name.clone(),
            pinned_cert_pem,
            ws_path: config.ws_path.clone(),
            override_transport: None,
            paths: BTreeMap::new(),
            observed_since: BTreeMap::new(),
            last_responses: BTreeMap::new(),
            pumps: BTreeMap::new(),
        })
    }

    #[cfg(test)]
    pub fn current_override(&self) -> Option<TransportProtocol> {
        self.override_transport
    }

    /// Observe the active relay's path evidence, update the device-wide TCP
    /// override, and (when TCP is active) ensure live loopback pumps exist.
    /// Returns `true` only when the device-wide carrier selection changed.
    pub fn prepare_and_observe<E>(
        &mut self,
        rt: TransportRuntime<'_>,
        plan: &DevicePlan,
        active_public_key: &str,
        handshake_ages: &Result<BTreeMap<String, u64>, E>,
        now_unix: i64,
        now: Instant,
    ) -> Result<bool, String> {
        if !self.enabled || plan.relay_tcp_paths.is_empty() {
            self.clear_pumps();
            self.paths.clear();
            return Ok(self.override_transport.take().is_some());
        }

        let Some(tcp_path) = plan.relay_tcp_paths.get(active_public_key) else {
            // Active relay has no TCP fallback capability (e.g. legacy hub);
            // keep native UDP and tear down any stale TCP pumps.
            self.clear_pumps();
            self.paths.clear();
            return Ok(self.override_transport.take().is_some());
        };

        let current_carrier = match self.override_transport {
            Some(t) if tcp_path.transports.contains(&t) => t,
            _ => TransportProtocol::WgUdp,
        };
        let reset =
            self.paths.get(active_public_key).and_then(|s| s.current) != Some(current_carrier);
        if reset {
            self.paths.insert(
                active_public_key.to_string(),
                TransportPathState {
                    current: Some(current_carrier),
                    ..Default::default()
                },
            );
            self.observed_since
                .insert(active_public_key.to_string(), now);
            self.last_responses.insert(
                active_public_key.to_string(),
                self.pumps
                    .get(active_public_key)
                    .map(|p| p.responses.load(Ordering::Relaxed))
                    .unwrap_or(0),
            );
        }

        let handshake = match handshake_ages {
            Err(_) => HandshakeEvidence::Unreadable,
            Ok(ages) => ages
                .get(active_public_key)
                .copied()
                .map(|age_secs| HandshakeEvidence::Observed { age_secs })
                .unwrap_or(HandshakeEvidence::Never),
        };
        let udp_probe_ok = if current_carrier == TransportProtocol::WgUdp {
            match handshake_ages {
                Err(_) => None,
                Ok(_) if matches!(handshake, HandshakeEvidence::Observed { age_secs } if age_secs <= DIRECT_HEALTH_WINDOW_SECS) => {
                    Some(true)
                }
                Ok(_) => {
                    let since = self
                        .observed_since
                        .get(active_public_key)
                        .copied()
                        .unwrap_or(now);
                    if now.saturating_duration_since(since) >= UDP_PROBE_GRACE {
                        Some(false)
                    } else {
                        None
                    }
                }
            }
        } else {
            let current = self
                .pumps
                .get(active_public_key)
                .map(|p| p.responses.load(Ordering::Relaxed))
                .unwrap_or(0);
            let previous = self
                .last_responses
                .get(active_public_key)
                .copied()
                .unwrap_or(current);
            self.last_responses
                .insert(active_public_key.to_string(), current);
            if current > previous {
                Some(true)
            } else {
                None
            }
        };
        let mut available = vec![TransportProtocol::WgUdp];
        for carrier in tcp_path
            .transports
            .iter()
            .copied()
            .filter(|t| t.is_tcp_carrier())
        {
            if !available.contains(&carrier) {
                available.push(carrier);
            }
        }
        let observation = TransportObservation {
            handshake,
            udp_probe_ok,
            tcp_over_tcp_suspect: false,
        };
        let state = self
            .paths
            .get_mut(active_public_key)
            .expect("active path state initialized");
        let decision = decide_transport_fallback(state, &observation, &available, now_unix);
        let mut switched = false;
        if let TransportDecision::Switch { from, to, reason } = decision {
            tracing::info!(
                relay = %active_public_key,
                from = %from.as_str(),
                to = %to.as_str(),
                %reason,
                "device transport fallback decision"
            );
            let next = if to.is_tcp_carrier() { Some(to) } else { None };
            if next != self.override_transport {
                self.override_transport = next;
                switched = true;
            }
        }

        if let Some(carrier) = self.override_transport {
            self.ensure_pumps(rt, plan, carrier)?;
        } else if switched {
            self.clear_pumps();
        }
        Ok(switched)
    }

    /// Rewrite TCP-capable relay peers to their live loopback pump endpoints.
    /// Returns `true` when any peer endpoint actually changed (covers initial
    /// activation, pump restarts on a new loopback port, and relay set edits),
    /// so the caller forces a kernel replay exactly when needed.
    pub fn rewrite_endpoints(&self, local_plan: &mut DevicePlan) -> bool {
        if self.override_transport.is_none() {
            return false;
        }
        let mut changed = false;
        for peer in &mut local_plan.tunnel.peers {
            if let Some(pump) = self.pumps.get(&peer.public_key) {
                let endpoint = pump.endpoint.to_string();
                if peer.endpoint.as_deref() != Some(endpoint.as_str()) {
                    peer.endpoint = Some(endpoint);
                    changed = true;
                }
            }
        }
        changed
    }

    fn ensure_pumps(
        &mut self,
        rt: TransportRuntime<'_>,
        plan: &DevicePlan,
        carrier: TransportProtocol,
    ) -> Result<(), String> {
        self.reap_finished_pumps();
        let desired: BTreeSet<&str> = plan
            .relay_tcp_paths
            .iter()
            .filter(|(_, p)| p.transports.contains(&carrier))
            .map(|(k, _)| k.as_str())
            .collect();
        let stale: Vec<String> = self
            .pumps
            .iter()
            .filter(|(k, p)| {
                !desired.contains(k.as_str())
                    || p.carrier != carrier
                    || plan
                        .relay_tcp_paths
                        .get(k.as_str())
                        .is_none_or(|tcp| tcp.ticket != p.ticket)
            })
            .map(|(k, _)| k.clone())
            .collect();
        for key in stale {
            self.remove_pump(&key);
        }

        for key in desired {
            if self.pumps.contains_key(key) {
                continue;
            }
            let tcp = &plan.relay_tcp_paths[key];
            let authority = match carrier {
                TransportProtocol::Wss => tcp.wss_endpoint.as_deref(),
                TransportProtocol::Tls443 => tcp.tls_endpoint.as_deref(),
                _ => None,
            }
            .ok_or_else(|| format!("relay {key} lacks endpoint for {carrier:?}"))?;
            let auth = PathAuth {
                relay_id: tcp.relay_id.clone(),
                peer_public_key: tcp.device_public_key.clone(),
                expires_at_unix: tcp.expires_at_unix,
                ticket: tcp.ticket.clone(),
            };
            let (remote, probe_remote) = block_on(rt.handle, async {
                let remote = resolve_authority(authority).await?;
                let probe_remote = resolve_authority(&tcp.udp_endpoint).await?;
                Ok::<_, String>((remote, probe_remote))
            })?;
            let server_name = self
                .server_name
                .clone()
                .unwrap_or_else(|| authority_host(authority));
            let local_udp = block_on(rt.handle, async {
                UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                    .await
                    .map_err(|e| format!("bind device TCP pump UDP for {key}: {e}"))
            })?;
            let endpoint = local_udp
                .local_addr()
                .map_err(|e| format!("device TCP pump local_addr for {key}: {e}"))?;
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
            let ws_path = self.ws_path.clone();
            let task_cancel = rt.cancel.child_token();
            let pump_cancel = task_cancel.clone();
            let pump_key = key.to_string();
            let handle = rt.handle.spawn(async move {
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
                        tracing::warn!(relay = %pump_key, carrier = %carrier.as_str(), %error, "device TCP pump stopped");
                    }
                }
            });
            self.last_responses.insert(key.to_string(), 0);
            self.pumps.insert(
                key.to_string(),
                DevicePump {
                    endpoint,
                    carrier,
                    ticket: tcp.ticket.clone(),
                    cancel: pump_cancel,
                    handle,
                    responses,
                },
            );
            tracing::info!(relay = %key, carrier = %carrier.as_str(), %endpoint, %remote, "device TCP pump started");
        }
        Ok(())
    }

    fn reap_finished_pumps(&mut self) {
        let finished: Vec<String> = self
            .pumps
            .iter()
            .filter(|(_, p)| p.handle.is_finished())
            .map(|(k, _)| k.clone())
            .collect();
        for key in finished {
            self.remove_pump(&key);
        }
    }

    fn remove_pump(&mut self, key: &str) {
        if let Some(pump) = self.pumps.remove(key) {
            pump.cancel.cancel();
        }
        self.last_responses.remove(key);
    }

    fn clear_pumps(&mut self) {
        for pump in self.pumps.values() {
            pump.cancel.cancel();
        }
        self.pumps.clear();
        self.last_responses.clear();
    }
}

impl Drop for DeviceTransport {
    fn drop(&mut self) {
        self.clear_pumps();
    }
}

/// Drive a short setup future on the CP runtime from the synchronous
/// reconcile thread (or from inside a tokio test via `block_in_place`).
fn block_on<F: std::future::Future>(runtime: &Handle, fut: F) -> F::Output {
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::task::block_in_place(|| runtime.block_on(fut))
    } else {
        runtime.block_on(fut)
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
    use meshlet_domain::networking::relay::RelayTcpPathDescriptor;
    use meshlet_domain::networking::relay_set::RelayDescriptor;
    use meshlet_domain::Ipv4Cidr;
    use meshlet_network::{PeerConfig, TunnelConfig};
    use meshlet_transport::{
        mint_ticket, run_tls_udp_ingress, PeerAuthorizer, TlsIngressAuth, TlsServerConfig,
    };

    const CERT_PEM: &str =
        include_str!("../../../../crates/meshlet-transport/tests/fixtures/localhost-cert.pem");
    const KEY_PEM: &str =
        include_str!("../../../../crates/meshlet-transport/tests/fixtures/localhost-key.pem");
    const HMAC_KEY: [u8; 32] = [0x5A; 32];
    const T0: i64 = 1_800_000_000;

    fn tcp_descriptor(
        ingress: SocketAddr,
        udp: SocketAddr,
        transports: Vec<TransportProtocol>,
    ) -> RelayTcpPathDescriptor {
        // Wall-clock expiry so the real ingress `verify` accepts the 1-hour TTL;
        // `T0` is only the synthetic clock for `decide_transport_fallback`.
        let expires_at_unix = chrono::Utc::now().timestamp() + 3600;
        RelayTcpPathDescriptor {
            relay_id: "r1".into(),
            device_public_key: "device-pub".into(),
            wss_endpoint: transports
                .contains(&TransportProtocol::Wss)
                .then(|| ingress.to_string()),
            tls_endpoint: transports
                .contains(&TransportProtocol::Tls443)
                .then(|| ingress.to_string()),
            transports,
            udp_endpoint: udp.to_string(),
            ticket: mint_ticket(&HMAC_KEY, "r1", "device-pub", expires_at_unix).unwrap(),
            expires_at_unix,
        }
    }

    fn device_plan(udp: SocketAddr) -> DevicePlan {
        DevicePlan {
            desired_revision: 1,
            hub_port: Some(51820),
            tunnel: TunnelConfig {
                name: "wg0".into(),
                address: "10.240.0.9".parse().unwrap(),
                address_prefix: 16,
                listen_port: None,
                peers: vec![PeerConfig {
                    public_key: "relay-a".into(),
                    allowed_ips: vec![Ipv4Cidr::new("10.240.0.0".parse().unwrap(), 16).unwrap()],
                    endpoint: Some(udp.to_string()),
                    persistent_keepalive_secs: Some(25),
                }],
                mtu: Some(1420),
                private_key: None,
            },
            routes: Vec::new(),
            nat_rules: Vec::new(),
            hub_address: Some("10.240.0.1".parse().unwrap()),
            publish: None,
            ssh_config: None,
            relays: vec![RelayDescriptor {
                public_key: "relay-a".into(),
                overlay_address: "10.240.0.1".parse().unwrap(),
                endpoints: vec![udp],
            }],
            relay_tcp_paths: BTreeMap::new(),
            desired_config_hash: "hash".into(),
        }
    }

    fn ages(pairs: &[(&str, u64)]) -> Result<BTreeMap<String, u64>, ()> {
        Ok(pairs.iter().map(|(k, v)| ((*k).to_string(), *v)).collect())
    }

    fn enabled_transport() -> DeviceTransport {
        let mut transport = DeviceTransport::new(&DeviceTransportConfig {
            enabled: true,
            server_name: Some("localhost".into()),
            pinned_cert_file: None,
            ws_path: "/meshlet-transport".into(),
        })
        .unwrap();
        transport.pinned_cert_pem = Some(CERT_PEM.into());
        transport
    }

    #[test]
    fn disabled_transport_never_spawns_pumps_or_rewrites() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let cancel = CancellationToken::new();
        let cfg = DeviceTransportConfig::default();
        assert!(!cfg.enabled);
        let mut transport = DeviceTransport::new(&cfg).unwrap();
        let udp: SocketAddr = "127.0.0.1:51820".parse().unwrap();
        let mut plan = device_plan(udp);
        plan.relay_tcp_paths.insert(
            "relay-a".into(),
            tcp_descriptor(
                "127.0.0.1:443".parse().unwrap(),
                udp,
                vec![TransportProtocol::Wss],
            ),
        );
        let switched = transport
            .prepare_and_observe(
                TransportRuntime {
                    handle: runtime.handle(),
                    cancel: &cancel,
                },
                &plan,
                "relay-a",
                &ages(&[]),
                T0 + 60,
                Instant::now(),
            )
            .unwrap();
        assert!(!switched);
        assert_eq!(transport.current_override(), None);
        let mut local = plan.clone();
        assert!(!transport.rewrite_endpoints(&mut local));
        assert_eq!(local, plan);
    }

    #[test]
    fn tls_only_relay_falls_back_to_tls_443_not_wss() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let cancel = CancellationToken::new();
        let mut transport = enabled_transport();
        let udp: SocketAddr = "127.0.0.1:51820".parse().unwrap();
        let mut plan = device_plan(udp);
        plan.relay_tcp_paths.insert(
            "relay-a".into(),
            tcp_descriptor(
                "127.0.0.1:443".parse().unwrap(),
                udp,
                vec![TransportProtocol::Tls443],
            ),
        );
        let start = Instant::now();
        // Fresh UDP handshake: hold.
        let rt = TransportRuntime {
            handle: runtime.handle(),
            cancel: &cancel,
        };
        assert!(!transport
            .prepare_and_observe(rt, &plan, "relay-a", &ages(&[("relay-a", 3)]), T0, start,)
            .unwrap());
        // Past the 30s grace window with zero handshakes: 3 confirmed failures.
        let rt = TransportRuntime {
            handle: runtime.handle(),
            cancel: &cancel,
        };
        for round in 1u64..=3 {
            let switched = transport
                .prepare_and_observe(
                    rt,
                    &plan,
                    "relay-a",
                    &ages(&[]),
                    T0 + 31 + round as i64,
                    start + Duration::from_secs(31 + round),
                )
                .unwrap();
            assert_eq!(switched, round == 3, "round {round}");
        }
        assert_eq!(
            transport.current_override(),
            Some(TransportProtocol::Tls443)
        );
        // Active relay loses TCP capability → override cleared immediately.
        plan.relay_tcp_paths.clear();
        assert!(transport
            .prepare_and_observe(
                rt,
                &plan,
                "relay-a",
                &ages(&[]),
                T0 + 40,
                start + Duration::from_secs(40),
            )
            .unwrap());
        assert_eq!(transport.current_override(), None);
    }

    #[test]
    fn wss_fallback_forwards_datagrams_mirrors_udp_probe_and_recovers() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let wg_remote = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let wg_target = wg_remote.local_addr().unwrap();
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let ingress_addr = listener.local_addr().unwrap();
            let cancel = CancellationToken::new();

            let authorizer: PeerAuthorizer = Arc::new(|relay_id: &str, peer_key: &str| {
                relay_id == "r1" && peer_key == "device-pub"
            });
            let ingress_cancel = cancel.child_token();
            let ingress = tokio::spawn(async move {
                let _ = run_tls_udp_ingress(
                    listener,
                    TlsServerConfig {
                        cert_chain_pem: CERT_PEM.into(),
                        private_key_pem: KEY_PEM.into(),
                    },
                    TlsIngressAuth {
                        hmac_key: Arc::new(HMAC_KEY),
                        relay_id: "r1".into(),
                        authorizer,
                    },
                    "/meshlet-transport".into(),
                    wg_target,
                    ingress_cancel,
                )
                .await;
            });

            // Mock relay native WireGuard UDP socket: answers mirrored type=1
            // handshakes with a 92-byte type=2 reply, echoes other datagrams.
            let echo_cancel = cancel.child_token();
            let echo = tokio::spawn(async move {
                let mut buf = [0u8; 65536];
                loop {
                    tokio::select! {
                        _ = echo_cancel.cancelled() => break,
                        Ok((n, src)) = wg_remote.recv_from(&mut buf) => {
                            if n == 148 && buf[0] == 1 {
                                let mut reply = [0u8; 92];
                                reply[0] = 2;
                                reply[4..].fill(0x2A);
                                let _ = wg_remote.send_to(&reply, src).await;
                            } else {
                                let mut reply = b"WG-REPLY:".to_vec();
                                reply.extend_from_slice(&buf[..n]);
                                let _ = wg_remote.send_to(&reply, src).await;
                            }
                        }
                    }
                }
            });

            let mut plan = device_plan(wg_target);
            plan.relay_tcp_paths.insert(
                "relay-a".into(),
                tcp_descriptor(
                    ingress_addr,
                    wg_target,
                    vec![TransportProtocol::Wss, TransportProtocol::Tls443],
                ),
            );
            let mut transport = enabled_transport();
            let start = Instant::now();

            let rt = TransportRuntime {
                handle: runtime.handle(),
                cancel: &cancel,
            };
            // Initial healthy observation starts the 30s grace window.
            assert!(!transport
                .prepare_and_observe(rt, &plan, "relay-a", &ages(&[("relay-a", 3)]), T0, start,)
                .unwrap());
            // 3 confirmed UDP failure rounds past the grace window → WSS override.
            for round in 1u64..=3 {
                let switched = transport
                    .prepare_and_observe(
                        rt,
                        &plan,
                        "relay-a",
                        &ages(&[]),
                        T0 + 30 + round as i64,
                        start + Duration::from_secs(30 + round),
                    )
                    .unwrap();
                assert_eq!(switched, round == 3);
            }
            assert_eq!(transport.current_override(), Some(TransportProtocol::Wss));

            let mut local = plan.clone();
            assert!(transport.rewrite_endpoints(&mut local));
            let pump_addr: SocketAddr = local.tunnel.peers[0]
                .endpoint
                .as_deref()
                .unwrap()
                .parse()
                .unwrap();
            assert_ne!(
                pump_addr, wg_target,
                "kernel endpoint rewritten to local pump"
            );
            assert!(pump_addr.ip().is_loopback());
            assert!(
                !transport.rewrite_endpoints(&mut local),
                "idempotent rewrite reports no change"
            );

            // 1400-byte datagram through the device WSS pump.
            let kernel = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let payload = vec![0x5Au8; 1400];
            kernel.send_to(&payload, pump_addr).await.unwrap();
            let mut buf = [0u8; 65536];
            let (n, _) = tokio::time::timeout(Duration::from_secs(5), kernel.recv_from(&mut buf))
                .await
                .expect("WSS roundtrip")
                .unwrap();
            assert_eq!(
                &buf[..n],
                [b"WG-REPLY:".as_slice(), payload.as_slice()].concat()
            );

            // Send one WG initiation through the pump; the mirrored native UDP
            // probe receives type=2 (incrementing `responses`).
            let mut initiation = [0u8; 148];
            initiation[0] = 1;
            kernel.send_to(&initiation, pump_addr).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(5), kernel.recv_from(&mut buf))
                .await
                .expect("probe reply injected")
                .unwrap();
            assert_eq!(n, 92);
            assert_eq!(buf[0], 2);

            // Baseline round: a mirrored UDP response alone without a fresh
            // kernel handshake does NOT count as a confirmed recovery.
            assert!(!transport
                .prepare_and_observe(
                    rt,
                    &plan,
                    "relay-a",
                    &ages(&[]),
                    T0 + 34,
                    start + Duration::from_secs(34),
                )
                .unwrap());
            // 5 consecutive fresh-handshake + mirrored-UDP-response rounds after
            // the 60s switch cooldown → switch back to native UDP.
            for round in 1u64..=5 {
                kernel.send_to(&initiation, pump_addr).await.unwrap();
                let (n, _) =
                    tokio::time::timeout(Duration::from_secs(5), kernel.recv_from(&mut buf))
                        .await
                        .expect("probe reply injected")
                        .unwrap();
                assert_eq!(n, 92);
                // Allow the pump task to increment `responses` before observing.
                tokio::time::sleep(Duration::from_millis(30)).await;
                let switched = transport
                    .prepare_and_observe(
                        rt,
                        &plan,
                        "relay-a",
                        &ages(&[("relay-a", 1)]),
                        T0 + 100 + round as i64,
                        start + Duration::from_secs(100 + round),
                    )
                    .unwrap();
                assert_eq!(switched, round == 5, "recovery round {round}");
            }
            assert_eq!(transport.current_override(), None);
            assert!(
                transport.pumps.is_empty(),
                "UDP recovery tears down TCP pumps"
            );

            cancel.cancel();
            let _ = ingress.await;
            let _ = echo.await;
        });
    }

    #[test]
    fn authority_host_handles_dns_ipv4_and_bracketed_ipv6() {
        assert_eq!(authority_host("relay.example.com:443"), "relay.example.com");
        assert_eq!(authority_host("203.0.113.7:443"), "203.0.113.7");
        assert_eq!(authority_host("[2001:db8::1]:443"), "2001:db8::1");
    }
}
