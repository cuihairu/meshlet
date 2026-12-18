//! Standalone relay-agent runtime (ADR-018: Controller-Relay process split).
//!
//! The Controller computes the [`RelayPlan`] and never touches the relay
//! host's kernel. This daemon:
//!
//! 1. pulls `GET /api/v1/agent/relay/desired` with its scoped `mlr_` Bearer
//!    credential (cleartext non-loopback HTTP refused at config load);
//! 2. converts the structured plan into a [`DevicePlan`] and reconciles the
//!    local WireGuard interface through the single data-plane writer
//!    ([`DataPlaneWriter`]) — apply → kernel read-back (`device_plan_matches_sync`,
//!    including per-rule `iptables -C` for full-tunnel MASQUERADE) → last-good
//!    rollback on failure;
//! 3. posts `POST /api/v1/agent/relay/applied` with the applied plan hash and
//!    per-peer kernel handshake ages.
//!
//! **No blind dialing of devices**: backbone relay peers carry their advertised
//! endpoint + 25s keepalive; device peers carry `endpoint: None` and no
//! keepalive — devices dial their home/backup relays (with 25s keepalive) and
//! WireGuard roaming learns their NAT mapping from verified handshakes.
//!
//! **Exit-node routing**: full-tunnel `0.0.0.0/0` is never installed as a route
//! back into the relay's own tunnel (that would loop internet traffic); the
//! relay source-NATs overlay traffic out its physical egress via
//! `hub_egress_nat_rules`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use meshlet_config::RelayAgentConfig;
use meshlet_domain::networking::relay::{RelayApplyReceipt, RelayPlan};
use meshlet_network::nat::{hub_egress_nat_rules, hub_egress_owner};
use meshlet_network::{DevicePlan, PeerConfig, RouteConfig, SystemBackend, TunnelConfig};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::agent::writer::DataPlaneWriter;
use crate::relay_transport::RelayTransport;

/// Backoff cap for consecutive fetch/reconcile failures (seconds).
pub const RELAY_BACKOFF_MAX_SECS: u64 = 30;
/// Shutdown-flag / cancellation polling granularity (milliseconds).
const SHUTDOWN_POLL_MS: u64 = 100;

/// Convert a Controller-delivered [`RelayPlan`] into the kernel-facing
/// [`DevicePlan`] for this relay's WireGuard interface (pure function).
pub fn relay_plan_to_device_plan(
    plan: &RelayPlan,
    interface: &str,
    private_key: Option<String>,
) -> DevicePlan {
    let mut peers = Vec::with_capacity(plan.backbone_peers.len() + plan.device_peers.len());
    let mut routes = Vec::new();
    let mut seen_routes = BTreeSet::new();

    let mut consider_route = |cidr: meshlet_domain::Ipv4Cidr| {
        // Connected overlay prefixes (relay /32s, device /32s) are already
        // reachable via the interface's own overlay subnet address; default
        // route `0.0.0.0/0` belongs to the physical egress, never back into
        // the relay's tunnel. Everything else is a published LAN/alias prefix
        // reachable through the tunnel.
        let inside_overlay = cidr.prefix_len() >= plan.overlay_cidr.prefix_len()
            && plan.overlay_cidr.contains(cidr.network());
        if cidr.prefix_len() == 0 || inside_overlay {
            return;
        }
        if seen_routes.insert(cidr) {
            routes.push(RouteConfig {
                destination: cidr,
                interface: interface.to_string(),
                gateway: None,
            });
        }
    };

    for bp in &plan.backbone_peers {
        for cidr in &bp.allowed_ips {
            consider_route(*cidr);
        }
        peers.push(PeerConfig {
            public_key: bp.public_key.clone(),
            allowed_ips: bp.allowed_ips.clone(),
            endpoint: bp.endpoint.clone(),
            persistent_keepalive_secs: Some(25),
        });
    }
    for dp in &plan.device_peers {
        for cidr in &dp.allowed_ips {
            consider_route(*cidr);
        }
        peers.push(PeerConfig {
            public_key: dp.public_key.clone(),
            allowed_ips: dp.allowed_ips.clone(),
            // Devices dial the relay; the relay never guesses a NATed client
            // endpoint (roaming learns it from authenticated WG handshakes).
            endpoint: None,
            persistent_keepalive_secs: None,
        });
    }
    routes.sort_by(|a, b| {
        a.destination
            .cmp(&b.destination)
            .then(a.gateway.cmp(&b.gateway))
    });

    DevicePlan {
        desired_revision: plan.revision,
        hub_port: Some(plan.listen_port),
        tunnel: TunnelConfig {
            name: interface.to_string(),
            address: plan.relay_overlay_address,
            address_prefix: plan.overlay_cidr.prefix_len(),
            listen_port: Some(plan.listen_port),
            peers,
            mtu: plan.mtu,
            private_key,
        },
        routes,
        nat_rules: hub_egress_nat_rules(&plan.network_id, plan.overlay_cidr, plan.full_tunnel),
        hub_address: Some(plan.relay_overlay_address),
        publish: None,
        ssh_config: None,
        relays: Vec::new(),
        relay_tcp_paths: Default::default(),
        desired_config_hash: plan.desired_config_hash.clone(),
    }
}

/// Persisted last-good relay plan (`{state_dir}/relay-applied.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayLedger {
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub plan_hash: String,
    #[serde(default)]
    pub applied_at: String,
    /// Last successfully applied kernel plan (private key stripped, ADR-010).
    #[serde(default)]
    pub last_good_plan: Option<DevicePlan>,
}

impl RelayLedger {
    pub fn path(state_dir: &Path) -> PathBuf {
        state_dir.join("relay-applied.json")
    }

    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
        let tmp = path.with_extension("json.tmp");
        let body = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(&tmp, body).map_err(|e| format!("write {}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, path).map_err(|e| format!("rename into {}: {e}", path.display()))
    }
}

/// Standalone relay-agent daemon: owns one [`DataPlaneWriter`] and a small
/// cancellable tokio runtime for control-plane HTTP.
pub struct RelayAgent {
    config: RelayAgentConfig,
    private_key: Option<String>,
    writer: DataPlaneWriter,
    ledger_path: PathBuf,
    runtime: tokio::runtime::Runtime,
    cancel: CancellationToken,
    http: ureq::Agent,
    transport: RelayTransport,
}

impl RelayAgent {
    pub fn new(
        config: RelayAgentConfig,
        private_key: Option<String>,
        backend: SystemBackend,
    ) -> Result<Self, String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("meshlet-relay-cp")
            .enable_all()
            .build()
            .map_err(|e| format!("start relay control-plane runtime: {e}"))?;
        let http = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(5))
            .timeout_read(Duration::from_secs(15))
            .timeout_write(Duration::from_secs(15))
            .build();
        let ledger_path = RelayLedger::path(Path::new(&config.state_dir));
        let transport = RelayTransport::new(&config.transport)?;
        Ok(Self {
            config,
            private_key,
            writer: DataPlaneWriter::new(backend),
            ledger_path,
            runtime,
            cancel: CancellationToken::new(),
            http,
            transport,
        })
    }

    pub fn cancellation_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    /// One reconcile round against an already-fetched plan. Always returns a
    /// receipt describing the outcome (apply errors are carried in
    /// `receipt.error` after last-good rollback so the Controller sees them).
    pub fn reconcile_once(&mut self, plan: &RelayPlan) -> RelayApplyReceipt {
        let mut local_plan =
            relay_plan_to_device_plan(plan, &self.config.interface, self.private_key.clone());
        let ledger = RelayLedger::load(&self.ledger_path);
        let outcome = (|| {
            if let Err(error) = self.transport.ensure_ingress(&self.runtime, plan) {
                // Ingress admission only affects *inbound* TLS fallback; never
                // break the native WG-UDP data plane because of it.
                tracing::warn!(%error, "relay TLS-443 ingress unavailable");
            }
            let kernel_public_key = if plan.relay_public_key.is_empty() {
                self.writer
                    .reader()
                    .inspect_sync()
                    .ok()
                    .and_then(|snapshot| snapshot.local_public_key)
            } else {
                None
            };
            self.transport
                .prepare_pumps(&self.runtime, plan, kernel_public_key.as_deref())?;
            self.transport.rewrite_endpoints(&mut local_plan);
            self.apply_if_needed(plan, &local_plan, &ledger)
        })();
        let handshake_ages = self
            .writer
            .reader()
            .handshake_ages_sync()
            .map_err(|e| e.to_string());
        if outcome.is_ok() {
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            self.transport
                .observe_and_decide(plan, &handshake_ages, now_unix, Instant::now());
        }
        let peer_handshakes = handshake_ages.unwrap_or_default();
        match outcome {
            Ok(applied) => {
                if applied {
                    tracing::info!(
                        revision = plan.revision,
                        hash = %plan.desired_config_hash,
                        peers = local_plan.tunnel.peers.len(),
                        routes = local_plan.routes.len(),
                        "relay plan applied and verified"
                    );
                }
                RelayApplyReceipt {
                    revision: plan.revision,
                    plan_hash: plan.desired_config_hash.clone(),
                    error: None,
                    transport: plan.backbone_peers.first().map(|p| p.transport),
                    peer_handshakes,
                }
            }
            Err(error) => {
                tracing::error!(%error, revision = plan.revision, "relay reconcile failed");
                RelayApplyReceipt {
                    revision: plan.revision,
                    plan_hash: plan.desired_config_hash.clone(),
                    error: Some(error),
                    transport: plan.backbone_peers.first().map(|p| p.transport),
                    peer_handshakes,
                }
            }
        }
    }

    fn apply_if_needed(
        &mut self,
        plan: &RelayPlan,
        local_plan: &DevicePlan,
        ledger: &RelayLedger,
    ) -> Result<bool, String> {
        let extra = BTreeSet::new();
        let snapshot = self
            .writer
            .reader()
            .inspect_sync()
            .map_err(|e| format!("inspect relay kernel state: {e}"))?;
        let kernel_matches = snapshot.tunnel_exists
            && self
                .writer
                .reader()
                .device_plan_matches_sync(local_plan, &extra)
                .unwrap_or(false);
        if ledger.plan_hash == plan.desired_config_hash && kernel_matches {
            return Ok(false);
        }

        let private_key = self.private_key.clone();
        let mut writer = self.writer.lock();
        let transition = writer
            .apply_device_plan_sync(local_plan, private_key.clone(), None, &extra)
            .map_err(|e| e.to_string())
            .and_then(|()| {
                // Turning full_tunnel OFF leaves no MASQUERADE in
                // `local_plan.nat_rules`; clear this network's hub-egress rule
                // explicitly (same discipline as HubDataPlaneBackend).
                if local_plan.nat_rules.is_empty() {
                    writer
                        .remove_nat_sync(&hub_egress_owner(&plan.network_id))
                        .map_err(|e| e.to_string())?;
                }
                match writer.device_plan_matches_sync(local_plan, &extra) {
                    Ok(true) => Ok(()),
                    Ok(false) => Err("applied relay plan did not match kernel readback".into()),
                    Err(e) => Err(format!("read back relay plan: {e}")),
                }
            });
        if let Err(error) = transition {
            return Err(match &ledger.last_good_plan {
                Some(last_good) => {
                    let restore = writer
                        .apply_device_plan_sync(last_good, private_key, None, &extra)
                        .map_err(|e| e.to_string())
                        .and_then(
                            |()| match writer.device_plan_matches_sync(last_good, &extra) {
                                Ok(true) => Ok(()),
                                Ok(false) => Err("restore readback mismatch".into()),
                                Err(e) => Err(format!("restore readback: {e}")),
                            },
                        );
                    match restore {
                        Ok(()) => format!("{error}; restored last good relay plan"),
                        Err(re) => format!("{error}; restore failed: {re}"),
                    }
                }
                None => error,
            });
        }
        drop(writer);

        let mut clean_plan = local_plan.clone();
        clean_plan.tunnel.private_key = None;
        let next = RelayLedger {
            revision: plan.revision,
            plan_hash: plan.desired_config_hash.clone(),
            applied_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            last_good_plan: Some(clean_plan),
        };
        if let Err(e) = next.save(&self.ledger_path) {
            tracing::warn!(error = %e, "relay ledger not saved");
        }
        Ok(true)
    }

    /// Fetch the desired plan without blocking shutdown: the blocking HTTP
    /// call runs on the runtime and is dropped immediately on cancellation.
    pub fn fetch_plan(&self) -> Result<RelayPlan, String> {
        let url = match self.transport.current_override() {
            Some(transport) => format!(
                "{}/api/v1/agent/relay/desired?transport={}",
                self.config.server_url,
                transport.as_str()
            ),
            None => format!("{}/api/v1/agent/relay/desired", self.config.server_url),
        };
        let token = self.config.relay_token.clone();
        let http = self.http.clone();
        let cancel = self.cancel.clone();
        self.runtime.block_on(async move {
            let req = tokio::task::spawn_blocking(move || {
                http.get(&url)
                    .set("authorization", &format!("Bearer {token}"))
                    .call()
                    .map_err(|e| format!("relay plan fetch: {e}"))?
                    .into_string()
                    .map_err(|e| format!("relay plan body: {e}"))
            });
            tokio::select! {
                res = req => {
                    let body = res.map_err(|e| format!("relay plan task: {e}"))??;
                    serde_json::from_str(&body).map_err(|e| format!("decode RelayPlan: {e}"))
                }
                _ = cancel.cancelled() => Err("cancelled".into()),
            }
        })
    }

    pub fn post_receipt(&self, receipt: &RelayApplyReceipt) -> Result<(), String> {
        let url = format!("{}/api/v1/agent/relay/applied", self.config.server_url);
        let token = self.config.relay_token.clone();
        let http = self.http.clone();
        let body = serde_json::to_string(receipt).map_err(|e| e.to_string())?;
        let cancel = self.cancel.clone();
        self.runtime.block_on(async move {
            let req = tokio::task::spawn_blocking(move || {
                http.post(&url)
                    .set("authorization", &format!("Bearer {token}"))
                    .set("content-type", "application/json")
                    .send_string(&body)
                    .map(|_| ())
                    .map_err(|e| format!("relay receipt post: {e}"))
            });
            tokio::select! {
                res = req => res.map_err(|e| format!("relay receipt task: {e}"))?,
                _ = cancel.cancelled() => Err("cancelled".into()),
            }
        })
    }

    /// Run until `shutdown` is set (or Ctrl-C when `shutdown` is `None`).
    pub fn run_until(mut self, shutdown: Option<Arc<AtomicBool>>) {
        if shutdown.is_none() {
            let cancel = self.cancel.clone();
            let _ = std::thread::Builder::new()
                .name("meshlet-relay-ctrlc".into())
                .spawn(move || {
                    let _ = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map(|rt| rt.block_on(tokio::signal::ctrl_c()));
                    cancel.cancel();
                });
        }
        let mut backoff = Duration::from_secs(1);
        loop {
            if self.cancel.is_cancelled()
                || shutdown
                    .as_ref()
                    .is_some_and(|flag| flag.load(Ordering::SeqCst))
            {
                break;
            }
            match self.fetch_plan() {
                Ok(plan) => {
                    let receipt = self.reconcile_once(&plan);
                    if let Err(e) = self.post_receipt(&receipt) {
                        if !self.cancel.is_cancelled() {
                            tracing::warn!(error = %e, "relay receipt not delivered");
                        }
                    }
                    backoff = Duration::from_secs(1);
                }
                Err(e) => {
                    if !self.cancel.is_cancelled() {
                        tracing::warn!(error = %e, retry_in_secs = backoff.as_secs(), "relay tick failed");
                    }
                }
            }
            if self.cancel.is_cancelled()
                || shutdown
                    .as_ref()
                    .is_some_and(|flag| flag.load(Ordering::SeqCst))
            {
                break;
            }
            let wait = if backoff <= Duration::from_secs(1) {
                Duration::from_secs(self.config.poll_interval_secs.max(1))
            } else {
                backoff
            };
            let deadline = Instant::now() + wait;
            while Instant::now() < deadline {
                if self.cancel.is_cancelled()
                    || shutdown
                        .as_ref()
                        .is_some_and(|flag| flag.load(Ordering::SeqCst))
                {
                    break;
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                std::thread::sleep(remaining.min(Duration::from_millis(SHUTDOWN_POLL_MS)));
            }
            backoff = (backoff * 2).min(Duration::from_secs(RELAY_BACKOFF_MAX_SECS));
        }
        self.transport.shutdown();
        self.cancel.cancel();
        tracing::info!("relay-agent stopped");
    }
}

fn init_logging(state_dir: &str) {
    let log_dir = Path::new(state_dir).join("logs");
    if std::fs::create_dir_all(&log_dir).is_ok() {
        let file_appender = tracing_appender::rolling::daily(&log_dir, "meshlet-relay-agent.log");
        let (log_writer, log_guard) = tracing_appender::non_blocking(file_appender);
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| "info".into()),
            )
            .with_writer(log_writer)
            .with_ansi(false)
            .init();
        std::mem::forget(log_guard);
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| "info".into()),
            )
            .init();
    }
}

/// Shared CLI / Windows SCM startup sequence (same contract as `runner::run`):
/// `on_ready` fires only after config, logging, the single-instance lock, the
/// local private key and the backend are ready, immediately before the loop.
pub fn run<F: FnOnce()>(
    config_path: Option<String>,
    shutdown: Option<Arc<AtomicBool>>,
    on_ready: F,
) -> Result<(), String> {
    let Some(config_path) = config_path else {
        return Err("usage: meshlet-relay-agent [--service] <relay-agent.toml>".into());
    };
    let config = RelayAgentConfig::load_from_file(Path::new(&config_path))
        .map_err(|e| format!("invalid config {config_path}: {e}"))?;
    init_logging(&config.state_dir);
    tracing::info!(
        version = meshlet_domain::build_version(),
        server_url = %config.server_url,
        state_dir = %config.state_dir,
        interface = %config.interface,
        poll_interval_secs = config.poll_interval_secs,
        "relay-agent starting"
    );

    let state_dir = Path::new(&config.state_dir);
    let _lock = crate::instance_lock::try_acquire(state_dir).map_err(|e| {
        format!(
            "acquire relay-agent instance lock in {}: {e}",
            state_dir.display()
        )
    })?;

    // ADR-010: the private key is read locally and injected into the kernel;
    // it never travels to or from the Controller. An empty key file is an
    // explicit error, never treated as "keep existing key" on a relay.
    let private_key = match &config.private_key_file {
        Some(path) => {
            let raw = std::fs::read_to_string(path)
                .map_err(|e| format!("read private_key_file {path}: {e}"))?;
            let key = raw.trim().to_string();
            if key.is_empty() {
                return Err(format!("private_key_file {path} is empty"));
            }
            Some(key)
        }
        None => None,
    };

    let backend = build_relay_backend(&config)?;
    let agent = RelayAgent::new(config, private_key, backend)?;
    on_ready();
    agent.run_until(shutdown);
    Ok(())
}

/// Build the platform [`SystemBackend`] for a relay host (fail-closed on
/// platform/backend mismatch, same contract as `Agent::new`).
pub fn build_relay_backend(config: &RelayAgentConfig) -> Result<SystemBackend, String> {
    use meshlet_config::TunnelBackend;
    let backend = SystemBackend::new().with_interface(config.interface.clone());
    #[cfg(not(target_os = "macos"))]
    if config.tunnel_backend == TunnelBackend::MacBoringtun {
        return Err("tunnel_backend=mac-boringtun is a macOS-only setting".into());
    }
    #[cfg(target_os = "macos")]
    let backend = if config.tunnel_backend == TunnelBackend::MacBoringtun {
        backend.with_mac_boringtun()
    } else {
        backend
    };
    #[cfg(target_os = "windows")]
    let backend = if config.tunnel_backend == TunnelBackend::Nt {
        let runtime = meshlet_network::windows_wireguard_nt::NtRuntime::load().map_err(|e| {
            format!("tunnel_backend=nt requested but wireguard-nt is unavailable: {e}")
        })?;
        backend.with_nt_runtime(runtime)
    } else {
        backend
    };
    #[cfg(not(target_os = "windows"))]
    if config.tunnel_backend == TunnelBackend::Nt {
        tracing::warn!("tunnel_backend=nt is Windows-only; using this platform's data plane");
    }
    Ok(backend)
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshlet_domain::networking::relay::{BackbonePeer, RelayDevicePeer, TransportProtocol};

    fn sample_plan(full_tunnel: bool) -> RelayPlan {
        RelayPlan {
            network_id: "net-1".into(),
            relay_id: "r1".into(),
            relay_public_key: "self-relay".into(),
            revision: 4,
            listen_port: 51820,
            overlay_cidr: "10.240.0.0/24".parse().unwrap(),
            relay_overlay_address: "10.240.0.11".parse().unwrap(),
            mtu: Some(1420),
            full_tunnel,
            backbone_peers: vec![BackbonePeer {
                public_key: "peer-relay".into(),
                overlay_address: "10.240.0.12".parse().unwrap(),
                endpoint: Some("203.0.113.12:51820".into()),
                transport: TransportProtocol::WgUdp,
                allowed_ips: vec![
                    "10.240.0.12/32".parse().unwrap(),
                    "192.168.20.0/24".parse().unwrap(),
                ],
            }],
            transport_ingress: None,
            path_tickets: Default::default(),
            udp_probe_targets: Default::default(),
            peer_transports: Default::default(),
            device_peers: vec![
                RelayDevicePeer {
                    device_id: "dev-a".into(),
                    public_key: "peer-dev-a".into(),
                    overlay_address: "10.240.0.2".parse().unwrap(),
                    is_home: true,
                    allowed_ips: vec![
                        "10.240.0.2/32".parse().unwrap(),
                        "192.168.10.0/24".parse().unwrap(),
                    ],
                },
                RelayDevicePeer {
                    device_id: "dev-b".into(),
                    public_key: "peer-dev-b".into(),
                    overlay_address: "10.240.0.3".parse().unwrap(),
                    is_home: false,
                    allowed_ips: vec!["10.240.0.3/32".parse().unwrap()],
                },
            ],
            desired_config_hash: "relay-hash-4".into(),
        }
    }

    #[test]
    fn relay_plan_converts_backbone_dial_and_device_passive_peers() {
        let plan = sample_plan(true);
        let dp = relay_plan_to_device_plan(&plan, "wg0", Some("secret".into()));
        assert_eq!(
            dp.tunnel.address,
            "10.240.0.11".parse::<std::net::Ipv4Addr>().unwrap()
        );
        assert_eq!(dp.tunnel.address_prefix, 24);
        assert_eq!(dp.tunnel.listen_port, Some(51820));
        assert_eq!(dp.tunnel.peers.len(), 3);
        // Backbone peer dials out with keepalive.
        assert_eq!(dp.tunnel.peers[0].public_key, "peer-relay");
        assert_eq!(
            dp.tunnel.peers[0].endpoint.as_deref(),
            Some("203.0.113.12:51820")
        );
        assert_eq!(dp.tunnel.peers[0].persistent_keepalive_secs, Some(25));
        // Device peers never carry an endpoint or relay-side keepalive.
        assert!(dp.tunnel.peers[1..]
            .iter()
            .all(|p| p.endpoint.is_none() && p.persistent_keepalive_secs.is_none()));

        // Only off-overlay LAN prefixes become kernel routes; never 0.0.0.0/0
        // back into the tunnel and never connected overlay /32s.
        let dests: Vec<String> = dp
            .routes
            .iter()
            .map(|r| r.destination.to_string())
            .collect();
        assert_eq!(dests, vec!["192.168.10.0/24", "192.168.20.0/24"]);

        // Full-tunnel relay egress MASQUERADE reuses the hub egress rule shape.
        assert_eq!(dp.nat_rules.len(), 1);
        assert_eq!(dp.nat_rules[0].owner, "meshlet hub-egress net-1");
        assert!(relay_plan_to_device_plan(&sample_plan(false), "wg0", None)
            .nat_rules
            .is_empty());
    }

    #[test]
    fn relay_ledger_round_trips_and_strips_private_key() {
        let dir = std::env::temp_dir().join(format!("meshlet-relay-ledger-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = RelayLedger::path(&dir);
        assert_eq!(RelayLedger::load(&path), RelayLedger::default());
        let mut dp =
            relay_plan_to_device_plan(&sample_plan(true), "wg0", Some("top-secret".into()));
        dp.tunnel.private_key = None;
        let ledger = RelayLedger {
            revision: 4,
            plan_hash: "relay-hash-4".into(),
            applied_at: "2026-12-17T00:00:00Z".into(),
            last_good_plan: Some(dp),
        };
        ledger.save(&path).unwrap();
        assert_eq!(RelayLedger::load(&path), ledger);
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("top-secret"));
        assert!(!dir.join("relay-applied.json.tmp").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
