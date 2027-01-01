//! Locally owned proxy listeners. All authority comes from the protected
//! registry + a reconciled plan + a fresh Hub directory, never tray state files.
mod ingress;
#[cfg(test)]
mod tests;
use crate::host_info::HostInfoSnapshot;
pub(crate) use ingress::Ingress;
use ingress::{Allowance, Tunnel};
use meshlet_domain::{HostInfo, Ipv4Cidr, PublishedService, ServiceDirectory, ServicePeer};
use meshlet_network::{dial::DirectPeerView, DevicePlan};
use meshlet_publish::proxy::{
    Proxy, ProxyConfig, ProxyOwner, ProxyPeer, ProxyRegistry, ProxyStatus,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    net::TcpListener,
    sync::{Notify, Semaphore},
    task::{JoinHandle, JoinSet},
};
use tokio_util::sync::CancellationToken;

const DIRECTORY_TTL: Duration = Duration::from_secs(300);

#[derive(Clone, PartialEq, Eq)]
struct Plan {
    address: Ipv4Addr,
    scope: Ipv4Cidr,
    relays: BTreeSet<String>,
}
impl Plan {
    fn from_device(plan: &DevicePlan) -> Option<Self> {
        let address = plan.tunnel.address;
        let scope = crate::agent::scope::direct_scope(plan)?;
        if address.is_unspecified()
            || address.is_loopback()
            || address.is_multicast()
            || address.is_broadcast()
            || scope.prefix_len() == 0
        {
            return None;
        }
        let relays: BTreeSet<_> = plan
            .tunnel
            .peers
            .iter()
            .filter(|p| p.allowed_ips.contains(&scope))
            .map(|p| p.public_key.clone())
            .chain(plan.relays.iter().map(|r| r.public_key.clone()))
            .filter(|key| !key.is_empty())
            .collect();
        if relays.is_empty() {
            return None;
        }
        Some(Self {
            address,
            scope,
            relays,
        })
    }

    fn accepts(&self, directory: &ServiceDirectory) -> bool {
        let mut ips = BTreeSet::new();
        self.address == directory.address
            && self.scope == directory.scope
            && !directory.device_id.0.is_empty()
            && !directory.network_id.is_empty()
            && directory.peers.iter().all(|p| {
                p.device_id != directory.device_id
                    && !p.device_id.0.is_empty()
                    && !p.public_key.is_empty()
                    && p.virtual_ipv4 != self.address
                    && self.scope.contains(p.virtual_ipv4)
                    && ips.insert(p.virtual_ipv4)
            })
    }
}

#[derive(Default)]
struct State {
    plan: Option<Plan>,
    epoch: u64,
    directory: Option<(Instant, Arc<ServiceDirectory>)>,
    // Once a directory has arrived, a stale direct-peers.json must never
    // resurrect entries on expiry. Older hubs keep their legacy view.
    has_directory: bool,
    reserved: BTreeSet<u16>,
    advertised: Vec<PublishedService>,
    states: BTreeMap<String, String>,
    error: Option<String>,
    lifetime: CancellationToken,
}
impl State {
    fn directory(&self) -> Option<&Arc<ServiceDirectory>> {
        self.directory
            .as_ref()
            .filter(|(at, _)| at.elapsed() < DIRECTORY_TTL)
            .map(|(_, d)| d)
    }
    fn invalidate(&mut self) {
        self.lifetime.cancel();
        self.lifetime = CancellationToken::new();
        self.states.clear();
        self.advertised.clear();
        self.directory = None;
    }
}

#[derive(Clone, Default)]
pub(crate) struct ProxyCache {
    shared: Arc<Mutex<State>>,
    changed: Arc<Notify>,
    report_due: Arc<std::sync::atomic::AtomicBool>,
}

impl ProxyCache {
    /// Wake one heartbeat on an advertisement change, not on every status poll.
    pub(crate) fn take_report_due(&self) -> bool {
        self.report_due
            .swap(false, std::sync::atomic::Ordering::AcqRel)
    }
    pub(crate) fn epoch(&self) -> u64 {
        self.shared.lock().unwrap().epoch
    }
    pub(crate) fn before_reconcile(&self, plan: &DevicePlan) {
        let changed = self.shared.lock().unwrap().plan != Plan::from_device(plan);
        if changed {
            self.set_plan(None);
        }
    }
    pub(crate) fn set_plan(&self, plan: Option<&DevicePlan>) {
        let next = plan.and_then(Plan::from_device);
        let mut state = self.shared.lock().unwrap();
        if state.plan != next {
            state.epoch += 1;
            state.invalidate();
            state.plan = next;
            self.changed.notify_one();
        }
    }
    pub(crate) fn update_directory(&self, epoch: u64, directory: Option<ServiceDirectory>) {
        let mut state = self.shared.lock().unwrap();
        if state.epoch != epoch {
            return;
        }
        state.has_directory |= directory.is_some();
        let directory = directory.filter(|d| state.plan.as_ref().is_some_and(|p| p.accepts(d)));
        // Ignore changes to labels and advertised services for listener lifetime:
        // unrelated heartbeats must not break long-lived SSE streams.
        if !matches!((state.directory(), &directory), (Some(old),Some(new)) if same_members(old,new))
        {
            state.invalidate();
        }
        state.directory = directory.map(|d| (Instant::now(), Arc::new(d)));
        self.changed.notify_one();
    }
    pub(crate) fn status(&self) -> ProxyStatus {
        let state = self.shared.lock().unwrap();
        let dir = state.directory();
        ProxyStatus {
            address: state.plan.as_ref().map(|p| p.address),
            scope: state.plan.as_ref().map(|p| p.scope),
            owner: dir.map(|d| ProxyOwner::from(d.as_ref())),
            peers: dir
                .into_iter()
                .flat_map(|d| &d.peers)
                .map(|p| ProxyPeer {
                    device_id: p.device_id.to_string(),
                    name: p.name.clone(),
                    virtual_ipv4: p.virtual_ipv4,
                })
                .collect(),
            states: state.states.clone(),
            error: state.error.clone(),
        }
    }
    pub(crate) fn merge_peers(&self, rows: &mut Vec<DirectPeerView>) {
        let state = self.shared.lock().unwrap();
        let Some(dir) = state.directory() else {
            if state.has_directory {
                for row in rows {
                    row.host_info = None;
                }
            }
            return;
        };
        let mut old: BTreeMap<_, _> = rows.drain(..).map(|r| (r.device_id.clone(), r)).collect();
        for p in &dir.peers {
            let mut row = old
                .remove(&p.device_id.0)
                .filter(|r| r.public_key == p.public_key && r.virtual_ipv4 == p.virtual_ipv4)
                .unwrap_or_else(|| DirectPeerView {
                    name: p.name.clone(),
                    device_id: p.device_id.to_string(),
                    virtual_ipv4: p.virtual_ipv4,
                    public_key: p.public_key.clone(),
                    mode: "hub_relay".into(),
                    rtt_ms: None,
                    rtt_source: None,
                    endpoint: String::new(),
                    last_handshake_at: None,
                    host_info: None,
                });
            row.name.clone_from(&p.name);
            row.host_info.clone_from(&p.host_info);
            rows.push(row);
        }
    }
    pub(crate) fn exclude_reserved(&self, snapshot: &mut HostInfoSnapshot) {
        let state = self.shared.lock().unwrap();
        snapshot
            .services
            .retain(|s| !state.reserved.contains(&s.port));
    }
    pub(crate) fn advertise(
        &self,
        epoch: u64,
        info: &mut HostInfo,
        snapshot: &mut HostInfoSnapshot,
    ) {
        let state = self.shared.lock().unwrap();
        snapshot
            .services
            .retain(|s| !state.reserved.contains(&s.port));
        info.services.retain(|s| !state.reserved.contains(&s.port));
        if epoch == state.epoch && state.directory().is_some() {
            info.services.extend_from_slice(&state.advertised);
        }
    }
}

fn same_members(a: &ServiceDirectory, b: &ServiceDirectory) -> bool {
    a.network_id == b.network_id
        && a.device_id == b.device_id
        && a.scope == b.scope
        && a.address == b.address
        && a.peers.len() == b.peers.len()
        && a.peers.iter().zip(&b.peers).all(|(x, y)| {
            x.virtual_ipv4 == y.virtual_ipv4
                && x.device_id == y.device_id
                && x.public_key == y.public_key
        })
}

struct Listener {
    config: ProxyConfig,
    tunnel: Tunnel,
    lifetime: CancellationToken,
    task: JoinHandle<()>,
}
impl Listener {
    async fn stop(self) {
        self.task.abort();
        let _ = self.task.await;
    }
}

/// Keep OS and Hub authority checks separate from the listener lifecycle.
/// Only the real ingress implementation can be passed to the Agent entry point.
trait IngressPolicy: Send + Sync {
    fn trusted_control(&self) -> bool;
    fn tunnel(&self, address: Ipv4Addr) -> Option<Tunnel>;
    fn bind(
        &self,
        tunnel: &Tunnel,
        port: u16,
        sources: &[Ipv4Addr],
    ) -> io::Result<(std::net::TcpListener, Option<Allowance>)>;
    fn verify(&self, tunnel: &Tunnel, plan: &Plan, peer: &ServicePeer) -> bool;
}

struct Gate {
    ingress: Arc<dyn IngressPolicy>,
    plan: Plan,
    tunnel: Tunnel,
    directory: Arc<ServiceDirectory>,
    lifetime: CancellationToken,
    slots: Arc<Semaphore>,
}

impl Gate {
    async fn start(self: &Arc<Self>, config: &ProxyConfig) -> Result<Listener, &'static str> {
        let proxy = config
            .build(Some(self.plan.address), Some(self.plan.scope))
            .map_err(|_| "invalid")?;
        let allowed: BTreeMap<_, _> = self
            .directory
            .peers
            .iter()
            .filter(|p| config.permits(p))
            .map(|p| {
                (
                    p.virtual_ipv4,
                    ServicePeer {
                        host_info: None,
                        device_id: p.device_id.clone(),
                        name: String::new(),
                        public_key: p.public_key.clone(),
                        virtual_ipv4: p.virtual_ipv4,
                    },
                )
            })
            .collect();
        if allowed.is_empty() {
            return Err("blocked");
        }
        let ingress = self.ingress.clone();
        let tunnel = self.tunnel.clone();
        let port = config.listen_port;
        let sources = allowed.keys().copied().collect::<Vec<_>>();
        let (socket, firewall) =
            tokio::task::spawn_blocking(move || ingress.bind(&tunnel, port, &sources))
                .await
                .map_err(|_| "bind_failed")?
                .map_err(|e| match e.kind() {
                    io::ErrorKind::AddrInUse => "port_in_use",
                    io::ErrorKind::Unsupported => "unsupported",
                    _ => "bind_failed",
                })?;
        let listener = TcpListener::from_std(socket).map_err(|_| "bind_failed")?;
        let gate = self.clone();
        let task = tokio::spawn(async move {
            let _firewall = firewall;
            tokio::select! {
                biased;
                _ = gate.lifetime.cancelled() => {},
                _ = gate.serve(listener,proxy,allowed) => {},
            }
        });
        Ok(Listener {
            config: config.clone(),
            tunnel: self.tunnel.clone(),
            lifetime: self.lifetime.clone(),
            task,
        })
    }

    async fn serve(
        self: &Arc<Self>,
        listener: TcpListener,
        proxy: Proxy,
        allowed: BTreeMap<Ipv4Addr, ServicePeer>,
    ) {
        let mut clients = JoinSet::new();
        loop {
            let (socket, remote) = tokio::select! {
                Some(_) = clients.join_next(), if !clients.is_empty() => continue,
                result = listener.accept() => match result {Ok(pair) => pair, Err(_) => break},
            };
            let IpAddr::V4(ip) = remote.ip() else {
                continue;
            };
            let Some(peer) = allowed.get(&ip).cloned() else {
                continue;
            };
            let Ok(slot) = self.slots.clone().try_acquire_owned() else {
                continue;
            };
            let gate = self.clone();
            let handler = proxy.clone();
            clients.spawn(async move {
                let verifier = gate.clone();
                let Ok((true, _slot)) = tokio::task::spawn_blocking(move || {
                    (
                        verifier
                            .ingress
                            .verify(&verifier.tunnel, &verifier.plan, &peer),
                        slot,
                    )
                })
                .await
                else {
                    return;
                };
                if gate.lifetime.is_cancelled() {
                    return;
                }
                // Dropping the listener's JoinSet also drops every upstream driver.
                let _ = handler.serve(socket, Some(ip)).await;
            });
        }
    }
}

pub(crate) async fn run(
    cache: ProxyCache,
    path: PathBuf,
    ingress: Ingress,
    stop: CancellationToken,
) {
    manage(cache, path, Arc::new(ingress), stop).await;
}

async fn manage(
    cache: ProxyCache,
    path: PathBuf,
    ingress: Arc<dyn IngressPolicy>,
    stop: CancellationToken,
) {
    let slots = Arc::new(Semaphore::new(128));
    let mut running = BTreeMap::<String, Listener>::new();
    loop {
        let file = path.clone();
        let registry = tokio::task::spawn_blocking(move || ProxyRegistry::read(&file))
            .await
            .unwrap_or_else(|_| Err(io::Error::other("proxy config read failed")));
        let mut error = registry.as_ref().err().map(ToString::to_string);
        let registry = registry.ok().flatten();
        let configs = registry
            .as_ref()
            .map(|r| r.proxy_services.as_slice())
            .unwrap_or_default();
        let (plan, directory, lifetime) = {
            let mut state = cache.shared.lock().unwrap();
            if state.directory.is_some() && state.directory().is_none() {
                state.invalidate();
            }
            // Reserve before listen; never advertise a discovered copy of a managed port.
            state.reserved.extend(configs.iter().map(|s| s.listen_port));
            let previously_reported = state.advertised.len();
            state.advertised.retain(|s| {
                configs
                    .iter()
                    .any(|c| c.listen_port == s.port && c.advertisement().as_ref() == Some(s))
            });
            if state.advertised.len() != previously_reported {
                cache
                    .report_due
                    .store(true, std::sync::atomic::Ordering::Release);
            }
            (
                state.plan.clone(),
                state.directory().cloned(),
                state.lifetime.clone(),
            )
        };
        let gate = if let (Some(plan), Some(dir), Some(reg)) = (&plan, &directory, &registry) {
            if !configs.iter().any(|s| s.enabled) {
                None
            } else if reg.owner != ProxyOwner::from(dir.as_ref()) {
                error = Some("Proxy registry belongs to a different network or device".into());
                None
            } else if !ingress.trusted_control() {
                error = Some("Proxy services require HTTPS to the Hub".into());
                None
            } else {
                let verify = ingress.clone();
                let address = plan.address;
                tokio::task::spawn_blocking(move || verify.tunnel(address))
                    .await
                    .ok()
                    .flatten()
                    .map(|tunnel| {
                        Arc::new(Gate {
                            ingress: ingress.clone(),
                            plan: plan.clone(),
                            tunnel,
                            directory: dir.clone(),
                            lifetime: lifetime.clone(),
                            slots: slots.clone(),
                        })
                    })
            }
        } else {
            None
        };
        let mut keep = BTreeMap::new();
        for (id, active) in running {
            if !active.task.is_finished()
                && !active.lifetime.is_cancelled()
                && gate.as_ref().is_some_and(|g| g.tunnel == active.tunnel)
                && configs.contains(&active.config)
            {
                keep.insert(id, active);
            } else {
                active.stop().await;
            }
        }
        running = keep;
        let mut states = BTreeMap::new();
        for s in configs {
            let result = if !s.enabled {
                "disabled"
            } else if error.is_some() {
                "invalid"
            } else if plan.is_none() {
                "waiting_network"
            } else if directory.is_none() {
                "waiting_directory"
            } else if running.contains_key(&s.id) {
                "listening"
            } else if let Some(gate) = &gate {
                match gate.start(s).await {
                    Ok(active) => {
                        running.insert(s.id.clone(), active);
                        "listening"
                    }
                    Err(reason) => reason,
                }
            } else {
                "waiting_network"
            };
            states.insert(s.id.clone(), result.to_string());
        }
        {
            let mut state = cache.shared.lock().unwrap();
            state.reserved = configs.iter().map(|s| s.listen_port).collect();
            if !lifetime.is_cancelled() {
                state.states = states;
                state.error = error;
                let advertised = running
                    .values()
                    .filter(|r| !r.task.is_finished())
                    .filter_map(|r| r.config.advertisement())
                    .collect::<Vec<_>>();
                if advertised != state.advertised {
                    state.advertised = advertised;
                    cache
                        .report_due
                        .store(true, std::sync::atomic::Ordering::Release);
                }
            }
        }
        tokio::select! {
            _ = stop.cancelled() => break,
            _ = cache.changed.notified() => {},
            _ = tokio::time::sleep(Duration::from_secs(1)) => {},
        }
    }
    for (_, active) in running {
        active.stop().await;
    }
    let mut state = cache.shared.lock().unwrap();
    state.states.clear();
    state.advertised.clear();
}
