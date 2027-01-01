//! The agent main body: pull plan → reconcile → apply → heartbeat, in a loop.
//!
//! Every kernel operation goes through [`meshlet_network::SystemBackend`]
//! (ADR-007; on Windows it is already wired to
//! `windows::WindowsNetworkBackend` per ADR-008 (tunnel-only v1, NAT-bearing
//! plans explicitly rejected); the other non-Linux platforms remain
//! Unsupported placeholders): this module only decides **when** to call it
//! and **what config to feed it** (plans come from the server, never locally
//! assembled shell commands, §16.4).
mod device_transport;
mod direct;
mod direct_port;
mod direct_report;
pub(super) mod endpoint;
mod evidence;
pub(super) mod handshake;
pub(crate) mod heartbeat;
mod hub_failover;
pub(super) mod paths;
pub(super) mod plan_adapter;
mod publish;
pub(crate) mod receipts;
pub(super) mod reconcile;
mod relay_failover;
pub(super) mod rtt_source;
pub(super) mod scope;
mod slo;
mod ssh;
mod tasks;
mod tray;
pub(crate) mod update;
pub(super) mod verdict;
pub(crate) mod versions;
pub(super) mod views;
pub(crate) mod writer;

use crate::agent::paths::{direct_ledger_path, task_ledger_path};
use crate::agent::publish::PublishRuntime;
use crate::agent::receipts::PendingReceipt;
pub use paths::read_private_key;

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use meshlet_config::{AgentConfig, DataplaneConfig, TunnelBackend};
use meshlet_domain::Ipv4Cidr;
use meshlet_network::probe::RecoveryGate;
use meshlet_network::{DevicePlan, NetworkBackend, SystemBackend};

use crate::agent::versions::VersionsCache;
use crate::control_plane::{ControlPlane, CpEvent, HeartbeatJob};
#[cfg(target_os = "linux")]
use crate::dbus::DesktopClient;
use crate::desktop::DesktopPublish;
#[cfg(not(target_os = "linux"))]
use crate::desktop_unsupported::DesktopClient;
use crate::direct::DirectManager;
use crate::reconcile::state_path;
use crate::server;
use crate::tray::{StatusCache, TraySink, TrayState};
use meshlet_config::TrayConfig;

/// Backoff cap in seconds for sustained pull failures: do not flood the log
/// while the server is unreachable.
///
/// 2026-11-12 user directive (P1): a 300s cap meant the worst case after a
/// disconnect was one retry per 5 minutes — the direct source of "keeps
/// failing to connect" — so it is capped at 30s; network-change events
/// additionally trigger an **immediate** retry ([`crate::net_event`]), so an
/// early network recovery does not have to wait out the backoff cycle.
pub const BACKOFF_MAX_SECS: u64 = 30;
/// The normal polling interval after consecutive successes is governed by
/// `[dataplane] poll_interval_secs`.
const BACKOFF_MIN_SECS: u64 = 1;
/// Throttle floor for network-event wakeups (real-machine evidence: one
/// network change fires a burst of netlink messages within a fraction of a
/// second; without a floor that becomes a tick flood — 1s granularity still
/// counts as "immediate").
const NET_WAKE_FLOOR: Duration = Duration::from_secs(1);
/// Granularity for checking the SCM shutdown flag during a long wait/sleep.
/// A STOP must be honoured in bounded time even with a 30s poll interval.
const SHUTDOWN_POLL: Duration = Duration::from_millis(200);

/// Outcome of a shutdown-aware wait on the network-event channel.
enum WaitOutcome {
    /// A network-change event woke the wait (immediate retry).
    Event,
    /// The full wait elapsed without an event.
    Timeout,
    /// The watcher thread is gone; caller must fall back to sleeping.
    Disconnected,
    /// SCM stop/shutdown signalled during the wait.
    Stopped,
}

/// Like `recv_timeout`, but checks the shutdown flag every [`SHUTDOWN_POLL`]
/// so a service STOP is not stuck behind a long poll/backoff interval.
fn wait_for_event(
    rx: &std::sync::mpsc::Receiver<()>,
    wait: Duration,
    shutdown: Option<&AtomicBool>,
    proxies: &crate::local_proxy::ProxyCache,
) -> WaitOutcome {
    let deadline = Instant::now() + wait;
    loop {
        if shutdown.is_some_and(|f| f.load(Ordering::SeqCst)) {
            return WaitOutcome::Stopped;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return WaitOutcome::Timeout;
        }
        if proxies.take_report_due() {
            return WaitOutcome::Timeout;
        }
        let slice = remaining.min(SHUTDOWN_POLL);
        match rx.recv_timeout(slice) {
            Ok(()) => return WaitOutcome::Event,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return WaitOutcome::Disconnected;
            }
        }
    }
}

/// Sleep in bounded slices so a service STOP can interrupt a long sleep.
fn sleep_or_stopped(duration: Duration, shutdown: Option<&AtomicBool>) {
    let deadline = Instant::now() + duration;
    loop {
        if shutdown.is_some_and(|f| f.load(Ordering::SeqCst)) {
            return;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return;
        }
        std::thread::sleep(remaining.min(SHUTDOWN_POLL));
    }
}

/// Infer how this process is hosted so the update handoff records the right
/// restart strategy. Windows SCM mode is explicit (`--service`); Linux systemd
/// sets `INVOCATION_ID`; everything else is a plain user process. This is a
/// best-effort hint — the updater still fails safe if the named service is absent.
pub(crate) fn infer_hosting() -> meshlet_updater::Hosting {
    #[cfg(windows)]
    {
        if std::env::args().any(|arg| arg == "--service") {
            return meshlet_updater::Hosting::WindowsService;
        }
    }
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("INVOCATION_ID").is_some() {
            return meshlet_updater::Hosting::Systemd;
        }
    }
    meshlet_updater::Hosting::User
}

/// Device-side agent: pull plan → reconcile → apply → heartbeat, in a loop.
pub struct Agent {
    server_url: String,
    token: String,
    dataplane: DataplaneConfig,
    /// ADR-018 §6.2: device-side WG-UDP → WSS/TLS-443 → WG-UDP carrier runtime
    /// (`[dataplane.transport]`, off by default; zero tasks in native UDP).
    device_transport: device_transport::DeviceTransport,
    /// Single data-plane writer (architecture review 2026-12-15 §7.2): all
    /// kernel mutations (plan apply/rollback, direct peer writes, egress
    /// route re-weighting) serialize through its write gate. Read-only
    /// inspection uses `self.writer.reader()`.
    writer: writer::DataPlaneWriter,
    private_key: Option<String>,
    /// Ledger state file (`{state_dir}/applied.json`).
    state_path: std::path::PathBuf,
    state_dir: String,
    upgrade: meshlet_config::UpgradeConfig,
    last_update_check: Option<Instant>,
    /// Set once an update has been staged and handed off; the reconcile loop
    /// checks it after each tick and exits so the updater can swap the binary.
    update_exit: Arc<AtomicBool>,
    /// How this agent is hosted, recorded in the update handoff marker so the
    /// updater knows whether to stop/start a service or spawn a plain process.
    hosting: meshlet_updater::Hosting,
    /// Whether the hub accepted the heartbeat's version field (see
    /// [`crate::server::HubCompat`]); an agent upgraded before its hub keeps
    /// reporting instead of going dark. Shared with the control-plane worker.
    hub_compat: Arc<server::HubCompat>,
    /// Cancellable asynchronous control plane (architecture review 2026-12-15
    /// §7.2): heartbeats, receipts, publish health, peer-endpoint prefetch and
    /// self-update checks run off the reconcile thread and are cancelled
    /// immediately on SCM STOP.
    pub(crate) cp: ControlPlane,
    /// Latest peer-endpoint prefetch delivered by the control plane (consumed
    /// by `reconcile_direct` without a synchronous HTTP call).
    peer_endpoints_cache: Option<Vec<meshlet_domain::PeerEndpoints>>,
    /// Most recent heartbeat delivery outcome (tray control-channel input).
    last_heartbeat_ok: Option<bool>,
    pending_receipts: std::collections::VecDeque<PendingReceipt>,
    /// Live tray status snapshot served by local IPC / MCP; updated on every
    /// tick before [`TraySink`] publishes its cross-session file artifacts.
    tray_status: StatusCache,
    /// Live build-version snapshot served by local IPC; updated on every
    /// heartbeat receipt, with this binary's own version reconciled on read.
    versions_cache: VersionsCache,
    /// Live local OS + published services snapshot served by local IPC.
    host_info_cache: crate::host_info::HostInfoCache,
    /// Tray state persistence (`{state_dir}/tray/`); a no-op under headless,
    /// see [`crate::tray`] and the TODO "runtime system tray icon".
    tray: TraySink,
    desktop: std::cell::RefCell<DesktopClient>,
    desktop_config: TrayConfig,
    last_desktop_state: std::cell::RefCell<Option<TrayState>>,
    /// This machine's device name (the text equivalent used by the tray tooltip).
    device_name: Option<String>,
    /// Service publish runtime (R-06): forwarding/HTTP/DNS listeners + probe
    /// scheduling + undelivered reports.
    publish: PublishRuntime,
    /// §12 P2P direct-connect manager: a per-peer link state machine +
    /// restart recovery (ledger).
    direct: DirectManager,
    /// NET-STAB-09 egress active-backup manager (`None` = not configured, or
    /// the platform has no Linux backend to bind).
    egress: Option<crate::egress::EgressManager>,
    /// Operator-trusted underlay CIDRs (Plan B). The same list drives the
    /// DirectManager planner and the source filter in `reconcile_direct`;
    /// keeping only the latter would let the planner propose a face that the
    /// probe/candidate layers immediately drop (ZeroTier stays relay-only).
    trusted_underlays: Vec<Ipv4Cidr>,
    /// Persistence file for the direct keep set (`{state_dir}/direct.json`).
    direct_ledger: std::path::PathBuf,
    /// WIN-PORT-1 B2 effective listen port (the single source for conf,
    /// firewall, and reporting): resolved every reconcile round (probe
    /// fallback on Windows, see [`direct_port`]); `None` = unresolved or all
    /// candidates blocked (`direct_report` then reports no candidate endpoints).
    resolved_direct_port: Option<u16>,
    /// Effective-port resolution is currently in the "all candidates blocked"
    /// state (already explicitly reported once): log once on entry and once
    /// on exit, never spamming every 30s.
    direct_port_blocked: bool,
    /// Last direct probe time (30s throttle; `None` = never probed, so probe
    /// on the first round).
    last_direct_probe: Option<Instant>,
    /// R-DIAG-2 direct-RTT background runtime: pings direct peers on its own
    /// thread (does not block the tick).
    direct_rtt: crate::direct_rtt::DirectRttRuntime,
    /// NET-STAB-04: per-peer sliding windows of measured relay-path outcomes
    /// (the overlay VIP ping rides the active path = relay while relaying).
    relay_quality: crate::relay_quality::RelayQualityWindows,
    /// NET-STAB-04: per-peer shadow home of the domain switching policy —
    /// advanced once per direct reconcile round, decisions logged only
    /// (zero new switch sources; executor flips resync it).
    path_policies: crate::path_policy::ShadowPathPolicies,
    /// Plan A LAN neighbour discovery runtime (`None` when disabled or socket
    /// bind failed): broadcasts our direct face on the LAN and caches beacons
    /// from neighbours. Beacons only enrich peers already authorized by the hub.
    lan_discovery: Option<crate::lan_discovery::LanDiscoveryRuntime>,
    /// NET-STAB-05: own-endpoint refresh ledger — fed with every heartbeat's
    /// LAN scan (adds/re-stamps only; removal is TTL's job), and its live view
    /// drives the beacon advertisement (see `heartbeat::refresh_own_endpoints`).
    endpoint_ledger: std::cell::RefCell<meshlet_domain::EndpointLedger>,
    /// NET-STAB-03: offline-autonomy ledger (in memory, since boot) — offline
    /// windows, transient failures, explicit revocations, longest offline and
    /// recovery durations (surfaced through the SLO snapshot).
    autonomy: std::cell::RefCell<meshlet_domain::AutonomyLedger>,
    /// NET-STAB-03: local authorization is explicitly voided (401/403/410).
    /// The void survives transient control-plane outages and is lifted only by
    /// a healthy contact; while set, the last-good restore — a restart from
    /// local state — is withheld.
    auth_voided: bool,
    /// P0 offline-restart (architecture review 2026-12-15 §3): this process
    /// has not yet evaluated a control-plane answer. While true, a
    /// control-plane fetch failure replays the persisted last-good plan once
    /// (see [`crate::reconcile::needs_offline_replay`]) so a restart during a
    /// control-plane outage does not leave the tunnel down until the control
    /// plane returns. The gate closes on any successful fetch / pending-404
    /// contact, or when a persisted plan is evaluated on a failed fetch.
    fresh_start: bool,
    /// NET-DIAG-4: last time the offline auto-netcheck ran (a control-plane
    /// break triggered the full probe pipeline); throttled by
    /// [`crate::agent::heartbeat::OFFLINE_NETCHECK_MIN_INTERVAL`].
    last_offline_netcheck: std::cell::Cell<Option<std::time::Instant>>,
    /// NET-STAB-06: the last route/NIC-change wake from the net watcher
    /// (`None` = none since boot). Diagnostic context for the path health
    /// arbitration — an underlay change explains *why* a path went quiet; it
    /// never flips a verdict.
    last_net_wake: Option<std::time::Instant>,
    /// MT-002 task channel: a background worker (its own thread pulls pending
    /// tasks and ack → execute → receipt). The main-loop tick only submits via
    /// [kick](crate::tasks::TaskRuntime::kick) and returns immediately, so a
    /// single task no longer blocks heartbeat/data-plane reconcile for up to
    /// [DEFAULT_TIMEOUT_SECS]. The ledger (`{state_dir}/tasks.json`; re-dispatch
    /// after a disconnect re-reports from it and never re-runs) is held by the
    /// worker.
    task_runtime: crate::tasks::TaskRuntime,
    /// SEL-001 candidate-endpoint probe runtime: an independent thread sends
    /// ICMP probes to every candidate endpoint of every peer every 5s
    /// (configurable), collecting sliding windows of RTT/loss/jitter. The
    /// candidate set is refreshed every 30s by [`Agent::reconcile_direct`]
    /// (zero control-plane load).
    probe: crate::probe::ProbeRuntime,
    /// FLIP-001 endpoint candidate table: the set of candidate faces from the
    /// three sources config (server-authoritative) / roaming (kernel-observed)
    /// / discovered (probe-confirmed), see [`crate::candidates`]. After
    /// returning to relay, SEL-001 keeps probing the faces in the table — a
    /// healthy face takes the recovery-gate bypass straight to promote, instead
    /// of only watching the server's single endpoint for degradation.
    candidates: crate::candidates::CandidateTable,
    /// FLIP-002 demote backoff: an exponential backoff cooldown on the promote
    /// side after consecutive demotes (it blocks promote only and does not
    /// affect SEL-003 degradation-verdict sensitivity), see
    /// [`crate::backoff`].
    backoff: crate::backoff::DemoteBackoff,
    /// SEL-003 recovery gate: after a degraded direct link falls back to relay,
    /// N consecutive healthy rounds are required before switching back
    /// (debounce).
    recovery: RecoveryGate,
    /// SSH alias sync switch and status path (all off by default: writes no
    /// file under `~/.ssh`).
    ssh_config_sync: meshlet_config::SshConfigSyncConfig,
    ssh_sync_status_path: std::path::PathBuf,
    /// Set once the "running as a system account while `target_homes` is empty"
    /// warning has been logged, so a per-round sync does not repeat it.
    ssh_sync_warned_system_profile_home: bool,
    /// MCP local service (`[mcp] enabled`, off by default): lets AI clients
    /// query this machine's mesh facts over loopback. `None` = not enabled
    /// (not listening).
    ///
    /// **Held means running**: the field value is never read; on drop,
    /// `McpServer`'s `Drop` stops the service and removes `mcp.json` —
    /// deliberately unread, hence `#[allow(dead_code)]`.
    #[allow(dead_code)]
    mcp_server: Option<crate::mcp::McpServer>,
    /// NET-STAB-01 stability SLO runtime: persistent boot count (the
    /// `{state_dir}/agent-runtime.json` ledger) + the per-boot counters the
    /// snapshot reports. Observation only — a ledger/snapshot write failure
    /// logs and never disturbs the data-plane loop.
    slo: crate::slo::SloRuntime,
    /// Built-in host doctor: in-memory diagnostics + bounded repair circuit.
    doctor: crate::doctor::DoctorRuntime,
    /// High-water mark of `slo.counters().apply_failures_total` already
    /// observed by the doctor, so one failure counts once.
    doctor_last_apply_failures: u64,
}

impl Agent {
    /// NET-STAB-09: one cadence-gated egress round (probe gateways, decide,
    /// re-weight defaults on a switch). `None` manager = not configured.
    pub(crate) fn run_egress_round(&mut self) {
        if let Some(m) = self.egress.as_mut() {
            m.round();
        }
    }

    /// also holds in an environment that is already root or already
    /// passwordless).
    ///
    /// `tunnel_backend = "nt"` (Windows) loads the wireguard-nt runtime: a
    /// missing dll / load failure **refuses to start** (returns `Err`) — never
    /// silently falling back to the service model (running the service model
    /// when config explicitly named nt is a model mismatch, not a downgrade).
    ///
    /// `tunnel_backend = "mac-boringtun"` (macOS) switches to the boringtun
    /// data plane; selecting that variant on a **non-macOS platform is an
    /// explicit `Err` (fail-closed)** — never silently falling back to the
    /// default backend (config contract: each backend is effective only on its
    /// platform, a platform mismatch is a model mismatch).
    pub fn new(config: AgentConfig, private_key: Option<String>) -> Result<Self, String> {
        let backend = SystemBackend::new().with_interface(config.dataplane.interface.clone());
        // fail-closed: mac-boringtun is effective only on macOS; other
        // platforms refuse to start.
        #[cfg(not(target_os = "macos"))]
        if config.dataplane.tunnel_backend == TunnelBackend::MacBoringtun {
            return Err("tunnel_backend=mac-boringtun is a macOS-only setting".into());
        }
        #[cfg(target_os = "macos")]
        let backend = if config.dataplane.tunnel_backend == TunnelBackend::MacBoringtun {
            tracing::info!(
                interface = %config.dataplane.interface,
                "data plane backend: mac-boringtun"
            );
            backend.with_mac_boringtun()
        } else {
            backend
        };
        #[cfg(target_os = "windows")]
        let backend = if config.dataplane.tunnel_backend == TunnelBackend::Nt {
            let runtime =
                meshlet_network::windows_wireguard_nt::NtRuntime::load().map_err(|e| {
                    format!(
                    "tunnel_backend=nt requested but the wireguard-nt runtime is unavailable: {e}"
                )
                })?;
            tracing::info!(
                interface = %config.dataplane.interface,
                "data plane backend: wireguard-nt"
            );
            backend.with_nt_runtime(runtime)
        } else {
            backend
        };
        #[cfg(not(target_os = "windows"))]
        if config.dataplane.tunnel_backend == TunnelBackend::Nt {
            tracing::warn!(
                "tunnel_backend=nt is a Windows-only setting; using this platform's data plane"
            );
        }
        // Fail closed at startup when `[dataplane.transport]` pins an
        // unreadable TLS certificate (never silently run without the pin).
        device_transport::DeviceTransport::new(&config.dataplane.transport)?;
        Ok(Self::with_backend(config, private_key, backend))
    }

    pub(crate) fn local_ipc_backend(&self) -> SystemBackend {
        self.writer.reader().clone()
    }

    /// Share the live tray status snapshot with local IPC / MCP handlers.
    pub(crate) fn status_cache(&self) -> StatusCache {
        self.tray_status.clone()
    }

    /// Share the live build-version snapshot with local IPC handlers.
    pub(crate) fn versions_cache(&self) -> VersionsCache {
        self.versions_cache.clone()
    }

    pub(crate) fn host_info_cache(&self) -> crate::host_info::HostInfoCache {
        self.host_info_cache.clone()
    }

    /// Inject a backend (for netns integration tests; production goes through
    /// [`Agent::new`]).
    #[allow(clippy::default_constructed_unit_structs)]
    pub fn with_backend(
        config: AgentConfig,
        private_key: Option<String>,
        backend: SystemBackend,
    ) -> Self {
        // Start the probe runtime before moving config: field initialization
        // is evaluated in written order, and `dataplane` gets moved earlier
        // inside the struct literal, so the probe runtime must read the probe
        // config before that.
        let probe = crate::probe::ProbeRuntime::start(&config.dataplane.probe);
        let recovery_required = config.dataplane.probe.recovery_required;
        let device_transport = device_transport::DeviceTransport::new(&config.dataplane.transport)
            .unwrap_or_else(|error| {
                tracing::warn!(%error, "device TCP transport disabled: invalid pinned certificate");
                device_transport::DeviceTransport::disabled()
            });
        // Take out the FLIP-002 backoff parameters early (config is moved
        // field by field right after this).
        let backoff = crate::backoff::DemoteBackoff::new(
            config.dataplane.backoff.backoff_base_ms,
            config.dataplane.backoff.backoff_cap_ms,
            config.dataplane.backoff.recovery_confirmations,
        );
        // Take out the task worker's parameters early (config is moved field
        // by field right after this, so it can no longer be borrowed).
        let server_url = config.server_url.clone();
        let device_token = config.device_token.clone().unwrap_or_default();
        let task_ledger_path = task_ledger_path(&config.state_dir);
        let task_ledger = crate::tasks::TaskLedger::load(&task_ledger_path);
        let notify_enabled = config.tray.notifications;
        let tray_status = StatusCache::default();
        let versions_cache = VersionsCache::default();
        let host_info_cache = crate::host_info::HostInfoCache::default();
        // Warm the local services snapshot before IPC opens so the tray's
        // "published services" page has real OS/service data immediately.
        let services =
            crate::host_info::load_services_config(std::path::Path::new(&config.state_dir));
        let (_info, snapshot) = crate::host_info::collect(&services);
        host_info_cache.set(snapshot);
        // Warm the memory snapshot from the last published file so the version
        // board stays populated even before the first heartbeat with the hub.
        if let Ok(bytes) = std::fs::read(versions::versions_path(std::path::Path::new(
            &config.state_dir,
        ))) {
            if let Ok(snapshot) = serde_json::from_slice::<versions::VersionsSnapshot>(&bytes) {
                versions_cache.set(snapshot);
            }
        }
        // MCP local service: `[mcp] enabled` is off by default (not listening);
        // it starts only when explicitly enabled. A bind failure is not fatal —
        // record it truthfully and continue (the agent does not exit because
        // the MCP port is occupied).
        let mcp_server = if config.mcp.enabled {
            match crate::mcp::start(
                std::path::Path::new(&config.state_dir),
                config.mcp.port,
                tray_status.clone(),
            ) {
                Ok(server) => {
                    tracing::info!(
                        port = server.port(),
                        "mcp server started (AI can query this node)"
                    );
                    Some(server)
                }
                Err(e) => {
                    tracing::warn!(error = %e, "mcp server failed to start; AI query unavailable");
                    None
                }
            }
        } else {
            None
        };
        // R-DIAG-2: RTT probing is decoupled from the data plane (background
        // thread). The backend is Clone (it only carries netns/sudo/interface
        // config), so `ping_rtt_ms` inside the worker thread does not drag on
        // the main loop.
        let direct_rtt = crate::direct_rtt::DirectRttRuntime::start(backend.clone());
        // NET-STAB-04: relay-path quality windows share the probe window
        // capacity (the last N measured outcomes per peer).
        let relay_quality =
            crate::relay_quality::RelayQualityWindows::new(config.dataplane.probe.window);
        // Plan B: operator-trusted underlay CIDRs (e.g. a ZeroTier network) are
        // eligible direct faces. Extract before `config.dataplane` is moved below.
        let trusted_underlays = config.dataplane.direct_connect.trusted_underlays.clone();
        // NET-STAB-11: literal `ipv4:port` STUN servers for the NAT-behavior
        // evidence round. Only literal addresses parse here — hostnames would
        // need resolver infrastructure this slice does not add, so they are
        // dropped with a warn (empty list = the round never runs and the SLO
        // snapshot carries no `nat` section).
        let stun_servers: Vec<std::net::SocketAddrV4> = config
            .dataplane
            .direct_connect
            .stun_servers
            .iter()
            .filter_map(|entry| match entry.parse::<std::net::SocketAddrV4>() {
                Ok(addr) => Some(addr),
                Err(_) => {
                    tracing::warn!(
                        "direct_connect.stun_servers: dropping non-literal entry {entry:?} (literal ipv4:port required)"
                    );
                    None
                }
            })
            .collect();
        // Single data-plane writer: every kernel mutation below (egress
        // re-weight included) shares this writer's gate. The host-local
        // proxy-TUN coexistence policy rides the backend into physical pins
        // and egress re-weighting.
        let writer = writer::DataPlaneWriter::new(
            backend.with_coexistence(config.dataplane.coexistence.clone()),
        );
        // Plan A: LAN neighbour discovery (opt-in). Derive our WireGuard public
        // key from the private key and announce our LAN addresses + wg listen
        // port. All of it is best-effort: no key / no addresses / bind failure
        // simply leaves discovery disabled.
        let dc = &config.dataplane.direct_connect;
        let (lan_discovery, endpoint_ledger) = if dc.enabled && dc.lan_discovery {
            let pubkey = private_key
                .as_deref()
                .and_then(|k| meshlet_network::keys::public_from_private(k).ok());
            let addrs = writer
                .reader()
                .lan_addresses_sync()
                .unwrap_or_default()
                .into_iter()
                .filter(|ip| meshlet_domain::is_private_ip(*ip))
                .collect::<Vec<_>>();
            // NET-STAB-05: seed the refresh ledger with the startup scan so the
            // first rounds keep serving these addresses even when a later scan
            // fails (DiscoveryFailed keeps the last-known set; removal stays
            // TTL's job — never the absence in one scan).
            let mut ledger = meshlet_domain::EndpointLedger::new();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            ledger.refresh(
                meshlet_domain::RefreshInput::Observation(
                    addrs
                        .iter()
                        .map(|ip| meshlet_domain::EndpointCandidate::lan(*ip, dc.listen_port))
                        .collect(),
                ),
                now,
            );
            let runtime = match pubkey {
                Some(key) => crate::lan_discovery::LanDiscoveryRuntime::start(
                    dc.lan_discovery_port,
                    key,
                    dc.listen_port,
                    addrs,
                    dc.lan_discovery_psk.clone(),
                ),
                None => None,
            };
            (runtime, std::cell::RefCell::new(ledger))
        } else {
            (
                None,
                std::cell::RefCell::new(meshlet_domain::EndpointLedger::new()),
            )
        };
        // NET-STAB-01: record this boot in the persistent ledger (restart count)
        // before the config is moved into the fields below.
        let slo = crate::slo::SloRuntime::start(std::path::Path::new(&config.state_dir));
        // NET-STAB-09: egress active-backup (Linux and Windows; the config
        // order must be non-empty to arm it). A bad order disables the
        // manager with a named warn — it never blocks the agent from starting.
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        let egress = if config.dataplane.egress.active_backup.is_empty() {
            None
        } else {
            #[cfg(target_os = "linux")]
            let kernel = Box::new(writer::GatedEgressKernel::new(
                crate::egress::LinuxEgressKernel(writer.reader().clone()),
                writer.gate(),
            )) as Box<dyn crate::egress::EgressKernel>;
            #[cfg(target_os = "windows")]
            let kernel = Box::new(writer::GatedEgressKernel::new(
                crate::egress::WindowsEgressKernel(writer.reader().clone()),
                writer.gate(),
            )) as Box<dyn crate::egress::EgressKernel>;
            match crate::egress::EgressManager::new(
                config.dataplane.egress.active_backup.clone(),
                kernel,
            ) {
                Ok(m) => {
                    tracing::info!(
                        "egress active-backup armed: {:?}",
                        config.dataplane.egress.active_backup
                    );
                    Some(
                        m.with_metered(config.dataplane.egress.metered.clone())
                            .with_coexistence(config.dataplane.coexistence.clone()),
                    )
                }
                Err(e) => {
                    tracing::warn!("egress active-backup disabled: {e}");
                    None
                }
            }
        };
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        let egress: Option<crate::egress::EgressManager> = {
            if !config.dataplane.egress.active_backup.is_empty() {
                tracing::warn!("dataplane.egress.active_backup is Linux/Windows-only; ignoring");
            }
            None
        };
        Self {
            server_url: config.server_url,
            token: config.device_token.unwrap_or_default(),
            state_path: state_path(&config.state_dir),
            state_dir: config.state_dir.clone(),
            upgrade: config.upgrade,
            last_update_check: None,
            update_exit: Arc::new(AtomicBool::new(false)),
            hosting: infer_hosting(),
            hub_compat: Arc::new(server::HubCompat::default()),
            cp: ControlPlane::start().expect("start the control-plane runtime"),
            peer_endpoints_cache: None,
            last_heartbeat_ok: None,
            pending_receipts: std::collections::VecDeque::new(),
            tray_status,
            versions_cache,
            host_info_cache,
            tray: TraySink::new(&config.state_dir),
            desktop: std::cell::RefCell::new(DesktopClient::default()),
            desktop_config: config.tray,
            last_desktop_state: std::cell::RefCell::new(None),
            device_name: config.device_name.clone(),
            device_transport,
            dataplane: config.dataplane,
            private_key,
            writer,
            publish: PublishRuntime::new(),
            direct_ledger: direct_ledger_path(&config.state_dir),
            direct: DirectManager::load(&direct_ledger_path(&config.state_dir))
                .with_trusted_underlays(trusted_underlays.clone())
                .with_stun_servers(stun_servers),
            egress,
            trusted_underlays,
            resolved_direct_port: None,
            direct_port_blocked: false,
            last_direct_probe: None,
            direct_rtt,
            relay_quality,
            path_policies: crate::path_policy::ShadowPathPolicies::new(),
            lan_discovery,
            endpoint_ledger,
            autonomy: std::cell::RefCell::new(meshlet_domain::AutonomyLedger::new()),
            auth_voided: false,
            fresh_start: true,
            last_offline_netcheck: std::cell::Cell::new(None),
            last_net_wake: None,
            task_runtime: crate::tasks::TaskRuntime::start(
                server_url,
                device_token,
                task_ledger,
                task_ledger_path,
                // MT-004: task arrival (after ack) triggers a tray balloon.
                // Notification is best-effort: it honors `tray.notifications`
                // (off by default) exactly like the status balloon and is sent
                // inside the worker thread — D-Bus connections/calls can block
                // (an unresponsive notification daemon) and must never affect
                // the main loop's heartbeat and data-plane reconcile.
                move |task: &meshlet_domain::Task| {
                    if !notify_enabled {
                        return;
                    }
                    let call =
                        crate::desktop::task_notify_call(&task.id.to_string(), &task.payload.cmd);
                    let env = crate::tray::EnvProbe::from_env();
                    let mut client = DesktopClient::default();
                    let result = client.notify_task(&call, &env);
                    if !matches!(result, DesktopPublish::Published) {
                        tracing::debug!(result = ?result, "task arrival not shown");
                    }
                },
            ),
            probe,
            candidates: crate::candidates::CandidateTable::new(),
            backoff,
            recovery: RecoveryGate::new(recovery_required),
            ssh_config_sync: config.ssh_config_sync,
            ssh_sync_status_path: crate::ssh_sync::status_path(&config.state_dir),
            ssh_sync_warned_system_profile_home: false,
            mcp_server,
            slo,
            doctor: crate::doctor::DoctorRuntime::new(),
            doctor_last_apply_failures: 0,
        }
    }

    /// Shared handle to the in-memory doctor, used by the local IPC service.
    pub(crate) fn doctor_runtime(&self) -> crate::doctor::DoctorRuntime {
        self.doctor.clone()
    }

    /// Run one doctor observation round and, when a critical auto-repairable
    /// code is active and the circuit breaker is closed, request the bounded
    /// idempotent repair. Nothing is written to disk by the doctor itself.
    pub(crate) fn observe_doctor(&mut self) {
        use crate::doctor::{DoctorInput, InterfaceObservation, RepairKind, Severity};

        let now_ms = crate::slo::now_ms();
        let counters = self.slo.counters();
        let apply_failure = if counters.apply_failures_total > self.doctor_last_apply_failures {
            self.doctor_last_apply_failures = counters.apply_failures_total;
            Some("kernel apply failed; see meshlet-agent.log".to_string())
        } else {
            None
        };
        let backend = self.local_ipc_backend();
        let interfaces: Vec<InterfaceObservation> = match backend.diagnostics_sync() {
            Ok(diag) => diag
                .interfaces
                .into_iter()
                .map(|i| InterfaceObservation {
                    name: i.name,
                    oper_state: i.state,
                    ipv4: (!i.ipv4.is_empty())
                        .then(|| format!("{}/{}", i.ipv4, i.prefix.unwrap_or(0))),
                })
                .collect(),
            Err(_) => Vec::new(),
        };
        // Independent stats-handle check: distinguishes a broken peer-stats
        // reader (e.g. 1168 / access denied) from a healthy data plane.
        let stats_handle_error = backend
            .wg_peer_diagnostics_sync()
            .err()
            .map(|e| e.to_string());
        let state_dir = Path::new(&self.state_dir);
        let socket_present = meshlet_local_ipc::handoff_path(state_dir).exists()
            && meshlet_local_ipc::socket_path(state_dir).exists();
        let report = self.doctor.observe(DoctorInput {
            now_ms,
            interface: self.dataplane.interface.clone(),
            interfaces,
            apply_failure,
            stats_handle_error,
            socket_present,
            control_plane_failures: counters.plan_fetch_failures_total.min(u32::MAX as u64) as u32,
            ui_diagnostics: Vec::new(),
        });
        if let Some(code) = report.diagnostics.iter().find_map(|d| {
            (d.severity == Severity::Critical
                && d.repair
                    .as_ref()
                    .is_some_and(|r| r.auto_repairable && r.kind == RepairKind::ReconcileTunnel))
            .then_some(d.code.clone())
        }) {
            if let Err(error) = self.doctor.request_repair(&code) {
                tracing::warn!(error = %error, code = %code, "doctor repair request failed");
            }
        }
    }

    /// Path of the ledger state file (for tests and ops troubleshooting).
    pub fn state_path(&self) -> &Path {
        &self.state_path
    }

    /// Main loop: reconcile immediately on the first round (startup
    /// reconcile), then poll by `poll_interval_secs`; consecutive failures
    /// back off exponentially up to the cap ([`BACKOFF_MAX_SECS`], 30s). The
    /// wait can be **woken for an immediate retry** by network-change events
    /// (interface up/down, address add/remove, [`crate::net_event`]) — so an
    /// early network recovery does not sit through the backoff cycle; the
    /// normal polling interval can likewise be woken (reconcile as soon as
    /// possible after a network change). When watching is unavailable it falls
    /// back to plain sleep and never busy-spins. The event burst is throttled
    /// by [`NET_WAKE_FLOOR`]: the event burst of a single network change must
    /// not become a tick flood.
    pub fn run(mut self) {
        // Normal entry path has no SCM shutdown flag, but `run_loop` can still
        // return when a staged update requests a graceful exit. The launcher
        // (HKCU Run / shell) is expected to keep the node alive; in the service
        // case `run_until` is used instead.
        self.run_loop(None);
    }

    /// Service-mode entry: same loop, but exits promptly when the SCM handler
    /// sets `shutdown`, so the single-instance lock and IPC endpoint are
    /// released and the service can report SERVICE_STOPPED honestly.
    ///
    /// A lightweight bridge watches the SCM flag and cancels the control
    /// plane's [`tokio_util::sync::CancellationToken`] immediately, so even a
    /// reconcile thread currently awaiting an in-flight HTTP request aborts
    /// at once instead of waiting out a 15s/300s socket timeout.
    pub fn run_until(mut self, shutdown: Arc<AtomicBool>) {
        let cancel = self.cp.cancellation_token();
        let stop_flag = Arc::clone(&shutdown);
        let watcher = std::thread::Builder::new()
            .name("meshlet-scm-cancel".into())
            .spawn(move || {
                while !cancel.is_cancelled() {
                    if stop_flag.load(Ordering::SeqCst) {
                        tracing::info!(
                            "SCM stop observed: cancelling in-flight control-plane requests"
                        );
                        cancel.cancel();
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            });
        self.run_loop(Some(shutdown));
        self.cp.cancel();
        if let Ok(handle) = watcher {
            let _ = handle.join();
        }
    }

    /// Apply completions delivered by the control plane since the last check.
    /// Never blocks: failed deliveries are requeued locally (bounded), staged
    /// updates hand off to the detached updater, and heartbeat outcomes feed
    /// SLO + tray state.
    pub(crate) fn drain_cp_events(&mut self) {
        for event in self.cp.drain_events() {
            match event {
                CpEvent::HeartbeatDone { ok } => {
                    self.last_heartbeat_ok = Some(ok);
                    self.slo.note_heartbeat(ok);
                    if !ok {
                        self.run_offline_netcheck("heartbeat-not-delivered");
                    }
                }
                CpEvent::ReceiptsDone(failed) => self.requeue_receipts(failed),
                CpEvent::PublishHealthDone(failed) => self.requeue_publish_health(failed),
                CpEvent::PeerEndpointsFetched(Ok(wanted)) => {
                    self.peer_endpoints_cache = Some(wanted);
                }
                CpEvent::PeerEndpointsFetched(Err(error)) => {
                    tracing::debug!(%error, "peer endpoints prefetch failed");
                }
                CpEvent::UpdateStaged(result) => self.finish_staged_update(&result),
                CpEvent::UpdateFailed(error) => {
                    if !error.is_empty() {
                        tracing::debug!(%error, "background update check did not stage");
                    }
                }
            }
        }
    }

    /// Package a locally collected heartbeat for background delivery.
    fn heartbeat_job(&self, plan: Option<&DevicePlan>) -> HeartbeatJob {
        HeartbeatJob {
            prepared: self.prepare_heartbeat(plan),
            server_url: self.server_url.clone(),
            token: self.token.clone(),
            compat: Arc::clone(&self.hub_compat),
        }
    }

    fn run_loop(&mut self, shutdown: Option<Arc<AtomicBool>>) {
        let mut backoff = Duration::from_secs(BACKOFF_MIN_SECS);
        let net_events = crate::net_event::watch();
        loop {
            if shutdown
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::SeqCst))
            {
                tracing::info!("shutdown requested: leaving reconcile loop");
                break;
            }
            match self.tick() {
                Ok(()) => backoff = Duration::from_secs(BACKOFF_MIN_SECS),
                Err(e) => {
                    tracing::warn!(error = %e, retry_in_secs = backoff.as_secs(), "agent tick failed");
                }
            }
            // Built-in doctor: classify this round, then consume at most one
            // bounded idempotent repair request (circuit breaker caps repeats).
            self.observe_doctor();
            if self.doctor.take_repair_request() {
                tracing::info!("doctor: running bounded reconcile repair");
                let ok = self.tick().is_ok();
                self.doctor.note_repair_result(ok);
            }
            // NET-STAB-01: publish the SLO snapshot once per round, whether the
            // tick succeeded or not — a control-plane outage must stay visible in
            // the snapshot instead of disappearing with the round that failed.
            // Pure file write: never touches the data plane.
            self.publish_slo();
            // Apply control-plane completions (including a staged update)
            // before deciding whether to wait or exit for replacement.
            self.drain_cp_events();
            // A staged update requests a graceful exit so the updater can swap
            // the binary. `maybe_self_update` runs inside `tick()`, so checking
            // here (before the wait) needs no changes to the wait helpers.
            if self.update_exit.load(Ordering::SeqCst) {
                tracing::info!("update staged: leaving reconcile loop for binary replacement");
                break;
            }
            let wait = if backoff <= Duration::from_secs(BACKOFF_MIN_SECS) {
                Duration::from_secs(self.dataplane.poll_interval_secs.max(1))
            } else {
                backoff
            };
            match wait_for_event(
                &net_events,
                wait,
                shutdown.as_deref(),
                &self.host_info_cache.proxies,
            ) {
                WaitOutcome::Event => {
                    // Drain the events already queued: one batch triggers only
                    // one immediate retry.
                    while net_events.try_recv().is_ok() {}
                    // Debounce the event burst: if a network event already
                    // caused a retry within the last 1s, wait out the full 1s
                    // before the next one (real-machine evidence: one DHCP-like
                    // action fired 17 messages within 400ms; without the floor
                    // that would be a tick flood).
                    if let Some(last) = self.last_net_wake {
                        let since = last.elapsed();
                        if since < NET_WAKE_FLOOR {
                            sleep_or_stopped(NET_WAKE_FLOOR - since, shutdown.as_deref());
                            while net_events.try_recv().is_ok() {}
                        }
                    }
                    self.last_net_wake = Some(Instant::now());
                    // FLIP-001: a network-change event → refresh the direct
                    // candidate table + probe immediately. Reset the 30s
                    // throttle so the next tick (right after this round's
                    // backoff) runs the full direct reconcile: actively probe
                    // every known endpoint and promote a reachable new face via
                    // the recovery-gate bypass — without waiting on the old
                    // "demote first, then wait for the recovery gate" path.
                    self.last_direct_probe = None;
                    tracing::info!("network change observed: retrying immediately");
                }
                WaitOutcome::Timeout => {}
                // The watcher thread is gone (subscription failed / exited):
                // fall back to plain sleep — Disconnected returns immediately,
                // and ignoring it would be busy-spinning.
                WaitOutcome::Disconnected => sleep_or_stopped(wait, shutdown.as_deref()),
                WaitOutcome::Stopped => {
                    tracing::info!("shutdown requested while waiting: leaving reconcile loop");
                    break;
                }
            }
            backoff = (backoff * 2).min(Duration::from_secs(BACKOFF_MAX_SECS));
        }
    }

    /// One round: pull plan → apply if needed → heartbeat report. While pending
    /// approval (self-service registration, ZeroTier-style) no plan can be
    /// pulled: the heartbeat keeps the control center seeing the device as
    /// alive, and once approved it naturally moves into the normal loop.
    /// NET-STAB-03: map one plan-fetch failure through the domain local-trust
    /// boundary and record the effect. Transport/ambiguous statuses keep the
    /// local state (offline autonomy: the last-good plan and authorization
    /// stay trusted, the data plane keeps running — this round simply does not
    /// reconcile); 401/403/410 explicitly void authorization: recorded,
    /// logged, and the last-good restore withheld until a healthy contact
    /// re-authorizes.
    fn note_control_plane_contact(&mut self, err: &server::PlanFetchError) {
        let effect = Self::plan_fetch_effect(err);
        self.autonomy
            .borrow_mut()
            .record(effect, &Self::now_rfc3339());
        if effect == meshlet_domain::ControlPlaneEffect::Revoked {
            self.auth_voided = true;
            tracing::warn!(
                observation = %err,
                "control plane explicitly voided local authorization; last-good restore withheld until a healthy contact"
            );
        }
    }

    /// The domain local-trust decision for one plan-fetch failure. The bearer
    /// device token carries no local expiry today, so the credential-expiry
    /// half of the boundary has no input (`None` is never treated as expired).
    fn plan_fetch_effect(err: &server::PlanFetchError) -> meshlet_domain::ControlPlaneEffect {
        let observation = match err {
            server::PlanFetchError::Transport(_) => {
                meshlet_domain::ControlPlaneObservation::Transport
            }
            server::PlanFetchError::Status(code, _) => {
                meshlet_domain::ControlPlaneObservation::status(*code)
            }
        };
        meshlet_domain::decide_local_trust(&meshlet_domain::LocalTrustInputs {
            observation: &observation,
            credential_expires_at: None,
            now: &Self::now_rfc3339(),
        })
    }

    fn now_rfc3339() -> String {
        chrono::Utc::now().to_rfc3339()
    }

    /// P0 offline-restart replay (architecture review 2026-12-15 §3): apply
    /// the persisted last-good plan against the kernel while the control plane
    /// is unreachable. On a fresh process start `reconcile`'s drift detection
    /// does the right thing in both directions — a tunnel lost across the
    /// restart replays, an intact one is an `UpToDate` no-op. The
    /// plan-derived local side effects (publish listeners, SSH sync, tray,
    /// staged update) follow the plan; the control-plane side (heartbeat,
    /// receipts, tasks) is skipped — it is exactly what is unreachable.
    fn replay_last_good_offline(
        &mut self,
        last_good: &DevicePlan,
        fetch_error: &server::PlanFetchError,
    ) -> Result<(), String> {
        tracing::warn!(
            error = %fetch_error,
            revision = last_good.desired_revision,
            hash = %last_good.desired_config_hash,
            "control plane unreachable on a fresh start: replaying the persisted last-good plan"
        );
        let decision = self.reconcile(last_good).map_err(|error| {
            format!("offline last-good replay failed ({error}); control plane: {fetch_error}")
        })?;
        // Same SLO accounting as the normal tick path: an actual apply counts,
        // a no-op (kernel already matches) does not.
        if decision.needs_apply {
            self.slo.note_apply(true);
        }
        self.apply_publish(last_good.publish.as_ref());
        self.report_publish_health();
        self.apply_ssh_sync(last_good);
        let tunnel_alive = self.last_handshake().is_some();
        self.publish_tray_with(
            TrayState::derive(decision.reason, false, tunnel_alive),
            Some(last_good.tunnel.address),
            false,
            tunnel_alive,
        );
        self.maybe_self_update();
        Ok(())
    }

    /// P0 offline-restart: decide whether this fetch failure should replay
    /// the persisted last-good plan. Pure gating lives in
    /// [`crate::reconcile::needs_offline_replay`]; this wrapper only loads the
    /// ledger. The `fresh_start` gate is consumed by the caller when a replay
    /// is **attempted and succeeds** (or when any control-plane contact
    /// succeeds) — a failed replay stays armed so the next backoff tick
    /// retries it; with no persisted plan there is nothing to act on and the
    /// gate stays armed (a last-good can only appear through a reconcile,
    /// which follows a successful fetch that closes it anyway).
    fn take_last_good_for_offline_replay(
        &mut self,
        fetch_error: &server::PlanFetchError,
    ) -> Option<DevicePlan> {
        // Cheap short-circuit: a converged process or a voided authorization
        // never even loads the ledger on a failed fetch.
        if !self.fresh_start || self.auth_voided {
            return None;
        }
        let ledger = crate::reconcile::AgentState::load(&self.state_path);
        let last_good = ledger.ok()?.last_good_plan?;
        if !crate::reconcile::needs_offline_replay(
            Some(&last_good),
            self.fresh_start,
            self.auth_voided,
        ) {
            return None;
        }
        tracing::warn!(
            error = %fetch_error,
            revision = last_good.desired_revision,
            hash = %last_good.desired_config_hash,
            "control plane unreachable before the first reconcile: replaying last-good"
        );
        Some(last_good)
    }

    pub fn tick(&mut self) -> Result<(), String> {
        // Apply background control-plane completions first, then hand any
        // queued receipts to the control plane without blocking this round.
        self.drain_cp_events();
        self.flush_pending_receipts();
        // The plan fetch is the one gating control-plane call (401/403/410
        // revocation and offline last-good replay depend on its verdict before
        // any kernel write); it runs on the cancellable control plane so an
        // SCM STOP aborts the wait immediately.
        let plan = match self.cp.fetch_plan(&self.server_url, &self.token) {
            Ok(plan) => {
                self.slo.note_plan_fetch(true);
                // The control plane answered: the fresh-start gate closes —
                // from now on offline rounds keep local state untouched.
                self.fresh_start = false;
                // NET-STAB-03: a healthy contact lifts an explicit void and
                // closes any open offline window (the ledger measures it).
                self.auth_voided = false;
                self.autonomy.borrow_mut().record(
                    meshlet_domain::ControlPlaneEffect::ReachableHealthy,
                    &Self::now_rfc3339(),
                );
                plan
            }
            // Server contract: the desired endpoint of a Pending application
            // returns 404 with a message containing "pending approval"
            // (migration 008 trade-off: it does not enter the desired config
            // before approval).
            Err(e) if e.message().contains("pending approval") => {
                // The server answered: the control plane is reachable, the plan is
                // just not ready yet — the SLO timing must not misclassify it.
                self.slo.note_plan_fetch(true);
                // Reachable control plane: close the fresh-start gate (this
                // device has no established tunnel to replay anyway).
                self.fresh_start = false;
                // NET-STAB-03: an ambiguous 404 is no verdict — the ledger
                // records it as the open offline window it is.
                self.note_control_plane_contact(&e);
                self.host_info_cache.proxies.set_plan(None);
                let heartbeat = self.heartbeat_job(None);
                self.cp.submit_heartbeat(heartbeat);
                // Pending approval means no desired plan: tear down the publish
                // listeners left over from the previous round; leave no local
                // listener standing.
                self.apply_publish(None);
                tracing::info!("registration pending approval: heartbeat sent, plan withheld");
                // Pending approval = the tunnel is not established yet: present
                // it as "disconnected" (the counterpart of
                // `PresenceState::Offline`) rather than misleadingly as
                // "online". No plan → the virtual IP is unknown (`None`).
                self.publish_tray(TrayState::Offline, None);
                return Ok(());
            }
            Err(e) => {
                self.host_info_cache.proxies.set_plan(None);
                self.slo.note_plan_fetch(false);
                self.note_control_plane_contact(&e);
                // P0 offline-restart (architecture review 2026-12-15 §3):
                // the control plane is unreachable and this process has not
                // reconciled once yet — the kernel may have lost the tunnel
                // across the restart, and nothing else would bring it back
                // until the control plane returns. Replay the persisted
                // last-good plan under the same red lines as the restore
                // path (no replay under an explicit 401/403/410 void). A
                // replay failure is logged, never replacing the fetch error:
                // the loop keeps its backoff and SLO visibility either way.
                if let Some(plan) = self.take_last_good_for_offline_replay(&e) {
                    match self.replay_last_good_offline(&plan, &e) {
                        Ok(()) => self.fresh_start = false,
                        Err(replay_error) => {
                            // Stay armed: the next backoff tick retries the
                            // replay until it lands or the control plane
                            // answers (which closes the gate on its own).
                            tracing::error!(error = %replay_error, "offline last-good replay failed");
                        }
                    }
                }
                // NET-DIAG-4: the hub is unreachable at the transport layer —
                // find out which network layer actually broke (local link /
                // upstream egress / resolver) and record the verdict in the
                // local ledger for the recovery backlog. Throttled internally;
                // status errors (the server answered) skip the probing.
                if matches!(e, server::PlanFetchError::Transport(_)) {
                    self.run_offline_netcheck("plan-fetch-transport");
                }
                return Err(e.message());
            }
        };
        // AGENT-ISO-1: foreign-overlay isolation **runs every round** (not
        // waiting for a plan change — rules can be flushed externally, and the
        // managed tunnel races zerotier startup, so patching them only at apply
        // time would miss some; on 2026-11-23 the whole rule batch was lost in
        // practice → recursive encapsulation amplification of 185:1). Failure
        // only logs and does not interrupt the data plane: isolation is
        // hardening, not a tunnel precondition (the doctor surface reports FAIL).
        if let Err(error) = self.writer.transaction(|b| b.ensure_overlay_isolation()) {
            tracing::warn!(%error, "foreign-overlay isolation not enforced");
        }
        self.host_info_cache.proxies.before_reconcile(&plan);
        let result = self.reconcile(&plan);
        self.host_info_cache
            .proxies
            .set_plan(result.as_ref().ok().map(|_| &plan));
        // NET-STAB-01: count the kernel replay outcome (actual applies only; a
        // no-op round is not an apply). `reconcile` counts the failure here and
        // the restore separately inside `fail_transition`.
        match &result {
            Ok(decision) if decision.needs_apply => self.slo.note_apply(true),
            Err(_) => self.slo.note_apply(false),
            _ => {}
        }
        // Queue the apply receipt and hand the queue to the control plane:
        // a slow or dead hub never stalls the rest of the data-plane round.
        let error = result.as_ref().err().cloned();
        self.enqueue_receipt(plan.clone(), error);
        self.flush_pending_receipts();
        // Publish reconcile and kernel reconcile are independent (local
        // listeners do not depend on the tunnel): align the publish state first
        // even if the kernel replay failed; a publish failure only logs and
        // never interrupts the data-plane loop.
        self.apply_publish(plan.publish.as_ref());
        self.report_publish_health();
        self.apply_ssh_sync(&plan);
        let decision = result?;
        // Submit the heartbeat (carrying this machine's direct candidates)
        // asynchronously; completion updates SLO/tray via `drain_cp_events`.
        let heartbeat = self.heartbeat_job(Some(&plan));
        self.cp.submit_heartbeat(heartbeat);
        // §12: probe direct only after the heartbeat (which carries this
        // machine's direct candidates) — the server sees our endpoints first, so
        // by the next round's candidate pull the data is already in place; a
        // direct failure only logs and does not affect the data-plane loop.
        self.reconcile_direct(&plan);
        // NET-STAB-09: egress active-backup runs **here**, not inside
        // `reconcile_direct` — multi-uplink failover is a separate concern from
        // P2P overlay dialing and is driven by its own config subtree
        // (`dataplane.egress.active_backup`), so it must keep running with
        // `direct_connect.enabled = false`. Hosted in the direct round it would
        // silently never fire (that round returns early when direct is off, and
        // again on peer-endpoint/scope failures) — the manager gates its own
        // 30s cadence, so one call per tick is right.
        self.run_egress_round();
        // MT-002: the task channel (dispatch and receipts) is independent of
        // the data-plane loop — a task failure only logs and never interrupts
        // tunnel/routes/heartbeat; a pull failure likewise only logs and
        // retries next round.
        self.process_tasks();
        // Tray state: reason × control channel × tunnel handshake (mapping
        // rationale in [`crate::tray`]). The virtual IP uses the same chain as
        // the `info` command: it takes the planned tunnel address
        // (`plan.tunnel.address`).
        let control_ok = self.last_heartbeat_ok.unwrap_or(true);
        let tunnel_alive = self.last_handshake().is_some();
        self.publish_tray_with(
            TrayState::derive(decision.reason, control_ok, tunnel_alive),
            Some(plan.tunnel.address),
            control_ok,
            tunnel_alive,
        );
        self.maybe_self_update();
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
