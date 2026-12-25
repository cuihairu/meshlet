//! Cancellable asynchronous control plane (architecture review 2026-12-15
//! §3/§7.2: "可取消异步控制面").
//!
//! Historically `Agent::tick()` ran every control-plane HTTP call inline on
//! the reconcile thread: up to 16 queued apply receipts (15s timeout each =
//! 240s) *before* fetching the plan, then apply-receipt + publish-health +
//! heartbeat + peer-endpoints (up to 75s more), then a self-update download
//! (up to 300s). One stalled endpoint stalled the whole data-plane cycle, and
//! an SCM STOP could not interrupt any of those blocking `ureq` calls.
//!
//! This module owns a dedicated tokio runtime (`meshlet-cp`, 2 worker
//! threads) and a [`CancellationToken`]:
//! - **Fire-and-forget reporting** (apply receipts, publish health) and
//!   **coalesced latest-wins jobs** (heartbeat, update check) run in the
//!   background and report completions through [`CpEvent`], drained at the
//!   top of each tick — a slow or dead endpoint never blocks kernel reconcile;
//! - **Peer-endpoint prefetch** keeps the next direct round off the network;
//! - **The plan fetch** (the one call whose verdict gates this round's kernel
//!   transition and 401 revocation boundary) still gates `tick()`, but runs
//!   through [`ControlPlane::fetch_plan`] so cancelling the token drops the
//!   waiter's oneshot sender and wakes the reconcile thread immediately;
//! - **Drop** cancels the token and shuts the runtime down with a bounded
//!   [`RUNTIME_SHUTDOWN_TIMEOUT`] (detaching any still-blocked `ureq` socket
//!   read), so SCM STOP completes in milliseconds instead of hitting the
//!   30-second service stop deadline.

use std::sync::Arc;
use std::time::Duration;

use meshlet_domain::PeerEndpoints;
use meshlet_network::DevicePlan;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::agent::heartbeat::PreparedHeartbeat;
use crate::agent::receipts::PendingReceipt;
use crate::self_update;
use crate::server::{self, PlanFetchError};

/// Bounded wait for the CP runtime on drop: cancelled `select!` tasks exit
/// immediately; a still-blocked `spawn_blocking` socket read is detached
/// after this budget so process/service shutdown is never held hostage.
const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(100);

/// A heartbeat submission (direct-candidate scan done on the agent thread;
/// slow read-only kernel probes, diagnostics/journal I/O and the HTTP POST
/// run on the control-plane blocking pool).
pub(crate) struct HeartbeatJob {
    pub prepared: PreparedHeartbeat,
    pub server_url: String,
    pub token: String,
    pub compat: Arc<server::HubCompat>,
}

/// A background self-update check + verified staging request.
pub(crate) struct UpdateJob {
    pub server_url: String,
    pub state_dir: String,
    pub upgrade: meshlet_config::UpgradeConfig,
    pub hosting: meshlet_updater::Hosting,
}

/// Completions delivered from the CP runtime back to the agent thread.
#[derive(Debug)]
pub(crate) enum CpEvent {
    HeartbeatDone { ok: bool },
    ReceiptsDone(Vec<PendingReceipt>),
    PublishHealthDone(Vec<meshlet_publish::ProbeReport>),
    PeerEndpointsFetched(Result<Vec<PeerEndpoints>, String>),
    UpdateStaged(Box<self_update::InstallResult>),
    UpdateFailed(String),
}

pub(crate) struct ControlPlane {
    runtime: Option<tokio::runtime::Runtime>,
    cancel: CancellationToken,
    tasks: TaskTracker,
    events_tx: std::sync::mpsc::Sender<CpEvent>,
    events_rx: std::sync::mpsc::Receiver<CpEvent>,
    heartbeat_in_flight: bool,
    pending_heartbeat: Option<HeartbeatJob>,
    receipts_in_flight: bool,
    publish_in_flight: bool,
    peers_in_flight: bool,
    update_in_flight: bool,
}

impl ControlPlane {
    pub fn start() -> Result<Self, String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("meshlet-cp")
            .enable_all()
            .build()
            .map_err(|e| format!("start control-plane runtime: {e}"))?;
        let (events_tx, events_rx) = std::sync::mpsc::channel();
        Ok(Self {
            runtime: Some(runtime),
            cancel: CancellationToken::new(),
            tasks: TaskTracker::new(),
            events_tx,
            events_rx,
            heartbeat_in_flight: false,
            pending_heartbeat: None,
            receipts_in_flight: false,
            publish_in_flight: false,
            peers_in_flight: false,
            update_in_flight: false,
        })
    }

    pub fn receipts_busy(&self) -> bool {
        self.receipts_in_flight
    }

    pub fn publish_busy(&self) -> bool {
        self.publish_in_flight
    }

    pub fn peers_busy(&self) -> bool {
        self.peers_in_flight
    }

    /// Cancellation handle (watched by the SCM shutdown bridge).
    pub fn cancellation_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    /// Runtime handle for spawning long-lived device transport pumps (they
    /// share this runtime's lifecycle and the same cancellation token).
    pub(crate) fn runtime_handle(&self) -> tokio::runtime::Handle {
        self.handle().clone()
    }

    /// Cancel all in-flight and queued control-plane work.
    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    fn handle(&self) -> &tokio::runtime::Handle {
        self.runtime
            .as_ref()
            .expect("control-plane runtime alive until drop")
            .handle()
    }

    fn spawn<F>(&self, future: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        self.tasks.spawn_on(future, self.handle());
    }

    /// Drain all completions currently queued (non-blocking).
    pub fn drain_events(&mut self) -> Vec<CpEvent> {
        let mut out = Vec::new();
        while let Ok(event) = self.events_rx.try_recv() {
            match &event {
                CpEvent::HeartbeatDone { .. } => {
                    self.heartbeat_in_flight = false;
                    if let Some(next) = self.pending_heartbeat.take() {
                        self.submit_heartbeat(next);
                    }
                }
                CpEvent::ReceiptsDone(_) => self.receipts_in_flight = false,
                CpEvent::PublishHealthDone(_) => self.publish_in_flight = false,
                CpEvent::PeerEndpointsFetched(_) => self.peers_in_flight = false,
                CpEvent::UpdateStaged(_) | CpEvent::UpdateFailed(_) => {
                    self.update_in_flight = false;
                }
            }
            out.push(event);
        }
        out
    }

    /// Fetch the desired plan through the cancellable CP runtime. Blocks the
    /// calling (reconcile) thread only for this one gating request; cancelling
    /// the token drops the sender and returns `Err(Transport)` immediately.
    pub fn fetch_plan(&self, server_url: &str, token: &str) -> Result<DevicePlan, PlanFetchError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let url = server_url.to_string();
        let token = token.to_string();
        let cancel = self.cancel.clone();
        let fetch = self
            .handle()
            .spawn_blocking(move || server::fetch_plan_classified(&url, &token));
        self.spawn(async move {
            tokio::select! {
                res = fetch => {
                    let out = res.unwrap_or_else(|e| {
                        Err(PlanFetchError::Transport(format!("plan fetch task failed: {e}")))
                    });
                    let _ = tx.send(out);
                }
                _ = cancel.cancelled() => {
                    // Dropping `tx` closes the oneshot and wakes `blocking_recv`.
                }
            }
        });
        wait_oneshot(rx).unwrap_or_else(|| {
            Err(PlanFetchError::Transport(
                "control-plane plan fetch cancelled (shutdown)".into(),
            ))
        })
    }

    /// Queue apply receipts for delivery to `server_url`. While a batch is in
    /// flight, new receipts stay in the agent's bounded queue for next round.
    pub fn submit_receipts_to(
        &mut self,
        server_url: &str,
        token: &str,
        receipts: Vec<PendingReceipt>,
    ) {
        if receipts.is_empty() || self.receipts_in_flight || self.is_cancelled() {
            return;
        }
        self.receipts_in_flight = true;
        let server_url = server_url.to_string();
        let token = token.to_string();
        let events = self.events_tx.clone();
        let cancel = self.cancel.clone();
        let worker_cancel = cancel.clone();
        self.spawn(async move {
            let failed: Vec<PendingReceipt> = tokio::select! {
                res = tokio::task::spawn_blocking(move || {
                    deliver_receipts(&server_url, &token, receipts, &worker_cancel)
                }) => res.unwrap_or_default(),
                _ = cancel.cancelled() => Vec::new(),
            };
            // Always report completion (empty = all delivered) so the agent
            // clears the in-flight flag and requeues any undelivered tail.
            let _ = events.send(CpEvent::ReceiptsDone(failed));
        });
    }

    /// Submit the latest heartbeat. At most one heartbeat POST is in flight;
    /// a newer submission while one is running replaces the queued snapshot
    /// (latest-wins coalescing — stale heartbeats are never piled up).
    pub fn submit_heartbeat(&mut self, job: HeartbeatJob) {
        if self.is_cancelled() {
            return;
        }
        if self.heartbeat_in_flight {
            self.pending_heartbeat = Some(job);
            return;
        }
        self.heartbeat_in_flight = true;
        let events = self.events_tx.clone();
        let cancel = self.cancel.clone();
        self.spawn(async move {
            let ok = tokio::select! {
                res = tokio::task::spawn_blocking(move || {
                    match job.prepared.send(&job.server_url, &job.token, &job.compat) {
                        Ok(()) => true,
                        Err(error) => {
                            tracing::warn!(error = %error, "heartbeat not delivered");
                            false
                        }
                    }
                }) => res.unwrap_or(false),
                _ = cancel.cancelled() => return,
            };
            let _ = events.send(CpEvent::HeartbeatDone { ok });
        });
    }

    /// Deliver undelivered publish probe reports in the background. Failures
    /// are returned so the agent keeps them for the next round.
    pub fn submit_publish_health(
        &mut self,
        server_url: &str,
        token: &str,
        reports: Vec<meshlet_publish::ProbeReport>,
    ) {
        if reports.is_empty() || self.publish_in_flight || self.is_cancelled() {
            return;
        }
        self.publish_in_flight = true;
        let server_url = server_url.to_string();
        let token = token.to_string();
        let events = self.events_tx.clone();
        let cancel = self.cancel.clone();
        self.spawn(async move {
            let failed = tokio::select! {
                res = tokio::task::spawn_blocking(move || {
                    match server::report_publish_health(&server_url, &token, &reports) {
                        Ok(()) => Vec::new(),
                        Err(e) => {
                            tracing::warn!(error = %e, count = reports.len(), "publish health not delivered");
                            reports
                        }
                    }
                }) => res.unwrap_or_default(),
                _ = cancel.cancelled() => return,
            };
            let _ = events.send(CpEvent::PublishHealthDone(failed));
        });
    }

    /// Prefetch peer candidate endpoints for the next direct round.
    pub fn prefetch_peer_endpoints(&mut self, server_url: &str, token: &str) {
        if self.peers_in_flight || self.is_cancelled() {
            return;
        }
        self.peers_in_flight = true;
        let server_url = server_url.to_string();
        let token = token.to_string();
        let events = self.events_tx.clone();
        let cancel = self.cancel.clone();
        self.spawn(async move {
            let res = tokio::select! {
                res = tokio::task::spawn_blocking(move || {
                    server::fetch_peer_endpoints(&server_url, &token)
                }) => res.unwrap_or_else(|e| Err(format!("peer endpoints task failed: {e}"))),
                _ = cancel.cancelled() => return,
            };
            let _ = events.send(CpEvent::PeerEndpointsFetched(res));
        });
    }

    /// Fetch peer candidate endpoints through the cancellable runtime (used on
    /// the cold first direct round before a prefetch has landed).
    pub fn fetch_peer_endpoints(
        &self,
        server_url: &str,
        token: &str,
    ) -> Result<Vec<PeerEndpoints>, String> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server_url = server_url.to_string();
        let token = token.to_string();
        let cancel = self.cancel.clone();
        let fetch = self
            .handle()
            .spawn_blocking(move || server::fetch_peer_endpoints(&server_url, &token));
        self.spawn(async move {
            tokio::select! {
                res = fetch => {
                    let _ = tx.send(res.unwrap_or_else(|e| Err(format!("peer endpoints task failed: {e}"))));
                }
                _ = cancel.cancelled() => {}
            }
        });
        wait_oneshot(rx).unwrap_or_else(|| Err("peer endpoints fetch cancelled (shutdown)".into()))
    }

    /// Run the offline three-leg netcheck (OS diagnostics + gateway/anycast/
    /// DNS probes + SQLite journal append) off the reconcile thread. The
    /// caller (`Agent::run_offline_netcheck`) already applied the 60 s
    /// throttle; cancellation skips starting a queued probe on shutdown.
    pub fn submit_offline_netcheck(
        &self,
        reader: meshlet_network::SystemBackend,
        state_dir: String,
        trigger: String,
    ) {
        if self.is_cancelled() {
            return;
        }
        let cancel = self.cancel.clone();
        self.spawn(async move {
            tokio::select! {
                _ = tokio::task::spawn_blocking(move || {
                    crate::agent::heartbeat::record_offline_netcheck(&reader, &state_dir, &trigger);
                }) => {}
                _ = cancel.cancelled() => {}
            }
        });
    }

    /// Run the self-update check + verified staging in the background.
    pub fn submit_update_check(&mut self, job: UpdateJob) {
        if self.update_in_flight || self.is_cancelled() {
            return;
        }
        self.update_in_flight = true;
        let events = self.events_tx.clone();
        let cancel = self.cancel.clone();
        let worker_cancel = cancel.clone();
        self.spawn(async move {
            let outcome = tokio::select! {
                res = tokio::task::spawn_blocking(move || {
                    crate::agent::update::run_background_update(&job, &worker_cancel)
                }) => res.unwrap_or_else(|e| Err(format!("update task failed: {e}"))),
                _ = cancel.cancelled() => return,
            };
            let event = match outcome {
                Ok(Some(result)) => CpEvent::UpdateStaged(Box::new(result)),
                Ok(None) => CpEvent::UpdateFailed(String::new()),
                Err(e) => CpEvent::UpdateFailed(e),
            };
            let _ = events.send(event);
        });
    }
}

impl Drop for ControlPlane {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.tasks.close();
        let Some(runtime) = self.runtime.take() else {
            return;
        };
        // `Runtime::shutdown_timeout` blocks the calling thread; embedders and
        // tests may drop `Agent` inside an async context, where blocking the
        // executor thread is forbidden — run it on a short-lived helper thread
        // (same discipline as `PublishRuntime::drop`).
        let _ = std::thread::Builder::new()
            .name("meshlet-cp-shutdown".into())
            .spawn(move || runtime.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT))
            .map(|handle| {
                let _ = handle.join();
            });
    }
}

fn deliver_receipts(
    server_url: &str,
    token: &str,
    receipts: Vec<PendingReceipt>,
    cancel: &CancellationToken,
) -> Vec<PendingReceipt> {
    let mut iter = receipts.into_iter();
    while let Some(receipt) = iter.next() {
        if cancel.is_cancelled() {
            return std::iter::once(receipt).chain(iter).collect();
        }
        let error = receipt.error.as_deref();
        if let Err(error) = server::report_apply(server_url, token, &receipt.plan, error) {
            tracing::warn!(%error, "device apply receipt retry not delivered");
            return std::iter::once(receipt).chain(iter).collect();
        }
    }
    Vec::new()
}

/// Wait on a oneshot receiver from a synchronous caller; if an embedder calls
/// from inside a tokio runtime, move the blocking wait to a helper thread so
/// `blocking_recv` never panics on an executor worker.
fn wait_oneshot<T>(rx: tokio::sync::oneshot::Receiver<T>) -> Option<T>
where
    T: Send + 'static,
{
    let res = if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::spawn(move || rx.blocking_recv())
            .join()
            .expect("oneshot wait thread")
    } else {
        rx.blocking_recv()
    };
    res.ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    #[test]
    fn cancelling_token_interrupts_a_stalled_plan_fetch_immediately() {
        // A loopback server that accepts the TCP connection and never answers.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_worker = Arc::clone(&hits);
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 512];
                let _ = std::io::Read::read(&mut stream, &mut buf);
                hits_worker.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_secs(1));
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}");
            }
        });

        let cp = ControlPlane::start().unwrap();
        let cancel = cp.cancellation_token();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            cancel.cancel();
        });
        let start = Instant::now();
        let err = cp
            .fetch_plan(&format!("http://{addr}"), "tok")
            .expect_err("cancelled fetch must fail");
        let elapsed = start.elapsed();
        assert!(
            matches!(err, PlanFetchError::Transport(_)),
            "unexpected classification: {err}"
        );
        assert!(
            elapsed < Duration::from_millis(800),
            "cancellation must wake the caller well before the 15s HTTP timeout: {elapsed:?}"
        );
        let drop_start = Instant::now();
        drop(cp);
        assert!(
            drop_start.elapsed() < Duration::from_millis(500),
            "drop must shut down within the bounded budget"
        );
    }

    #[test]
    fn in_flight_flags_and_cancellation_are_consistent() {
        let cp = ControlPlane::start().unwrap();
        assert!(!cp.receipts_in_flight);
        let mut cp = cp;
        cp.submit_receipts_to("http://127.0.0.1:1", "tok", Vec::new());
        assert!(!cp.receipts_in_flight, "empty batch spawns nothing");
        cp.cancel();
        assert!(cp.is_cancelled());
    }

    #[test]
    fn heartbeats_coalesce_latest_wins_while_one_is_in_flight() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let bodies = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen = Arc::clone(&bodies);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let seen = Arc::clone(&seen);
                std::thread::spawn(move || {
                    // Read the full HTTP request (headers + Content-Length or
                    // chunked body — ureq uses chunked when no length is set)
                    // so a segmented loopback write never truncates the JSON
                    // body under parallel test load.
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 1024];
                    loop {
                        let n = std::io::Read::read(&mut stream, &mut chunk).unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(he) =
                            buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
                        {
                            let headers = String::from_utf8_lossy(&buf[..he]).to_ascii_lowercase();
                            if headers.contains("transfer-encoding:") && headers.contains("chunked")
                            {
                                if buf[he..].windows(5).any(|w| w == b"0\r\n\r\n") {
                                    break;
                                }
                            } else {
                                let len = headers
                                    .lines()
                                    .filter_map(|l| l.split_once(':'))
                                    .find(|(k, _)| k.trim() == "content-length")
                                    .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                                    .unwrap_or(0);
                                if buf.len() >= he + len {
                                    break;
                                }
                            }
                        }
                    }
                    let req = String::from_utf8_lossy(&buf).into_owned();
                    let is_first = req.contains("\"first\"");
                    seen.lock().unwrap().push(req);
                    if is_first {
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}",
                    );
                });
            }
        });

        let mut cp = ControlPlane::start().unwrap();
        let compat = Arc::new(server::HubCompat::default());
        for name in ["first", "second", "third"] {
            cp.submit_heartbeat(HeartbeatJob {
                prepared: PreparedHeartbeat::for_test(name),
                server_url: format!("http://{addr}"),
                token: "tok".into(),
                compat: Arc::clone(&compat),
            });
        }
        assert!(cp.heartbeat_in_flight);
        assert!(
            cp.pending_heartbeat.is_some(),
            "submissions during an in-flight POST coalesce into one slot"
        );

        // Wait until both the in-flight ("first") and the coalesced follow-up
        // ("third", replacing "second") have landed.
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            cp.drain_events();
            if bodies.lock().unwrap().len() >= 2 && !cp.heartbeat_in_flight {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "coalesced heartbeat never landed"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(cp.pending_heartbeat.is_none());
        let bodies = bodies.lock().unwrap();
        assert_eq!(bodies.len(), 2, "stale middle heartbeat must be dropped");
        assert!(bodies[0].contains("\"first\""), "{}", bodies[0]);
        assert!(bodies[1].contains("\"third\""), "{}", bodies[1]);
    }
}
