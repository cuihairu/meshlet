//! Agent heartbeat/status reporting ([archive §14.1](../../docs/review/chatgpt-2026-10-13.md),
//! [§12.4](../../docs/review/chatgpt-2026-10-13.md)).
//!
//! - Agent credentials (`agent_tokens` table, migration 003) follow the same
//!   discipline as invitations/sessions: only the SHA-256 digest is stored,
//!   and the raw token appears exactly once, in the join response;
//! - The heartbeat endpoint `POST /api/v1/agent/heartbeat` is the **agent
//!   API** (Bearer credentials), with a clear authentication boundary from the
//!   admin API (cookie sessions + CSRF) (§13.5);
//! - Heartbeats carry the `wg show` handshake time read locally by the agent
//!   (`last_handshake_at`); the server combines it with the report time for
//!   online determination ([presence] domain layer).

use axum::extract::{ConnectInfo, FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use meshlet_api_types::{ErrorCode, ErrorResponse};
use meshlet_domain::{
    generate_token, token_hash, DataplaneEvidence, DeviceId, DirectEndpointReport,
    DirectLinkStatus, HostInfo, PeerEndpoints, Timestamp,
};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use std::collections::BTreeMap;
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::Arc;

use crate::auth::SharedAppState;
use crate::service;

/// Agent credential store (SQLite, migration 003).
#[derive(Clone)]
pub struct AgentTokenStore {
    pool: SqlitePool,
}

impl AgentTokenStore {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    /// Issue: returns (`raw_token`, `token_hash`). The raw token appears here only once.
    pub async fn issue(
        &self,
        device_id: &DeviceId,
        now: Timestamp,
    ) -> Result<(String, String), sqlx::Error> {
        let raw = generate_token();
        let hash = token_hash(&raw);
        sqlx::query(
            "INSERT INTO agent_tokens (token_hash, device_id, created_at)
             VALUES (?, ?, ?)",
        )
        .bind(&hash)
        .bind(&device_id.0)
        .bind(now.as_str())
        .execute(&self.pool)
        .await?;
        Ok((raw, hash))
    }

    /// Validate: exists and not revoked → device ID.
    pub async fn validate(&self, raw_token: &str) -> Result<Option<DeviceId>, sqlx::Error> {
        let row = sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT a.device_id, a.revoked_at FROM agent_tokens a WHERE a.token_hash = ?
             AND NOT EXISTS (SELECT 1 FROM device_enrollments e
                JOIN device_registrations r ON r.id=a.device_id
                WHERE e.token_hash=a.token_hash AND e.automatic=1)",
        )
        .bind(token_hash(raw_token))
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.and_then(|(device_id, revoked_at)| {
            if revoked_at.is_none() {
                Some(DeviceId(device_id))
            } else {
                None
            }
        }))
    }

    pub async fn revoke(&self, raw_token: &str, at: &Timestamp) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE agent_tokens SET revoked_at = ? WHERE token_hash = ?")
            .bind(at.as_str())
            .bind(token_hash(raw_token))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Revoke every agent credential of a device (device revocation flow, §11.5): returns the number of invalidated credentials.
    pub async fn revoke_for_device(
        &self,
        device_id: &DeviceId,
        at: &Timestamp,
    ) -> Result<u64, sqlx::Error> {
        let result = sqlx::query(
            "UPDATE agent_tokens SET revoked_at = ? WHERE device_id = ? AND revoked_at IS NULL",
        )
        .bind(at.as_str())
        .bind(&device_id.0)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }
}

/// Parse `Authorization: Bearer <token>` (the scheme is case-insensitive).
pub fn bearer_token_from_headers(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, value) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") || value.is_empty() {
        return None;
    }
    Some(value.to_string())
}

/// §12 P2P: observed source address → public candidate IP. Connections coming
/// from IPv6 (no IPv4 address) or with no address at all return `None` —
/// meshlet is an IPv4 overlay, so a v6 observation does not form an IPv4 public
/// candidate.
///
/// TODO-116 security policy: only trust `X-Forwarded-For`/`X-Real-IP` when the
/// request comes **directly from a trusted reverse proxy**; sources that are
/// not trusted have the headers ignored entirely (spoofing protection).
/// `X-Forwarded-For` is a "client, proxy1, proxy2..." chain; take the
/// **rightmost non-trusted proxy** address (skip every trusted proxy address
/// from right to left and take the first non-trusted one — the real client).
fn direct_observed_ip(
    addr: &SocketAddr,
    headers: &HeaderMap,
    trusted_proxies: &meshlet_config::TrustedProxyConfig,
) -> Option<std::net::Ipv4Addr> {
    // Trust the headers only when the request source (the socket peer) is a trusted proxy.
    if trusted_proxies.is_trusted(addr.ip()) {
        if let Some(ip) = forwarded_for_client(headers, trusted_proxies) {
            return Some(ip);
        }
        if let Some(ip) = real_ip_client(headers) {
            return Some(ip);
        }
    }
    // Fall back to the socket address.
    match addr.ip() {
        std::net::IpAddr::V4(ip) => Some(ip),
        std::net::IpAddr::V6(_) => None,
    }
}

/// `X-Forwarded-For` takes the rightmost non-trusted proxy address. Skip
/// every entry belonging to a trusted proxy, right to left; the first
/// non-trusted entry is the real client. If the whole chain is trusted proxies
/// (or empty), return `None` (no provable real client, fall back to the socket).
fn forwarded_for_client(
    headers: &HeaderMap,
    trusted_proxies: &meshlet_config::TrustedProxyConfig,
) -> Option<std::net::Ipv4Addr> {
    let raw = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())?;
    let mut parts = raw.split(',');
    // Skip trusted proxy addresses right to left. If the trusted set covers the whole chain (including an empty one), None.
    while let Some(entry) = parts.next_back() {
        let ip = entry.trim().parse::<std::net::IpAddr>().ok()?;
        // Rightmost non-trusted proxy address = real client.
        if !trusted_proxies.is_trusted(ip) {
            // An IPv6 observation does not form an IPv4 public candidate (same rule as the socket fallback).
            return match ip {
                std::net::IpAddr::V4(ip) => Some(ip),
                std::net::IpAddr::V6(_) => None,
            };
        }
    }
    // The whole chain is trusted proxies (or empty): no provable real client,
    // fall back to the socket. The caller has already checked that the direct
    // peer is in the trusted set, so no further validation is needed here.
    None
}

/// `X-Real-IP`: a single-address header, used only after the caller has
/// checked that the source is a trusted proxy.
fn real_ip_client(headers: &HeaderMap) -> Option<std::net::Ipv4Addr> {
    let ip = headers.get("x-real-ip")?.to_str().ok()?.parse().ok()?;
    match ip {
        std::net::IpAddr::V4(ip) => Some(ip),
        std::net::IpAddr::V6(_) => None,
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// P1 打洞引擎弱 ① (2026-12-15 architecture review): reader for this host's
/// **real** WireGuard peer-endpoint table — peer wg public key → the live NAT
/// mapping the kernel last received packets from. The `peers/endpoints`
/// handlers merge this as extra candidate evidence
/// ([`meshlet_domain::peer_endpoints_for_with_observed`]), strictly better
/// than the heartbeat "HTTP source IP + self-reported listen port" guess.
///
/// `Ok(empty)` is a legitimate "no live sessions" reading; `Err` means the
/// reading is unavailable (interface down, no privileges, dataplane off) and
/// the caller degrades to heartbeat-only candidates — a missing reading never
/// fails candidate distribution and never invents an endpoint.
pub type PeerEndpointsReader =
    Arc<dyn Fn(&str) -> Result<BTreeMap<String, SocketAddrV4>, String> + Send + Sync>;

/// Default reader: the data plane is not wired up, so there is no endpoint
/// table to read — an empty map, i.e. exactly the pre-read behaviour
/// (`[dataplane] enabled = false` never touches the kernel).
pub fn unconfigured_peer_endpoints_reader() -> PeerEndpointsReader {
    Arc::new(|_interface: &str| Ok(BTreeMap::new()))
}

/// Production reader (P1 ①): builds the platform `SystemBackend` bound to the
/// network's managed interface and reads the real endpoint table from it.
/// Installed by `main` only when `[dataplane] enabled = true`.
///
/// `network_id` → interface goes through [`crate::revision::network_dataplane`]
/// (net-1 keeps `wg0`, net-N → `mltN`), the same mapping the hub apply path
/// uses, so the read always names the interface that actually carries the
/// peers. A read error is returned as `Err` (the handler logs and degrades);
/// it never fabricates candidates.
pub fn system_peer_endpoints_reader(
    dataplane: meshlet_config::DataPlaneConfig,
) -> PeerEndpointsReader {
    Arc::new(move |network_id: &str| {
        let scoped = crate::revision::network_dataplane(&dataplane, network_id)?;
        let backend = meshlet_network::SystemBackend::new().with_interface(scoped.interface);
        backend
            .peer_endpoints_sync()
            .map_err(|error| error.to_string())
    })
}

#[derive(Debug)]
pub enum AgentApiError {
    Unauthorized,
    InvalidInput(String),
    NotFound(String),
    /// Server-side `[dataplane] enabled = false`: no dataplane plan is handed
    /// to agents (503, retryable — once the admin enables it, the plan is
    /// available).
    DataplaneNotConfigured(String),
    Internal(String),
}

impl IntoResponse for AgentApiError {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            AgentApiError::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                ErrorCode::Unauthorized,
                "valid agent token required".into(),
            ),
            AgentApiError::InvalidInput(m) => {
                (StatusCode::BAD_REQUEST, ErrorCode::ValidationFailed, m)
            }
            AgentApiError::NotFound(m) => (StatusCode::NOT_FOUND, ErrorCode::NotFound, m),
            AgentApiError::DataplaneNotConfigured(m) => (
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::DataplaneNotConfigured,
                m,
            ),
            AgentApiError::Internal(m) => {
                (StatusCode::INTERNAL_SERVER_ERROR, ErrorCode::Internal, m)
            }
        };
        (status, Json(ErrorResponse::new(code, message))).into_response()
    }
}

// ---------------------------------------------------------------------------
// Extractors (run only on matched routes; unknown paths stay 404)
// ---------------------------------------------------------------------------

/// Agent API authentication extractor: an invalid `Authorization: Bearer <agent_token>` always yields 401.
#[derive(Debug, Clone)]
pub struct AuthorizedAgent(pub DeviceId);

impl FromRequestParts<SharedAppState> for AuthorizedAgent {
    type Rejection = AgentApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &SharedAppState,
    ) -> Result<Self, Self::Rejection> {
        let Some(token) = bearer_token_from_headers(&parts.headers) else {
            return Err(AgentApiError::Unauthorized);
        };
        match state.agent_tokens.validate(&token).await {
            Ok(Some(device_id)) => Ok(AuthorizedAgent(device_id)),
            Ok(None) => Err(AgentApiError::Unauthorized),
            Err(e) => Err(AgentApiError::Internal(e.to_string())),
        }
    }
}

// ---------------------------------------------------------------------------
// Endpoints
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct HeartbeatRequest {
    /// Most recent handshake time read locally by the agent via `wg show`
    /// (ISO-8601); absent means it could not be obtained.
    pub last_handshake_at: Option<String>,
    /// Device-side dataplane measurement evidence (kernel readings + large
    /// packet probes, §7.5); absent means not reported.
    #[serde(default)]
    pub dataplane: Option<DataplaneEvidence>,
    /// §12 P2P direct-connect candidate endpoints (listen port + LAN
    /// addresses); absent means not reported / direct connect is off.
    #[serde(default)]
    pub direct: Option<DirectEndpointReport>,
    /// §12.3 link status report: this device's direct links to each peer
    /// (direct / direct_pending). Empty default = all-relay / legacy version
    /// that did not report; the hub keeps it in memory only, for the console
    /// to display P2P/relay.
    #[serde(default)]
    pub direct_links: Vec<DirectLinkStatus>,
    /// R-DIAG network diagnostics three snapshots (routing table / interfaces /
    /// wg readings); absent means not reported / collection failed. Same
    /// discipline as `direct_links`: the hub keeps it in memory only, and the
    /// console diagnostics page renders from it.
    #[serde(default)]
    pub diagnostics: Option<meshlet_network::NetworkDiagnostics>,
    /// The machine's real hostname (default alias source for SSH alias
    /// distribution); absent means a legacy agent that did not report. Same
    /// discipline as `direct_links`: the hub keeps it in memory only, and it
    /// is restored by the next heartbeat report.
    #[serde(default)]
    pub hostname: Option<String>,
    /// The agent's build version (e.g. `0.1.0+0692a71.20261204`); absent means
    /// an agent build that does not report one. Kept in memory only and handed
    /// to the other nodes of the network in the heartbeat response.
    #[serde(default)]
    pub agent_version: Option<String>,
    /// The node's OS identity and exposed remote-access services (SSH/RDP),
    /// registered in the hub's in-memory state and handed to other nodes with
    /// `PeerEndpoints`. Absent = legacy agent / not reported yet.
    #[serde(default)]
    pub host_info: Option<HostInfo>,
    /// NET-DIAG-4: the agent's offline netcheck ledger backlog (verdicts that
    /// accumulated while the machine could not reach the hub, oldest first).
    /// Each row is appended to the aggregation ledger with its ORIGINAL
    /// collection time, so the cross-device fault statistics see the outage
    /// window, not just the recovery heartbeat. Absent = a legacy agent that
    /// never records offline (or a hub older than the field, which strict
    /// deserialization rejects and the agent then stops sending).
    #[serde(default)]
    pub netcheck_backlog: Vec<meshlet_network::NetCheckVerdict>,
    /// Durable reports keyed by ID; an empty batch opts into the receipt protocol.
    #[serde(default)]
    pub netcheck_reports: Option<Vec<meshlet_network::NetCheckReport>>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct HeartbeatResponse {
    pub online_state: String,
    pub presence_source: String,
    pub last_seen_at: Option<String>,
    /// The hub's own build version, so every node learns it with the heartbeat
    /// it already sends (no extra request).
    pub server_version: String,
    /// Build version of every other Active node on this device's network
    /// ([`meshlet_domain::peer_versions_for`]); empty for a pending application.
    pub peers: Vec<meshlet_domain::PeerVersion>,
    /// Segment-local registry, independent of P2P availability. Missing for pending nodes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_directory: Option<meshlet_domain::ServiceDirectory>,
    /// IDs already in the ledger, including any idempotent retries.
    pub netcheck_ack: Vec<String>,
}

/// `POST /api/v1/agent/heartbeat`: records one agent report (+ optional
/// handshake time + §12 P2P direct-connect candidate endpoints) and returns
/// the current online determination (state + data source + last evidence time).
///
/// The observed source address (public candidate) comes from the connection
/// socket ([ConnectInfo], wired up on the serve side; tests inject it via
/// `request.extensions_mut().insert(ConnectInfo(..))`); the LAN addresses
/// reported in the request are enumerated by the agent itself. Candidates are
/// transient advisory data, kept in memory only.
#[utoipa::path(
    post,
    path = "/api/v1/agent/heartbeat",
    tag = "agent",
    responses(
        (status = 200, description = "Agent heartbeat", body = HeartbeatResponse)
    )
)]
pub(crate) async fn heartbeat_handler(
    State(state): State<SharedAppState>,
    AuthorizedAgent(device_id): AuthorizedAgent,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<HeartbeatRequest>,
) -> Result<Json<HeartbeatResponse>, AgentApiError> {
    if let Some(ts) = &req.last_handshake_at {
        if chrono::DateTime::parse_from_rfc3339(ts).is_err() {
            return Err(AgentApiError::InvalidInput(format!(
                "last_handshake_at {ts:?} is not an RFC 3339 timestamp"
            )));
        }
    }
    let now: Timestamp = service::now();
    // The heartbeat evidence timestamp is also persisted (§17.3): after a
    // restart presence is judged from the original evidence and never
    // fabricated as online (§12.4). Heartbeats from Pending registration
    // applications go through the `device_registrations` evidence channel
    // (there is no devices row before approval, §7.5 evidence is not lost).
    // P1 server scaling: resolve the owning network from a lock-free snapshot,
    // then serialize this network's heartbeat + SQLite presence write on its
    // per-network gate instead of the global `persist` mutex. The in-memory
    // update below is a short, zero-`.await` map update (no full-state clone
    // on the hottest agent path); `record_direct_state` /
    // `record_device_hostname` bump `ssh_inputs_epochs` only on real change.
    let network_id = {
        let mesh = state.mesh.snapshot();
        if let Some(device) = mesh.registry.find_by_id(&device_id) {
            device.network_id.0.clone()
        } else if let Some(reg) = mesh.registry.find_registration(&device_id) {
            reg.network_id.0.clone()
        } else {
            return Err(AgentApiError::NotFound(device_id.0.clone()));
        }
    };
    let _persist = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let (presence, network_id, device, peers) = {
        let mut guard = state.mesh.lock().unwrap();
        match service::record_agent_report(
            &mut guard,
            &device_id,
            req.last_handshake_at.clone(),
            req.dataplane.clone(),
            now.clone(),
        ) {
            Ok(presence) => {
                let device = guard
                    .registry
                    .find_by_id(&device_id)
                    .expect("report just recorded")
                    .clone();
                let network_id = device.network_id.to_string();
                // §12: direct-connect candidates are recorded only for registered devices (Pending has no tunnel and does not join the dataplane).
                service::record_direct_state(
                    &mut guard,
                    &device_id,
                    direct_observed_ip(&addr, &headers, &state.trusted_proxies),
                    req.direct.clone(),
                    req.direct_links.clone(),
                );
                // R-DIAG: network diagnostics snapshots follow the same discipline — recorded only for registered devices.
                service::record_diagnostics(&mut guard, &device_id, req.diagnostics.clone());
                // Default alias source for SSH alias distribution: the machine's real hostname (in-memory state).
                service::record_device_hostname(&mut guard, &device_id, req.hostname.clone());
                // Agent build version (in-memory state): handed back to the other nodes below.
                service::record_device_version(&mut guard, &device_id, req.agent_version.clone());
                service::record_host_info(&mut guard, &device_id, req.host_info.clone());
                let peers = meshlet_domain::peer_versions_for(
                    &device_id,
                    guard.registry.devices(),
                    &guard.device_versions,
                );
                (Some(presence), network_id, Some(device), peers)
            }
            Err(service::ServiceError::DeviceNotFound(_)) => {
                service::record_pending_agent_report(
                    &mut guard,
                    &device_id,
                    req.dataplane.clone(),
                    now.clone(),
                )
                .map_err(|e| match e {
                    service::ServiceError::DeviceNotFound(id) => AgentApiError::NotFound(id),
                    other => AgentApiError::Internal(other.to_string()),
                })?;
                let network_id = guard
                    .registry
                    .find_registration(&device_id)
                    .expect("just reported")
                    .network_id
                    .to_string();
                (None, network_id, None, Vec::new())
            }
            Err(other) => return Err(AgentApiError::Internal(other.to_string())),
        }
    };
    if let Some(device) = &device {
        crate::persist::update_device_presence(state.auth.pool(), device)
            .await
            .map_err(|e| AgentApiError::Internal(e.to_string()))?;
    } else {
        // Pending application: the evidence goes to device_registrations (the only evidence channel before approval).
        let evidence = req
            .dataplane
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| AgentApiError::Internal(e.to_string()))?;
        crate::persist::update_registration_report(
            state.auth.pool(),
            &device_id,
            &now,
            evidence.as_deref(),
        )
        .await
        .map_err(|e| AgentApiError::Internal(e.to_string()))?;
    }
    // Capture ordering under the heartbeat lock so slower writes cannot replace a newer snapshot.
    let netcheck_reported_at =
        chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
    drop(_persist);
    let netcheck_ack = if device.is_some() {
        store_heartbeat_netchecks(
            state.auth.pool(),
            &network_id,
            &device_id.0,
            &netcheck_reported_at,
            &req,
        )
        .await
    } else {
        Vec::new()
    };
    // Metrics (§17.2 agent heartbeat counter) + structured log (§17.1: device component event).
    state.metrics.record_agent_heartbeat();
    crate::op_log!(
        info,
        "agent",
        "heartbeat",
        &network_id,
        &device_id.0,
        crate::telemetry::NOT_APPLICABLE,
        crate::telemetry::ErrorCategory::None.as_str(),
        crate::telemetry::RESULT_OK
    );
    // A Pending application has no tunnel and does not join the dataplane:
    // `pending` is explicitly distinct from the three online states, so the
    // agent keeps backing off and retrying instead of treating it as a tunnel
    // fault.
    let (online_state, presence_source) = match presence {
        Some(presence) => (
            presence.state.as_str().to_string(),
            presence.source.as_str().to_string(),
        ),
        None => ("pending".to_string(), "registration".to_string()),
    };
    let service_directory = device.as_ref().and_then(|viewer| {
        let mesh = state.mesh.snapshot();
        service_directory_for(&mesh, viewer, &now)
    });
    Ok(Json(HeartbeatResponse {
        service_directory,
        online_state,
        presence_source,
        last_seen_at: Some(now),
        server_version: meshlet_domain::build_version().to_string(),
        peers,
        netcheck_ack,
    }))
}

fn service_directory_for(
    mesh: &service::MeshState,
    viewer: &meshlet_domain::Device,
    now: &str,
) -> Option<meshlet_domain::ServiceDirectory> {
    let current = mesh.registry.find_by_id(&viewer.id)?;
    let segment = crate::device_plan::segment_for(mesh, &current.network_id.0, current)?;
    if segment.status != meshlet_domain::SegmentStatus::Active {
        return None;
    }
    meshlet_domain::ServiceDirectory::for_device(
        current,
        segment.cidr,
        mesh.registry.devices(),
        &mesh.device_host_info,
        now,
        mesh.presence_thresholds.agent_window,
    )
}

async fn store_heartbeat_netchecks(
    pool: &sqlx::SqlitePool,
    network_id: &str,
    device_id: &str,
    now: &str,
    req: &HeartbeatRequest,
) -> Vec<String> {
    use meshlet_operations::persist::{NetCheckFindingRow, NetCheckRunDraft};

    let current = req
        .diagnostics
        .as_ref()
        .and_then(|diag| diag.netcheck.as_ref());
    if let Some(verdict) = current {
        if let Err(error) =
            crate::persist::upsert_current_netcheck(pool, network_id, device_id, verdict, now).await
        {
            tracing::warn!(%error, network_id, device_id, "current netcheck not persisted");
        }
    }

    const MAX_REPORTS: usize = 200;
    let reports: Vec<_> = match &req.netcheck_reports {
        Some(reports) => reports
            .iter()
            .take(MAX_REPORTS)
            .map(|report| (Some(report.id.as_str()), &report.verdict))
            .collect(),
        None => current
            .into_iter()
            .chain(req.netcheck_backlog.iter().take(MAX_REPORTS))
            .map(|verdict| (None, verdict))
            .collect(),
    };
    let findings: Vec<Vec<_>> = reports
        .iter()
        .map(|(_, verdict)| {
            verdict
                .findings
                .iter()
                .map(|finding| NetCheckFindingRow {
                    id: finding.id.clone(),
                    severity: finding.severity.as_str().to_string(),
                    title: finding.title.clone(),
                })
                .collect()
        })
        .collect();
    let runs: Vec<_> = reports
        .iter()
        .zip(&findings)
        .map(|(&(id, verdict), findings)| {
            (
                id,
                NetCheckRunDraft {
                    network_id,
                    device_id,
                    collected_at: verdict.collected_at.as_deref(),
                    overall: verdict.overall.as_str(),
                    score: verdict.score,
                    findings,
                    reported_at: now,
                },
            )
        })
        .collect();
    match crate::persist::insert_netcheck_runs(pool, &runs).await {
        Ok(()) => {
            // NET-STAB-01 bounded red line: bound this device's ledger window
            // after every batch (prune keeps the newest N, a no-op below the
            // cap), so a chatty device cannot grow `netcheck_runs` forever.
            if let Err(error) = crate::persist::prune_netcheck_runs(
                pool,
                network_id,
                crate::persist::NETCHECK_MAX_ROWS_PER_DEVICE,
            )
            .await
            {
                tracing::warn!(%error, network_id, device_id, "netcheck retention pass failed");
            }
            reports
                .into_iter()
                .filter_map(|(id, _)| id.map(str::to_owned))
                .collect()
        }
        Err(error) => {
            tracing::warn!(%error, network_id, device_id, "netcheck batch not persisted");
            Vec::new()
        }
    }
}

/// `GET /api/v1/agent/device/desired`: this device's desired dataplane plan.
///
/// Returns a [`meshlet_network::DevicePlan`] — a **structured configuration
/// object** (§16.4): the typed tunnel/routing/NAT plan + `desired_config_hash`.
/// The server **never** hands out Shell commands; the agent consumes typed
/// objects only and replays its local backend as needed. `private_key` in the
/// plan is always `null` (ADR-010: the private key never leaves the device;
/// the agent injects it locally).
///
/// When the server has `[dataplane] enabled = false` this returns 503 (the
/// plan becomes available once the admin enables it, and the agent may retry);
/// it never returns an empty plan — so the agent does not mistake "not
/// configured" for "already in effect".
#[utoipa::path(
    get,
    path = "/api/v1/agent/device/desired",
    tag = "agent",
    responses(
        (status = 200, description = "The desired device plan", body = meshlet_network::DevicePlan)
    )
)]
pub(crate) async fn desired_device_plan_handler(
    State(state): State<SharedAppState>,
    AuthorizedAgent(device_id): AuthorizedAgent,
) -> Result<Json<meshlet_network::DevicePlan>, AgentApiError> {
    // P1 server scaling: read-only endpoint — no global persist lock, no mesh
    // write lock. Work from an Arc snapshot and reuse the epoch-validated plan
    // cache (steady-state polls are O(1) lookups).
    let (cached_plan, network_id, device_public_key, guard) = {
        let guard = state.mesh.snapshot();
        let Some(device) = guard.registry.find_by_id(&device_id) else {
            // A pending-approval registration (ZeroTier-style bootstrap flow):
            // 404 semantics are the same as "plan does not exist" — before
            // approval it does not enter the desired config (migration 008
            // trade-off), the agent backs off and retries, and this endpoint
            // returns the plan once approved.
            if guard.registry.find_registration(&device_id).is_some() {
                return Err(AgentApiError::NotFound(format!(
                    "device {device_id} is pending approval: no desired plan until an operator \
                     approves the registration"
                )));
            }
            return Err(AgentApiError::NotFound(format!(
                "device {device_id} not found"
            )));
        };
        let network_id = device.network_id.to_string();
        if !state.dataplane.enabled {
            return Err(AgentApiError::DataplaneNotConfigured(
                "server dataplane is disabled: set [dataplane] enabled = true to distribute \
                 device plans"
                    .into(),
            ));
        }
        if !device.is_active() {
            return Err(AgentApiError::Unauthorized);
        }
        if !guard
            .ledger
            .current(&device.network_id)
            .is_some_and(|r| r.apply_status == meshlet_domain::ApplyStatus::Applied)
        {
            return Err(AgentApiError::DataplaneNotConfigured(
                "hub desired revision has not been applied".into(),
            ));
        }
        if !guard.deployments.contains_key(&network_id) {
            return Err(AgentApiError::DataplaneNotConfigured(
                "hub recovery has not yet confirmed this network".into(),
            ));
        }
        let hub_public_key = crate::device_plan::hub_public_key(&state.dataplane)
            .map_err(AgentApiError::Internal)?;
        let plan = state
            .plan_cache
            .get_or_build(
                &guard,
                &network_id,
                &device_id,
                crate::plan_cache::PlanBuildContext {
                    dataplane: &state.dataplane,
                    tunnel_mtu: state.tunnel_mtu,
                    hub_public_key: &hub_public_key,
                    ssh_distribute: state.ssh_config.as_ref(),
                },
            )
            .map_err(AgentApiError::Internal)?;
        (plan, network_id, device.public_key.clone(), guard)
    };
    // ADR-018 §6.2: mint per-device TCP fallback tickets *after* the plan
    // cache lookup so cached plans never hand out expired tickets, and the
    // cached `desired_config_hash` stays stable across hourly ticket rotation.
    let mut plan = (*cached_plan).clone();
    crate::device_plan::attach_relay_tcp_paths(&guard, &network_id, &device_public_key, &mut plan)
        .map_err(AgentApiError::Internal)?;
    crate::op_log!(
        info,
        "agent",
        "desired_plan",
        &network_id,
        &device_id.0,
        crate::telemetry::NOT_APPLICABLE,
        crate::telemetry::ErrorCategory::None.as_str(),
        crate::telemetry::RESULT_OK
    );
    Ok(Json(plan))
}

/// `GET /api/v1/networks/{network_id}/peers/endpoints`: the list of peer
/// candidate endpoints this device can connect to directly (§12 P2P).
///
/// - Credential: agent device Bearer (the same authentication boundary as
///   heartbeat/plan);
/// - Returns the [`meshlet_domain::peer_endpoints_for`] result: excludes self,
///   non-Active peers, peers that have not reported candidates, and peers
///   outside this device's routable segment; deterministic ordering by
///   device_id;
/// - The same segment rule as peer AllowedIPs: a segmented network takes its
///   own segment prefix, a single-segment network takes the whole overlay
///   (`device_plan::segment_for` is reused).
#[utoipa::path(
    get,
    path = "/api/v1/networks/{network_id}/peers/endpoints",
    tag = "agent",
    params(
        ("network_id" = String, Path, description = "network_id"),
    ),
    responses(
        (status = 200, description = "Peer endpoints for a network", body = PeerEndpoints)
    )
)]
pub(crate) async fn peers_endpoints_handler(
    State(state): State<SharedAppState>,
    AuthorizedAgent(device_id): AuthorizedAgent,
    Path(network_id): Path<String>,
) -> Result<Json<Vec<PeerEndpoints>>, AgentApiError> {
    // P1 server scaling: read-only snapshot — the kernel WG read below runs
    // without holding the mesh lock or the global persist lock.
    let guard = state.mesh.snapshot();
    let Some(device) = guard.registry.find_by_id(&device_id) else {
        // Pending-approval registration: no endpoints before approval (no tunnel, no dataplane).
        if guard.registry.find_registration(&device_id).is_some() {
            return Err(AgentApiError::NotFound(format!(
                "device {device_id} is pending approval: no endpoints until approved"
            )));
        }
        return Err(AgentApiError::NotFound(format!(
            "device {device_id} not found"
        )));
    };
    if device.network_id.to_string() != network_id {
        return Err(AgentApiError::NotFound(format!(
            "network {network_id} does not own device {device_id}"
        )));
    }
    if !device.is_active() {
        return Err(AgentApiError::NotFound(format!(
            "device {device_id} is not active"
        )));
    }
    let Some(source_segment) = crate::device_plan::segment_for(&guard, &network_id, device) else {
        return Err(AgentApiError::Internal(format!(
            "device {device_id} has no segment assignment"
        )));
    };
    // P1 打洞引擎弱 ①: merge the hub's real WG endpoint read-back as extra
    // candidate evidence. A failed/absent reading degrades to heartbeat-only
    // candidates (logged, distribution never fails on missing evidence).
    let observed = observed_peer_endpoints(&state, &network_id);
    let hosts = current_hosts(&guard, device);
    let peers = meshlet_domain::peer_endpoints_for_with_hosts(
        source_segment.cidr,
        &device_id,
        guard.registry.devices(),
        &guard.direct_states,
        &observed,
        &hosts,
    );
    Ok(Json(peers))
}

/// Recheck the owner of one source IP before dialing a proxy upstream. IPs can
/// change hands between heartbeats. This read never returns service metadata.
#[utoipa::path(
    get, path = "/api/v1/agent/device/service-peers/{ip}", tag = "agent",
    params(("ip" = String, Path, description = "Source overlay IPv4")),
    responses((status = 200, description = "Current same-segment peer", body = meshlet_domain::ServicePeer))
)]
pub(crate) async fn service_peer_handler(
    State(state): State<SharedAppState>,
    AuthorizedAgent(device_id): AuthorizedAgent,
    Path(ip): Path<std::net::Ipv4Addr>,
) -> Result<Json<meshlet_domain::ServicePeer>, AgentApiError> {
    let mesh = state.mesh.snapshot();
    let missing = || AgentApiError::NotFound("no active service peer".into());
    let viewer = mesh.registry.find_by_id(&device_id).ok_or_else(missing)?;
    let scope = crate::device_plan::segment_for(&mesh, &viewer.network_id.0, viewer)
        .filter(|s| s.status == meshlet_domain::SegmentStatus::Active)
        .ok_or_else(missing)?;
    let mut candidates = mesh
        .registry
        .devices()
        .iter()
        .filter(|d| d.is_active() && d.virtual_ipv4 == ip && d.network_id == viewer.network_id);
    let peer = candidates.next().ok_or_else(missing)?;
    if candidates.next().is_some() {
        return Err(missing());
    }
    if !viewer.is_active()
        || !scope.cidr.contains(viewer.virtual_ipv4)
        || !scope.cidr.contains(ip)
        || viewer.id == peer.id
        || peer.segment_id != viewer.segment_id
    {
        return Err(missing());
    }
    Ok(Json(meshlet_domain::ServicePeer::from(peer)))
}

/// `GET /api/v1/agent/device/peers/endpoints`: the list of peer candidate
/// endpoints this device can connect to directly (§12 P2P, agent view).
///
/// The same aggregation as [`peers_endpoints_handler`], but without a network
/// ID path parameter — the agent credential itself is the identity, and the
/// network is resolved from the device record (the same rule as
/// `desired_device_plan_handler`). The agent can therefore fetch candidates
/// without knowing the network ID.
#[utoipa::path(
    get,
    path = "/api/v1/agent/device/peers/endpoints",
    tag = "agent",
    responses(
        (status = 200, description = "Peer endpoints for this agent", body = PeerEndpoints)
    )
)]
pub(crate) async fn agent_peers_endpoints_handler(
    State(state): State<SharedAppState>,
    AuthorizedAgent(device_id): AuthorizedAgent,
) -> Result<Json<Vec<PeerEndpoints>>, AgentApiError> {
    let guard = state.mesh.snapshot();
    let Some(device) = guard.registry.find_by_id(&device_id) else {
        if guard.registry.find_registration(&device_id).is_some() {
            return Err(AgentApiError::NotFound(format!(
                "device {device_id} is pending approval: no endpoints until approved"
            )));
        }
        return Err(AgentApiError::NotFound(format!(
            "device {device_id} not found"
        )));
    };
    if !device.is_active() {
        return Err(AgentApiError::NotFound(format!(
            "device {device_id} is not active"
        )));
    }
    let network_id = device.network_id.to_string();
    let Some(source_segment) = crate::device_plan::segment_for(&guard, &network_id, device) else {
        return Err(AgentApiError::Internal(format!(
            "device {device_id} has no segment assignment"
        )));
    };
    // P1 打洞引擎弱 ①: same real-endpoint merge as [`peers_endpoints_handler`].
    let observed = observed_peer_endpoints(&state, &network_id);
    let hosts = current_hosts(&guard, device);
    let peers = meshlet_domain::peer_endpoints_for_with_hosts(
        source_segment.cidr,
        &device_id,
        guard.registry.devices(),
        &guard.direct_states,
        &observed,
        &hosts,
    );
    Ok(Json(peers))
}

/// The legacy endpoints surface must not leak expired or cross-segment entries.
fn current_hosts(
    mesh: &service::MeshState,
    viewer: &meshlet_domain::Device,
) -> BTreeMap<DeviceId, HostInfo> {
    service_directory_for(mesh, viewer, &service::now())
        .into_iter()
        .flat_map(|dir| dir.peers)
        .filter_map(|p| Some((p.device_id, p.host_info?)))
        .collect()
}

/// Read this hub's real WG peer-endpoint table for one network (P1 ①): the
/// injected reader builds the platform backend on the network's managed
/// interface and returns `key -> SocketAddrV4`. Any failure (dataplane off /
/// interface down / no privileges) logs once and yields an empty map — a
/// missing reading degrades to heartbeat-only candidates and never fails the
/// distribution. Called on an `Arc<MeshState>` snapshot (no mesh lock held).
fn observed_peer_endpoints(
    state: &SharedAppState,
    network_id: &str,
) -> BTreeMap<String, SocketAddrV4> {
    match (state.peer_endpoints_reader)(network_id) {
        Ok(map) => map,
        Err(error) => {
            tracing::debug!(
                %error,
                network_id,
                "real WG peer endpoint read unavailable; distributing heartbeat-only candidates"
            );
            BTreeMap::new()
        }
    }
}
