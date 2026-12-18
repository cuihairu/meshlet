//! ADR-018 standalone relay-agent control-plane API.
//!
//! - **Scoped credentials**: a relay authenticates with `Authorization: Bearer
//!   mlr_...` (Network Admin issues/revokes via `/networks/{id}/relays/{rid}/tokens`).
//!   Only the SHA-256 digest is stored (§11.3); the raw token is returned once.
//!   A relay token can only pull its own relay's plan and post its own receipt —
//!   it is not a user session and carries no console/task permissions.
//! - **Plan**: `GET /api/v1/agent/relay/desired` returns the structured
//!   [`RelayPlan`] (relay↔relay backbone + homed/backup device peers, never any
//!   private key, §16.4 / ADR-010).
//! - **Receipts**: `POST /api/v1/agent/relay/applied` validates the receipt
//!   against the current plan hash and records `relay_deployments` (including
//!   per-peer kernel handshake ages), so the Controller observes relay
//!   convergence without operating the relay host's kernel.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use meshlet_domain::auth::rbac::NetworkRole;
use meshlet_domain::generate_token;
use meshlet_domain::networking::relay::{
    compute_relay_plan, RelayApplyReceipt, RelayDeviceInput, RelayPlan, RelayPlanInputs,
    RelayStatus, RelayTransportIngress, RelayUdpProbeTarget, TransportProtocol,
};
use meshlet_domain::{token_hash, NetworkId, RouteMode};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::agent::{bearer_token_from_headers, AgentApiError};
use crate::auth::{AuthenticatedUser, CsrfHeader, SharedAppState, WriteUser};
use crate::service::{self, ServiceError};

/// Raw prefix of a standalone relay-agent Bearer token (`mlr_` + 64 hex).
pub const RELAY_TOKEN_PREFIX: &str = "mlr_";

// ---------------------------------------------------------------------------
// Scoped relay credential extractor
// ---------------------------------------------------------------------------

/// Authenticated standalone relay identity (from `relay_tokens`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedRelay {
    pub relay_id: String,
    pub network_id: String,
}

impl FromRequestParts<SharedAppState> for AuthorizedRelay {
    type Rejection = AgentApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &SharedAppState,
    ) -> Result<Self, Self::Rejection> {
        let raw = bearer_token_from_headers(&parts.headers)
            .filter(|t| t.starts_with(RELAY_TOKEN_PREFIX))
            .ok_or(AgentApiError::Unauthorized)?;
        let row = sqlx::query(
            "SELECT relay_id, network_id FROM relay_tokens WHERE token_hash = ? AND revoked_at IS NULL",
        )
        .bind(token_hash(&raw))
        .fetch_optional(state.auth.pool())
        .await
        .map_err(|e| AgentApiError::Internal(e.to_string()))?
        .ok_or(AgentApiError::Unauthorized)?;
        let relay_id: String = row.get("relay_id");
        let network_id: String = row.get("network_id");
        // A deleted relay (or one removed from the snapshot) immediately loses
        // access even if a hand-edited DB left a token row behind.
        let exists = state
            .mesh
            .snapshot()
            .relays(&network_id)
            .iter()
            .any(|r| r.id == relay_id);
        if !exists {
            return Err(AgentApiError::Unauthorized);
        }
        Ok(Self {
            relay_id,
            network_id,
        })
    }
}

// ---------------------------------------------------------------------------
// Admin token management + status view
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RelayTokenIssued {
    pub relay_id: String,
    /// Raw Bearer token (`mlr_...`) — shown exactly once, never stored.
    pub token: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RelayDeploymentView {
    pub relay_id: String,
    pub network_id: String,
    pub revision: u64,
    pub plan_hash: String,
    pub applied_at: String,
    pub last_seen_at: String,
    pub error: Option<String>,
    /// Peer WireGuard public key → latest handshake age in seconds (as last
    /// reported by the relay-agent; missing = never handshook).
    pub peer_handshakes: BTreeMap<String, u64>,
}

/// `POST /api/v1/networks/{network_id}/relays/{relay_id}/tokens` (Network Admin+).
#[utoipa::path(
    post,
    path = "/api/v1/networks/{network_id}/relays/{relay_id}/tokens",
    tag = "relays",
    params(
        ("network_id" = String, Path, description = "network_id"),
        ("relay_id" = String, Path, description = "relay_id"),
    ),
    responses((status = 201, description = "Relay token issued (raw token shown once)", body = RelayTokenIssued))
)]
pub(crate) async fn issue_relay_token_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    Path((network_id, relay_id)): Path<(String, String)>,
) -> Result<(StatusCode, Json<RelayTokenIssued>), ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    let _net_guard = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let mesh = state.mesh.snapshot();
    service::require_network(&mesh, &network_id)?;
    if !mesh.relays(&network_id).iter().any(|r| r.id == relay_id) {
        return Err(ServiceError::NetworkNotFound(format!("relay {relay_id}")));
    }
    let now = service::now();
    let raw = format!("{RELAY_TOKEN_PREFIX}{}", generate_token());
    sqlx::query(
        "INSERT INTO relay_tokens (token_hash, relay_id, network_id, created_at) VALUES (?, ?, ?, ?)",
    )
    .bind(token_hash(&raw))
    .bind(&relay_id)
    .bind(&network_id)
    .bind(now.as_str())
    .execute(state.auth.pool())
    .await
    .map_err(|e| ServiceError::Internal(e.to_string()))?;
    crate::audit::record_or_fail(
        &state,
        Some(&user_id.0),
        "relay.token.issue",
        "relay",
        Some(&relay_id),
        Some(serde_json::json!({ "network_id": network_id })),
    )
    .await
    .map_err(|e| ServiceError::Internal(e.to_string()))?;
    Ok((
        StatusCode::CREATED,
        Json(RelayTokenIssued {
            relay_id,
            token: raw,
            created_at: now,
        }),
    ))
}

/// `DELETE /api/v1/networks/{network_id}/relays/{relay_id}/tokens` (Network Admin+):
/// revokes every active token of the relay immediately.
#[utoipa::path(
    delete,
    path = "/api/v1/networks/{network_id}/relays/{relay_id}/tokens",
    tag = "relays",
    params(
        ("network_id" = String, Path, description = "network_id"),
        ("relay_id" = String, Path, description = "relay_id"),
    ),
    responses((status = 204, description = "All relay tokens revoked"))
)]
pub(crate) async fn revoke_relay_tokens_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    Path((network_id, relay_id)): Path<(String, String)>,
) -> Result<StatusCode, ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    let now = service::now();
    sqlx::query(
        "UPDATE relay_tokens SET revoked_at = ? WHERE relay_id = ? AND network_id = ? AND revoked_at IS NULL",
    )
    .bind(now.as_str())
    .bind(&relay_id)
    .bind(&network_id)
    .execute(state.auth.pool())
    .await
    .map_err(|e| ServiceError::Internal(e.to_string()))?;
    crate::audit::record_or_fail(
        &state,
        Some(&user_id.0),
        "relay.token.revoke",
        "relay",
        Some(&relay_id),
        Some(serde_json::json!({ "network_id": network_id })),
    )
    .await
    .map_err(|e| ServiceError::Internal(e.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/v1/networks/{network_id}/relays/{relay_id}/status` (Network Viewer+).
#[utoipa::path(
    get,
    path = "/api/v1/networks/{network_id}/relays/{relay_id}/status",
    tag = "relays",
    params(
        ("network_id" = String, Path, description = "network_id"),
        ("relay_id" = String, Path, description = "relay_id"),
    ),
    responses((status = 200, description = "Latest relay-agent deployment receipt", body = RelayDeploymentView))
)]
pub(crate) async fn relay_status_handler(
    State(state): State<SharedAppState>,
    AuthenticatedUser(user_id): AuthenticatedUser,
    Path((network_id, relay_id)): Path<(String, String)>,
) -> Result<Json<RelayDeploymentView>, ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Viewer)
        .await?;
    let row = sqlx::query(
        "SELECT relay_id, network_id, revision, plan_hash, applied_at, last_seen_at, error, peer_handshakes \
         FROM relay_deployments WHERE relay_id = ? AND network_id = ?",
    )
    .bind(&relay_id)
    .bind(&network_id)
    .fetch_optional(state.auth.pool())
    .await
    .map_err(|e| ServiceError::Internal(e.to_string()))?
    .ok_or_else(|| {
        ServiceError::NetworkNotFound(format!("relay {relay_id} has not reported yet"))
    })?;
    let handshakes_raw: String = row.get("peer_handshakes");
    let peer_handshakes = serde_json::from_str(&handshakes_raw)
        .map_err(|e| ServiceError::Internal(format!("decode relay handshakes: {e}")))?;
    let revision: i64 = row.get("revision");
    Ok(Json(RelayDeploymentView {
        relay_id: row.get("relay_id"),
        network_id: row.get("network_id"),
        revision: u64::try_from(revision).unwrap_or(0),
        plan_hash: row.get("plan_hash"),
        applied_at: row.get("applied_at"),
        last_seen_at: row.get("last_seen_at"),
        error: row.get("error"),
        peer_handshakes,
    }))
}

// ---------------------------------------------------------------------------
// Relay-agent plan pull + receipt
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RelayDesiredQuery {
    /// Optional carrier override (`wg_udp` / `tls_443`) selected by the
    /// relay-agent's local `decide_transport_fallback` state machine.
    pub transport: Option<String>,
}

/// Build the **secret-free** [`RelayPlan`] for `(network_id, relay_id)` from a
/// lock-free mesh snapshot — the exact inputs covered by
/// `desired_config_hash` (backbone + device peers + revision + topology).
///
/// This is the unit cached by [`crate::plan_cache::RelayPlanCache`] (key =
/// `(network_id, relay_id, transport_override)`, validity = `network_epoch`).
/// Agent secrets are never part of it: `attach_relay_secrets` grafts
/// `transport_ingress` / `path_tickets` / `udp_probe_targets` /
/// `peer_transports` on **after** the cache lookup, so a hit can never serve
/// an expired path ticket and the hash is byte-identical with or without them
/// (those four fields are excluded from `meshlet-relay-plan-v1`).
pub(crate) fn build_secret_free_relay_plan(
    mesh: &meshlet_operations::MeshState,
    tunnel_mtu: Option<u32>,
    network_id: &str,
    relay_id: &str,
    transport_override: Option<TransportProtocol>,
) -> Result<RelayPlan, AgentApiError> {
    let network = mesh
        .network_row(network_id)
        .ok_or_else(|| AgentApiError::NotFound(format!("network {network_id} not found")))?;
    let relays = mesh.relays(network_id);
    let self_relay = relays
        .iter()
        .find(|r| r.id == relay_id)
        .ok_or_else(|| AgentApiError::NotFound(format!("relay {relay_id} not found")))?;
    let listen_port = self_relay
        .select_connector(Some(TransportProtocol::WgUdp))
        .map(|c| c.port)
        .unwrap_or(51820);
    // Must match `device_plan::relay_plan_peers`'s primary choice for devices
    // that have not been explicitly assigned via `assign-home` yet.
    let primary_relay_id = relays
        .iter()
        .find(|r| {
            r.status == RelayStatus::Active
                && r.select_connector(Some(TransportProtocol::WgUdp)).is_some()
        })
        .map(|r| r.id.as_str());

    let aliases = mesh.aliases.get(network_id);
    let mut devices = Vec::new();
    for dev in mesh
        .registry
        .devices()
        .iter()
        .filter(|d| d.network_id.0 == network_id)
    {
        let mut published = Vec::new();
        for route in mesh
            .lan_routes
            .get(network_id)
            .into_iter()
            .flatten()
            .filter(|r| r.gateway_device_id == dev.id)
        {
            match route.route_mode {
                RouteMode::Direct => published.push(route.destination_cidr),
                RouteMode::Alias => {
                    for alias in aliases
                        .into_iter()
                        .flatten()
                        .filter(|a| a.lan_route_id == route.id)
                    {
                        published.push(alias.alias_cidr);
                    }
                }
            }
        }
        published.sort_by_key(|c| (u32::from(c.network()), c.prefix_len()));
        published.dedup();
        devices.push(RelayDeviceInput {
            device_id: dev.id.0.clone(),
            public_key: dev.public_key.clone(),
            overlay_address: dev.virtual_ipv4,
            is_active: dev.is_active(),
            published_prefixes: published,
        });
    }
    devices.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let home_assignments: Vec<meshlet_domain::networking::relay::HomeRelayAssignment> = mesh
        .home_relays
        .get(network_id)
        .map(|m| m.values().cloned().collect())
        .unwrap_or_default();
    let revision = mesh
        .ledger
        .current(&NetworkId(network_id.to_string()))
        .map(|r| r.revision)
        .unwrap_or(0);

    compute_relay_plan(
        self_relay,
        relays,
        RelayPlanInputs {
            network_id,
            revision,
            overlay_cidr: network.overlay_cidr,
            full_tunnel: network.full_tunnel,
            listen_port,
            mtu: tunnel_mtu,
            primary_relay_id,
            devices: &devices,
            home_assignments: &home_assignments,
            transport_override,
            transport_ingress: None,
            path_tickets: BTreeMap::new(),
            udp_probe_targets: BTreeMap::new(),
            peer_transports: BTreeMap::new(),
        },
    )
    .map_err(|e| AgentApiError::Internal(format!("build relay plan: {e}")))
}

/// Attach the owning relay's agent secrets to a (possibly cached)
/// secret-free [`RelayPlan`]: its TLS-443 ingress HMAC key, freshly minted
/// path tickets for TCP-capable peers, `wg_udp` recovery-probe targets and
/// per-peer TCP carrier capabilities.
///
/// Runs **after** [`crate::plan_cache::RelayPlanCache`] lookup on
/// `GET /agent/relay/desired` so tickets are minted fresh on every pull (a
/// cached plan never hands out an expired ticket) and the cached
/// `desired_config_hash` never rotates with ticket TTL.
fn attach_relay_secrets(
    mesh: &meshlet_operations::MeshState,
    auth: &AuthorizedRelay,
    plan: &mut RelayPlan,
) -> Result<(), AgentApiError> {
    let relays = mesh.relays(&auth.network_id);
    let Some(self_relay) = relays.iter().find(|r| r.id == auth.relay_id) else {
        return Err(AgentApiError::NotFound(format!(
            "relay {} not found",
            auth.relay_id
        )));
    };
    plan.transport_ingress =
        mesh.relay_ingress_key(&auth.relay_id)
            .map(|k| RelayTransportIngress {
                hmac_key_hex: k.to_string(),
            });
    plan.path_tickets.clear();
    plan.udp_probe_targets.clear();
    plan.peer_transports.clear();
    let now_unix = chrono::Utc::now().timestamp();
    let expires = now_unix.saturating_add(meshlet_transport::MAX_TICKET_TTL_SECS);
    for peer in relays.iter().filter(|r| r.id != auth.relay_id) {
        if let Some(udp) = peer.select_connector(Some(TransportProtocol::WgUdp)) {
            plan.udp_probe_targets.insert(
                peer.public_key.clone(),
                RelayUdpProbeTarget {
                    relay_id: peer.id.clone(),
                    endpoint: udp.authority(),
                },
            );
        }
        // Preference order matches `decide_transport_fallback`: WSS first
        // (works behind HTTP-aware middleboxes), then raw TLS-443.
        let mut tcp = Vec::new();
        if peer
            .select_connector(Some(TransportProtocol::Wss))
            .is_some()
        {
            tcp.push(TransportProtocol::Wss);
        }
        if peer
            .select_connector(Some(TransportProtocol::Tls443))
            .is_some()
        {
            tcp.push(TransportProtocol::Tls443);
        }
        if tcp.is_empty() {
            continue;
        }
        let Some(key_hex) = mesh.relay_ingress_key(&peer.id) else {
            continue;
        };
        let key = meshlet_transport::decode_hmac_key(key_hex)
            .map_err(|e| AgentApiError::Internal(format!("relay ingress key: {e}")))?;
        let ticket =
            meshlet_transport::mint_ticket(&key, &peer.id, &self_relay.public_key, expires)
                .map_err(|e| AgentApiError::Internal(format!("mint relay path ticket: {e}")))?;
        plan.path_tickets.insert(peer.public_key.clone(), ticket);
        plan.peer_transports.insert(peer.public_key.clone(), tcp);
    }
    Ok(())
}

/// `GET /api/v1/agent/relay/desired`: standalone relay-agent plan pull.
#[utoipa::path(
    get,
    path = "/api/v1/agent/relay/desired",
    tag = "relays",
    params(("transport" = Option<String>, Query, description = "Optional carrier override (wg_udp / tls_443)")),
    responses((status = 200, description = "Structured relay dataplane plan (no WireGuard private key)", body = RelayPlan))
)]
pub(crate) async fn relay_desired_handler(
    State(state): State<SharedAppState>,
    auth: AuthorizedRelay,
    Query(query): Query<RelayDesiredQuery>,
) -> Result<Json<RelayPlan>, AgentApiError> {
    let transport_override = match query.transport.as_deref() {
        Some(raw) => Some(
            TransportProtocol::parse(raw)
                .ok_or_else(|| AgentApiError::InvalidInput(format!("unknown transport {raw:?}")))?,
        ),
        None => None,
    };
    let mesh = state.mesh.snapshot();
    // Version-keyed cache lookup first; agent secrets (ingress key + freshly
    // minted path tickets + probe targets + peer carriers) are attached after
    // the hit so tickets never go stale and the cached hash never rotates.
    let mut plan = (*state.relay_plan_cache.get_or_build(
        &mesh,
        &auth.network_id,
        &auth.relay_id,
        transport_override,
        state.tunnel_mtu,
    )?)
    .clone();
    attach_relay_secrets(&mesh, &auth, &mut plan)?;
    Ok(Json(plan))
}

/// `POST /api/v1/agent/relay/applied`: standalone relay-agent apply receipt +
/// kernel handshake evidence.
#[utoipa::path(
    post,
    path = "/api/v1/agent/relay/applied",
    tag = "relays",
    responses((status = 204, description = "Relay receipt recorded"))
)]
pub(crate) async fn relay_applied_handler(
    State(state): State<SharedAppState>,
    auth: AuthorizedRelay,
    Json(receipt): Json<RelayApplyReceipt>,
) -> Result<StatusCode, AgentApiError> {
    if receipt.error.as_ref().is_some_and(|e| e.len() > 4096) {
        return Err(AgentApiError::InvalidInput(
            "relay apply error exceeds 4096 bytes".into(),
        ));
    }
    if receipt.peer_handshakes.len() > 4096 {
        return Err(AgentApiError::InvalidInput(
            "relay peer_handshakes exceeds 4096 entries".into(),
        ));
    }
    let mesh = state.mesh.snapshot();
    // Receipt validation compares against the same cached secret-free plan the
    // agent pulled: the four secret fields are excluded from
    // `desired_config_hash`, so validating without them is exact.
    let current = state.relay_plan_cache.get_or_build(
        &mesh,
        &auth.network_id,
        &auth.relay_id,
        receipt.transport,
        state.tunnel_mtu,
    )?;
    if current.revision != receipt.revision || current.desired_config_hash != receipt.plan_hash {
        return Err(AgentApiError::InvalidInput(
            "stale relay receipt: plan revision/hash does not match current desired plan".into(),
        ));
    }
    let now = service::now();
    let handshakes_json = serde_json::to_string(&receipt.peer_handshakes)
        .map_err(|e| AgentApiError::Internal(e.to_string()))?;
    let applied_at = if receipt.error.is_none() {
        now.clone()
    } else {
        sqlx::query_scalar::<_, String>(
            "SELECT applied_at FROM relay_deployments WHERE relay_id = ?",
        )
        .bind(&auth.relay_id)
        .fetch_optional(state.auth.pool())
        .await
        .map_err(|e| AgentApiError::Internal(e.to_string()))?
        .unwrap_or_else(|| now.clone())
    };
    sqlx::query(
        "INSERT INTO relay_deployments \
         (relay_id, network_id, revision, plan_hash, applied_at, last_seen_at, error, peer_handshakes) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT (relay_id) DO UPDATE SET revision = excluded.revision, plan_hash = excluded.plan_hash, \
         applied_at = excluded.applied_at, last_seen_at = excluded.last_seen_at, error = excluded.error, \
         peer_handshakes = excluded.peer_handshakes",
    )
    .bind(&auth.relay_id)
    .bind(&auth.network_id)
    .bind(receipt.revision as i64)
    .bind(&receipt.plan_hash)
    .bind(&applied_at)
    .bind(&now)
    .bind(&receipt.error)
    .bind(&handshakes_json)
    .execute(state.auth.pool())
    .await
    .map_err(|e| AgentApiError::Internal(e.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

/// Extra routes merged into the server router (also re-exported for tests).
pub fn routes() -> Router<Arc<crate::auth::AppState>> {
    Router::new()
        .route(
            "/api/v1/networks/{network_id}/relays/{relay_id}/tokens",
            post(issue_relay_token_handler).delete(revoke_relay_tokens_handler),
        )
        .route(
            "/api/v1/networks/{network_id}/relays/{relay_id}/status",
            get(relay_status_handler),
        )
        .route("/api/v1/agent/relay/desired", get(relay_desired_handler))
        .route("/api/v1/agent/relay/applied", post(relay_applied_handler))
}
