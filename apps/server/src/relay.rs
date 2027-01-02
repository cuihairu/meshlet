//! ADR-018: Relay / Connector CRUD, sticky home-relay assignment and
//! Controller-computed backbone full-mesh plans.
//!
//! Single-hub deployments are the one-relay case; no existing hub endpoint or
//! device plan is altered by these endpoints. Every route enforces ADR-016
//! network roles (`Viewer` read / `Admin` mutate).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use meshlet_domain::auth::rbac::NetworkRole;
use meshlet_domain::cidr::Ipv4Cidr;
use meshlet_domain::generate_token;
use meshlet_domain::networking::relay::{
    compute_backbone_plan, plan_home_assignments, Connector, HomeRelayAssignment, RelayError,
    RelayNode, RelayStatus, TransportProtocol,
};
use serde::{Deserialize, Serialize};

use crate::auth::{AuthenticatedUser, CsrfHeader, SharedAppState, WriteUser};
use crate::service::{self, ServiceError};

#[derive(Debug, thiserror::Error)]
enum RelayStoreError {
    #[error(transparent)]
    Domain(#[from] RelayError),
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
}

fn map_err(e: RelayStoreError) -> ServiceError {
    match e {
        RelayStoreError::Domain(err) => ServiceError::InvalidInput(err.to_string()),
        RelayStoreError::Db(err) => {
            if err.to_string().contains("UNIQUE constraint failed") {
                ServiceError::Conflict(
                    "duplicate relay name, public key, overlay address, or connector".into(),
                )
            } else if err.to_string().contains("FOREIGN KEY constraint failed") {
                ServiceError::InvalidInput(
                    "referenced network, relay, or device does not exist".into(),
                )
            } else {
                ServiceError::Internal(err.to_string())
            }
        }
    }
}

// Keep NotFound mapping on the shared ServiceError shape without adding a
// catch-all variant: relays reuse `NetworkNotFound`? No — use InvalidInput
// only for validation; define a small helper below.

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RelayView {
    pub id: String,
    pub network_id: String,
    pub name: String,
    pub public_key: String,
    pub overlay_address: String,
    pub status: RelayStatus,
    pub connectors: Vec<Connector>,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ConnectorInput {
    pub transport: TransportProtocol,
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CreateRelayRequest {
    pub name: String,
    pub public_key: String,
    pub overlay_address: String,
    #[serde(default)]
    pub status: Option<RelayStatus>,
    pub connectors: Vec<ConnectorInput>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct BackboneQuery {
    /// Optional carrier override (`wg_udp` / `quic` / `wss` / `tls_443`).
    pub transport: Option<String>,
    #[serde(default = "default_revision")]
    pub revision: u64,
    #[serde(default = "default_port")]
    pub listen_port: u16,
}

fn default_revision() -> u64 {
    1
}
fn default_port() -> u16 {
    51820
}

async fn load_relays(
    pool: &sqlx::SqlitePool,
    network_id: &str,
) -> Result<Vec<RelayNode>, RelayStoreError> {
    let rows = sqlx::query(
        "SELECT id, network_id, name, public_key, overlay_address, status, created_at \
         FROM relays WHERE network_id = ? ORDER BY created_at, id",
    )
    .bind(network_id)
    .fetch_all(pool)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        use sqlx::Row;
        let id: String = r.get("id");
        let overlay: String = r.get("overlay_address");
        let status: String = r.get("status");
        let conn_rows = sqlx::query(
            "SELECT id, transport, host, port FROM relay_connectors WHERE relay_id = ? ORDER BY id",
        )
        .bind(&id)
        .fetch_all(pool)
        .await?;
        let connectors = conn_rows
            .into_iter()
            .filter_map(|c| {
                use sqlx::Row;
                let t: String = c.get("transport");
                let port: i64 = c.get("port");
                Some(Connector {
                    id: c.get("id"),
                    transport: TransportProtocol::parse(&t)?,
                    host: c.get("host"),
                    port: u16::try_from(port).ok()?,
                })
            })
            .collect();
        out.push(RelayNode {
            id,
            network_id: r.get("network_id"),
            name: r.get("name"),
            public_key: r.get("public_key"),
            overlay_address: overlay
                .parse::<Ipv4Addr>()
                .map_err(|e| RelayStoreError::Db(sqlx::Error::Decode(Box::new(e))))?,
            status: RelayStatus::parse(&status).unwrap_or(RelayStatus::Down),
            connectors,
        });
    }
    Ok(out)
}

fn to_view(node: RelayNode, created_at: String) -> RelayView {
    RelayView {
        id: node.id,
        network_id: node.network_id,
        name: node.name,
        public_key: node.public_key,
        overlay_address: node.overlay_address.to_string(),
        status: node.status,
        connectors: node.connectors,
        created_at,
    }
}

/// `POST /api/v1/networks/{network_id}/relays` (Network Admin+).
#[utoipa::path(
    post,
    path = "/api/v1/networks/{network_id}/relays",
    tag = "relays",
    params(("network_id" = String, Path, description = "network_id")),
    responses((status = 201, description = "Relay registered", body = RelayView))
)]
pub(crate) async fn create_relay_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    Path(network_id): Path<String>,
    Json(req): Json<CreateRelayRequest>,
) -> Result<(StatusCode, Json<RelayView>), ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    let now = service::now();
    let relay_id = format!("relay-{}", &generate_token()[..16]);
    let status = req.status.unwrap_or(RelayStatus::Active);
    let node = RelayNode {
        id: relay_id.clone(),
        network_id: network_id.clone(),
        name: req.name.trim().to_string(),
        public_key: req.public_key.trim().to_string(),
        overlay_address: req
            .overlay_address
            .parse::<Ipv4Addr>()
            .map_err(|e| ServiceError::InvalidInput(format!("invalid overlay_address: {e}")))?,
        status,
        connectors: req
            .connectors
            .into_iter()
            .map(|c| Connector {
                id: format!("conn-{}", &generate_token()[..16]),
                transport: c.transport,
                host: c.host.trim().to_string(),
                port: c.port,
            })
            .collect(),
    };
    node.validate()
        .map_err(|e| ServiceError::InvalidInput(e.to_string()))?;
    let mut seen_transports = std::collections::BTreeSet::new();
    for c in &node.connectors {
        if !seen_transports.insert((c.transport, &c.host, c.port)) {
            return Err(ServiceError::InvalidInput(
                "duplicate connector in request".into(),
            ));
        }
    }

    // NET-STAB-02: per-network write gate + COW staging so the committed
    // snapshot carries the new relay and advances `network_epoch` (invalidating
    // the version-keyed device-plan cache for this network only).
    let _net_guard = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let mut staged = state.mesh.stage_cow();
    let network = staged.network(&network_id)?;
    if !network.overlay_cidr.contains(node.overlay_address) {
        return Err(ServiceError::InvalidInput(format!(
            "relay overlay_address {} is outside network overlay {}",
            node.overlay_address, network.overlay_cidr
        )));
    }
    if staged.hub_address(&network_id) == Some(node.overlay_address) {
        return Err(ServiceError::Conflict(format!(
            "{} is the hub address and cannot be assigned to a relay",
            node.overlay_address
        )));
    }
    if let Some(device) = staged
        .registry
        .devices()
        .iter()
        .find(|d| d.network_id.0 == network_id && d.virtual_ipv4 == node.overlay_address)
    {
        return Err(ServiceError::Conflict(format!(
            "{} is already assigned to device {}",
            node.overlay_address, device.name
        )));
    }
    staged.restore_relay(node.clone());
    let ingress_key = generate_token();
    staged.restore_relay_ingress_key(&node.id, &ingress_key);

    let mut tx = state
        .auth
        .pool()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| ServiceError::Internal(e.to_string()))?;
    sqlx::query(
        "INSERT INTO relays (id, network_id, name, public_key, overlay_address, status, created_at, updated_at, ingress_hmac_key) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&node.id)
    .bind(&network_id)
    .bind(&node.name)
    .bind(&node.public_key)
    .bind(node.overlay_address.to_string())
    .bind(node.status.as_str())
    .bind(now.as_str())
    .bind(now.as_str())
    .bind(&ingress_key)
    .execute(&mut *tx)
    .await
    .map_err(|e| map_err(RelayStoreError::Db(e)))?;
    for c in &node.connectors {
        sqlx::query(
            "INSERT INTO relay_connectors (id, relay_id, transport, host, port, created_at) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(&c.id)
        .bind(&node.id)
        .bind(c.transport.as_str())
        .bind(&c.host)
        .bind(i64::from(c.port))
        .bind(now.as_str())
        .execute(&mut *tx)
        .await
        .map_err(|e| map_err(RelayStoreError::Db(e)))?;
    }
    tx.commit()
        .await
        .map_err(|e| ServiceError::Internal(e.to_string()))?;
    state.mesh.commit_network(&network_id, &staged);
    crate::audit::record_or_fail(
        &state,
        Some(&user_id.0),
        "relay.create",
        "relay",
        Some(&node.id),
        Some(serde_json::json!({ "network_id": network_id, "name": node.name })),
    )
    .await
    .map_err(|e| ServiceError::Internal(e.to_string()))?;
    Ok((StatusCode::CREATED, Json(to_view(node, now))))
}

/// `GET /api/v1/networks/{network_id}/relays` (Network Viewer+).
#[utoipa::path(
    get,
    path = "/api/v1/networks/{network_id}/relays",
    tag = "relays",
    params(("network_id" = String, Path, description = "network_id")),
    responses((status = 200, description = "List relays", body = Vec<RelayView>))
)]
pub(crate) async fn list_relays_handler(
    State(state): State<SharedAppState>,
    AuthenticatedUser(user_id): AuthenticatedUser,
    Path(network_id): Path<String>,
) -> Result<Json<Vec<RelayView>>, ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Viewer)
        .await?;
    let pool = state.auth.pool();
    let nodes = load_relays(pool, &network_id).await.map_err(map_err)?;
    let rows = sqlx::query(
        "SELECT id, created_at FROM relays WHERE network_id = ? ORDER BY created_at, id",
    )
    .bind(&network_id)
    .fetch_all(pool)
    .await
    .map_err(|e| ServiceError::Internal(e.to_string()))?;
    use sqlx::Row;
    let created: BTreeMap<String, String> = rows
        .into_iter()
        .map(|r| (r.get("id"), r.get("created_at")))
        .collect();
    Ok(Json(
        nodes
            .into_iter()
            .map(|n| {
                let ts = created.get(&n.id).cloned().unwrap_or_default();
                to_view(n, ts)
            })
            .collect(),
    ))
}

/// `DELETE /api/v1/networks/{network_id}/relays/{relay_id}` (Network Admin+).
#[utoipa::path(
    delete,
    path = "/api/v1/networks/{network_id}/relays/{relay_id}",
    tag = "relays",
    params(
        ("network_id" = String, Path, description = "network_id"),
        ("relay_id" = String, Path, description = "relay_id"),
    ),
    responses((status = 204, description = "Relay deleted"))
)]
pub(crate) async fn delete_relay_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    Path((network_id, relay_id)): Path<(String, String)>,
) -> Result<StatusCode, ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    let _net_guard = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let mut staged = state.mesh.stage_cow();
    service::require_network(&staged, &network_id)?;
    let mut tx = state
        .auth
        .pool()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| ServiceError::Internal(e.to_string()))?;
    // Refuse deleting a relay that is still a device's home/backup until reassigned.
    let homed: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM device_home_relays WHERE network_id = ? AND (home_relay_id = ? OR backup_relay_id = ?)",
    )
    .bind(&network_id)
    .bind(&relay_id)
    .bind(&relay_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| ServiceError::Internal(e.to_string()))?;
    if homed > 0 {
        return Err(ServiceError::Conflict(
            "relay still serves as a device home/backup; run assign-home first".into(),
        ));
    }
    let res = sqlx::query("DELETE FROM relays WHERE id = ? AND network_id = ?")
        .bind(&relay_id)
        .bind(&network_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| ServiceError::Internal(e.to_string()))?;
    if res.rows_affected() == 0 {
        return Err(ServiceError::NetworkNotFound(format!("relay {relay_id}")));
    }
    tx.commit()
        .await
        .map_err(|e| ServiceError::Internal(e.to_string()))?;
    if let Some(list) = staged.relays.get_mut(&network_id) {
        list.retain(|r| r.id != relay_id);
    }
    state.mesh.commit_network(&network_id, &staged);
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/networks/{network_id}/relays/{relay_id}/connectors` (Network Admin+).
#[utoipa::path(
    post,
    path = "/api/v1/networks/{network_id}/relays/{relay_id}/connectors",
    tag = "relays",
    params(
        ("network_id" = String, Path, description = "network_id"),
        ("relay_id" = String, Path, description = "relay_id"),
    ),
    responses((status = 201, description = "Connector added", body = RelayView))
)]
pub(crate) async fn add_connector_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    Path((network_id, relay_id)): Path<(String, String)>,
    Json(req): Json<ConnectorInput>,
) -> Result<(StatusCode, Json<RelayView>), ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    let _net_guard = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let mut staged = state.mesh.stage_cow();
    service::require_network(&staged, &network_id)?;
    let conn = Connector {
        id: format!("conn-{}", &generate_token()[..16]),
        transport: req.transport,
        host: req.host.trim().to_string(),
        port: req.port,
    };
    conn.validate()
        .map_err(|e| ServiceError::InvalidInput(e.to_string()))?;
    let now = service::now();
    let res = sqlx::query(
        "INSERT INTO relay_connectors (id, relay_id, transport, host, port, created_at) \
         SELECT ?, id, ?, ?, ?, ? FROM relays WHERE id = ? AND network_id = ?",
    )
    .bind(&conn.id)
    .bind(conn.transport.as_str())
    .bind(&conn.host)
    .bind(i64::from(conn.port))
    .bind(now.as_str())
    .bind(&relay_id)
    .bind(&network_id)
    .execute(state.auth.pool())
    .await
    .map_err(|e| map_err(RelayStoreError::Db(e)))?;
    if res.rows_affected() == 0 {
        return Err(ServiceError::NetworkNotFound(format!("relay {relay_id}")));
    }
    let node = load_relays(state.auth.pool(), &network_id)
        .await
        .map_err(map_err)?
        .into_iter()
        .find(|r| r.id == relay_id)
        .ok_or_else(|| ServiceError::NetworkNotFound(format!("relay {relay_id}")))?;
    staged.restore_relay(node.clone());
    state.mesh.commit_network(&network_id, &staged);
    Ok((StatusCode::CREATED, Json(to_view(node, now))))
}

/// `POST /api/v1/networks/{network_id}/relays/assign-home` (Network Admin+):
/// sticky least-loaded assignment across `active` relays (VIP never moves).
#[utoipa::path(
    post,
    path = "/api/v1/networks/{network_id}/relays/assign-home",
    tag = "relays",
    params(("network_id" = String, Path, description = "network_id")),
    responses((status = 200, description = "Sticky home assignments", body = Vec<HomeRelayAssignment>))
)]
pub(crate) async fn assign_home_relays_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    Path(network_id): Path<String>,
) -> Result<Json<Vec<HomeRelayAssignment>>, ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    let _net_guard = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let now = service::now();
    let mut staged = state.mesh.stage_cow();
    service::require_network(&staged, &network_id)?;
    let nodes = staged.relays(&network_id).to_vec();
    let active: Vec<String> = nodes
        .iter()
        .filter(|r| r.status == RelayStatus::Active)
        .map(|r| r.id.clone())
        .collect();
    if active.is_empty() {
        return Err(ServiceError::Conflict(
            "no active relay in this network".into(),
        ));
    }
    let devices: Vec<String> = staged
        .registry
        .devices()
        .iter()
        .filter(|d| d.is_active() && d.network_id.0 == network_id)
        .map(|d| d.id.0.clone())
        .collect();
    let existing_rows = sqlx::query(
        "SELECT device_id, home_relay_id, backup_relay_id, assigned_at FROM device_home_relays WHERE network_id = ?",
    )
    .bind(&network_id)
    .fetch_all(state.auth.pool())
    .await
    .map_err(|e| ServiceError::Internal(e.to_string()))?;
    use sqlx::Row;
    let existing: Vec<HomeRelayAssignment> = existing_rows
        .into_iter()
        .map(|r| HomeRelayAssignment {
            device_id: r.get("device_id"),
            home_relay_id: r.get("home_relay_id"),
            backup_relay_id: r.get("backup_relay_id"),
            assigned_at: r.get("assigned_at"),
        })
        .collect();
    let planned = plan_home_assignments(&devices, &active, &existing, &now);
    let mut tx = state
        .auth
        .pool()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| ServiceError::Internal(e.to_string()))?;
    for a in &planned {
        sqlx::query(
            "INSERT INTO device_home_relays (network_id, device_id, home_relay_id, backup_relay_id, assigned_at) \
             VALUES (?, ?, ?, ?, ?) \
             ON CONFLICT (network_id, device_id) DO UPDATE SET home_relay_id = excluded.home_relay_id, \
             backup_relay_id = excluded.backup_relay_id, assigned_at = excluded.assigned_at",
        )
        .bind(&network_id)
        .bind(&a.device_id)
        .bind(&a.home_relay_id)
        .bind(&a.backup_relay_id)
        .bind(&a.assigned_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_err(RelayStoreError::Db(e)))?;
        staged.restore_home_relay(&network_id, a.clone());
    }
    tx.commit()
        .await
        .map_err(|e| ServiceError::Internal(e.to_string()))?;
    state.mesh.commit_network(&network_id, &staged);
    crate::audit::record_or_fail(
        &state,
        Some(&user_id.0),
        "relay.assign_home",
        "network",
        Some(&network_id),
        Some(serde_json::json!({ "devices": planned.len(), "active_relays": active.len() })),
    )
    .await
    .map_err(|e| ServiceError::Internal(e.to_string()))?;
    Ok(Json(planned))
}

/// `GET /api/v1/networks/{network_id}/home-relays` (Network Viewer+).
#[utoipa::path(
    get,
    path = "/api/v1/networks/{network_id}/home-relays",
    tag = "relays",
    params(("network_id" = String, Path, description = "network_id")),
    responses((status = 200, description = "Device home assignments", body = Vec<HomeRelayAssignment>))
)]
pub(crate) async fn list_home_relays_handler(
    State(state): State<SharedAppState>,
    AuthenticatedUser(user_id): AuthenticatedUser,
    Path(network_id): Path<String>,
) -> Result<Json<Vec<HomeRelayAssignment>>, ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Viewer)
        .await?;
    let rows = sqlx::query(
        "SELECT device_id, home_relay_id, backup_relay_id, assigned_at FROM device_home_relays WHERE network_id = ? ORDER BY device_id",
    )
    .bind(&network_id)
    .fetch_all(state.auth.pool())
    .await
    .map_err(|e| ServiceError::Internal(e.to_string()))?;
    use sqlx::Row;
    Ok(Json(
        rows.into_iter()
            .map(|r| HomeRelayAssignment {
                device_id: r.get("device_id"),
                home_relay_id: r.get("home_relay_id"),
                backup_relay_id: r.get("backup_relay_id"),
                assigned_at: r.get("assigned_at"),
            })
            .collect(),
    ))
}

/// `GET /api/v1/networks/{network_id}/relays/{relay_id}/backbone` (Network Viewer+):
/// Controller-computed full-mesh backbone plan for the relay-agent.
#[utoipa::path(
    get,
    path = "/api/v1/networks/{network_id}/relays/{relay_id}/backbone",
    tag = "relays",
    params(
        ("network_id" = String, Path, description = "network_id"),
        ("relay_id" = String, Path, description = "relay_id"),
    ),
    responses((status = 200, description = "Backbone full-mesh plan", body = BackbonePlanView))
)]
pub(crate) async fn get_backbone_plan_handler(
    State(state): State<SharedAppState>,
    AuthenticatedUser(user_id): AuthenticatedUser,
    Path((network_id, relay_id)): Path<(String, String)>,
    Query(query): Query<BackboneQuery>,
) -> Result<Json<BackbonePlanView>, ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Viewer)
        .await?;
    let transport = match query.transport.as_deref() {
        Some(raw) => Some(
            TransportProtocol::parse(raw)
                .ok_or_else(|| ServiceError::InvalidInput(format!("unknown transport {raw:?}")))?,
        ),
        None => None,
    };
    let nodes = load_relays(state.auth.pool(), &network_id)
        .await
        .map_err(map_err)?;
    let self_relay = nodes
        .iter()
        .find(|r| r.id == relay_id)
        .cloned()
        .ok_or_else(|| ServiceError::NetworkNotFound(format!("relay {relay_id}")))?;
    // Device subnets routed to each relay: a LAN route's gateway *device* is
    // reached via that device's sticky home relay (`device_home_relays`),
    // falling back to the gateway VIP itself when the gateway is a relay node.
    let mut subnets_by_relay: BTreeMap<String, Vec<Ipv4Cidr>> = BTreeMap::new();
    {
        let home_rows = sqlx::query(
            "SELECT device_id, home_relay_id FROM device_home_relays WHERE network_id = ?",
        )
        .bind(&network_id)
        .fetch_all(state.auth.pool())
        .await
        .map_err(|e| ServiceError::Internal(e.to_string()))?;
        use sqlx::Row;
        let home_of: BTreeMap<String, String> = home_rows
            .into_iter()
            .map(|r| (r.get("device_id"), r.get("home_relay_id")))
            .collect();
        let mesh = state.mesh.snapshot();
        let vip_to_relay: BTreeMap<Ipv4Addr, String> = nodes
            .iter()
            .map(|r| (r.overlay_address, r.id.clone()))
            .collect();
        for route in mesh.lan_routes.get(&network_id).into_iter().flatten() {
            let Some(dev) = mesh.registry.find_by_id(&route.gateway_device_id) else {
                continue;
            };
            let relay_id = home_of
                .get(&dev.id.0)
                .or_else(|| vip_to_relay.get(&dev.virtual_ipv4));
            let Some(relay_id) = relay_id else { continue };
            subnets_by_relay
                .entry(relay_id.clone())
                .or_default()
                .push(route.destination_cidr);
        }
    }
    let plan = compute_backbone_plan(
        &network_id,
        query.revision,
        &self_relay,
        &nodes,
        &subnets_by_relay,
        query.listen_port,
        transport,
    )
    .map_err(|e| ServiceError::InvalidInput(e.to_string()))?;
    Ok(Json(BackbonePlanView {
        network_id: plan.network_id,
        revision: plan.revision,
        relay_id: plan.relay_id,
        listen_port: plan.listen_port,
        desired_config_hash: plan.desired_config_hash,
        peers: plan
            .peers
            .into_iter()
            .map(|p| BackbonePeerView {
                public_key: p.public_key,
                overlay_address: p.overlay_address.to_string(),
                endpoint: p.endpoint,
                transport: p.transport,
                allowed_ips: p.allowed_ips.into_iter().map(|c| c.to_string()).collect(),
            })
            .collect(),
    }))
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct BackbonePeerView {
    pub public_key: String,
    pub overlay_address: String,
    pub endpoint: Option<String>,
    pub transport: TransportProtocol,
    pub allowed_ips: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct BackbonePlanView {
    pub network_id: String,
    pub revision: u64,
    pub relay_id: String,
    pub listen_port: u16,
    pub desired_config_hash: String,
    pub peers: Vec<BackbonePeerView>,
}

pub fn routes() -> axum::Router<SharedAppState> {
    use axum::routing::{delete, get, post};
    axum::Router::new()
        .route(
            "/api/v1/networks/{network_id}/relays",
            post(create_relay_handler).get(list_relays_handler),
        )
        .route(
            "/api/v1/networks/{network_id}/relays/{relay_id}",
            delete(delete_relay_handler),
        )
        .route(
            "/api/v1/networks/{network_id}/relays/{relay_id}/connectors",
            post(add_connector_handler),
        )
        .route(
            "/api/v1/networks/{network_id}/relays/assign-home",
            post(assign_home_relays_handler),
        )
        .route(
            "/api/v1/networks/{network_id}/home-relays",
            get(list_home_relays_handler),
        )
        .route(
            "/api/v1/networks/{network_id}/relays/{relay_id}/backbone",
            get(get_backbone_plan_handler),
        )
}
