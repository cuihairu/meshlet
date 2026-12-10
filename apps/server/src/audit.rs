//! Audit log (archival, §16.5, ADR-010).
//!
//! Records sensitive operations: login success/failure, bootstrap, logout, network creation, invite issuance/revocation,
//! device enrollment/revocation, LAN Route add/remove, API Token issuance/revocation, config apply and rollback
//! (a failed apply always leaves a trace). Schema: `audit_events` in `migrations/001_init.sql`
//! (table created in Phase 1).
//!
//! **No plaintext secrets are recorded** (§16.5): `record` only accepts controlled fields (actor / action /
//! target_type / target_id / structured detail values) and never the raw request body — passwords,
//! private keys, invite Tokens, and raw agent/API Token material cannot reach the audit table by construction
//! (test assertion `no_secret_material_in_audit`).

use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::auth::{AuthenticatedUser, SharedAppState};
use crate::service;

// AuditStore / AuditEvent sunk into meshlet-operations (module-split step ①);
// re-exported so `crate::audit::*` paths keep resolving unchanged.
pub use meshlet_operations::audit::{AuditEvent, AuditStore};

#[derive(Debug, Deserialize)]
pub(crate) struct AuditQuery {
    limit: Option<u32>,
    offset: Option<u64>,
}

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub(crate) struct AuditPage {
    total: i64,
    events: Vec<AuditEvent>,
}

/// `GET /api/v1/audit?limit=&offset=`: the audit event list (newest first, paginated).
#[utoipa::path(
    get,
    path = "/api/v1/audit",
    tag = "system",
    responses(
        (status = 200, description = "Paginated audit log", body = AuditPage)
    )
)]
pub(crate) async fn list_audit_handler(
    State(state): State<SharedAppState>,
    AuthenticatedUser(_user): AuthenticatedUser,
    Query(query): Query<AuditQuery>,
) -> Result<Json<AuditPage>, service::ServiceError> {
    let limit = query.limit.unwrap_or(50).min(500);
    let offset = query.offset.unwrap_or(0);
    let total = state
        .audit
        .count()
        .await
        .map_err(|e| service::ServiceError::Internal(e.to_string()))?;
    let events = state
        .audit
        .list(limit, offset)
        .await
        .map_err(|e| service::ServiceError::Internal(e.to_string()))?;
    Ok(Json(AuditPage { total, events }))
}

pub fn routes() -> Router<SharedAppState> {
    Router::new().route("/api/v1/audit", get(list_audit_handler))
}

/// Helper for tracing sensitive operations: a write failure -> `Internal` (the operational form of §16.5's
/// "record all sensitive operations" — **no trace, no proceed**; audit and business data share one database, so an independent failure means the database is already broken).
pub(crate) async fn record_or_fail(
    state: &SharedAppState,
    actor: Option<&str>,
    action: &str,
    target_type: &str,
    target_id: Option<&str>,
    detail: Option<serde_json::Value>,
) -> Result<(), service::ServiceError> {
    state
        .audit
        .record(actor, action, target_type, target_id, detail)
        .await
        .map_err(|e| service::ServiceError::Internal(e.to_string()))
}
