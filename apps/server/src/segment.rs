//! Segment and one-way SegmentGrant management (ADR-012).
//!
//! Grants are written as Pending first and only enter plan compilation and the desired hash after an explicit apply;
//! unknown segments, duplicate pairs, same-segment grants, and double revocation are all rejected before any state change.

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{delete, post};
use axum::{Json, Router};

use crate::auth::{AuthenticatedUser, CsrfHeader, SharedAppState, WriteUser};
use meshlet_domain::auth::rbac::NetworkRole;

pub fn routes() -> Router<SharedAppState> {
    Router::new()
        .route(
            "/api/v1/networks/{network_id}/segments",
            post(create_segment_handler).get(list_segments_handler),
        )
        .route(
            "/api/v1/networks/{network_id}/segment-grants",
            post(create_segment_grant_handler).get(list_segment_grants_handler),
        )
        .route(
            "/api/v1/networks/{network_id}/segment-grants/{grant_id}/apply",
            post(apply_segment_grant_handler),
        )
        .route(
            "/api/v1/networks/{network_id}/segment-grants/{grant_id}",
            delete(revoke_segment_grant_handler),
        )
}

#[utoipa::path(
    post,
    path = "/api/v1/networks/{network_id}/segments",
    tag = "segments",
    params(
        ("network_id" = String, Path, description = "network_id"),
    ),
    responses(
        (status = 200, description = "Create a segment", body = crate::service::SegmentView)
    )
)]
pub(crate) async fn create_segment_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    axum::extract::Path(network_id): axum::extract::Path<String>,
    Json(req): Json<crate::service::CreateSegmentRequest>,
) -> Result<(StatusCode, Json<crate::service::SegmentView>), crate::service::ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    let _persist = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let (view, segment, revision, route_seq, staged) = {
        let mut staged = state.mesh.stage_cow();
        let view = crate::service::create_segment(&mut staged, &network_id, req)?;
        let segment = staged
            .segments(&network_id)
            .iter()
            .find(|candidate| candidate.id.to_string() == view.id)
            .expect("just created")
            .clone();
        let revision = staged
            .ledger
            .get(
                &meshlet_domain::NetworkId(network_id.clone()),
                view.revision_id,
            )
            .expect("just recorded")
            .clone();
        let route_seq = staged.route_seq();
        (view, segment, revision, route_seq, staged)
    };
    let audit = crate::persist::AuditDraft {
        actor_id: Some(&user_id.0),
        action: "segment.created",
        target_type: "segment",
        target_id: &view.id,
        detail: Some(serde_json::json!({ "network_id": network_id })),
    };
    crate::persist::commit_segment(state.auth.pool(), &segment, route_seq, &revision, &audit)
        .await
        .map_err(crate::persist::internal)?;
    state.mesh.commit_network(&network_id, &staged);
    Ok((StatusCode::CREATED, Json(view)))
}

#[utoipa::path(
    get,
    path = "/api/v1/networks/{network_id}/segments",
    tag = "segments",
    params(
        ("network_id" = String, Path, description = "network_id"),
    ),
    responses(
        (status = 200, description = "List the segments of a network", body = crate::service::SegmentView)
    )
)]
pub(crate) async fn list_segments_handler(
    State(state): State<SharedAppState>,
    AuthenticatedUser(user_id): AuthenticatedUser,
    axum::extract::Path(network_id): axum::extract::Path<String>,
) -> Result<Json<Vec<crate::service::SegmentView>>, crate::service::ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Viewer)
        .await?;
    let guard = state.mesh.lock().unwrap();
    Ok(Json(crate::service::list_segments(&guard, &network_id)?))
}

#[utoipa::path(
    post,
    path = "/api/v1/networks/{network_id}/segment-grants",
    tag = "segments",
    params(
        ("network_id" = String, Path, description = "network_id"),
    ),
    responses(
        (status = 200, description = "Grant a segment to a device", body = crate::service::SegmentGrantView)
    )
)]
pub(crate) async fn create_segment_grant_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    axum::extract::Path(network_id): axum::extract::Path<String>,
    Json(req): Json<crate::service::CreateSegmentGrantRequest>,
) -> Result<(StatusCode, Json<crate::service::SegmentGrantView>), crate::service::ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    let _persist = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let (view, grant, revision, route_seq, staged) = {
        let mut staged = state.mesh.stage_cow();
        let view = crate::service::create_segment_grant(&mut staged, &network_id, req)?;
        let grant = staged
            .segment_grants(&network_id)
            .iter()
            .find(|candidate| candidate.id.to_string() == view.id)
            .expect("just created")
            .clone();
        let revision = staged
            .ledger
            .get(
                &meshlet_domain::NetworkId(network_id.clone()),
                view.revision_id,
            )
            .expect("just recorded")
            .clone();
        let route_seq = staged.route_seq();
        (view, grant, revision, route_seq, staged)
    };
    let audit = crate::persist::AuditDraft {
        actor_id: Some(&user_id.0),
        action: "segment_grant.created",
        target_type: "segment_grant",
        target_id: &view.id,
        detail: Some(serde_json::json!({
            "network_id": network_id,
            "source_segment_id": view.source_segment_id,
            "destination_segment_id": view.destination_segment_id,
        })),
    };
    crate::persist::commit_segment_grant(state.auth.pool(), &grant, route_seq, &revision, &audit)
        .await
        .map_err(crate::persist::internal)?;
    state.mesh.commit_network(&network_id, &staged);
    Ok((StatusCode::CREATED, Json(view)))
}

#[utoipa::path(
    get,
    path = "/api/v1/networks/{network_id}/segment-grants",
    tag = "segments",
    params(
        ("network_id" = String, Path, description = "network_id"),
    ),
    responses(
        (status = 200, description = "List segment grants", body = crate::service::SegmentGrantView)
    )
)]
pub(crate) async fn list_segment_grants_handler(
    State(state): State<SharedAppState>,
    AuthenticatedUser(user_id): AuthenticatedUser,
    axum::extract::Path(network_id): axum::extract::Path<String>,
) -> Result<Json<Vec<crate::service::SegmentGrantView>>, crate::service::ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Viewer)
        .await?;
    let guard = state.mesh.lock().unwrap();
    Ok(Json(crate::service::list_segment_grants(
        &guard,
        &network_id,
    )?))
}

#[utoipa::path(
    post,
    path = "/api/v1/networks/{network_id}/segment-grants/{grant_id}/apply",
    tag = "segments",
    params(
        ("network_id" = String, Path, description = "network_id"),
        ("grant_id" = String, Path, description = "grant_id"),
    ),
    responses(
        (status = 200, description = "Apply a segment grant", body = crate::service::SegmentGrantView)
    )
)]
pub(crate) async fn apply_segment_grant_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    axum::extract::Path((network_id, grant_id)): axum::extract::Path<(String, String)>,
) -> Result<Json<crate::service::SegmentGrantView>, crate::service::ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    let _persist = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let (view, grant, revision, staged) = {
        let mut staged = state.mesh.stage_cow();
        let view = crate::service::apply_segment_grant(&mut staged, &network_id, &grant_id)?;
        let grant = staged
            .segment_grants(&network_id)
            .iter()
            .find(|candidate| candidate.id.to_string() == view.id)
            .expect("just updated")
            .clone();
        let revision = staged
            .ledger
            .get(
                &meshlet_domain::NetworkId(network_id.clone()),
                view.revision_id,
            )
            .expect("just recorded")
            .clone();
        (view, grant, revision, staged)
    };
    let audit = crate::persist::AuditDraft {
        actor_id: Some(&user_id.0),
        action: "segment_grant.applied",
        target_type: "segment_grant",
        target_id: &grant_id,
        detail: Some(serde_json::json!({ "network_id": network_id })),
    };
    crate::persist::commit_segment_grant_status(state.auth.pool(), &grant, &revision, &audit)
        .await
        .map_err(crate::persist::internal)?;
    state.mesh.commit_network(&network_id, &staged);
    Ok(Json(view))
}

#[utoipa::path(
    delete,
    path = "/api/v1/networks/{network_id}/segment-grants/{grant_id}",
    tag = "segments",
    params(
        ("network_id" = String, Path, description = "network_id"),
        ("grant_id" = String, Path, description = "grant_id"),
    ),
    responses(
        (status = 204, description = "Revoke a segment grant")
    )
)]
pub(crate) async fn revoke_segment_grant_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    axum::extract::Path((network_id, grant_id)): axum::extract::Path<(String, String)>,
) -> Result<StatusCode, crate::service::ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    let _persist = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let (grant, revision, staged) = {
        let mut staged = state.mesh.stage_cow();
        crate::service::revoke_segment_grant(&mut staged, &network_id, &grant_id)?;
        let grant = staged
            .segment_grants(&network_id)
            .iter()
            .find(|candidate| candidate.id.to_string() == grant_id)
            .expect("just updated")
            .clone();
        let revision = staged
            .ledger
            .current(&meshlet_domain::NetworkId(network_id.clone()))
            .expect("revoke_segment_grant just recorded a revision")
            .clone();
        (grant, revision, staged)
    };
    let audit = crate::persist::AuditDraft {
        actor_id: Some(&user_id.0),
        action: "segment_grant.revoked",
        target_type: "segment_grant",
        target_id: &grant_id,
        detail: Some(serde_json::json!({ "network_id": network_id })),
    };
    crate::persist::commit_segment_grant_status(state.auth.pool(), &grant, &revision, &audit)
        .await
        .map_err(crate::persist::internal)?;
    state.mesh.commit_network(&network_id, &staged);
    Ok(StatusCode::NO_CONTENT)
}
