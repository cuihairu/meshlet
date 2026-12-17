//! Write paths for Alias mappings (§12.6 / ADR-006, archive §12 "Alias page"):
//! - `POST /networks/{id}/aliases`: create (binds an alias-mode route, target
//!   derived server-side, a conflict rejection happens before any state change);
//! - `GET /networks/{id}/aliases`, `GET …/{alias_id}`: list/detail;
//! - `DELETE /networks/{id}/aliases/{alias_id}`: delete = whole-unit cleanup
//!   (mapping + bound route in one revision, the kernel-side NAT rules are
//!   handed to the backend as part of the revision apply, §10.3).
//!
//! Conflict metric (§17.2): prefix-overlap rejections count towards
//! `meshlet_route_conflicts_total`. (Data-plane NAT execution awaits ADR-007;
//! this module is the control-plane desired state.)

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};

use crate::auth::{AuthenticatedUser, CsrfHeader, SharedAppState, WriteUser};
use meshlet_domain::auth::rbac::NetworkRole;

pub fn routes() -> Router<SharedAppState> {
    Router::new()
        .route(
            "/api/v1/networks/{network_id}/aliases",
            post(create_alias_handler).get(list_aliases_handler),
        )
        .route(
            "/api/v1/networks/{network_id}/aliases/{alias_id}",
            get(get_alias_handler).delete(delete_alias_handler),
        )
}

#[utoipa::path(
    post,
    path = "/api/v1/networks/{network_id}/aliases",
    tag = "aliases",
    params(
        ("network_id" = String, Path, description = "network_id"),
    ),
    responses(
        (status = 200, description = "Create an alias", body = crate::service::AliasView)
    )
)]
pub(crate) async fn create_alias_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    axum::extract::Path(network_id): axum::extract::Path<String>,
    Json(req): Json<crate::service::CreateAliasRequest>,
) -> Result<(StatusCode, Json<crate::service::AliasView>), crate::service::ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    let _persist = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let (view, alias, revision, route_seq, staged) = {
        let mut staged = state.mesh.stage_cow();
        match crate::service::create_alias(&mut staged, &network_id, req) {
            Ok(view) => {
                let alias = staged
                    .aliases
                    .get(&network_id)
                    .and_then(|aliases| aliases.iter().find(|a| a.id.to_string() == view.id))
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
                (view, alias, revision, route_seq, staged)
            }
            Err(e) => {
                // Prefix-overlap conflicts share the route conflict metric (§17.2);
                // other 409s are not counted.
                if matches!(e, crate::service::ServiceError::RouteConflict(_)) {
                    crate::record_route_conflict(&state);
                }
                crate::op_log!(
                    warn,
                    "alias",
                    "create_alias",
                    &network_id,
                    crate::telemetry::NOT_APPLICABLE,
                    crate::telemetry::NOT_APPLICABLE,
                    crate::telemetry::ErrorCategory::from(&e).as_str(),
                    crate::telemetry::RESULT_ERROR
                );
                return Err(e);
            }
        }
    };
    let audit = crate::persist::AuditDraft {
        actor_id: Some(&user_id.0),
        action: "alias.created",
        target_type: "alias",
        target_id: &view.id,
        detail: Some(
            serde_json::json!({ "network_id": network_id, "lan_route_id": view.lan_route_id }),
        ),
    };
    crate::persist::commit_alias(state.auth.pool(), &alias, route_seq, &revision, &audit)
        .await
        .map_err(crate::persist::internal)?;
    state.mesh.commit_network(&network_id, &staged);
    crate::op_log!(
        info,
        "alias",
        "create_alias",
        &network_id,
        crate::telemetry::NOT_APPLICABLE,
        &view.revision_id.to_string(),
        crate::telemetry::ErrorCategory::None.as_str(),
        crate::telemetry::RESULT_OK
    );
    Ok((StatusCode::CREATED, Json(view)))
}

#[utoipa::path(
    get,
    path = "/api/v1/networks/{network_id}/aliases",
    tag = "aliases",
    params(
        ("network_id" = String, Path, description = "network_id"),
    ),
    responses(
        (status = 200, description = "List aliases", body = crate::service::AliasView)
    )
)]
pub(crate) async fn list_aliases_handler(
    State(state): State<SharedAppState>,
    AuthenticatedUser(user_id): AuthenticatedUser,
    axum::extract::Path(network_id): axum::extract::Path<String>,
) -> Result<Json<Vec<crate::service::AliasView>>, crate::service::ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Viewer)
        .await?;
    let guard = state.mesh.lock().unwrap();
    Ok(Json(crate::service::list_aliases(&guard, &network_id)?))
}

#[utoipa::path(
    get,
    path = "/api/v1/networks/{network_id}/aliases/{alias_id}",
    tag = "aliases",
    params(
        ("network_id" = String, Path, description = "network_id"),
        ("alias_id" = String, Path, description = "alias_id"),
    ),
    responses(
        (status = 200, description = "Read one alias", body = crate::service::AliasView)
    )
)]
pub(crate) async fn get_alias_handler(
    State(state): State<SharedAppState>,
    AuthenticatedUser(user_id): AuthenticatedUser,
    axum::extract::Path((network_id, alias_id)): axum::extract::Path<(String, String)>,
) -> Result<Json<crate::service::AliasView>, crate::service::ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Viewer)
        .await?;
    let guard = state.mesh.lock().unwrap();
    Ok(Json(crate::service::get_alias(
        &guard,
        &network_id,
        &alias_id,
    )?))
}

#[utoipa::path(
    delete,
    path = "/api/v1/networks/{network_id}/aliases/{alias_id}",
    tag = "aliases",
    params(
        ("network_id" = String, Path, description = "network_id"),
        ("alias_id" = String, Path, description = "alias_id"),
    ),
    responses(
        (status = 204, description = "Delete an alias")
    )
)]
pub(crate) async fn delete_alias_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    axum::extract::Path((network_id, alias_id)): axum::extract::Path<(String, String)>,
) -> Result<StatusCode, crate::service::ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    let _persist = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let (route_id, revision, staged) = {
        let mut staged = state.mesh.stage_cow();
        // Delete = whole unit: the return value carries the bound route id,
        // cleaned up under the same revision.
        let (_, route_id) = crate::service::delete_alias(&mut staged, &network_id, &alias_id)?;
        let revision = staged
            .ledger
            .current(&meshlet_domain::NetworkId(network_id.clone()))
            .expect("delete_alias just recorded a revision")
            .clone();
        (route_id, revision, staged)
    };
    let audit = crate::persist::AuditDraft {
        actor_id: Some(&user_id.0),
        action: "alias.deleted",
        target_type: "alias",
        target_id: &alias_id,
        detail: Some(serde_json::json!({ "network_id": network_id, "route_id": route_id })),
    };
    crate::persist::commit_route_delete(state.auth.pool(), &route_id, &revision, &audit)
        .await
        .map_err(crate::persist::internal)?;
    state.mesh.commit_network(&network_id, &staged);
    crate::op_log!(
        info,
        "alias",
        "delete_alias",
        &network_id,
        crate::telemetry::NOT_APPLICABLE,
        crate::telemetry::NOT_APPLICABLE,
        crate::telemetry::ErrorCategory::None.as_str(),
        crate::telemetry::RESULT_OK
    );
    Ok(StatusCode::NO_CONTENT)
}
