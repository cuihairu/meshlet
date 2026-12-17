//! Network endpoints: network creation (mutate + persist inside one critical section, §17.3), listing,
//! and the per-network full-tunnel switch (ADR-015).

use crate::auth::{AuthenticatedUser, CsrfHeader, SharedAppState, WriteUser};
use crate::service;
use crate::service::{create_network, list_networks};
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use meshlet_domain::auth::rbac::{can_create_network, InstanceRole, NetworkRole};
#[utoipa::path(
    post,
    path = "/api/v1/networks",
    tag = "networks",
    responses(
        (status = 200, description = "Create a network", body = service::NetworkView)
    )
)]
pub(crate) async fn create_network_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    Json(req): Json<service::CreateNetworkRequest>,
) -> Result<(StatusCode, Json<service::NetworkView>), service::ServiceError> {
    // ADR-016: creating networks requires Instance Owner or Admin; the creator
    // becomes the network's Owner (Admin does not gain access to other networks).
    let actor = state
        .require_console_ready(&user_id)
        .await
        .map_err(|e| service::ServiceError::Forbidden(e.to_string()))?;
    if !can_create_network(actor.instance_role) {
        return Err(service::ServiceError::Forbidden(
            "instance admin or owner role required to create networks".into(),
        ));
    }
    // Mutate + persist inside one critical section (§17.3): the DB mirror stays in the same order as the in-memory changes.
    let _persist = state.mesh.global_write_lock().lock_owned().await;
    let (view, network, revision, staged) = {
        let mut staged = state.mesh.stage_cow();
        crate::revision::network_dataplane(
            &state.dataplane,
            &format!("net-{}", staged.network_count() + 1),
        )
        .map_err(service::ServiceError::InvalidInput)?;
        let view = create_network(&mut staged, req)?;
        let network = staged.network_row(&view.id).expect("just created").clone();
        let revision = staged
            .ledger
            .get(
                &meshlet_domain::NetworkId(view.id.clone()),
                view.revision_id,
            )
            .expect("just recorded")
            .clone();
        (view, network, revision, staged)
    };
    let audit = crate::persist::AuditDraft {
        actor_id: Some(&user_id.0),
        action: "network.created",
        target_type: "network",
        target_id: &view.id,
        detail: None,
    };
    crate::persist::commit_network(state.auth.pool(), &network, &revision, &audit)
        .await
        .map_err(crate::persist::internal)?;
    state
        .auth
        .grant_network_role(
            &view.id,
            &user_id,
            NetworkRole::Owner,
            &user_id,
            &service::now(),
        )
        .await
        .map_err(|e| service::ServiceError::Internal(e.to_string()))?;
    state.mesh.commit_network(&view.id, &staged);
    crate::op_log!(
        info,
        "network",
        "create_network",
        &view.id,
        crate::telemetry::NOT_APPLICABLE,
        &view.revision_id.to_string(),
        crate::telemetry::ErrorCategory::None.as_str(),
        crate::telemetry::RESULT_OK
    );
    Ok((StatusCode::CREATED, Json(view)))
}

#[utoipa::path(
    get,
    path = "/api/v1/networks",
    tag = "networks",
    responses(
        (status = 200, description = "List networks", body = service::NetworkView)
    )
)]
pub(crate) async fn list_networks_handler(
    State(state): State<SharedAppState>,
    AuthenticatedUser(user_id): AuthenticatedUser,
) -> Result<Json<Vec<service::NetworkView>>, service::ServiceError> {
    // ADR-016: Instance Owner sees every network; Admins and regular accounts
    // only see networks where they hold an explicit membership grant.
    let actor = state
        .require_console_ready(&user_id)
        .await
        .map_err(|e| service::ServiceError::Forbidden(e.to_string()))?;
    let all = {
        let guard = state.mesh.lock().unwrap();
        list_networks(&guard)
    };
    if actor.instance_role == InstanceRole::Owner {
        return Ok(Json(all));
    }
    let grants = state
        .auth
        .network_roles_for_user(&user_id)
        .await
        .map_err(|e| service::ServiceError::Internal(e.to_string()))?;
    let visible: std::collections::BTreeSet<String> =
        grants.into_iter().map(|(id, _)| id).collect();
    Ok(Json(
        all.into_iter()
            .filter(|n| visible.contains(&n.id))
            .collect(),
    ))
}

#[utoipa::path(
    put,
    path = "/api/v1/networks/{network_id}/full-tunnel",
    tag = "networks",
    params(
        ("network_id" = String, Path, description = "network_id"),
    ),
    responses(
        (status = 202, description = "Full-tunnel switch set; the revision applies when agents converge", body = service::SetNetworkFullTunnelResponse),
        (status = 400, description = "Request body failed validation"),
        (status = 404, description = "Network not found"),
        (status = 409, description = "Switch already has that value"),
    )
)]
pub(crate) async fn set_network_full_tunnel_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    axum::extract::Path(network_id): axum::extract::Path<String>,
    Json(req): Json<service::SetNetworkFullTunnelRequest>,
) -> Result<(StatusCode, Json<service::SetNetworkFullTunnelResponse>), service::ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    // Clone first → mutate the clone (the mesh lock is released before the
    // await, so the future must be Send) → persist → swap in, the same
    // discipline as revoke/labels/VIP reassignment ("no persistence, no
    // pass-through").
    let _persist = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let (network, revision, rev, staged) = {
        let mut staged = state.mesh.stage_cow();
        let rev = service::set_network_full_tunnel(&mut staged, &network_id, req.full_tunnel)?;
        let network = staged
            .network_row(&network_id)
            .expect("checked by the operation")
            .clone();
        let revision = staged
            .ledger
            .get(
                &meshlet_domain::NetworkId(network_id.clone()),
                rev.revision_id,
            )
            .expect("just recorded")
            .clone();
        (network, revision, rev, staged)
    };
    let audit = crate::persist::AuditDraft {
        actor_id: Some(&user_id.0),
        action: "network.full_tunnel_set",
        target_type: "network",
        target_id: &network_id,
        detail: Some(serde_json::json!({
            "full_tunnel": network.full_tunnel,
        })),
    };
    crate::persist::commit_network_full_tunnel(state.auth.pool(), &network, &revision, &audit)
        .await
        .map_err(crate::persist::internal)?;
    state.mesh.commit_network(&network_id, &staged);
    let view = service::network_view(&state.mesh.lock().unwrap(), &network_id)?;
    crate::op_log!(
        info,
        "network",
        "set_network_full_tunnel",
        &network_id,
        crate::telemetry::NOT_APPLICABLE,
        &rev.revision_id.to_string(),
        crate::telemetry::ErrorCategory::None.as_str(),
        crate::telemetry::RESULT_OK
    );
    Ok((
        StatusCode::ACCEPTED,
        Json(service::SetNetworkFullTunnelResponse {
            network: view,
            revision: rev,
        }),
    ))
}
