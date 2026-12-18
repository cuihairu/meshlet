//! Invite endpoints: issuance (metadata recorded only; the raw Token is not audited, §16.5) and revocation.

use crate::auth::{CsrfHeader, SharedAppState, WriteUser};
use crate::service;
use crate::service::{create_invite, revoke_invite};
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use meshlet_domain::auth::rbac::NetworkRole;
#[utoipa::path(
    post,
    path = "/api/v1/networks/{network_id}/invites",
    tag = "invites",
    params(
        ("network_id" = String, Path, description = "network_id"),
    ),
    responses(
        (status = 200, description = "Create an invitation", body = service::CreateInviteResponse)
    )
)]
pub(crate) async fn create_invite_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    axum::extract::Path(network_id): axum::extract::Path<String>,
    Json(req): Json<service::CreateInviteRequest>,
) -> Result<(StatusCode, Json<service::CreateInviteResponse>), service::ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    let _persist = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let (resp, invite, invite_seq, staged) = {
        let mut staged = state.mesh.stage_cow();
        let resp = create_invite(&mut staged, &network_id, req)?;
        let invite = staged
            .invite_by_hash(&meshlet_domain::token_hash(&resp.token))
            .expect("just created")
            .clone();
        (resp, invite, staged.invite_seq(), staged)
    };
    crate::persist::save_invite(state.auth.pool(), &invite, Some(invite_seq))
        .await
        .map_err(crate::persist::internal)?;
    state
        .mesh
        .commit_network_preserving_epoch(&network_id, &staged);
    // Record only metadata (expiry / use limit); the raw invite Token is not audited (§16.5).
    crate::audit::record_or_fail(
        &state,
        Some(&user_id.0),
        "invite.created",
        "invite",
        Some(&resp.invite_id),
        Some(serde_json::json!({
            "network_id": network_id,
            "expires_at": resp.expires_at,
        })),
    )
    .await?;
    crate::op_log!(
        info,
        "network",
        "create_invite",
        &network_id,
        crate::telemetry::NOT_APPLICABLE,
        crate::telemetry::NOT_APPLICABLE,
        crate::telemetry::ErrorCategory::None.as_str(),
        crate::telemetry::RESULT_OK
    );
    Ok((StatusCode::CREATED, Json(resp)))
}
#[utoipa::path(
    delete,
    path = "/api/v1/networks/{network_id}/invites/{invite_id}",
    tag = "invites",
    params(
        ("network_id" = String, Path, description = "network_id"),
        ("invite_id" = String, Path, description = "invite_id"),
    ),
    responses(
        (status = 204, description = "Revoke an invitation")
    )
)]
pub(crate) async fn revoke_invite_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    axum::extract::Path((network_id, invite_id)): axum::extract::Path<(String, String)>,
) -> Result<StatusCode, service::ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    let _persist = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let (invite, staged) = {
        let mut staged = state.mesh.stage_cow();
        revoke_invite(&mut staged, &network_id, &invite_id)?;
        // Once the revocation lands in memory, fetch the whole invite (by summary index) and write the revocation time back.
        let invite = staged
            .invites()
            .find(|i| i.id.to_string() == invite_id)
            .expect("just revoked")
            .clone();
        (invite, staged)
    };
    crate::persist::save_invite(state.auth.pool(), &invite, None)
        .await
        .map_err(crate::persist::internal)?;
    state
        .mesh
        .commit_network_preserving_epoch(&network_id, &staged);
    crate::audit::record_or_fail(
        &state,
        Some(&user_id.0),
        "invite.revoked",
        "invite",
        Some(&invite_id),
        Some(serde_json::json!({ "network_id": network_id })),
    )
    .await?;
    crate::op_log!(
        info,
        "network",
        "revoke_invite",
        &network_id,
        crate::telemetry::NOT_APPLICABLE,
        crate::telemetry::NOT_APPLICABLE,
        crate::telemetry::ErrorCategory::None.as_str(),
        crate::telemetry::RESULT_OK
    );
    Ok(StatusCode::NO_CONTENT)
}
