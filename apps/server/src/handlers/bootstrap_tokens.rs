//! Device bootstrap codes (the entry credential of ZeroTier-style bootstrap registration): issue / list / revoke.
//! Summary + sequence are persisted (§17.3: `bt-N` does not renumber after a restart); the raw bootstrap code is not audited
//! (§16.5, the same discipline as the invite Token).

use crate::auth::{AuthenticatedUser, CsrfHeader, SharedAppState, WriteUser};
use crate::service;
use crate::service::{create_bootstrap_token, list_bootstrap_tokens, revoke_bootstrap_token};
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use meshlet_domain::auth::rbac::NetworkRole;
#[utoipa::path(
    post,
    path = "/api/v1/networks/{network_id}/bootstrap-tokens",
    tag = "bootstrap-tokens",
    params(
        ("network_id" = String, Path, description = "network_id"),
    ),
    responses(
        (status = 200, description = "Create a bootstrap token", body = service::CreateBootstrapTokenResponse)
    )
)]
pub(crate) async fn create_bootstrap_token_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    axum::extract::Path(network_id): axum::extract::Path<String>,
    Json(req): Json<service::CreateBootstrapTokenRequest>,
) -> Result<(StatusCode, Json<service::CreateBootstrapTokenResponse>), service::ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    let _persist = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let (resp, token, seq, staged) = {
        let mut staged = state.mesh.stage_cow();
        let resp = create_bootstrap_token(&mut staged, &network_id, req)?;
        let token = staged
            .bootstrap_tokens
            .get(&meshlet_domain::token_hash(&resp.token))
            .expect("just created")
            .clone();
        (resp, token, staged.bootstrap_seq(), staged)
    };
    // Persist the summary + sequence (§17.3: bootstrap codes keep working after a restart, `bt-N` does not renumber).
    crate::persist::save_bootstrap_token(state.auth.pool(), &token, seq)
        .await
        .map_err(crate::persist::internal)?;
    state
        .mesh
        .commit_network_preserving_epoch(&network_id, &staged);
    // The raw bootstrap code is not audited (§16.5, the same discipline as the invite Token).
    crate::audit::record_or_fail(
        &state,
        Some(&user_id.0),
        "bootstrap_token.created",
        "bootstrap_token",
        Some(&resp.token_id),
        Some(serde_json::json!({
            "network_id": network_id,
            "max_uses": resp.max_uses,
        })),
    )
    .await?;
    crate::op_log!(
        info,
        "network",
        "create_bootstrap_token",
        &network_id,
        crate::telemetry::NOT_APPLICABLE,
        crate::telemetry::NOT_APPLICABLE,
        crate::telemetry::ErrorCategory::None.as_str(),
        crate::telemetry::RESULT_OK
    );
    Ok((StatusCode::CREATED, Json(resp)))
}

pub(crate) async fn list_bootstrap_tokens_handler(
    State(state): State<SharedAppState>,
    AuthenticatedUser(user_id): AuthenticatedUser,
    axum::extract::Path(network_id): axum::extract::Path<String>,
) -> Result<Json<Vec<service::BootstrapTokenView>>, service::ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Viewer)
        .await?;
    let mesh = state.mesh.snapshot();
    Ok(Json(list_bootstrap_tokens(&mesh, &network_id)?))
}
#[utoipa::path(
    delete,
    path = "/api/v1/networks/{network_id}/bootstrap-tokens/{token_id}",
    tag = "bootstrap-tokens",
    params(
        ("network_id" = String, Path, description = "network_id"),
        ("token_id" = String, Path, description = "token_id"),
    ),
    responses(
        (status = 204, description = "Revoke a bootstrap token")
    )
)]
pub(crate) async fn revoke_bootstrap_token_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    axum::extract::Path((network_id, token_id)): axum::extract::Path<(String, String)>,
) -> Result<StatusCode, service::ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    let _persist = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let (revoked_at, staged) = {
        let mut staged = state.mesh.stage_cow();
        let revoked_at = revoke_bootstrap_token(&mut staged, &network_id, &token_id)?;
        (revoked_at, staged)
    };
    crate::persist::revoke_bootstrap_token_db(
        state.auth.pool(),
        &meshlet_domain::BootstrapTokenId(token_id.clone()),
        &revoked_at,
    )
    .await
    .map_err(crate::persist::internal)?;
    state
        .mesh
        .commit_network_preserving_epoch(&network_id, &staged);
    crate::audit::record_or_fail(
        &state,
        Some(&user_id.0),
        "bootstrap_token.revoked",
        "bootstrap_token",
        Some(token_id.as_str()),
        Some(serde_json::json!({ "network_id": network_id })),
    )
    .await?;
    crate::op_log!(
        info,
        "network",
        "revoke_bootstrap_token",
        &network_id,
        crate::telemetry::NOT_APPLICABLE,
        crate::telemetry::NOT_APPLICABLE,
        crate::telemetry::ErrorCategory::None.as_str(),
        crate::telemetry::RESULT_OK
    );
    Ok(StatusCode::NO_CONTENT)
}
