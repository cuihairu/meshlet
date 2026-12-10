//! Publishing-check wiring: exposes meshlet-publish's authorization decisions as server routes.

use axum::{extract::State, http::StatusCode, Json};
use meshlet_publish::{AuthorizationDecision, AuthorizationPolicy, AuthorizedClient};

use crate::auth::{CsrfHeader, SharedAppState, WriteUser};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PublishCheckRequest {
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub remote: std::net::SocketAddr,
    #[serde(default)]
    pub auth_header: Option<String>,
    #[serde(default)]
    pub policy: AuthorizationPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PublishCheckResponse {
    pub allowed: bool,
    pub reason: String,
}

#[utoipa::path(
    post,
    path = "/api/v1/publish/routes/check",
    tag = "publish",
    responses(
        (status = 200, description = "Validate a candidate publish route", body = PublishCheckResponse)
    )
)]
pub(crate) async fn publish_check_handler(
    State(_state): State<SharedAppState>,
    WriteUser(_user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    Json(req): Json<PublishCheckRequest>,
) -> Result<Json<PublishCheckResponse>, StatusCode> {
    let mut client = AuthorizedClient::from_socket(req.remote);
    if let Some(auth_header) = req.auth_header {
        client = client.with_auth_header(auth_header);
    }
    let allowed = req.policy.authorize(&client) == AuthorizationDecision::Allowed;
    let reason = if allowed {
        "authorized"
    } else {
        "source or bearer token not authorized"
    };
    Ok(Json(PublishCheckResponse {
        allowed,
        reason: reason.to_owned(),
    }))
}
