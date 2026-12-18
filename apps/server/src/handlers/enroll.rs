//! Invite-based enrollment endpoint (public, authenticated by an invite Token): mutate + persist first, then issue the agent credential;
//! the persist lock never spans an await held across the mesh lock (the future must be Send).

use crate::auth::SharedAppState;
use crate::service;
use crate::service::enroll;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
#[utoipa::path(
    post,
    path = "/api/v1/enroll",
    tag = "registrations",
    responses(
        (status = 200, description = "Enroll an agent", body = service::EnrollResponse)
    )
)]
pub(crate) async fn enroll_handler(
    State(state): State<SharedAppState>,
    Json(req): Json<service::EnrollRequest>,
) -> Result<(StatusCode, Json<service::EnrollResponse>), service::ServiceError> {
    // Resolve the invite's network from a lock-free snapshot to select the
    // per-network write gate; `enroll` re-validates and redeems the invite
    // atomically under that gate (closing the concurrent-redeem race without
    // serializing enrollments of unrelated networks).
    let invite_token = req.invite_token.clone();
    let token_hash = meshlet_domain::token_hash(&invite_token);
    let network_id = {
        let mesh = state.mesh.snapshot();
        mesh.invite_by_hash(&token_hash)
            .map(|i| i.network_id.0.clone())
            .ok_or(service::ServiceError::InvalidInviteToken)?
    };
    let _persist = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let (mut resp, device, revision, invite, staged) = {
        let mut staged = state.mesh.stage_cow();
        let resp = enroll(&mut staged, req)?;
        let device = staged
            .registry
            .find_by_id(&meshlet_domain::DeviceId(resp.device_id.clone()))
            .expect("just enrolled")
            .clone();
        let revision = staged
            .ledger
            .get(
                &meshlet_domain::NetworkId(resp.network_id.clone()),
                resp.revision_id,
            )
            .expect("just recorded")
            .clone();
        let invite = staged
            .invite_by_hash(&meshlet_domain::token_hash(&invite_token))
            .expect("invite just redeemed")
            .clone();
        (resp, device, revision, invite, staged)
    };
    let audit = crate::persist::AuditDraft {
        actor_id: None,
        action: "device.enrolled",
        target_type: "device",
        target_id: &resp.device_id,
        detail: Some(serde_json::json!({ "network_id": resp.network_id })),
    };
    let raw_agent_token =
        crate::persist::commit_enrollment(state.auth.pool(), &device, &revision, &invite, &audit)
            .await
            .map_err(crate::persist::internal)?;
    resp.agent_token = raw_agent_token;
    state.mesh.commit_network(&resp.network_id, &staged);
    crate::op_log!(
        info,
        "device",
        "enroll",
        &resp.network_id,
        &resp.device_id,
        &resp.revision_id.to_string(),
        crate::telemetry::ErrorCategory::None.as_str(),
        crate::telemetry::RESULT_OK
    );
    Ok((StatusCode::CREATED, Json(resp)))
}
