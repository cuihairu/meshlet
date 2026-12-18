//! Device bootstrap registration (public endpoint, the device arrives holding a
//! bootstrap token): the registration lands as Pending → the control center
//! approves/denies it; agent credentials are returned exactly once (§11.3).

use crate::auth::{AuthenticatedUser, CsrfHeader, SharedAppState, WriteUser};
use crate::service;
use crate::service::{
    approve_registration, deny_registration, list_registrations, register_device,
};
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use meshlet_domain::auth::rbac::NetworkRole;

/// Device bootstrap registration (public endpoint; the device arrives with a
/// bootstrap token, no user session). Records a Pending request and issues the
/// agent credentials — the credentials are returned **exactly once** (§11.3).
#[utoipa::path(
    post,
    path = "/api/v1/device-registrations",
    tag = "registrations",
    responses(
        (status = 200, description = "Register a device", body = service::RegisterDeviceResponse)
    )
)]
pub(crate) async fn register_device_handler(
    State(state): State<SharedAppState>,
    Json(req): Json<service::RegisterDeviceRequest>,
) -> Result<(StatusCode, Json<service::RegisterDeviceResponse>), service::ServiceError> {
    // Hash the token up front: req is consumed by the service, but we still need
    // to locate the just-incremented bootstrap token to persist it.
    let token_hash = meshlet_domain::token_hash(&req.bootstrap_token);
    // Resolve the target network from a lock-free snapshot to pick the network
    // write gate; `register_device` re-validates token usability under that lock.
    let network_id = {
        let mesh = state.mesh.snapshot();
        mesh.bootstrap_tokens
            .get(&token_hash)
            .map(|t| t.network_id.0.clone())
            .ok_or(service::ServiceError::InvalidBootstrapToken)?
    };
    let _persist = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let (mut resp, registration, seq, token, bootstrap_seq, staged) = {
        let mut staged = state.mesh.stage_cow();
        let resp = register_device(&mut staged, req)?;
        let registration = staged
            .registry
            .find_registration(&meshlet_domain::DeviceId(resp.device_id.clone()))
            .expect("just registered")
            .clone();
        // The use count increments on registration and is persisted in the same step
        // — otherwise the count would roll back after a restart and the max_uses
        // limit could be bypassed by restarting.
        let token = staged
            .bootstrap_tokens
            .get(&token_hash)
            .expect("token validated by service")
            .clone();
        (
            resp,
            registration,
            staged.registration_seq(),
            token,
            staged.bootstrap_seq(),
            staged,
        )
    };
    crate::persist::insert_registration(state.auth.pool(), &registration, seq)
        .await
        .map_err(crate::persist::internal)?;
    crate::persist::save_bootstrap_token(state.auth.pool(), &token, bootstrap_seq)
        .await
        .map_err(crate::persist::internal)?;
    // A Pending registration is not yet an Active device: no device plan changes.
    state
        .mesh
        .commit_network_preserving_epoch(&network_id, &staged);
    let device_id = meshlet_domain::DeviceId(resp.device_id.clone());
    let (raw, _hash) = state
        .agent_tokens
        .issue(&device_id, service::now())
        .await
        .map_err(|e| service::ServiceError::Internal(e.to_string()))?;
    resp.agent_token = raw;
    // The registrant arrives with a bootstrap token, so there is no user actor;
    // raw agent credential material never enters the audit trail (§16.5).
    crate::audit::record_or_fail(
        &state,
        None,
        "device.registered",
        "device",
        Some(&resp.device_id),
        Some(serde_json::json!({
            "network_id": resp.network_id,
            "name": registration.name,
        })),
    )
    .await?;
    crate::op_log!(
        info,
        "device",
        "register",
        &resp.network_id,
        &resp.device_id,
        crate::telemetry::NOT_APPLICABLE,
        crate::telemetry::ErrorCategory::None.as_str(),
        crate::telemetry::RESULT_OK
    );
    Ok((StatusCode::CREATED, Json(resp)))
}
#[utoipa::path(
    get,
    path = "/api/v1/networks/{network_id}/registrations",
    tag = "registrations",
    params(
        ("network_id" = String, Path, description = "network_id"),
    ),
    responses(
        (status = 200, description = "List pending registrations", body = service::RegistrationView)
    )
)]
pub(crate) async fn list_registrations_handler(
    State(state): State<SharedAppState>,
    AuthenticatedUser(user_id): AuthenticatedUser,
    axum::extract::Path(network_id): axum::extract::Path<String>,
) -> Result<Json<Vec<service::RegistrationView>>, service::ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Viewer)
        .await?;
    let mesh = state.mesh.snapshot();
    Ok(Json(list_registrations(&mesh, &network_id)?))
}

/// Approve a registration: the Pending request is promoted to a device (this is
/// when the overlay address gets allocated), and a new revision is pushed along
/// with the desired config; the Pending credential is voided and replaced with
/// a fresh one (returned exactly once).
#[utoipa::path(
    post,
    path = "/api/v1/networks/{network_id}/devices/{device_id}/approve",
    tag = "registrations",
    params(
        ("network_id" = String, Path, description = "network_id"),
        ("device_id" = String, Path, description = "device_id"),
    ),
    responses(
        (status = 200, description = "Approve a registration", body = service::ApproveRegistrationResponse)
    )
)]
pub(crate) async fn approve_registration_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    axum::extract::Path((network_id, device_id)): axum::extract::Path<(String, String)>,
) -> Result<(StatusCode, Json<service::ApproveRegistrationResponse>), service::ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    let _persist = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let (registration, device, revision, revision_id, approved_at, audit_detail, staged) = {
        let mut staged = state.mesh.stage_cow();
        let (registration, device, revision_id) =
            approve_registration(&mut staged, &network_id, &device_id)?;
        let revision = staged
            .ledger
            .get(&meshlet_domain::NetworkId(network_id.clone()), revision_id)
            .expect("just recorded")
            .clone();
        let approved_at = device.approved_at.clone().expect("just approved");
        let audit_detail = serde_json::json!({
            "network_id": network_id,
            "virtual_ipv4": device.virtual_ipv4.to_string(),
            "revision_id": revision_id,
        });
        (
            registration,
            device,
            revision,
            revision_id,
            approved_at,
            audit_detail,
            staged,
        )
    };
    let audit = crate::persist::AuditDraft {
        actor_id: Some(&user_id.0),
        action: "device.approved",
        target_type: "device",
        target_id: &device.id.to_string(),
        detail: Some(audit_detail.clone()),
    };
    crate::persist::commit_approve_registration(
        state.auth.pool(),
        &registration,
        &device,
        &revision,
        &audit,
    )
    .await
    .map_err(crate::persist::internal)?;
    state.mesh.commit_network(&network_id, &staged);
    let resp = service::ApproveRegistrationResponse {
        device_id: device.id.to_string(),
        network_id: device.network_id.to_string(),
        virtual_ipv4: device.virtual_ipv4,
        fingerprint: crate::service::fingerprint_of(&device.public_key),
        revision_id,
        apply_status: meshlet_domain::ApplyStatus::Pending.as_str().to_string(),
        approved_at,
    };
    crate::op_log!(
        info,
        "device",
        "approve_registration",
        &network_id,
        &resp.device_id,
        &revision_id.to_string(),
        crate::telemetry::ErrorCategory::None.as_str(),
        crate::telemetry::RESULT_OK
    );
    Ok((StatusCode::CREATED, Json(resp)))
}

/// Deny a registration: the request is removed and the Pending credential is
/// voided. No revision is recorded (the desired config has never included a
/// Pending request).
#[utoipa::path(
    post,
    path = "/api/v1/networks/{network_id}/devices/{device_id}/deny",
    tag = "registrations",
    params(
        ("network_id" = String, Path, description = "network_id"),
        ("device_id" = String, Path, description = "device_id"),
    ),
    responses(
        (status = 204, description = "Deny a registration")
    )
)]
pub(crate) async fn deny_registration_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    axum::extract::Path((network_id, device_id)): axum::extract::Path<(String, String)>,
) -> Result<StatusCode, service::ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    let _persist = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let (registration, staged) = {
        let mut staged = state.mesh.stage_cow();
        let registration = deny_registration(&mut staged, &network_id, &device_id)?;
        (registration, staged)
    };
    // The request row and the Pending credential are cleaned up in the same
    // transaction (persist::delete_registration_db).
    crate::persist::delete_registration_db(state.auth.pool(), &registration.id)
        .await
        .map_err(crate::persist::internal)?;
    state
        .mesh
        .commit_network_preserving_epoch(&network_id, &staged);
    crate::audit::record_or_fail(
        &state,
        Some(&user_id.0),
        "device.denied",
        "device",
        Some(&registration.id.to_string()),
        Some(serde_json::json!({
            "network_id": network_id,
            "name": registration.name,
        })),
    )
    .await?;
    crate::op_log!(
        info,
        "device",
        "deny_registration",
        &network_id,
        &registration.id.to_string(),
        crate::telemetry::NOT_APPLICABLE,
        crate::telemetry::ErrorCategory::None.as_str(),
        crate::telemetry::RESULT_OK
    );
    Ok(StatusCode::NO_CONTENT)
}
