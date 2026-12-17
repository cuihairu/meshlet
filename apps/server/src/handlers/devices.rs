//! Device endpoints: listing, revocation (credential invalidation and tracing outside the lock), and MT-005 label updates
//! (no revision is recorded; the audit entry commits in the same transaction as the labels).

use crate::auth::{AuthenticatedUser, CsrfHeader, SharedAppState, WriteUser};
use crate::service;
use crate::service::{list_devices, revoke_device};
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use meshlet_domain::auth::rbac::NetworkRole;
#[utoipa::path(
    get,
    path = "/api/v1/networks/{network_id}/devices",
    tag = "devices",
    params(
        ("network_id" = String, Path, description = "network_id"),
    ),
    responses(
        (status = 200, description = "List the devices of a network", body = service::DeviceView)
    )
)]
pub(crate) async fn list_devices_handler(
    State(state): State<SharedAppState>,
    AuthenticatedUser(user_id): AuthenticatedUser,
    axum::extract::Path(network_id): axum::extract::Path<String>,
) -> Result<Json<Vec<service::DeviceView>>, service::ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Viewer)
        .await?;
    let guard = state.mesh.lock().unwrap();
    Ok(Json(list_devices(&guard, &network_id)?))
}
#[utoipa::path(
    post,
    path = "/api/v1/networks/{network_id}/devices/{device_id}/revoke",
    tag = "devices",
    params(
        ("network_id" = String, Path, description = "network_id"),
        ("device_id" = String, Path, description = "device_id"),
    ),
    responses(
        (status = 200, description = "Revoke a device", body = service::RevisionRef)
    )
)]
pub(crate) async fn revoke_device_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    axum::extract::Path((network_id, device_id)): axum::extract::Path<(String, String)>,
) -> Result<(StatusCode, Json<service::RevisionRef>), service::ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    // Finish revocation + revision bookkeeping + persistence first (in one
    // critical section), then invalidate the agent credential and record the
    // trail outside the lock.
    let _persist = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let (rev, device, revision, staged) = {
        let mut staged = state.mesh.stage_cow();
        let rev = revoke_device(&mut staged, &network_id, &device_id)?;
        let device = staged
            .registry
            .find_by_id(&meshlet_domain::DeviceId(device_id.clone()))
            .expect("just revoked")
            .clone();
        let revision = staged
            .ledger
            .get(
                &meshlet_domain::NetworkId(network_id.clone()),
                rev.revision_id,
            )
            .expect("just recorded")
            .clone();
        (rev, device, revision, staged)
    };
    let audit = crate::persist::AuditDraft {
        actor_id: Some(&user_id.0),
        action: "device.revoked",
        target_type: "device",
        target_id: &device_id,
        detail: Some(serde_json::json!({ "network_id": network_id })),
    };
    crate::persist::commit_revoke_device(state.auth.pool(), &device, &revision, &audit)
        .await
        .map_err(crate::persist::internal)?;
    state.mesh.commit_network(&network_id, &staged);
    crate::op_log!(
        info,
        "device",
        "revoke_device",
        &network_id,
        &device_id,
        &rev.revision_id.to_string(),
        crate::telemetry::ErrorCategory::None.as_str(),
        crate::telemetry::RESULT_OK
    );
    Ok((StatusCode::ACCEPTED, Json(rev)))
}

/// MT-005 device label update (`POST /api/v1/networks/{network_id}/devices/{device_id}/labels`).
/// Labels are routing metadata: no revision is recorded and no desired-config
/// apply is triggered; the in-memory change and persistence happen in one
/// critical section, and the audit entry commits in the same transaction as the
/// labels ("no audit trail, no pass-through").
#[utoipa::path(
    post,
    path = "/api/v1/networks/{network_id}/devices/{device_id}/labels",
    tag = "devices",
    params(
        ("network_id" = String, Path, description = "network_id"),
        ("device_id" = String, Path, description = "device_id"),
    ),
    responses(
        (status = 200, description = "Replace a device's labels", body = service::DeviceView)
    )
)]
pub(crate) async fn set_device_labels_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    axum::extract::Path((network_id, device_id)): axum::extract::Path<(String, String)>,
    Json(req): Json<service::SetDeviceLabelsRequest>,
) -> Result<Json<service::DeviceView>, service::ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    let _persist = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    // Clone first → mutate the clone (the mesh lock is released before the
    // await, so the future must be Send) → only swap the staged state into the
    // live state after persistence succeeds ("no persistence, no pass-through",
    // the same discipline as revoke/approve).
    let (device, staged) = {
        let mut staged = state.mesh.stage_cow();
        let device = service::set_device_labels(&mut staged, &network_id, &device_id, req.labels)?;
        (device, staged)
    };
    let audit = crate::persist::AuditDraft {
        actor_id: Some(&user_id.0),
        action: "device.labels_set",
        target_type: "device",
        target_id: &device_id,
        detail: Some(serde_json::json!({ "network_id": network_id, "labels": device.labels })),
    };
    crate::persist::commit_device_labels(state.auth.pool(), &device, &audit)
        .await
        .map_err(crate::persist::internal)?;
    state.mesh.commit_network(&network_id, &staged);
    let view = service::device_view(&state.mesh.lock().unwrap(), &network_id, &device_id)?;
    crate::op_log!(
        info,
        "device",
        "set_device_labels",
        &network_id,
        &device_id,
        crate::telemetry::NOT_APPLICABLE,
        crate::telemetry::ErrorCategory::None.as_str(),
        crate::telemetry::RESULT_OK
    );
    Ok(Json(view))
}

/// Reassign a device's overlay VIP (`POST .../devices/{device_id}/virtual-ip`).
///
/// The address exchange, the desired-config revision and the persistence follow
/// the revoke discipline exactly: everything is computed on a clone under the
/// mesh lock, committed in one transaction (`commit_device_virtual_ip`: the
/// device row + revision + audit), and only then swapped into the live state —
/// "no persistence, no pass-through". The response carries the device view (so
/// the console sees the new address) plus the revision reference; the agent
/// converges through the normal plan apply.
#[utoipa::path(
    post,
    path = "/api/v1/networks/{network_id}/devices/{device_id}/virtual-ip",
    tag = "devices",
    params(
        ("network_id" = String, Path, description = "network_id"),
        ("device_id" = String, Path, description = "device_id"),
    ),
    responses(
        (status = 202, description = "Accepted; the device view carries the new address and the revision is pending apply", body = service::SetDeviceVirtualIpResponse),
        (status = 400, description = "Target outside the pool / network or broadcast address / hub address"),
        (status = 404, description = "Device not found"),
        (status = 409, description = "Target held by another device, device pending, or target equals the current address"),
    )
)]
pub(crate) async fn set_device_virtual_ip_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    axum::extract::Path((network_id, device_id)): axum::extract::Path<(String, String)>,
    Json(req): Json<service::SetDeviceVirtualIpRequest>,
) -> Result<(StatusCode, Json<service::SetDeviceVirtualIpResponse>), service::ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    // Clone first → mutate the clone (the mesh lock is released before the
    // await, so the future must be Send) → persist → swap in, the same
    // discipline as revoke/labels ("no persistence, no pass-through").
    let _persist = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let (device, rev, revision_row, staged) = {
        let mut staged = state.mesh.stage_cow();
        let rev =
            service::reassign_device_ip(&mut staged, &network_id, &device_id, req.virtual_ipv4)?;
        let device = staged
            .registry
            .find_by_id(&meshlet_domain::DeviceId(device_id.clone()))
            .expect("just reassigned")
            .clone();
        let revision_row = staged
            .ledger
            .get(
                &meshlet_domain::NetworkId(network_id.clone()),
                rev.revision_id,
            )
            .expect("just recorded")
            .clone();
        (device, rev, revision_row, staged)
    };
    let audit = crate::persist::AuditDraft {
        actor_id: Some(&user_id.0),
        action: "device.virtual_ip_set",
        target_type: "device",
        target_id: &device_id,
        detail: Some(serde_json::json!({
            "network_id": network_id,
            "virtual_ipv4": device.virtual_ipv4.to_string(),
        })),
    };
    crate::persist::commit_device_virtual_ip(state.auth.pool(), &device, &revision_row, &audit)
        .await
        .map_err(crate::persist::internal)?;
    state.mesh.commit_network(&network_id, &staged);
    let view = service::device_view(&state.mesh.lock().unwrap(), &network_id, &device_id)?;
    crate::op_log!(
        info,
        "device",
        "set_device_virtual_ip",
        &network_id,
        &device_id,
        &rev.revision_id.to_string(),
        crate::telemetry::ErrorCategory::None.as_str(),
        crate::telemetry::RESULT_OK
    );
    Ok((
        StatusCode::ACCEPTED,
        Json(service::SetDeviceVirtualIpResponse {
            device: view,
            revision: rev,
        }),
    ))
}
