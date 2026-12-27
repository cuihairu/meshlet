//! Device bootstrap registration (public endpoint, the device arrives holding a
//! bootstrap token): the registration lands as Pending → the control center
//! approves/denies it. Exact authenticated retries reuse the registration.

use crate::auth::{AuthenticatedUser, CsrfHeader, SharedAppState, WriteUser};
use crate::service;
use crate::service::{
    approve_registration, deny_registration, list_registrations, register_device,
};
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use meshlet_domain::auth::rbac::NetworkRole;

use meshlet_domain::{token_hash, DeviceId};
use service::ServiceError;

// The random installation secret is persisted by the client before POST.
// Returning a response for an exact retry requires that secret, never just
// the public key, machine fingerprint, device name or shared bootstrap code.
async fn enroll(
    pool: &sqlx::SqlitePool,
    staged: &mut service::MeshState,
    mut req: service::RegisterDeviceRequest,
    network: &str,
    bootstrap_hash: &str,
    limiter: &meshlet_domain::auth::RateLimiter,
) -> Result<(StatusCode, service::RegisterDeviceResponse, bool), ServiceError> {
    let valid = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
    if !valid(&req.machine_fingerprint)
        || !valid(&req.registration_secret)
        || req.device_name.trim().is_empty()
    {
        return Err(ServiceError::InvalidInput(
            "invalid enrollment identity".into(),
        ));
    }
    let automatic = req.bootstrap_token.is_empty();
    if automatic {
        use base64::Engine;
        if !base64::engine::general_purpose::STANDARD
            .decode(&req.public_key)
            .is_ok_and(|key| key.len() == 32 && key.iter().any(|b| *b != 0))
        {
            return Err(ServiceError::InvalidInput(
                "invalid device public key".into(),
            ));
        }
    }
    if req.device_name.len() > 128
        || req.device_name.chars().any(char::is_control)
        || req.public_key.len() > 128
        || req.registration_secret.len() != 64
    {
        return Err(ServiceError::InvalidInput("invalid device metadata".into()));
    }
    if !automatic
        && !staged
            .bootstrap_tokens
            .get(bootstrap_hash)
            .is_some_and(|t| t.revoked_at.is_none())
    {
        return Err(ServiceError::InvalidBootstrapToken);
    }
    let machine = req.machine_fingerprint.to_ascii_lowercase();
    let raw = token_hash(&format!(
        "meshlet-enrollment-v1:{}",
        req.registration_secret
    ));
    let hash = token_hash(&raw);
    let request_hash = token_hash(
        &serde_json::json!([
            bootstrap_hash,
            machine,
            req.device_name,
            req.platform,
            req.public_key
        ])
        .to_string(),
    );
    let existing = sqlx::query_as::<_, (String,String,String)>(
        "SELECT a.device_id, a.created_at, e.request_hash FROM device_enrollments e
         JOIN agent_tokens a USING(token_hash) WHERE e.token_hash=? AND e.network_id=? AND a.revoked_at IS NULL"
    ).bind(&hash).bind(network).fetch_optional(pool).await.map_err(crate::persist::internal)?;
    if let Some((id, requested_at, saved)) = existing {
        if saved != request_hash {
            return Err(ServiceError::Conflict(
                "registration parameters changed".into(),
            ));
        }
        let device_id = DeviceId(id.clone());
        let status = if staged.registry.find_registration(&device_id).is_some() {
            "pending"
        } else if staged
            .registry
            .find_by_id(&device_id)
            .is_some_and(|d| d.is_active())
        {
            "active"
        } else {
            return Err(ServiceError::InvalidBootstrapToken);
        };
        return Ok((
            StatusCode::OK,
            service::RegisterDeviceResponse {
                device_id: id,
                network_id: network.to_owned(),
                status: status.into(),
                agent_token: raw,
                requested_at,
            },
            false,
        ));
    }
    // A revoked credential must never become active again, including when
    // a previous request is replayed using a different bootstrap code.
    if sqlx::query_scalar::<_, i64>("SELECT count(*) FROM agent_tokens WHERE token_hash=?")
        .bind(&hash)
        .fetch_one(pool)
        .await
        .map_err(crate::persist::internal)?
        != 0
    {
        return Err(ServiceError::InvalidBootstrapToken);
    }
    if automatic {
        let denied = sqlx::query_scalar::<_, String>(
            "SELECT network_id FROM denied_enrollments WHERE token_hash=?",
        )
        .bind(&hash)
        .fetch_optional(pool)
        .await
        .map_err(crate::persist::internal)?;
        if denied.is_some() {
            return Ok((
                StatusCode::OK,
                service::RegisterDeviceResponse {
                    status: "denied".into(),
                    device_id: String::new(),
                    network_id: String::new(),
                    agent_token: String::new(),
                    requested_at: String::new(),
                },
                false,
            ));
        }
        if !limiter.check(network, std::time::Instant::now())
            || staged
                .registry
                .registrations()
                .iter()
                .filter(|r| r.network_id.0 == network)
                .count()
                >= 256
        {
            return Err(ServiceError::Conflict(
                "automatic registration queue busy".into(),
            ));
        }
    } else if staged
        .bootstrap_tokens
        .get(bootstrap_hash)
        .is_some_and(|bt| bt.max_uses.is_some_and(|max| bt.used_count >= max))
    {
        return Err(ServiceError::InvalidBootstrapToken);
    }
    let ids = sqlx::query_scalar::<_, String>(
        "SELECT a.device_id FROM device_enrollments e JOIN agent_tokens a USING(token_hash)
         WHERE e.network_id=? AND e.machine_fingerprint=? AND a.revoked_at IS NULL",
    )
    .bind(network)
    .bind(&machine)
    .fetch_all(pool)
    .await
    .map_err(crate::persist::internal)?;
    let mut replaces = None;
    for id in ids {
        let target = DeviceId(id.clone());
        if staged.registry.find_registration(&target).is_some() {
            return Err(ServiceError::Conflict(
                "machine already has a pending request".into(),
            ));
        }
        if let Some(device) = staged
            .registry
            .find_by_id(&target)
            .filter(|d| d.is_active())
        {
            if replaces.is_some() || device.network_id.0 != network {
                return Err(ServiceError::Conflict("ambiguous recovery target".into()));
            }
            // A separate pending id has no plan or existing device privileges.
            req.device_name = format!("{} [recovery {}]", device.name, id);
            replaces = Some(id);
        }
    }
    let platform = req.platform.clone();
    let mut resp = if automatic {
        meshlet_operations::operations::create_pending_registration(
            staged,
            req,
            network.to_owned(),
        )?
    } else {
        register_device(staged, req)?
    };
    let r = staged
        .registry
        .find_registration(&DeviceId(resp.device_id.clone()))
        .expect("just registered")
        .clone();
    let mut tx = pool.begin().await.map_err(crate::persist::internal)?;
    if !automatic {
        let updated = sqlx::query("UPDATE bootstrap_tokens SET used_count=used_count+1 WHERE token_hash=? AND network_id=? AND revoked_at IS NULL AND (max_uses IS NULL OR used_count<max_uses)")
        .bind(bootstrap_hash).bind(network).execute(&mut *tx).await.map_err(crate::persist::internal)?;
        if updated.rows_affected() != 1 {
            return Err(ServiceError::InvalidBootstrapToken);
        }
    }
    sqlx::query("INSERT INTO device_registrations(id,network_id,name,public_key,platform,requested_at) VALUES (?,?,?,?,?,?)")
        .bind(&r.id.0).bind(network).bind(&r.name).bind(&r.public_key).bind(&platform).bind(&r.requested_at)
        .execute(&mut *tx).await.map_err(crate::persist::internal)?;
    meshlet_operations::persist::save_seq_tx(
        &mut tx,
        "registration_seq",
        staged.registration_seq(),
    )
    .await
    .map_err(crate::persist::internal)?;
    sqlx::query("INSERT INTO agent_tokens(token_hash,device_id,created_at) VALUES (?,?,?)")
        .bind(&hash)
        .bind(&r.id.0)
        .bind(&r.requested_at)
        .execute(&mut *tx)
        .await
        .map_err(crate::persist::internal)?;
    sqlx::query("INSERT INTO device_enrollments(token_hash,network_id,machine_fingerprint,request_hash,replaces_id,automatic) VALUES (?,?,?,?,?,?)")
        .bind(&hash).bind(network).bind(machine).bind(request_hash).bind(replaces).bind(automatic)
        .execute(&mut *tx).await.map_err(crate::persist::internal)?;
    let audit = crate::persist::AuditDraft {
        actor_id: None,
        action: "device.registered",
        target_type: "device",
        target_id: &r.id.0,
        detail: Some(serde_json::json!({"network_id":network, "name":r.name})),
    };
    meshlet_operations::persist::insert_audit_tx(&mut tx, &audit)
        .await
        .map_err(crate::persist::internal)?;
    tx.commit().await.map_err(crate::persist::internal)?;
    resp.agent_token = raw;
    Ok((StatusCode::CREATED, resp, true))
}

/// Device bootstrap registration (public endpoint; the device arrives with a
/// bootstrap token, no user session). Records a Pending request and issues the
/// same agent credential only on an exact authenticated replay.
#[utoipa::path(
    post,
    path = "/api/v1/device-registrations",
    tag = "registrations",
    responses(
        (status = 201, description = "New pending request", body = service::RegisterDeviceResponse),
        (status = 200, description = "Idempotent retry", body = service::RegisterDeviceResponse)
    )
)]
pub(crate) async fn register_device_handler(
    State(state): State<SharedAppState>,
    Json(req): Json<service::RegisterDeviceRequest>,
) -> Result<(StatusCode, Json<service::RegisterDeviceResponse>), service::ServiceError> {
    let automatic = req.bootstrap_token.is_empty();
    let token_hash = meshlet_domain::token_hash(&req.bootstrap_token);
    let network_id = if automatic {
        let networks = service::list_networks(&state.mesh.snapshot());
        let mut eligible = networks.iter().filter(|n| {
            n.status == "active"
                && state
                    .automatic_registration_network
                    .as_ref()
                    .is_none_or(|id| &n.id == id)
        });
        let n = eligible.next().ok_or_else(|| {
            ServiceError::Conflict("no automatic registration network configured".into())
        })?;
        if eligible.next().is_some() {
            return Err(ServiceError::Conflict(
                "select a default registration network on the server".into(),
            ));
        }
        n.id.clone()
    } else {
        state
            .mesh
            .snapshot()
            .bootstrap_tokens
            .get(&token_hash)
            .map(|t| t.network_id.0.clone())
            .ok_or(ServiceError::InvalidBootstrapToken)?
    };
    let _persist = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let pool = state.auth.pool();
    let mut staged = state.mesh.stage_cow();
    let (status, mut resp, created) = enroll(
        pool,
        &mut staged,
        req,
        &network_id,
        &token_hash,
        &state.registration_limiter,
    )
    .await?;
    if automatic && resp.status != "active" {
        resp.agent_token.clear();
        resp.network_id.clear();
    }
    if !created {
        return Ok((status, Json(resp)));
    }
    state
        .mesh
        .commit_network_preserving_epoch(&network_id, &staged);
    crate::op_log!(
        info,
        "device",
        "register",
        &network_id,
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
    let mut rows = list_registrations(&state.mesh.snapshot(), &network_id)?;
    let targets = sqlx::query_as::<_, (String,Option<String>,bool)>(
        "SELECT a.device_id,e.replaces_id,e.automatic FROM device_enrollments e JOIN agent_tokens a USING(token_hash)
         WHERE e.network_id=? AND a.revoked_at IS NULL"
    ).bind(&network_id).fetch_all(state.auth.pool()).await.map_err(crate::persist::internal)?;
    for row in &mut rows {
        if let Some((_, target, automatic)) = targets.iter().find(|(id, _, _)| id == &row.id) {
            row.replaces_id = target.clone();
            row.automatic = *automatic;
        }
    }
    Ok(Json(rows))
}

#[derive(serde::Deserialize)]
pub(crate) struct Approval {
    replace: Option<String>,
}

/// Approve a registration: the Pending request is promoted to a device (this is
/// when the overlay address gets allocated). Recovery requires explicit
/// confirmation and rebinds the pending credential to the original device.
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
    axum::extract::Query(approval): axum::extract::Query<Approval>,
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
    let target = sqlx::query_scalar::<_, Option<String>>(
        "SELECT e.replaces_id FROM device_enrollments e JOIN agent_tokens a USING(token_hash)
         WHERE e.network_id=? AND a.device_id=? AND a.revoked_at IS NULL",
    )
    .bind(&network_id)
    .bind(&device_id)
    .fetch_optional(state.auth.pool())
    .await
    .map_err(crate::persist::internal)?
    .ok_or_else(|| ServiceError::DeviceNotFound(device_id.clone()))?;
    if approval.replace != target {
        return Err(ServiceError::Conflict(
            "explicit confirmation of the recovery target is required".into(),
        ));
    }
    let (registration, device, revision, revision_id, approved_at, audit_detail, staged) = {
        let mut staged = state.mesh.stage_cow();
        let (registration, device, revision_id) = if let Some(id) = &target {
            let r = deny_registration(&mut staged, &network_id, &device_id)?;
            let old = staged
                .registry
                .find_by_id_mut(&DeviceId(id.clone()))
                .filter(|d| {
                    d.network_id.0 == network_id && d.is_active() && d.platform == r.platform
                })
                .ok_or_else(|| {
                    ServiceError::Conflict("recovery target is no longer active".into())
                })?;
            old.public_key.clone_from(&r.public_key);
            old.approved_at = Some(service::now());
            old.last_handshake_at = None;
            old.last_seen_at = None;
            old.last_report_at = None;
            old.dataplane_evidence = None;
            let device = old.clone();
            let revision = service::record_revision(&mut staged, &network_id)?;
            (r, device, revision)
        } else {
            approve_registration(&mut staged, &network_id, &device_id)?
        };
        let revision = staged
            .ledger
            .get(&meshlet_domain::NetworkId(network_id.clone()), revision_id)
            .expect("just recorded")
            .clone();
        let approved_at = device.approved_at.clone().expect("just approved");
        let audit_detail = serde_json::json!({
            "registration_id": device_id,
            "new_fingerprint": service::fingerprint_of(&device.public_key),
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
        action: if target.is_some() {
            "device.recovered"
        } else {
            "device.approved"
        },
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
