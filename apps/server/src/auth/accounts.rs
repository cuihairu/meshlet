//! ADR-016: account lifecycle, registration policy, invitations and
//! network membership endpoints.
//!
//! All authorization is enforced server-side via extractors
//! ([`InstanceOwnerUser`] / [`AccountManagerUser`]) and
//! [`SharedAppState::require_network_role`] — never by hiding console buttons.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use meshlet_domain::auth::rbac::{
    allowed_new_instance_role, check_self_registration, clamp_network_grant, AccountStatus,
    InstanceRole, NetworkRole, RegistrationMode,
};
use meshlet_domain::auth::{validate_email, validate_password, User};
use meshlet_domain::{generate_token, UserId};
use serde::{Deserialize, Serialize};

use super::endpoints::open_session;
use super::extract::record_audit;
use super::rbac_store::{AccountInvitationRow, NewInvitation, RbacStoreError};
use super::{
    AccountManagerUser, AppState, AuthApiError, CsrfHeader, InstanceOwnerUser, SharedAppState,
    WriteUser,
};
use crate::service;

const DEFAULT_INVITE_TTL_SECS: u64 = 86_400;

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RegistrationPolicyView {
    /// `false` until `/auth/bootstrap` creates the first Owner account.
    pub initialized: bool,
    pub mode: RegistrationMode,
    pub require_device_approval: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SetRegistrationPolicyRequest {
    pub mode: RegistrationMode,
    #[serde(default = "default_true")]
    pub require_device_approval: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AccountView {
    pub user_id: String,
    pub email: String,
    pub instance_role: InstanceRole,
    pub status: AccountStatus,
    pub must_change_password: bool,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CreateAccountRequest {
    pub email: String,
    #[serde(default)]
    pub instance_role: Option<InstanceRole>,
    /// `true` = issue a one-time activation invitation instead of a temporary password.
    #[serde(default)]
    pub send_invite: bool,
}

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CreateAccountResponse {
    /// Present when a temporary password was generated (shown exactly once).
    pub account: Option<AccountView>,
    /// Random temporary password (`must_change_password = true`).
    pub temporary_password: Option<String>,
    /// Present when `send_invite = true`: one-time activation token.
    pub invitation: Option<InvitationCreatedResponse>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SetAccountRoleRequest {
    pub instance_role: InstanceRole,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CreateInvitationRequest {
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub instance_role: Option<InstanceRole>,
    #[serde(default)]
    pub network_id: Option<String>,
    #[serde(default)]
    pub network_role: Option<NetworkRole>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct InvitationView {
    pub id: String,
    pub email: Option<String>,
    pub instance_role: InstanceRole,
    pub network_id: Option<String>,
    pub network_role: Option<NetworkRole>,
    pub invited_by: String,
    pub created_at: String,
    pub expires_at: String,
    pub used_at: Option<String>,
    pub revoked_at: Option<String>,
}

impl From<AccountInvitationRow> for InvitationView {
    fn from(row: AccountInvitationRow) -> Self {
        Self {
            id: row.id,
            email: row.email,
            instance_role: row.instance_role,
            network_id: row.network_id,
            network_role: row.network_role,
            invited_by: row.invited_by.0,
            created_at: row.created_at,
            expires_at: row.expires_at,
            used_at: row.used_at,
            revoked_at: row.revoked_at,
        }
    }
}

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct InvitationCreatedResponse {
    pub invitation: InvitationView,
    /// Raw one-time token (`mli_…`), returned exactly once.
    pub token: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RegisterAccountRequest {
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub invite_token: Option<String>,
}

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RegisterAccountResponse {
    pub user_id: String,
    pub email: String,
    pub instance_role: InstanceRole,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct NetworkMemberView {
    pub user_id: String,
    pub email: String,
    pub role: NetworkRole,
    pub granted_by: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PutNetworkMemberRequest {
    pub user_id: String,
    pub role: NetworkRole,
}

fn map_rbac_err(e: RbacStoreError) -> AuthApiError {
    match e {
        RbacStoreError::Domain(err) => AuthApiError::ForbiddenRole(err.to_string()),
        RbacStoreError::AccountNotFound | RbacStoreError::NetworkNotFound => {
            AuthApiError::NotFound(e.to_string())
        }
        RbacStoreError::InvitationInvalid => {
            AuthApiError::InvalidInput("invitation is invalid, used, revoked, or expired".into())
        }
        RbacStoreError::Db(err) => {
            if err.to_string().contains("UNIQUE constraint failed") {
                AuthApiError::InvalidInput("email already registered".into())
            } else {
                AuthApiError::Internal(err.to_string())
            }
        }
    }
}

async fn hash_password_blocking(
    state: &AppState,
    password: String,
) -> Result<String, AuthApiError> {
    validate_password(&password).map_err(|e| AuthApiError::InvalidInput(e.to_string()))?;
    let _permit = state
        .auth_blocking
        .acquire()
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?;
    tokio::task::spawn_blocking(move || meshlet_domain::auth::hash_password(&password))
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?
        .map_err(|e| AuthApiError::Internal(e.to_string()))
}

// ---------------------------------------------------------------------------
// Registration policy
// ---------------------------------------------------------------------------

/// `GET /api/v1/auth/policy` (public: lets the login page know whether the
/// instance is initialized and whether self-registration is open/invite-only).
#[utoipa::path(
    get,
    path = "/api/v1/auth/policy",
    tag = "auth",
    responses(
        (status = 200, description = "Success", body = RegistrationPolicyView)
    )
)]
pub async fn get_policy_handler(
    State(state): State<SharedAppState>,
) -> Result<Json<RegistrationPolicyView>, AuthApiError> {
    let initialized = state
        .auth
        .user_count()
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?
        > 0;
    let policy = state
        .auth
        .registration_policy()
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?;
    Ok(Json(RegistrationPolicyView {
        initialized,
        mode: policy.mode,
        require_device_approval: policy.require_device_approval,
    }))
}

/// `PUT /api/v1/auth/policy` (Instance Owner only).
#[utoipa::path(
    put,
    path = "/api/v1/auth/policy",
    tag = "auth",
    responses(
        (status = 200, description = "Success", body = RegistrationPolicyView)
    )
)]
pub async fn set_policy_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    InstanceOwnerUser(_owner): InstanceOwnerUser,
    CsrfHeader: CsrfHeader,
    Json(req): Json<SetRegistrationPolicyRequest>,
) -> Result<Json<RegistrationPolicyView>, AuthApiError> {
    state.require_console_ready(&user_id).await?;
    state
        .auth
        .set_registration_policy(
            req.mode,
            req.require_device_approval,
            &user_id,
            &service::now(),
        )
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?;
    record_audit(
        &state,
        Some(&user_id.0),
        "auth.policy_update",
        None,
        Some(serde_json::json!({
            "mode": req.mode.as_str(),
            "require_device_approval": req.require_device_approval,
        })),
    )
    .await?;
    let policy = state
        .auth
        .registration_policy()
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?;
    Ok(Json(RegistrationPolicyView {
        initialized: true,
        mode: policy.mode,
        require_device_approval: policy.require_device_approval,
    }))
}

// ---------------------------------------------------------------------------
// Accounts
// ---------------------------------------------------------------------------

/// `GET /api/v1/auth/accounts` (Owner / Admin).
#[utoipa::path(
    get,
    path = "/api/v1/auth/accounts",
    tag = "auth",
    responses(
        (status = 200, description = "Success", body = Vec<AccountView>)
    )
)]
pub async fn list_accounts_handler(
    State(state): State<SharedAppState>,
    AccountManagerUser(user_id): AccountManagerUser,
) -> Result<Json<Vec<AccountView>>, AuthApiError> {
    state.require_console_ready(&user_id).await?;
    let rows = state
        .auth
        .list_accounts()
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?;
    Ok(Json(
        rows.into_iter()
            .map(|r| AccountView {
                user_id: r.id.0,
                email: r.email,
                instance_role: r.instance_role,
                status: r.status,
                must_change_password: r.must_change_password,
                created_at: r.created_at,
            })
            .collect(),
    ))
}

/// `POST /api/v1/auth/accounts` (Owner / Admin; Admins can only create Members).
/// Either returns a one-time temporary password (`must_change_password=true`)
/// or, with `send_invite=true`, a one-time activation invitation.
#[utoipa::path(
    post,
    path = "/api/v1/auth/accounts",
    tag = "auth",
    responses(
        (status = 200, description = "Success", body = CreateAccountResponse)
    )
)]
pub async fn create_account_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    AccountManagerUser(_manager): AccountManagerUser,
    CsrfHeader: CsrfHeader,
    Json(req): Json<CreateAccountRequest>,
) -> Result<(StatusCode, Json<CreateAccountResponse>), AuthApiError> {
    let actor = state.require_console_ready(&user_id).await?;
    validate_email(&req.email).map_err(|e| AuthApiError::InvalidInput(e.to_string()))?;
    let requested = req.instance_role.unwrap_or(InstanceRole::Member);
    let role = allowed_new_instance_role(actor.instance_role, requested)
        .map_err(|e| AuthApiError::ForbiddenRole(e.to_string()))?;

    if req.send_invite {
        let (token, row) = state
            .auth
            .create_account_invitation(NewInvitation {
                invited_by: &user_id,
                email: Some(req.email.trim()),
                instance_role: role,
                network_id: None,
                network_role: None,
                ttl_secs: DEFAULT_INVITE_TTL_SECS,
                now: &service::now(),
            })
            .await
            .map_err(|e| AuthApiError::Internal(e.to_string()))?;
        record_audit(
            &state,
            Some(&user_id.0),
            "auth.account_invite",
            Some(&row.id),
            Some(serde_json::json!({ "email": req.email, "instance_role": role.as_str() })),
        )
        .await?;
        return Ok((
            StatusCode::CREATED,
            Json(CreateAccountResponse {
                account: None,
                temporary_password: None,
                invitation: Some(InvitationCreatedResponse {
                    invitation: row.into(),
                    token,
                }),
            }),
        ));
    }

    let temporary_password = generate_token();
    let password = temporary_password.clone();
    let email = req.email.trim().to_string();
    let _permit = state
        .auth_blocking
        .acquire()
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?;
    let user = tokio::task::spawn_blocking(move || {
        User::new(UserId(generate_token()), email, &password, service::now())
    })
    .await
    .map_err(|e| AuthApiError::Internal(e.to_string()))?
    .map_err(|e| AuthApiError::InvalidInput(e.to_string()))?;
    state
        .auth
        .insert_account(&user, role, true)
        .await
        .map_err(|e| map_rbac_err(RbacStoreError::Db(e)))?;
    record_audit(
        &state,
        Some(&user_id.0),
        "auth.account_create",
        Some(&user.id.0),
        Some(serde_json::json!({ "email": user.email, "instance_role": role.as_str() })),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(CreateAccountResponse {
            account: Some(AccountView {
                user_id: user.id.0,
                email: user.email,
                instance_role: role,
                status: AccountStatus::Active,
                must_change_password: true,
                created_at: user.created_at,
            }),
            temporary_password: Some(temporary_password),
            invitation: None,
        }),
    ))
}

/// `POST /api/v1/auth/accounts/{user_id}/role` (Instance Owner only).
#[utoipa::path(
    post,
    path = "/api/v1/auth/accounts/{user_id}/role",
    tag = "auth",
    params(
        ("user_id" = String, Path, description = "user_id"),
    ),
    responses(
        (status = 200, description = "Success", body = AccountView)
    )
)]
pub async fn set_account_role_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    InstanceOwnerUser(_owner): InstanceOwnerUser,
    CsrfHeader: CsrfHeader,
    Path(target_id): Path<String>,
    Json(req): Json<SetAccountRoleRequest>,
) -> Result<Json<AccountView>, AuthApiError> {
    state.require_console_ready(&user_id).await?;
    let target = UserId(target_id);
    state
        .auth
        .set_instance_role(&user_id, &target, req.instance_role)
        .await
        .map_err(map_rbac_err)?;
    record_audit(
        &state,
        Some(&user_id.0),
        "auth.account_role",
        Some(&target.0),
        Some(serde_json::json!({ "instance_role": req.instance_role.as_str() })),
    )
    .await?;
    let created = state
        .auth
        .account_summary(&target)
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?
        .ok_or_else(|| AuthApiError::NotFound("account not found".into()))?;
    Ok(Json(AccountView {
        user_id: created.id.0,
        email: created.email,
        instance_role: created.instance_role,
        status: created.status,
        must_change_password: created.must_change_password,
        created_at: created.created_at,
    }))
}

/// `POST /api/v1/auth/accounts/{user_id}/deactivate` (Owner / Admin; revokes
/// sessions + API tokens immediately, never touches devices/tunnels).
#[utoipa::path(
    post,
    path = "/api/v1/auth/accounts/{user_id}/deactivate",
    tag = "auth",
    params(
        ("user_id" = String, Path, description = "user_id"),
    ),
    responses(
        (status = 200, description = "Success", body = String)
    )
)]
pub async fn deactivate_account_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    AccountManagerUser(_manager): AccountManagerUser,
    CsrfHeader: CsrfHeader,
    Path(target_id): Path<String>,
) -> Result<StatusCode, AuthApiError> {
    state.require_console_ready(&user_id).await?;
    let target = UserId(target_id);
    state
        .auth
        .set_account_status(
            &user_id,
            &target,
            AccountStatus::Deactivated,
            &service::now(),
        )
        .await
        .map_err(map_rbac_err)?;
    record_audit(
        &state,
        Some(&user_id.0),
        "auth.account_deactivate",
        Some(&target.0),
        None,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/auth/accounts/{user_id}/reactivate` (Instance Owner only).
#[utoipa::path(
    post,
    path = "/api/v1/auth/accounts/{user_id}/reactivate",
    tag = "auth",
    params(
        ("user_id" = String, Path, description = "user_id"),
    ),
    responses(
        (status = 200, description = "Success", body = String)
    )
)]
pub async fn reactivate_account_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    InstanceOwnerUser(_owner): InstanceOwnerUser,
    CsrfHeader: CsrfHeader,
    Path(target_id): Path<String>,
) -> Result<StatusCode, AuthApiError> {
    state.require_console_ready(&user_id).await?;
    let target = UserId(target_id);
    state
        .auth
        .set_account_status(&user_id, &target, AccountStatus::Active, &service::now())
        .await
        .map_err(map_rbac_err)?;
    record_audit(
        &state,
        Some(&user_id.0),
        "auth.account_reactivate",
        Some(&target.0),
        None,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/auth/password`: change own password (clears
/// `must_change_password`, revokes all sessions so the user re-authenticates).
#[utoipa::path(
    post,
    path = "/api/v1/auth/password",
    tag = "auth",
    responses(
        (status = 200, description = "Success", body = String)
    )
)]
pub async fn change_password_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    Json(req): Json<ChangePasswordRequest>,
) -> Result<Response, AuthApiError> {
    let record = state
        .auth
        .find_user_by_id(&user_id)
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?
        .ok_or(AuthApiError::Unauthorized)?;
    if record.status != AccountStatus::Active {
        return Err(AuthApiError::Unauthorized);
    }
    let current = req.current_password;
    let hash = record.password_hash;
    let _permit = state
        .auth_blocking
        .acquire()
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?;
    let ok =
        tokio::task::spawn_blocking(move || meshlet_domain::auth::verify_password(&current, &hash))
            .await
            .map_err(|e| AuthApiError::Internal(e.to_string()))?;
    if !ok {
        return Err(AuthApiError::Unauthorized);
    }
    let new_hash = hash_password_blocking(&state, req.new_password).await?;
    state
        .auth
        .update_password(&user_id, &new_hash, None, &service::now())
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?;
    record_audit(
        &state,
        Some(&user_id.0),
        "auth.password_change",
        Some(&user_id.0),
        None,
    )
    .await?;
    Ok((
        StatusCode::NO_CONTENT,
        super::extract::clear_cookie_header(state.cookie_secure),
    )
        .into_response())
}

// ---------------------------------------------------------------------------
// Invitations & self-registration
// ---------------------------------------------------------------------------

/// `POST /api/v1/auth/invitations`: one-time, time-limited, revocable invite;
/// the granted roles can never exceed the inviter's own roles.
#[utoipa::path(
    post,
    path = "/api/v1/auth/invitations",
    tag = "auth",
    responses(
        (status = 200, description = "Success", body = InvitationCreatedResponse)
    )
)]
pub async fn create_invitation_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    AccountManagerUser(_manager): AccountManagerUser,
    CsrfHeader: CsrfHeader,
    Json(req): Json<CreateInvitationRequest>,
) -> Result<(StatusCode, Json<InvitationCreatedResponse>), AuthApiError> {
    let actor = state.require_console_ready(&user_id).await?;
    if let Some(email) = req.email.as_deref() {
        validate_email(email).map_err(|e| AuthApiError::InvalidInput(e.to_string()))?;
    }
    let instance_role = allowed_new_instance_role(
        actor.instance_role,
        req.instance_role.unwrap_or(InstanceRole::Member),
    )
    .map_err(|e| AuthApiError::ForbiddenRole(e.to_string()))?;
    let network_role = match (req.network_id.as_deref(), req.network_role) {
        (Some(net), Some(role)) => {
            let inviter_net = state
                .auth
                .network_role(&user_id, net)
                .await
                .map_err(|e| AuthApiError::Internal(e.to_string()))?;
            Some(
                clamp_network_grant(role, inviter_net, actor.instance_role)
                    .map_err(|e| AuthApiError::ForbiddenRole(e.to_string()))?,
            )
        }
        (None, None) => None,
        _ => {
            return Err(AuthApiError::InvalidInput(
                "network_id and network_role must be provided together".into(),
            ))
        }
    };
    let ttl = req
        .ttl_secs
        .unwrap_or(DEFAULT_INVITE_TTL_SECS)
        .clamp(60, 7 * 86_400);
    let (token, row) = state
        .auth
        .create_account_invitation(NewInvitation {
            invited_by: &user_id,
            email: req.email.as_deref().map(str::trim),
            instance_role,
            network_id: req.network_id.as_deref(),
            network_role,
            ttl_secs: ttl,
            now: &service::now(),
        })
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?;
    record_audit(
        &state,
        Some(&user_id.0),
        "auth.invitation_create",
        Some(&row.id),
        Some(serde_json::json!({
            "instance_role": instance_role.as_str(),
            "network_id": req.network_id,
            "network_role": network_role.map(NetworkRole::as_str),
        })),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(InvitationCreatedResponse {
            invitation: row.into(),
            token,
        }),
    ))
}

/// `GET /api/v1/auth/invitations` (Owner sees all; Admin sees own).
#[utoipa::path(
    get,
    path = "/api/v1/auth/invitations",
    tag = "auth",
    responses(
        (status = 200, description = "Success", body = Vec<InvitationView>)
    )
)]
pub async fn list_invitations_handler(
    State(state): State<SharedAppState>,
    AccountManagerUser(user_id): AccountManagerUser,
) -> Result<Json<Vec<InvitationView>>, AuthApiError> {
    let actor = state.require_console_ready(&user_id).await?;
    let filter = if actor.instance_role == InstanceRole::Owner {
        None
    } else {
        Some(&user_id)
    };
    let rows = state
        .auth
        .list_account_invitations(filter)
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?;
    Ok(Json(rows.into_iter().map(Into::into).collect()))
}

/// `DELETE /api/v1/auth/invitations/{invite_id}`: revoke an unused invitation.
#[utoipa::path(
    delete,
    path = "/api/v1/auth/invitations/{invite_id}",
    tag = "auth",
    params(
        ("invite_id" = String, Path, description = "invite_id"),
    ),
    responses(
        (status = 200, description = "Success", body = String)
    )
)]
pub async fn delete_invitation_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    AccountManagerUser(_manager): AccountManagerUser,
    CsrfHeader: CsrfHeader,
    Path(invite_id): Path<String>,
) -> Result<StatusCode, AuthApiError> {
    let actor = state.require_console_ready(&user_id).await?;
    let revoked = state
        .auth
        .revoke_account_invitation(
            &invite_id,
            &user_id,
            actor.instance_role == InstanceRole::Owner,
            &service::now(),
        )
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?;
    if !revoked {
        return Err(AuthApiError::NotFound(
            "invitation not found or already used/revoked".into(),
        ));
    }
    record_audit(
        &state,
        Some(&user_id.0),
        "auth.invitation_revoke",
        Some(&invite_id),
        None,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/auth/register` (public, governed by `registration_policy`):
/// - `closed`: always refused;
/// - `invite`: requires a valid one-time invitation (roles come from the invite);
/// - `open`: creates a regular account with no network grants (or redeems an invite).
#[utoipa::path(
    post,
    path = "/api/v1/auth/register",
    tag = "auth",
    responses(
        (status = 200, description = "Success", body = RegisterAccountResponse)
    )
)]
pub async fn register_handler(
    State(state): State<SharedAppState>,
    Json(req): Json<RegisterAccountRequest>,
) -> Result<Response, AuthApiError> {
    validate_email(&req.email).map_err(|e| AuthApiError::InvalidInput(e.to_string()))?;
    validate_password(&req.password).map_err(|e| AuthApiError::InvalidInput(e.to_string()))?;
    if state
        .auth
        .user_count()
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?
        == 0
    {
        return Err(AuthApiError::InvalidInput(
            "instance is not initialized; run /auth/bootstrap first".into(),
        ));
    }
    let policy = state
        .auth
        .registration_policy()
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?;
    let now = service::now();
    let invite = match req
        .invite_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let row = state
                .auth
                .find_account_invitation_by_token(raw)
                .await
                .map_err(|e| AuthApiError::Internal(e.to_string()))?
                .ok_or_else(|| {
                    AuthApiError::InvalidInput(
                        "invitation is invalid, used, revoked, or expired".into(),
                    )
                })?;
            if !row.is_redeemable(&now) {
                return Err(AuthApiError::InvalidInput(
                    "invitation is invalid, used, revoked, or expired".into(),
                ));
            }
            Some((raw.to_string(), row))
        }
        None => None,
    };
    check_self_registration(
        policy.mode,
        now.as_str(),
        invite.as_ref().map(|(_, r)| {
            (
                r.expires_at.as_str(),
                r.used_at.as_deref(),
                r.revoked_at.as_deref(),
            )
        }),
    )
    .map_err(|e| AuthApiError::ForbiddenRole(e.to_string()))?;

    let email = req.email.trim().to_string();
    let password = req.password;
    let _permit = state
        .auth_blocking
        .acquire()
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?;
    let user = tokio::task::spawn_blocking(move || {
        User::new(UserId(generate_token()), email, &password, service::now())
    })
    .await
    .map_err(|e| AuthApiError::Internal(e.to_string()))?
    .map_err(|e| AuthApiError::InvalidInput(e.to_string()))?;

    let role = if let Some((raw, _row)) = invite {
        let redeemed = state
            .auth
            .redeem_account_invitation(&raw, &user, &now)
            .await
            .map_err(map_rbac_err)?;
        redeemed.instance_role
    } else {
        state
            .auth
            .insert_account(&user, InstanceRole::Member, false)
            .await
            .map_err(|e| map_rbac_err(RbacStoreError::Db(e)))?;
        InstanceRole::Member
    };
    let headers: HeaderMap = open_session(&state, &user.id).await?;
    record_audit(
        &state,
        Some(&user.id.0),
        "auth.register",
        Some(&user.id.0),
        Some(serde_json::json!({ "instance_role": role.as_str() })),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        headers,
        Json(RegisterAccountResponse {
            user_id: user.id.0,
            email: user.email,
            instance_role: role,
        }),
    )
        .into_response())
}

// ---------------------------------------------------------------------------
// Network members
// ---------------------------------------------------------------------------

/// `GET /api/v1/networks/{network_id}/members` (Network Viewer+).
#[utoipa::path(
    get,
    path = "/api/v1/networks/{network_id}/members",
    tag = "auth",
    params(
        ("network_id" = String, Path, description = "network_id"),
    ),
    responses(
        (status = 200, description = "Success", body = Vec<NetworkMemberView>)
    )
)]
pub async fn list_network_members_handler(
    State(state): State<SharedAppState>,
    super::AuthenticatedUser(user_id): super::AuthenticatedUser,
    Path(network_id): Path<String>,
) -> Result<Json<Vec<NetworkMemberView>>, AuthApiError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Viewer)
        .await
        .map_err(|e| AuthApiError::ForbiddenRole(e.to_string()))?;
    let rows = state
        .auth
        .list_network_members(&network_id)
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?;
    Ok(Json(
        rows.into_iter()
            .map(|r| NetworkMemberView {
                user_id: r.user_id.0,
                email: r.email,
                role: r.role,
                granted_by: r.granted_by.map(|u| u.0),
                created_at: r.created_at,
            })
            .collect(),
    ))
}

/// `PUT /api/v1/networks/{network_id}/members` (Network Owner only): grant or
/// update a member's role (including ownership transfer / co-owner).
#[utoipa::path(
    put,
    path = "/api/v1/networks/{network_id}/members",
    tag = "auth",
    params(
        ("network_id" = String, Path, description = "network_id"),
    ),
    responses(
        (status = 200, description = "Success", body = NetworkMemberView)
    )
)]
pub async fn put_network_member_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    Path(network_id): Path<String>,
    Json(req): Json<PutNetworkMemberRequest>,
) -> Result<Json<NetworkMemberView>, AuthApiError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Owner)
        .await
        .map_err(|e| AuthApiError::ForbiddenRole(e.to_string()))?;
    let target = UserId(req.user_id);
    let target_record = state
        .auth
        .find_user_by_id(&target)
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?
        .filter(|r| r.status == AccountStatus::Active)
        .ok_or_else(|| AuthApiError::NotFound("active account not found".into()))?;
    state
        .auth
        .grant_network_role(&network_id, &target, req.role, &user_id, &service::now())
        .await
        .map_err(map_rbac_err)?;
    record_audit(
        &state,
        Some(&user_id.0),
        "auth.network_member_grant",
        Some(&format!("{network_id}/{}", target.0)),
        Some(serde_json::json!({ "role": req.role.as_str() })),
    )
    .await?;
    let created = state
        .auth
        .list_network_members(&network_id)
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?
        .into_iter()
        .find(|m| m.user_id == target)
        .ok_or_else(|| AuthApiError::Internal("member row missing after upsert".into()))?;
    let _ = target_record;
    Ok(Json(NetworkMemberView {
        user_id: created.user_id.0,
        email: created.email,
        role: created.role,
        granted_by: created.granted_by.map(|u| u.0),
        created_at: created.created_at,
    }))
}

/// `DELETE /api/v1/networks/{network_id}/members/{user_id}` (Network Owner
/// only; the sole network Owner cannot be removed before transferring).
#[utoipa::path(
    delete,
    path = "/api/v1/networks/{network_id}/members/{user_id}",
    tag = "auth",
    params(
        ("network_id" = String, Path, description = "network_id"),
        ("user_id" = String, Path, description = "user_id"),
    ),
    responses(
        (status = 200, description = "Success", body = String)
    )
)]
pub async fn delete_network_member_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    Path((network_id, target_id)): Path<(String, String)>,
) -> Result<StatusCode, AuthApiError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Owner)
        .await
        .map_err(|e| AuthApiError::ForbiddenRole(e.to_string()))?;
    let target = UserId(target_id);
    state
        .auth
        .revoke_network_role(&network_id, &target, &service::now())
        .await
        .map_err(map_rbac_err)?;
    record_audit(
        &state,
        Some(&user_id.0),
        "auth.network_member_revoke",
        Some(&format!("{network_id}/{}", target.0)),
        None,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
