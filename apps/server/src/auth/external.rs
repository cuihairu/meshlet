//! ADR-017: External identity login pipeline and HTTP endpoints (OIDC + LDAP).
//!
//! Rescue-account red line: local `/auth/login` is never disabled or degraded
//! by external providers. Provider secrets are never serialized to clients,
//! and browser sessions are always Meshlet's own (never provider tokens).

use std::collections::HashMap;
use std::sync::Mutex;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use meshlet_domain::auth::external::{
    decide_onboarding, oidc_external_key, OnboardingDecision, OnboardingPolicy, ProviderKind,
};
use meshlet_domain::auth::rbac::{AccountStatus, InstanceRole, NetworkRole};
use meshlet_domain::auth::User;
use meshlet_domain::{generate_token, Timestamp, UserId};
use serde::{Deserialize, Serialize};

use super::endpoints::open_session;
use super::external_store::{
    ExternalStoreError, NewGroupMapping, NewProvider, PendingExternalRow, ProviderRow,
};
use super::extract::record_audit;
use super::oidc::{self, PendingOidcFlow, MAX_PENDING_FLOWS, OIDC_FLOW_TTL_SECS};
use super::{
    AccountManagerUser, AuthApiError, CsrfHeader, InstanceOwnerUser, SharedAppState, WriteUser,
};
use crate::service;

/// In-memory single-use PKCE flows (`state` → flow), bounded and TTL-gated.
#[derive(Default)]
pub struct OidcFlowStore {
    inner: Mutex<HashMap<String, PendingOidcFlow>>,
}

impl OidcFlowStore {
    pub fn insert(&self, state: String, flow: PendingOidcFlow) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = flow.created_at_unix;
        map.retain(|_, f| now.saturating_sub(f.created_at_unix) < OIDC_FLOW_TTL_SECS);
        if map.len() >= MAX_PENDING_FLOWS {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, f)| f.created_at_unix)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }
        map.insert(state, flow);
    }

    /// Single-use take: an unknown, replayed, or expired `state` yields `None`.
    pub fn take(&self, state: &str, now_unix: i64) -> Option<PendingOidcFlow> {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let flow = map.remove(state)?;
        if now_unix.saturating_sub(flow.created_at_unix) >= OIDC_FLOW_TTL_SECS {
            return None;
        }
        Some(flow)
    }
}

/// Normalized profile returned by an external provider (email is display-only).
#[derive(Debug, Clone)]
pub struct ExternalProfile {
    pub external_key: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub groups: Vec<String>,
}

#[derive(Debug)]
pub enum ExternalLoginOutcome {
    LoggedIn(UserId),
    PendingApproval,
}

fn map_store_err(e: ExternalStoreError) -> AuthApiError {
    match e {
        ExternalStoreError::InvalidConfig(m) => AuthApiError::InvalidInput(m),
        ExternalStoreError::ProviderNotFound | ExternalStoreError::AccountUnavailable => {
            AuthApiError::NotFound(e.to_string())
        }
        ExternalStoreError::DuplicateName
        | ExternalStoreError::AlreadyLinked
        | ExternalStoreError::LastLoginMethod => AuthApiError::ForbiddenRole(e.to_string()),
        ExternalStoreError::Db(err) => AuthApiError::Internal(err.to_string()),
    }
}

/// Unified onboarding + linking + group-mapping pipeline for both OIDC and LDAP.
/// **Never** auto-binds an external identity to an existing local account by
/// email (an email change at the IdP must never take over an account).
pub async fn complete_external_login(
    state: &SharedAppState,
    provider: &ProviderRow,
    profile: &ExternalProfile,
) -> Result<ExternalLoginOutcome, AuthApiError> {
    let now = service::now();
    let existing = state
        .auth
        .find_external_identity(&provider.id, &profile.external_key)
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?;

    if let Some(linked) = &existing {
        let record = state
            .auth
            .find_user_by_id(&linked.user_id)
            .await
            .map_err(|e| AuthApiError::Internal(e.to_string()))?
            .ok_or(AuthApiError::Unauthorized)?;
        if record.status != AccountStatus::Active {
            return Err(AuthApiError::Unauthorized);
        }
        if let OnboardingDecision::Refuse(msg) =
            decide_onboarding(provider.enabled, provider.onboarding, true, false)
        {
            return Err(AuthApiError::ForbiddenRole(msg.into()));
        }
        state
            .auth
            .apply_provider_group_grants(&provider.id, &record.id, &profile.groups, &now)
            .await
            .map_err(|e| AuthApiError::Internal(e.to_string()))?;
        record_audit(
            state,
            Some(&record.id.0),
            "auth.external_login",
            Some(&record.id.0),
            Some(serde_json::json!({ "provider_id": provider.id, "linked": true })),
        )
        .await?;
        return Ok(ExternalLoginOutcome::LoggedIn(record.id));
    }

    // First time seeing this external identity: check for a pre-issued local
    // invitation addressed to this email (explicit opt-in, never auto-bind).
    let invite = match profile
        .email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(email) => state
            .auth
            .list_account_invitations(None)
            .await
            .map_err(|e| AuthApiError::Internal(e.to_string()))?
            .into_iter()
            .find(|inv| {
                inv.used_at.is_none()
                    && inv.revoked_at.is_none()
                    && inv.expires_at.as_str() > now.as_str()
                    && inv
                        .email
                        .as_deref()
                        .is_some_and(|e| e.eq_ignore_ascii_case(email))
            }),
        None => None,
    };

    match decide_onboarding(
        provider.enabled,
        provider.onboarding,
        false,
        invite.is_some(),
    ) {
        OnboardingDecision::Refuse(msg) => Err(AuthApiError::ForbiddenRole(msg.into())),
        OnboardingDecision::LoginLinked => unreachable!("existing handled above"),
        OnboardingDecision::QueuePending => {
            state
                .auth
                .upsert_pending_external(
                    &provider.id,
                    &profile.external_key,
                    profile.email.as_deref(),
                    profile.display_name.as_deref(),
                    &profile.groups,
                    &now,
                )
                .await
                .map_err(|e| AuthApiError::Internal(e.to_string()))?;
            record_audit(
                state,
                None,
                "auth.external_pending",
                Some(&provider.id),
                Some(serde_json::json!({ "email": profile.email })),
            )
            .await?;
            Ok(ExternalLoginOutcome::PendingApproval)
        }
        OnboardingDecision::CreateAccount | OnboardingDecision::RedeemInvite => {
            let (user_id, email) =
                provision_external_account(state, provider, profile, invite, &now).await?;
            state
                .auth
                .apply_provider_group_grants(&provider.id, &user_id, &profile.groups, &now)
                .await
                .map_err(|e| AuthApiError::Internal(e.to_string()))?;
            record_audit(
                state,
                Some(&user_id.0),
                "auth.external_provision",
                Some(&user_id.0),
                Some(serde_json::json!({ "provider_id": provider.id, "email": email })),
            )
            .await?;
            Ok(ExternalLoginOutcome::LoggedIn(user_id))
        }
    }
}

async fn provision_external_account(
    state: &SharedAppState,
    provider: &ProviderRow,
    profile: &ExternalProfile,
    invite: Option<super::rbac_store::AccountInvitationRow>,
    now: &Timestamp,
) -> Result<(UserId, String), AuthApiError> {
    let user_id = UserId(generate_token());
    // Email is a display attribute: when the provider supplies none, mint a
    // deterministic non-routable placeholder so `users.email` stays unique.
    let email = profile
        .email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            let digest = meshlet_domain::token_hash(&profile.external_key);
            format!("{}@{}.external.invalid", &digest[..24], provider.id)
        });
    // External-only accounts carry an empty password hash (never matches any
    // password) unless later given one via an admin reset.
    let user = User {
        id: user_id.clone(),
        email: email.clone(),
        password_hash: String::new(),
        created_at: now.clone(),
    };
    if let Some(inv) = invite {
        state
            .auth
            .redeem_invitation_for_external(&inv, &user, now)
            .await
            .map_err(|e| match e {
                super::rbac_store::RbacStoreError::Db(db) => {
                    if db.to_string().contains("UNIQUE constraint failed") {
                        AuthApiError::ForbiddenRole(
                            "a local account with this email already exists; use an admin-approved link instead of auto-binding"
                                .into(),
                        )
                    } else {
                        AuthApiError::Internal(db.to_string())
                    }
                }
                other => AuthApiError::InvalidInput(other.to_string()),
            })?;
    } else {
        state
            .auth
            .insert_account(&user, InstanceRole::Member, false)
            .await
            .map_err(|e| {
                if e.to_string().contains("UNIQUE constraint failed") {
                    AuthApiError::ForbiddenRole(
                        "a local account with this email already exists; external login never auto-binds by email"
                            .into(),
                    )
                } else {
                    AuthApiError::Internal(e.to_string())
                }
            })?;
    }
    state
        .auth
        .link_external_identity(
            &provider.id,
            &profile.external_key,
            &user_id,
            profile.display_name.as_deref(),
            profile.email.as_deref(),
            now,
        )
        .await
        .map_err(map_store_err)?;
    Ok((user_id, email))
}

// ---------------------------------------------------------------------------
// Public login endpoints
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PublicProviderView {
    pub id: String,
    pub name: String,
    pub kind: ProviderKind,
}

/// `GET /api/v1/auth/external/providers` (public: login-page buttons only).
#[utoipa::path(
    get,
    path = "/api/v1/auth/external/providers",
    tag = "auth",
    responses(
        (status = 200, description = "Success", body = Vec<PublicProviderView>)
    )
)]
pub async fn list_public_providers_handler(
    State(state): State<SharedAppState>,
) -> Result<Json<Vec<PublicProviderView>>, AuthApiError> {
    let rows = state
        .auth
        .list_providers()
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?;
    Ok(Json(
        rows.into_iter()
            .filter(|p| p.enabled)
            .map(|p| PublicProviderView {
                id: p.id,
                name: p.name,
                kind: p.kind,
            })
            .collect(),
    ))
}

#[derive(Debug, Deserialize)]
pub struct OidcStartQuery {
    /// Optional absolute callback URL (`https://…`); defaults to the request
    /// host's `/api/v1/auth/oidc/{id}/callback`.
    pub redirect_uri: Option<String>,
}

fn callback_uri(
    headers: &HeaderMap,
    provider_id: &str,
    override_uri: Option<&str>,
) -> Result<String, AuthApiError> {
    if let Some(uri) = override_uri.map(str::trim).filter(|s| !s.is_empty()) {
        if !(uri.starts_with("https://")
            || uri.starts_with("http://127.0.0.1")
            || uri.starts_with("http://localhost"))
        {
            return Err(AuthApiError::InvalidInput(
                "redirect_uri must use https (or loopback http)".into(),
            ));
        }
        return Ok(uri.to_string());
    }
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .filter(|h| !h.is_empty())
        .ok_or_else(|| {
            AuthApiError::InvalidInput("missing Host header; pass redirect_uri".into())
        })?;
    let scheme = if host.starts_with("127.0.0.1") || host.starts_with("localhost") {
        "http"
    } else {
        "https"
    };
    Ok(format!(
        "{scheme}://{host}/api/v1/auth/oidc/{provider_id}/callback"
    ))
}

/// `GET /api/v1/auth/oidc/{provider_id}/start`: 302 to the IdP with PKCE S256.
#[utoipa::path(
    get,
    path = "/api/v1/auth/oidc/{provider_id}/start",
    tag = "auth",
    params(
        ("provider_id" = String, Path, description = "provider_id"),
    ),
    responses(
        (status = 200, description = "Success", body = String)
    )
)]
pub async fn oidc_start_handler(
    State(state): State<SharedAppState>,
    Path(provider_id): Path<String>,
    Query(query): Query<OidcStartQuery>,
    headers: HeaderMap,
) -> Result<Response, AuthApiError> {
    let provider = state
        .auth
        .get_provider(&provider_id)
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?
        .ok_or_else(|| AuthApiError::NotFound("provider not found".into()))?;
    if provider.kind != ProviderKind::Oidc || !provider.enabled {
        return Err(AuthApiError::ForbiddenRole(
            "oidc provider is disabled or not oidc".into(),
        ));
    }
    let issuer = provider.issuer.clone().unwrap_or_default();
    let client_id = provider.client_id.clone().unwrap_or_default();
    let redirect_uri = callback_uri(&headers, &provider_id, query.redirect_uri.as_deref())?;
    let meta = tokio::task::spawn_blocking(move || oidc::fetch_metadata(&issuer))
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?
        .map_err(AuthApiError::InvalidInput)?;
    let now = service::now_unix();
    let (flow_state, flow) = oidc::new_flow(redirect_uri, now);
    let url = oidc::authorization_url(&meta, &client_id, &flow, &flow_state)
        .map_err(AuthApiError::Internal)?;
    state.oidc_flows.insert(flow_state, flow);
    Ok((StatusCode::FOUND, [(axum::http::header::LOCATION, url)]).into_response())
}

#[derive(Debug, Deserialize)]
pub struct OidcCallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

/// `GET /api/v1/auth/oidc/{provider_id}/callback`: verifies state + PKCE +
/// JWKS signature + pinned claims, then issues Meshlet's own session cookie.
#[utoipa::path(
    get,
    path = "/api/v1/auth/oidc/{provider_id}/callback",
    tag = "auth",
    params(
        ("provider_id" = String, Path, description = "provider_id"),
    ),
    responses(
        (status = 200, description = "Success", body = String)
    )
)]
pub async fn oidc_callback_handler(
    State(state): State<SharedAppState>,
    Path(provider_id): Path<String>,
    Query(query): Query<OidcCallbackQuery>,
) -> Result<Response, AuthApiError> {
    if let Some(err) = query.error {
        return Err(AuthApiError::ForbiddenRole(format!(
            "identity provider returned an error: {err}"
        )));
    }
    let code = query
        .code
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AuthApiError::InvalidInput("missing authorization code".into()))?;
    let flow_state = query
        .state
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AuthApiError::InvalidInput("missing state".into()))?;
    let flow = state
        .oidc_flows
        .take(&flow_state, service::now_unix())
        .ok_or_else(|| {
            AuthApiError::ForbiddenRole("unknown, expired, or replayed oidc state".into())
        })?;
    let provider = state
        .auth
        .get_provider(&provider_id)
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?
        .ok_or_else(|| AuthApiError::NotFound("provider not found".into()))?;
    if provider.kind != ProviderKind::Oidc || !provider.enabled {
        return Err(AuthApiError::ForbiddenRole(
            "oidc provider is disabled".into(),
        ));
    }
    let issuer = provider.issuer.clone().unwrap_or_default();
    let client_id = provider.client_id.clone().unwrap_or_default();
    let client_secret = provider.client_secret.clone();
    let groups_claim = provider.groups_claim.clone();
    let flow_clone = flow.clone();
    let code_clone = code.clone();
    let issuer_for_key = issuer.clone();
    let claims = tokio::task::spawn_blocking(move || {
        let meta = oidc::fetch_metadata(&issuer)?;
        let tokens = oidc::exchange_code(
            &meta,
            &client_id,
            client_secret.as_deref(),
            &code_clone,
            &flow_clone,
        )?;
        oidc::verify_and_validate_id_token(
            &tokens.id_token,
            &meta,
            &issuer,
            &client_id,
            &flow_clone.nonce,
            service::now_unix(),
            None,
        )
    })
    .await
    .map_err(|e| AuthApiError::Internal(e.to_string()))?
    .map_err(AuthApiError::ForbiddenRole)?;

    let sub = claims
        .get("sub")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let groups = extract_groups(&claims, &groups_claim);
    let profile = ExternalProfile {
        external_key: oidc_external_key(&issuer_for_key, &sub),
        email: claims
            .get("email")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        display_name: claims
            .get("name")
            .or_else(|| claims.get("preferred_username"))
            .and_then(|v| v.as_str())
            .map(str::to_string),
        groups,
    };
    match complete_external_login(&state, &provider, &profile).await? {
        ExternalLoginOutcome::LoggedIn(user_id) => {
            let cookie = open_session(&state, &user_id).await?;
            Ok((
                StatusCode::SEE_OTHER,
                cookie,
                [(axum::http::header::LOCATION, "/")],
            )
                .into_response())
        }
        ExternalLoginOutcome::PendingApproval => Ok((
            StatusCode::ACCEPTED,
            Json(serde_json::json!({
                "status": "pending_approval",
                "message": "external login recorded; an instance admin must approve it first",
            })),
        )
            .into_response()),
    }
}

fn extract_groups(claims: &serde_json::Value, claim: &str) -> Vec<String> {
    match claims.get(claim) {
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        Some(serde_json::Value::String(s)) => s
            .split([',', ' '])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LdapLoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ExternalLoginResponse {
    pub user_id: Option<String>,
    pub status: String,
}

/// `POST /api/v1/auth/ldap/{provider_id}/login`: service-bind → search →
/// user-bind verify → Meshlet session (never logs or stores the password).
#[utoipa::path(
    post,
    path = "/api/v1/auth/ldap/{provider_id}/login",
    tag = "auth",
    params(
        ("provider_id" = String, Path, description = "provider_id"),
    ),
    responses(
        (status = 200, description = "Success", body = ExternalLoginResponse)
    )
)]
pub async fn ldap_login_handler(
    State(state): State<SharedAppState>,
    Path(provider_id): Path<String>,
    Json(req): Json<LdapLoginRequest>,
) -> Result<Response, AuthApiError> {
    let provider = state
        .auth
        .get_provider(&provider_id)
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?
        .ok_or_else(|| AuthApiError::NotFound("provider not found".into()))?;
    if provider.kind != ProviderKind::Ldap || !provider.enabled {
        return Err(AuthApiError::ForbiddenRole(
            "ldap provider is disabled or not ldap".into(),
        ));
    }
    if let OnboardingDecision::Refuse(msg) =
        decide_onboarding(provider.enabled, provider.onboarding, false, false)
    {
        // Linked users are checked inside complete_external_login; only refuse
        // early when the provider itself is disabled.
        if !provider.enabled {
            return Err(AuthApiError::ForbiddenRole(msg.into()));
        }
    }
    let settings = provider.ldap_settings();
    let username = req.username;
    let password = req.password;
    let user = tokio::task::spawn_blocking(move || super::ldap::authenticate_ldap(&settings, &username, &password))
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?
        .map_err(|e| match e {
            super::ldap::LdapError::InvalidCredentials | super::ldap::LdapError::AmbiguousUser(0) => {
                AuthApiError::Unauthorized
            }
            other => {
                tracing::warn!(provider_id = %provider_id, error = %other, "ldap login failed at provider");
                AuthApiError::BadGateway("external identity provider is unavailable".into())
            }
        })?;
    let profile = ExternalProfile {
        external_key: user.external_key,
        email: user.email,
        display_name: user.display_name,
        groups: user.groups,
    };
    match complete_external_login(&state, &provider, &profile).await? {
        ExternalLoginOutcome::LoggedIn(user_id) => {
            let cookie = open_session(&state, &user_id).await?;
            Ok((
                StatusCode::OK,
                cookie,
                Json(ExternalLoginResponse {
                    user_id: Some(user_id.0),
                    status: "logged_in".into(),
                }),
            )
                .into_response())
        }
        ExternalLoginOutcome::PendingApproval => Ok((
            StatusCode::ACCEPTED,
            Json(ExternalLoginResponse {
                user_id: None,
                status: "pending_approval".into(),
            }),
        )
            .into_response()),
    }
}

// ---------------------------------------------------------------------------
// Admin endpoints (provider CRUD / health / mappings / pending / unlink)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct UpsertProviderRequest {
    pub name: String,
    pub kind: ProviderKind,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default = "default_onboarding")]
    pub onboarding: OnboardingPolicy,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    /// Write-only; omitted on update keeps the stored secret.
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub ldap_url: Option<String>,
    #[serde(default)]
    pub ldap_starttls: bool,
    #[serde(default)]
    pub ldap_bind_dn: Option<String>,
    #[serde(default)]
    pub ldap_bind_password: Option<String>,
    #[serde(default)]
    pub ldap_user_base: Option<String>,
    #[serde(default)]
    pub ldap_user_filter: Option<String>,
    #[serde(default)]
    pub ldap_group_attr: Option<String>,
    #[serde(default)]
    pub ldap_id_attr: Option<String>,
    #[serde(default)]
    pub groups_claim: Option<String>,
}

fn default_enabled() -> bool {
    true
}
fn default_onboarding() -> OnboardingPolicy {
    OnboardingPolicy::Disabled
}

impl From<UpsertProviderRequest> for NewProvider {
    fn from(r: UpsertProviderRequest) -> Self {
        Self {
            name: r.name,
            kind: r.kind,
            enabled: r.enabled,
            onboarding: r.onboarding,
            issuer: r.issuer,
            client_id: r.client_id,
            client_secret: r.client_secret,
            ldap_url: r.ldap_url,
            ldap_starttls: r.ldap_starttls,
            ldap_bind_dn: r.ldap_bind_dn,
            ldap_bind_password: r.ldap_bind_password,
            ldap_user_base: r.ldap_user_base,
            ldap_user_filter: r.ldap_user_filter,
            ldap_group_attr: r.ldap_group_attr,
            ldap_id_attr: r.ldap_id_attr,
            groups_claim: r.groups_claim,
        }
    }
}

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AdminProviderView {
    pub id: String,
    pub name: String,
    pub kind: ProviderKind,
    pub enabled: bool,
    pub onboarding: OnboardingPolicy,
    pub issuer: Option<String>,
    pub client_id: Option<String>,
    pub has_client_secret: bool,
    pub ldap_url: Option<String>,
    pub ldap_starttls: bool,
    pub ldap_bind_dn: Option<String>,
    pub has_ldap_bind_password: bool,
    pub ldap_user_base: Option<String>,
    pub ldap_user_filter: Option<String>,
    pub ldap_group_attr: String,
    pub ldap_id_attr: Option<String>,
    pub groups_claim: String,
}

impl From<ProviderRow> for AdminProviderView {
    fn from(p: ProviderRow) -> Self {
        Self {
            id: p.id,
            name: p.name,
            kind: p.kind,
            enabled: p.enabled,
            onboarding: p.onboarding,
            issuer: p.issuer,
            client_id: p.client_id,
            has_client_secret: p.client_secret.as_deref().is_some_and(|s| !s.is_empty()),
            ldap_url: p.ldap_url,
            ldap_starttls: p.ldap_starttls,
            ldap_bind_dn: p.ldap_bind_dn,
            has_ldap_bind_password: p
                .ldap_bind_password
                .as_deref()
                .is_some_and(|s| !s.is_empty()),
            ldap_user_base: p.ldap_user_base,
            ldap_user_filter: p.ldap_user_filter,
            ldap_group_attr: p.ldap_group_attr,
            ldap_id_attr: p.ldap_id_attr,
            groups_claim: p.groups_claim,
        }
    }
}

#[utoipa::path(
    post,
    path = "/api/v1/auth/admin/providers",
    tag = "auth",
    responses(
        (status = 200, description = "Success", body = AdminProviderView)
    )
)]
pub async fn create_provider_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    InstanceOwnerUser(_owner): InstanceOwnerUser,
    CsrfHeader: CsrfHeader,
    Json(req): Json<UpsertProviderRequest>,
) -> Result<(StatusCode, Json<AdminProviderView>), AuthApiError> {
    state.require_console_ready(&user_id).await?;
    let kind = req.kind;
    let name = req.name.clone();
    let row = state
        .auth
        .insert_provider(&req.into(), &service::now())
        .await
        .map_err(map_store_err)?;
    record_audit(
        &state,
        Some(&user_id.0),
        "auth.provider_create",
        Some(&row.id),
        Some(serde_json::json!({ "name": name, "kind": kind.as_str() })),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(row.into())))
}

#[utoipa::path(
    get,
    path = "/api/v1/auth/admin/providers",
    tag = "auth",
    responses(
        (status = 200, description = "Success", body = Vec<AdminProviderView>)
    )
)]
pub async fn list_admin_providers_handler(
    State(state): State<SharedAppState>,
    AccountManagerUser(user_id): AccountManagerUser,
) -> Result<Json<Vec<AdminProviderView>>, AuthApiError> {
    state.require_console_ready(&user_id).await?;
    let rows = state
        .auth
        .list_providers()
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?;
    Ok(Json(rows.into_iter().map(Into::into).collect()))
}

#[utoipa::path(
    put,
    path = "/api/v1/auth/admin/providers/{provider_id}",
    tag = "auth",
    params(
        ("provider_id" = String, Path, description = "provider_id"),
    ),
    responses(
        (status = 200, description = "Success", body = AdminProviderView)
    )
)]
pub async fn update_provider_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    InstanceOwnerUser(_owner): InstanceOwnerUser,
    CsrfHeader: CsrfHeader,
    Path(provider_id): Path<String>,
    Json(req): Json<UpsertProviderRequest>,
) -> Result<Json<AdminProviderView>, AuthApiError> {
    state.require_console_ready(&user_id).await?;
    let row = state
        .auth
        .update_provider(&provider_id, &req.into(), &service::now())
        .await
        .map_err(map_store_err)?;
    record_audit(
        &state,
        Some(&user_id.0),
        "auth.provider_update",
        Some(&provider_id),
        None,
    )
    .await?;
    Ok(Json(row.into()))
}

#[utoipa::path(
    delete,
    path = "/api/v1/auth/admin/providers/{provider_id}",
    tag = "auth",
    params(
        ("provider_id" = String, Path, description = "provider_id"),
    ),
    responses(
        (status = 200, description = "Success", body = String)
    )
)]
pub async fn delete_provider_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    InstanceOwnerUser(_owner): InstanceOwnerUser,
    CsrfHeader: CsrfHeader,
    Path(provider_id): Path<String>,
) -> Result<StatusCode, AuthApiError> {
    state.require_console_ready(&user_id).await?;
    let deleted = state
        .auth
        .delete_provider(&provider_id)
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?;
    if !deleted {
        return Err(AuthApiError::NotFound("provider not found".into()));
    }
    record_audit(
        &state,
        Some(&user_id.0),
        "auth.provider_delete",
        Some(&provider_id),
        None,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ProviderHealthView {
    pub healthy: bool,
    pub detail: String,
}

/// `POST /api/v1/auth/admin/providers/{id}/test`: probe OIDC discovery + JWKS,
/// or LDAP connect (+ StartTLS) + service bind — surfaces degraded/failing
/// providers in the console without reading server logs.
#[utoipa::path(
    post,
    path = "/api/v1/auth/admin/providers/{provider_id}/test",
    tag = "auth",
    params(
        ("provider_id" = String, Path, description = "provider_id"),
    ),
    responses(
        (status = 200, description = "Success", body = ProviderHealthView)
    )
)]
pub async fn test_provider_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    AccountManagerUser(_manager): AccountManagerUser,
    CsrfHeader: CsrfHeader,
    Path(provider_id): Path<String>,
) -> Result<Json<ProviderHealthView>, AuthApiError> {
    state.require_console_ready(&user_id).await?;
    let provider = state
        .auth
        .get_provider(&provider_id)
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?
        .ok_or_else(|| AuthApiError::NotFound("provider not found".into()))?;
    let result = tokio::task::spawn_blocking(move || match provider.kind {
        ProviderKind::Oidc => {
            let issuer = provider.issuer.unwrap_or_default();
            let meta = oidc::fetch_metadata(&issuer)?;
            let jwks = oidc::fetch_jwks(&meta.jwks_uri)?;
            Ok(format!(
                "discovery ok (issuer matched); {} jwks keys",
                jwks.keys.len()
            ))
        }
        ProviderKind::Ldap => {
            let settings = provider.ldap_settings();
            super::ldap::test_ldap_connection(&settings)
                .map(|_| "ldap connect + service bind ok".to_string())
        }
    })
    .await
    .map_err(|e| AuthApiError::Internal(e.to_string()))?;
    let (healthy, detail) = match result {
        Ok(d) => (true, d),
        Err(e) => (false, e),
    };
    Ok(Json(ProviderHealthView { healthy, detail }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CreateGroupMappingRequest {
    pub group_name: String,
    #[serde(default)]
    pub instance_role: Option<InstanceRole>,
    #[serde(default)]
    pub network_id: Option<String>,
    #[serde(default)]
    pub network_role: Option<NetworkRole>,
}

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct GroupMappingView {
    pub id: String,
    pub provider_id: String,
    pub group_name: String,
    pub instance_role: Option<InstanceRole>,
    pub network_id: Option<String>,
    pub network_role: Option<NetworkRole>,
    pub created_by: String,
    pub created_at: String,
}

#[utoipa::path(
    post,
    path = "/api/v1/auth/admin/providers/{provider_id}/mappings",
    tag = "auth",
    params(
        ("provider_id" = String, Path, description = "provider_id"),
    ),
    responses(
        (status = 200, description = "Success", body = GroupMappingView)
    )
)]
pub async fn create_group_mapping_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    InstanceOwnerUser(_owner): InstanceOwnerUser,
    CsrfHeader: CsrfHeader,
    Path(provider_id): Path<String>,
    Json(req): Json<CreateGroupMappingRequest>,
) -> Result<(StatusCode, Json<GroupMappingView>), AuthApiError> {
    state.require_console_ready(&user_id).await?;
    if (req.network_id.is_some()) != (req.network_role.is_some()) {
        return Err(AuthApiError::InvalidInput(
            "network_id and network_role must be provided together".into(),
        ));
    }
    let row = state
        .auth
        .insert_group_mapping(NewGroupMapping {
            provider_id: &provider_id,
            group_name: &req.group_name,
            instance_role: req.instance_role,
            network_id: req.network_id.as_deref(),
            network_role: req.network_role,
            created_by: &user_id,
            now: &service::now(),
        })
        .await
        .map_err(map_store_err)?;
    record_audit(
        &state,
        Some(&user_id.0),
        "auth.group_mapping_create",
        Some(&row.id),
        Some(serde_json::json!({ "provider_id": provider_id, "group": row.group_name })),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(GroupMappingView {
            id: row.id,
            provider_id: row.provider_id,
            group_name: row.group_name,
            instance_role: row.instance_role,
            network_id: row.network_id,
            network_role: row.network_role,
            created_by: row.created_by.0,
            created_at: row.created_at,
        }),
    ))
}

#[utoipa::path(
    get,
    path = "/api/v1/auth/admin/providers/{provider_id}/mappings",
    tag = "auth",
    params(
        ("provider_id" = String, Path, description = "provider_id"),
    ),
    responses(
        (status = 200, description = "Success", body = Vec<GroupMappingView>)
    )
)]
pub async fn list_group_mappings_handler(
    State(state): State<SharedAppState>,
    AccountManagerUser(user_id): AccountManagerUser,
    Path(provider_id): Path<String>,
) -> Result<Json<Vec<GroupMappingView>>, AuthApiError> {
    state.require_console_ready(&user_id).await?;
    let rows = state
        .auth
        .list_group_mappings(Some(&provider_id))
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?;
    Ok(Json(
        rows.into_iter()
            .map(|r| GroupMappingView {
                id: r.id,
                provider_id: r.provider_id,
                group_name: r.group_name,
                instance_role: r.instance_role,
                network_id: r.network_id,
                network_role: r.network_role,
                created_by: r.created_by.0,
                created_at: r.created_at,
            })
            .collect(),
    ))
}

#[utoipa::path(
    delete,
    path = "/api/v1/auth/admin/mappings/{mapping_id}",
    tag = "auth",
    params(
        ("mapping_id" = String, Path, description = "mapping_id"),
    ),
    responses(
        (status = 200, description = "Success", body = String)
    )
)]
pub async fn delete_group_mapping_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    InstanceOwnerUser(_owner): InstanceOwnerUser,
    CsrfHeader: CsrfHeader,
    Path(mapping_id): Path<String>,
) -> Result<StatusCode, AuthApiError> {
    state.require_console_ready(&user_id).await?;
    let deleted = state
        .auth
        .delete_group_mapping(&mapping_id)
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?;
    if !deleted {
        return Err(AuthApiError::NotFound("mapping not found".into()));
    }
    record_audit(
        &state,
        Some(&user_id.0),
        "auth.group_mapping_delete",
        Some(&mapping_id),
        None,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PendingExternalView {
    pub provider_id: String,
    pub provider_name: String,
    pub external_key: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub groups: Vec<String>,
    pub first_seen_at: String,
    pub last_seen_at: String,
}

impl From<PendingExternalRow> for PendingExternalView {
    fn from(p: PendingExternalRow) -> Self {
        Self {
            provider_id: p.provider_id,
            provider_name: p.provider_name,
            external_key: p.external_key,
            email: p.email,
            display_name: p.display_name,
            groups: p.groups,
            first_seen_at: p.first_seen_at,
            last_seen_at: p.last_seen_at,
        }
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/auth/admin/pending-external",
    tag = "auth",
    responses(
        (status = 200, description = "Success", body = Vec<PendingExternalView>)
    )
)]
pub async fn list_pending_external_handler(
    State(state): State<SharedAppState>,
    AccountManagerUser(user_id): AccountManagerUser,
) -> Result<Json<Vec<PendingExternalView>>, AuthApiError> {
    state.require_console_ready(&user_id).await?;
    let rows = state
        .auth
        .list_pending_externals()
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?;
    Ok(Json(rows.into_iter().map(Into::into).collect()))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PendingExternalActionRequest {
    pub provider_id: String,
    pub external_key: String,
}

/// `POST /api/v1/auth/admin/pending-external/approve`: provision the queued
/// external identity as a `member` (plus its mapped group grants) and link it.
#[utoipa::path(
    post,
    path = "/api/v1/auth/admin/pending-external/approve",
    tag = "auth",
    responses(
        (status = 200, description = "Success", body = ExternalLoginResponse)
    )
)]
pub async fn approve_pending_external_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    AccountManagerUser(_manager): AccountManagerUser,
    CsrfHeader: CsrfHeader,
    Json(req): Json<PendingExternalActionRequest>,
) -> Result<Json<ExternalLoginResponse>, AuthApiError> {
    state.require_console_ready(&user_id).await?;
    let pending = state
        .auth
        .delete_pending_external(&req.provider_id, &req.external_key)
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?
        .ok_or_else(|| AuthApiError::NotFound("pending external login not found".into()))?;
    let provider = state
        .auth
        .get_provider(&req.provider_id)
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?
        .ok_or_else(|| AuthApiError::NotFound("provider not found".into()))?;
    let now = service::now();
    let profile = ExternalProfile {
        external_key: pending.external_key,
        email: pending.email,
        display_name: pending.display_name,
        groups: pending.groups,
    };
    let (uid, _) = provision_external_account(&state, &provider, &profile, None, &now).await?;
    state
        .auth
        .apply_provider_group_grants(&provider.id, &uid, &profile.groups, &now)
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?;
    record_audit(
        &state,
        Some(&user_id.0),
        "auth.external_pending_approve",
        Some(&uid.0),
        Some(serde_json::json!({ "provider_id": provider.id })),
    )
    .await?;
    Ok(Json(ExternalLoginResponse {
        user_id: Some(uid.0),
        status: "approved".into(),
    }))
}

#[utoipa::path(
    post,
    path = "/api/v1/auth/admin/pending-external/reject",
    tag = "auth",
    responses(
        (status = 200, description = "Success", body = String)
    )
)]
pub async fn reject_pending_external_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    AccountManagerUser(_manager): AccountManagerUser,
    CsrfHeader: CsrfHeader,
    Json(req): Json<PendingExternalActionRequest>,
) -> Result<StatusCode, AuthApiError> {
    state.require_console_ready(&user_id).await?;
    let removed = state
        .auth
        .delete_pending_external(&req.provider_id, &req.external_key)
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?;
    if removed.is_none() {
        return Err(AuthApiError::NotFound(
            "pending external login not found".into(),
        ));
    }
    record_audit(
        &state,
        Some(&user_id.0),
        "auth.external_pending_reject",
        Some(&req.provider_id),
        None,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ExternalIdentityView {
    pub provider_id: String,
    pub external_key: String,
    pub user_id: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub created_at: String,
}

#[utoipa::path(
    get,
    path = "/api/v1/auth/admin/external-identities",
    tag = "auth",
    responses(
        (status = 200, description = "Success", body = Vec<ExternalIdentityView>)
    )
)]
pub async fn list_external_identities_handler(
    State(state): State<SharedAppState>,
    AccountManagerUser(user_id): AccountManagerUser,
) -> Result<Json<Vec<ExternalIdentityView>>, AuthApiError> {
    state.require_console_ready(&user_id).await?;
    let rows = state
        .auth
        .list_external_identities(None)
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?;
    Ok(Json(
        rows.into_iter()
            .map(|r| ExternalIdentityView {
                provider_id: r.provider_id,
                external_key: r.external_key,
                user_id: r.user_id.0,
                display_name: r.display_name,
                email: r.email,
                created_at: r.created_at,
            })
            .collect(),
    ))
}

#[utoipa::path(
    delete,
    path = "/api/v1/auth/admin/external-identities/{provider_id}/{user_id}",
    tag = "auth",
    params(
        ("provider_id" = String, Path, description = "provider_id"),
        ("user_id" = String, Path, description = "user_id"),
    ),
    responses(
        (status = 200, description = "Success", body = String)
    )
)]
pub async fn unlink_external_identity_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    InstanceOwnerUser(_owner): InstanceOwnerUser,
    CsrfHeader: CsrfHeader,
    Path((provider_id, target_id)): Path<(String, String)>,
) -> Result<StatusCode, AuthApiError> {
    state.require_console_ready(&user_id).await?;
    let target = UserId(target_id);
    state
        .auth
        .unlink_external_identity(&provider_id, &target)
        .await
        .map_err(map_store_err)?;
    record_audit(
        &state,
        Some(&user_id.0),
        "auth.external_unlink",
        Some(&target.0),
        Some(serde_json::json!({ "provider_id": provider_id })),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RoleGrantView {
    pub scope: String,
    pub role: String,
    pub source: String,
    pub granted_at: String,
}

/// `GET /api/v1/auth/admin/accounts/{user_id}/role-grants`: auditable role
/// provenance (`local` vs `provider:<id>:<group>`).
#[utoipa::path(
    get,
    path = "/api/v1/auth/admin/accounts/{user_id}/role-grants",
    tag = "auth",
    params(
        ("user_id" = String, Path, description = "user_id"),
    ),
    responses(
        (status = 200, description = "Success", body = Vec<RoleGrantView>)
    )
)]
pub async fn list_account_role_grants_handler(
    State(state): State<SharedAppState>,
    AccountManagerUser(user_id): AccountManagerUser,
    Path(target_id): Path<String>,
) -> Result<Json<Vec<RoleGrantView>>, AuthApiError> {
    state.require_console_ready(&user_id).await?;
    let rows = state
        .auth
        .list_role_grants(&UserId(target_id))
        .await
        .map_err(|e| AuthApiError::Internal(e.to_string()))?;
    Ok(Json(
        rows.into_iter()
            .map(|r| RoleGrantView {
                scope: r.scope,
                role: r.role,
                source: r.source,
                granted_at: r.granted_at,
            })
            .collect(),
    ))
}
