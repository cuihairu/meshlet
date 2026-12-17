//! ADR-017: External identity providers (OIDC / LDAP) — pure model,
//! onboarding decisions, PKCE and ID-token claim validation (no IO).
//!
//! External providers answer **who** is logging in; Meshlet answers **what
//! they may do** (ADR-016 roles). Email is a display attribute only and is
//! never used to auto-bind an external identity to a local account.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::rbac::{InstanceRole, NetworkRole};

/// External provider kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum ProviderKind {
    Oidc,
    Ldap,
}

impl ProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ProviderKind::Oidc => "oidc",
            ProviderKind::Ldap => "ldap",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "oidc" => Some(ProviderKind::Oidc),
            "ldap" => Some(ProviderKind::Ldap),
            _ => None,
        }
    }
}

/// Per-provider onboarding policy (independent of ADR-016 local registration
/// mode: local registration can be `closed` while a corporate IdP is `allowed`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum OnboardingPolicy {
    Disabled,
    Invite,
    Pending,
    Allowed,
}

impl OnboardingPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            OnboardingPolicy::Disabled => "disabled",
            OnboardingPolicy::Invite => "invite",
            OnboardingPolicy::Pending => "pending",
            OnboardingPolicy::Allowed => "allowed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "disabled" => Some(OnboardingPolicy::Disabled),
            "invite" => Some(OnboardingPolicy::Invite),
            "pending" => Some(OnboardingPolicy::Pending),
            "allowed" => Some(OnboardingPolicy::Allowed),
            _ => None,
        }
    }
}

/// What to do when an external identity authenticates successfully.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnboardingDecision {
    /// Already linked to an active internal account → log in.
    LoginLinked,
    /// Create a new internal `member` account (no network grants by default).
    CreateAccount,
    /// Consume a pre-existing local invitation to create + link the account.
    RedeemInvite,
    /// Park in the pending-approval queue for an Instance Admin.
    QueuePending,
    /// Refuse (provider disabled, onboarding disabled, or invite required).
    Refuse(&'static str),
}

/// Pure onboarding decision (independent of instance registration mode).
pub fn decide_onboarding(
    provider_enabled: bool,
    onboarding: OnboardingPolicy,
    already_linked: bool,
    has_valid_invite: bool,
) -> OnboardingDecision {
    if !provider_enabled {
        return OnboardingDecision::Refuse("identity provider is disabled");
    }
    if already_linked {
        return OnboardingDecision::LoginLinked;
    }
    match onboarding {
        OnboardingPolicy::Disabled => OnboardingDecision::Refuse(
            "provider onboarding is disabled; link an existing account first",
        ),
        OnboardingPolicy::Invite if !has_valid_invite => OnboardingDecision::Refuse(
            "a valid local invitation is required before first external login",
        ),
        OnboardingPolicy::Invite => OnboardingDecision::RedeemInvite,
        OnboardingPolicy::Pending => OnboardingDecision::QueuePending,
        OnboardingPolicy::Allowed => OnboardingDecision::CreateAccount,
    }
}

/// One explicit `group → role` mapping row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMapping {
    pub group_name: String,
    pub instance_role: Option<InstanceRole>,
    pub network_id: Option<String>,
    pub network_role: Option<NetworkRole>,
    pub created_by: InstanceRole,
}

/// A role grant sourced from a matched directory group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedGroupGrant {
    pub source_group: String,
    pub instance_role: Option<InstanceRole>,
    pub network_id: Option<String>,
    pub network_role: Option<NetworkRole>,
}

/// Resolve explicit group mappings for a user's groups.
///
/// Hard red lines (ADR-017):
/// - exact group-name match only — there is no wildcard "everyone is admin";
/// - a mapping can **never** grant `InstanceRole::Owner` (no second Owner via
///   a directory group, and a mapping cannot demote the last Owner);
/// - a mapping created by an Instance Admin can only grant `Member` (never
///   `Admin`), mirroring [`super::rbac::allowed_new_instance_role`].
pub fn resolve_group_grants(
    user_groups: &[String],
    mappings: &[GroupMapping],
) -> Vec<ResolvedGroupGrant> {
    let mut out = Vec::new();
    for mapping in mappings {
        if !user_groups.iter().any(|g| g == &mapping.group_name) {
            continue;
        }
        let instance_role = mapping.instance_role.and_then(|role| match role {
            InstanceRole::Owner => None,
            InstanceRole::Admin if mapping.created_by != InstanceRole::Owner => {
                Some(InstanceRole::Member)
            }
            other => Some(other),
        });
        out.push(ResolvedGroupGrant {
            source_group: mapping.group_name.clone(),
            instance_role,
            network_id: mapping.network_id.clone(),
            network_role: mapping.network_role,
        });
    }
    out
}

/// Escape an LDAP filter assertion value (RFC 4515 §3): `\`, `*`, `(`, `)` and
/// NUL must be hex-escaped so a username like `*)(uid=*` cannot alter the filter.
pub fn ldap_escape_filter_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        match b {
            b'\\' => out.push_str("\\5c"),
            b'*' => out.push_str("\\2a"),
            b'(' => out.push_str("\\28"),
            b')' => out.push_str("\\29"),
            0 => out.push_str("\\00"),
            _ => out.push(b as char),
        }
    }
    out
}

/// Validate an LDAP transport URL: `ldaps://` or `ldap://` with StartTLS only
/// (cleartext `ldap://` without StartTLS is refused, mirroring P0 HTTPS).
pub fn validate_ldap_transport(url: &str, starttls: bool) -> Result<(), String> {
    let lower = url.trim().to_ascii_lowercase();
    if lower.starts_with("ldaps://") {
        if starttls {
            return Err("StartTLS must not be combined with ldaps://".into());
        }
        return Ok(());
    }
    if lower.starts_with("ldap://") {
        if !starttls {
            return Err(
                "cleartext ldap:// refused: use ldaps:// or enable StartTLS (ldap_starttls = true)"
                    .into(),
            );
        }
        return Ok(());
    }
    Err("ldap_url must start with ldaps:// or ldap://".into())
}

/// Validate a pinned OIDC issuer URL (`https://`, or `http://` on loopback
/// only for local testing).
pub fn validate_oidc_issuer(issuer: &str) -> Result<(), String> {
    let trimmed = issuer.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("oidc issuer is required".into());
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("https://") && lower.len() > 8 {
        return Ok(());
    }
    if let Some(rest) = lower.strip_prefix("http://") {
        let host = rest.split(['/', ':']).next().unwrap_or_default();
        if matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
            return Ok(());
        }
    }
    Err("oidc issuer must use https:// (http:// is allowed on loopback only)".into())
}

/// PKCE (RFC 7636) S256 challenge: `base64url_no_pad(SHA256(verifier))`.
pub fn pkce_s256_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    data_encoding::BASE64URL_NOPAD.encode(&digest)
}

/// Constant-time byte equality for `state` / `nonce` / verifier comparisons.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdTokenError {
    #[error("id_token issuer mismatch (pinned issuer enforced)")]
    IssuerMismatch,
    #[error("id_token audience does not include this client_id")]
    AudienceMismatch,
    #[error("id_token is expired")]
    Expired,
    #[error("id_token nonce mismatch")]
    NonceMismatch,
    #[error("id_token subject is empty")]
    EmptySubject,
}

/// Validate standard OIDC ID-token claims against the **pinned** issuer, this
/// client's `client_id`, and the per-request `nonce`.
pub fn validate_id_token_claims(
    claims: &serde_json::Value,
    pinned_issuer: &str,
    client_id: &str,
    expected_nonce: &str,
    now_unix: i64,
    leeway_secs: i64,
) -> Result<(), IdTokenError> {
    let iss = claims
        .get("iss")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    if iss.trim_end_matches('/') != pinned_issuer.trim().trim_end_matches('/') {
        return Err(IdTokenError::IssuerMismatch);
    }
    let aud_ok = match claims.get("aud") {
        Some(serde_json::Value::String(s)) => s == client_id,
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .any(|v| v.as_str().is_some_and(|s| s == client_id)),
        _ => false,
    };
    if !aud_ok {
        return Err(IdTokenError::AudienceMismatch);
    }
    let exp = claims.get("exp").and_then(|v| v.as_i64()).unwrap_or(0);
    if exp <= now_unix.saturating_sub(leeway_secs) {
        return Err(IdTokenError::Expired);
    }
    let nonce = claims
        .get("nonce")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    if !constant_time_eq(nonce.as_bytes(), expected_nonce.as_bytes()) {
        return Err(IdTokenError::NonceMismatch);
    }
    let sub = claims
        .get("sub")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    if sub.trim().is_empty() {
        return Err(IdTokenError::EmptySubject);
    }
    Ok(())
}

/// The durable external key (never an email).
pub fn oidc_external_key(issuer: &str, sub: &str) -> String {
    format!("{}|{}", issuer.trim().trim_end_matches('/'), sub)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn onboarding_matrix_is_independent_of_local_registration_mode() {
        // Linked account logs in under every onboarding policy.
        for p in [
            OnboardingPolicy::Disabled,
            OnboardingPolicy::Invite,
            OnboardingPolicy::Pending,
            OnboardingPolicy::Allowed,
        ] {
            assert_eq!(
                decide_onboarding(true, p, true, false),
                OnboardingDecision::LoginLinked
            );
        }
        assert!(matches!(
            decide_onboarding(false, OnboardingPolicy::Allowed, true, false),
            OnboardingDecision::Refuse(_)
        ));
        assert!(matches!(
            decide_onboarding(true, OnboardingPolicy::Disabled, false, true),
            OnboardingDecision::Refuse(_)
        ));
        assert_eq!(
            decide_onboarding(true, OnboardingPolicy::Invite, false, false),
            OnboardingDecision::Refuse(
                "a valid local invitation is required before first external login"
            )
        );
        assert_eq!(
            decide_onboarding(true, OnboardingPolicy::Invite, false, true),
            OnboardingDecision::RedeemInvite
        );
        assert_eq!(
            decide_onboarding(true, OnboardingPolicy::Pending, false, false),
            OnboardingDecision::QueuePending
        );
        assert_eq!(
            decide_onboarding(true, OnboardingPolicy::Allowed, false, false),
            OnboardingDecision::CreateAccount
        );
    }

    #[test]
    fn group_mappings_never_grant_owner_and_clamp_admin_creator() {
        let mappings = vec![
            GroupMapping {
                group_name: "mesh-admins".into(),
                instance_role: Some(InstanceRole::Owner),
                network_id: None,
                network_role: None,
                created_by: InstanceRole::Owner,
            },
            GroupMapping {
                group_name: "ops".into(),
                instance_role: Some(InstanceRole::Admin),
                network_id: Some("net-1".into()),
                network_role: Some(NetworkRole::Admin),
                created_by: InstanceRole::Admin,
            },
        ];
        let grants =
            resolve_group_grants(&["ops".to_string(), "mesh-admins".to_string()], &mappings);
        assert_eq!(grants.len(), 2);
        assert_eq!(
            grants[0].instance_role, None,
            "group can never mint an Owner"
        );
        assert_eq!(
            grants[1].instance_role,
            Some(InstanceRole::Member),
            "Admin-created mapping clamps Admin → Member"
        );
        assert_eq!(grants[1].network_role, Some(NetworkRole::Admin));
        assert!(resolve_group_grants(&["*".into()], &mappings).is_empty());
        assert!(resolve_group_grants(&[], &mappings).is_empty());
    }

    #[test]
    fn ldap_filter_escaping_and_cleartext_refusal() {
        assert_eq!(
            ldap_escape_filter_value("alice*)(uid=*"),
            "alice\\2a\\29\\28uid=\\2a"
        );
        assert_eq!(ldap_escape_filter_value("a\\b\0c"), "a\\5cb\\00c");
        assert!(validate_ldap_transport("ldap://dc.corp:389", false).is_err());
        assert!(validate_ldap_transport("ldap://dc.corp:389", true).is_ok());
        assert!(validate_ldap_transport("ldaps://dc.corp:636", false).is_ok());
        assert!(validate_ldap_transport("ldaps://dc.corp:636", true).is_err());
        assert!(validate_ldap_transport("http://dc.corp", true).is_err());
    }

    #[test]
    fn oidc_issuer_https_or_loopback_only() {
        assert!(validate_oidc_issuer("https://idp.corp/realms/mesh").is_ok());
        assert!(validate_oidc_issuer("http://127.0.0.1:8080/realms/mesh").is_ok());
        assert!(validate_oidc_issuer("http://localhost:8080").is_ok());
        assert!(validate_oidc_issuer("http://idp.corp").is_err());
        assert!(validate_oidc_issuer("").is_err());
    }

    #[test]
    fn pkce_s256_matches_rfc7636_vector() {
        // RFC 7636 Appendix B test vector.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(
            pkce_s256_challenge(verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn id_token_claims_enforce_pinned_issuer_audience_expiry_nonce() {
        let now = 1_800_000_000i64;
        let good = serde_json::json!({
            "iss": "https://idp.corp/",
            "aud": ["meshlet", "other"],
            "exp": now + 300,
            "nonce": "n-123",
            "sub": "user-uuid-1",
        });
        assert!(
            validate_id_token_claims(&good, "https://idp.corp", "meshlet", "n-123", now, 30)
                .is_ok()
        );

        let mut evil = good.clone();
        evil["iss"] = serde_json::json!("https://evil.corp");
        assert_eq!(
            validate_id_token_claims(&evil, "https://idp.corp", "meshlet", "n-123", now, 30),
            Err(IdTokenError::IssuerMismatch)
        );
        let mut no_aud = good.clone();
        no_aud["aud"] = serde_json::json!("someone-else");
        assert_eq!(
            validate_id_token_claims(&no_aud, "https://idp.corp", "meshlet", "n-123", now, 30),
            Err(IdTokenError::AudienceMismatch)
        );
        let mut expired = good.clone();
        expired["exp"] = serde_json::json!(now - 60);
        assert_eq!(
            validate_id_token_claims(&expired, "https://idp.corp", "meshlet", "n-123", now, 30),
            Err(IdTokenError::Expired)
        );
        let mut bad_nonce = good.clone();
        bad_nonce["nonce"] = serde_json::json!("replayed");
        assert_eq!(
            validate_id_token_claims(&bad_nonce, "https://idp.corp", "meshlet", "n-123", now, 30),
            Err(IdTokenError::NonceMismatch)
        );
    }
}
