//! ADR-016: Account model, RBAC (instance + network roles) and registration
//! policy — pure decision logic (no IO, no clock).
//!
//! Two independent role axes:
//! - **Instance level** (`owner` > `admin` > `member`): deployment-wide powers
//!   (registration policy, appointing admins, creating accounts/networks).
//!   An Instance Admin does **not** automatically read or mutate every
//!   network's business data and cannot appoint admins or change policy.
//! - **Network level** (`owner` > `admin` > `viewer`): per-network business
//!   permissions. A newly created account starts with **no** network grants.
//!
//! Anti-lockout and role-clamping invariants live here as pure functions so
//! both HTTP handlers and tests share one source of truth.

use serde::{Deserialize, Serialize};

/// Instance-wide role (deployment scope).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum InstanceRole {
    Member,
    Admin,
    Owner,
}

impl InstanceRole {
    pub const ALL: [InstanceRole; 3] = [
        InstanceRole::Member,
        InstanceRole::Admin,
        InstanceRole::Owner,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            InstanceRole::Member => "member",
            InstanceRole::Admin => "admin",
            InstanceRole::Owner => "owner",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "member" => Some(InstanceRole::Member),
            "admin" => Some(InstanceRole::Admin),
            "owner" => Some(InstanceRole::Owner),
            _ => None,
        }
    }
}

/// Per-network business role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum NetworkRole {
    Viewer,
    Admin,
    Owner,
}

impl NetworkRole {
    pub fn as_str(self) -> &'static str {
        match self {
            NetworkRole::Viewer => "viewer",
            NetworkRole::Admin => "admin",
            NetworkRole::Owner => "owner",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "viewer" => Some(NetworkRole::Viewer),
            "admin" => Some(NetworkRole::Admin),
            "owner" => Some(NetworkRole::Owner),
            _ => None,
        }
    }
}

/// Human account self-registration mode (post-bootstrap default: `Closed`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum RegistrationMode {
    Closed,
    Invite,
    Open,
}

impl RegistrationMode {
    pub fn as_str(self) -> &'static str {
        match self {
            RegistrationMode::Closed => "closed",
            RegistrationMode::Invite => "invite",
            RegistrationMode::Open => "open",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "closed" => Some(RegistrationMode::Closed),
            "invite" => Some(RegistrationMode::Invite),
            "open" => Some(RegistrationMode::Open),
            _ => None,
        }
    }
}

/// Account lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum AccountStatus {
    Active,
    Deactivated,
}

impl AccountStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            AccountStatus::Active => "active",
            AccountStatus::Deactivated => "deactivated",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "active" => Some(AccountStatus::Active),
            "deactivated" => Some(AccountStatus::Deactivated),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RbacError {
    #[error("instance owner role required")]
    OwnerRequired,
    #[error("instance admin or owner role required")]
    AccountManagerRequired,
    #[error("admins can only create regular accounts")]
    AdminCannotAppointPrivileged,
    #[error("network role {} exceeds inviter's own network role", requested.as_str())]
    GrantExceedsInviter { requested: NetworkRole },
    #[error("the last active instance owner cannot be demoted or deactivated")]
    LastInstanceOwner,
    #[error("sole network owner must transfer ownership first: {0}")]
    SoleNetworkOwner(String),
    #[error("self-registration is closed")]
    RegistrationClosed,
    #[error("a valid invitation is required")]
    InvitationRequired,
    #[error("invitation is expired, used, or revoked")]
    InvitationInvalid,
}

/// May create accounts / list accounts (Owner or Admin).
pub fn can_manage_accounts(actor: InstanceRole) -> bool {
    matches!(actor, InstanceRole::Owner | InstanceRole::Admin)
}

/// May appoint/demote instance Admins or transfer Instance Ownership (Owner only).
pub fn can_appoint_instance_role(actor: InstanceRole) -> bool {
    actor == InstanceRole::Owner
}

/// May change the registration policy (Owner only).
pub fn can_change_registration_policy(actor: InstanceRole) -> bool {
    actor == InstanceRole::Owner
}

/// May create networks (Owner or Admin).
pub fn can_create_network(actor: InstanceRole) -> bool {
    matches!(actor, InstanceRole::Owner | InstanceRole::Admin)
}

/// Instance role a newly created account may receive. Admins can only create
/// regular accounts; appointing Admins/Owners is Owner-only.
pub fn allowed_new_instance_role(
    actor: InstanceRole,
    requested: InstanceRole,
) -> Result<InstanceRole, RbacError> {
    if !can_manage_accounts(actor) {
        return Err(RbacError::AccountManagerRequired);
    }
    if actor == InstanceRole::Admin && requested != InstanceRole::Member {
        return Err(RbacError::AdminCannotAppointPrivileged);
    }
    Ok(requested)
}

/// Clamp a network role grant / invitation so it never exceeds the inviter's
/// own network role (ADR-016: "can never grant a role higher than the
/// inviter's own"). Instance Owner without an explicit grant may grant up to
/// `owner` (break-glass); an Instance Admin with no network grant cannot grant
/// network business roles.
pub fn clamp_network_grant(
    requested: NetworkRole,
    inviter_network: Option<NetworkRole>,
    inviter_instance: InstanceRole,
) -> Result<NetworkRole, RbacError> {
    let ceiling = match inviter_network {
        Some(role) => role,
        None if inviter_instance == InstanceRole::Owner => NetworkRole::Owner,
        None => return Err(RbacError::GrantExceedsInviter { requested }),
    };
    if requested > ceiling {
        return Err(RbacError::GrantExceedsInviter { requested });
    }
    Ok(requested)
}

/// Authorize a network operation. An explicit network membership at or above
/// `needed` always suffices; Instance Owner is the break-glass superuser.
/// Instance Admin / Member without a network grant get **no** business access.
pub fn authorize_network(
    instance: InstanceRole,
    member: Option<NetworkRole>,
    needed: NetworkRole,
) -> bool {
    if instance == InstanceRole::Owner {
        return true;
    }
    member.is_some_and(|role| role >= needed)
}

/// Check an instance-role change (promotion, demotion, ownership transfer).
/// `active_owners` counts currently active Owner accounts (including target).
pub fn check_instance_role_change(
    actor: InstanceRole,
    target_current: InstanceRole,
    target_new: InstanceRole,
    active_owners: usize,
) -> Result<(), RbacError> {
    if !can_appoint_instance_role(actor) {
        return Err(RbacError::OwnerRequired);
    }
    if target_current == InstanceRole::Owner
        && target_new != InstanceRole::Owner
        && active_owners <= 1
    {
        return Err(RbacError::LastInstanceOwner);
    }
    Ok(())
}

/// Check deactivating an account. Deactivation revokes the account's sessions
/// and API tokens immediately but never touches its devices or tunnels.
/// `solely_owned_networks` lists networks where the target is the only active
/// Owner — ownership must be transferred before deactivation.
pub fn check_deactivation(
    actor: InstanceRole,
    target_instance: InstanceRole,
    active_owners: usize,
    solely_owned_networks: &[String],
) -> Result<(), RbacError> {
    if !can_manage_accounts(actor) {
        return Err(RbacError::AccountManagerRequired);
    }
    if target_instance != InstanceRole::Member && actor != InstanceRole::Owner {
        return Err(RbacError::OwnerRequired);
    }
    if target_instance == InstanceRole::Owner && active_owners <= 1 {
        return Err(RbacError::LastInstanceOwner);
    }
    if let Some(net) = solely_owned_networks.first() {
        return Err(RbacError::SoleNetworkOwner(net.clone()));
    }
    Ok(())
}

/// Gate human self-registration (`POST /auth/register`).
/// - `Closed`: self-registration is disabled (admin-created accounts only);
/// - `Invite`: a valid, unused, unexpired, unrevoked invitation is mandatory;
/// - `Open`: open registration (a supplied invitation is still validated if present).
pub fn check_self_registration(
    mode: RegistrationMode,
    now: &str,
    invite: Option<(&str, Option<&str>, Option<&str>)>,
) -> Result<(), RbacError> {
    match mode {
        RegistrationMode::Closed => Err(RbacError::RegistrationClosed),
        RegistrationMode::Open => match invite {
            Some(inv) => validate_invitation_window(now, inv.0, inv.1, inv.2),
            None => Ok(()),
        },
        RegistrationMode::Invite => {
            let Some((expires_at, used_at, revoked_at)) = invite else {
                return Err(RbacError::InvitationRequired);
            };
            validate_invitation_window(now, expires_at, used_at, revoked_at)
        }
    }
}

fn validate_invitation_window(
    now: &str,
    expires_at: &str,
    used_at: Option<&str>,
    revoked_at: Option<&str>,
) -> Result<(), RbacError> {
    if used_at.is_some() || revoked_at.is_some() || expires_at <= now {
        return Err(RbacError::InvitationInvalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_strings_roundtrip_and_ordering() {
        for r in InstanceRole::ALL {
            assert_eq!(InstanceRole::parse(r.as_str()), Some(r));
        }
        for r in [NetworkRole::Viewer, NetworkRole::Admin, NetworkRole::Owner] {
            assert_eq!(NetworkRole::parse(r.as_str()), Some(r));
        }
        for m in [
            RegistrationMode::Closed,
            RegistrationMode::Invite,
            RegistrationMode::Open,
        ] {
            assert_eq!(RegistrationMode::parse(m.as_str()), Some(m));
        }
        assert!(InstanceRole::Owner > InstanceRole::Admin);
        assert!(InstanceRole::Admin > InstanceRole::Member);
        assert!(NetworkRole::Owner > NetworkRole::Admin);
        assert!(NetworkRole::Admin > NetworkRole::Viewer);
        assert_eq!(InstanceRole::parse("root"), None);
        assert_eq!(NetworkRole::parse("superuser"), None);
    }

    #[test]
    fn admin_cannot_appoint_admins_or_change_policy() {
        assert!(can_manage_accounts(InstanceRole::Admin));
        assert!(!can_appoint_instance_role(InstanceRole::Admin));
        assert!(!can_change_registration_policy(InstanceRole::Admin));
        assert!(can_change_registration_policy(InstanceRole::Owner));
        assert_eq!(
            allowed_new_instance_role(InstanceRole::Admin, InstanceRole::Member),
            Ok(InstanceRole::Member)
        );
        assert_eq!(
            allowed_new_instance_role(InstanceRole::Admin, InstanceRole::Admin),
            Err(RbacError::AdminCannotAppointPrivileged)
        );
        assert_eq!(
            allowed_new_instance_role(InstanceRole::Member, InstanceRole::Member),
            Err(RbacError::AccountManagerRequired)
        );
    }

    #[test]
    fn admin_has_no_automatic_network_business_access() {
        assert!(authorize_network(
            InstanceRole::Admin,
            Some(NetworkRole::Viewer),
            NetworkRole::Viewer
        ));
        assert!(!authorize_network(
            InstanceRole::Admin,
            Some(NetworkRole::Viewer),
            NetworkRole::Admin
        ));
        assert!(!authorize_network(
            InstanceRole::Admin,
            None,
            NetworkRole::Viewer
        ));
        assert!(!authorize_network(
            InstanceRole::Member,
            None,
            NetworkRole::Viewer
        ));
        assert!(authorize_network(
            InstanceRole::Owner,
            None,
            NetworkRole::Owner
        ));
    }

    #[test]
    fn invitations_never_exceed_inviter_role() {
        assert_eq!(
            clamp_network_grant(
                NetworkRole::Admin,
                Some(NetworkRole::Admin),
                InstanceRole::Member
            ),
            Ok(NetworkRole::Admin)
        );
        assert_eq!(
            clamp_network_grant(
                NetworkRole::Owner,
                Some(NetworkRole::Admin),
                InstanceRole::Member
            ),
            Err(RbacError::GrantExceedsInviter {
                requested: NetworkRole::Owner
            })
        );
        assert!(clamp_network_grant(NetworkRole::Owner, None, InstanceRole::Admin).is_err());
        assert_eq!(
            clamp_network_grant(NetworkRole::Owner, None, InstanceRole::Owner),
            Ok(NetworkRole::Owner)
        );
    }

    #[test]
    fn anti_lockout_last_owner_and_sole_network_owner() {
        assert_eq!(
            check_instance_role_change(
                InstanceRole::Owner,
                InstanceRole::Owner,
                InstanceRole::Admin,
                1
            ),
            Err(RbacError::LastInstanceOwner)
        );
        assert!(check_instance_role_change(
            InstanceRole::Owner,
            InstanceRole::Owner,
            InstanceRole::Admin,
            2
        )
        .is_ok());
        assert_eq!(
            check_deactivation(InstanceRole::Owner, InstanceRole::Owner, 1, &[]),
            Err(RbacError::LastInstanceOwner)
        );
        assert_eq!(
            check_deactivation(
                InstanceRole::Owner,
                InstanceRole::Member,
                2,
                &["net-1".into()]
            ),
            Err(RbacError::SoleNetworkOwner("net-1".into()))
        );
        assert!(check_deactivation(InstanceRole::Owner, InstanceRole::Member, 2, &[]).is_ok());
        assert_eq!(
            check_deactivation(InstanceRole::Admin, InstanceRole::Admin, 2, &[]),
            Err(RbacError::OwnerRequired)
        );
    }

    #[test]
    fn registration_modes_and_invitation_window() {
        let now = "2026-12-17T00:00:00Z";
        assert_eq!(
            check_self_registration(RegistrationMode::Closed, now, None),
            Err(RbacError::RegistrationClosed)
        );
        assert!(check_self_registration(RegistrationMode::Open, now, None).is_ok());
        assert_eq!(
            check_self_registration(RegistrationMode::Invite, now, None),
            Err(RbacError::InvitationRequired)
        );
        let future = "2026-12-18T00:00:00Z";
        assert!(
            check_self_registration(RegistrationMode::Invite, now, Some((future, None, None)))
                .is_ok()
        );
        assert_eq!(
            check_self_registration(RegistrationMode::Invite, now, Some((now, None, None))),
            Err(RbacError::InvitationInvalid)
        );
        assert_eq!(
            check_self_registration(
                RegistrationMode::Invite,
                now,
                Some((future, Some(now), None))
            ),
            Err(RbacError::InvitationInvalid)
        );
        assert_eq!(
            check_self_registration(
                RegistrationMode::Invite,
                now,
                Some((future, None, Some(now)))
            ),
            Err(RbacError::InvitationInvalid)
        );
    }
}
