//! ADR-016: RBAC + registration-policy storage (SQLite, migration 022).
//!
//! Anti-lockout invariants are enforced **inside SQLite transactions** (re-read
//! active Owner counts and sole-network-Owner rows after `BEGIN IMMEDIATE`),
//! never as a racy check-then-act outside the write transaction.

use meshlet_domain::auth::rbac::{
    check_deactivation, check_instance_role_change, AccountStatus, InstanceRole, NetworkRole,
    RegistrationMode,
};
use meshlet_domain::auth::User;
use meshlet_domain::{generate_token, token_hash, Timestamp, UserId};
use sqlx::Row;

use super::store::AuthStore;

#[derive(Debug, thiserror::Error)]
pub enum RbacStoreError {
    #[error(transparent)]
    Domain(#[from] meshlet_domain::auth::rbac::RbacError),
    #[error("account not found")]
    AccountNotFound,
    #[error("network not found")]
    NetworkNotFound,
    #[error("invitation not found or already used/revoked/expired")]
    InvitationInvalid,
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationPolicy {
    pub mode: RegistrationMode,
    pub require_device_approval: bool,
    pub updated_at: Option<Timestamp>,
    pub updated_by: Option<UserId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSummary {
    pub id: UserId,
    pub email: String,
    pub instance_role: InstanceRole,
    pub status: AccountStatus,
    pub must_change_password: bool,
    pub created_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkMemberRow {
    pub network_id: String,
    pub user_id: UserId,
    pub email: String,
    pub role: NetworkRole,
    pub granted_by: Option<UserId>,
    pub created_at: Timestamp,
}

/// Parameters for issuing a one-time account/network invitation.
#[derive(Debug, Clone, Copy)]
pub struct NewInvitation<'a> {
    pub invited_by: &'a UserId,
    pub email: Option<&'a str>,
    pub instance_role: InstanceRole,
    pub network_id: Option<&'a str>,
    pub network_role: Option<NetworkRole>,
    pub ttl_secs: u64,
    pub now: &'a Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountInvitationRow {
    pub id: String,
    pub email: Option<String>,
    pub instance_role: InstanceRole,
    pub network_id: Option<String>,
    pub network_role: Option<NetworkRole>,
    pub invited_by: UserId,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub used_at: Option<Timestamp>,
    pub revoked_at: Option<Timestamp>,
}

impl AccountInvitationRow {
    pub fn is_redeemable(&self, now: &Timestamp) -> bool {
        self.used_at.is_none()
            && self.revoked_at.is_none()
            && self.expires_at.as_str() > now.as_str()
    }
}

fn parse_invitation(row: &sqlx::sqlite::SqliteRow) -> Result<AccountInvitationRow, sqlx::Error> {
    let instance_role: String = row.get("instance_role");
    let network_role: Option<String> = row.get("network_role");
    Ok(AccountInvitationRow {
        id: row.get("id"),
        email: row.get("email"),
        instance_role: InstanceRole::parse(&instance_role).unwrap_or(InstanceRole::Member),
        network_id: row.get("network_id"),
        network_role: network_role.and_then(|r| NetworkRole::parse(&r)),
        invited_by: UserId(row.get("invited_by")),
        created_at: row.get("created_at"),
        expires_at: row.get("expires_at"),
        used_at: row.get("used_at"),
        revoked_at: row.get("revoked_at"),
    })
}

impl AuthStore {
    /// Read the singleton registration policy (`closed` by default).
    pub async fn registration_policy(&self) -> Result<RegistrationPolicy, sqlx::Error> {
        let row = sqlx::query(
            "SELECT mode, require_device_approval, updated_at, updated_by FROM registration_policy WHERE id = 1",
        )
        .fetch_one(&self.pool)
        .await?;
        let mode: String = row.get("mode");
        Ok(RegistrationPolicy {
            mode: RegistrationMode::parse(&mode).unwrap_or(RegistrationMode::Closed),
            require_device_approval: row.get::<i64, _>("require_device_approval") != 0,
            updated_at: row.get("updated_at"),
            updated_by: row.get::<Option<String>, _>("updated_by").map(UserId),
        })
    }

    pub async fn set_registration_policy(
        &self,
        mode: RegistrationMode,
        require_device_approval: bool,
        updated_by: &UserId,
        now: &Timestamp,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "UPDATE registration_policy SET mode = ?, require_device_approval = ?, updated_at = ?, updated_by = ? WHERE id = 1",
        )
        .bind(mode.as_str())
        .bind(if require_device_approval { 1i64 } else { 0i64 })
        .bind(now.as_str())
        .bind(&updated_by.0)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Explicit network role of `user_id` on `network_id` (`None` = no grant).
    pub async fn network_role(
        &self,
        user_id: &UserId,
        network_id: &str,
    ) -> Result<Option<NetworkRole>, sqlx::Error> {
        let row: Option<(String,)> =
            sqlx::query_as("SELECT role FROM network_members WHERE network_id = ? AND user_id = ?")
                .bind(network_id)
                .bind(&user_id.0)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.and_then(|(r,)| NetworkRole::parse(&r)))
    }

    /// All `(network_id, role)` grants of a user (for `list_networks` filtering).
    pub async fn network_roles_for_user(
        &self,
        user_id: &UserId,
    ) -> Result<Vec<(String, NetworkRole)>, sqlx::Error> {
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT network_id, role FROM network_members WHERE user_id = ?")
                .bind(&user_id.0)
                .fetch_all(&self.pool)
                .await?;
        Ok(rows
            .into_iter()
            .filter_map(|(n, r)| NetworkRole::parse(&r).map(|role| (n, role)))
            .collect())
    }

    pub async fn list_network_members(
        &self,
        network_id: &str,
    ) -> Result<Vec<NetworkMemberRow>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT m.network_id, m.user_id, u.email, m.role, m.granted_by, m.created_at \
             FROM network_members m JOIN users u ON u.id = m.user_id \
             WHERE m.network_id = ? ORDER BY m.created_at, m.user_id",
        )
        .bind(network_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                let role: String = row.get("role");
                Some(NetworkMemberRow {
                    network_id: row.get("network_id"),
                    user_id: UserId(row.get("user_id")),
                    email: row.get("email"),
                    role: NetworkRole::parse(&role)?,
                    granted_by: row.get::<Option<String>, _>("granted_by").map(UserId),
                    created_at: row.get("created_at"),
                })
            })
            .collect())
    }

    /// Upsert a member's network role. Granting `owner` also updates
    /// `networks.owner_id` (co-owners remain valid Owner members).
    pub async fn grant_network_role(
        &self,
        network_id: &str,
        user_id: &UserId,
        role: NetworkRole,
        granted_by: &UserId,
        now: &Timestamp,
    ) -> Result<(), RbacStoreError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let exists: Option<(String,)> = sqlx::query_as("SELECT id FROM networks WHERE id = ?")
            .bind(network_id)
            .fetch_optional(&mut *tx)
            .await?;
        if exists.is_none() {
            return Err(RbacStoreError::NetworkNotFound);
        }
        sqlx::query(
            "INSERT INTO network_members (network_id, user_id, role, granted_by, created_at) \
             VALUES (?, ?, ?, ?, ?) \
             ON CONFLICT (network_id, user_id) DO UPDATE SET role = excluded.role, granted_by = excluded.granted_by",
        )
        .bind(network_id)
        .bind(&user_id.0)
        .bind(role.as_str())
        .bind(&granted_by.0)
        .bind(now.as_str())
        .execute(&mut *tx)
        .await?;
        if role == NetworkRole::Owner {
            sqlx::query("UPDATE networks SET owner_id = ?, updated_at = ? WHERE id = ?")
                .bind(&user_id.0)
                .bind(now.as_str())
                .bind(network_id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Revoke a member's network role; refuses to remove the last active
    /// network Owner (`SoleNetworkOwner`).
    pub async fn revoke_network_role(
        &self,
        network_id: &str,
        user_id: &UserId,
        now: &Timestamp,
    ) -> Result<(), RbacStoreError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let sole = solely_owned_networks_tx(&mut tx, user_id).await?;
        if sole.iter().any(|n| n == network_id) {
            return Err(RbacStoreError::Domain(
                meshlet_domain::auth::rbac::RbacError::SoleNetworkOwner(network_id.to_string()),
            ));
        }
        sqlx::query("DELETE FROM network_members WHERE network_id = ? AND user_id = ?")
            .bind(network_id)
            .bind(&user_id.0)
            .execute(&mut *tx)
            .await?;
        let owner: Option<(Option<String>,)> =
            sqlx::query_as("SELECT owner_id FROM networks WHERE id = ?")
                .bind(network_id)
                .fetch_optional(&mut *tx)
                .await?;
        if owner.and_then(|(o,)| o).as_deref() == Some(user_id.0.as_str()) {
            let next: Option<(String,)> = sqlx::query_as(
                "SELECT m.user_id FROM network_members m JOIN users u ON u.id = m.user_id \
                 WHERE m.network_id = ? AND m.role = 'owner' AND u.status = 'active' \
                 ORDER BY m.created_at, m.user_id LIMIT 1",
            )
            .bind(network_id)
            .fetch_optional(&mut *tx)
            .await?;
            sqlx::query("UPDATE networks SET owner_id = ?, updated_at = ? WHERE id = ?")
                .bind(next.map(|(id,)| id))
                .bind(now.as_str())
                .bind(network_id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Networks where `user_id` is the only active Owner.
    pub async fn solely_owned_networks(
        &self,
        user_id: &UserId,
    ) -> Result<Vec<String>, RbacStoreError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        solely_owned_networks_tx(&mut tx, user_id).await
    }

    pub async fn active_instance_owner_count(&self) -> Result<i64, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM users WHERE instance_role = 'owner' AND status = 'active'",
        )
        .fetch_one(&self.pool)
        .await
    }

    pub async fn account_summary(
        &self,
        user_id: &UserId,
    ) -> Result<Option<AccountSummary>, sqlx::Error> {
        let row = sqlx::query(
            "SELECT id, email, instance_role, status, must_change_password, created_at \
             FROM users WHERE id = ?",
        )
        .bind(&user_id.0)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|row| {
            let role: String = row.get("instance_role");
            let status: String = row.get("status");
            AccountSummary {
                id: UserId(row.get("id")),
                email: row.get("email"),
                instance_role: InstanceRole::parse(&role).unwrap_or(InstanceRole::Member),
                status: AccountStatus::parse(&status).unwrap_or(AccountStatus::Deactivated),
                must_change_password: row.get::<i64, _>("must_change_password") != 0,
                created_at: row.get("created_at"),
            }
        }))
    }

    pub async fn list_accounts(&self) -> Result<Vec<AccountSummary>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT id, email, instance_role, status, must_change_password, created_at \
             FROM users ORDER BY created_at, id",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|row| {
                let role: String = row.get("instance_role");
                let status: String = row.get("status");
                AccountSummary {
                    id: UserId(row.get("id")),
                    email: row.get("email"),
                    instance_role: InstanceRole::parse(&role).unwrap_or(InstanceRole::Member),
                    status: AccountStatus::parse(&status).unwrap_or(AccountStatus::Deactivated),
                    must_change_password: row.get::<i64, _>("must_change_password") != 0,
                    created_at: row.get("created_at"),
                }
            })
            .collect())
    }

    pub async fn insert_account(
        &self,
        user: &User,
        role: InstanceRole,
        must_change_password: bool,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO users (id, email, password_hash, created_at, instance_role, status, must_change_password) \
             VALUES (?, ?, ?, ?, ?, 'active', ?)",
        )
        .bind(&user.id.0)
        .bind(&user.email)
        .bind(&user.password_hash)
        .bind(user.created_at.as_str())
        .bind(role.as_str())
        .bind(if must_change_password { 1i64 } else { 0i64 })
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Change an account's instance role (Owner only, re-checked in-transaction;
    /// demoting the last active Owner is rejected).
    pub async fn set_instance_role(
        &self,
        actor: &UserId,
        target: &UserId,
        new_role: InstanceRole,
    ) -> Result<(), RbacStoreError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let actor_role = active_instance_role_tx(&mut tx, actor).await?;
        let (target_role, _) = active_or_any_account_tx(&mut tx, target).await?;
        let owners: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM users WHERE instance_role = 'owner' AND status = 'active'",
        )
        .fetch_one(&mut *tx)
        .await?;
        check_instance_role_change(actor_role, target_role, new_role, owners as usize)?;
        if target_role == InstanceRole::Owner && new_role != InstanceRole::Owner {
            let sole = solely_owned_networks_tx(&mut tx, target).await?;
            if !sole.is_empty() {
                return Err(RbacStoreError::Domain(
                    meshlet_domain::auth::rbac::RbacError::SoleNetworkOwner(sole[0].clone()),
                ));
            }
        }
        sqlx::query("UPDATE users SET instance_role = ? WHERE id = ?")
            .bind(new_role.as_str())
            .bind(&target.0)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Activate / deactivate an account. Deactivation revokes all sessions and
    /// API tokens in the same transaction, and never touches devices/tunnels.
    pub async fn set_account_status(
        &self,
        actor: &UserId,
        target: &UserId,
        status: AccountStatus,
        now: &Timestamp,
    ) -> Result<(), RbacStoreError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let actor_role = active_instance_role_tx(&mut tx, actor).await?;
        let (target_role, target_status) = active_or_any_account_tx(&mut tx, target).await?;
        if status == AccountStatus::Deactivated && target_status != AccountStatus::Deactivated {
            let owners: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM users WHERE instance_role = 'owner' AND status = 'active'",
            )
            .fetch_one(&mut *tx)
            .await?;
            let sole = solely_owned_networks_tx(&mut tx, target).await?;
            check_deactivation(actor_role, target_role, owners as usize, &sole)?;
            sqlx::query(
                "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
            )
            .bind(now.as_str())
            .bind(&target.0)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "UPDATE api_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
            )
            .bind(now.as_str())
            .bind(&target.0)
            .execute(&mut *tx)
            .await?;
        } else if actor_role != InstanceRole::Owner {
            return Err(RbacStoreError::Domain(
                meshlet_domain::auth::rbac::RbacError::OwnerRequired,
            ));
        }
        sqlx::query("UPDATE users SET status = ? WHERE id = ?")
            .bind(status.as_str())
            .bind(&target.0)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Update a user's password hash, clear `must_change_password`, and revoke
    /// all other sessions (`keep_token_hash` = the caller's current session).
    pub async fn update_password(
        &self,
        user_id: &UserId,
        new_hash: &str,
        keep_token_hash: Option<&str>,
        now: &Timestamp,
    ) -> Result<(), sqlx::Error> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query("UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?")
            .bind(new_hash)
            .bind(&user_id.0)
            .execute(&mut *tx)
            .await?;
        match keep_token_hash {
            Some(keep) => {
                sqlx::query("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND token_hash != ? AND revoked_at IS NULL")
                    .bind(now.as_str())
                    .bind(&user_id.0)
                    .bind(keep)
                    .execute(&mut *tx)
                    .await?;
            }
            None => {
                sqlx::query(
                    "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                )
                .bind(now.as_str())
                .bind(&user_id.0)
                .execute(&mut *tx)
                .await?;
            }
        }
        tx.commit().await?;
        Ok(())
    }

    /// ADR-017: atomically consume a pre-issued local invitation for an
    /// external login (marks `used_at`, inserts the external-only account
    /// with the invitation's role, and grants its network role if any).
    pub async fn redeem_invitation_for_external(
        &self,
        invite: &AccountInvitationRow,
        user: &User,
        now: &Timestamp,
    ) -> Result<(), RbacStoreError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let used = sqlx::query(
            "UPDATE account_invitations SET used_at = ? WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL",
        )
        .bind(now.as_str())
        .bind(&invite.id)
        .execute(&mut *tx)
        .await?;
        if used.rows_affected() != 1 {
            return Err(RbacStoreError::InvitationInvalid);
        }
        sqlx::query(
            "INSERT INTO users (id, email, password_hash, created_at, instance_role, status, must_change_password) \
             VALUES (?, ?, ?, ?, ?, 'active', 0)",
        )
        .bind(&user.id.0)
        .bind(&user.email)
        .bind(&user.password_hash)
        .bind(user.created_at.as_str())
        .bind(invite.instance_role.as_str())
        .execute(&mut *tx)
        .await?;
        if let (Some(net), Some(role)) = (&invite.network_id, invite.network_role) {
            sqlx::query(
                "INSERT INTO network_members (network_id, user_id, role, granted_by, created_at) \
                 VALUES (?, ?, ?, ?, ?)",
            )
            .bind(net)
            .bind(&user.id.0)
            .bind(role.as_str())
            .bind(&invite.invited_by.0)
            .bind(now.as_str())
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    // ---------------------------------------------------- invitations ----

    pub async fn create_account_invitation(
        &self,
        spec: NewInvitation<'_>,
    ) -> Result<(String, AccountInvitationRow), sqlx::Error> {
        let raw = format!("mli_{}", generate_token());
        let id = format!("ainv-{}", &generate_token()[..16]);
        let expires_at = expiry_after(spec.now, spec.ttl_secs);
        let row = AccountInvitationRow {
            id,
            email: spec.email.map(str::to_string),
            instance_role: spec.instance_role,
            network_id: spec.network_id.map(str::to_string),
            network_role: spec.network_role,
            invited_by: spec.invited_by.clone(),
            created_at: spec.now.clone(),
            expires_at,
            used_at: None,
            revoked_at: None,
        };
        sqlx::query(
            "INSERT INTO account_invitations (id, token_hash, email, instance_role, network_id, network_role, invited_by, created_at, expires_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&row.id)
        .bind(token_hash(&raw))
        .bind(&row.email)
        .bind(row.instance_role.as_str())
        .bind(&row.network_id)
        .bind(row.network_role.map(NetworkRole::as_str))
        .bind(&row.invited_by.0)
        .bind(row.created_at.as_str())
        .bind(row.expires_at.as_str())
        .execute(&self.pool)
        .await?;
        Ok((raw, row))
    }

    pub async fn list_account_invitations(
        &self,
        inviter: Option<&UserId>,
    ) -> Result<Vec<AccountInvitationRow>, sqlx::Error> {
        let rows = match inviter {
            Some(uid) => {
                sqlx::query(
                    "SELECT id, email, instance_role, network_id, network_role, invited_by, created_at, expires_at, used_at, revoked_at \
                     FROM account_invitations WHERE invited_by = ? ORDER BY created_at DESC, id",
                )
                .bind(&uid.0)
                .fetch_all(&self.pool)
                .await?
            }
            None => {
                sqlx::query(
                    "SELECT id, email, instance_role, network_id, network_role, invited_by, created_at, expires_at, used_at, revoked_at \
                     FROM account_invitations ORDER BY created_at DESC, id",
                )
                .fetch_all(&self.pool)
                .await?
            }
        };
        rows.iter().map(parse_invitation).collect()
    }

    pub async fn revoke_account_invitation(
        &self,
        id: &str,
        actor: &UserId,
        is_instance_owner: bool,
        now: &Timestamp,
    ) -> Result<bool, sqlx::Error> {
        let sql = if is_instance_owner {
            "UPDATE account_invitations SET revoked_at = ? WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL"
        } else {
            "UPDATE account_invitations SET revoked_at = ? WHERE id = ? AND invited_by = ? AND used_at IS NULL AND revoked_at IS NULL"
        };
        let q = sqlx::query(sql).bind(now.as_str()).bind(id);
        let q = if is_instance_owner {
            q
        } else {
            q.bind(&actor.0)
        };
        let res = q.execute(&self.pool).await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn find_account_invitation_by_token(
        &self,
        raw_token: &str,
    ) -> Result<Option<AccountInvitationRow>, sqlx::Error> {
        let row = sqlx::query(
            "SELECT id, email, instance_role, network_id, network_role, invited_by, created_at, expires_at, used_at, revoked_at \
             FROM account_invitations WHERE token_hash = ?",
        )
        .bind(token_hash(raw_token))
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(parse_invitation).transpose()
    }

    /// Atomically redeem a one-time invitation: create the account with the
    /// invitation's (already clamped) roles and mark the invitation used.
    pub async fn redeem_account_invitation(
        &self,
        raw_token: &str,
        user: &User,
        now: &Timestamp,
    ) -> Result<AccountInvitationRow, RbacStoreError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let row = sqlx::query(
            "SELECT id, email, instance_role, network_id, network_role, invited_by, created_at, expires_at, used_at, revoked_at \
             FROM account_invitations WHERE token_hash = ?",
        )
        .bind(token_hash(raw_token))
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(RbacStoreError::InvitationInvalid)?;
        let inv = parse_invitation(&row)?;
        if !inv.is_redeemable(now) {
            return Err(RbacStoreError::InvitationInvalid);
        }
        if let Some(expected) = inv.email.as_deref() {
            if !expected.eq_ignore_ascii_case(&user.email) {
                return Err(RbacStoreError::InvitationInvalid);
            }
        }
        let used = sqlx::query(
            "UPDATE account_invitations SET used_at = ? WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL",
        )
        .bind(now.as_str())
        .bind(&inv.id)
        .execute(&mut *tx)
        .await?;
        if used.rows_affected() != 1 {
            return Err(RbacStoreError::InvitationInvalid);
        }
        sqlx::query(
            "INSERT INTO users (id, email, password_hash, created_at, instance_role, status, must_change_password) \
             VALUES (?, ?, ?, ?, ?, 'active', 0)",
        )
        .bind(&user.id.0)
        .bind(&user.email)
        .bind(&user.password_hash)
        .bind(user.created_at.as_str())
        .bind(inv.instance_role.as_str())
        .execute(&mut *tx)
        .await?;
        if let (Some(net), Some(role)) = (&inv.network_id, inv.network_role) {
            sqlx::query(
                "INSERT INTO network_members (network_id, user_id, role, granted_by, created_at) \
                 VALUES (?, ?, ?, ?, ?)",
            )
            .bind(net)
            .bind(&user.id.0)
            .bind(role.as_str())
            .bind(&inv.invited_by.0)
            .bind(now.as_str())
            .execute(&mut *tx)
            .await?;
            if role == NetworkRole::Owner {
                sqlx::query("UPDATE networks SET owner_id = ?, updated_at = ? WHERE id = ?")
                    .bind(&user.id.0)
                    .bind(now.as_str())
                    .bind(net)
                    .execute(&mut *tx)
                    .await?;
            }
        }
        tx.commit().await?;
        Ok(inv)
    }
}

async fn active_instance_role_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    user_id: &UserId,
) -> Result<InstanceRole, RbacStoreError> {
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT instance_role, status FROM users WHERE id = ?")
            .bind(&user_id.0)
            .fetch_optional(&mut **tx)
            .await?;
    match row {
        Some((role, status)) if status == AccountStatus::Active.as_str() => {
            Ok(InstanceRole::parse(&role).ok_or(RbacStoreError::AccountNotFound)?)
        }
        _ => Err(RbacStoreError::AccountNotFound),
    }
}

async fn active_or_any_account_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    user_id: &UserId,
) -> Result<(InstanceRole, AccountStatus), RbacStoreError> {
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT instance_role, status FROM users WHERE id = ?")
            .bind(&user_id.0)
            .fetch_optional(&mut **tx)
            .await?;
    let (role, status) = row.ok_or(RbacStoreError::AccountNotFound)?;
    Ok((
        InstanceRole::parse(&role).ok_or(RbacStoreError::AccountNotFound)?,
        AccountStatus::parse(&status).ok_or(RbacStoreError::AccountNotFound)?,
    ))
}

async fn solely_owned_networks_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    user_id: &UserId,
) -> Result<Vec<String>, RbacStoreError> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT m.network_id FROM network_members m \
         WHERE m.user_id = ? AND m.role = 'owner' AND ( \
             SELECT COUNT(*) FROM network_members m2 JOIN users u ON u.id = m2.user_id \
             WHERE m2.network_id = m.network_id AND m2.role = 'owner' AND u.status = 'active' \
         ) <= 1",
    )
    .bind(&user_id.0)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows.into_iter().map(|(n,)| n).collect())
}

fn expiry_after(now: &Timestamp, secs: u64) -> Timestamp {
    chrono::DateTime::parse_from_rfc3339(now.as_str())
        .ok()
        .and_then(|dt| {
            dt.checked_add_signed(chrono::Duration::seconds(secs.min(7 * 86_400) as i64))
        })
        .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_else(|| now.clone())
}
