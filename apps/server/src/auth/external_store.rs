//! ADR-017: External identity storage (SQLite, migration 023).
//!
//! - `external_identities` binds `(provider_id, external_key)` (`iss|sub` or
//!   LDAP immutable id) to an internal account — **never** matched by email;
//! - `group_role_mappings` are explicit and can never grant Instance Owner;
//! - `role_grants` records provenance (`local` vs `provider:<id>:<group>`) so
//!   a removed group mapping revokes only that provider's grant.

use meshlet_domain::auth::external::{
    resolve_group_grants, validate_ldap_transport, validate_oidc_issuer, GroupMapping,
    OnboardingPolicy, ProviderKind,
};
use meshlet_domain::auth::rbac::{AccountStatus, InstanceRole, NetworkRole};
use meshlet_domain::{generate_token, Timestamp, UserId};
use sqlx::Row;

use super::store::AuthStore;

#[derive(Debug, thiserror::Error)]
pub enum ExternalStoreError {
    #[error("invalid provider configuration: {0}")]
    InvalidConfig(String),
    #[error("provider not found")]
    ProviderNotFound,
    #[error("provider name already exists")]
    DuplicateName,
    #[error("external identity is already linked to another account")]
    AlreadyLinked,
    #[error("account not found or deactivated")]
    AccountUnavailable,
    #[error("cannot unlink the account's only remaining login method")]
    LastLoginMethod,
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
}

#[derive(Debug, Clone)]
pub struct ProviderRow {
    pub id: String,
    pub name: String,
    pub kind: ProviderKind,
    pub enabled: bool,
    pub onboarding: OnboardingPolicy,
    pub issuer: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub ldap_url: Option<String>,
    pub ldap_starttls: bool,
    pub ldap_bind_dn: Option<String>,
    pub ldap_bind_password: Option<String>,
    pub ldap_user_base: Option<String>,
    pub ldap_user_filter: Option<String>,
    pub ldap_group_attr: String,
    pub ldap_id_attr: Option<String>,
    pub groups_claim: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone)]
pub struct NewProvider {
    pub name: String,
    pub kind: ProviderKind,
    pub enabled: bool,
    pub onboarding: OnboardingPolicy,
    pub issuer: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub ldap_url: Option<String>,
    pub ldap_starttls: bool,
    pub ldap_bind_dn: Option<String>,
    pub ldap_bind_password: Option<String>,
    pub ldap_user_base: Option<String>,
    pub ldap_user_filter: Option<String>,
    pub ldap_group_attr: Option<String>,
    pub ldap_id_attr: Option<String>,
    pub groups_claim: Option<String>,
}

impl NewProvider {
    pub fn validate(&self) -> Result<(), ExternalStoreError> {
        if self.name.trim().is_empty() {
            return Err(ExternalStoreError::InvalidConfig(
                "provider name is required".into(),
            ));
        }
        match self.kind {
            ProviderKind::Oidc => {
                let issuer = self.issuer.as_deref().unwrap_or_default();
                validate_oidc_issuer(issuer).map_err(ExternalStoreError::InvalidConfig)?;
                if self
                    .client_id
                    .as_deref()
                    .unwrap_or_default()
                    .trim()
                    .is_empty()
                {
                    return Err(ExternalStoreError::InvalidConfig(
                        "oidc client_id is required".into(),
                    ));
                }
            }
            ProviderKind::Ldap => {
                let url = self.ldap_url.as_deref().unwrap_or_default();
                validate_ldap_transport(url, self.ldap_starttls)
                    .map_err(ExternalStoreError::InvalidConfig)?;
                if self
                    .ldap_user_base
                    .as_deref()
                    .unwrap_or_default()
                    .trim()
                    .is_empty()
                {
                    return Err(ExternalStoreError::InvalidConfig(
                        "ldap_user_base is required".into(),
                    ));
                }
                let filter = self.ldap_user_filter.as_deref().unwrap_or_default();
                if !filter.contains("{username}") && !filter.contains("{email}") {
                    return Err(ExternalStoreError::InvalidConfig(
                        "ldap_user_filter must contain {username} or {email}".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn ldap_settings(&self) -> super::ldap::LdapSettings {
        super::ldap::LdapSettings {
            url: self.ldap_url.clone().unwrap_or_default(),
            starttls: self.ldap_starttls,
            bind_dn: self.ldap_bind_dn.clone().unwrap_or_default(),
            bind_password: self.ldap_bind_password.clone().unwrap_or_default(),
            user_base: self.ldap_user_base.clone().unwrap_or_default(),
            user_filter: self.ldap_user_filter.clone().unwrap_or_default(),
            group_attr: self
                .ldap_group_attr
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "memberOf".into()),
            id_attr: self.ldap_id_attr.clone().unwrap_or_default(),
        }
    }
}

impl ProviderRow {
    pub fn ldap_settings(&self) -> super::ldap::LdapSettings {
        super::ldap::LdapSettings {
            url: self.ldap_url.clone().unwrap_or_default(),
            starttls: self.ldap_starttls,
            bind_dn: self.ldap_bind_dn.clone().unwrap_or_default(),
            bind_password: self.ldap_bind_password.clone().unwrap_or_default(),
            user_base: self.ldap_user_base.clone().unwrap_or_default(),
            user_filter: self.ldap_user_filter.clone().unwrap_or_default(),
            group_attr: self.ldap_group_attr.clone(),
            id_attr: self.ldap_id_attr.clone().unwrap_or_default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExternalIdentityRow {
    pub provider_id: String,
    pub external_key: String,
    pub user_id: UserId,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub created_at: Timestamp,
}

/// Parameters for creating an explicit group→role mapping.
#[derive(Debug, Clone, Copy)]
pub struct NewGroupMapping<'a> {
    pub provider_id: &'a str,
    pub group_name: &'a str,
    pub instance_role: Option<InstanceRole>,
    pub network_id: Option<&'a str>,
    pub network_role: Option<NetworkRole>,
    pub created_by: &'a UserId,
    pub now: &'a Timestamp,
}

#[derive(Debug, Clone)]
pub struct GroupMappingRow {
    pub id: String,
    pub provider_id: String,
    pub group_name: String,
    pub instance_role: Option<InstanceRole>,
    pub network_id: Option<String>,
    pub network_role: Option<NetworkRole>,
    pub created_by: UserId,
    pub created_by_role: InstanceRole,
    pub created_at: Timestamp,
}

#[derive(Debug, Clone)]
pub struct PendingExternalRow {
    pub provider_id: String,
    pub provider_name: String,
    pub external_key: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub groups: Vec<String>,
    pub first_seen_at: Timestamp,
    pub last_seen_at: Timestamp,
}

#[derive(Debug, Clone)]
pub struct RoleGrantRow {
    pub user_id: UserId,
    pub scope: String,
    pub role: String,
    pub source: String,
    pub granted_at: Timestamp,
}

fn parse_provider(row: &sqlx::sqlite::SqliteRow) -> Result<ProviderRow, sqlx::Error> {
    let kind: String = row.get("kind");
    let onboarding: String = row.get("onboarding");
    Ok(ProviderRow {
        id: row.get("id"),
        name: row.get("name"),
        kind: ProviderKind::parse(&kind).unwrap_or(ProviderKind::Oidc),
        enabled: row.get::<i64, _>("enabled") != 0,
        onboarding: OnboardingPolicy::parse(&onboarding).unwrap_or(OnboardingPolicy::Disabled),
        issuer: row.get("issuer"),
        client_id: row.get("client_id"),
        client_secret: row.get("client_secret"),
        ldap_url: row.get("ldap_url"),
        ldap_starttls: row.get::<i64, _>("ldap_starttls") != 0,
        ldap_bind_dn: row.get("ldap_bind_dn"),
        ldap_bind_password: row.get("ldap_bind_password"),
        ldap_user_base: row.get("ldap_user_base"),
        ldap_user_filter: row.get("ldap_user_filter"),
        ldap_group_attr: row.get("ldap_group_attr"),
        ldap_id_attr: row.get("ldap_id_attr"),
        groups_claim: row.get("groups_claim"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    })
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    err.to_string().contains("UNIQUE constraint failed")
}

impl AuthStore {
    pub async fn insert_provider(
        &self,
        spec: &NewProvider,
        now: &Timestamp,
    ) -> Result<ProviderRow, ExternalStoreError> {
        spec.validate()?;
        let id = format!("idp-{}", &generate_token()[..16]);
        let group_attr = spec
            .ldap_group_attr
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("memberOf");
        let groups_claim = spec
            .groups_claim
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("groups");
        let res = sqlx::query(
            "INSERT INTO identity_providers (id, name, kind, enabled, onboarding, issuer, client_id, client_secret, \
             ldap_url, ldap_starttls, ldap_bind_dn, ldap_bind_password, ldap_user_base, ldap_user_filter, \
             ldap_group_attr, ldap_id_attr, groups_claim, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(spec.name.trim())
        .bind(spec.kind.as_str())
        .bind(if spec.enabled { 1i64 } else { 0i64 })
        .bind(spec.onboarding.as_str())
        .bind(spec.issuer.as_deref().map(|s| s.trim().trim_end_matches('/')))
        .bind(&spec.client_id)
        .bind(&spec.client_secret)
        .bind(&spec.ldap_url)
        .bind(if spec.ldap_starttls { 1i64 } else { 0i64 })
        .bind(&spec.ldap_bind_dn)
        .bind(&spec.ldap_bind_password)
        .bind(&spec.ldap_user_base)
        .bind(&spec.ldap_user_filter)
        .bind(group_attr)
        .bind(&spec.ldap_id_attr)
        .bind(groups_claim)
        .bind(now.as_str())
        .bind(now.as_str())
        .execute(&self.pool)
        .await
        .map_err(|e| {
            if is_unique_violation(&e) {
                ExternalStoreError::DuplicateName
            } else {
                ExternalStoreError::Db(e)
            }
        })?;
        let _ = res;
        self.get_provider(&id)
            .await?
            .ok_or(ExternalStoreError::ProviderNotFound)
    }

    pub async fn list_providers(&self) -> Result<Vec<ProviderRow>, sqlx::Error> {
        let rows = sqlx::query("SELECT id, name, kind, enabled, onboarding, issuer, client_id, client_secret, ldap_url, ldap_starttls, ldap_bind_dn, ldap_bind_password, ldap_user_base, ldap_user_filter, ldap_group_attr, ldap_id_attr, groups_claim, created_at, updated_at FROM identity_providers ORDER BY created_at, id")
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(parse_provider).collect()
    }

    pub async fn get_provider(&self, id: &str) -> Result<Option<ProviderRow>, sqlx::Error> {
        let row = sqlx::query("SELECT id, name, kind, enabled, onboarding, issuer, client_id, client_secret, ldap_url, ldap_starttls, ldap_bind_dn, ldap_bind_password, ldap_user_base, ldap_user_filter, ldap_group_attr, ldap_id_attr, groups_claim, created_at, updated_at FROM identity_providers WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(parse_provider).transpose()
    }

    pub async fn update_provider(
        &self,
        id: &str,
        spec: &NewProvider,
        now: &Timestamp,
    ) -> Result<ProviderRow, ExternalStoreError> {
        spec.validate()?;
        let existing = self
            .get_provider(id)
            .await?
            .ok_or(ExternalStoreError::ProviderNotFound)?;
        // Secrets left blank on update keep the stored secret.
        let client_secret = spec.client_secret.clone().or(existing.client_secret);
        let ldap_bind_password = spec
            .ldap_bind_password
            .clone()
            .or(existing.ldap_bind_password);
        let res = sqlx::query(
            "UPDATE identity_providers SET name = ?, kind = ?, enabled = ?, onboarding = ?, issuer = ?, \
             client_id = ?, client_secret = ?, ldap_url = ?, ldap_starttls = ?, ldap_bind_dn = ?, \
             ldap_bind_password = ?, ldap_user_base = ?, ldap_user_filter = ?, ldap_group_attr = ?, \
             ldap_id_attr = ?, groups_claim = ?, updated_at = ? WHERE id = ?",
        )
        .bind(spec.name.trim())
        .bind(spec.kind.as_str())
        .bind(if spec.enabled { 1i64 } else { 0i64 })
        .bind(spec.onboarding.as_str())
        .bind(spec.issuer.as_deref().map(|s| s.trim().trim_end_matches('/')))
        .bind(&spec.client_id)
        .bind(&client_secret)
        .bind(&spec.ldap_url)
        .bind(if spec.ldap_starttls { 1i64 } else { 0i64 })
        .bind(&spec.ldap_bind_dn)
        .bind(&ldap_bind_password)
        .bind(&spec.ldap_user_base)
        .bind(&spec.ldap_user_filter)
        .bind(spec.ldap_group_attr.as_deref().unwrap_or(&existing.ldap_group_attr))
        .bind(&spec.ldap_id_attr)
        .bind(spec.groups_claim.as_deref().unwrap_or(&existing.groups_claim))
        .bind(now.as_str())
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(|e| {
            if is_unique_violation(&e) {
                ExternalStoreError::DuplicateName
            } else {
                ExternalStoreError::Db(e)
            }
        })?;
        let _ = res;
        self.get_provider(id)
            .await?
            .ok_or(ExternalStoreError::ProviderNotFound)
    }

    pub async fn delete_provider(&self, id: &str) -> Result<bool, sqlx::Error> {
        let res = sqlx::query("DELETE FROM identity_providers WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    // -------------------------------------------- external identities ----

    pub async fn find_external_identity(
        &self,
        provider_id: &str,
        external_key: &str,
    ) -> Result<Option<ExternalIdentityRow>, sqlx::Error> {
        let row = sqlx::query(
            "SELECT provider_id, external_key, user_id, display_name, email, created_at \
             FROM external_identities WHERE provider_id = ? AND external_key = ?",
        )
        .bind(provider_id)
        .bind(external_key)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| ExternalIdentityRow {
            provider_id: r.get("provider_id"),
            external_key: r.get("external_key"),
            user_id: UserId(r.get("user_id")),
            display_name: r.get("display_name"),
            email: r.get("email"),
            created_at: r.get("created_at"),
        }))
    }

    pub async fn list_external_identities(
        &self,
        provider_id: Option<&str>,
    ) -> Result<Vec<ExternalIdentityRow>, sqlx::Error> {
        let rows = match provider_id {
            Some(pid) => {
                sqlx::query("SELECT provider_id, external_key, user_id, display_name, email, created_at FROM external_identities WHERE provider_id = ? ORDER BY created_at, user_id")
                    .bind(pid)
                    .fetch_all(&self.pool)
                    .await?
            }
            None => {
                sqlx::query("SELECT provider_id, external_key, user_id, display_name, email, created_at FROM external_identities ORDER BY created_at, user_id")
                    .fetch_all(&self.pool)
                    .await?
            }
        };
        Ok(rows
            .into_iter()
            .map(|r| ExternalIdentityRow {
                provider_id: r.get("provider_id"),
                external_key: r.get("external_key"),
                user_id: UserId(r.get("user_id")),
                display_name: r.get("display_name"),
                email: r.get("email"),
                created_at: r.get("created_at"),
            })
            .collect())
    }

    pub async fn link_external_identity(
        &self,
        provider_id: &str,
        external_key: &str,
        user_id: &UserId,
        display_name: Option<&str>,
        email: Option<&str>,
        now: &Timestamp,
    ) -> Result<(), ExternalStoreError> {
        let res = sqlx::query(
            "INSERT INTO external_identities (provider_id, external_key, user_id, display_name, email, created_at) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(provider_id)
        .bind(external_key)
        .bind(&user_id.0)
        .bind(display_name)
        .bind(email)
        .bind(now.as_str())
        .execute(&self.pool)
        .await
        .map_err(|e| {
            if is_unique_violation(&e) {
                ExternalStoreError::AlreadyLinked
            } else {
                ExternalStoreError::Db(e)
            }
        })?;
        let _ = res;
        Ok(())
    }

    /// Unlink an external identity (admin action after a directory rebuild).
    /// Refuses to strand an account with no other external identity.
    pub async fn unlink_external_identity(
        &self,
        provider_id: &str,
        user_id: &UserId,
    ) -> Result<(), ExternalStoreError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM external_identities WHERE user_id = ?")
                .bind(&user_id.0)
                .fetch_one(&mut *tx)
                .await?;
        if count <= 1 {
            return Err(ExternalStoreError::LastLoginMethod);
        }
        let res =
            sqlx::query("DELETE FROM external_identities WHERE provider_id = ? AND user_id = ?")
                .bind(provider_id)
                .bind(&user_id.0)
                .execute(&mut *tx)
                .await?;
        if res.rows_affected() == 0 {
            return Err(ExternalStoreError::AccountUnavailable);
        }
        tx.commit().await?;
        Ok(())
    }

    // -------------------------------------------- group mappings ----

    pub async fn insert_group_mapping(
        &self,
        spec: NewGroupMapping<'_>,
    ) -> Result<GroupMappingRow, ExternalStoreError> {
        if spec.group_name.trim().is_empty() {
            return Err(ExternalStoreError::InvalidConfig(
                "group_name is required".into(),
            ));
        }
        if spec.instance_role == Some(InstanceRole::Owner) {
            return Err(ExternalStoreError::InvalidConfig(
                "group mappings can never grant instance owner".into(),
            ));
        }
        if spec.instance_role.is_none() && spec.network_role.is_none() {
            return Err(ExternalStoreError::InvalidConfig(
                "a mapping must grant an instance_role or a network_role".into(),
            ));
        }
        let id = format!("grm-{}", &generate_token()[..16]);
        let res = sqlx::query(
            "INSERT INTO group_role_mappings (id, provider_id, group_name, instance_role, network_id, network_role, created_by, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(spec.provider_id)
        .bind(spec.group_name.trim())
        .bind(spec.instance_role.map(InstanceRole::as_str))
        .bind(spec.network_id)
        .bind(spec.network_role.map(NetworkRole::as_str))
        .bind(&spec.created_by.0)
        .bind(spec.now.as_str())
        .execute(&self.pool)
        .await?;
        let _ = res;
        self.list_group_mappings(Some(spec.provider_id))
            .await?
            .into_iter()
            .find(|m| m.id == id)
            .ok_or(ExternalStoreError::ProviderNotFound)
    }

    pub async fn list_group_mappings(
        &self,
        provider_id: Option<&str>,
    ) -> Result<Vec<GroupMappingRow>, sqlx::Error> {
        let rows = match provider_id {
            Some(pid) => {
                sqlx::query("SELECT m.id, m.provider_id, m.group_name, m.instance_role, m.network_id, m.network_role, m.created_by, u.instance_role AS creator_role, m.created_at FROM group_role_mappings m JOIN users u ON u.id = m.created_by WHERE m.provider_id = ? ORDER BY m.created_at, m.id")
                    .bind(pid)
                    .fetch_all(&self.pool)
                    .await?
            }
            None => {
                sqlx::query("SELECT m.id, m.provider_id, m.group_name, m.instance_role, m.network_id, m.network_role, m.created_by, u.instance_role AS creator_role, m.created_at FROM group_role_mappings m JOIN users u ON u.id = m.created_by ORDER BY m.created_at, m.id")
                    .fetch_all(&self.pool)
                    .await?
            }
        };
        Ok(rows
            .into_iter()
            .map(|r| {
                let ir: Option<String> = r.get("instance_role");
                let nr: Option<String> = r.get("network_role");
                let cr: String = r.get("creator_role");
                GroupMappingRow {
                    id: r.get("id"),
                    provider_id: r.get("provider_id"),
                    group_name: r.get("group_name"),
                    instance_role: ir.and_then(|s| InstanceRole::parse(&s)),
                    network_id: r.get("network_id"),
                    network_role: nr.and_then(|s| NetworkRole::parse(&s)),
                    created_by: UserId(r.get("created_by")),
                    created_by_role: InstanceRole::parse(&cr).unwrap_or(InstanceRole::Member),
                    created_at: r.get("created_at"),
                }
            })
            .collect())
    }

    pub async fn delete_group_mapping(&self, id: &str) -> Result<bool, sqlx::Error> {
        let res = sqlx::query("DELETE FROM group_role_mappings WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    // -------------------------------------------- pending queue ----

    pub async fn upsert_pending_external(
        &self,
        provider_id: &str,
        external_key: &str,
        email: Option<&str>,
        display_name: Option<&str>,
        groups: &[String],
        now: &Timestamp,
    ) -> Result<(), sqlx::Error> {
        let groups_json = serde_json::to_string(groups).unwrap_or_else(|_| "[]".into());
        sqlx::query(
            "INSERT INTO pending_external_logins (provider_id, external_key, email, display_name, groups_json, first_seen_at, last_seen_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (provider_id, external_key) DO UPDATE SET email = excluded.email, \
             display_name = excluded.display_name, groups_json = excluded.groups_json, last_seen_at = excluded.last_seen_at",
        )
        .bind(provider_id)
        .bind(external_key)
        .bind(email)
        .bind(display_name)
        .bind(groups_json)
        .bind(now.as_str())
        .bind(now.as_str())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_pending_externals(&self) -> Result<Vec<PendingExternalRow>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT p.provider_id, pr.name AS provider_name, p.external_key, p.email, p.display_name, \
             p.groups_json, p.first_seen_at, p.last_seen_at \
             FROM pending_external_logins p JOIN identity_providers pr ON pr.id = p.provider_id \
             ORDER BY p.first_seen_at, p.provider_id",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| {
                let gj: String = r.get("groups_json");
                PendingExternalRow {
                    provider_id: r.get("provider_id"),
                    provider_name: r.get("provider_name"),
                    external_key: r.get("external_key"),
                    email: r.get("email"),
                    display_name: r.get("display_name"),
                    groups: serde_json::from_str(&gj).unwrap_or_default(),
                    first_seen_at: r.get("first_seen_at"),
                    last_seen_at: r.get("last_seen_at"),
                }
            })
            .collect())
    }

    pub async fn delete_pending_external(
        &self,
        provider_id: &str,
        external_key: &str,
    ) -> Result<Option<PendingExternalRow>, sqlx::Error> {
        let found = self
            .list_pending_externals()
            .await?
            .into_iter()
            .find(|p| p.provider_id == provider_id && p.external_key == external_key);
        if found.is_some() {
            sqlx::query(
                "DELETE FROM pending_external_logins WHERE provider_id = ? AND external_key = ?",
            )
            .bind(provider_id)
            .bind(external_key)
            .execute(&self.pool)
            .await?;
        }
        Ok(found)
    }

    // -------------------------------------------- role grants ----

    pub async fn list_role_grants(
        &self,
        user_id: &UserId,
    ) -> Result<Vec<RoleGrantRow>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT user_id, scope, role, source, granted_at FROM role_grants WHERE user_id = ? ORDER BY scope, source",
        )
        .bind(&user_id.0)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| RoleGrantRow {
                user_id: UserId(r.get("user_id")),
                scope: r.get("scope"),
                role: r.get("role"),
                source: r.get("source"),
                granted_at: r.get("granted_at"),
            })
            .collect())
    }

    pub async fn record_role_grant(
        &self,
        user_id: &UserId,
        scope: &str,
        role: &str,
        source: &str,
        now: &Timestamp,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO role_grants (user_id, scope, role, source, granted_at) VALUES (?, ?, ?, ?, ?) \
             ON CONFLICT (user_id, scope, source) DO UPDATE SET role = excluded.role, granted_at = excluded.granted_at",
        )
        .bind(&user_id.0)
        .bind(scope)
        .bind(role)
        .bind(source)
        .bind(now.as_str())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Apply explicit group mappings at login time: grant matched roles with
    /// `provider:<pid>:<group>` provenance and revoke stale grants from this
    /// provider that are no longer matched. Never touches `local` grants or
    /// Owner status.
    pub async fn apply_provider_group_grants(
        &self,
        provider_id: &str,
        user_id: &UserId,
        groups: &[String],
        now: &Timestamp,
    ) -> Result<(), sqlx::Error> {
        let rows = self.list_group_mappings(Some(provider_id)).await?;
        let mappings: Vec<GroupMapping> = rows
            .iter()
            .map(|m| GroupMapping {
                group_name: m.group_name.clone(),
                instance_role: m.instance_role,
                network_id: m.network_id.clone(),
                network_role: m.network_role,
                created_by: m.created_by_role,
            })
            .collect();
        let resolved = resolve_group_grants(groups, &mappings);
        let mut keep_sources = std::collections::BTreeSet::new();
        for grant in &resolved {
            let source = format!("provider:{provider_id}:{}", grant.source_group);
            keep_sources.insert(source.clone());
            if let Some(role) = grant.instance_role {
                let current = self.find_user_by_id(user_id).await?;
                if let Some(rec) = current {
                    if rec.status == AccountStatus::Active
                        && rec.instance_role != InstanceRole::Owner
                    {
                        sqlx::query("UPDATE users SET instance_role = ? WHERE id = ? AND instance_role != 'owner'")
                            .bind(role.as_str())
                            .bind(&user_id.0)
                            .execute(&self.pool)
                            .await?;
                        self.record_role_grant(user_id, "instance", role.as_str(), &source, now)
                            .await?;
                    }
                }
            }
            if let (Some(net), Some(role)) = (&grant.network_id, grant.network_role) {
                sqlx::query(
                    "INSERT INTO network_members (network_id, user_id, role, granted_by, created_at) \
                     VALUES (?, ?, ?, NULL, ?) \
                     ON CONFLICT (network_id, user_id) DO UPDATE SET role = excluded.role",
                )
                .bind(net)
                .bind(&user_id.0)
                .bind(role.as_str())
                .bind(now.as_str())
                .execute(&self.pool)
                .await?;
                self.record_role_grant(
                    user_id,
                    &format!("network:{net}"),
                    role.as_str(),
                    &source,
                    now,
                )
                .await?;
            }
        }
        // Revoke stale provider-sourced grants that no longer match.
        let prefix = format!("provider:{provider_id}:%");
        let stale: Vec<(String, String)> = sqlx::query_as(
            "SELECT scope, source FROM role_grants WHERE user_id = ? AND source LIKE ?",
        )
        .bind(&user_id.0)
        .bind(&prefix)
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .filter(|(_, src)| !keep_sources.contains(src))
        .collect();
        for (scope, source) in stale {
            sqlx::query("DELETE FROM role_grants WHERE user_id = ? AND scope = ? AND source = ?")
                .bind(&user_id.0)
                .bind(&scope)
                .bind(&source)
                .execute(&self.pool)
                .await?;
            if let Some(net) = scope.strip_prefix("network:") {
                // Remove the membership only if no other grant still covers it.
                let remaining: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM role_grants WHERE user_id = ? AND scope = ?",
                )
                .bind(&user_id.0)
                .bind(&scope)
                .fetch_one(&self.pool)
                .await?;
                if remaining == 0 {
                    let is_local: i64 = sqlx::query_scalar(
                        "SELECT COUNT(*) FROM network_members WHERE network_id = ? AND user_id = ? AND granted_by IS NOT NULL",
                    )
                    .bind(net)
                    .bind(&user_id.0)
                    .fetch_one(&self.pool)
                    .await?;
                    if is_local == 0 {
                        sqlx::query("DELETE FROM network_members WHERE network_id = ? AND user_id = ? AND role != 'owner'")
                            .bind(net)
                            .bind(&user_id.0)
                            .execute(&self.pool)
                            .await?;
                    }
                }
            }
        }
        Ok(())
    }
}
