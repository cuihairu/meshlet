use meshlet_domain::auth::rbac::{AccountStatus, InstanceRole};
use meshlet_domain::auth::{Session, User};
use meshlet_domain::{token_hash, Timestamp, UserId};
use sqlx::SqlitePool;

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------

/// User/session storage (SQLite, migrations 001/002/014/022).
#[derive(Clone)]
pub struct AuthStore {
    pub(crate) pool: SqlitePool,
}

/// A user row as fetched (carries the hash; used only inside the login path and
/// never serialized out to the client).
#[derive(Debug, Clone)]
pub struct UserRecord {
    pub id: UserId,
    pub email: String,
    pub password_hash: String,
    /// TOTP base32 secret; `None` = enrollment never started.
    pub totp_secret: Option<String>,
    /// TOTP is active (login requires second-step verification).
    pub totp_enabled: bool,
    /// ADR-016: instance-wide role.
    pub instance_role: InstanceRole,
    /// ADR-016: deactivated accounts cannot authenticate (sessions/tokens rejected).
    pub status: AccountStatus,
    /// ADR-016: admin-issued temporary password must be changed at first login.
    pub must_change_password: bool,
}

impl AuthStore {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    /// Pool handle (clone it so the audit store and other stores share the same database).
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    pub async fn user_count(&self) -> Result<i64, sqlx::Error> {
        sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&self.pool)
            .await
    }

    /// ADR-016: the first (bootstrap) account is always seeded as Instance Owner.
    pub async fn insert_first_user(&self, user: &User) -> Result<bool, sqlx::Error> {
        let result = sqlx::query("INSERT INTO users(id,email,password_hash,created_at,instance_role) SELECT ?,?,?,?,'owner' WHERE NOT EXISTS(SELECT 1 FROM users)")
            .bind(&user.id.0).bind(&user.email).bind(&user.password_hash).bind(&user.created_at).execute(&self.pool).await?;
        Ok(result.rows_affected() == 1)
    }

    pub async fn insert_user(&self, user: &User) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO users (id, email, password_hash, created_at)
             VALUES (?, ?, ?, ?)",
        )
        .bind(&user.id.0)
        .bind(&user.email)
        .bind(&user.password_hash)
        .bind(user.created_at.as_str())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn find_user_by_email(&self, email: &str) -> Result<Option<UserRecord>, sqlx::Error> {
        Self::find_user_by(
            &self.pool,
            "SELECT id, email, password_hash, totp_secret, totp_enabled, instance_role, status, must_change_password FROM users WHERE email = ?",
            email,
        )
        .await
    }

    pub async fn find_user_by_id(&self, id: &UserId) -> Result<Option<UserRecord>, sqlx::Error> {
        Self::find_user_by(
            &self.pool,
            "SELECT id, email, password_hash, totp_secret, totp_enabled, instance_role, status, must_change_password FROM users WHERE id = ?",
            &id.0,
        )
        .await
    }

    async fn find_user_by(
        pool: &SqlitePool,
        sql: &'static str,
        key: &str,
    ) -> Result<Option<UserRecord>, sqlx::Error> {
        let row = sqlx::query_as::<
            _,
            (
                String,
                String,
                String,
                Option<String>,
                i64,
                String,
                String,
                i64,
            ),
        >(sql)
        .bind(key)
        .fetch_optional(pool)
        .await?;
        Ok(row.map(
            |(
                id,
                email,
                password_hash,
                totp_secret,
                totp_enabled,
                instance_role,
                status,
                must_change_password,
            )| UserRecord {
                id: UserId(id),
                email,
                password_hash,
                totp_secret,
                totp_enabled: totp_enabled != 0,
                instance_role: InstanceRole::parse(&instance_role).unwrap_or(InstanceRole::Member),
                status: AccountStatus::parse(&status).unwrap_or(AccountStatus::Deactivated),
                must_change_password: must_change_password != 0,
            },
        ))
    }

    /// Write/clear the TOTP secret (`None` = clear it and turn the feature off).
    pub async fn set_totp_secret(
        &self,
        id: &UserId,
        secret: Option<&str>,
    ) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE users SET totp_secret = ? WHERE id = ?")
            .bind(secret)
            .bind(&id.0)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Enable/disable the TOTP second login step.
    pub async fn set_totp_enabled(&self, id: &UserId, enabled: bool) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE users SET totp_enabled = ? WHERE id = ?")
            .bind(if enabled { 1i64 } else { 0i64 })
            .bind(&id.0)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn insert_session(&self, session: &Session) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO sessions (token_hash, user_id, created_at, expires_at)
             VALUES (?, ?, ?, ?)",
        )
        .bind(&session.token_hash)
        .bind(&session.user_id.0)
        .bind(session.created_at.as_str())
        .bind(session.expires_at.as_str())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Validate a session: present, not revoked, not expired → user ID.
    pub async fn validate_session(
        &self,
        raw_token: &str,
        now: &Timestamp,
    ) -> Result<Option<UserId>, sqlx::Error> {
        // ADR-016: join `users` so a deactivated account's sessions stop
        // authenticating immediately even if a revocation write was interrupted.
        let row = sqlx::query_as::<_, (String, String, Option<String>, String)>(
            "SELECT s.user_id, s.expires_at, s.revoked_at, u.status \
             FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
        )
        .bind(token_hash(raw_token))
        .fetch_optional(&self.pool)
        .await?;
        match row {
            Some((user_id, expires_at, revoked_at, status)) => {
                if revoked_at.is_none()
                    && expires_at.as_str() > now.as_str()
                    && status == AccountStatus::Active.as_str()
                {
                    Ok(Some(UserId(user_id)))
                } else {
                    Ok(None)
                }
            }
            None => Ok(None),
        }
    }

    pub async fn revoke_session(&self, raw_token: &str, at: &Timestamp) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE sessions SET revoked_at = ? WHERE token_hash = ?")
            .bind(at.as_str())
            .bind(token_hash(raw_token))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// ADR-016: revoke every session of a user (on deactivation, or all except
    /// `keep_token_hash` after a password change).
    pub async fn revoke_sessions_for_user(
        &self,
        user_id: &UserId,
        keep_token_hash: Option<&str>,
        at: &Timestamp,
    ) -> Result<u64, sqlx::Error> {
        let result = match keep_token_hash {
            Some(keep) => {
                sqlx::query(
                    "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND token_hash != ? AND revoked_at IS NULL",
                )
                .bind(at.as_str())
                .bind(&user_id.0)
                .bind(keep)
                .execute(&self.pool)
                .await?
            }
            None => {
                sqlx::query(
                    "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                )
                .bind(at.as_str())
                .bind(&user_id.0)
                .execute(&self.pool)
                .await?
            }
        };
        Ok(result.rows_affected())
    }
}
