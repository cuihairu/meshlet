//! Audit storage (archival, §16.5, ADR-010) — moved here from the server's
//! audit module in module-split step ①: persistence restore paths in this crate
//! write audit events, so the store lives with the persistence layer. The HTTP
//! list/count routes stay in the server crate and re-export these types.

use serde::Serialize;
use sqlx::SqlitePool;

/// Audit storage: the same database as credentials (the `audit_events` table, migration 001).
#[derive(Clone)]
pub struct AuditStore {
    pool: SqlitePool,
}

/// Audit event view (a list-response entry; no raw credential material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AuditEvent {
    pub id: i64,
    pub created_at: String,
    pub actor_id: Option<String>,
    pub action: String,
    pub target_type: String,
    pub target_id: Option<String>,
    pub detail: Option<String>,
}

impl AuditStore {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    /// Record one audit event. `detail` accepts only controlled structured values (JSON stored in a TEXT column).
    pub async fn record(
        &self,
        actor: Option<&str>,
        action: &str,
        target_type: &str,
        target_id: Option<&str>,
        detail: Option<serde_json::Value>,
    ) -> Result<(), sqlx::Error> {
        let detail = detail.map(|v| v.to_string());
        sqlx::query(
            "INSERT INTO audit_events \
             (actor_id, action, target_type, target_id, detail, created_at) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(actor)
        .bind(action)
        .bind(target_type)
        .bind(target_id)
        .bind(detail)
        .bind(crate::now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Newest first (id descending).
    pub async fn list(&self, limit: u32, offset: u64) -> Result<Vec<AuditEvent>, sqlx::Error> {
        Ok(sqlx::query_as::<
            _,
            (
                i64,
                String,
                Option<String>,
                String,
                String,
                Option<String>,
                Option<String>,
            ),
        >(
            "SELECT id, created_at, actor_id, action, target_type, target_id, detail \
             FROM audit_events ORDER BY id DESC LIMIT ? OFFSET ?",
        )
        .bind(limit as i64)
        .bind(offset as i64)
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(
            |(id, created_at, actor_id, action, target_type, target_id, detail)| AuditEvent {
                id,
                created_at,
                actor_id,
                action,
                target_type,
                target_id,
                detail,
            },
        )
        .collect())
    }

    pub async fn count(&self) -> Result<i64, sqlx::Error> {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM audit_events")
            .fetch_one(&self.pool)
            .await
    }
}
