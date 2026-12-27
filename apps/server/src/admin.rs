//! Offline admin subcommands (`meshlet-server admin ...`): rescue operations
//! executed against the live database with the same trust boundary as
//! `restore` — whoever can run the binary as root on the server host.
//!
//! Unlike `restore`, these commands run **while the service is up**: they only
//! touch the `users` / `sessions` / `api_tokens` tables, which the running
//! server re-reads from SQLite on every request (sessions and API tokens are
//! validated per request, not cached), so a direct write takes effect on the
//! next request without a restart. WAL + `busy_timeout` serializes the write
//! against the live process.
//!
//! Commands:
//! - `admin reset-password --email <email> [--password <pw>] [--config <path>]`
//!   — set a new password (a random temporary one when `--password` is
//!   omitted, printed exactly once), force `must_change_password`, revoke all
//!   sessions.
//! - `admin issue-api-token --email <email> [--name <name>] [--scope read|write] [--config <path>]`
//!   — mint an `mlt_` API token for automation (AI agents, scripts); the raw
//!   token is printed exactly once.
//! - `admin list-accounts [--config <path>]` — show accounts (helps when the
//!   operator also forgot which email they registered with).

use crate::api_token::TokenScope;
use meshlet_config::ServerConfig;
use meshlet_domain::{generate_token, UserId};
use sqlx::SqlitePool;

/// `--flag value` pairs in encounter order.
type Flags = Vec<(String, String)>;

/// Parse `admin <subcommand> [flags]`. `args` excludes the leading `admin`.
/// Returns `(subcommand, flags, config_path)`.
fn parse_admin_args(args: &[String]) -> Result<(String, Flags, Option<String>), String> {
    let Some(sub) = args.first() else {
        return Err(usage());
    };
    match sub.as_str() {
        "reset-password" | "issue-api-token" | "list-accounts" => {}
        other => return Err(format!("unknown admin subcommand {other:?}\n\n{}", usage())),
    }
    let mut flags = Vec::new();
    let mut config = None;
    let mut index = 1;
    while index < args.len() {
        let Some(flag) = args[index].strip_prefix("--") else {
            return Err(format!(
                "unexpected positional {:?}\n\n{}",
                args[index],
                usage()
            ));
        };
        let Some(value) = args.get(index + 1) else {
            return Err(format!("--{flag} needs a value\n\n{}", usage()));
        };
        if value.starts_with("--") {
            return Err(format!("--{flag} needs a value\n\n{}", usage()));
        }
        if flag == "config" {
            config = Some(value.clone());
        } else {
            flags.push((flag.to_string(), value.clone()));
        }
        index += 2;
    }
    Ok((sub.clone(), flags, config))
}

fn usage() -> String {
    "usage:\n  meshlet-server admin reset-password --email <email> [--password <pw>] [--config <path>]\n  meshlet-server admin issue-api-token --email <email> [--name <name>] [--scope read|write] [--config <path>]\n  meshlet-server admin list-accounts [--config <path>]"
        .into()
}

fn flag<'a>(flags: &'a [(String, String)], name: &str) -> Option<&'a str> {
    flags
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

/// Entry point for `meshlet-server admin ...`; prints the result and exits.
pub async fn run(args: &[String]) -> ! {
    match run_inner(args).await {
        Ok(output) => {
            println!("{output}");
            std::process::exit(0);
        }
        Err(error) => {
            eprintln!("meshlet-server admin: {error}");
            std::process::exit(1);
        }
    }
}

async fn run_inner(args: &[String]) -> Result<String, String> {
    let (sub, flags, config_path) = parse_admin_args(args)?;
    let config = match config_path {
        Some(path) => {
            let raw =
                std::fs::read_to_string(&path).map_err(|e| format!("read config {path}: {e}"))?;
            ServerConfig::from_toml(&raw).map_err(|e| format!("invalid config {path}: {e}"))?
        }
        None => ServerConfig::default(),
    };
    let database_url = if config.database_path.starts_with("sqlite:") {
        config.database_path.clone()
    } else {
        format!("sqlite:{}", config.database_path)
    };
    let pool = crate::store::connect(&database_url)
        .await
        .map_err(|e| format!("connect {}: {e}", config.database_path))?;
    let out = match sub.as_str() {
        "reset-password" => {
            let email = flag(&flags, "email").ok_or_else(usage)?;
            let password = flag(&flags, "password").map(str::to_string);
            reset_password(&pool, email, password).await?
        }
        "issue-api-token" => {
            let email = flag(&flags, "email").ok_or_else(usage)?;
            let name = flag(&flags, "name").unwrap_or("admin-cli");
            let scope = flag(&flags, "scope").unwrap_or("write");
            issue_api_token(&pool, email, name, scope).await?
        }
        "list-accounts" => list_accounts(&pool).await?,
        _ => unreachable!("parse_admin_args validated the subcommand"),
    };
    pool.close().await;
    Ok(out)
}

/// Reset one account's password. With `password = None` a random temporary
/// password is generated and returned in the output (exactly once); either way
/// `must_change_password` is set and every session is revoked.
async fn reset_password(
    pool: &SqlitePool,
    email: &str,
    password: Option<String>,
) -> Result<String, String> {
    let store = crate::auth::AuthStore::new(pool.clone());
    let user = store
        .find_user_by_email(email)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("no account with email {email:?}"))?;
    let temporary = password.is_none();
    let password = password.unwrap_or_else(generate_token);
    meshlet_domain::auth::validate_password(&password).map_err(|e| e.to_string())?;
    let hash = {
        let password = password.clone();
        tokio::task::spawn_blocking(move || meshlet_domain::auth::hash_password(&password))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?
    };
    let now = meshlet_operations::shared::now();
    let mut tx = pool.begin().await.map_err(|e| e.to_string())?;
    sqlx::query("UPDATE users SET password_hash = ?, must_change_password = 1 WHERE id = ?")
        .bind(&hash)
        .bind(&user.id.0)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
    let revoked =
        sqlx::query("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
            .bind(&now)
            .bind(&user.id.0)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?
            .rows_affected();
    sqlx::query(
        "INSERT INTO audit_events (actor_id, action, target_type, target_id, detail, created_at)
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(Option::<String>::None)
    .bind("admin.password_reset")
    .bind("user")
    .bind(&user.id.0)
    .bind(serde_json::json!({"email": email, "temporary": temporary}).to_string())
    .bind(&now)
    .execute(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    tx.commit().await.map_err(|e| e.to_string())?;
    if temporary {
        Ok(format!(
            "password reset for {email} ({} session(s) revoked); sign in and change it now.\ntemporary password: {password}",
            revoked
        ))
    } else {
        Ok(format!(
            "password reset for {email} ({} session(s) revoked)",
            revoked
        ))
    }
}

/// Mint an `mlt_` API token for one account (automation/AI access to the
/// management API). The raw token appears in the output exactly once.
async fn issue_api_token(
    pool: &SqlitePool,
    email: &str,
    name: &str,
    scope: &str,
) -> Result<String, String> {
    let scope = TokenScope::parse(scope)
        .ok_or_else(|| format!("unknown scope {scope:?} (expected read|write)"))?;
    let store = crate::auth::AuthStore::new(pool.clone());
    let user = store
        .find_user_by_email(email)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("no account with email {email:?}"))?;
    let tokens = crate::api_token::ApiTokenStore::new(pool.clone());
    let now = meshlet_operations::shared::now();
    let (raw, record) = tokens
        .issue(&UserId(user.id.0.clone()), name, scope, now.clone())
        .await
        .map_err(|e| e.to_string())?;
    sqlx::query(
        "INSERT INTO audit_events (actor_id, action, target_type, target_id, detail, created_at)
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(Option::<String>::None)
    .bind("admin.api_token_issue")
    .bind("api_token")
    .bind(&record.id)
    .bind(serde_json::json!({"email": email, "name": name, "scope": scope.as_str()}).to_string())
    .bind(&now)
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(format!(
        "api token for {email} (id {}, name {name:?}, scope {}) — shown once:\n{raw}",
        record.id,
        scope.as_str()
    ))
}

/// Tabular account listing (no secrets).
async fn list_accounts(pool: &SqlitePool) -> Result<String, String> {
    let rows = sqlx::query_as::<_, (String, String, String, String, i64, String)>(
        "SELECT id, email, instance_role, status, must_change_password, created_at FROM users ORDER BY created_at",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| e.to_string())?;
    if rows.is_empty() {
        return Ok("no accounts".into());
    }
    let mut out = String::from("id\temail\trole\tstatus\tmust_change_password\tcreated_at\n");
    for (id, email, role, status, must_change, created) in rows {
        out.push_str(&format!(
            "{id}\t{email}\t{role}\t{status}\t{must_change}\t{created}\n"
        ));
    }
    Ok(out.trim_end().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parse_reset_password_with_flags() {
        let (sub, flags, config) = parse_admin_args(&args(&[
            "reset-password",
            "--email",
            "a@b.c",
            "--config",
            "/etc/meshlet/meshlet.toml",
        ]))
        .unwrap();
        assert_eq!(sub, "reset-password");
        assert_eq!(flag(&flags, "email"), Some("a@b.c"));
        assert_eq!(config.as_deref(), Some("/etc/meshlet/meshlet.toml"));
    }

    #[test]
    fn parse_rejects_unknown_subcommand_and_missing_values() {
        assert!(parse_admin_args(&args(&["frobnicate"])).is_err());
        assert!(parse_admin_args(&args(&["reset-password", "--email"])).is_err());
        assert!(parse_admin_args(&args(&["reset-password", "pos"])).is_err());
        assert!(parse_admin_args(&args(&[])).is_err());
    }

    #[tokio::test]
    async fn reset_password_rotates_hash_and_revokes_sessions() {
        let pool = crate::store::connect("sqlite::memory:").await.unwrap();
        let store = crate::auth::AuthStore::new(pool.clone());
        let user = meshlet_domain::auth::User::new(
            UserId("user-1".into()),
            "root@example.com",
            "old-password-123",
            meshlet_operations::shared::now(),
        )
        .unwrap();
        store.insert_user(&user).await.unwrap();
        sqlx::query(
            "INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES ('s1','user-1','2026-01-01','2099-01-01')",
        )
        .execute(&pool)
        .await
        .unwrap();

        let out = reset_password(&pool, "root@example.com", None)
            .await
            .unwrap();
        assert!(out.contains("temporary password: "), "{out}");
        let temp = out.rsplit("temporary password: ").next().unwrap();
        let after = store
            .find_user_by_email("root@example.com")
            .await
            .unwrap()
            .unwrap();
        assert!(meshlet_domain::auth::verify_password(
            temp,
            &after.password_hash
        ));
        assert!(after.must_change_password);
        let live_sessions: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sessions WHERE user_id='user-1' AND revoked_at IS NULL",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(live_sessions, 0);
        let audits: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_events WHERE action='admin.password_reset'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(audits, 1);
        assert!(reset_password(&pool, "ghost@example.com", None)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn issue_api_token_produces_a_working_credential() {
        let pool = crate::store::connect("sqlite::memory:").await.unwrap();
        let store = crate::auth::AuthStore::new(pool.clone());
        let user = meshlet_domain::auth::User::new(
            UserId("user-1".into()),
            "root@example.com",
            "old-password-123",
            meshlet_operations::shared::now(),
        )
        .unwrap();
        store.insert_user(&user).await.unwrap();

        let out = issue_api_token(&pool, "root@example.com", "claude", "write")
            .await
            .unwrap();
        let raw = out.rsplit('\n').next().unwrap();
        assert!(raw.starts_with("mlt_"), "{raw}");
        let tokens = crate::api_token::ApiTokenStore::new(pool.clone());
        let validated = tokens
            .validate(raw, &meshlet_operations::shared::now())
            .await
            .unwrap();
        assert_eq!(
            validated,
            Some((UserId("user-1".into()), TokenScope::Write))
        );
        assert!(issue_api_token(&pool, "root@example.com", "x", "bogus")
            .await
            .is_err());
        assert!(issue_api_token(&pool, "ghost@example.com", "x", "read")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn list_accounts_renders_rows_without_secrets() {
        let pool = crate::store::connect("sqlite::memory:").await.unwrap();
        assert_eq!(list_accounts(&pool).await.unwrap(), "no accounts");
        let store = crate::auth::AuthStore::new(pool.clone());
        let user = meshlet_domain::auth::User::new(
            UserId("user-1".into()),
            "root@example.com",
            "old-password-123",
            meshlet_operations::shared::now(),
        )
        .unwrap();
        store.insert_user(&user).await.unwrap();
        let out = list_accounts(&pool).await.unwrap();
        assert!(out.contains("root@example.com"), "{out}");
        assert!(!out.contains(&user.password_hash), "{out}");
    }
}
