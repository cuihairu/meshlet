use super::{deployment, enforce_authorization};
use super::{to_revision_view, RevisionView};
use axum::extract::{Path, State};
use axum::Json;
use std::sync::Arc;

use crate::auth::{AuthenticatedUser, CsrfHeader, SharedAppState, WriteUser};
use crate::service::{self, ServiceError};
use meshlet_domain::auth::rbac::NetworkRole;

fn network_id_of(id: &str) -> meshlet_domain::NetworkId {
    meshlet_domain::NetworkId(id.to_string())
}

/// `GET /api/v1/networks/{network_id}/config-revisions`: all revisions (ascending).
#[utoipa::path(
    get,
    path = "/api/v1/networks/{network_id}/config-revisions",
    tag = "revisions",
    params(
        ("network_id" = String, Path, description = "network_id"),
    ),
    responses(
        (status = 200, description = "List config revisions", body = RevisionView)
    )
)]
pub(crate) async fn list_revisions_handler(
    State(state): State<SharedAppState>,
    AuthenticatedUser(user_id): AuthenticatedUser,
    Path(network_id): Path<String>,
) -> Result<Json<Vec<RevisionView>>, ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Viewer)
        .await?;
    let mut views = {
        let mesh = state.mesh.snapshot();
        service::require_network(&mesh, &network_id)?;
        mesh.ledger
            .revisions(&network_id_of(&network_id))
            .iter()
            .map(to_revision_view)
            .collect::<Vec<_>>()
    };
    if let Some(last) = views
        .iter_mut()
        .rev()
        .find(|r| r.apply_status != "rolled_back")
    {
        last.convergence = Some(
            serde_json::to_value(crate::convergence::status(&state, &network_id).await?)
                .map_err(|e| ServiceError::Internal(e.to_string()))?,
        );
    }
    Ok(Json(views))
}

/// `GET /api/v1/networks/{network_id}/config-revisions/{revision}`: revision detail.
#[utoipa::path(
    get,
    path = "/api/v1/networks/{network_id}/config-revisions/{revision}",
    tag = "revisions",
    params(
        ("network_id" = String, Path, description = "network_id"),
        ("revision" = String, Path, description = "revision"),
    ),
    responses(
        (status = 200, description = "Read one config revision", body = RevisionView)
    )
)]
pub(crate) async fn get_revision_handler(
    State(state): State<SharedAppState>,
    AuthenticatedUser(user_id): AuthenticatedUser,
    Path((network_id, revision)): Path<(String, u64)>,
) -> Result<Json<RevisionView>, ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Viewer)
        .await?;
    let (mut view, current) = {
        let mesh = state.mesh.snapshot();
        service::require_network(&mesh, &network_id)?;
        let r = mesh
            .ledger
            .get(&network_id_of(&network_id), revision)
            .ok_or_else(|| ServiceError::RevisionNotFound(revision.to_string()))?;
        (
            to_revision_view(r),
            mesh.ledger
                .current(&network_id_of(&network_id))
                .is_some_and(|r| r.revision == revision),
        )
    };
    if current {
        view.convergence = Some(
            serde_json::to_value(crate::convergence::status(&state, &network_id).await?)
                .map_err(|e| ServiceError::Internal(e.to_string()))?,
        );
    }
    Ok(Json(view))
}

/// `POST .../config-revisions/{revision}/apply`: apply that revision to the real environment.
///
/// Returns the current view of the revision — `apply_status` is the verdict; a backend
/// failure likewise returns 200, but with the state `failed` and an `error_summary`
/// explaining why (failures stay visible, never disguised as success).
#[utoipa::path(
    post,
    path = "/api/v1/networks/{network_id}/config-revisions/{revision}/apply",
    tag = "revisions",
    params(
        ("network_id" = String, Path, description = "network_id"),
        ("revision" = String, Path, description = "revision"),
    ),
    responses(
        (status = 200, description = "Apply a config revision", body = RevisionView)
    )
)]
pub(crate) fn apply_revision_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    Path((network_id, revision)): Path<(String, u64)>,
) -> impl std::future::Future<Output = Result<Json<RevisionView>, ServiceError>> + Send {
    apply_revision_impl(state, user_id, network_id, revision)
}

async fn apply_revision_impl(
    state: SharedAppState,
    user_id: meshlet_domain::UserId,
    network_id: String,
    revision: u64,
) -> Result<Json<RevisionView>, ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    let (revision_permit, should_apply) = {
        let revision_lock = state.revision_lock(&network_id);
        let revision_permit = revision_lock.clone().lock_owned().await;
        let _persist = state
            .mesh
            .network_write_lock(&network_id)
            .lock_owned()
            .await;
        let should_apply;
        {
            let mesh = state.mesh.snapshot();
            service::require_network(&mesh, &network_id)?;
            should_apply = mesh
                .ledger
                .get(&network_id_of(&network_id), revision)
                .is_some_and(|r| r.apply_status == meshlet_domain::ApplyStatus::Pending);
        }
        if should_apply {
            let result = sqlx::query("UPDATE config_revisions SET apply_status='applying' WHERE network_id=? AND revision=? AND apply_status='pending'")
                .bind(&network_id).bind(revision as i64).execute(state.auth.pool()).await.map_err(crate::persist::internal)?;
            if result.rows_affected() != 1 {
                return Err(ServiceError::Conflict(
                    "revision state changed while recording apply intent".to_string(),
                ));
            }
            state
                .mesh
                .lock()
                .unwrap()
                .ledger
                .reserve_apply(&network_id_of(&network_id), revision);
        }
        (revision_permit, should_apply)
    };
    let now = service::now();
    let target_network = network_id_of(&network_id);
    let task_network = target_network.clone();
    let backend_factory = Arc::clone(&state.apply_backend);
    let mesh = state.mesh.clone();
    let task_network_id = network_id.clone();
    let task_result = tokio::task::spawn_blocking(move || {
        let _revision_permit = revision_permit;
        // Clone the Arc under a nanosecond read lock and deep-copy outside
        // any lock (the old `mesh.lock().unwrap().clone()` took the global
        // write lock while deep-copying every network's state).
        let mut staged = (*mesh.snapshot()).clone();
        let mut backend = backend_factory(&staged, &task_network_id);
        let result = staged
            .ledger
            .apply(&task_network, revision, backend.as_mut(), now);
        (result, _revision_permit)
    })
    .await
    .map_err(|error| ServiceError::Internal(format!("revision apply task failed: {error}")))?;
    let (apply_result, revision_permit) = task_result;
    let applied = apply_result.map_err(ServiceError::from_ledger)?;
    let _revision_permit = revision_permit;
    let (settle, candidate, applied) = {
        let _persist = state
            .mesh
            .network_write_lock(&network_id)
            .lock_owned()
            .await;
        let mut guard = state.mesh.lock().unwrap();
        service::require_network(&guard, &network_id)?;
        if guard.ledger.current(&target_network).map(|r| r.revision) != Some(revision) {
            return Err(ServiceError::Conflict(
                "revision superseded while applying".to_string(),
            ));
        }
        guard.ledger.restore_revision(applied.clone());
        guard.bump_network_epoch(&network_id);
        let (settle, candidate) = {
            // The outcome converges onto each desired item (the route/mapping-layer mirror of §10.1):
            // only prefixes actually pushed into the kernel transition to `applied`, and the
            // agent data plane takes its plan from that.
            let success = applied.apply_status == meshlet_domain::ApplyStatus::Applied;
            let candidate = if success && should_apply && state.dataplane.enabled {
                Some(
                    deployment(
                        &guard,
                        &network_id,
                        &state.dataplane,
                        state.tunnel_mtu,
                        revision,
                    )
                    .map_err(ServiceError::Internal)?,
                )
            } else {
                None
            };
            let settle = if success && !should_apply {
                service::DesiredStateSettle::default()
            } else if success && state.dataplane.enabled {
                service::settle_desired_with_status(
                    &mut guard,
                    &network_id,
                    meshlet_domain::DesiredStateStatus::Pending,
                )
            } else {
                service::settle_desired_state(&mut guard, &network_id, success)
            };
            (settle, candidate)
        };
        drop(guard);
        drop(_persist);
        (settle, candidate, applied)
    };
    if let Err(error) =
        crate::persist::commit_application(state.auth.pool(), &applied, &settle, candidate.as_ref())
            .await
    {
        let message = format!("apply outcome could not be persisted: {error}");
        let mut mesh = state.mesh.lock().unwrap();
        mesh.ledger
            .mark_apply_unconfirmed(&network_id_of(&network_id), revision, message.clone());
        service::settle_desired_state(&mut mesh, &network_id, false);
        return Err(ServiceError::Internal(message));
    }
    if let Some(candidate) = candidate {
        state
            .mesh
            .lock()
            .unwrap()
            .deployments
            .insert(network_id.clone(), candidate);
    }
    // An application failure must always leave a trace (§16.5); the verdict comes from
    // apply_status (`applied` means success, everything else is recorded as a failure) —
    // never from the response code.
    let mut view = to_revision_view(&applied);
    view.convergence = Some(
        serde_json::to_value(crate::convergence::status(&state, &network_id).await?)
            .map_err(|e| ServiceError::Internal(e.to_string()))?,
    );
    let applied_ok = view.apply_status == "applied";
    let (action, detail) = if !applied_ok {
        (
            "revision.apply_failed",
            serde_json::json!({
                "network_id": network_id,
                "error_summary": view.error_summary,
            }),
        )
    } else {
        (
            "revision.applied",
            serde_json::json!({ "network_id": network_id }),
        )
    };
    crate::audit::record_or_fail(
        &state,
        Some(&user_id.0),
        action,
        "revision",
        Some(&revision.to_string()),
        Some(detail),
    )
    .await?;
    // Metrics (§17.2 config apply success ratio / failure count): counted from the state-machine
    // verdict, never from the response code.
    state.metrics.record_config_apply(applied_ok);
    if applied_ok {
        crate::op_log!(
            info,
            "revision",
            "apply_revision",
            &network_id,
            crate::telemetry::NOT_APPLICABLE,
            &revision.to_string(),
            crate::telemetry::ErrorCategory::None.as_str(),
            crate::telemetry::RESULT_OK
        );
    } else {
        crate::op_log!(
            warn,
            "revision",
            "apply_revision",
            &network_id,
            crate::telemetry::NOT_APPLICABLE,
            &revision.to_string(),
            crate::telemetry::ErrorCategory::Internal.as_str(),
            crate::telemetry::RESULT_ERROR
        );
    }
    Ok(Json(view))
}

/// `POST .../config-revisions/{revision}/rollback`: roll back a `Failed` revision.
/// Rollback may only touch Meshlet-owned objects (ADR-007) and must not clear system routes (§10.3).
#[utoipa::path(
    post,
    path = "/api/v1/networks/{network_id}/config-revisions/{revision}/rollback",
    tag = "revisions",
    params(
        ("network_id" = String, Path, description = "network_id"),
        ("revision" = String, Path, description = "revision"),
    ),
    responses(
        (status = 200, description = "Roll back to a config revision", body = RevisionView)
    )
)]
pub(crate) fn rollback_revision_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    Path((network_id, revision)): Path<(String, u64)>,
) -> impl std::future::Future<Output = Result<Json<RevisionView>, ServiceError>> + Send {
    rollback_revision_impl(state, user_id, network_id, revision)
}

async fn rollback_revision_impl(
    state: SharedAppState,
    user_id: meshlet_domain::UserId,
    network_id: String,
    revision: u64,
) -> Result<Json<RevisionView>, ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    let revision_permit = {
        let revision_lock = state.revision_lock(&network_id);
        let revision_permit = revision_lock.clone().lock_owned().await;
        let _persist = state
            .mesh
            .network_write_lock(&network_id)
            .lock_owned()
            .await;
        let should_rollback;
        {
            let mesh = state.mesh.snapshot();
            service::require_network(&mesh, &network_id)?;
            let target = mesh
                .ledger
                .get(&network_id_of(&network_id), revision)
                .ok_or_else(|| ServiceError::RevisionNotFound(revision.to_string()))?;
            if target.apply_status == meshlet_domain::ApplyStatus::RolledBack {
                return Ok(Json(to_revision_view(target)));
            }
            should_rollback = mesh
                .ledger
                .current(&network_id_of(&network_id))
                .is_some_and(|r| r.revision == revision)
                && matches!(
                    target.apply_status,
                    meshlet_domain::ApplyStatus::Failed
                        | meshlet_domain::ApplyStatus::RollbackPending
                );
        }
        if should_rollback {
            let result = sqlx::query("UPDATE config_revisions SET apply_status='rollback_pending' WHERE network_id=? AND revision=? AND apply_status='failed'")
                .bind(&network_id).bind(revision as i64).execute(state.auth.pool()).await.map_err(crate::persist::internal)?;
            if result.rows_affected() != 1 {
                return Err(ServiceError::Conflict(
                    "revision state changed while recording rollback intent".to_string(),
                ));
            }
            state
                .mesh
                .lock()
                .unwrap()
                .ledger
                .reserve_rollback(&network_id_of(&network_id), revision);
        }
        revision_permit
    };
    let target_network = network_id_of(&network_id);
    let task_network = target_network.clone();
    let backend_factory = Arc::clone(&state.apply_backend);
    let mesh = state.mesh.clone();
    let task_network_id = network_id.clone();
    let task_result = tokio::task::spawn_blocking(move || {
        let _revision_permit = revision_permit;
        // Clone the Arc under a nanosecond read lock and deep-copy outside
        // any lock (the old `mesh.lock().unwrap().clone()` took the global
        // write lock while deep-copying every network's state).
        let mut staged = (*mesh.snapshot()).clone();
        let mut backend = backend_factory(&staged, &task_network_id);
        let result = staged
            .ledger
            .rollback(&task_network, revision, backend.as_mut());
        (result, _revision_permit)
    })
    .await
    .map_err(|error| ServiceError::Internal(format!("revision rollback task failed: {error}")))?;
    let (rollback_result, revision_permit) = task_result;
    let rolled = rollback_result.map_err(ServiceError::from_ledger)?;
    let _revision_permit = revision_permit;
    let (settle, saved) = {
        let _persist = state
            .mesh
            .network_write_lock(&network_id)
            .lock_owned()
            .await;
        let mut guard = state.mesh.lock().unwrap();
        service::require_network(&guard, &network_id)?;
        if guard.ledger.current(&target_network).map(|r| r.revision) != Some(revision) {
            return Err(ServiceError::Conflict(
                "revision superseded while rolling back".to_string(),
            ));
        }
        guard.ledger.restore_revision(rolled.clone());
        guard.bump_network_epoch(&network_id);
        if rolled.apply_status == meshlet_domain::ApplyStatus::RolledBack && state.dataplane.enabled
        {
            if let Some(mut saved) = guard.deployments.get(&network_id).cloned() {
                // Rollback falls back to the last confirmed plan (possibly older than the most recent
                // revocation); filter it through the current authorization snapshot before writing
                // it back to the log, otherwise revoked devices would regain authorization with
                // the log.
                enforce_authorization(&guard, &network_id, &mut saved);
                guard
                    .lan_routes
                    .insert(network_id.clone(), saved.routes.clone());
                guard
                    .aliases
                    .insert(network_id.clone(), saved.aliases.clone());
                guard.deployments.insert(network_id.clone(), saved);
            } else {
                guard.lan_routes.remove(&network_id);
                guard.aliases.remove(&network_id);
            }
        }
        // Rollback cleared hub-side objects -> the desired items must not keep showing `applied`
        // (§10.3): a confirmed rollback transitions them to `failed`, and an unconfirmed one
        // (rollback_pending) likewise does not count as in effect.
        let settle = if rolled.apply_status == meshlet_domain::ApplyStatus::RolledBack
            && state.dataplane.enabled
        {
            service::settle_desired_with_status(
                &mut guard,
                &network_id,
                meshlet_domain::DesiredStateStatus::Pending,
            )
        } else {
            service::settle_desired_state(&mut guard, &network_id, false)
        };
        let saved = guard.deployments.get(&network_id).cloned();
        (settle, saved)
    };
    let restore =
        rolled.apply_status == meshlet_domain::ApplyStatus::RolledBack && state.dataplane.enabled;
    let committed = crate::persist::commit_rollback(
        state.auth.pool(),
        &rolled,
        &settle,
        restore,
        saved.as_ref(),
    )
    .await;
    if let Err(error) = committed {
        let message = format!("rollback outcome could not be persisted: {error}");
        state.mesh.lock().unwrap().ledger.mark_rollback_unconfirmed(
            &network_id_of(&network_id),
            revision,
            message.clone(),
        );
        return Err(ServiceError::Internal(message));
    }
    // A rollback failure is also recorded (§16.5): a rollback with no backend stays at
    // `rollback_pending` (explicitly unfinished) — anything other than `rolled_back` is
    // recorded as a failure.
    let mut view = to_revision_view(&rolled);
    if rolled.apply_status != meshlet_domain::ApplyStatus::RolledBack {
        view.convergence = Some(
            serde_json::to_value(crate::convergence::status(&state, &network_id).await?)
                .map_err(|e| ServiceError::Internal(e.to_string()))?,
        );
    }
    let rolled_back = view.apply_status == "rolled_back";
    let (action, detail) = if !rolled_back {
        (
            "revision.rollback_failed",
            serde_json::json!({
                "network_id": network_id,
                "error_summary": view.error_summary,
            }),
        )
    } else {
        (
            "revision.rolled_back",
            serde_json::json!({ "network_id": network_id }),
        )
    };
    crate::audit::record_or_fail(
        &state,
        Some(&user_id.0),
        action,
        "revision",
        Some(&revision.to_string()),
        Some(detail),
    )
    .await?;
    // Metrics (§17.2 rollback outcome): `rolled_back` counts as success, `rollback_pending` as unconfirmed.
    state.metrics.record_config_rollback(rolled_back);
    if rolled_back {
        crate::op_log!(
            info,
            "revision",
            "rollback_revision",
            &network_id,
            crate::telemetry::NOT_APPLICABLE,
            &revision.to_string(),
            crate::telemetry::ErrorCategory::None.as_str(),
            crate::telemetry::RESULT_OK
        );
    } else {
        crate::op_log!(
            warn,
            "revision",
            "rollback_revision",
            &network_id,
            crate::telemetry::NOT_APPLICABLE,
            &revision.to_string(),
            crate::telemetry::ErrorCategory::Internal.as_str(),
            crate::telemetry::RESULT_ERROR
        );
    }
    Ok(Json(view))
}
