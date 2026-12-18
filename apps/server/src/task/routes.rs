//! Task HTTP routes: console dispatch/confirm/reject and agent pull/ack/result.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;

use meshlet_domain::Task;

use crate::agent::{AgentApiError, AuthorizedAgent};
use crate::auth::{AuthenticatedUser, CsrfHeader, SharedAppState, WriteUser};
use crate::service::{MeshState, ServiceError};

use super::dispatch::{ack, assign, confirm, pending_for, record_result, retry};
use super::models::{AssignTaskRequest, TaskResultReport, TaskView};
use meshlet_domain::auth::rbac::NetworkRole;

/// List tasks per network (stable ordering by creation time; ties within the same second are broken by id —
/// `created_at` has second-level precision and `tasks` is a HashMap, so without the id tiebreak the order would
/// degenerate into an arbitrary one).
pub(crate) fn list_network(state: &MeshState, network_id: &str) -> Vec<TaskView> {
    let mut out: Vec<TaskView> = state
        .tasks
        .values()
        .filter(|rec| rec.network_id.to_string() == network_id)
        .map(TaskView::from)
        .collect();
    out.sort_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then_with(|| a.id.cmp(&b.id))
    });
    out
}

/// Console routes (MT-002 dispatch; MT-003 list/fetch, confirm, reject-and-rerun).
pub(crate) fn console_routes() -> axum::Router<SharedAppState> {
    axum::Router::new()
        .route(
            "/api/v1/networks/{network_id}/tasks",
            axum::routing::get(list_handler).post(assign_handler),
        )
        .route(
            "/api/v1/networks/{network_id}/tasks/{task_id}/confirm",
            axum::routing::post(confirm_handler),
        )
        .route(
            "/api/v1/networks/{network_id}/tasks/{task_id}/retry",
            axum::routing::post(retry_handler),
        )
}

/// Console dispatch (`POST /api/v1/networks/{network_id}/tasks`).
pub(crate) async fn assign_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    Path(network_id): Path<String>,
    Json(req): Json<AssignTaskRequest>,
) -> Result<(StatusCode, Json<TaskView>), ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    let _persist = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let (view, record, new_seq, created, staged) = {
        let mut staged = state.mesh.stage_cow();
        let (record, new_seq, created) = assign(&mut staged, &network_id, &req)?;
        let view = TaskView::from(&record);
        (view, record, new_seq, created, staged)
    };
    let audit = crate::persist::AuditDraft {
        actor_id: Some(&user_id.0),
        action: "task.assigned",
        target_type: "task",
        target_id: &record.task.id.0,
        detail: Some(serde_json::json!({
            "network_id": network_id,
            "target_device_id": record.task.target_node.to_string(),
        })),
    };
    crate::persist::commit_task(state.auth.pool(), &record, new_seq, Some(&audit))
        .await
        .map_err(crate::persist::internal)?;
    state
        .mesh
        .commit_network_preserving_epoch(&network_id, &staged);
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(view)))
}

/// Console listing of a network's tasks (`GET /api/v1/networks/{network_id}/tasks`).
#[utoipa::path(
    get,
    path = "/api/v1/networks/{network_id}/tasks",
    tag = "tasks",
    params(
        ("network_id" = String, Path, description = "network_id"),
    ),
    responses(
        (status = 200, description = "List tasks", body = TaskView)
    )
)]
pub(crate) async fn list_handler(
    State(state): State<SharedAppState>,
    AuthenticatedUser(user_id): AuthenticatedUser,
    Path(network_id): Path<String>,
) -> Result<Json<Vec<TaskView>>, ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Viewer)
        .await?;
    let mesh = state.mesh.snapshot();
    Ok(Json(list_network(&mesh, &network_id)))
}

/// Console confirmation of completion (`POST /api/v1/networks/{network_id}/tasks/{task_id}/confirm`).
/// Only a done task can be confirmed; confirming again is an idempotent 200. A non-terminal task cannot be
/// confirmed -> 409.
#[utoipa::path(
    post,
    path = "/api/v1/networks/{network_id}/tasks/{task_id}/confirm",
    tag = "tasks",
    params(
        ("network_id" = String, Path, description = "network_id"),
        ("task_id" = String, Path, description = "task_id"),
    ),
    responses(
        (status = 200, description = "Confirm a task", body = TaskView)
    )
)]
pub(crate) async fn confirm_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    Path((network_id, task_id)): Path<(String, String)>,
) -> Result<(StatusCode, Json<TaskView>), ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    let network_id = task_network_for(&state, &task_id, Some(&network_id))?;
    let _persist = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let (record, newly, staged) = {
        let mut staged = state.mesh.stage_cow();
        // The task must belong to that network (re-checked under the network lock).
        let rec = staged
            .tasks
            .get(&task_id)
            .cloned()
            .ok_or_else(|| ServiceError::TaskNotFound(format!("task {task_id}")))?;
        if rec.network_id.to_string() != network_id {
            return Err(ServiceError::TaskNotFound(format!("task {task_id}")));
        }
        let newly = confirm(&mut staged, &task_id).ok_or_else(|| {
            ServiceError::Conflict(format!(
                "task {task_id} is {} and cannot be confirmed",
                rec.task.state.as_str()
            ))
        })?;
        (staged.tasks.get(&task_id).cloned(), newly, staged)
    };
    if newly {
        let audit = crate::persist::AuditDraft {
            actor_id: Some(&user_id.0),
            action: "task.confirmed",
            target_type: "task",
            target_id: &task_id,
            detail: Some(serde_json::json!({ "network_id": network_id })),
        };
        crate::persist::commit_task(
            state.auth.pool(),
            record.as_ref().unwrap(),
            None,
            Some(&audit),
        )
        .await
        .map_err(crate::persist::internal)?;
        state
            .mesh
            .commit_network_preserving_epoch(&network_id, &staged);
    }
    Ok((
        StatusCode::OK,
        Json(TaskView::from(record.as_ref().unwrap())),
    ))
}

/// Console rejection with re-run (`POST /api/v1/networks/{network_id}/tasks/{task_id}/retry`).
/// The original task gets rejected_at and a new generation is dispatched (201 returns the new task).
/// Non-terminal -> 409.
#[utoipa::path(
    post,
    path = "/api/v1/networks/{network_id}/tasks/{task_id}/retry",
    tag = "tasks",
    params(
        ("network_id" = String, Path, description = "network_id"),
        ("task_id" = String, Path, description = "task_id"),
    ),
    responses(
        (status = 200, description = "Retry a task", body = TaskView)
    )
)]
pub(crate) async fn retry_handler(
    State(state): State<SharedAppState>,
    WriteUser(user_id): WriteUser,
    CsrfHeader: CsrfHeader,
    Path((network_id, task_id)): Path<(String, String)>,
) -> Result<(StatusCode, Json<TaskView>), ServiceError> {
    state
        .require_network_role(&user_id, &network_id, NetworkRole::Admin)
        .await?;
    let network_id = task_network_for(&state, &task_id, Some(&network_id))?;
    let _persist = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let (record, new_seq, orig, staged) = {
        let mut staged = state.mesh.stage_cow();
        let (record, new_seq) = retry(&mut staged, &network_id, &task_id)?;
        // The rejected original task has just been stamped with rejected_at; fetch it back for persistence.
        let orig = staged.tasks.get(&task_id).cloned();
        (record, new_seq, orig, staged)
    };
    // The original task's rejected_at is a fresh write; if it is not persisted, the "was
    // rejected" fact is lost after a restart (review MAJOR: persisting only the new
    // generation would lose the original record). Persist the original task first (the
    // rejection fact comes first), then the new generation.
    let orig = orig.ok_or_else(|| ServiceError::Internal("retried task vanished".into()))?;
    let reject_audit = crate::persist::AuditDraft {
        actor_id: Some(&user_id.0),
        action: "task.rejected",
        target_type: "task",
        target_id: &task_id,
        detail: Some(serde_json::json!({
            "network_id": network_id,
            "rerun": record.task.id.to_string(),
        })),
    };
    crate::persist::commit_task(state.auth.pool(), &orig, None, Some(&reject_audit))
        .await
        .map_err(crate::persist::internal)?;
    let audit = crate::persist::AuditDraft {
        actor_id: Some(&user_id.0),
        action: "task.retried",
        target_type: "task",
        target_id: &record.task.id.0,
        detail: Some(serde_json::json!({
            "network_id": network_id,
            "retry_of": task_id,
        })),
    };
    crate::persist::commit_task(state.auth.pool(), &record, Some(new_seq), Some(&audit))
        .await
        .map_err(crate::persist::internal)?;
    state
        .mesh
        .commit_network_preserving_epoch(&network_id, &staged);
    Ok((StatusCode::CREATED, Json(TaskView::from(&record))))
}

/// Resolve a task's `network_id` from a lock-free snapshot (optionally
/// asserting it matches the console path's `network_id`) so the caller can
/// acquire the per-network write gate before staging its COW mutation.
fn task_network_for(
    state: &SharedAppState,
    task_id: &str,
    expected_network: Option<&str>,
) -> Result<String, ServiceError> {
    let mesh = state.mesh.snapshot();
    let rec = mesh
        .tasks
        .get(task_id)
        .ok_or_else(|| ServiceError::TaskNotFound(format!("task {task_id}")))?;
    let network_id = rec.network_id.to_string();
    if expected_network.is_some_and(|expected| expected != network_id) {
        return Err(ServiceError::TaskNotFound(format!("task {task_id}")));
    }
    Ok(network_id)
}

/// Agent pulls its pending work (`GET /api/v1/agent/tasks/pending`).
#[utoipa::path(
    get,
    path = "/api/v1/agent/tasks/pending",
    tag = "agent",
    responses(
        (status = 200, description = "Pending tasks for this agent", body = Task)
    )
)]
pub(crate) async fn pending_handler(
    State(state): State<SharedAppState>,
    AuthorizedAgent(device_id): AuthorizedAgent,
) -> Result<Json<Vec<Task>>, AgentApiError> {
    let mesh = state.mesh.snapshot();
    Ok(Json(pending_for(&mesh, &device_id)))
}

/// Agent acknowledges receipt (`POST /api/v1/agent/tasks/{id}/ack`).
#[utoipa::path(
    post,
    path = "/api/v1/agent/tasks/{id}/ack",
    tag = "agent",
    params(
        ("id" = String, Path, description = "id"),
    ),
    responses(
        (status = 204, description = "Acknowledge a task", content_type = "text/plain", body = String)
    )
)]
pub(crate) async fn ack_handler(
    State(state): State<SharedAppState>,
    AuthorizedAgent(device_id): AuthorizedAgent,
    Path(id): Path<String>,
) -> Result<StatusCode, AgentApiError> {
    let network_id = agent_task_network_for(&state, &id, &device_id)?;
    let _persist = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let (record, changed, staged) = {
        let mut staged = state.mesh.stage_cow();
        // It can only acknowledge tasks addressed to itself (re-checked under the network lock).
        let rec = staged
            .tasks
            .get(&id)
            .cloned()
            .ok_or_else(|| AgentApiError::NotFound(format!("task {id}")))?;
        if rec.task.target_node != device_id {
            return Err(AgentApiError::NotFound(format!("task {id}")));
        }
        let changed = ack(&mut staged, &id).is_some();
        (staged.tasks.get(&id).cloned(), changed, staged)
    };
    // Idempotent: once acked / running / terminal, acking no longer transitions and does not re-persist or re-audit.
    if let (Some(record), true) = (record, changed) {
        let audit = crate::persist::AuditDraft {
            actor_id: Some(&device_id.0),
            action: "task.acked",
            target_type: "task",
            target_id: &id,
            detail: None,
        };
        crate::persist::commit_task(state.auth.pool(), &record, None, Some(&audit))
            .await
            .map_err(|e| AgentApiError::Internal(format!("persist: {e}")))?;
        state
            .mesh
            .commit_network_preserving_epoch(&network_id, &staged);
    }
    Ok(StatusCode::OK)
}

/// Agent returns the result (`POST /api/v1/agent/tasks/{id}/result`).
#[utoipa::path(
    post,
    path = "/api/v1/agent/tasks/{id}/result",
    tag = "agent",
    params(
        ("id" = String, Path, description = "id"),
    ),
    responses(
        (status = 200, description = "Report a task result", body = TaskView)
    )
)]
pub(crate) async fn result_handler(
    State(state): State<SharedAppState>,
    AuthorizedAgent(device_id): AuthorizedAgent,
    Path(id): Path<String>,
    Json(report): Json<TaskResultReport>,
) -> Result<Json<TaskView>, AgentApiError> {
    let network_id = agent_task_network_for(&state, &id, &device_id)?;
    let _persist = state
        .mesh
        .network_write_lock(&network_id)
        .lock_owned()
        .await;
    let (record, staged) = {
        let mut staged = state.mesh.stage_cow();
        let rec = staged
            .tasks
            .get(&id)
            .cloned()
            .ok_or_else(|| AgentApiError::NotFound(format!("task {id}")))?;
        if rec.task.target_node != device_id {
            return Err(AgentApiError::NotFound(format!("task {id}")));
        }
        record_result(&mut staged, &id, report.exit_code, &report.log_tail);
        (staged.tasks.get(&id).cloned().expect("task exists"), staged)
    };
    let audit = crate::persist::AuditDraft {
        actor_id: Some(&device_id.0),
        action: "task.result",
        target_type: "task",
        target_id: &id,
        detail: Some(serde_json::json!({ "exit_code": report.exit_code })),
    };
    crate::persist::commit_task(state.auth.pool(), &record, None, Some(&audit))
        .await
        .map_err(|e| AgentApiError::Internal(format!("persist: {e}")))?;
    state
        .mesh
        .commit_network_preserving_epoch(&network_id, &staged);
    Ok(Json(TaskView::from(&record)))
}

fn agent_task_network_for(
    state: &SharedAppState,
    task_id: &str,
    device_id: &meshlet_domain::DeviceId,
) -> Result<String, AgentApiError> {
    let mesh = state.mesh.snapshot();
    let rec = mesh
        .tasks
        .get(task_id)
        .filter(|rec| &rec.task.target_node == device_id)
        .ok_or_else(|| AgentApiError::NotFound(format!("task {task_id}")))?;
    Ok(rec.network_id.to_string())
}

/// For diagnostics / console listing of all tasks (MT-003 will add a per-column panel; here only a stable order is provided).
#[allow(dead_code)]
pub(crate) fn list(state: &MeshState) -> Vec<TaskView> {
    let mut out: Vec<TaskView> = state.tasks.values().map(TaskView::from).collect();
    out.sort_by(|a, b| a.created_at.cmp(&b.created_at));
    out
}
