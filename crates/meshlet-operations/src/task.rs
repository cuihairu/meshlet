//! Task channel: contract records ([`models`]) and the dispatch state machine
//! ([`dispatch`]). Timeout reclamation and the HTTP routes stay in the server
//! crate (`task/recovery.rs`, `task/routes.rs`), which reaches this module
//! through its facade.

pub mod dispatch;
pub mod models;

pub use models::{AssignTaskRequest, TaskRecord, TaskResult, TaskResultReport, TaskView};
