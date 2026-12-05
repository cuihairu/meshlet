//! Task channel composite module: contract records, dispatch state machine, timeout reclamation, and HTTP routes.
//!
//! Contract records and the dispatch state machine sunk into the
//! `meshlet-operations` crate (module-split step ①) and are re-exported here
//! under the original `task::*` symbols so that server/agent routing and
//! integration-test callers are unaffected. Timeout reclamation (`recovery`)
//! and the HTTP routes stay in this crate.

pub(crate) use meshlet_operations::task::{dispatch, models};

pub(crate) mod recovery;
pub(crate) mod routes;

pub use meshlet_operations::task::{
    AssignTaskRequest, TaskRecord, TaskResult, TaskResultReport, TaskView,
};
pub use recovery::{
    age_task_for_test, complete_task_for_test, start_task_recovery, task_for_test,
    task_recovery_for_test,
};
pub(crate) use routes::{ack_handler, console_routes, pending_handler, result_handler};
