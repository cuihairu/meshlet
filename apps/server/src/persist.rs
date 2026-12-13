//! Stable persistence facade. The implementation sunk into the
//! `meshlet-operations` crate (module-split step ①); this module re-exports it
//! so every `crate::persist::*` path — and the external
//! `meshlet_server::persist::*` API — keeps resolving unchanged.

pub use meshlet_operations::persist::{
    aggregate_netcheck, insert_netcheck_runs, prune_netcheck_runs, upsert_current_netcheck,
    NetCheckAggregate, NetCheckDeviceStat, NetCheckFindingRow, NetCheckFindingStat,
    NetCheckRunDraft, NetCheckTimelineBucket, NETCHECK_MAX_ROWS_PER_DEVICE,
};
pub use meshlet_operations::persist::{alias_rows, insert_diagnostics_run, latest_diagnostics_run};
pub use meshlet_operations::persist::{
    backup_once, backup_to, restore_from_backup, validate_backup, BackupError, BackupReport,
    RestoreReport,
};
pub use meshlet_operations::persist::{
    commit_alias, commit_approve_registration, commit_device_labels, commit_device_virtual_ip,
    commit_enrollment, commit_host_forward, commit_network, commit_network_full_tunnel,
    commit_revoke_device, commit_route, commit_route_delete, commit_segment, commit_segment_grant,
    commit_segment_grant_status, delete_registration_db, delete_route, delete_routes_of_device,
    insert_alias, insert_device, insert_host_forward, insert_network, insert_registration,
    insert_revision, promote_registration, revoke_bootstrap_token_db, save_bootstrap_token,
    save_invite, update_desired_status, update_device_presence, update_device_status,
    update_registration_report, update_revision_status,
};
pub use meshlet_operations::persist::{
    commit_task, internal, load, load_tasks, BootState, INTERRUPTED_SUMMARY,
};
pub use meshlet_operations::persist::{AuditDraft, MeshStatePersistedView};

pub(crate) use meshlet_operations::persist::{commit_application, commit_rollback};
