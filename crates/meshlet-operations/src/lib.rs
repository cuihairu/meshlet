//! meshlet-operations: the control-plane **business layer** sunk out of the
//! server HTTP shell (module-split step ①, 2026-12-05). Owns the in-memory mesh
//! state ([`MeshState`]), the network/enrollment/device/routing/alias/segment/
//! forwarding operations over it, the view/DTO projections, and the SQLite
//! persistence mirror (`persist`) + task dispatch state machine (`task`).
//!
//! The server crate keeps only the HTTP shell: parameter parsing, calls into
//! this crate, response assembly. Its `service` / `persist` / `task` modules are
//! thin re-export facades, so every `meshlet_server` / `crate::service::*` path
//! (and the external `meshlet_server::service::*` API) keeps resolving unchanged
//! — the move is mechanical, no behavior and no public-API semantics change.
//!
//! Layering: meshlet-operations → { meshlet-domain, meshlet-network,
//! meshlet-api-types }; it must not depend on the server (axum/auth) — HTTP-only
//! concerns stay there.

// Grouped by responsibility: errors (error) / mesh state (state) / view + DTO
// projections (views) / operations over state (operations, operations_record) /
// shared time aliases (shared) / metric gauges (gauge) / SQLite mirror (persist)
// / task contract + dispatch (task).
pub mod audit;
pub mod deployment;
pub mod error;
pub mod gauge;
pub mod instance_lock;
pub mod operations;
pub mod operations_record;
pub mod persist;
pub mod publish_auth;
pub mod publish_models;
pub mod shared;
pub mod state;
pub mod store;
pub mod task;
pub mod views;

#[cfg(test)]
mod tests;

pub use deployment::{enforce_authorization, Deployment, HubPlan};
pub use error::ServiceError;
pub use gauge::GaugeSnapshot;
pub use operations::{
    apply_segment_grant, approve_registration, check_forward_prefix, create_alias,
    create_bootstrap_token, create_host_forward, create_invite, create_network, create_route,
    create_segment, create_segment_grant, current_revision_ref, delete_alias, delete_host_forward,
    delete_route, deny_registration, device_view, enroll, evaluate_presence, fingerprint_of,
    gauge_snapshot, get_alias, get_route, list_aliases, list_bootstrap_tokens, list_devices,
    list_host_forwards, list_networks, list_registrations, list_routes, list_segment_grants,
    list_segments, network_view, record_agent_report, record_device_hostname, record_diagnostics,
    record_direct_state, record_pending_agent_report, register_device, revoke_bootstrap_token,
    revoke_device, revoke_invite, revoke_segment_grant, set_device_labels, set_network_full_tunnel,
};
pub use operations_record::record_revision;
pub use shared::{now, now_unix, SharedState};
pub use state::{
    require_network, settle_desired_state, settle_desired_with_status, DesiredStateSettle,
    MeshState,
};
pub use views::{
    AliasView, ApproveRegistrationResponse, BootstrapTokenView, CreateAliasRequest,
    CreateBootstrapTokenRequest, CreateBootstrapTokenResponse, CreateHostForwardRequest,
    CreateInviteRequest, CreateInviteResponse, CreateNetworkRequest, CreateRouteRequest,
    CreateSegmentGrantRequest, CreateSegmentRequest, DeviceView, EnrollRequest, EnrollResponse,
    HostForwardView, NetworkView, RegisterDeviceRequest, RegisterDeviceResponse, RegistrationView,
    RevisionRef, RouteView, SegmentGrantView, SegmentView, SetDeviceLabelsRequest,
    SetNetworkFullTunnelRequest, SetNetworkFullTunnelResponse,
};
