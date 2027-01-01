//! OpenAPI document assembly.
//!
//! One `#[derive(OpenApi)]` collects every annotated handler and schema into the
//! served specification. Adding an endpoint to the router without adding its path
//! here is caught by the coverage test in `tests/openapi.rs`, which walks the
//! router and asserts the document describes every route — the previous
//! hand-maintained spec had drifted to cover 38 of 54 shipped routes.

use utoipa::OpenApi;

/// The public API specification, served at `GET /api/v1/openapi.json` and used to
/// generate client types for other services.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Meshlet control-plane API",
        description = "Network control plane: networks, devices, routing, telemetry.",
        version = env!("CARGO_PKG_VERSION"),
    ),
    paths(
        crate::agent::heartbeat_handler,
        crate::agent::desired_device_plan_handler,
        crate::agent::service_peer_handler,
        crate::agent::agent_peers_endpoints_handler,
        crate::agent::peers_endpoints_handler,
        crate::convergence::receipt_handler,
        crate::task::routes::pending_handler,
        crate::task::routes::ack_handler,
        crate::task::routes::result_handler,
        crate::publish::health::publish_health_handler,
        crate::auth::endpoints::bootstrap_handler,
        crate::auth::endpoints::login_handler,
        crate::auth::endpoints::logout_handler,
        crate::metrics::metrics_handler,
        crate::publish_check::publish_check_handler,
        crate::revision::handlers::list_revisions_handler,
        crate::revision::handlers::get_revision_handler,
        crate::revision::handlers::apply_revision_handler,
        crate::revision::handlers::rollback_revision_handler,
        crate::task::routes::list_handler,
        crate::task::routes::confirm_handler,
        crate::task::routes::retry_handler,
        crate::publish::handlers::create_forward_handler,
        crate::publish::handlers::get_forward_handler,
        crate::publish::handlers::create_http_route_handler,
        crate::publish::handlers::get_http_route_handler,
        crate::publish::handlers::create_probe_handler,
        crate::publish::handlers::get_probe_handler,
        crate::publish::handlers::create_dns_record_handler,
        crate::publish::handlers::get_dns_record_handler,
        crate::handlers::status::status_handler,
        crate::handlers::status::update_manifest_handler,
        crate::handlers::status::release_index_handler,
        crate::handlers::status::openapi_handler,
        crate::handlers::networks::create_network_handler,
        crate::handlers::networks::list_networks_handler,
        crate::handlers::networks::set_network_full_tunnel_handler,
        crate::handlers::devices::list_devices_handler,
        crate::handlers::devices::revoke_device_handler,
        crate::handlers::devices::set_device_labels_handler,
        crate::handlers::devices::set_device_virtual_ip_handler,
        crate::handlers::invites::create_invite_handler,
        crate::handlers::invites::revoke_invite_handler,
        crate::handlers::routes::create_route_handler,
        crate::handlers::routes::get_route_handler,
        crate::handlers::host_forwards::create_host_forward_handler,
        crate::handlers::host_forwards::delete_host_forward_handler,
        crate::handlers::enroll::enroll_handler,
        crate::handlers::registrations::register_device_handler,
        crate::handlers::registrations::list_registrations_handler,
        crate::handlers::registrations::approve_registration_handler,
        crate::handlers::registrations::deny_registration_handler,
        crate::handlers::bootstrap_tokens::create_bootstrap_token_handler,
        crate::handlers::bootstrap_tokens::revoke_bootstrap_token_handler,
        crate::audit::list_audit_handler,
        crate::backup::backup_handler,
        crate::segment::create_segment_handler,
        crate::segment::list_segments_handler,
        crate::segment::create_segment_grant_handler,
        crate::segment::list_segment_grants_handler,
        crate::segment::apply_segment_grant_handler,
        crate::segment::revoke_segment_grant_handler,
        crate::alias::create_alias_handler,
        crate::alias::list_aliases_handler,
        crate::alias::get_alias_handler,
        crate::alias::delete_alias_handler,
        crate::diagnostics::get_diagnostics_handler,
        crate::diagnostics::get_netcheck_aggregate_handler,
        crate::auth::endpoints::me_handler,
        crate::auth::endpoints::two_factor_status_handler,
        crate::auth::endpoints::two_factor_enroll_handler,
        crate::auth::endpoints::two_factor_activate_handler,
        crate::auth::endpoints::two_factor_disable_handler,
        crate::api_token::create_token_handler,
        crate::api_token::list_tokens_handler,
        crate::api_token::revoke_token_handler,
        crate::auth::accounts::get_policy_handler,
        crate::auth::accounts::set_policy_handler,
        crate::auth::accounts::list_accounts_handler,
        crate::auth::accounts::create_account_handler,
        crate::auth::accounts::set_account_role_handler,
        crate::auth::accounts::deactivate_account_handler,
        crate::auth::accounts::reactivate_account_handler,
        crate::auth::accounts::change_password_handler,
        crate::auth::accounts::create_invitation_handler,
        crate::auth::accounts::list_invitations_handler,
        crate::auth::accounts::delete_invitation_handler,
        crate::auth::accounts::register_handler,
        crate::auth::accounts::list_network_members_handler,
        crate::auth::accounts::put_network_member_handler,
        crate::auth::accounts::delete_network_member_handler,
        crate::auth::external::list_public_providers_handler,
        crate::auth::external::oidc_start_handler,
        crate::auth::external::oidc_callback_handler,
        crate::auth::external::ldap_login_handler,
        crate::auth::external::create_provider_handler,
        crate::auth::external::list_admin_providers_handler,
        crate::auth::external::update_provider_handler,
        crate::auth::external::delete_provider_handler,
        crate::auth::external::test_provider_handler,
        crate::auth::external::create_group_mapping_handler,
        crate::auth::external::list_group_mappings_handler,
        crate::auth::external::delete_group_mapping_handler,
        crate::auth::external::list_pending_external_handler,
        crate::auth::external::approve_pending_external_handler,
        crate::auth::external::reject_pending_external_handler,
        crate::auth::external::list_external_identities_handler,
        crate::auth::external::unlink_external_identity_handler,
        crate::auth::external::list_account_role_grants_handler,
        crate::relay::create_relay_handler,
        crate::relay::list_relays_handler,
        crate::relay::delete_relay_handler,
        crate::relay::add_connector_handler,
        crate::relay::assign_home_relays_handler,
        crate::relay::list_home_relays_handler,
        crate::relay::get_backbone_plan_handler,
        crate::relay_agent::issue_relay_token_handler,
        crate::relay_agent::revoke_relay_tokens_handler,
        crate::relay_agent::relay_status_handler,
        crate::relay_agent::relay_desired_handler,
        crate::relay_agent::relay_applied_handler,
    ),
    components(schemas(
        crate::SystemStatus,
        crate::UpdateManifest,
        meshlet_updater::ReleaseIndex,
        meshlet_updater::ReleaseChannel,
        meshlet_updater::ChannelRelease,
        crate::service::NetworkView,
        crate::service::CreateNetworkRequest,
        crate::service::DeviceView,
        crate::service::CreateInviteRequest,
        crate::service::CreateInviteResponse,
        crate::service::RegisterDeviceRequest,
        crate::service::RegisterDeviceResponse,
        crate::service::RegistrationView,
        crate::service::ApproveRegistrationResponse,
        crate::service::EnrollRequest,
        crate::service::EnrollResponse,
        crate::service::SetDeviceLabelsRequest,
        crate::service::SetDeviceVirtualIpRequest,
        crate::service::SetDeviceVirtualIpResponse,
        crate::service::SetNetworkFullTunnelRequest,
        crate::service::SetNetworkFullTunnelResponse,
        crate::service::CreateRouteRequest,
        crate::service::RouteView,
        crate::service::RevisionRef,
        crate::service::CreateHostForwardRequest,
        crate::service::HostForwardView,
        crate::service::CreateBootstrapTokenRequest,
        crate::service::CreateBootstrapTokenResponse,
        crate::service::BootstrapTokenView,
        meshlet_api_types::ErrorResponse,
        meshlet_api_types::ErrorBody,
        meshlet_api_types::ErrorCode,
        crate::audit::AuditPage,
        meshlet_operations::audit::AuditEvent,
        crate::backup::BackupResponse,
        crate::diagnostics::DiagnosticsReport,
        crate::service::SegmentView,
        crate::service::SegmentGrantView,
        crate::service::AliasView,
        crate::service::CreateSegmentRequest,
        crate::service::CreateSegmentGrantRequest,
        crate::service::CreateAliasRequest,
        crate::auth::SessionResponse,
        crate::auth::TotpStatusResponse,
        crate::auth::TotpEnrollResponse,
        meshlet_operations::persist::NetCheckAggregate,
        crate::publish::views::PublishForwardView,
        crate::publish::views::PublishHttpRouteView,
        crate::publish::views::PublishProbeView,
        crate::publish::views::PublishDnsRecordView,
        crate::agent::HeartbeatResponse,
        meshlet_network::DevicePlan,
        meshlet_domain::PeerEndpoints,
        meshlet_operations::task::models::TaskView,
        crate::publish::PublishHealthRequest,
        crate::publish::PublishHealthResponse,
        crate::publish_check::PublishCheckResponse,
        meshlet_domain::auth::rbac::InstanceRole,
        meshlet_domain::auth::rbac::NetworkRole,
        meshlet_domain::auth::rbac::RegistrationMode,
        meshlet_domain::auth::rbac::AccountStatus,
        crate::auth::accounts::RegistrationPolicyView,
        crate::auth::accounts::SetRegistrationPolicyRequest,
        crate::auth::accounts::AccountView,
        crate::auth::accounts::CreateAccountRequest,
        crate::auth::accounts::CreateAccountResponse,
        crate::auth::accounts::SetAccountRoleRequest,
        crate::auth::accounts::ChangePasswordRequest,
        crate::auth::accounts::CreateInvitationRequest,
        crate::auth::accounts::InvitationView,
        crate::auth::accounts::InvitationCreatedResponse,
        crate::auth::accounts::RegisterAccountRequest,
        crate::auth::accounts::RegisterAccountResponse,
        crate::auth::accounts::NetworkMemberView,
        crate::auth::accounts::PutNetworkMemberRequest,
        meshlet_domain::auth::external::ProviderKind,
        meshlet_domain::auth::external::OnboardingPolicy,
        crate::auth::external::PublicProviderView,
        crate::auth::external::LdapLoginRequest,
        crate::auth::external::ExternalLoginResponse,
        crate::auth::external::UpsertProviderRequest,
        crate::auth::external::AdminProviderView,
        crate::auth::external::ProviderHealthView,
        crate::auth::external::CreateGroupMappingRequest,
        crate::auth::external::GroupMappingView,
        crate::auth::external::PendingExternalView,
        crate::auth::external::PendingExternalActionRequest,
        crate::auth::external::ExternalIdentityView,
        crate::auth::external::RoleGrantView,
        meshlet_domain::networking::relay::TransportProtocol,
        meshlet_domain::networking::relay::RelayStatus,
        meshlet_domain::networking::relay::Connector,
        meshlet_domain::networking::relay::HomeRelayAssignment,
        crate::relay::RelayView,
        crate::relay::ConnectorInput,
        crate::relay::CreateRelayRequest,
        crate::relay::BackbonePeerView,
        crate::relay::BackbonePlanView,
        meshlet_domain::networking::relay::BackbonePeer,
        meshlet_domain::networking::relay::RelayDevicePeer,
        meshlet_domain::networking::relay::RelayPlan,
        meshlet_domain::networking::relay::RelayTransportIngress,
        meshlet_domain::networking::relay::RelayUdpProbeTarget,
        meshlet_domain::networking::relay::RelayTcpPathDescriptor,
        crate::relay_agent::RelayTokenIssued,
        crate::relay_agent::RelayDeploymentView,
        meshlet_domain::networking::relay::RelayApplyReceipt,
    )),
    tags(
        (name = "system", description = "Health, update manifest and release index"),
        (name = "networks", description = "Network lifecycle"),
        (name = "devices", description = "Devices in a network"),
        (name = "invites", description = "Invitations"),
        (name = "routes", description = "Published LAN routes"),
        (name = "host-forwards", description = "Host forward mappings"),
        (name = "registrations", description = "Agent enrollment and device registration"),
        (name = "bootstrap-tokens", description = "Agent bootstrap tokens"),
        (name = "segments", description = "Segments and segment grants"),
        (name = "aliases", description = "Alias mappings"),
        (name = "diagnostics", description = "Network diagnostics and netcheck"),
        (name = "auth", description = "Authentication, two-factor and API tokens"),
    ),
)]
pub struct ApiDoc;

/// Serialize the specification. Kept separate from the handler so tests can
/// compare the exact bytes against the committed document.
pub fn document() -> utoipa::openapi::OpenApi {
    ApiDoc::openapi()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn document_covers_the_status_endpoints() {
        let doc = document();
        assert!(doc.paths.paths.contains_key("/api/v1/system/status"));
        assert!(doc.paths.paths.contains_key("/api/v1/update-manifest"));
        assert!(doc.paths.paths.contains_key("/api/v1/release-index"));
    }

    #[test]
    fn system_status_response_is_described() {
        let doc = serde_json::to_value(document()).expect("serializes");
        let ok = &doc["paths"]["/api/v1/system/status"]["get"]["responses"]["200"];
        assert!(
            ok["content"]["application/json"]["schema"]["$ref"]
                .as_str()
                .is_some_and(|r| r.ends_with("/SystemStatus")),
            "the 200 response must reference the SystemStatus schema: {ok}"
        );
    }

    /// The schemas must be generated from the Rust types, not hand-written.
    #[test]
    fn schemas_are_generated_from_the_rust_types() {
        let doc = serde_json::to_value(document()).expect("serializes");
        let schemas = &doc["components"]["schemas"];
        // Sorted: utoipa emits properties in its own order, and the contract is
        // which fields exist, not the order they are listed in.
        let fields = |name: &str| -> Vec<String> {
            schemas[name]["properties"]
                .as_object()
                .map(|map| {
                    let mut keys: Vec<String> = map.keys().cloned().collect();
                    keys.sort();
                    keys
                })
                .unwrap_or_default()
        };
        assert_eq!(fields("SystemStatus"), vec!["status", "version"]);
        assert_eq!(
            fields("UpdateManifest"),
            vec!["sha256", "signature", "url", "version"]
        );
        assert_eq!(fields("ReleaseIndex"), vec!["releases"]);
        assert_eq!(
            fields("ChannelRelease"),
            vec![
                "arch",
                "channel",
                "platform",
                "sha256",
                "signature",
                "url",
                "version"
            ]
        );
    }
}
