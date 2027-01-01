//! meshlet-domain: the core domain layer.
//!
//! Covers the entity constraints of [archive §5–§6](../../docs/review/chatgpt-2026-10-13.md),
//! overlay IPAM and CIDR conflict detection, and the invite token security of
//! [§11.3](../../docs/review/chatgpt-2026-10-13.md). For design decisions, see
//! [ADR-004](../../docs/decisions/adr-004-overlay-ipam.md) /
//! [ADR-006](../../docs/decisions/adr-006-alias-prefix-nat.md) /
//! [ADR-009](../../docs/decisions/adr-009-config-revision-rollback.md).

pub mod auth;
pub mod build;
pub mod coexistence;
pub mod config_state;
pub mod conflict;
pub mod entities;
pub mod networking;
pub mod presence;
pub mod quality;
pub mod refresh;
pub mod segments;
pub mod task;
pub mod tokens;
pub mod totp;
pub mod trust_boundary;

pub use coexistence::{CoexistencePolicy, ProxyTunMode, PROXY_FAKE_IP_PREFIX};

// Module-split step ③: the auth / networking / presence groups are directories
// under `auth::`, `networking::`, `presence::`; the original root module paths
// below keep resolving through these re-exports, so every
// `meshlet_domain::{invites,qr,ipam,egress,peer_routes,cidr,presence,p2p,health}::`
// path (internal and external) is unchanged.
pub use auth::{invites, qr};
pub use build::{
    build_channel, build_compiler, build_time, build_version, highest_version, is_outdated,
    parse_build_version, split_build_version, BuildOrder,
};
pub use cidr::{CidrError, Ipv4Cidr};
pub use config_state::{desired_config_hash, ConfigApplyBackend, ConfigLedger, LedgerError};
pub use conflict::{
    against_existing_routes, alias_alias_overlap, alias_target_mismatch, check_network,
    lan_route_conflicts, overlay_alias_overlap, Conflict, ConflictCode, ConflictKind, RouteSource,
};
pub use entities::{
    select_by_labels, AliasError, AliasMapping, AliasMappingId, ApplyStatus, BootstrapToken,
    BootstrapTokenId, ConfigRevision, DataplaneEvidence, DesiredStateStatus, Device, DeviceError,
    DeviceId, DeviceKey, DeviceRegistration, DeviceRegistry, DeviceStatus, InviteId, LanRoute,
    LanRouteId, Network, NetworkId, NetworkStatus, Platform, RegistryError, ReturnPathMode,
    RevisionError, RouteMode, SegmentGrantId, SegmentId, Timestamp, TranslationMode, UserId,
};
pub use health::{
    arbitrate_path_health, HandshakeEvidence, PathSignals, PathVerdict, ProbeEvidence,
    TrafficEvidence,
};
pub use invites::{generate_token, token_hash, Invite, InviteError};
pub use ipam::{Ipam, IpamError};
pub use networking::{cidr, egress, ipam, peer_routes, relay, relay_set};
pub use p2p::{
    classify_probe, classify_promote_probe, decide_direct_path, decide_direct_path_with_trust,
    direct_peer_allowed_ips, endpoint_candidates, is_lan_reachable, is_private_ip,
    is_trusted_underlay, on_probe, peer_endpoints_for, peer_endpoints_for_with_hosts,
    peer_endpoints_for_with_observed, peer_versions_for, punch_suitability, punch_worth_attempting,
    CandidateOrigin, CandidateOriginEntry, DeviceDirectState, DirectCandidateStatus,
    DirectDecision, DirectEndpointReport, DirectLinkStatus, DirectPeerError, EndpointCandidate,
    EndpointKind, FaceStabilizer, HostInfo, NatMappingBehavior, PeerEndpoints, PeerLinkAction,
    PeerLinkState, PeerVersion, ProbeResult, PublishedService, PunchBudget, PunchCounters,
    PunchEvidence, PunchRound, PunchRoundOutcome, PunchSession, PunchSessionEnd,
    PunchSessionRegistry, PunchSessionSnapshot, PunchSuitability, ServiceDirectory, ServicePeer,
    StunFailure, StunProbeOutcome, DIRECT_HEALTH_WINDOW_SECS, DIRECT_PERSISTENT_KEEPALIVE_SECS,
    DIRECT_PROBE_INTERVAL_SECS, DIRECT_PROMOTE_FRESH_SECS, FACE_SWITCH_CONFIRM_ROUNDS,
    FACE_SWITCH_COOLDOWN_ROUNDS, MAX_OPEN_PUNCH_SESSIONS, MAX_PROMOTE_ATTEMPTS,
    PUNCH_SESSION_TTL_ROUNDS,
};
pub use peer_routes::{
    all_published_routes, client_hub_peer_allowed_ips, hub_device_peers, hub_peer_allowed_ips,
    DevicePeer, PeerRouteError,
};
pub use presence::{
    evaluate, evaluate_with_defaults, Presence, PresenceInput, PresenceSource, PresenceState,
    PresenceThresholds,
};
pub use presence::{health, p2p};
pub use quality::{
    score_path, PathAction, PathEvaluation, PathKind, PathScore, PathSwitchPolicy, QualityDecision,
    QualityWindow, CONFIRM_ROUNDS, IMPROVEMENT_TO_DIRECT_RATIO, MIN_IMPROVEMENT_RATIO,
    SWITCH_COOLDOWN_SECS, SWITCH_TARGET_MAX_LOSS_RATE,
};
pub use refresh::{
    EndpointLedger, RefreshInput, RefreshOutcome, StampedEndpoint, ENDPOINT_TTL_SECS,
};
pub use relay_set::{
    decide_relay, RelayDecision, RelayDescriptor, RelaySet, RelaySetError, RelaySignal,
    RELAY_SWITCH_COOLDOWN_SECS,
};
pub use segments::{
    default_segment_id, validate_device_segment, Segment, SegmentError, SegmentGrant,
    SegmentGrantBuilder, SegmentGrantStatus, SegmentStatus,
};
pub use task::{
    Task, TaskAction, TaskError, TaskEvent, TaskId, TaskOutcome, TaskPayload, TaskState,
};
pub use trust_boundary::{
    converge_revision, decide_local_trust, AutonomyLedger, ControlPlaneEffect,
    ControlPlaneObservation, LocalTrustInputs, RevisionConvergence,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_overlay_is_the_documented_default_not_a_constant() {
        // ADR-004: 10.240.0.0/16 is the suggested default, not a protocol constant —
        // any valid subnet must be able to construct a Network.
        let custom: Ipv4Cidr = "172.30.0.0/16".parse().unwrap();
        let n = Network::new(
            NetworkId("n".into()),
            "custom",
            custom,
            "2026-10-14T08:00:00Z".into(),
        );
        assert_eq!(n.overlay_cidr, custom);
    }
}
