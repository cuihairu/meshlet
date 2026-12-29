//! Tray ⇄ webview transport types.
//!
//! These are the exact shapes returned by the `#[tauri::command]` functions in
//! `apps/tray-app/src-tauri`. They live here rather than in the tray crate so
//! that the producer (Rust) and the consumer (TypeScript, via
//! `src/shared/api-types.ts`) can be checked against one definition instead of
//! two hand-maintained copies.
//!
//! Every type here is `Serialize` (the tray only ever sends them to the
//! webview); `Deserialize` is derived where a test or a file reader needs to
//! parse the same shape back.
//!
//! Field names are the wire contract — the TypeScript mirror uses the same
//! names, so renaming one without the other is a compile error on both sides
//! rather than a silently blank cell in the UI.

use serde::{Deserialize, Serialize};

/// Four-tier status bucket. Serialized lowercase (`online`), matching the class
/// names the settings UI applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StatusTier {
    Online,
    Degraded,
    Error,
    Offline,
}

impl StatusTier {
    /// Map a producer status string to its tier.
    ///
    /// The real producer is the agent's `accessible_name()`: full sentences such
    /// as `Meshlet online` / `Meshlet tunnel only` / `Meshlet tunnel drift` /
    /// `Meshlet offline`. Matching is case-insensitive substring for the phrases,
    /// and exact equality for short words (`up`, `ok`) because substring
    /// matching would swallow `setup` / `lookok`.
    ///
    /// Check order is fixed: Degraded first, then Error, then Online; everything
    /// else is Offline. `offline` does not contain `online`, so those two are
    /// naturally exclusive.
    pub fn from_state(state: &str) -> Self {
        let lower = state.to_lowercase();
        if lower.contains("tunnel only")
            || lower.contains("tunnel_only")
            || lower.contains("tunnel drift")
            || lower.contains("tunnel_drift")
            || lower.contains("degraded")
        {
            return Self::Degraded;
        }
        if lower.contains("error") || lower.contains("failed") {
            return Self::Error;
        }
        if lower.contains("online")
            || lower == "connected"
            || lower == "ready"
            || lower == "up"
            || lower == "ok"
        {
            return Self::Online;
        }
        Self::Offline
    }
}

/// One structured status line from the agent (machine-readable key + value).
///
/// Used to display a compound state sentence as separate, scannable rows
/// (device/IP, overall state, control channel, data plane, traffic route).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusDetailView {
    /// Stable key: `device` | `state` | `control` | `data_plane` | `route`.
    #[serde(default)]
    pub key: String,
    /// Machine value (localized by the UI/CLI), or raw text for `device`.
    #[serde(default)]
    pub value: String,
    /// `Some(true)` = healthy, `Some(false)` = fault, `None` = neutral.
    #[serde(default)]
    pub ok: Option<bool>,
}

/// `get_status` — the agent's live status document plus fields the tray adds.
///
/// `state` and `tooltip` come from the agent's live status cache over local IPC,
/// or from `status.json` when the agent is unreachable; `tier`, `source` and
/// `agent_running` are computed by the tray so the UI never re-implements the
/// classification, the provenance label, or the service liveness verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReport {
    /// Producer state sentence, e.g. `Meshlet online`. Absent in a malformed
    /// status file, hence the `unknown` default rather than an empty string.
    #[serde(default = "unknown_state")]
    pub state: String,
    /// Human-readable one-liner the tray tooltip shows.
    #[serde(default)]
    pub tooltip: String,
    /// Structured breakdown of the compound `tooltip` sentence.
    #[serde(default)]
    pub details: Vec<StatusDetailView>,
    /// Bucket for this report, derived from `state`.
    pub tier: StatusTier,
    /// Where the reading came from: the agent socket, or files on disk.
    pub source: StatusSource,
    /// Whether the agent answered local IPC: `false` means the agent service
    /// is down (or too old to expose a socket), so any state/tooltip from disk
    /// is stale and the tray must show an offline verdict.
    #[serde(default)]
    pub agent_running: bool,
}

fn unknown_state() -> String {
    "unknown".to_string()
}

/// Which channel produced a status/config/peer reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusSource {
    /// Answered by the running agent over local IPC.
    Socket,
    /// Read from the state files (the agent is stopped or unreachable).
    Files,
    /// Peer fallback: read directly from the WireGuardNT driver (the tray
    /// backend's `wg_peer_diagnostics_sync`, no `wg.exe`) because the socket
    /// failed. The variant name stays `wireguard` for wire compatibility.
    Wireguard,
    /// Not recorded.
    Unknown,
}

/// `get_config` — the subset of `agent.toml` the settings window edits.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigView {
    #[serde(default)]
    pub server_url: String,
    #[serde(default)]
    pub device_name: String,
    #[serde(default)]
    pub hub_endpoint: String,
    /// `[dataplane] tunnel_backend` as written in the file; empty = absent, in
    /// which case the agent's default (`service`) is what actually runs (the
    /// panel shows that effective value via `get_tunnel_backend`).
    #[serde(default)]
    pub tunnel_backend: String,
    /// `[ssh_config_sync] enabled`; `None` = section absent → the agent default
    /// (`false`, SSH sync off).
    #[serde(default)]
    pub ssh_config_sync_enabled: Option<bool>,
    /// `[ssh_config_sync] manage_include`; `None` = section absent → `false`.
    #[serde(default)]
    pub ssh_config_sync_manage_include: Option<bool>,
    /// `[dataplane.direct_connect] enabled`; `None` = key absent → the agent
    /// default applies (`true`, direct connect on).
    #[serde(default)]
    pub direct_connect_enabled: Option<bool>,
    /// `[dataplane.direct_connect] listen_port`; `None` = absent → default
    /// `51820`.
    #[serde(default)]
    pub direct_connect_listen_port: Option<u16>,
    /// `[dataplane.direct_connect] lan_discovery`; `None` = absent → default
    /// `false` (no UDP neighbour discovery).
    #[serde(default)]
    pub direct_connect_lan_discovery: Option<bool>,
    /// `[dataplane.egress] active_backup` interface names; `None` = key absent,
    /// `Some([])` = explicitly empty (feature off).
    #[serde(default)]
    pub egress_active_backup: Option<Vec<String>>,
    /// `[dataplane.egress] metered` names (subset of `active_backup`).
    #[serde(default)]
    pub egress_metered: Option<Vec<String>>,
    /// `[mcp] enabled`; `None` = absent → default `false` (no loopback
    /// listener).
    #[serde(default)]
    pub mcp_enabled: Option<bool>,
    /// `[mcp] port`; `None` = absent → default `0` (random port).
    #[serde(default)]
    pub mcp_port: Option<u16>,
    /// `[upgrade] enabled`; `None` = absent → default `false`.
    #[serde(default)]
    pub upgrade_enabled: Option<bool>,
    /// `[upgrade] check_interval_secs`; `None` = absent → default `86400`.
    #[serde(default)]
    pub upgrade_check_interval_secs: Option<u64>,
    /// `[upgrade] proxy`; `None` = absent → the agent falls back to
    /// `HTTP_PROXY`/`HTTPS_PROXY` env. Update traffic only (release index +
    /// payload download); the hub control plane stays direct.
    #[serde(default)]
    pub upgrade_proxy: Option<String>,
    /// `[tray] notifications`; `None` = absent → default `false`.
    #[serde(default)]
    pub tray_notifications: Option<bool>,
    /// `[tray] status_notifier_item`; `None` = absent → default `false`.
    #[serde(default)]
    pub tray_status_notifier_item: Option<bool>,
}

/// `get_ssh_sync_status` — the agent's `{state_dir}/ssh-sync.json` projected
/// for display; `None` when the file does not exist yet (agent never ran a
/// sync round, or the switch has always been off).
///
/// The wire shape is owned by the agent's `ssh_sync::SyncStatus`; this mirror
/// keeps only what the panel renders, and every field degrades gracefully when
/// an older/newer agent writes something unexpected — the panel must never
/// fail to open because a status field moved.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshSyncStatusView {
    /// Whether the sync ran with the switch on for this round.
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub manage_include: bool,
    /// Raw `include_state` value (`off` / `present` / `managed` /
    /// `manual_required`), shown verbatim when unknown.
    #[serde(default)]
    pub include_state: String,
    /// Fragment path of the first target home (display text).
    #[serde(default)]
    pub fragment_path: String,
    /// Number of hosts in the last synced table.
    #[serde(default)]
    pub host_count: usize,
    /// Last sync error, if any.
    #[serde(default)]
    pub last_error: Option<String>,
}

/// One WireGuard peer as the tray reports it.
///
/// Distinct from `meshlet_netdriver::WgPeerDiagnostic`: that one is the raw
/// diagnostics reading (full public key, u64 counters), while this is the
/// display-oriented peer row the popup and settings table render (shortened
/// key, connection verdict already decided).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRow {
    /// Public key, truncated for display (`ABCDEFGHIJ012345…`).
    pub public_key: String,
    /// `ip:port`; empty when not configured.
    pub endpoint: String,
    /// Comma-separated AllowedIPs CIDR list.
    pub allowed_ips: String,
    /// Most recent handshake, Unix seconds; 0 = never.
    pub last_handshake: u64,
    /// Cumulative received bytes.
    pub rx_bytes: u64,
    /// Cumulative sent bytes.
    pub tx_bytes: u64,
    /// Handshake freshness verdict (a recent handshake means the link is up).
    pub connected: bool,
}

/// `get_peers` — peer rows plus the provenance and collection time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeersReport {
    pub peers: Vec<PeerRow>,
    pub source: StatusSource,
    /// Collection time, Unix seconds.
    pub collected_at_secs: u64,
}

/// Build version of one node, as reported by the hub.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeVersion {
    pub device_id: String,
    pub name: String,
    /// `None` = the node reported no version (an older agent, or one that has
    /// not heartbeated since the hub restarted).
    #[serde(default)]
    pub agent_version: Option<String>,
    /// `true` only when a reported version sorts below the highest version.
    pub outdated: bool,
}

/// `get_versions` — the hub, this node, and every other node.
///
/// This is the file/agent shape written by `apps/agent/src/agent/versions.rs`;
/// the tray passes it through unchanged so one definition covers both sides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionsSnapshot {
    /// When this snapshot last changed (RFC 3339). The file is rewritten only
    /// when something in it changes, so this is not "last checked".
    pub updated_at: String,
    pub self_name: String,
    pub self_version: String,
    /// Empty = the hub reported no version (a hub older than this agent).
    #[serde(default)]
    pub server_version: String,
    /// The highest version among the hub, this node and every peer.
    pub latest_version: String,
    pub server_outdated: bool,
    pub self_outdated: bool,
    /// The other nodes of this network, in the hub's order (sorted by name).
    #[serde(default)]
    pub peers: Vec<NodeVersion>,
}

/// One service advertised by a peer node (wire-compatible with `meshlet_domain::PublishedService`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedServiceView {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default = "default_tcp")]
    pub protocol: String,
    #[serde(default)]
    pub launch: String,
    #[serde(default)]
    pub allow_ips: Vec<String>,
}

fn default_tcp() -> String {
    "tcp".into()
}

/// Peer OS identity and published services (wire-compatible with `meshlet_domain::HostInfo`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostInfoView {
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub os_version: String,
    #[serde(default)]
    pub services: Vec<PublishedServiceView>,
}

/// One local service registration in the tray's "published services" view.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServicePublishView {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default = "default_tcp")]
    pub protocol: String,
    #[serde(default)]
    pub launch: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub allow_ips: Vec<String>,
    #[serde(default)]
    pub listening: bool,
    #[serde(default)]
    pub advertised: bool,
}

/// `host_info` / `refresh_host_info` — local OS identity and published services.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostInfoSnapshotView {
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub os_version: String,
    #[serde(default)]
    pub services: Vec<ServicePublishView>,
    #[serde(default)]
    pub reported_at_ms: Option<u64>,
}

/// `get_direct_peers` — one `direct-peers.json` entry: a server-side direct
/// candidate plus the current link state.
///
/// `mode` is `p2p_direct` (link up), `direct_pending` (endpoint dispatched,
/// awaiting handshake) or `hub_relay` (no feasible direct path; relayed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectPeerView {
    /// The peer's device name (old servers leave it empty).
    #[serde(default)]
    pub name: String,
    /// The peer's device id. `#[serde(default)]` because old files lack it; an
    /// empty value is normal, not an anomaly.
    #[serde(default)]
    pub device_id: String,
    /// The peer's overlay address.
    pub virtual_ipv4: String,
    /// The peer's wg public key.
    pub public_key: String,
    pub mode: String,
    /// Measured RTT of the most recent direct path, in milliseconds. `None`
    /// when unmeasured.
    #[serde(default)]
    pub rtt_ms: Option<u64>,
    /// Where the RTT reading comes from (`overlay` / `endpoint` /
    /// `unreachable`); `None` for unmeasured or old agents.
    #[serde(default)]
    pub rtt_source: Option<String>,
    /// The current direct endpoint (`ip:port`); empty when unestablished.
    #[serde(default)]
    pub endpoint: String,
    /// Most recent handshake, Unix seconds. `None` = no handshake yet.
    #[serde(default)]
    pub last_handshake_at: Option<u64>,
    /// Peer OS / version / published services registered with the hub.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_info: Option<HostInfoView>,
}

/// `get_commands` — one CLI command entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandEntry {
    /// Invocation without the binary prefix, e.g. `agent diag`.
    pub name: String,
    /// Group key: `connection` | `diagnostics` | `config` | `service`.
    pub group: String,
    /// One-line purpose.
    pub summary: String,
    /// Extra argument tokens, e.g. `["--peers"]`; empty = bare command.
    #[serde(default)]
    pub args: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier_maps_real_producer_strings() {
        assert_eq!(StatusTier::from_state("Meshlet online"), StatusTier::Online);
        assert_eq!(
            StatusTier::from_state("Meshlet tunnel only"),
            StatusTier::Degraded
        );
        assert_eq!(
            StatusTier::from_state("Meshlet tunnel drift"),
            StatusTier::Degraded
        );
        assert_eq!(
            StatusTier::from_state("Meshlet offline"),
            StatusTier::Offline
        );
        assert_eq!(StatusTier::from_state("meshlet ONLINE"), StatusTier::Online);
    }

    #[test]
    fn tier_maps_snake_case_and_short_words() {
        assert_eq!(StatusTier::from_state("online"), StatusTier::Online);
        assert_eq!(StatusTier::from_state("tunnel_only"), StatusTier::Degraded);
        assert_eq!(StatusTier::from_state("degraded"), StatusTier::Degraded);
        assert_eq!(StatusTier::from_state("error"), StatusTier::Error);
        assert_eq!(StatusTier::from_state("failed"), StatusTier::Error);
        assert_eq!(StatusTier::from_state("disconnected"), StatusTier::Offline);
        // Short words must not match as substrings.
        assert_eq!(StatusTier::from_state("setup"), StatusTier::Offline);
        assert_eq!(StatusTier::from_state("lookok"), StatusTier::Offline);
        assert_eq!(StatusTier::from_state(""), StatusTier::Offline);
    }

    #[test]
    fn tier_serializes_lowercase() {
        assert_eq!(
            serde_json::to_value(StatusTier::Online).unwrap(),
            serde_json::json!("online")
        );
        assert_eq!(
            serde_json::to_value(StatusTier::Degraded).unwrap(),
            serde_json::json!("degraded")
        );
    }

    /// A malformed/partial status document must still deserialize: the UI shows
    /// `unknown` rather than failing the whole command.
    #[test]
    fn status_report_tolerates_missing_fields() {
        let report: StatusReport =
            serde_json::from_str(r#"{"tier":"offline","source":"files"}"#).unwrap();
        assert_eq!(report.state, "unknown");
        assert_eq!(report.tooltip, "");
    }

    /// Old `direct-peers.json` files predate `device_id` / `rtt_ms` /
    /// `last_handshake_at`; they must keep decoding.
    #[test]
    fn direct_peer_decodes_legacy_file() {
        let legacy = r#"{
            "name": "node-a",
            "virtual_ipv4": "10.240.0.9",
            "public_key": "KEY",
            "mode": "hub_relay",
            "endpoint": ""
        }"#;
        let peer: DirectPeerView = serde_json::from_str(legacy).unwrap();
        assert_eq!(peer.device_id, "");
        assert_eq!(peer.rtt_ms, None);
        assert_eq!(peer.last_handshake_at, None);
    }

    #[test]
    fn versions_snapshot_roundtrips() {
        let snapshot = VersionsSnapshot {
            updated_at: "2026-12-10T00:00:00Z".into(),
            self_name: "node-a".into(),
            self_version: "0.1.0".into(),
            server_version: "0.1.0".into(),
            latest_version: "0.1.0".into(),
            server_outdated: false,
            self_outdated: false,
            peers: Vec::new(),
        };
        let json = serde_json::to_string(&snapshot).unwrap();
        let back: VersionsSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(back, snapshot);
    }
}
