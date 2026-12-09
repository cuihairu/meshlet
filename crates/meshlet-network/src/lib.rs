//! meshlet-network: the strategy/orchestration layer (module-split step ②, 2026-12-05):
//! dial, probe, diag, SSH alias, and the Windows dataplane planning cluster. The
//! platform drivers (Linux / macOS), the unified `NetworkBackend` abstraction, the
//! plan/error/types contracts, NAT planning and wg parsing/reconciliation live in
//! **meshlet-netdriver** and are re-exported here unchanged, so every
//! `meshlet_network::*` path keeps resolving.
//!
//! Dependency direction: meshlet-network → meshlet-netdriver → meshlet-domain,
//! strictly one-way.
//!
//! [windows_routes](windows_routes) / [windows_firewall](windows_firewall) / [windows_service](windows_service) /
//! [windows_tunnel](windows_tunnel) are the **planning layer** of the Windows dataplane (ADR-008):
//! command argument construction, parsing, and failure-text classification, unit-tested green on
//! Linux; the `#[cfg(windows)]` execution layer only calls the planning layer. The route/firewall/
//! service execution layers are verified on real machines (2026-10-16 CI runner en-US;
//! 2026-10-26 Chinese Windows Server); tunnel execution primitives are delivered, but the full
//! lifecycle after WireGuardNT driver install is still unverified on real machines (see the
//! [windows_tunnel] module docs). Windows is not wired in as [SystemBackend] until full acceptance.
//!
//! [DevicePlan] is the **structured configuration object** from server → agent (§16.4): the agent only
//! consumes typed tunnel/route/NAT plans and never executes arbitrary shell commands handed down by the server.

// Facade: plan/error/types/reconcile moved to meshlet-netdriver; doctor/keys/
// nat/netcheck were public modules and stay public through the re-export.
pub use meshlet_netdriver::{doctor, keys, nat, netcheck};

pub use meshlet_netdriver::classify_netcheck;
pub use meshlet_netdriver::netcheck::{
    Finding, NetCheckReport, NetCheckVerdict, Overall, ProbeOutcomes, Severity,
};

pub use meshlet_netdriver::plan::{
    derive_tunnel_mtu, ApplyResult, ConfigRevisionRef, DevicePlan, NetworkSnapshot, PeerConfig,
    PeerObserved, RouteConfig, SshConfigPlan, SshHostConfig, TunnelConfig, DEFAULT_TUNNEL_MTU,
    HUB_KEEPALIVE_SECS, WG_TUNNEL_OVERHEAD_BYTES,
};
#[cfg(target_os = "windows")]
pub(crate) use meshlet_netdriver::reconcile::device_plan_matches;
#[cfg(target_os = "windows")]
pub(crate) use meshlet_netdriver::reconcile::parse_handshake_ages;
pub use meshlet_netdriver::reconcile::{parse_wg_dump_listen_port, parse_wg_dump_local_public_key};
pub use meshlet_netdriver::types::{InterfaceDiagnostic, NetworkDiagnostics, WgPeerDiagnostic};
pub use meshlet_netdriver::NetworkError;
pub use meshlet_netdriver::{
    assess_link, classify_media, detect_tunnels, parse_wifi_interfaces, DefaultRoute,
    InterfaceErrorCounters, InterfaceMedia, LinkAssessment, LinkDiagnostics, MediaType, WifiLink,
};

pub use meshlet_netdriver::NetworkBackend;

pub mod diag;
pub mod dial;
pub mod netcheck_probe;
pub mod probe;
pub mod ssh_alias;
pub mod stun;
pub mod windows_cleanup;
pub mod windows_console;
pub mod windows_elevation;
pub mod windows_firewall;
pub mod windows_probe;
pub mod windows_routes;
pub mod windows_service;
pub mod windows_tunnel;
pub mod windows_wireguard_nt;

#[cfg(target_os = "windows")]
pub mod windows;

// The Linux driver moved to meshlet-netdriver; the probe layer calls
// `crate::linux::run_ping_rtt`, so the module name stays importable here.
#[cfg(target_os = "linux")]
pub use meshlet_netdriver::linux;

/// Platform default backend (Windows): the real Windows backend ([windows] module; ADR-008
/// tunnel-only v1 wired in; NAT-bearing plans are explicitly rejected, never silently pretended to work).
#[cfg(target_os = "windows")]
pub type SystemBackend = windows::WindowsNetworkBackend;

/// Platform default backend (all other platforms): from meshlet-netdriver — the real kernel
/// backend on Linux (ADR-007), the macOS dispatch on macOS, the explicit placeholder elsewhere.
#[cfg(not(target_os = "windows"))]
pub use meshlet_netdriver::SystemBackend;

/// Probe the local WireGuard-type interface name (first hit of `ip -o link show type wireguard`).
///
/// Neither the CLI nor MCP has a hardcoded source for the "managed interface name" — when the
/// config says `wg0` but the real machine named it `wg-mlt`, reading by the default name comes up
/// empty (this is how the `diag` wg section stayed `(not collected)` for so long). Probe by link
/// type at runtime; return `None` when it cannot be read and let the caller fall back to the default.
#[cfg(target_os = "linux")]
pub fn detect_wireguard_interface() -> Option<String> {
    let out = std::process::Command::new("ip")
        .args(["-o", "link", "show", "type", "wireguard"])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let name = fields.get(1)?.trim_end_matches(':');
            (!name.is_empty()).then(|| name.to_string())
        })
        .next()
}

/// Non-Linux platforms have no equivalent probe for now (wireguard-nt / boringtun enumerate interfaces through their own backend).
#[cfg(not(target_os = "linux"))]
pub fn detect_wireguard_interface() -> Option<String> {
    None
}
