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
// ADR-015 A3: the full-tunnel physical pin's pure plan layer — the agent
// keys its hard gate on `physical_pin::plan_is_full_tunnel` (the one test
// that defines "full tunnel" for the pin, its sweep and the gate alike).
pub use meshlet_netdriver::physical_pin;

pub use meshlet_netdriver::classify_netcheck;
pub use meshlet_netdriver::netcheck::{
    Finding, NetCheckReport, NetCheckVerdict, Overall, ProbeOutcomes, Severity,
};

pub use meshlet_netdriver::plan::{
    apply_active_relay_to_peers, derive_tunnel_mtu, ApplyResult, ConfigRevisionRef, DevicePlan,
    NetworkSnapshot, PeerConfig, PeerObserved, RouteConfig, SshConfigPlan, SshHostConfig,
    TunnelConfig, DEFAULT_TUNNEL_MTU, HUB_KEEPALIVE_SECS, WG_TUNNEL_OVERHEAD_BYTES,
};
#[cfg(target_os = "windows")]
pub(crate) use meshlet_netdriver::reconcile::device_plan_matches;
// The Windows handshake-age and dump-column readers were replaced by the
// wireguard-nt driver read (windows/wireguard.rs); the re-exported parsers
// remain available for external callers but are no longer used in-crate.
pub use meshlet_netdriver::reconcile::{parse_wg_dump_listen_port, parse_wg_dump_local_public_key};
pub use meshlet_netdriver::types::{InterfaceDiagnostic, NetworkDiagnostics, WgPeerDiagnostic};
pub use meshlet_netdriver::NetworkError;
pub use meshlet_netdriver::{
    assess_link, classify_media, detect_tunnels, is_proxy_tun, parse_wifi_interfaces, DefaultRoute,
    InterfaceErrorCounters, InterfaceMedia, LinkAssessment, LinkDiagnostics, MediaType, WifiLink,
};

pub use meshlet_netdriver::NetworkBackend;

pub mod diag;
pub mod dial;
pub mod iface;
pub mod netcheck_probe;
pub mod probe;
pub mod ssh_alias;
pub mod stun;
pub mod windows_acl;
pub mod windows_cleanup;
pub mod windows_console;
pub mod windows_elevation;
pub mod windows_firewall;
/// Batch 4 COM faces: the network category (Network List Manager) and the
/// firewall rule store (`INetFwPolicy2`) read/write — the in-process twin
/// of the netsh/PowerShell spawns. Pure constants/specs/parsers compile
/// anywhere; the exec submodule is `#[cfg(windows)]` (the `windows` crate
/// dependency is Windows-only).
pub mod windows_firewall_com;
#[cfg(windows)]
pub mod windows_icmp;
pub mod windows_privilege;
pub mod windows_probe;
pub mod windows_routes;
pub mod windows_service;
pub mod windows_tunnel;
pub mod windows_wireguard_nt;
#[cfg(windows)]
pub mod windows_wlan;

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

/// Windows: probe the managed WireGuard tunnel name from the running tunnel service
/// (`WireGuardTunnel$<name>`), the same source of truth the backend uses in the service
/// model. CLI diagnostics used to fall back to the backend default `meshlet`, which never
/// matches the installed `wg-meshlet`; peers then read as empty and were misreported as
/// "requires administrator" (observed 2026-12-09 on `meshlet peers`). The pure parsers
/// [first_managed_tunnel_name] / [tunnel_name_from_service] are unit-tested so the naming
/// convention cannot drift.
///
/// The enumeration was `sc query type= service` until 2026-12-11 (batch ①: the SCM exec
/// layer switched to the `windows-service` library) and is now an in-process
/// `EnumServicesStatusExW` read — no child process, no active-code-page decode. The
/// documented `sc query` defaults this replaced were `state= active` (running services
/// only) and `type= own`; the API read lists `SERVICE_WIN32` (own|share) + `SERVICE_ACTIVE`,
/// a superset, so no verdict changes (`tunnel_name_from_service` only accepts the managed
/// `WireGuardTunnel$<name>` convention either way). Never pass a `state=` filter through
/// any channel: this Windows build rejects `state= running` outright ("Invalid state=
/// field", exit 87), which once made this function always return None (see the test below).
#[cfg(target_os = "windows")]
pub fn detect_wireguard_interface() -> Option<String> {
    let names = crate::windows_service::exec::active_service_names()?;
    first_managed_tunnel_name(names.iter().map(String::as_str))
}

/// Pure: the first managed `WireGuardTunnel$<name>` among service names, in enumeration
/// order; unrelated services are skipped. Returns `None` when no managed tunnel is listed.
#[cfg(target_os = "windows")]
pub(crate) fn first_managed_tunnel_name<'a>(
    names: impl IntoIterator<Item = &'a str>,
) -> Option<String> {
    names.into_iter().find_map(tunnel_name_from_service)
}

/// Pure: `WireGuardTunnel$<name>` -> `Some(name)`; any other string -> `None`.
#[cfg(target_os = "windows")]
pub(crate) fn tunnel_name_from_service(service_name: &str) -> Option<String> {
    service_name
        .strip_prefix("WireGuardTunnel$")
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_string)
}

/// Non-Windows, non-Linux platforms have no local WireGuard interface probe for now
/// (boringtun / third-party overlays enumerate through their own backend).
#[cfg(all(not(target_os = "linux"), not(target_os = "windows")))]
pub fn detect_wireguard_interface() -> Option<String> {
    None
}

#[cfg(all(test, target_os = "windows"))]
mod windows_detect_tests {
    use super::{first_managed_tunnel_name, tunnel_name_from_service};

    /// The tunnel probe must never filter the enumeration by state.
    ///
    /// The historical `sc query type= service state= running` failed with
    /// "Invalid state= field" (exit 87) on the shipping Windows build, which
    /// made `detect_wireguard_interface()` return `None` on every machine.
    /// Callers then fell back to the literal `wg0` while the real tunnel is
    /// `wg-meshlet`, so the wg section read as empty and was reported as
    /// "requires administrator".
    ///
    /// This pins the argument list at the source level because the failure is a
    /// silent `output.status.success() == false`, not a parse error a pure test
    /// could observe. The 2026-12-11 library switch (`EnumServicesStatusExW`)
    /// has no `state=` argument at all; the guard stays so a reintroduced
    /// `sc query` channel can never regress to filtering.
    #[test]
    fn sc_query_does_not_filter_by_state() {
        let source = include_str!("lib.rs");
        // Only the production half: this test's own text mentions the offending
        // argument, and `include_str!` sees it.
        let production = source
            .split("#[cfg(all(test, target_os = \"windows\"))]")
            .next()
            .expect("lib.rs has production code before its test module");
        assert!(
            !production.contains(r#""state=""#),
            "`sc query` must not filter by state: this Windows build rejects \
             `state= running` with exit 87, which silently disabled tunnel detection"
        );
    }

    #[test]
    fn tunnel_name_from_service_extracts_managed_name() {
        assert_eq!(
            tunnel_name_from_service("WireGuardTunnel$wg-meshlet"),
            Some("wg-meshlet".to_string())
        );
        assert_eq!(
            tunnel_name_from_service("WireGuardTunnel$meshlet"),
            Some("meshlet".to_string())
        );
        assert_eq!(tunnel_name_from_service("WireGuardTunnel$"), None);
        assert_eq!(tunnel_name_from_service("WireGuardTunnel"), None);
        assert_eq!(tunnel_name_from_service("Dnscache"), None);
    }

    /// Enumeration order decides (first managed wins), unrelated services are
    /// skipped, and no managed name yields None — same verdict the `sc query`
    /// text parser gave before the library switch.
    #[test]
    fn first_managed_tunnel_name_picks_first_managed_service() {
        let names = [
            "Dnscache",
            "WireGuardTunnel$wg-meshlet",
            "WireGuardTunnel$meshlet",
        ];
        assert_eq!(
            first_managed_tunnel_name(names.iter().copied()),
            Some("wg-meshlet".to_string())
        );
        assert_eq!(first_managed_tunnel_name(["Dnscache"]), None);
        assert_eq!(first_managed_tunnel_name(std::iter::empty()), None);
    }
}
