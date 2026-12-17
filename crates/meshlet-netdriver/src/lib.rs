//! meshlet-netdriver: the unified `NetworkBackend` abstraction and the Linux /
//! macOS platform drivers (module-split step ②, 2026-12-05 — sunk out of
//! meshlet-network, which keeps the strategy/orchestration layer: dial, probe,
//! diag, doctor-facing policy and the Windows planning cluster).
//!
//! The Linux implementation lives in the [linux] module (running `ip` / `wg` / `iptables`
//! commands under control; ADR-007's degraded path landed first, and the path has been verified on
//! real machines via netns integration tests). The macOS backend dispatches to
//! `mac-boringtun` ([macos_wireguard_bt]) or the placeholder system backend.
//!
//! Dependency direction: meshlet-network → **meshlet-netdriver** → meshlet-domain,
//! strictly one-way (this crate never depends on meshlet-network).
//!
//! Note: native `async fn` traits are used (Rust 1.75+). Native async traits do not yet support
//! `dyn` dispatch; if object safety is needed later, evaluate `async-trait` (the archive §15.1 reserves this decision point).
//!
//! The [nat](nat) module is a pure **planning** layer (§9.4–§9.5): it deterministically derives the
//! gateway-side NAT rules from Alias mappings; execution follows dataplane wiring (ADR-007).

// Grouped by responsibility: plan types (plan) / errors (error) / pure parsing and
// reconciliation (reconcile) / diagnostics carriers (types) / platform drivers
// (linux, macos) / explicit placeholder (unsupported). This file keeps the
// module declarations, the full re-exports, the platform default backend alias,
// and the NetworkBackend trait.
pub mod error;
pub mod link;
pub mod plan;
pub mod reconcile;
pub mod types;

pub use error::NetworkError;
pub use link::{
    assess_link, classify_media, detect_tunnels, is_proxy_tun, parse_default_routes_from_ip_route,
    parse_wifi_interfaces, DefaultRoute, InterfaceErrorCounters, InterfaceMedia, LinkAssessment,
    LinkDiagnostics, MediaType, WifiLink,
};
pub use plan::{
    apply_active_relay_to_peers, derive_tunnel_mtu, ApplyResult, ConfigRevisionRef, DevicePlan,
    NetworkSnapshot, PeerConfig, PeerObserved, RouteConfig, SshConfigPlan, SshHostConfig,
    TunnelConfig, DEFAULT_TUNNEL_MTU, HUB_KEEPALIVE_SECS, WG_TUNNEL_OVERHEAD_BYTES,
};
pub use reconcile::{
    device_plan_matches, parse_handshake_ages, parse_wg_dump_listen_port,
    parse_wg_dump_local_public_key,
};
pub use types::{InterfaceDiagnostic, NetworkDiagnostics, WgPeerDiagnostic};

pub mod doctor;
pub mod keys;
pub mod nat;
pub mod netcheck;
pub mod physical_pin;

pub use netcheck::{
    classify as classify_netcheck, physical_default_route, Finding, NetCheckVerdict, Overall,
    ProbeOutcomes, Severity,
};

pub mod macos;
pub mod macos_dns;
pub mod macos_privileges;
pub mod macos_wireguard_bt;

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub mod unsupported;

/// Platform default backend: on Linux this is the real kernel backend ([linux] module, ADR-007).
///
/// Callers always construct through this alias (`SystemBackend::new()` + `with_*` assembly); platform
/// differences converge here — on Linux it really executes.
#[cfg(target_os = "linux")]
pub type SystemBackend = linux::LinuxNetworkBackend;

/// Platform default backend (macOS): [macos::system::MacSystemBackend] — a placeholder by
/// default (behavior identical to the old [unsupported] placeholder) + `mac-boringtun`
/// dataplane dispatch (③-C wiring; zero behavior change when `tunnel_backend` is not selected).
#[cfg(target_os = "macos")]
pub type SystemBackend = macos::system::MacSystemBackend;

/// Platform default backend (all other platforms): the [unsupported] module's explicit placeholder;
/// every dataplane operation fails visibly (`NetworkError::Unsupported`), never silently pretending to work.
#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
pub type SystemBackend = unsupported::UnsupportedBackend;

/// The unified network backend abstraction: inspect → apply → rollback.
///
/// A native async fn inside a trait cannot declare `Send` bounds; here we use RPITIT + `Send`
/// (Rust 1.75+) so the futures can later be passed safely between axum handlers and
/// `spawn_blocking`, without pulling in the `async-trait` macro dependency.
pub trait NetworkBackend {
    fn inspect<'s>(
        &'s self,
    ) -> impl std::future::Future<Output = Result<NetworkSnapshot, NetworkError>> + Send + 's;

    fn apply_tunnel<'s>(
        &'s self,
        config: TunnelConfig,
    ) -> impl std::future::Future<Output = Result<ApplyResult, NetworkError>> + Send + 's;

    fn apply_routes<'s>(
        &'s mut self,
        routes: Vec<RouteConfig>,
    ) -> impl std::future::Future<Output = Result<ApplyResult, NetworkError>> + Send + 's;

    /// Push NAT rules at the gateway side (planning-layer [nat::NatRule] rendered and executed).
    /// Rules carry the `meshlet alias {id}` ownership comment (§12.6), and [NetworkBackend::remove_nat]
    /// removes them exactly by that comment.
    fn apply_nat<'s>(
        &'s self,
        rules: Vec<nat::NatRule>,
        gateway_lan_addr: std::net::Ipv4Addr,
    ) -> impl std::future::Future<Output = Result<ApplyResult, NetworkError>> + Send + 's;

    /// Remove the NAT rules owned by `owner` (e.g. `meshlet alias al-1`) by their ownership comment;
    /// only rules carrying that comment are touched, and the user's own rules are never rewritten (ADR-007).
    fn remove_nat<'s>(
        &'s self,
        owner: &'s str,
    ) -> impl std::future::Future<Output = Result<ApplyResult, NetworkError>> + Send + 's;

    /// Rollback may only touch Meshlet-owned objects (§10.3).
    fn rollback<'s>(
        &'s self,
        revision: ConfigRevisionRef,
    ) -> impl std::future::Future<Output = Result<ApplyResult, NetworkError>> + Send + 's;

    /// AGENT-ISO-1: **self-healing** isolation of foreign overlays (ZeroTier-like).
    ///
    /// Unlike interfaces such as [`NetworkBackend::apply_tunnel`] that only run when something
    /// changed, this method **must run on every reconcile round**: isolation rules can be flushed
    /// externally, and there is a startup race between the managed tunnel and a foreign overlay
    /// (measured on 2026-11-23: zerotier's ExecStartPost ran 0.7s before wg-mlt came up and the
    /// whole rule batch was lost → the two tunnels became each other's path with 185:1 recursive
    /// encapsulation). Hooking only into apply misses the rounds with no plan change, and lost
    /// rules never come back.
    ///
    /// Default is a no-op (platforms with no foreign overlay to isolate); the Linux implementation
    /// idempotently re-adds the iptables rules. Failures are logged by the caller — isolation is
    /// hardening, not a dataplane prerequisite, and tunnels must not be interrupted over it
    /// (the `diag` / `doctor` surfaces report it as FAIL).
    fn ensure_overlay_isolation(&self) -> Result<(), NetworkError> {
        Ok(())
    }

    /// ADR-015 A3: **self-healing** full-tunnel physical pin.
    ///
    /// When the plan carries a managed `0.0.0.0/0`, the hub endpoint /32 and
    /// this host's DNS resolvers /32 are pinned onto the physical egress so
    /// the default route can never capture the handshake or the resolver path
    /// ([`physical_pin`] holds the pure plan; the endpoint host and the
    /// resolver list are agent-side facts the server never knows). Without a
    /// default in the plan, the pins an earlier full-tunnel round installed
    /// are swept — turning the switch off leaves no owned object behind.
    ///
    /// Same every-round self-healing contract as
    /// [NetworkBackend::ensure_overlay_isolation]: a lost pin comes back next
    /// round (external flushes and reboots are legitimate states), and the
    /// caller decides how a failure surfaces — with the switch on a pin
    /// failure is a **hard gate** (ADR-015: without the pin the /0
    /// black-holes the handshake and the agent loses the ability to undo the
    /// change remotely), with it off only a hygiene sweep runs and a failure
    /// is logged. The default implementation refuses the switched-on case
    /// (platforms that never install pins have nothing to sweep).
    fn ensure_physical_pins(&self, plan: &DevicePlan) -> Result<(), NetworkError> {
        if physical_pin::plan_is_full_tunnel(&plan.routes) {
            return Err(NetworkError::Unsupported(
                "full-tunnel physical pin has no platform backend yet".to_string(),
            ));
        }
        Ok(())
    }

    /// AGENT-DOC-1: coexistence health check for foreign overlays (see [crate::doctor]).
    ///
    /// By default returns [crate::doctor::unsupported_report] — on unimplemented platforms every
    /// item is `not_assessed` and it **never returns PASS** (§7.5: "not implemented" ≠ "checked and fine").
    /// The Linux backend overrides this with real collection.
    fn doctor(&self) -> crate::doctor::DoctorReport {
        crate::doctor::unsupported_report()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Proves the trait can be implemented and dispatched generically (the §15.1 concept interface, realized).
    struct DummyBackend;

    impl NetworkBackend for DummyBackend {
        async fn inspect(&self) -> Result<NetworkSnapshot, NetworkError> {
            Ok(NetworkSnapshot {
                tunnel_exists: true,
                forwarding_enabled: Some(true),
                peers: vec![
                    PeerObserved {
                        public_key: format!("{}=", "A".repeat(43)),
                        allowed_ips: vec!["10.240.0.2/32".parse().unwrap()],
                    },
                    PeerObserved {
                        public_key: format!("{}=", "B".repeat(43)),
                        allowed_ips: vec!["10.240.0.0/16".parse().unwrap()],
                    },
                ],
                installed_routes: vec!["10.240.0.0/16".parse().unwrap()],
                nat_rules: Vec::new(),
                tunnel_mtu: Some(1420),
                local_public_key: None,
                tunnel_address: None,
                tunnel_listen_port: None,
                routes_from_peers: false,
            })
        }

        async fn apply_tunnel(&self, _config: TunnelConfig) -> Result<ApplyResult, NetworkError> {
            Ok(ApplyResult::ok())
        }

        async fn apply_routes(
            &mut self,
            routes: Vec<RouteConfig>,
        ) -> Result<ApplyResult, NetworkError> {
            assert_eq!(routes.len(), 1);
            Ok(ApplyResult::ok())
        }

        async fn apply_nat(
            &self,
            rules: Vec<nat::NatRule>,
            _gateway_lan_addr: std::net::Ipv4Addr,
        ) -> Result<ApplyResult, NetworkError> {
            assert_eq!(rules.len(), 1);
            Ok(ApplyResult::ok())
        }

        async fn remove_nat(&self, _owner: &str) -> Result<ApplyResult, NetworkError> {
            Ok(ApplyResult::ok())
        }

        async fn rollback(
            &self,
            _revision: ConfigRevisionRef,
        ) -> Result<ApplyResult, NetworkError> {
            Ok(ApplyResult::failed("nothing to roll back"))
        }
    }

    #[tokio::test]
    async fn backend_contract_via_generic_dispatch() {
        async fn use_backend<B: NetworkBackend>(b: &B) -> NetworkSnapshot {
            b.inspect().await.unwrap()
        }
        let snap = use_backend(&DummyBackend).await;
        assert!(snap.tunnel_exists);
        assert_eq!(snap.peers.len(), 2);

        let mut mutable_backend = DummyBackend;
        mutable_backend
            .apply_routes(vec![RouteConfig {
                destination: "10.241.1.0/24".parse().unwrap(),
                interface: "wg0".into(),
                gateway: None,
            }])
            .await
            .unwrap();
        mutable_backend
            .apply_nat(
                vec![nat::NatRule {
                    source_cidr: None,
                    incoming_interface: None,
                    chain: nat::NatChain::Prerouting,
                    match_dest: "10.241.1.0/24".parse().unwrap(),
                    action: nat::NatAction::NetMap {
                        to: "192.168.1.0/24".parse().unwrap(),
                    },
                    owner: "meshlet alias test".into(),
                }],
                "192.168.1.1".parse().unwrap(),
            )
            .await
            .unwrap();
        mutable_backend
            .remove_nat("meshlet alias test")
            .await
            .unwrap();

        let result = DummyBackend
            .rollback(ConfigRevisionRef {
                network_id: "n".into(),
                revision: 1,
            })
            .await
            .unwrap();
        assert!(!result.applied);
        assert!(result.error.is_some());
    }
}
