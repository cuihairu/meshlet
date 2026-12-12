use super::backend::WindowsNetworkBackend;
use crate::windows_firewall_com::{
    firewall_rule_ports_allow, firewall_rule_satisfied, firewall_rule_state,
    network_category_is_private,
};
use crate::NetworkError;

impl WindowsNetworkBackend {
    /// Whether the tunnel's SCM entry exists (any state) — since batch ① an
    /// in-process `OpenServiceW` probe through the `windows-service` library,
    /// the equivalent of `sc query <name>` succeeding; no child process.
    pub(super) fn tunnel_service_exists(&self, tunnel_name: &str) -> bool {
        let service_name = format!("WireGuardTunnel${tunnel_name}");
        crate::windows_service::exec::service_exists(&service_name)
    }

    pub(super) fn forwarding_enabled(&self) -> Option<bool> {
        super::registry::ip_forwarding_enabled()
    }

    /// Make sure IP forwarding is enabled (mirrors Linux
    /// `sysctl -w net.ipv4.ip_forward=1`).
    ///
    /// `forwarding_enabled` in [crate::NetworkSnapshot] reads the `IPEnableRouter`
    /// registry value; [the drift verdict in `apps/agent`] requires it to be
    /// `Some(true)`, otherwise `KernelDrift` replays every round. Windows
    /// clients default to missing / 0, so it must be set to 1 here to converge
    /// (idempotent: skip when already 1 — the `/f` overwrite write happens only
    /// on an actual change).
    pub(super) fn ensure_ip_forwarding_sync(&self) -> Result<(), NetworkError> {
        if self.forwarding_enabled() == Some(true) {
            return Ok(());
        }
        if !super::registry::enable_ip_forwarding() {
            return Err(NetworkError::InsufficientPrivileges(
                "enable IP forwarding: writing HKLM IPEnableRouter=1 was denied \
                 (run the agent elevated)"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// AGENT-FW-1 wiring: on device plan apply, run the mesh reachability
    /// firewall per the profile category.
    ///
    /// Mirrors the discipline of Linux `ensure_host_firewall_sync` — a probe
    /// failure is treated as "not satisfied" (fail toward action; both the
    /// category set and the rule add are idempotent), while an execution failure
    /// reports an explicit error and never pretends to have taken effect. Called
    /// after the tunnel and routes: `SetNetworkCategoryPrivate` needs the
    /// interface to already exist.
    pub(super) fn ensure_mesh_reachability_sync(
        &self,
        device_addr: std::net::Ipv4Addr,
    ) -> Result<(), NetworkError> {
        // Under the nt model `self.interface` (e.g. `wg-meshlet`) is not an OS
        // alias (a WireGuardNT adapter's OS alias is the driver default name
        // `WireGuard`; the tunnel name appears only in
        // InterfaceDescription — seven-item acceptance item 1 evidence). Both
        // probe and set use the resolved OS alias; the service model path is
        // unchanged.
        let interface = self.effective_interface_alias()?;
        let category_is_private = self.probe_net_category_is_private(&interface);
        let icmp_rule_state = self.probe_icmp_rule_state(device_addr);
        let commands = crate::windows_firewall::mesh_reachability_commands(
            &interface,
            device_addr,
            category_is_private,
            icmp_rule_state,
        )?;
        for command in &commands {
            crate::windows_firewall::exec::run_mesh_firewall_command(command)?;
        }
        Ok(())
    }

    /// Whether the network profile the interface is connected to is already
    /// Private — since batch ④ read in-process through the Network List
    /// Manager COM API (`network_category_is_private`), the twin of the old
    /// `Get-NetConnectionProfile -InterfaceAlias …` spawn. Only this one
    /// interface's network category is read, never a substring scan over a
    /// whole console dump — otherwise a Public profile whose connection name
    /// contains "private" would be misjudged (review finding #4). Interface
    /// not resolvable / COM failure → not satisfied (prefer setting it over
    /// missing it — the category set is naturally idempotent). `interface` is
    /// the OS-layer alias the caller has already resolved (see
    /// [Self::effective_interface_alias]).
    pub(super) fn probe_net_category_is_private(&self, interface: &str) -> bool {
        network_category_is_private(interface).unwrap_or(false)
    }

    /// Presence state of the managed `Meshlet-ICMPv4-In` rule, read through
    /// the `INetFwRules` store since batch ④ (no child process, no code-page
    /// decode of `netsh show` text).
    ///
    /// Judging presence by name alone misreports satisfied after an address
    /// change or after a same-named rule gets disabled (review finding #1):
    /// satisfied requires the rule to be **enabled** with the current device
    /// address among its local addresses (`firewall_rule_satisfied`), not just
    /// for the name to exist — otherwise an address change or a disabled
    /// same-named rule reports Satisfied when it is only Stale.
    pub(super) fn probe_icmp_rule_state(
        &self,
        device_addr: std::net::Ipv4Addr,
    ) -> crate::windows_firewall::IcmpRuleState {
        let name = crate::windows_firewall::mesh_icmp_rule(device_addr).name;
        if firewall_rule_satisfied(&name, device_addr) {
            crate::windows_firewall::IcmpRuleState::Satisfied
        } else if firewall_rule_state(&name).exists {
            crate::windows_firewall::IcmpRuleState::Stale
        } else {
            crate::windows_firewall::IcmpRuleState::Absent
        }
    }

    /// Inbound allowance for the direct-connect UDP port (batch ④ Windows
    /// wiring): the `Meshlet-Direct-UDP-In` rule (protocol=udp /
    /// localport=<port> / profile=any). Present with a matching port → skip;
    /// present but the port has changed (review finding #3) → first delete the
    /// same-named rule to clear every old-port variant, then add — stacking
    /// same-name adds without clearing would allow both the old and the new
    /// port after port drift. Both the presence and the port cross-check read
    /// the `INetFwRules` store in-process (`firewall_rule_state` /
    /// `firewall_rule_ports_allow`), replacing the netsh `show` text probe.
    pub(super) fn ensure_direct_udp_firewall_sync(&self, port: u16) -> Result<(), NetworkError> {
        let name = crate::windows_firewall::DIRECT_UDP_RULE_NAME;
        if firewall_rule_state(name).exists {
            if firewall_rule_ports_allow(name, std::slice::from_ref(&port)) {
                return Ok(());
            }
            // Port drift: clear the same-named rule (delete by name removes all
            // same-named entries, idempotent), then fall through to the add
            // below to rebuild the rule for the current port.
            let cleanup =
                crate::windows_firewall::FirewallRuleCommand::Delete { name: name.into() };
            let result = crate::windows_firewall::exec::run_firewall_command(&cleanup)?;
            if !result.applied {
                return Err(NetworkError::ApplyRejected(format!(
                    "stale direct UDP firewall rule not removed: {}",
                    result.error.as_deref().unwrap_or("unknown")
                )));
            }
        }
        let command = crate::windows_firewall::FirewallRuleCommand::Add {
            rule: crate::windows_firewall::direct_udp_rule(port),
        };
        let result = crate::windows_firewall::exec::run_firewall_command(&command)?;
        if result.applied {
            return Ok(());
        }
        Err(NetworkError::ApplyRejected(format!(
            "direct UDP firewall rule not applied: {}",
            result.error.as_deref().unwrap_or("unknown")
        )))
    }
}
