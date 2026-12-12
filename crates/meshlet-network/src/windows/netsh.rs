//! The two readings this file used to spawn `netsh interface ipv4 show …`
//! for — since batch 4 both come from in-process IpHelper calls
//! (`GetIfTable2.Mtu` / `GetIpForwardTable2`): no console window, no
//! active-code-page output to decode, no tabular text to parse.

use super::backend::WindowsNetworkBackend;

impl WindowsNetworkBackend {
    /// MTU of the managed interface (`GetIfTable2.Mtu`; was: spawn
    /// `netsh interface ipv4 show subinterfaces` and parse the MTU column).
    /// Nothing readable (interface not up / call failure) → `None`; the drift
    /// verdict does not fire for plans that do not set MTU explicitly, while an
    /// explicit MTU plan is driven by `tunnel_mtu` from [Self::inspect_sync]
    /// (no longer permanently None, which used to mean never converging).
    pub(super) fn interface_mtu(&self) -> Option<u32> {
        crate::windows_routes::exec::interface_mtu(&self.interface)
    }

    /// The IPv4 prefixes installed on the managed interface
    /// (`GetIpForwardTable2` filtered by the interface's LUID; was: spawn
    /// `netsh interface ipv4 show routes` and parse its mask column).
    pub(super) fn routes_on_interface(&self) -> Vec<meshlet_domain::Ipv4Cidr> {
        crate::windows_routes::exec::ipv4_routes_on_interface(&self.interface).unwrap_or_default()
    }
}
