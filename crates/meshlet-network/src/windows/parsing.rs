/// Parse `reg query IPEnableRouter` output into a boolean (`0x1` → true,
/// `0x0` → false, value missing / anything else → None). Pure string verdict:
/// the Windows language pack does not affect the `0x` prefix.
#[cfg(test)]
pub(super) fn parse_ip_enable_router(text: &str) -> Option<bool> {
    if text.contains("0x1") {
        Some(true)
    } else if text.contains("0x0") {
        Some(false)
    } else {
        None
    }
}

/// Windows LAN interface verdict (§12 P2P candidate criterion, mirroring Linux
/// `is_lan_interface`): excludes this managed wg interface, loopback, Hyper-V
/// vEthernet, Tailscale, other wg interfaces, and wireguard-nt tunnels (the nt
/// model's OS alias is exactly `WireGuard`, and the tunnel name appears only in
/// InterfaceDescription — not excluding it would treat the tunnel as a LAN
/// candidate, lan over-capture);
/// **foreign overlays are excluded too** (`zerotier*` = `ZeroTier One [nwid]`
/// aliases, the counterpart of Linux's `zt*`): treating their subnet as the
/// local LAN would classify the peer's ZeroTier address as same-subnet direct,
/// and pointing the WG endpoint into another tunnel makes the two sides wrap
/// each other into a loop (2026-11-23 real-machine incident). Alias comparison
/// is case-insensitive (Windows interface aliases such as `Tailscale`,
/// `vEthernet (WSL …)`).
pub(super) fn is_windows_lan_interface(alias: &str, wg_interface: &str) -> bool {
    let lower = alias.to_ascii_lowercase();
    if alias == wg_interface || lower.starts_with("loopback") {
        return false;
    }
    for prefix in [
        "vethernet",
        "tailscale",
        "wg",
        "wireguard",
        "docker",
        "veth",
        "zerotier",
    ] {
        if lower.starts_with(prefix) {
            return false;
        }
    }
    true
}
