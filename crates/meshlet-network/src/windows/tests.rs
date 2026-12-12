use super::backend::WindowsNetworkBackend;
use super::parsing::{is_windows_lan_interface, parse_ip_enable_router};

#[test]
fn windows_lan_interface_filter_keeps_lan_drops_virtual_and_foreign_overlay() {
    // Managed interface / loopback / Hyper-V / Tailscale / other wg → excluded.
    assert!(!is_windows_lan_interface("wg-meshlet", "wg-meshlet"));
    assert!(!is_windows_lan_interface(
        "Loopback Pseudo-Interface 1",
        "wg-meshlet"
    ));
    assert!(!is_windows_lan_interface(
        "vEthernet (WSL (Hyper-V firewall))",
        "wg-meshlet"
    ));
    assert!(!is_windows_lan_interface("Tailscale", "wg-meshlet"));
    assert!(!is_windows_lan_interface("wg-newapi", "wg-meshlet"));
    // The wireguard-nt tunnel's OS alias is exactly `WireGuard` (the tunnel name
    // appears only in InterfaceDescription) → it must be excluded, otherwise it
    // gets treated as a LAN candidate (lan over-capture).
    assert!(!is_windows_lan_interface("WireGuard", "wg-meshlet"));
    assert!(!is_windows_lan_interface("wireguard", "wg-meshlet"));
    // Foreign overlays (ZeroTier) are excluded too: keeping them would classify
    // the peer's ZT address as same-subnet direct, and pointing the WG endpoint
    // into another tunnel → the two sides wrap each other into a loop
    // (2026-11-23 real-machine incident). Case-insensitive (alias
    // `ZeroTier One [nwid]`).
    assert!(!is_windows_lan_interface(
        "ZeroTier One [db64858fedb29f06]",
        "wg-meshlet"
    ));
    assert!(!is_windows_lan_interface("zerotier", "wg-meshlet"));
    // Physical LAN → kept (candidate criterion matches Linux).
    assert!(is_windows_lan_interface("WLAN 7", "wg-meshlet"));
    assert!(is_windows_lan_interface("以太网 2", "wg-meshlet"));
}

#[test]
fn backend_default_interface_is_meshlet() {
    let backend = WindowsNetworkBackend::new();
    assert_eq!(backend.interface, "meshlet");
}

#[test]
fn with_interface_overrides_default() {
    let backend = WindowsNetworkBackend::new().with_interface("wg0");
    assert_eq!(backend.interface, "wg0");
}

/// IPEnableRouter registry output → forwarding flag (the precondition for
/// drifted() convergence).
#[test]
fn ip_enable_router_registry_text_maps_to_forwarding_flag() {
    assert_eq!(
        parse_ip_enable_router(
            r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters
IPEnableRouter    REG_DWORD    0x1"
        ),
        Some(true)
    );
    assert_eq!(
        parse_ip_enable_router(r"    IPEnableRouter    REG_DWORD    0x0"),
        Some(false)
    );
    // Value missing (reg query failure text) → None: the drift verdict treats
    // it as not enabled.
    assert_eq!(
        parse_ip_enable_router(
            "ERROR: The system was unable to find the specified registry key or value."
        ),
        None
    );
    assert_eq!(parse_ip_enable_router(""), None);
}
