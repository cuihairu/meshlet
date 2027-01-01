//! Cross-platform interface inventory via [`netdev`].
//!
//! Every platform used to answer "which interfaces exist, with what addresses
//! and MTU" by shelling out and parsing text:
//!
//! | platform | old source | cost | fragility |
//! |---|---|---|---|
//! | Windows | `Get-NetIPConfiguration` (CIM) | ~2.9 s/call | WMI may be denied |
//! | Windows | `netsh interface ipv4 show addresses` | ~55 ms | labels localized per OS language |
//! | Linux | `ip -o link show` / `ip addr` | ~10 ms | flags/format differences |
//! | macOS | `ifconfig` + `route` | ~20 ms | BSD dialect differences |
//!
//! `netdev` calls the native API on each platform instead (Linux netlink+sysfs,
//! Windows IP Helper, macOS SystemConfiguration, BSD/illumos ioctl): one
//! in-process call, no subprocess, no locale-sensitive text, no parsing. It
//! also covers BSD/illumos, which none of the hand-rolled paths did.
//!
//! This module is the single source of the interface inventory for diagnostics
//! on **all** platforms.

use crate::InterfaceDiagnostic;

/// Build the diagnostics interface table from the OS.
///
/// Returns an empty vector (never panics) when the platform call fails: the
/// diagnostics surface treats "not collected" honestly rather than fabricating
/// rows, matching the crate-wide evidence rule (§7.5).
pub fn collect_interfaces() -> Vec<InterfaceDiagnostic> {
    let interfaces = netdev::get_interfaces();
    map_interfaces(interfaces)
}

/// Resolve a unique, up IPv4 owner. Never accept a duplicate on a physical
/// adapter; an address alone does not identify the managed tunnel.
pub fn tunnel_index(name: &str, address: std::net::Ipv4Addr) -> Option<u32> {
    use netdev::prelude::OperState;
    let interfaces = netdev::get_interfaces();
    let mut owners = interfaces
        .iter()
        .filter(|i| i.ipv4.iter().any(|ip| ip.addr() == address));
    let iface = owners.next()?;
    if owners.next().is_some() || iface.index == 0 {
        return None;
    }
    #[cfg(windows)]
    let matches = iface
        .friendly_name
        .as_deref()
        .is_some_and(|alias| alias.eq_ignore_ascii_case(name))
        && iface.oper_state == OperState::Up;
    // WireGuard devices with no carrier state are IF_OPER_UNKNOWN on Linux.
    #[cfg(not(windows))]
    let matches = iface.name == name && iface.is_up() && iface.oper_state != OperState::Down;
    matches.then_some(iface.index)
}

/// Pure mapping step (unit-testable without touching the OS).
fn map_interfaces(interfaces: Vec<netdev::Interface>) -> Vec<InterfaceDiagnostic> {
    interfaces
        .into_iter()
        .map(|iface| {
            // Windows provides `friendly_name` (`WLAN 7`, `以太网 3`) while
            // `name` is the adapter GUID; Unix provides the kernel name in
            // `name` (`eth0`, `en0`). Prefer the human-readable one so the
            // table reads the same way it always did.
            let name = iface
                .friendly_name
                .clone()
                .filter(|n| !n.trim().is_empty())
                .unwrap_or_else(|| iface.name.clone());
            // First IPv4 address with its prefix length. `netdev` reports
            // prefixes as part of `Ipv4Net`, so no separate lookup is needed.
            let (ipv4, prefix) = match iface.ipv4.first() {
                Some(net) => (net.addr().to_string(), Some(net.prefix_len())),
                None => (String::new(), None),
            };
            InterfaceDiagnostic {
                name,
                ipv4,
                prefix,
                state: oper_state_str(iface.oper_state).to_string(),
                // 0xFFFFFFFF is the "unspecified" sentinel (loopback reports it
                // on Windows); showing it as an MTU claims a 4 GiB frame.
                mtu: iface.mtu.filter(|m| *m != u32::MAX && *m > 0),
                mtu_source: Some("netdev (native OS API)".into()),
                // The hardware model — the only way to tell `WLAN` (USB
                // 802.11AX) from `WLAN 7` (Intel BE200 PCIe) apart.
                description: iface.description.clone().filter(|d| !d.trim().is_empty()),
            }
        })
        .collect()
}

/// `OperState` -> the stable lowercase strings the table and its consumers
/// already match on (`connected` / `disconnected`).
fn oper_state_str(state: netdev::prelude::OperState) -> &'static str {
    use netdev::prelude::OperState;
    match state {
        OperState::Up => "connected",
        _ => "disconnected",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The state mapping must keep the two words the CLI/tray already render,
    /// including for the states that are physically "up-ish" but not usable.
    #[test]
    fn oper_state_maps_to_the_two_displayed_words() {
        use netdev::interface::state::OperState;
        assert_eq!(oper_state_str(OperState::Up), "connected");
        for state in [
            OperState::Down,
            OperState::Dormant,
            OperState::LowerLayerDown,
            OperState::NotPresent,
            OperState::Testing,
            OperState::Unknown,
        ] {
            assert_eq!(oper_state_str(state), "disconnected", "{state:?}");
        }
    }

    /// Collecting must never panic, whatever the host looks like. Also asserts
    /// the mapping produces usable rows on whichever platform runs the test.
    #[test]
    fn collecting_interfaces_is_infallible_and_well_formed() {
        let rows = collect_interfaces();
        // A machine always has at least loopback; if the platform returns
        // nothing the contract is still "empty, don't panic".
        for row in &rows {
            assert!(!row.name.trim().is_empty(), "every row needs a name");
            // An empty ipv4 is legal (no address yet); a non-empty one must
            // parse, and a prefix may only appear alongside an address.
            if row.ipv4.is_empty() {
                assert!(row.prefix.is_none(), "prefix without address: {row:?}");
            } else {
                assert!(
                    row.ipv4.parse::<std::net::Ipv4Addr>().is_ok(),
                    "unparseable ipv4 {:?}",
                    row.ipv4
                );
                assert!(row.prefix.is_some_and(|p| p <= 32), "{row:?}");
            }
        }
    }
}
