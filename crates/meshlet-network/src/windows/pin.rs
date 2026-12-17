//! Windows execution half of the full-tunnel physical pin (ADR-015 A3).
//!
//! The decision half — which /32s to pin, which rows are stale — lives in the
//! platform-neutral [`crate::physical_pin`]; this module only turns those
//! decisions into `MIB_IPFORWARD_ROW2` writes and parses the readings back.
//!
//! Ownership marker: every pin is written with
//! `MIB_IPFORWARD_ROW2.Protocol = PHYSICAL_PIN_ROUTE_PROTO` (32, the same
//! value Linux stamps with `proto 32`) and read back through the same filter,
//! so the enumeration can never see the managed interface's
//! `MIB_IPPROTO_NETMGMT` (3) rows — the two markers are deliberately distinct
//! namespaces, the same discipline as the Linux `proto 198` / `proto 32`
//! split. `run_route_command` (the plan layer's writer) hardcodes
//! `MIB_IPPROTO_NETMGMT`, so pins get their own write path here rather than
//! borrowing it.
//!
//! A pin must land on the **physical** egress, never on the tunnel: if the
//! default route's `InterfaceLuid` is the managed interface (the /0 takeover
//! already happened), the default-reading half alone returns no egress — the
//! caller falls back to the previous round's own pin rows
//! ([`crate::physical_pin::egress_from_pin_rows`]), and only when those are
//! gone too does it report "no physical default route to pin onto" and retry
//! next round. A pin routed into the very tunnel it is supposed to protect
//! would be a no-op at best and a routing loop at worst.
//!
//! The write is active-store only (the same NSI evidence the route exec layer
//! carries): a reboot drops the pins and the next reconcile re-installs them,
//! exactly like every other managed route (ADR-009).

use std::net::Ipv4Addr;

use meshlet_domain::Ipv4Cidr;
use meshlet_domain::ProxyTunMode;
use meshlet_netdriver::physical_pin::{
    egress_from_pin_rows, plan_is_full_tunnel, plan_physical_pins_with, stale_pins, PhysicalEgress,
    PinRow, PHYSICAL_PIN_ROUTE_METRIC, PHYSICAL_PIN_ROUTE_PROTO,
};
use meshlet_netdriver::{is_proxy_tun, DevicePlan};

use super::parsing::is_windows_lan_interface;
use super::WindowsNetworkBackend;
use crate::NetworkError;

impl WindowsNetworkBackend {
    /// The reading half: the physical egress (next hop + alias of the
    /// default route) and the host's resolvers, plus the local subnets the
    /// pin planner uses to skip already-covered candidates.
    ///
    /// Every kernel default row is read; rows on the managed interface (the
    /// /0 takeover's own default) are dropped before the lowest-metric
    /// remainder is taken — a default through the managed interface is
    /// **not** a physical egress. What remains is `interface`-empty, and the
    /// caller falls back to the previous round's pins or reports the missing
    /// reading.
    ///
    /// `managed` is the **OS alias** ([`Self::effective_interface_alias`]),
    /// not `self.interface`: the kernel's rows are keyed by the friendly
    /// name, which in the nt model is the driver's default `WireGuard` —
    /// comparing against the service name would let the takeover's own
    /// default pass this filter and be mistaken for the physical egress.
    fn physical_egress_sync(&self, managed: &str) -> Result<PhysicalEgress, NetworkError> {
        let mut defaults = crate::windows::egress::read_default_routes_sync();
        defaults.retain(|route| {
            let proxy = self.coexistence.proxy_tun_mode != ProxyTunMode::Off
                && (self.coexistence.is_protected(&route.interface)
                    || is_proxy_tun(&route.interface));
            !route.interface.is_empty()
                && !route.interface.eq_ignore_ascii_case(managed)
                && !proxy
                && (self.coexistence.proxy_tun_mode != ProxyTunMode::Pin
                    || self
                        .coexistence
                        .pin_interface
                        .as_deref()
                        .is_some_and(|pin| route.interface.eq_ignore_ascii_case(pin)))
        });
        defaults.sort_by_key(|route| route.metric);
        let physical = defaults.first();
        let gateway = physical
            .and_then(|route| route.via.trim().parse::<Ipv4Addr>().ok())
            .filter(|gateway| !gateway.is_unspecified());
        let interface = physical
            .map(|route| route.interface.clone())
            .unwrap_or_default();
        let dns = dns_servers_sync();
        let subnets = crate::windows_routes::exec::ipv4_unicast_addresses()?
            .into_iter()
            .filter(|(alias, _, _)| is_windows_lan_interface(alias, managed))
            .filter_map(|(_, address, prefix)| Ipv4Cidr::from_host_address(address, prefix).ok())
            .collect();
        Ok(PhysicalEgress {
            gateway,
            interface,
            dns,
            subnets,
        })
    }

    /// The physical egress with the takeover fallback layered on: once the /0
    /// has captured the default route, the managed interface is the default's
    /// egress and [`Self::physical_egress_sync`] returns an empty
    /// `interface` — but the pins installed **before** the takeover still
    /// name the physical interface and gateway, so the previous round's own
    /// pin rows become the egress reading ([`egress_from_pin_rows`]).
    /// Without pins either (a takeover from an external flush) the caller
    /// reports the missing reading — it never guesses an egress.
    fn pin_egress_with_fallback(&self) -> Result<PhysicalEgress, NetworkError> {
        let managed = self.effective_interface_alias()?;
        let mut egress = self.physical_egress_sync(&managed)?;
        if !egress.interface.is_empty() {
            return Ok(egress);
        }
        let rows = self.physical_pin_rows_sync()?;
        if let Some((gateway, interface)) = egress_from_pin_rows(&rows, &managed) {
            egress.gateway = gateway;
            egress.interface = interface;
        }
        Ok(egress)
    }

    /// The owned pins currently on the kernel (`Protocol == 32` rows), each
    /// carrying its interface alias and next hop — the exact identity a stale
    /// delete addresses.
    fn physical_pin_rows_sync(&self) -> Result<Vec<PinRow>, NetworkError> {
        let mut table: *mut windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_TABLE2 =
            std::ptr::null_mut();
        let code = unsafe {
            windows_sys::Win32::NetworkManagement::IpHelper::GetIpForwardTable2(
                windows_sys::Win32::Networking::WinSock::AF_INET,
                &mut table,
            )
        };
        if code != windows_sys::Win32::Foundation::ERROR_SUCCESS {
            return Err(NetworkError::Io(format!(
                "read the IPv4 route table failed (Win32 error {code}): {}",
                crate::windows_routes::win32_error_text(code)
            )));
        }
        let mut rows = Vec::new();
        for i in 0..unsafe { (*table).NumEntries } {
            // SAFETY: `table` is a valid GetIpForwardTable2 allocation with
            // NumEntries rows; i < NumEntries by the range.
            let row: *const windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_ROW2 =
                unsafe { (*table).Table.as_ptr().add(i as usize) };
            if unsafe { (*row).Protocol } != PHYSICAL_PIN_ROUTE_PROTO {
                continue;
            }
            let Ok(destination) = Ipv4Cidr::new(
                sockaddr_ipv4(unsafe { (*row).DestinationPrefix.Prefix }),
                unsafe { (*row).DestinationPrefix.PrefixLength },
            ) else {
                continue; // non-network host bits (defensive; the stack stores networks)
            };
            let next_hop = sockaddr_ipv4(unsafe { (*row).NextHop });
            let luid = unsafe { (*row).InterfaceLuid.Value };
            let interface = crate::windows_routes::exec::alias_of_luid(luid);
            if interface.is_empty() {
                continue; // an unresolvable LUID is not a pinnable row
            }
            rows.push(PinRow {
                destination,
                interface,
                gateway: (!next_hop.is_unspecified()).then_some(next_hop),
            });
        }
        unsafe {
            windows_sys::Win32::NetworkManagement::IpHelper::FreeMibTable(
                table.cast::<std::ffi::c_void>(),
            )
        };
        Ok(rows)
    }

    /// The command core of [`meshlet_netdriver::NetworkBackend::ensure_physical_pins`]:
    /// sweep the stale owned pins, then (re-)install the desired ones on the
    /// physical egress. A failure is the caller's to gate on — this method
    /// only reports it, never half-claims success.
    pub(super) fn ensure_physical_pins_sync(&self, plan: &DevicePlan) -> Result<(), NetworkError> {
        // The OS alias (service model: `self.interface`; nt model: the
        // driver's `WireGuard` name) — every managed-interface comparison
        // below runs against the names the kernel actually reports.
        let managed = self.effective_interface_alias()?;
        let full_tunnel = plan_is_full_tunnel(&plan.routes);
        let desired = if full_tunnel {
            let egress = self.pin_egress_with_fallback()?;
            if egress.interface.is_empty() {
                // The default route already points at the tunnel (the /0
                // takeover landed before the pin) and no previous pin row
                // names the physical egress: there is nothing to pin onto.
                // Report it; the caller's next round retries once the
                // underlay default (or an installed pin) is readable again.
                return Err(NetworkError::ApplyRejected(
                    "full-tunnel pin: no physical default route to pin onto (the managed \
                     interface is currently the egress and no pin rows survive to name the \
                     physical one); retrying next round"
                        .to_string(),
                ));
            }
            let overlay =
                Ipv4Cidr::from_host_address(plan.tunnel.address, plan.tunnel.address_prefix).ok();
            let hub_endpoint = plan
                .tunnel
                .peers
                .first()
                .and_then(|peer| peer.endpoint.as_deref());
            plan_physical_pins_with(
                true,
                hub_endpoint,
                &egress,
                overlay.as_ref(),
                &self.coexistence,
            )
        } else {
            Vec::new()
        };

        let existing = self.physical_pin_rows_sync()?;
        for row in stale_pins(&existing, &desired, &managed) {
            delete_pin_row(&row)?;
        }

        if !full_tunnel {
            return Ok(());
        }
        // Re-read after the sweep (a delete can change the table) — through
        // the same takeover fallback, never a bare reading that could hand an
        // empty interface to the install loop.
        let egress = self.pin_egress_with_fallback()?;
        if egress.interface.is_empty() {
            return Err(NetworkError::ApplyRejected(
                "full-tunnel pin: physical default route vanished before install (the managed \
                 interface is currently the egress and no pin rows survive); retrying next round"
                    .to_string(),
            ));
        }
        for destination in desired {
            upsert_pin_row(destination, &egress)?;
        }
        Ok(())
    }
}

/// Write (create-or-replace) one pin: the exact tuple — destination /32,
/// physical interface alias, next hop — plus the two ownership markers
/// (`Protocol = 32`, `Metric = 42`). `CreateIpForwardEntry2` reports
/// `ERROR_OBJECT_ALREADY_EXISTS` when the tuple is present with a different
/// protocol; the delete-then-create retry keeps the re-pin idempotent (the
/// same "modify = delete and rebuild" idiom the plan layer documents).
fn upsert_pin_row(destination: Ipv4Cidr, egress: &PhysicalEgress) -> Result<(), NetworkError> {
    let target = crate::windows_routes::RouteTarget {
        destination,
        interface: egress.interface.clone(),
        gateway: egress.gateway,
    };
    if pin_row_in_table(&target)? {
        // Presence is keyed on the full tuple *including* the protocol tag; a
        // row that exists under another protocol is not ours and the create
        // below reports it as a classified failure instead of silently
        // succeeding on a foreign object.
        return Ok(());
    }
    match write_pin_row(&target, false) {
        Ok(()) => Ok(()),
        Err(PinWriteError::Lookup(error)) => Err(error),
        Err(PinWriteError::Code(code))
            if code == windows_sys::Win32::Foundation::ERROR_OBJECT_ALREADY_EXISTS =>
        {
            // A race or a stale presence bit: prove the target against the
            // table again, rebuild it, never claim applied on faith.
            delete_pin_row(&PinRow {
                destination: target.destination,
                interface: target.interface.clone(),
                gateway: target.gateway,
            })?;
            match write_pin_row(&target, false) {
                Ok(()) => Ok(()),
                Err(PinWriteError::Lookup(error)) => Err(error),
                Err(PinWriteError::Code(code)) => {
                    Err(classify_pin_failure(code, "pin add", &target.interface))
                }
            }
        }
        Err(PinWriteError::Code(code)) => {
            Err(classify_pin_failure(code, "pin add", &target.interface))
        }
    }
}

/// Delete one pin by its exact tuple (the §10.3 "Meshlet-owned objects only"
/// rule: the `Protocol = 32` filter is part of the match, so a hand-added
/// route with the same prefix is never touched). An absent target is an
/// idempotent success — a cleanup path reaching an empty state is not a
/// failure.
fn delete_pin_row(row: &PinRow) -> Result<(), NetworkError> {
    let target = crate::windows_routes::RouteTarget {
        destination: row.destination,
        interface: row.interface.clone(),
        gateway: row.gateway,
    };
    if !pin_row_in_table(&target)? {
        return Ok(());
    }
    match write_pin_row(&target, true) {
        Ok(()) => Ok(()),
        Err(PinWriteError::Lookup(error)) => Err(error),
        Err(PinWriteError::Code(code))
            if code == windows_sys::Win32::Foundation::ERROR_NOT_FOUND
                && !pin_row_in_table(&target)? =>
        {
            Ok(()) // lost the race to a concurrent delete: already absent
        }
        Err(PinWriteError::Code(code)) => {
            Err(classify_pin_failure(code, "pin delete", &target.interface))
        }
    }
}

/// Whether the table holds an IPv4 row with exactly this pin tuple:
/// destination prefix, interface alias, next hop, **and** the pin protocol
/// tag (the ownership half `route_tuple_in_table` deliberately does not
/// check — its rows are all `MIB_IPPROTO_NETMGMT` by construction).
fn pin_row_in_table(target: &crate::windows_routes::RouteTarget) -> Result<bool, NetworkError> {
    let luid = crate::windows_routes::exec::luid_of_alias(&target.interface)?;
    let mut table: *mut windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_TABLE2 =
        std::ptr::null_mut();
    let code = unsafe {
        windows_sys::Win32::NetworkManagement::IpHelper::GetIpForwardTable2(
            windows_sys::Win32::Networking::WinSock::AF_INET,
            &mut table,
        )
    };
    if code != windows_sys::Win32::Foundation::ERROR_SUCCESS {
        return Err(NetworkError::Io(format!(
            "read the IPv4 route table failed (Win32 error {code}): {}",
            crate::windows_routes::win32_error_text(code)
        )));
    }
    let found = (0..unsafe { (*table).NumEntries }).any(|i| {
        // SAFETY: `table` is a valid GetIpForwardTable2 allocation with
        // NumEntries rows; i < NumEntries by the range.
        let row: *const windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_ROW2 =
            unsafe { (*table).Table.as_ptr().add(i as usize) };
        // Bind the unsafe reads first: an `unsafe { ... }` at statement
        // position parses as a block statement, so `unsafe { ... } == x`
        // would not parse.
        let row_luid = unsafe { (*row).InterfaceLuid.Value };
        let row_protocol = unsafe { (*row).Protocol };
        let row_prefix_len = unsafe { (*row).DestinationPrefix.PrefixLength };
        row_luid == luid
            && row_protocol == PHYSICAL_PIN_ROUTE_PROTO
            && row_prefix_len == target.destination.prefix_len()
            && sockaddr_ipv4(unsafe { (*row).DestinationPrefix.Prefix })
                == target.destination.network()
            && sockaddr_ipv4(unsafe { (*row).NextHop })
                == target.gateway.unwrap_or(Ipv4Addr::UNSPECIFIED)
    });
    unsafe {
        windows_sys::Win32::NetworkManagement::IpHelper::FreeMibTable(
            table.cast::<std::ffi::c_void>(),
        )
    };
    Ok(found)
}

/// One pin write's failure: an interface that cannot be resolved is already
/// a classified [`NetworkError`] (the reason is lost inside
/// `luid_of_alias`); anything else is the raw Win32 code of the
/// create/delete call, which the caller proves against the table before
/// classifying (the same three-state contract as `run_route_command`).
enum PinWriteError {
    Lookup(NetworkError),
    Code(u32),
}

/// One `CreateIpForwardEntry2` / `DeleteIpForwardEntry2` call with the pin's
/// ownership markers stamped on the row.
fn write_pin_row(
    target: &crate::windows_routes::RouteTarget,
    delete: bool,
) -> Result<(), PinWriteError> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CreateIpForwardEntry2, DeleteIpForwardEntry2, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let luid = crate::windows_routes::exec::luid_of_alias(&target.interface)
        .map_err(PinWriteError::Lookup)?;
    let mut row = std::mem::MaybeUninit::<MIB_IPFORWARD_ROW2>::zeroed();
    let code = unsafe {
        InitializeIpForwardEntry(row.as_mut_ptr());
        let entry = &mut *row.as_mut_ptr();
        entry.InterfaceLuid = std::mem::transmute::<
            u64,
            windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH,
        >(luid);
        entry.DestinationPrefix.Prefix.si_family = AF_INET;
        entry.DestinationPrefix.Prefix.Ipv4.sin_addr = in_addr_of(target.destination.network());
        entry.DestinationPrefix.PrefixLength = target.destination.prefix_len();
        entry.NextHop.si_family = AF_INET;
        entry.NextHop.Ipv4.sin_addr = in_addr_of(target.gateway.unwrap_or(Ipv4Addr::UNSPECIFIED));
        entry.Protocol = PHYSICAL_PIN_ROUTE_PROTO;
        entry.Metric = PHYSICAL_PIN_ROUTE_METRIC;
        // The MaybeUninit binding is shadowed by `entry`, so the pointers
        // must come from the outer `row`.
        let row_ptr = row.as_ptr();
        if delete {
            DeleteIpForwardEntry2(row_ptr)
        } else {
            CreateIpForwardEntry2(row_ptr)
        }
    };
    if code == windows_sys::Win32::Foundation::ERROR_SUCCESS {
        Ok(())
    } else {
        Err(PinWriteError::Code(code))
    }
}

/// Classify a raw pin failure the same way the route exec layer classifies
/// its own: privilege codes and wording land in the privilege class, anything
/// else fails closed as `ApplyRejected` carrying the raw code and text.
fn classify_pin_failure(code: u32, operation: &str, interface: &str) -> NetworkError {
    crate::windows_routes::classify_route_failure(
        code,
        &crate::windows_routes::win32_error_text(code),
        operation,
        interface,
    )
}

/// The host's system resolvers (`GetNetworkParams` — the Windows
/// counterpart of Linux's `/etc/resolv.conf` read), IPv4 only. A failed
/// reading yields an empty list: the pin set then simply carries no DNS
/// half (never a fabricated resolver).
fn dns_servers_sync() -> Vec<Ipv4Addr> {
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetNetworkParams, FIXED_INFO_W2KSP1};

    let mut size: u32 = 0;
    let code = unsafe { GetNetworkParams(std::ptr::null_mut(), &mut size) };
    if code != ERROR_BUFFER_OVERFLOW && code != ERROR_SUCCESS {
        return Vec::new();
    }
    // u64 words: FIXED_INFO_W2KSP1 carries pointers, so the buffer must be
    // pointer-aligned (a Vec<u8> only promises byte alignment).
    let mut words = vec![0u64; (size as usize).div_ceil(8)];
    let info = words.as_mut_ptr() as *mut FIXED_INFO_W2KSP1;
    let code = unsafe { GetNetworkParams(info, &mut size) };
    if code != ERROR_SUCCESS {
        return Vec::new();
    }
    // SAFETY: GetNetworkParams wrote a complete FIXED_INFO_W2KSP1 plus its
    // linked IP_ADDR_STRING nodes into `buffer` (capacity `size` by the
    // API's own overflow contract); every `Next` pointer stays inside it.
    let info: &FIXED_INFO_W2KSP1 = unsafe { &*info };
    let mut servers = Vec::new();
    let mut current: *const windows_sys::Win32::NetworkManagement::IpHelper::IP_ADDR_STRING =
        &info.DnsServerList;
    // The list is a singly linked chain; bound the walk so a corrupt `Next`
    // pointer cannot spin (a reading path must never hang).
    for _ in 0..32 {
        if current.is_null() {
            break;
        }
        // SAFETY: `current` is either the embedded DnsServerList head or a
        // node the API linked from it; both live in `buffer`.
        let node: &windows_sys::Win32::NetworkManagement::IpHelper::IP_ADDR_STRING =
            unsafe { &*current };
        if let Some(address) = parse_dns_entry(&node.IpAddress.String) {
            if !servers.contains(&address) {
                servers.push(address);
            }
        }
        current = node.Next;
    }
    servers
}

/// One `IP_ADDR_STRING.String` field (a NUL-padded 16-byte ASCII slot) as a
/// resolver address. Blank slots, embedded garbage and non-IPv4 text (an
/// IPv6 literal or anything the API never actually writes) are `None` — a
/// reading path never fabricates a resolver.
fn parse_dns_entry(raw: &[i8; 16]) -> Option<Ipv4Addr> {
    let bytes: Vec<u8> = raw
        .iter()
        .take_while(|byte| **byte != 0)
        .map(|byte| *byte as u8)
        .collect();
    let text = std::str::from_utf8(&bytes).ok()?.trim();
    text.parse::<Ipv4Addr>()
        .ok()
        .filter(|address| !address.is_unspecified())
}

/// An IPv4 address as the `IN_ADDR` union the SOCKADDR_INET rows carry (the
/// octets keep their network byte order — the same fill the route exec layer
/// uses).
fn in_addr_of(address: Ipv4Addr) -> windows_sys::Win32::Networking::WinSock::IN_ADDR {
    // SAFETY: IN_ADDR is a 4-byte union; the octet array is exactly its
    // size and alignment (u8 has no alignment requirement).
    unsafe { std::mem::transmute::<[u8; 4], _>(address.octets()) }
}

/// Read an IPv4 address back out of a SOCKADDR_INET (family-tagged union;
/// the caller guarantees the row is AF_INET).
fn sockaddr_ipv4(sockaddr: windows_sys::Win32::Networking::WinSock::SOCKADDR_INET) -> Ipv4Addr {
    // SAFETY: reading the Ipv4 arm of the union; the rows this module
    // passes are AF_INET (the table was fetched with AF_INET).
    let sockaddr_in = unsafe { sockaddr.Ipv4 };
    let bytes: [u8; 4] = unsafe { std::mem::transmute::<_, [u8; 4]>(sockaddr_in.sin_addr) };
    Ipv4Addr::from(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_entry_parsing_takes_ipv4_and_rejects_garbage() {
        let slot = |text: &str| {
            let mut raw = [0i8; 16];
            for (byte, slot) in text.bytes().zip(raw.iter_mut()) {
                *slot = byte as i8;
            }
            raw
        };
        assert_eq!(
            parse_dns_entry(&slot("8.8.8.8")),
            Some(Ipv4Addr::new(8, 8, 8, 8))
        );
        assert_eq!(
            parse_dns_entry(&slot("114.114.114.114")),
            Some(Ipv4Addr::new(114, 114, 114, 114)),
            "a full-width 16-byte slot must not truncate the last octet"
        );
        assert_eq!(
            parse_dns_entry(&slot("0.0.0.0")),
            None,
            "unspecified is not a resolver"
        );
        assert_eq!(
            parse_dns_entry(&slot("::1")),
            None,
            "IPv6 is out of this v4 pin's scope"
        );
        assert_eq!(
            parse_dns_entry(&slot("")),
            None,
            "an empty slot is no reading"
        );
        assert_eq!(parse_dns_entry(&[0i8; 16]), None);
    }

    #[test]
    fn pin_failure_classification_reuses_the_route_classifier() {
        let err = classify_pin_failure(5, "pin add", "meshlet");
        assert!(
            matches!(err, NetworkError::InsufficientPrivileges(_)),
            "ERROR_ACCESS_DENIED must land in the privilege class: {err}"
        );
        let err = classify_pin_failure(87, "pin add", "meshlet");
        assert!(
            matches!(err, NetworkError::ApplyRejected(_)),
            "an unknown pin failure fails closed: {err}"
        );
    }
}
