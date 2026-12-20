//! The Windows route plan layer ([ADR-008](../../../docs/decisions/adr-008-windows-network-backend.md)).
//!
//! This module is **pure planning** (the same pattern as the
//! [nat](../../../crates/meshlet-network/src/nat.rs) module): the route
//! target model, the prefix read-back filter, and the failure classification —
//! no command is ever run, no API is ever called. The plan-layer functions
//! compile and unit-test on any platform (the Linux side of this repo's CI
//! already runs green).
//!
//! Batch 4 replaced the `netsh interface ipv4 add/delete route` child process
//! in the [exec] submodule with in-process IpHelper calls
//! (`CreateIpForwardEntry2` / `DeleteIpForwardEntry2`): no console window, no
//! active-code-page output to decode (a zh-CN machine prints GBK), no
//! localized-text parsing on the exec path — a failure arrives as a Win32
//! error code plus its `FormatMessage` text and goes straight to the
//! plan-layer classifier, exactly like the `sc.exe` → `windows-service`
//! switch before it (batch 1, TODO #120).
//!
//! Real-machine provenance (kept because it pinned the contracts this module
//! still carries): 2026-10-16 CI runner (en-US) and 2026-10-25/26 a zh-CN
//! Windows Server machine ran the whole add / show read-back / delete /
//! idempotent re-delete chain through netsh; the localized messages from
//! those runs are quoted in this module's classifier tests. The e2e chain
//! (`tests/windows_netsh.rs`, `tests/windows_cleanup_e2e.rs`) must re-pass
//! through the API exec on a real elevated machine — TODO #123. TODO #52
//! stays unchecked: wiring up [crate::SystemBackend] is still gated on full
//! acceptance (the full wireguardnt tunnel lifecycle, see ADR-008);
//! non-Linux platforms keep the explicit placeholder of
//! [unsupported](../../../crates/meshlet-network/src/unsupported.rs) and
//! never pretend to have a data plane (§10.3, §12.2).
//!
//! ADR-008's tradeoffs land in this module as three things:
//!
//! - **Controlled operations**: a route is addressed by its exact
//!   `(destination, interface, next-hop)` tuple — never by free text; the
//!   interface *name* is resolved to a kernel LUID through `GetIfTable2`
//!   (an alias match, so a WireGuard tunnel name containing spaces stays one
//!   value and there is no command line left to quote);
//! - **Clear privilege messages**: `ERROR_ACCESS_DENIED` (5) and
//!   `ERROR_ELEVATION_REQUIRED` (740) map to
//!   [`NetworkError::InsufficientPrivileges`], with the message naming the
//!   operation and the interface. The Win32 code channel is
//!   locale-independent; the localized `FormatMessage` text is matched
//!   broadly as a second channel, deliberately — Windows versions disagree
//!   on the exact wording, and it is better to land in the privilege class
//!   than to misreport;
//! - **Cleanable failures**: deleting a route that does not exist counts as
//!   an idempotent success (proved against the route table, then re-checked
//!   on `ERROR_NOT_FOUND`); an unknown failure fails closed as
//!   [`NetworkError::ApplyRejected`] carrying the raw code and text.
//!
//! **`store=active` (non-persistent) survives the switch.** `netsh …
//! store=active` wrote the active NSI store only, and the agent replay
//! reconciles routes back after a reboot (ADR-009). The replacement API takes
//! no store parameter. Evidence that it is the active store, not the
//! persistent one: `CreateIpForwardEntry2`/`DeleteIpForwardEntry2` drive the
//! same NSI route objects netsh wraps, `route -p add` is the documented
//! *separate* persistent mechanism (registry `PersistentRoutes`), and the
//! sibling write `SetIpInterfaceEntry` is confirmed
//! `NsiSetAllParameters(NsiActive, …)` in the NtDoc NSI headers. The
//! non-persistence is re-checked on the #123 real-machine acceptance
//! (reboot → the route must be gone).

use std::net::Ipv4Addr;

use meshlet_domain::Ipv4Cidr;

use crate::{NetworkError, RouteConfig};

/// One controlled route operation (plan state; execution in [exec]).
///
/// The name predates the batch-4 API switch (it used to render netsh argv);
/// the value it carries is API-shaped since — a target tuple, not a command
/// line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteCommand {
    /// Add a route (`gateway = None` is an on-link route, next hop 0.0.0.0).
    Add { route: RouteConfig },
    /// Delete a route; a missing target counts as an idempotent success
    /// (cleanable failure).
    Delete {
        destination: Ipv4Cidr,
        interface: String,
        gateway: Option<Ipv4Addr>,
    },
}

impl RouteCommand {
    /// The exact route target this operation addresses: destination prefix,
    /// interface alias, next hop (`None` = on-link / 0.0.0.0). The exec layer
    /// resolves the alias to a kernel LUID and the read-back helpers filter
    /// on the same tuple — plan and execution never drift (the same
    /// discipline as
    /// [nat::NatRule::iptables_args](../../../crates/meshlet-network/src/nat.rs)).
    pub fn target(&self) -> RouteTarget {
        match self {
            RouteCommand::Add { route } => RouteTarget {
                destination: route.destination,
                interface: route.interface.clone(),
                gateway: route.gateway,
            },
            RouteCommand::Delete {
                destination,
                interface,
                gateway,
            } => RouteTarget {
                destination: *destination,
                interface: interface.clone(),
                gateway: *gateway,
            },
        }
    }

    /// The operation name (used to name it in error messages).
    pub fn operation(&self) -> &'static str {
        match self {
            RouteCommand::Add { .. } => "route add",
            RouteCommand::Delete { .. } => "route delete",
        }
    }

    /// The managed interface name (used to name it in error messages).
    pub fn interface(&self) -> &str {
        match self {
            RouteCommand::Add { route } => &route.interface,
            RouteCommand::Delete { interface, .. } => interface,
        }
    }

    pub fn is_delete(&self) -> bool {
        matches!(self, RouteCommand::Delete { .. })
    }
}

/// The exact target of one route operation (see [RouteCommand::target]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteTarget {
    pub destination: Ipv4Cidr,
    pub interface: String,
    /// `None` = on-link (next hop 0.0.0.0).
    pub gateway: Option<Ipv4Addr>,
}

/// Modifying a route = **delete and rebuild** (the same idiom as the control
/// plane routes: no PATCH, modify = delete and rebuild). The API set has no
/// "set route" either; semantically it is deleting the old prefix then
/// creating the new prefix, each step being one controlled call.
pub fn replace_route_commands(old: &RouteConfig, new: &RouteConfig) -> Vec<RouteCommand> {
    vec![
        RouteCommand::Delete {
            destination: old.destination,
            interface: old.interface.clone(),
            gateway: old.gateway,
        },
        RouteCommand::Add { route: new.clone() },
    ]
}

/// Win32 error codes the plan-layer classifier keys on. The plan layer must
/// compile on any platform (the Linux CI job runs it), so — like the
/// `1060`/`1062` literals of [crate::windows_service] — they are spelled out
/// here with their `winerror.h` values; the exec layer passes the matching
/// `windows-sys` constants, which are the same numbers.
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_ELEVATION_REQUIRED: u32 = 740;
#[cfg(test)] // only the classifier's fail-closed fixture names it
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_NOT_FOUND: u32 = 1168;

/// Classify a Win32 error code (plus its `FormatMessage` text) into a backend
/// error (a pure function, unit-tested on any platform).
///
/// The **code channel is authoritative** (locale-independent): 5/740 land in
/// the privilege class without needing any wording. The text is a second,
/// deliberately broad channel — Windows versions disagree on the exact
/// wording of the privilege class (the old netsh path matched
/// `requires elevation` / `access is denied` / zh-CN `需要提升` / `拒绝访问`
/// for the same reason), so any privilege-worded text lands in
/// [`NetworkError::InsufficientPrivileges`] rather than being misreported.
/// Idempotence (an absent delete target) is not decided here — that verdict
/// is [route_already_absent] plus the exec layer's table re-proof. Any other
/// failure fails closed as [`NetworkError::ApplyRejected`] with the
/// operation, the interface, the raw code and the message (unknown does not
/// mean success, §8.3).
pub fn classify_route_failure(
    code: u32,
    output: &str,
    operation: &str,
    interface: &str,
) -> NetworkError {
    let lowered = output.to_lowercase();
    if code == ERROR_ACCESS_DENIED
        || code == ERROR_ELEVATION_REQUIRED
        || lowered.contains("requires elevation")
        || lowered.contains("access is denied")
        || lowered.contains("denied")
        // The standard zh-CN localized texts (real-machine forensics: the
        // zh-CN wording of ERROR_ELEVATION_REQUIRED is "the requested operation
        // requires elevation (running as administrator)", and
        // ERROR_ACCESS_DENIED is "access denied"). The broad-match discipline
        // holds: better to land in the privilege class than to misreport.
        || output.contains("需要提升")
        || output.contains("拒绝访问")
    {
        return NetworkError::InsufficientPrivileges(format!(
            "{operation} on interface `{interface}` requires administrator \
             privileges (run from an elevated shell); Win32 error {code}: {}",
            first_nonempty_line(output)
        ));
    }
    NetworkError::ApplyRejected(format!(
        "{operation} on interface `{interface}` failed (Win32 error {code}): {}",
        first_nonempty_line(output)
    ))
}

/// A delete reporting "the target does not exist" = an idempotent success
/// (a cleanup path reaching an empty state is not a failure; §10.3 cleanable
/// failures). The code channel first (`ERROR_NOT_FOUND` is the documented
/// no-match code of `DeleteIpForwardEntry2`), then the localized text as the
/// second channel (the netsh-era wording, kept because the classifier's
/// real-machine evidence lives there).
pub fn route_already_absent(code: u32, output: &str) -> bool {
    if code == ERROR_NOT_FOUND {
        return true;
    }
    let lowered = output.to_lowercase();
    lowered.contains("element not found")
        || lowered.contains("cannot find")
        // zh-CN real-machine forensics (2026-10-25, decoded from CP936): the
        // full netsh message for deleting a non-existent route is the zh-CN
        // localized "element not found" — matched as the localized original.
        || output.contains("找不到元素")
}

/// The `FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM)` text of a Win32 error
/// code — the localized system wording (`winerror.h` messages are translated
/// on zh-CN machines), so the classifier's second channel sees the same text
/// a user would. Unknown codes fall back to a stable ASCII rendering, never
/// to an empty string (error messages must always carry *something*).
#[cfg(target_os = "windows")]
pub fn win32_error_text(code: u32) -> String {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        FormatMessageW, FORMAT_MESSAGE_FROM_SYSTEM, FORMAT_MESSAGE_IGNORE_INSERTS,
    };

    let mut buffer = vec![0u16; 1024];
    let written = unsafe {
        FormatMessageW(
            FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            std::ptr::null(),
            code,
            0,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            std::ptr::null(),
        )
    };
    if written == 0 {
        return format!("Win32 error {code}");
    }
    // SAFETY: FormatMessageW wrote `written` UTF-16 units plus a terminator
    // into `buffer` (capacity 1024 ≥ written+1 by the API contract).
    let text = String::from_utf16_lossy(&buffer[..written as usize]);
    text.trim().trim_end_matches('.').to_string()
}

#[cfg(not(target_os = "windows"))]
pub fn win32_error_text(code: u32) -> String {
    format!("Win32 error {code}")
}

/// The first non-empty line of the output (error messages carry the raw
/// text for diagnostics).
fn first_nonempty_line(output: &str) -> &str {
    output
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("(no output)")
}

/// Parse the tabular output of `netsh interface ipv4 show route`, keeping the
/// IPv4 prefixes that **land on the given interface** (for reconciliation:
/// the reading source of the Windows-side `installed_routes`).
///
/// The judgment runs per line: the only token in the line parseable as
/// [Ipv4Cidr] is the prefix column, and the trailing token sequence equals the
/// interface-name token sequence (the interface name may contain spaces, such
/// as `Loopback Pseudo-Interface 1`). IPv6 lines (`::/0` etc.) fail to parse and
/// are skipped naturally; header/divider lines carry no CIDR token and are
/// skipped naturally.
///
/// Kept as a pure parser (the real-machine netsh text fixtures still pin it);
/// the exec-side readings go through [exec::ipv4_routes_on_interface], which
/// is fed by `GetIpForwardTable2`.
pub fn route_prefixes_on_interface(output: &str, interface: &str) -> Vec<Ipv4Cidr> {
    let name: Vec<&str> = interface.split_whitespace().collect();
    output
        .lines()
        .filter_map(|line| {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            let prefix = tokens.iter().find_map(|t| t.parse::<Ipv4Cidr>().ok())?;
            let trailing = tokens.len().saturating_sub(name.len());
            (tokens.get(trailing..)? == name.as_slice()).then_some(prefix)
        })
        .collect()
}

/// The execution layer (`#[cfg(windows)]`): in-process IpHelper calls —
/// `GetIfTable2` to resolve the interface alias to a kernel LUID,
/// `GetIpForwardTable2` to prove a route's presence (the read-back), and
/// `CreateIpForwardEntry2` / `DeleteIpForwardEntry2` for the write. No
/// spawned `netsh`, no active-code-page decoding, no localized-text parsing
/// on the exec path: a failure arrives as a Win32 error code plus its
/// `FormatMessage` text and goes to [classify_route_failure].
///
/// The three-state contract is unchanged: success / idempotent success /
/// classified failure. Idempotence is **proved, not parsed**: a delete whose
/// target tuple is absent from the table succeeds before any write is
/// attempted, and `ERROR_NOT_FOUND` on the write is re-checked against the
/// table (a lost race must not be reported as applied); an add whose tuple
/// already exists (`ERROR_OBJECT_ALREADY_EXISTS`) is the same route already
/// in place — the reconciliation target — a success.
///
/// The tuple lookup doubles as the duplicate guard: re-applying an unchanged
/// plan adds nothing (the old netsh form failed on a duplicate with "The
/// object already exists", which was never classified as success).
#[cfg(target_os = "windows")]
pub mod exec {
    use super::{classify_route_failure, RouteCommand, RouteTarget};
    use crate::{ApplyResult, NetworkError};

    use std::ffi::c_void;
    use std::net::Ipv4Addr;

    use meshlet_domain::Ipv4Cidr;
    use windows_sys::Win32::Foundation::{
        ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, ERROR_SUCCESS,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CreateIpForwardEntry2, DeleteIpForwardEntry2, FreeMibTable, GetIfTable2,
        GetIpForwardTable2, GetIpInterfaceEntry, GetUnicastIpAddressTable,
        InitializeIpForwardEntry, InitializeIpInterfaceEntry, SetIpInterfaceEntry, MIB_IF_ROW2,
        MIB_IF_TABLE2, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
        MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, IN_ADDR, MIB_IPPROTO_NETMGMT, SOCKADDR_INET,
    };
    #[cfg(test)]
    use windows_sys::Win32::Networking::WinSock::{SOCKADDR_IN, SOCKADDR_IN6};

    /// Run one controlled route operation: success / idempotent success /
    /// classified failure, three states.
    pub fn run_route_command(command: &RouteCommand) -> Result<ApplyResult, NetworkError> {
        let target = command.target();
        let luid = luid_of_alias(&target.interface)?;
        // Presence first: it is both the idempotence proof for deletes and
        // the duplicate guard for adds (the tuple match is exact — prefix,
        // interface LUID and next hop).
        let present = route_tuple_in_table(luid, &target)?;
        if command.is_delete() {
            if !present {
                return Ok(ApplyResult::ok());
            }
        } else if present {
            return Ok(ApplyResult::ok());
        }
        let mut row = std::mem::MaybeUninit::<MIB_IPFORWARD_ROW2>::zeroed();
        unsafe {
            InitializeIpForwardEntry(row.as_mut_ptr());
            let row = &mut *row.as_mut_ptr();
            row.InterfaceLuid = std::mem::transmute::<u64, NET_LUID_LH>(luid);
            row.DestinationPrefix.Prefix.si_family = AF_INET;
            row.DestinationPrefix.Prefix.Ipv4.sin_addr = in_addr_of(target.destination.network());
            row.DestinationPrefix.PrefixLength = target.destination.prefix_len();
            row.NextHop.si_family = AF_INET;
            row.NextHop.Ipv4.sin_addr = in_addr_of(target.gateway.unwrap_or(Ipv4Addr::UNSPECIFIED));
            row.Protocol = MIB_IPPROTO_NETMGMT;
        }
        let code = unsafe {
            if command.is_delete() {
                DeleteIpForwardEntry2(row.as_ptr())
            } else {
                CreateIpForwardEntry2(row.as_ptr())
            }
        };
        if code == ERROR_SUCCESS {
            return Ok(ApplyResult::ok());
        }
        // Both "already there" verdicts resolve through the table again: a
        // stale presence bit or a lost race must never be reported as
        // applied on faith.
        if code == ERROR_OBJECT_ALREADY_EXISTS && !command.is_delete() {
            return if route_tuple_in_table(luid, &target)? {
                Ok(ApplyResult::ok())
            } else {
                Err(classify_route_failure(
                    code,
                    &crate::windows_routes::win32_error_text(code),
                    command.operation(),
                    command.interface(),
                ))
            };
        }
        if code == ERROR_NOT_FOUND && command.is_delete() {
            return if route_tuple_in_table(luid, &target)? {
                Err(classify_route_failure(
                    code,
                    &crate::windows_routes::win32_error_text(code),
                    command.operation(),
                    command.interface(),
                ))
            } else {
                Ok(ApplyResult::ok())
            };
        }
        Err(classify_route_failure(
            code,
            &crate::windows_routes::win32_error_text(code),
            command.operation(),
            command.interface(),
        ))
    }

    /// The kernel LUID of the interface whose **alias** (the friendly name
    /// `RouteConfig.interface` carries — a WireGuard tunnel name may contain
    /// spaces) equals `alias`, compared case-insensitively (the old netsh
    /// lookup was case-insensitive too). A missing interface fails closed as
    /// [`NetworkError::ApplyRejected`] naming the interface **and** the
    /// no-match code channel (`ERROR_NOT_FOUND` through
    /// [classify_route_failure]) — the same verdict netsh gave for a
    /// nonexistent `interface=`, now with the locale-independent code the
    /// acceptance evidence pins.
    pub fn luid_of_alias(alias: &str) -> Result<u64, NetworkError> {
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        let code = unsafe { GetIfTable2(&mut table) };
        if code != ERROR_SUCCESS {
            return Err(NetworkError::ApplyRejected(format!(
                "route lookup of interface `{alias}` failed (Win32 error {code}): {}",
                crate::windows_routes::win32_error_text(code)
            )));
        }
        let found = (0..unsafe { (*table).NumEntries }).find_map(|i| {
            // SAFETY: `table` is a valid GetIfTable2 allocation with
            // NumEntries rows; i < NumEntries by the range.
            let row: *const MIB_IF_ROW2 = unsafe { (*table).Table.as_ptr().add(i as usize) };
            let wide = unsafe { std::slice::from_raw_parts((*row).Alias.as_ptr(), 257) };
            let name = String::from_utf16_lossy(wide);
            let name = name.trim_end_matches('\0');
            name.eq_ignore_ascii_case(alias)
                .then(|| unsafe { (*row).InterfaceLuid.Value })
        });
        unsafe { FreeMibTable(table.cast::<c_void>()) };
        // A missing alias is `ERROR_NOT_FOUND` (1168) — the same no-match code
        // `DeleteIpForwardEntry2` reports for an absent route — so the verdict
        // goes through the shared classifier: the message keeps the human
        // sentence *and* carries the locale-independent code channel
        // (`Win32 error 1168` + the `FormatMessage` text) the acceptance
        // evidence pins, instead of a bare sentence with no code.
        found.ok_or_else(|| {
            classify_route_failure(
                ERROR_NOT_FOUND,
                &crate::windows_routes::win32_error_text(ERROR_NOT_FOUND),
                "route lookup",
                alias,
            )
        })
    }

    /// Whether the route table holds an IPv4 row with exactly this target
    /// tuple: destination prefix, interface LUID, next hop (`None` =
    /// on-link / 0.0.0.0).
    pub fn route_tuple_in_table(luid: u64, target: &RouteTarget) -> Result<bool, NetworkError> {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        let code = unsafe { GetIpForwardTable2(AF_INET, &mut table) };
        if code != ERROR_SUCCESS {
            return Err(NetworkError::Io(format!(
                "read the IPv4 route table failed (Win32 error {code}): {}",
                crate::windows_routes::win32_error_text(code)
            )));
        }
        let found = (0..unsafe { (*table).NumEntries }).any(|i| {
            // SAFETY: `table` is a valid GetIpForwardTable2 allocation with
            // NumEntries rows; i < NumEntries by the range.
            let row: *const MIB_IPFORWARD_ROW2 = unsafe { (*table).Table.as_ptr().add(i as usize) };
            let row_luid = unsafe { (*row).InterfaceLuid.Value };
            let prefix = unsafe { (*row).DestinationPrefix.Prefix };
            let prefix_length = unsafe { (*row).DestinationPrefix.PrefixLength };
            let next_hop = unsafe { (*row).NextHop };
            row_luid == luid
                && ipv4_addr_of(prefix) == target.destination.network()
                && prefix_length == target.destination.prefix_len()
                && ipv4_addr_of(next_hop) == target.gateway.unwrap_or(Ipv4Addr::UNSPECIFIED)
        });
        unsafe { FreeMibTable(table.cast::<c_void>()) };
        Ok(found)
    }

    /// The IPv4 prefixes (the reading source of `installed_routes`) that land
    /// on `interface`, straight from `GetIpForwardTable2` — the API twin of
    /// [super::route_prefixes_on_interface] (which parses the netsh text and
    /// stays as the text fixture's parser).
    pub fn ipv4_routes_on_interface(interface: &str) -> Result<Vec<Ipv4Cidr>, NetworkError> {
        let luid = luid_of_alias(interface)?;
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        let code = unsafe { GetIpForwardTable2(AF_INET, &mut table) };
        if code != ERROR_SUCCESS {
            return Err(NetworkError::Io(format!(
                "read the IPv4 route table failed (Win32 error {code}): {}",
                crate::windows_routes::win32_error_text(code)
            )));
        }
        let mut prefixes = Vec::new();
        for i in 0..unsafe { (*table).NumEntries } {
            // SAFETY: `table` is a valid GetIpForwardTable2 allocation with
            // NumEntries rows; i < NumEntries by the range.
            let row: *const MIB_IPFORWARD_ROW2 = unsafe { (*table).Table.as_ptr().add(i as usize) };
            if unsafe { (*row).InterfaceLuid.Value } != luid {
                continue;
            }
            let Ok(prefix) = Ipv4Cidr::new(
                ipv4_addr_of(unsafe { (*row).DestinationPrefix.Prefix }),
                unsafe { (*row).DestinationPrefix.PrefixLength },
            ) else {
                continue; // non-network host bits (defensive; the stack stores networks)
            };
            prefixes.push(prefix);
        }
        unsafe { FreeMibTable(table.cast::<c_void>()) };
        Ok(prefixes)
    }

    /// The interface's kernel LUID by alias — the identity half of the
    /// round-trip pinned by the exec tests (resolve → LUID → resolve again).
    pub fn interface_luid(alias: &str) -> Result<u64, NetworkError> {
        luid_of_alias(alias)
    }

    /// The interface's kernel LUID by **index** (the column `route print`
    /// reports as `Idx`).
    pub fn luid_of_index(index: u32) -> Result<u64, NetworkError> {
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        let code = unsafe { GetIfTable2(&mut table) };
        if code != ERROR_SUCCESS {
            return Err(NetworkError::Io(format!(
                "read the interface table failed (Win32 error {code}): {}",
                crate::windows_routes::win32_error_text(code)
            )));
        }
        let found = (0..unsafe { (*table).NumEntries }).find_map(|i| {
            // SAFETY: `table` is a valid GetIfTable2 allocation with
            // NumEntries rows; i < NumEntries by the range.
            let row: *const MIB_IF_ROW2 = unsafe { (*table).Table.as_ptr().add(i as usize) };
            (unsafe { (*row).InterfaceIndex } == index)
                .then(|| unsafe { (*row).InterfaceLuid.Value })
        });
        unsafe { FreeMibTable(table.cast::<c_void>()) };
        found.ok_or_else(|| {
            NetworkError::Io(format!(
                "route table row names interface index {index}, which is not in the interface table"
            ))
        })
    }

    /// One IPv4 route-table row, read straight from `GetIpForwardTable2` —
    /// the in-process twin of the `route print` active-routes section (which
    /// the diagnostics `route_table` contract renders).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Ipv4RouteRow {
        /// Network address (`0.0.0.0` = default route).
        pub destination: Ipv4Addr,
        pub prefix_len: u8,
        /// Next hop; `None` = on-link (`route print` prints `0.0.0.0` /
        /// `On-link`).
        pub gateway: Option<Ipv4Addr>,
        /// The **primary address** on the interface (the column `route print`
        /// shows as `Interface` — `alias_by_ip` maps it back to the alias).
        pub interface_address: Option<Ipv4Addr>,
        /// Route metric offset + interface metric — the complete metric, the
        /// same composition `route print` reports.
        pub metric: u32,
        pub interface_index: u32,
    }

    /// Every IPv4 route in the kernel table (active store), read through one
    /// `GetIpForwardTable2` call — the reading source of the diagnostics
    /// `route_table` (was: spawn `route print` and decode its code page).
    pub fn ipv4_route_rows() -> Result<Vec<Ipv4RouteRow>, NetworkError> {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        let code = unsafe { GetIpForwardTable2(AF_INET, &mut table) };
        if code != ERROR_SUCCESS {
            return Err(NetworkError::Io(format!(
                "read the IPv4 route table failed (Win32 error {code}): {}",
                crate::windows_routes::win32_error_text(code)
            )));
        }
        let interface_metrics = interface_metrics_by_index();
        let interface_addresses = primary_addresses_by_index();
        let mut rows = Vec::new();
        for i in 0..unsafe { (*table).NumEntries } {
            // SAFETY: `table` is a valid GetIpForwardTable2 allocation with
            // NumEntries rows; i < NumEntries by the range.
            let row: *const MIB_IPFORWARD_ROW2 = unsafe { (*table).Table.as_ptr().add(i as usize) };
            let destination = unsafe { (*row).DestinationPrefix.Prefix };
            let prefix_len = unsafe { (*row).DestinationPrefix.PrefixLength };
            let next_hop = unsafe { (*row).NextHop };
            let next_hop = ipv4_addr_of(next_hop);
            let interface_index = unsafe { (*row).InterfaceIndex };
            rows.push(Ipv4RouteRow {
                destination: ipv4_addr_of(destination),
                prefix_len,
                gateway: (next_hop != Ipv4Addr::UNSPECIFIED).then_some(next_hop),
                interface_address: interface_addresses.get(&interface_index).copied(),
                metric: unsafe { (*row).Metric }
                    + interface_metrics
                        .get(&interface_index)
                        .copied()
                        .unwrap_or(0),
                interface_index,
            });
        }
        unsafe { FreeMibTable(table.cast::<c_void>()) };
        Ok(rows)
    }

    /// Rendered `route print`-shaped lines for the diagnostics `route_table`
    /// contract — the raw surface `agent diag` prints and
    /// `diag::parse_route_print` parses. The header and column layout follow
    /// the en-US `route print -4` stable layout (the parser splits five
    /// columns on whitespace and keys the section on `Active Routes:` +
    /// `Network Destination`/`Netmask`/`Gateway`, so localized `route print`
    /// output parsed through the same function is byte-shape compatible);
    /// interface names come from the `Idx` column of `route print`, resolved
    /// back to the alias through the interface table.
    pub fn route_print_lines() -> Result<Vec<String>, NetworkError> {
        let rows = ipv4_route_rows()?;
        let mut lines = vec![
            "======================================================================".to_string(),
            "Interface List".to_string(),
            "======================================================================".to_string(),
            String::new(),
            "IPv4 Route Table".to_string(),
            "======================================================================".to_string(),
            "Active Routes:".to_string(),
            format!(
                "{:>24} {:>16} {:>15} {:>15} {:>9}",
                "Network Destination", "Netmask", "Gateway", "Interface", "Metric"
            ),
        ];
        for row in rows {
            let via = row
                .gateway
                .map_or_else(|| "On-link".to_string(), |gateway| gateway.to_string());
            let dev = row
                .interface_address
                .map(|address| address.to_string())
                .unwrap_or_else(|| format!("#{}", row.interface_index));
            lines.push(format!(
                "{:>15} {:>15} {:>15} {:>15} {:>9}",
                row.destination,
                netmask_of(row.prefix_len),
                via,
                dev,
                row.metric
            ));
        }
        lines.push(
            "=======================================================================".to_string(),
        );
        lines.push("Persistent Routes:".to_string());
        lines.push("  None".to_string());
        Ok(lines)
    }

    /// A prefix length as dotted-decimal netmask (the `route print` netmask
    /// column); an out-of-range length renders as a sensible endpoint rather
    /// than panicking — a rendering path must never abort.
    fn netmask_of(prefix_len: u8) -> Ipv4Addr {
        match prefix_len {
            0 => Ipv4Addr::UNSPECIFIED,
            length if length >= 32 => Ipv4Addr::BROADCAST,
            length => Ipv4Addr::from(u32::MAX ^ (u32::MAX >> length)),
        }
    }

    /// `netsh interface ipv4 show subinterfaces`' MTU column, straight from
    /// `GetIfTable2.Mtu` — the interface MTU reading (was: spawn netsh and
    /// parse the tabular text). `None` when the alias cannot be resolved
    /// (interface not present), preserving the old "nothing readable → None"
    /// contract the drift verdict relies on.
    pub fn interface_mtu(interface: &str) -> Option<u32> {
        let luid = luid_of_alias(interface).ok()?;
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        let code = unsafe { GetIfTable2(&mut table) };
        if code != ERROR_SUCCESS {
            return None;
        }
        let found = (0..unsafe { (*table).NumEntries }).find_map(|i| {
            // SAFETY: `table` is a valid GetIfTable2 allocation with
            // NumEntries rows; i < NumEntries by the range.
            let row: *const MIB_IF_ROW2 = unsafe { (*table).Table.as_ptr().add(i as usize) };
            (unsafe { (*row).InterfaceLuid.Value } == luid).then(|| unsafe { (*row).Mtu })
        });
        unsafe { FreeMibTable(table.cast::<c_void>()) };
        found
    }

    /// The IPv4 default routes (destination 0.0.0.0/0), one per kernel row:
    /// the next hop as a string (the egress layer's `parse_gateway` decides
    /// on-link/empty), the interface alias, and the complete effective metric
    /// (route offset + interface metric) — the reading source of
    /// `egress_outlets_sync` (was: spawn PowerShell `Get-NetRoute` and parse
    /// its JSON).
    pub fn ipv4_default_routes() -> Result<Vec<(String, String, u32)>, NetworkError> {
        let rows = ipv4_route_rows()?;
        let aliases = aliases_by_index();
        Ok(rows
            .into_iter()
            .filter(|row| row.destination == Ipv4Addr::UNSPECIFIED && row.prefix_len == 0)
            .map(|row| {
                let interface = aliases
                    .get(&row.interface_index)
                    .cloned()
                    .unwrap_or_default();
                (
                    row.gateway
                        .map(|gateway| gateway.to_string())
                        .unwrap_or_default(),
                    interface,
                    row.metric,
                )
            })
            .collect())
    }

    /// `(alias, address, prefix)` of every IPv4 unicast address on the
    /// machine — the reading source of the backend's LAN inventory (was:
    /// spawn PowerShell `Get-NetIPAddress` and parse its JSON).
    pub fn ipv4_unicast_addresses() -> Result<Vec<(String, Ipv4Addr, u8)>, NetworkError> {
        let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
        let code = unsafe { GetUnicastIpAddressTable(AF_INET, &mut table) };
        if code != ERROR_SUCCESS {
            return Err(NetworkError::Io(format!(
                "read the IPv4 address table failed (Win32 error {code}): {}",
                crate::windows_routes::win32_error_text(code)
            )));
        }
        // One interface-table pass for every row's alias (see `aliases_by_index`).
        let aliases = aliases_by_index();
        let mut entries = Vec::new();
        for i in 0..unsafe { (*table).NumEntries } {
            // SAFETY: `table` is a valid GetUnicastIpAddressTable allocation
            // with NumEntries rows; i < NumEntries by the range.
            let row: *const MIB_UNICASTIPADDRESS_ROW =
                unsafe { (*table).Table.as_ptr().add(i as usize) };
            let address = ipv4_addr_of(unsafe { (*row).Address });
            if address.is_loopback() || address.is_unspecified() {
                continue;
            }
            let interface_index = unsafe { (*row).InterfaceIndex };
            let alias = aliases.get(&interface_index).cloned().unwrap_or_default();
            entries.push((alias, address, unsafe { (*row).OnLinkPrefixLength }));
        }
        unsafe { FreeMibTable(table.cast::<c_void>()) };
        Ok(entries)
    }

    /// The complete metric (interface `Metric`) of one interface by index —
    /// the read-back gate of the egress re-weight (the plan's `verify_ordering`
    /// demands a real number; 0 stays "unreadable").
    pub fn interface_metric(index: u32) -> Result<u32, NetworkError> {
        let luid = luid_of_index(index)?;
        metric_of_luid(luid, index)
    }

    /// `(alias, interface metric)` of every interface — the reading the egress
    /// re-weight plans against (was: spawn PowerShell `Get-NetIPInterface`
    /// and parse its JSON).
    pub fn ipv4_interface_metrics() -> Vec<(String, u32)> {
        let mut metrics = Vec::new();
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if unsafe { GetIfTable2(&mut table) } != ERROR_SUCCESS {
            return metrics;
        }
        for i in 0..unsafe { (*table).NumEntries } {
            // SAFETY: `table` is a valid GetIfTable2 allocation with
            // NumEntries rows; i < NumEntries by the range.
            let row: *const MIB_IF_ROW2 = unsafe { (*table).Table.as_ptr().add(i as usize) };
            let luid = unsafe { (*row).InterfaceLuid.Value };
            let index = unsafe { (*row).InterfaceIndex };
            // The row already carries its alias: re-resolving it through
            // `alias_of_luid` re-reads the whole table per row (O(n²) kernel
            // calls — ~200 ms each on some machines, see `aliases_by_index`).
            let alias = from_utf16_z(unsafe { &(*row).Alias });
            if alias.is_empty() {
                continue;
            }
            // An unreadable metric skips the row (the old JSON reading simply
            // had no row for it either).
            if let Ok(metric) = metric_of_luid(luid, index) {
                metrics.push((alias, metric));
            }
        }
        unsafe { FreeMibTable(table.cast::<c_void>()) };
        metrics
    }

    /// The first non-loopback IPv4 address on `interface` — the `-S` source
    /// for the interface-pinned probe (was: spawn PowerShell
    /// `Get-NetIPAddress` and parse its JSON). `None` when the alias cannot
    /// be resolved or the interface carries no usable address (the probe then
    /// degrades to probeless, exactly as the old reading did).
    pub fn interface_ipv4(interface: &str) -> Option<Ipv4Addr> {
        let luid = luid_of_alias(interface).ok()?;
        interface_primary_address(luid)
    }

    /// `(alias, NDIS physical medium)` of every interface — the reading the
    /// egress media join uses (was: spawn PowerShell `Get-NetAdapter` and
    /// parse its `PhysicalMediaType` text). The raw NDIS value keeps the
    /// mapping discipline in the plan layer ([media_from_ndis] analog lives
    /// in egress), never a guessed string.
    pub fn interface_media() -> Vec<(String, i32)> {
        let mut media = Vec::new();
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if unsafe { GetIfTable2(&mut table) } != ERROR_SUCCESS {
            return media;
        }
        for i in 0..unsafe { (*table).NumEntries } {
            // SAFETY: `table` is a valid GetIfTable2 allocation with
            // NumEntries rows; i < NumEntries by the range.
            let row: *const MIB_IF_ROW2 = unsafe { (*table).Table.as_ptr().add(i as usize) };
            // Same row-local alias as `ipv4_interface_metrics`: no second
            // table read per row.
            let alias = from_utf16_z(unsafe { &(*row).Alias });
            if alias.is_empty() {
                continue;
            }
            media.push((alias, unsafe { (*row).PhysicalMediumType }));
        }
        unsafe { FreeMibTable(table.cast::<c_void>()) };
        media
    }

    /// Set one interface's IPv4 metric through `SetIpInterfaceEntry`
    /// (`UseAutomaticMetric = 0` + `Metric = N` — the exact sequence the
    /// vendor wireguard-nt bindings use; was: spawn
    /// `netsh interface ipv4 set interface … metric=N store=active`).
    /// `SetIpInterfaceEntry` writes the active NSI store only (NtDoc:
    /// `InternalSetIpInterfaceEntry: NsiSetAllParameters(NsiActive, …)`), so
    /// the ADR-009 non-persistence of `store=active` is preserved.
    pub fn set_interface_metric(interface: &str, metric: u32) -> Result<(), NetworkError> {
        let luid = luid_of_alias(interface)?;
        let mut row = std::mem::MaybeUninit::<MIB_IPINTERFACE_ROW>::zeroed();
        let code = unsafe {
            InitializeIpInterfaceEntry(row.as_mut_ptr());
            let row_ptr = row.as_mut_ptr();
            (*row_ptr).Family = AF_INET;
            (*row_ptr).InterfaceLuid = std::mem::transmute::<u64, NET_LUID_LH>(luid);
            let code = GetIpInterfaceEntry(row_ptr);
            if code != ERROR_SUCCESS {
                return Err(classify_route_failure(
                    code,
                    &crate::windows_routes::win32_error_text(code),
                    "set interface metric",
                    interface,
                ));
            }
            (*row_ptr).UseAutomaticMetric = 0;
            (*row_ptr).Metric = metric;
            SetIpInterfaceEntry(row_ptr)
        };
        if code != ERROR_SUCCESS {
            return Err(classify_route_failure(
                code,
                &crate::windows_routes::win32_error_text(code),
                "set interface metric",
                interface,
            ));
        }
        Ok(())
    }

    /// The primary IPv4 address on an interface (the column `route print`
    /// shows as `Interface`), or `None` when the interface carries none.
    pub fn interface_primary_address(luid: u64) -> Option<Ipv4Addr> {
        let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
        let code = unsafe { GetUnicastIpAddressTable(AF_INET, &mut table) };
        if code != ERROR_SUCCESS {
            return None;
        }
        let mut found = None;
        for i in 0..unsafe { (*table).NumEntries } {
            // SAFETY: `table` is a valid GetUnicastIpAddressTable allocation
            // with NumEntries rows; i < NumEntries by the range.
            let row: *const MIB_UNICASTIPADDRESS_ROW =
                unsafe { (*table).Table.as_ptr().add(i as usize) };
            if unsafe { (*row).InterfaceLuid.Value } != luid {
                continue;
            }
            let address = ipv4_addr_of(unsafe { (*row).Address });
            if !address.is_loopback() && !address.is_unspecified() {
                found = Some(address);
                break;
            }
        }
        unsafe { FreeMibTable(table.cast::<c_void>()) };
        found
    }

    /// The interface metric table by index (`GetIpInterfaceEntry` per
    /// interface — cheap in-process calls; a failure skips that interface's
    /// metric, i.e. the effective metric falls back to the route offset,
    /// exactly what an unreadable metric means).
    fn interface_metrics_by_index() -> std::collections::HashMap<u32, u32> {
        let mut metrics = std::collections::HashMap::new();
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if unsafe { GetIfTable2(&mut table) } != ERROR_SUCCESS {
            return metrics;
        }
        for i in 0..unsafe { (*table).NumEntries } {
            // SAFETY: `table` is a valid GetIfTable2 allocation with
            // NumEntries rows; i < NumEntries by the range.
            let row: *const MIB_IF_ROW2 = unsafe { (*table).Table.as_ptr().add(i as usize) };
            let index = unsafe { (*row).InterfaceIndex };
            let luid = unsafe { (*row).InterfaceLuid.Value };
            if let Ok(metric) = metric_of_luid(luid, index) {
                metrics.insert(index, metric);
            }
        }
        unsafe { FreeMibTable(table.cast::<c_void>()) };
        metrics
    }

    /// The primary address of every interface by index (for the `route print`
    /// `Interface` column and the alias-by-IP mapping).
    fn primary_addresses_by_index() -> std::collections::HashMap<u32, Ipv4Addr> {
        let mut addresses = std::collections::HashMap::new();
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if unsafe { GetIfTable2(&mut table) } != ERROR_SUCCESS {
            return addresses;
        }
        for i in 0..unsafe { (*table).NumEntries } {
            // SAFETY: `table` is a valid GetIfTable2 allocation with
            // NumEntries rows; i < NumEntries by the range.
            let row: *const MIB_IF_ROW2 = unsafe { (*table).Table.as_ptr().add(i as usize) };
            let index = unsafe { (*row).InterfaceIndex };
            let luid = unsafe { (*row).InterfaceLuid.Value };
            if let Some(address) = interface_primary_address(luid) {
                addresses.insert(index, address);
            }
        }
        unsafe { FreeMibTable(table.cast::<c_void>()) };
        addresses
    }

    /// `GetIpInterfaceEntry` for one interface by LUID (the family pinned to
    /// IPv4); the caller supplies the index for error messages.
    fn metric_of_luid(luid: u64, index: u32) -> Result<u32, NetworkError> {
        let mut row = std::mem::MaybeUninit::<MIB_IPINTERFACE_ROW>::zeroed();
        unsafe {
            InitializeIpInterfaceEntry(row.as_mut_ptr());
            let row_ptr = row.as_mut_ptr();
            (*row_ptr).Family = AF_INET;
            (*row_ptr).InterfaceLuid = std::mem::transmute::<u64, NET_LUID_LH>(luid);
            let code = GetIpInterfaceEntry(row_ptr);
            if code != ERROR_SUCCESS {
                return Err(NetworkError::Io(format!(
                    "read the interface metric of index {index} failed (Win32 error {code}): {}",
                    crate::windows_routes::win32_error_text(code)
                )));
            }
            Ok((*row_ptr).Metric)
        }
    }

    /// The alias of an interface LUID (empty when the LUID is unknown).
    pub fn alias_of_luid(luid: u64) -> String {
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        let code = unsafe { GetIfTable2(&mut table) };
        if code != ERROR_SUCCESS {
            return String::new();
        }
        let found = (0..unsafe { (*table).NumEntries }).find_map(|i| {
            // SAFETY: `table` is a valid GetIfTable2 allocation with
            // NumEntries rows; i < NumEntries by the range.
            let row: *const MIB_IF_ROW2 = unsafe { (*table).Table.as_ptr().add(i as usize) };
            let matched = unsafe { (*row).InterfaceLuid.Value } == luid;
            matched.then(|| from_utf16_z(unsafe { &(*row).Alias }))
        });
        unsafe { FreeMibTable(table.cast::<c_void>()) };
        found.unwrap_or_default()
    }

    /// `(alias, description)` of every interface — the wireguard-nt OS-alias
    /// lookup reads `Description` here (was: spawn PowerShell `Get-NetAdapter`
    /// and parse its `InterfaceDescription` JSON). An empty list means the
    /// table read failed (callers distinguish "no match" from "no reading").
    pub fn interface_aliases() -> Vec<(String, String)> {
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if unsafe { GetIfTable2(&mut table) } != ERROR_SUCCESS {
            return Vec::new();
        }
        let mut aliases = Vec::new();
        for i in 0..unsafe { (*table).NumEntries } {
            // SAFETY: `table` is a valid GetIfTable2 allocation with
            // NumEntries rows; i < NumEntries by the range.
            let row: *const MIB_IF_ROW2 = unsafe { (*table).Table.as_ptr().add(i as usize) };
            let alias = from_utf16_z(unsafe { &(*row).Alias });
            if alias.is_empty() {
                continue;
            }
            aliases.push((alias, from_utf16_z(unsafe { &(*row).Description })));
        }
        unsafe { FreeMibTable(table.cast::<c_void>()) };
        aliases
    }

    /// A NUL-padded fixed-size UTF-16 buffer (the `MIB_IF_ROW2` name fields)
    /// as a `String` — the NULs are padding, not content.
    pub fn from_utf16_z<const N: usize>(buffer: &[u16; N]) -> String {
        String::from_utf16_lossy(buffer)
            .trim_end_matches('\0')
            .to_string()
    }

    /// The alias of an interface by its GUID (the WLAN API identifies
    /// interfaces by GUID, `GetIfTable2` carries both). `None` when the GUID
    /// is unknown or the alias is empty.
    pub fn alias_of_guid(guid: &windows_sys::core::GUID) -> Option<String> {
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if unsafe { GetIfTable2(&mut table) } != ERROR_SUCCESS {
            return None;
        }
        let found = (0..unsafe { (*table).NumEntries }).find_map(|i| {
            // SAFETY: `table` is a valid GetIfTable2 allocation with
            // NumEntries rows; i < NumEntries by the range.
            let row: *const MIB_IF_ROW2 = unsafe { (*table).Table.as_ptr().add(i as usize) };
            let row_guid = unsafe { (*row).InterfaceGuid };
            let matches = row_guid.data1 == guid.data1
                && row_guid.data2 == guid.data2
                && row_guid.data3 == guid.data3
                && row_guid.data4 == guid.data4;
            matches.then(|| from_utf16_z(unsafe { &(*row).Alias }))
        });
        unsafe { FreeMibTable(table.cast::<c_void>()) };
        found.filter(|alias| !alias.is_empty())
    }

    /// The interface GUID of the interface whose **alias** equals
    /// `interface` (case-insensitive, the same lookup as [luid_of_alias]) —
    /// the reverse of [alias_of_guid]. NLM identifies connections by the
    /// adapter GUID `GetIfTable2` reports, so the COM network-category face
    /// ([crate::windows_firewall_com]) resolves the managed interface name
    /// through this function. `None` = the alias does not exist (a failed
    /// resolve the caller reports instead of fabricating a reading).
    pub fn alias_guid(interface: &str) -> Option<windows_sys::core::GUID> {
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if unsafe { GetIfTable2(&mut table) } != ERROR_SUCCESS {
            return None;
        }
        let found = (0..unsafe { (*table).NumEntries }).find_map(|i| {
            // SAFETY: `table` is a valid GetIfTable2 allocation with
            // NumEntries rows; i < NumEntries by the range.
            let row: *const MIB_IF_ROW2 = unsafe { (*table).Table.as_ptr().add(i as usize) };
            let alias = from_utf16_z(unsafe { &(*row).Alias });
            alias
                .eq_ignore_ascii_case(interface)
                .then(|| unsafe { (*row).InterfaceGuid })
        });
        unsafe { FreeMibTable(table.cast::<c_void>()) };
        found
    }

    /// One `GetIfTable2` pass: every interface index mapped to its alias.
    ///
    /// [`ipv4_unicast_addresses`] / [`ipv4_default_routes`] used to resolve
    /// each row through an index→LUID→alias pair of lookups, each re-reading
    /// the whole interface table twice per row. On a machine where
    /// `GetIfTable2` costs ~200 ms that turned a 9-row address read into
    /// ~4 s **on the reconcile thread** (the heartbeat's `direct_report`
    /// runs there by design, since the endpoint ledger is not `Sync`),
    /// stretching every tick far past its latency budget. One table read +
    /// an in-memory map keeps the row loop O(n) against a single kernel
    /// call; a row whose index is missing or whose alias is empty yields
    /// `""` exactly like the old `unwrap_or_default()`.
    fn aliases_by_index() -> std::collections::HashMap<u32, String> {
        let mut map = std::collections::HashMap::new();
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if unsafe { GetIfTable2(&mut table) } != ERROR_SUCCESS {
            return map;
        }
        for i in 0..unsafe { (*table).NumEntries } {
            // SAFETY: `table` is a valid GetIfTable2 allocation with
            // NumEntries rows; i < NumEntries by the range.
            let row: *const MIB_IF_ROW2 = unsafe { (*table).Table.as_ptr().add(i as usize) };
            let index = unsafe { (*row).InterfaceIndex };
            map.insert(index, from_utf16_z(unsafe { &(*row).Alias }));
        }
        unsafe { FreeMibTable(table.cast::<c_void>()) };
        map
    }

    /// An IPv4 address as the `IN_ADDR` union the SOCKADDR_INET rows carry
    /// (the octets keep their network byte order — the same fill the vendor
    /// wireguard-nt bindings use).
    fn in_addr_of(address: Ipv4Addr) -> IN_ADDR {
        // SAFETY: IN_ADDR is a 4-byte union; the octet array is exactly its
        // size and alignment (u8 has no alignment requirement).
        unsafe { std::mem::transmute::<[u8; 4], IN_ADDR>(address.octets()) }
    }

    /// Read an IPv4 address back out of a SOCKADDR_INET (family-tagged union;
    /// the caller guarantees the row is AF_INET).
    fn ipv4_addr_of(sockaddr: SOCKADDR_INET) -> Ipv4Addr {
        // SAFETY: reading the Ipv4 arm of the union; the rows this module
        // passes are AF_INET (the table was fetched with AF_INET).
        let sockaddr_in = unsafe { sockaddr.Ipv4 };
        let bytes: [u8; 4] =
            unsafe { std::mem::transmute::<IN_ADDR, [u8; 4]>(sockaddr_in.sin_addr) };
        Ipv4Addr::from(bytes)
    }

    /// The `SOCKADDR_INET` layout facts used above, pinned so an upstream
    /// re-layout of the windows-sys union fails here instead of silently
    /// producing a wrong address.
    #[cfg(test)]
    mod layout_tests {
        use super::*;

        #[test]
        fn sockaddr_inet_layout_is_the_ipv6_sized_union_with_ipv4_at_offset_zero() {
            // The union takes the size of its largest arm (the IPv6 sockaddr,
            // 28 bytes) — the IPv4 arm is a 16-byte prefix of it, at offset 0.
            assert_eq!(
                std::mem::size_of::<SOCKADDR_INET>(),
                std::mem::size_of::<SOCKADDR_IN6>()
            );
            assert_eq!(std::mem::size_of::<SOCKADDR_IN>(), 16);
            assert_eq!(std::mem::offset_of!(SOCKADDR_INET, Ipv4), 0);
            assert_eq!(std::mem::size_of::<IN_ADDR>(), 4);
        }

        #[test]
        fn in_addr_round_trip_keeps_octet_order() {
            let address = Ipv4Addr::new(10, 240, 0, 4);
            assert_eq!(ipv4_addr_of(sockaddr_v4(address)), address);
        }

        fn sockaddr_v4(address: Ipv4Addr) -> SOCKADDR_INET {
            SOCKADDR_INET {
                Ipv4: SOCKADDR_IN {
                    sin_family: AF_INET,
                    sin_port: 0,
                    sin_addr: in_addr_of(address),
                    sin_zero: [0; 8],
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(interface: &str, gateway: Option<Ipv4Addr>) -> RouteConfig {
        RouteConfig {
            destination: "10.241.1.0/24".parse().unwrap(),
            interface: interface.into(),
            gateway,
        }
    }

    /// The target tuple round-trips the RouteConfig fields the exec layer
    /// addresses (destination / interface alias / next hop).
    #[test]
    fn route_target_round_trips_the_route_config() {
        let command = RouteCommand::Add {
            route: route("meshlet", Some("10.240.0.4".parse().unwrap())),
        };
        let target = command.target();
        assert_eq!(target.destination, "10.241.1.0/24".parse().unwrap());
        assert_eq!(target.interface, "meshlet");
        assert_eq!(target.gateway, Some("10.240.0.4".parse().unwrap()));
        assert_eq!(command.operation(), "route add");
        assert!(!command.is_delete());

        let delete = RouteCommand::Delete {
            destination: "10.241.1.0/24".parse().unwrap(),
            interface: "meshlet".into(),
            gateway: None,
        };
        let target = delete.target();
        assert_eq!(target.gateway, None);
        assert_eq!(delete.operation(), "route delete");
        assert!(delete.is_delete());
        assert_eq!(delete.interface(), "meshlet");
    }

    /// An on-link route carries no gateway (next hop 0.0.0.0 at the API
    /// boundary) — the old `nexthop=` omission, in tuple form.
    #[test]
    fn on_link_route_has_no_gateway() {
        let command = RouteCommand::Add {
            route: route("meshlet", None),
        };
        assert_eq!(command.target().gateway, None);
    }

    /// An interface name containing spaces (allowed for WireGuard tunnel
    /// names) stays one value in the target tuple — there is no command line
    /// left to quote (the netsh-era `named_value` note, retired with the
    /// argv).
    #[test]
    fn interface_names_with_spaces_stay_one_value() {
        let command = RouteCommand::Add {
            route: route("Meshlet Office", None),
        };
        assert_eq!(command.target().interface, "Meshlet Office");
        assert_eq!(command.interface(), "Meshlet Office");
    }

    /// Modify = delete and rebuild, in a fixed order (delete the old prefix
    /// first, then create the new one).
    #[test]
    fn replace_is_delete_then_add_in_order() {
        let old = route("meshlet", Some("10.240.0.4".parse().unwrap()));
        let new = RouteConfig {
            destination: "10.242.1.0/24".parse().unwrap(),
            interface: "meshlet".into(),
            gateway: Some("10.240.0.5".parse().unwrap()),
        };
        assert_eq!(
            replace_route_commands(&old, &new),
            vec![
                RouteCommand::Delete {
                    destination: old.destination,
                    interface: old.interface.clone(),
                    gateway: old.gateway,
                },
                RouteCommand::Add { route: new.clone() },
            ]
        );
    }

    /// "Clear privilege messages": the access-denied code (5) lands in the
    /// privilege class with a message naming the operation and the interface
    /// and carrying the Win32 text (the administrator hint is actionable).
    #[test]
    fn access_denied_code_maps_to_insufficient_privileges_naming_operation_and_interface() {
        let error = classify_route_failure(
            ERROR_ACCESS_DENIED,
            "Access is denied.",
            "route add",
            "meshlet",
        );
        match error {
            NetworkError::InsufficientPrivileges(detail) => {
                assert!(detail.contains("route add"), "{detail}");
                assert!(detail.contains("meshlet"), "{detail}");
                assert!(detail.contains("administrator"), "{detail}");
                assert!(detail.contains("Access is denied"), "{detail}");
            }
            other => panic!("access denied must map to InsufficientPrivileges, got {other:?}"),
        }
    }

    /// The elevation code (740) lands in the same class — the code channel
    /// needs no wording at all.
    #[test]
    fn elevation_required_code_maps_to_insufficient_privileges() {
        assert!(matches!(
            classify_route_failure(ERROR_ELEVATION_REQUIRED, "", "route add", "meshlet"),
            NetworkError::InsufficientPrivileges(_)
        ));
    }

    /// The localized text channel stays broad (the netsh-era real-machine
    /// evidence): a privilege worded message lands in the privilege class
    /// even if the code channel says something else, and never gets
    /// misreported as ApplyRejected.
    #[test]
    fn localized_privilege_text_maps_to_insufficient_privileges() {
        assert!(matches!(
            classify_route_failure(
                1,
                "请求的操作需要提升(作为管理员运行)。",
                "route add",
                "meshlet"
            ),
            NetworkError::InsufficientPrivileges(_)
        ));
        assert!(matches!(
            classify_route_failure(1, "拒绝访问。", "route add", "meshlet"),
            NetworkError::InsufficientPrivileges(_)
        ));
        assert!(matches!(
            classify_route_failure(
                1,
                "The requested operation requires elevation.",
                "route add",
                "meshlet"
            ),
            NetworkError::InsufficientPrivileges(_)
        ));
    }

    /// An unknown failure fails closed as ApplyRejected: it carries the
    /// operation, the interface, the raw code, and the message (unknown does
    /// not mean success, §8.3).
    #[test]
    fn unknown_failure_fails_closed_as_rejection_with_code_and_text() {
        let error = classify_route_failure(
            ERROR_INVALID_PARAMETER,
            "The parameter is incorrect.",
            "route add",
            "meshlet",
        );
        match error {
            NetworkError::ApplyRejected(detail) => {
                assert!(detail.contains("route add"), "{detail}");
                assert!(detail.contains("meshlet"), "{detail}");
                assert!(detail.contains("Win32 error 87"), "{detail}");
                assert!(detail.contains("The parameter is incorrect."), "{detail}");
            }
            other => panic!("unknown code must fail closed, got {other:?}"),
        }
    }

    /// `ERROR_NOT_FOUND` (1168) is the documented no-match code of
    /// DeleteIpForwardEntry2: the idempotent verdict comes from
    /// [route_already_absent] (the code channel) — the classifier itself
    /// always returns an error and never lets a delete through on faith
    /// (the exec layer proves absence against the table first).
    #[test]
    fn not_found_code_is_absent_verdict_but_never_a_classifier_success() {
        assert!(route_already_absent(ERROR_NOT_FOUND, ""));
        // The same code on an add is a missing interface and fails closed.
        assert!(matches!(
            classify_route_failure(ERROR_NOT_FOUND, "", "route add", "meshlet"),
            NetworkError::ApplyRejected(_)
        ));
        // A delete the classifier does see (the exec re-proof said the row
        // vanished mid-call) still fails closed rather than reporting applied.
        assert!(matches!(
            classify_route_failure(ERROR_NOT_FOUND, "", "route delete", "meshlet"),
            NetworkError::ApplyRejected(_)
        ));
    }

    /// "Cleanable failures": a delete whose target is absent counts as an
    /// idempotent success — the code channel first, the localized text as the
    /// second channel (the netsh-era wording).
    #[test]
    fn absent_route_verdict_covers_code_and_text() {
        assert!(route_already_absent(ERROR_NOT_FOUND, ""));
        assert!(route_already_absent(0, "Element not found."));
        assert!(route_already_absent(
            0,
            "The system cannot find the file specified."
        ));
        assert!(!route_already_absent(0, "Ok."));
        assert!(!route_already_absent(0, ""));
        assert!(!route_already_absent(ERROR_INVALID_PARAMETER, ""));
    }

    /// zh-CN real-machine forensics (2026-10-25): the zh-CN Windows absent
    /// message hits the idempotent judgment as its original text (the
    /// real-machine failure in the `windows_netsh` integration test went red
    /// exactly here).
    #[test]
    fn localized_absence_output_counts_as_idempotent_delete() {
        assert!(route_already_absent(0, "找不到元素。"));
    }

    /// The `show route` tabular output filters prefixes by interface: header /
    /// divider lines and IPv6 lines are skipped naturally, and the interface name
    /// may contain spaces (a trailing token sequence match).
    #[test]
    fn show_route_output_scopes_prefixes_to_the_interface() {
        let output = "\
Publish  Type      Met   Prefix                    Idx  Gateway/Interface Name
-------  --------  ----  ------------------------  ---  ------------------------
No       System    256   127.0.0.0/8                1   Loopback Pseudo-Interface 1
No       System    0     ::/0                      17  meshlet
No       Manual    0     10.241.1.0/24             17  10.240.0.4 meshlet
No       Manual    0     10.242.1.0/24             12  10.240.0.9 Meshlet Office
";
        assert_eq!(
            route_prefixes_on_interface(output, "meshlet"),
            vec![
                "10.241.1.0/24".parse::<Ipv4Cidr>().unwrap(),
                // ::/0 cannot parse into an IPv4 CIDR and is skipped naturally.
            ]
        );
        assert_eq!(
            route_prefixes_on_interface(output, "Meshlet Office"),
            vec!["10.242.1.0/24".parse::<Ipv4Cidr>().unwrap()]
        );
        assert!(route_prefixes_on_interface(output, "unknown-if").is_empty());
    }
}
