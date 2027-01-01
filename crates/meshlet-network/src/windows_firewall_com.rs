//! Windows firewall and network-category reads/writes through COM
//! (batch 4: was `netsh advfirewall … show/add/delete` child processes and a
//! PowerShell `Get/Set-NetConnectionProfile` spawn).
//!
//! Two in-process COM faces:
//!
//! - **Network List Manager** (`CLSID_NetworkListManager`): the network
//!   category of the profile a connection belongs to. The category is a
//!   *network* property (`INetwork::GetCategory` / `SetCategory`), matched to
//!   the interface through `INetworkConnection::GetAdapterId` — the same
//!   interface GUID `GetIfTable2` reports, so an OS-layer alias resolves
//!   through [crate::windows_routes::exec::alias_guid] exactly like the rest
//!   of the snapshot;
//! - **Windows Firewall API** (`CLSID_NetFwPolicy2`): rule reads through
//!   `INetFwRules::Item` (localized `netsh … show rule` text parsing leaves
//!   the exec path) and rule writes through `INetFwRule` construction.
//!
//! `windows-sys` carries no COM bindings at all, which is why these faces use
//! the `windows` crate (see Cargo.toml). Error discipline matches the rest of
//! batch 4: the caller decides what a failure means — these functions hand
//! back the HRESULT and never fabricate a reading (§7.5).
//!
//! Verified constants (mingw-w64 headers on this machine, 2026-12-13, plus
//! Microsoft's "Adding an ICMP Rule" sample):
//! `CLSID_NetworkListManager dcb00c01-570f-4a9b-8d69-199fdba5723b`,
//! `CLSID_NetFwPolicy2 e2b3c97f-6ae1-41ac-817a-f6f92166d7dd`,
//! `CLSID_NetFwRule 2c5bc43e-3369-4c33-ab0c-be9469677af4`,
//! `NET_FW_RULE_DIR_IN = 1`, `NET_FW_RULE_DIR_OUT = 2`,
//! `NET_FW_ACTION_BLOCK = 0`, `NET_FW_ACTION_ALLOW = 1`,
//! `NET_FW_IP_PROTOCOL_TCP = 6`, `NET_FW_IP_PROTOCOL_UDP = 17`,
//! `NET_FW_IP_PROTOCOL_ICMPv4 = 1`, `NET_FW_PROFILE2_* = 1/2/4`.

use std::net::Ipv4Addr;

// The five wire constants below are consumed only by the `#[cfg(windows)]`
// exec submodule (`INetFwRule` writes and `CoInitializeEx`'s return code) —
// on a non-Windows target nothing reads them, so they carry the same gate as
// their consumer instead of dying as dead code under clippy `-D warnings`.
/// `NET_FW_RULE_DIR_IN`: direction values are i32 on both sides of the ABI
/// ([crate::windows_firewall::FirewallDirection] renders the netsh argv on
/// the plan layer).
#[cfg(windows)]
const DIR_IN: i32 = 1;
/// `NET_FW_RULE_DIR_OUT`.
#[cfg(windows)]
const DIR_OUT: i32 = 2;
/// `NET_FW_ACTION_ALLOW`.
#[cfg(windows)]
const ACTION_ALLOW: i32 = 1;
/// `NET_FW_IP_PROTOCOL_ICMPv4`.
pub const PROTOCOL_ICMPV4: i32 = 1;
/// `NET_FW_IP_PROTOCOL_TCP`.
pub const PROTOCOL_TCP: i32 = 6;
/// `NET_FW_IP_PROTOCOL_UDP`.
pub const PROTOCOL_UDP: i32 = 17;
/// `NET_FW_IP_PROTOCOL_ANY` (`netfw.h`: 0x100) — the wire value of the
/// plan layer's `FirewallProtocol::Any`.
pub const PROTOCOL_ANY: i32 = 256;
/// `NET_FW_PROFILE2_DOMAIN`.
const PROFILE_DOMAIN: i32 = 1;
/// `NET_FW_PROFILE2_PRIVATE`.
const PROFILE_PRIVATE: i32 = 2;
/// `NET_FW_PROFILE2_PUBLIC`.
const PROFILE_PUBLIC: i32 = 4;
/// `NET_FW_PROFILE2_ALL`: with no explicit profiles the netsh plan renders
/// `profile=any` (all profiles), so the COM write carries the full mask.
const PROFILE_ALL: i32 = PROFILE_DOMAIN | PROFILE_PRIVATE | PROFILE_PUBLIC;

/// `E_INVALIDARG` — a generic COM parameter failure (kept beside the
/// specific absence code because `INetFwRules::Item` documents it too).
pub const E_INVALIDARG: i32 = 0x80070057_u32 as i32;
/// `HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)` — the documented
/// `INetFwRules::Item` result for a rule name that does not exist (instead
/// of netsh's localized "no rules match" sentence). Also the code
/// [crate::windows_cleanup] keys its "rule already absent = skippable"
/// verdict on, and the code [crate::windows_firewall::classify_hresult]
/// accepts as an idempotent delete success.
pub const E_FILE_NOT_FOUND: i32 = 0x80070002_u32 as i32;
/// `E_ACCESSDENIED` — the HRESULT an unprivileged caller gets from the
/// firewall/category writes (`INetFwRules::Remove` / `Add`,
/// `INetwork::SetCategory`); the callers classify it into
/// [`NetworkError::InsufficientPrivileges`](crate::NetworkError) exactly as
/// the netsh-era "requires elevation" text did. Public because the
/// classification lives in [crate::windows_firewall].
pub const E_ACCESSDENIED: i32 = 0x80070005_u32 as i32;
/// `E_ELEVATION_REQUIRED` — the HRESULT an unprivileged caller gets when
/// Windows would demand UAC elevation (the netsh-era 740-class failure);
/// [crate::windows_firewall::classify_hresult] maps it beside
/// [`E_ACCESSDENIED`] into the privilege class.
pub const E_ELEVATION_REQUIRED: i32 = 0x8007000E_u32 as i32;
/// Upper bound on same-name removes per delete call: `INetFwRules::Remove`
/// removes one rule per call, while the netsh-era exec stacked duplicates
/// under one name (audit finding #3), so a legacy name can hold several —
/// the loop drains them, the bound keeps a locked rule from spinning.
#[cfg(windows)]
const MAX_SAME_NAME_REMOVES: usize = 64;
/// `CoInitializeEx` succeeded and this call owns the uninitialization
/// (S_OK); `S_FALSE` (already initialized) and `RPC_E_CHANGED_MODE` (an
/// incompatible mode) both leave the caller's thread initialized without
/// this call needing to uninitialize it.
#[cfg(windows)]
const S_OK: i32 = 0;

/// The state of one managed firewall rule as the firewall reports it
/// (independent of any process spawn).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallRuleState {
    /// Whether the rule exists under the managed name.
    pub exists: bool,
    /// The rule is enabled (exists and enabled).
    pub enabled: bool,
    /// Local ports of the matching rules (empty for ICMP rules).
    pub local_ports: Vec<u16>,
    /// Local addresses of the matching rules (empty when the rule has no
    /// address restriction; `netsh` printed `Any` in that case).
    pub local_ips: Vec<Ipv4Addr>,
}

#[cfg(windows)]
impl FirewallRuleState {
    /// The absent-rule answer (a failed read and a missing rule both land
    /// here — the netsh spawn had the same ambiguity).
    const fn absent() -> Self {
        Self {
            exists: false,
            enabled: false,
            local_ports: Vec::new(),
            local_ips: Vec::new(),
        }
    }
}

/// The rule under the managed name read through `INetFwRules::Item`.
///
/// Any `Item` failure yields the absent state — the documented absence code
/// (`HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)`), but also a failed read:
/// the caller cannot distinguish a failed *read* from an absent rule,
/// exactly like the netsh-era spawn whose spawn failure also produced
/// "absent" (the follow-up add then fails with its own classified error,
/// so nothing is silently fabricated). Name matching is the store's own
/// (localized output never re-enters the verdict).
#[cfg(windows)]
pub fn firewall_rule_state(name: &str) -> FirewallRuleState {
    exec::firewall_rule_state(name).unwrap_or_else(FirewallRuleState::absent)
}

/// Whether the managed rule exists **and** is enabled with the device
/// address among its local addresses — the ICMP-satisfaction predicate the
/// netsh-era `rule_output_has_satisfied_icmp_rule` rendered from `show`
/// text, now read from the store itself (enabled + address binding, audit
/// finding #1).
#[cfg(windows)]
pub fn firewall_rule_satisfied(name: &str, device_addr: Ipv4Addr) -> bool {
    exec::firewall_rule_state(name)
        .is_some_and(|state| state.enabled && state.local_ips.contains(&device_addr))
}

/// Whether every port in `ports` is allowed by the matching rules — the
/// port cross-check the netsh-era `rule_output_mentions_port` did, without
/// any localized-label parse (the ports come straight from `INetFwRule`,
/// so a same-named rule for an old port can never read as satisfied —
/// audit finding #3).
#[cfg(windows)]
pub fn firewall_rule_ports_allow(name: &str, ports: &[u16]) -> bool {
    exec::firewall_rule_state(name)
        .is_some_and(|state| ports.iter().all(|port| state.local_ports.contains(port)))
}

/// The category of the network profile the interface is connected to:
/// `Ok(true)` = Private (already satisfied), `Ok(false)` = Public/Domain (a
/// set is needed), `Err` = the interface could not be resolved to a network
/// or the category could not be read (never fabricated — the caller treats
/// `Err` as "not satisfied" exactly as the PowerShell spawn treated a
/// failed command; the follow-up set then fails with its own classified
/// error if the read failure was a privilege problem).
#[cfg(windows)]
pub fn network_category_is_private(interface: &str) -> Result<bool, String> {
    let Some(guid) = crate::windows_routes::exec::alias_guid(interface) else {
        return Err(format!(
            "cannot resolve interface `{interface}` to an interface GUID (GetIfTable2)"
        ));
    };
    exec::network_category_is_private(&guid).map_err(|code| {
        format!(
            "read the network category of interface `{interface}` failed \
             (HRESULT {code:#010x})"
        )
    })
}

/// `INetwork::SetCategory(NLM_NETWORK_CATEGORY_PRIVATE)` for the network
/// the interface belongs to. The set is naturally idempotent (setting
/// Private on an already-Private profile succeeds); `Err` carries the
/// HRESULT the caller classifies (privilege failures surface as
/// `E_ACCESSDENIED`).
#[cfg(windows)]
pub fn set_network_category_private(interface: &str) -> Result<(), i32> {
    let Some(guid) = crate::windows_routes::exec::alias_guid(interface) else {
        return Err(E_INVALIDARG);
    };
    exec::set_network_category_private(&guid)
}

/// Add a managed rule from the controlled plan fields. An ICMP rule carries
/// `IcmpTypesAndCodes = 8:*` (echo request, any code — the store has no
/// port concept for it); a port rule carries the store's own range/list
/// tokens (the same strings the netsh argv carried). Every property is set
/// on the coclass instance *before* `Add`, so a failure anywhere leaves
/// nothing in the store (the plan never half-writes a rule) and the rule
/// lands enabled in one step.
#[cfg(windows)]
pub fn add_firewall_rule(rule: &FirewallRuleSpec) -> Result<(), i32> {
    exec::add_firewall_rule(rule)
}

/// A proxy allowance never applies to another process reusing its port. For
/// crash recovery the caller replaces its managed rule on each listener start.
#[cfg(windows)]
pub fn add_proxy_firewall_rule(
    name: &str,
    addr: Ipv4Addr,
    port: u16,
    sources: &[Ipv4Addr],
) -> Result<(), i32> {
    if sources.is_empty() || port == 0 || addr.is_unspecified() {
        return Err(E_INVALIDARG);
    }
    let exe = std::env::current_exe().map_err(|_| E_INVALIDARG)?;
    let spec = FirewallRuleSpec {
        name: name.into(),
        direction_in: true,
        allow: true,
        protocol: PROTOCOL_TCP,
        local_ports: port.to_string(),
        remote_ports: String::new(),
        profiles: PROFILE_ALL,
        description: "Meshlet local service proxy (selected overlay peers)".into(),
        local_ip: Some(addr),
        icmp_type_code: None,
    };
    let remotes = sources
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    exec::write_rule(&spec, Some((exe.to_str().ok_or(E_INVALIDARG)?, &remotes)))
}

/// Remove every rule under the managed name (`INetFwRules::Remove` removes
/// one rule per name per call; the netsh-era exec stacked duplicates under
/// one name — audit finding #3 — so an `Item` probe + `Remove` loop drains
/// them all, bounded by `MAX_SAME_NAME_REMOVES`). Absence (`Item`
/// reporting `E_FILE_NOT_FOUND` / `E_INVALIDARG`) is idempotent success for
/// the delete path; any other HRESULT is handed back for the caller to
/// classify (privilege failures surface as [`E_ACCESSDENIED`]).
#[cfg(windows)]
pub fn remove_firewall_rule(name: &str) -> Result<(), i32> {
    exec::remove_firewall_rule(name)
}

/// The controlled fields of a rule write — the COM twin of
/// [crate::windows_firewall::FirewallRule] (same values, typed instead of
/// netsh argv tokens).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallRuleSpec {
    /// Managed rule name (the store's match key).
    pub name: String,
    /// `true` = inbound.
    pub direction_in: bool,
    /// `true` = allow.
    pub allow: bool,
    /// Wire protocol value (see the module constants: 1 ICMPv4, 6 TCP,
    /// 17 UDP).
    pub protocol: i32,
    /// Store port list for the local side (`"51820"` / `"5000-5010"` /
    /// `"any"`); ignored for ICMP.
    pub local_ports: String,
    /// Store port list for the remote side; ignored for ICMP.
    pub remote_ports: String,
    /// Profile mask (see the module constants; `PROFILE_ALL` = any).
    pub profiles: i32,
    /// Rule description.
    pub description: String,
    /// Local-address restriction (`None` = any).
    pub local_ip: Option<Ipv4Addr>,
    /// ICMP only: the netsh `type,code` pair (`"8,any"`), rendered to the
    /// store's `type:*` format; ignored for TCP/UDP.
    pub icmp_type_code: Option<(u8, String)>,
}

impl FirewallRuleSpec {
    /// ICMP echo-request spec matching the netsh plan
    /// (`mesh_icmp_rule`): inbound / allow / protocol 1 / any profile /
    /// restricted to the device address / echo request any code.
    pub fn icmp_echo_inbound(
        name: &str,
        device_addr: Ipv4Addr,
        description: &str,
    ) -> FirewallRuleSpec {
        FirewallRuleSpec {
            name: name.into(),
            direction_in: true,
            allow: true,
            protocol: PROTOCOL_ICMPV4,
            local_ports: String::new(),
            remote_ports: String::new(),
            profiles: PROFILE_ALL,
            description: description.into(),
            local_ip: Some(device_addr),
            icmp_type_code: Some((8, "any".into())),
        }
    }

    /// The wire value of a profile set as the plan renders it (`None` =
    /// `profile=any`).
    pub fn profiles_mask(profiles: Option<&[crate::windows_firewall::FirewallProfile]>) -> i32 {
        let Some(profiles) = profiles else {
            return PROFILE_ALL;
        };
        let mut mask = 0;
        for profile in profiles {
            mask |= match profile {
                crate::windows_firewall::FirewallProfile::Domain => PROFILE_DOMAIN,
                crate::windows_firewall::FirewallProfile::Private => PROFILE_PRIVATE,
                crate::windows_firewall::FirewallProfile::Public => PROFILE_PUBLIC,
            };
        }
        if mask == 0 {
            PROFILE_ALL
        } else {
            mask
        }
    }
}

/// The exec layer (`#[cfg(windows)]`): in-process COM calls — Network List
/// Manager for the network category, `INetFwPolicy2` for rule reads and
/// writes. The `windows` crate dependency is a Windows-only target
/// dependency (Cargo.toml), so this module and its `windows::` paths are
/// gated with it; the constants, specs and pure parsers above compile
/// anywhere.
#[cfg(windows)]
mod exec {
    use super::{
        FirewallRuleSpec, FirewallRuleState, ACTION_ALLOW, DIR_IN, DIR_OUT, E_FILE_NOT_FOUND,
        E_INVALIDARG, MAX_SAME_NAME_REMOVES, PROTOCOL_ICMPV4, S_OK,
    };
    use std::net::Ipv4Addr;
    use windows::core::{BSTR, GUID};
    use windows::Win32::Foundation::VARIANT_BOOL;
    use windows::Win32::NetworkManagement::WindowsFirewall::{
        INetFwPolicy2, INetFwRule, NET_FW_ACTION, NET_FW_RULE_DIRECTION,
    };
    use windows::Win32::Networking::NetworkListManager::{
        INetworkListManager, NLM_NETWORK_CATEGORY_PRIVATE,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
    };

    /// `CLSID_NetworkListManager` (mingw-w64 netlistmgr.h, verified
    /// 2026-12-13): `dcb00c01-570f-4a9b-8d69-199fdba5723b`.
    const CLSID_NETWORK_LIST_MANAGER: GUID =
        GUID::from_u128(0xdcb00c01_570f_4a9b_8d69_199fdba5723b);
    /// `CLSID_NetFwPolicy2` (mingw-w64 netfw.h, verified 2026-12-13):
    /// `e2b3c97f-6ae1-41ac-817a-f6f92166d7dd`.
    const CLSID_NET_FW_POLICY2: GUID = GUID::from_u128(0xe2b3c97f_6ae1_41ac_817a_f6f92166d7dd);
    /// `CLSID_NetFwRule` (mingw-w64 netfw.h, verified 2026-12-13):
    /// `2c5bc43e-3369-4c33-ab0c-be9469677af4`. The windows crate does not
    /// export the rule coclass CLSID, so it is declared here like the other
    /// two.
    const CLSID_NET_FW_RULE: GUID = GUID::from_u128(0x2c5bc43e_3369_4c33_ab0c_be9469677af4);

    /// A COM apartment for the calling thread: `CoInitializeEx` per call and
    /// `CoUninitialize` only when this call returned `S_OK` (an already
    /// initialized or differently-modeled thread is left alone).
    struct ComApartment(bool);

    impl ComApartment {
        fn new() -> Result<Self, i32> {
            let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            let code = hr.0;
            if code >= 0 {
                Ok(Self(code == S_OK))
            } else {
                Err(code)
            }
        }
    }

    impl Drop for ComApartment {
        fn drop(&mut self) {
            if self.0 {
                unsafe { windows::Win32::System::Com::CoUninitialize() };
            }
        }
    }

    /// The Network List Manager coclass (in-proc, no server round trip).
    fn network_list_manager() -> Result<INetworkListManager, i32> {
        unsafe { CoCreateInstance(&CLSID_NETWORK_LIST_MANAGER, None, CLSCTX_INPROC_SERVER) }
            .map_err(|error| error.code().0)
    }

    /// The Windows Firewall policy coclass.
    fn firewall_policy() -> Result<INetFwPolicy2, i32> {
        unsafe { CoCreateInstance(&CLSID_NET_FW_POLICY2, None, CLSCTX_INPROC_SERVER) }
            .map_err(|error| error.code().0)
    }

    /// The interface's network connection: `GetNetworkConnections` returns
    /// this adapter's connection(s); an adapter belongs to exactly one
    /// network, so the first connection whose `GetAdapterId` matches wins.
    /// `None` = no connection for this adapter is currently enumerable (an
    /// answer the caller maps to "not satisfied", never to Private).
    fn connection_for(
        manager: &INetworkListManager,
        guid: &GUID,
    ) -> Option<windows::Win32::Networking::NetworkListManager::INetworkConnection> {
        let connections = unsafe { manager.GetNetworkConnections() }.ok()?;
        loop {
            let mut batch: [Option<_>; 1] = [None];
            let mut fetched: u32 = 0;
            let next = unsafe { connections.Next(&mut batch, Some(&mut fetched)) };
            if next.is_err() || fetched == 0 {
                // End of enumeration (S_FALSE with nothing fetched) or a
                // failure — either way this adapter has no connection here.
                return None;
            }
            let connection = batch[0].take()?;
            let Ok(adapter_id) = (unsafe { connection.GetAdapterId() }) else {
                continue;
            };
            if guids_equal(&adapter_id, guid) {
                return Some(connection);
            }
        }
    }

    /// The windows-crate twin of a `windows_sys::core::GUID` (the NLM face
    /// compares adapter ids as `windows::core::GUID`; `alias_guid` hands
    /// back the windows-sys layout).
    fn com_guid(guid: &windows_sys::core::GUID) -> GUID {
        GUID::from_values(guid.data1, guid.data2, guid.data3, guid.data4)
    }

    /// Read the category of the profile the interface's connection belongs
    /// to; `Err(E_INVALIDARG)` = no network could be resolved for the
    /// adapter.
    pub fn network_category_is_private(
        interface_guid: &windows_sys::core::GUID,
    ) -> Result<bool, i32> {
        let guid = com_guid(interface_guid);
        let _apartment = ComApartment::new()?;
        let manager = network_list_manager()?;
        let connection = connection_for(&manager, &guid).ok_or(E_INVALIDARG)?;
        let network = unsafe { connection.GetNetwork() }.map_err(|error| error.code().0)?;
        let category = unsafe { network.GetCategory() }.map_err(|error| error.code().0)?;
        Ok(category == NLM_NETWORK_CATEGORY_PRIVATE)
    }

    /// `INetwork::SetCategory(Private)` for the interface's network.
    pub fn set_network_category_private(
        interface_guid: &windows_sys::core::GUID,
    ) -> Result<(), i32> {
        let guid = com_guid(interface_guid);
        let _apartment = ComApartment::new()?;
        let manager = network_list_manager()?;
        let connection = connection_for(&manager, &guid).ok_or(E_INVALIDARG)?;
        let network = unsafe { connection.GetNetwork() }.map_err(|error| error.code().0)?;
        unsafe { network.SetCategory(NLM_NETWORK_CATEGORY_PRIVATE) }.map_err(|error| error.code().0)
    }

    /// The rule under `name` with the fields the probes read, or `None` when
    /// `Item` does not find it (`E_FILE_NOT_FOUND`, the documented absence
    /// code) — any `Item` failure yields `None`, the same "failed read reads
    /// as absent" contract the public wrapper documents.
    pub fn firewall_rule_state(name: &str) -> Option<FirewallRuleState> {
        let _apartment = ComApartment::new().ok()?;
        let policy = firewall_policy().ok()?;
        let rules = unsafe { policy.Rules() }.ok()?;
        let rule = unsafe { rules.Item(&BSTR::from(name)) }.ok()?;
        let enabled = unsafe { rule.Enabled() }.unwrap_or_default().0 != 0;
        let local_ports = unsafe { rule.LocalPorts() }
            .map(|ports| parse_ports(&ports.to_string()))
            .unwrap_or_default();
        let local_ips = unsafe { rule.LocalAddresses() }
            .map(|addresses| parse_addresses(&addresses.to_string()))
            .unwrap_or_default();
        Some(FirewallRuleState {
            exists: true,
            enabled,
            local_ports,
            local_ips,
        })
    }

    /// Build the rule from the controlled spec and add it to the store.
    pub fn add_firewall_rule(spec: &FirewallRuleSpec) -> Result<(), i32> {
        write_rule(spec, None)
    }

    pub(super) fn write_rule(
        spec: &FirewallRuleSpec,
        proxy: Option<(&str, &str)>,
    ) -> Result<(), i32> {
        let _apartment = ComApartment::new()?;
        let policy = firewall_policy()?;
        let rules = unsafe { policy.Rules() }.map_err(|error| error.code().0)?;
        let rule: INetFwRule =
            unsafe { CoCreateInstance(&CLSID_NET_FW_RULE, None, CLSCTX_INPROC_SERVER) }
                .map_err(|error| error.code().0)?;
        unsafe {
            rule.SetName(&BSTR::from(&spec.name))
                .map_err(|error| error.code().0)?;
            rule.SetDescription(&BSTR::from(&spec.description))
                .map_err(|error| error.code().0)?;
            rule.SetProtocol(spec.protocol)
                .map_err(|error| error.code().0)?;
            rule.SetDirection(if spec.direction_in {
                NET_FW_RULE_DIRECTION(DIR_IN)
            } else {
                NET_FW_RULE_DIRECTION(DIR_OUT)
            })
            .map_err(|error| error.code().0)?;
            rule.SetAction(if spec.allow {
                NET_FW_ACTION(ACTION_ALLOW)
            } else {
                NET_FW_ACTION(0)
            })
            .map_err(|error| error.code().0)?;
            rule.SetProfiles(spec.profiles)
                .map_err(|error| error.code().0)?;
            if spec.protocol == PROTOCOL_ICMPV4 {
                // ICMP has no ports: the netsh `protocol=icmpv4:8,any`
                // token pair becomes the store's `type:*` property (the
                // Microsoft ICMP sample uses `8:*` for echo request).
                let (icmp_type, ref code) =
                    spec.icmp_type_code.clone().unwrap_or((8, "any".into()));
                let type_code = if code == "any" || code == "*" {
                    format!("{icmp_type}:*")
                } else {
                    format!("{icmp_type}:{code}")
                };
                rule.SetIcmpTypesAndCodes(&BSTR::from(type_code))
                    .map_err(|error| error.code().0)?;
            } else {
                // `any` means "no restriction" and is left unset rather
                // than written as a literal token the API does not take.
                if !spec.local_ports.is_empty() && spec.local_ports != "any" {
                    rule.SetLocalPorts(&BSTR::from(&spec.local_ports))
                        .map_err(|error| error.code().0)?;
                }
                if !spec.remote_ports.is_empty() && spec.remote_ports != "any" {
                    rule.SetRemotePorts(&BSTR::from(&spec.remote_ports))
                        .map_err(|error| error.code().0)?;
                }
            }
            if let Some((program, sources)) = proxy {
                rule.SetApplicationName(&BSTR::from(program))
                    .map_err(|e| e.code().0)?;
                rule.SetRemoteAddresses(&BSTR::from(sources))
                    .map_err(|e| e.code().0)?;
            }
            if let Some(address) = spec.local_ip {
                rule.SetLocalAddresses(&BSTR::from(address.to_string()))
                    .map_err(|error| error.code().0)?;
            }
            // All properties before Add: a failure anywhere above leaves
            // nothing in the store (the plan never half-writes a rule), and
            // Enabled is explicit rather than the coclass default — the rule
            // lands enabled in one Add call.
            rule.SetEnabled(VARIANT_BOOL(-1))
                .map_err(|error| error.code().0)?;
            rules.Add(&rule).map_err(|error| error.code().0)?;
        }
        Ok(())
    }

    /// `INetFwRules::Remove(name)`, drained through an `Item` probe loop:
    /// one `Remove` deletes one rule, while the netsh-era exec stacked
    /// same-name duplicates (audit finding #3), so a legacy name can hold
    /// several. `Item` reporting absence (`E_FILE_NOT_FOUND` /
    /// `E_INVALIDARG`) is idempotent success; any other HRESULT — including
    /// `E_ACCESSDENIED` from an unprivileged caller — is handed back.
    pub fn remove_firewall_rule(name: &str) -> Result<(), i32> {
        let _apartment = ComApartment::new()?;
        let policy = firewall_policy()?;
        let rules = unsafe { policy.Rules() }.map_err(|error| error.code().0)?;
        let name = BSTR::from(name);
        for _ in 0..MAX_SAME_NAME_REMOVES {
            if let Err(error) = unsafe { rules.Item(&name) } {
                let code = error.code().0;
                if code == E_FILE_NOT_FOUND || code == E_INVALIDARG {
                    return Ok(());
                }
                return Err(code);
            }
            unsafe { rules.Remove(&name) }.map_err(|error| error.code().0)?;
        }
        Ok(())
    }

    /// `true` when both COM GUIDs describe the same interface.
    fn guids_equal(left: &GUID, right: &GUID) -> bool {
        left.data1 == right.data1
            && left.data2 == right.data2
            && left.data3 == right.data3
            && left.data4 == right.data4
    }

    /// The store's port list: `""` / `any` = no restriction (empty), a
    /// single port, or `min-max` ranges (only the bounds are needed by the
    /// probes, which ask "is this exact port allowed").
    fn parse_ports(text: &str) -> Vec<u16> {
        let trimmed = text.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("any") {
            return Vec::new();
        }
        trimmed
            .split(',')
            .filter_map(|token| {
                let token = token.trim();
                let (low, high) = match token.split_once('-') {
                    Some((low, high)) => (low.trim(), high.trim()),
                    None => (token, token),
                };
                let low: u16 = low.parse().ok()?;
                let high: u16 = high.parse().unwrap_or(low);
                Some(low..=high)
            })
            .flatten()
            .collect()
    }

    /// The store's address list: `Any` (no restriction) = empty, otherwise
    /// the parsed IPv4 addresses (the probes only ever compare against a
    /// concrete device address).
    ///
    /// `INetFwRule::LocalAddresses` returns comma-separated tokens that may
    /// carry a **subnet mask or network-prefix suffix** (`127.0.0.1/255.255.255.255`
    /// when the store defaults the mask per the property's contract, or
    /// `10.0.0.0/8` from a prefix-notation write), plus range/spacer tokens
    /// (`LocalSubnet`, `*`) that cannot match a concrete probe address.
    /// Only the address half of a `/`-token is compared, so a mask suffix
    /// never silently drops the rule out of `firewall_rule_satisfied` (the
    /// netsh-era `local_ip_value_matches` handled the same suffix).
    fn parse_addresses(text: &str) -> Vec<Ipv4Addr> {
        let trimmed = text.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("any") {
            return Vec::new();
        }
        trimmed
            .split(',')
            .filter_map(|token| {
                let token = token.trim();
                let address = match token.split_once('/') {
                    Some((address, _mask)) => address,
                    None => token,
                };
                address.parse::<Ipv4Addr>().ok()
            })
            .collect()
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// The store's port syntax round-trips into the exact ports the
        /// direct-UDP probe asks about (range bounds are enough: the probe
        /// only ever asks about one concrete port).
        #[test]
        fn parse_ports_covers_single_range_list_and_any() {
            assert_eq!(parse_ports("51820"), vec![51820]);
            assert_eq!(parse_ports("5000-5003"), vec![5000, 5001, 5002, 5003]);
            assert_eq!(parse_ports("5000-5001, 6000"), vec![5000, 5001, 6000]);
            // `any` and empty mean "no restriction", not "port 0".
            assert!(parse_ports("any").is_empty());
            assert!(parse_ports("").is_empty());
            // Malformed tokens drop out instead of panicking.
            assert!(parse_ports("not-a-port").is_empty());
        }

        /// Address lists: `Any` = unrestricted, otherwise exact parses (the
        /// probe compares whole addresses). A `/`-carrying token keeps its
        /// address half — the store hands back the subnet-mask form
        /// (`127.0.0.1/255.255.255.255`, prefix notation `10.0.0.0/8`) and
        /// range/spacer tokens (`LocalSubnet`, `*`) that cannot match a
        /// concrete probe address drop out.
        #[test]
        fn parse_addresses_handles_any_list_and_noise() {
            assert!(parse_addresses("Any").is_empty());
            assert!(parse_addresses("").is_empty());
            assert_eq!(
                parse_addresses("10.240.0.7, 10.240.0.8"),
                vec![
                    "10.240.0.7".parse::<Ipv4Addr>().unwrap(),
                    "10.240.0.8".parse().unwrap()
                ]
            );
            assert!(parse_addresses("garbage").is_empty());
            // The store's default-mask read-back: only the address half counts.
            assert_eq!(
                parse_addresses("127.0.0.1/255.255.255.255"),
                vec!["127.0.0.1".parse::<Ipv4Addr>().unwrap()]
            );
            assert_eq!(
                parse_addresses("10.0.0.0/8, 192.168.1.5/32"),
                vec![
                    "10.0.0.0".parse::<Ipv4Addr>().unwrap(),
                    "192.168.1.5".parse().unwrap()
                ]
            );
            assert!(parse_addresses("LocalSubnet, *").is_empty());
        }

        /// The ICMP spec mirrors the netsh plan exactly (protocol 1, any
        /// profile, device-address restriction, echo request any code).
        #[test]
        fn icmp_echo_spec_matches_the_netsh_plan() {
            let addr = "10.240.0.5".parse().unwrap();
            let spec = FirewallRuleSpec::icmp_echo_inbound("Meshlet-ICMPv4-In", addr, "desc");
            assert!(spec.direction_in);
            assert!(spec.allow);
            assert_eq!(spec.protocol, PROTOCOL_ICMPV4);
            assert_eq!(spec.profiles, super::super::PROFILE_ALL);
            assert_eq!(spec.local_ip, Some(addr));
            assert_eq!(spec.icmp_type_code, Some((8, "any".into())));
        }
    }
}
