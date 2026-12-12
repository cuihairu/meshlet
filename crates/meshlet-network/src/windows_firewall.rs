//! Windows firewall plan layer ([ADR-008](../../../docs/decisions/adr-008-windows-network-backend.md)).
//!
//! This module contains **pure planning**: the rule model
//! ([FirewallRule] / [FirewallRuleCommand]), the typed COM spec
//! construction ([spec_from]), the mesh reachability plan
//! ([mesh_reachability_commands]), and HRESULT classification
//! ([classify_hresult]). Plan-layer functions compile and unit-test on any
//! platform (the Linux side of this repo's CI runs green).
//!
//! Execution left this module in batch 4: the netsh/PowerShell spawns were
//! replaced by in-process COM calls —
//! [windows_firewall_com](crate::windows_firewall_com) (`INetFwPolicy2`
//! for rule reads/writes, Network List Manager for the network category).
//! The exec wrappers here only classify those calls' HRESULTs, so there is
//! no localized output left on the exec path (the 2026-10-26 real-machine
//! netsh evidence below stays only where this module still consumes text —
//! the plan-layer `args()` fixtures). Until full acceptance, Windows still
//! keeps the explicit [crate::unsupported] placeholder and is not wired
//! into [crate::SystemBackend].
//!
//! Same discipline as [windows_routes](../../../crates/meshlet-network/src/windows_routes.rs):
//!
//! - **Controlled operations**: a rule is addressed by its exact name and
//!   typed fields — never by free text; the plan layer renders the same
//!   named-value argv ([FirewallRuleCommand::args]) it always did (the
//!   fixtures below pin it), while the exec path carries typed specs
//!   (a rule name containing spaces is one value, no quoting, no command
//!   line);
//! - **Determinism**: Add field order is fixed; multi-value profile is fixed
//!   to `domain,private,public`, duplicate values are deduplicated, and `any`
//!   is used when nothing is supplied explicitly;
//! - **fail closed**: privilege HRESULTs map to
//!   [`NetworkError::InsufficientPrivileges`]; an absent rule
//!   (`E_FILE_NOT_FOUND` from `INetFwRules::Item`) counts as idempotent
//!   success for deletes; any other unknown failure becomes
//!   [`NetworkError::ApplyRejected`] carrying the raw HRESULT.

use crate::NetworkError;

/// Firewall rule direction (the controlled values for netsh `dir=`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallDirection {
    Inbound,
    Outbound,
}

impl FirewallDirection {
    fn as_str(self) -> &'static str {
        match self {
            FirewallDirection::Inbound => "in",
            FirewallDirection::Outbound => "out",
        }
    }
}

/// Firewall rule action (the controlled values for netsh `action=`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallAction {
    Allow,
    Block,
}

impl FirewallAction {
    fn as_str(self) -> &'static str {
        match self {
            FirewallAction::Allow => "allow",
            FirewallAction::Block => "block",
        }
    }
}

/// Controlled protocols; `Any` is netsh's default semantics, rendered
/// explicitly to keep the argument shape from drifting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallProtocol {
    Any,
    Tcp,
    Udp,
    /// ICMPv4 echo (echo request, type 8 / any code): mesh neighbor
    /// reachability probing depends on it — once Windows classifies the wg
    /// interface as the Public category the default inbound policy blocks
    /// ICMP (2026-10-30 in practice: dev->win did not go through until a
    /// Meshlet-ICMPv4-In rule was created by hand). netsh expresses it as
    /// `protocol=icmpv4:8,any`; ICMP has no ports, so [FirewallRule]'s port
    /// tokens are omitted for [FirewallProtocol::IcmpV4].
    IcmpV4,
}

impl FirewallProtocol {
    fn as_str(self) -> &'static str {
        match self {
            FirewallProtocol::Any => "any",
            FirewallProtocol::Tcp => "tcp",
            FirewallProtocol::Udp => "udp",
            FirewallProtocol::IcmpV4 => "icmpv4:8,any",
        }
    }
}

/// Firewall profiles; render order is fixed and matches netsh's common
/// spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FirewallProfile {
    Domain,
    Private,
    Public,
}

impl FirewallProfile {
    fn as_str(self) -> &'static str {
        match self {
            FirewallProfile::Domain => "domain",
            FirewallProfile::Private => "private",
            FirewallProfile::Public => "public",
        }
    }
}

/// Controlled rule description. The plan layer renders it from typed
/// fields; the control plane cannot inject arbitrary argv.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallRule {
    pub name: String,
    pub direction: FirewallDirection,
    pub action: FirewallAction,
    pub protocol: FirewallProtocol,
    /// netsh port tokens (e.g. `51820`, `5000-5010`, or `any`); kept as
    /// strings to fully cover Windows's range/list syntax, and still passed
    /// as a single argv by the execution layer.
    pub local_port: String,
    pub remote_port: String,
    /// `None` renders as `profile=any`; with values the order is fixed
    /// domain/private/public.
    pub profiles: Option<Vec<FirewallProfile>>,
    /// netsh `description=`; optional in the rule plan, and the argument is
    /// omitted when so.
    pub description: Option<String>,
    /// netsh `localip=`; mesh reachability rules use it to **restrict the
    /// allowance to the wg interface address** (netsh cannot restrict per
    /// interface, and `localip=<device overlay address>` is the equivalent
    /// with a security boundary: only packets destined for that mesh address
    /// match). `None` = omit.
    pub local_ip: Option<std::net::Ipv4Addr>,
}

/// A netsh named argument in `key=value` form: **the whole pair is a single
/// argv token**, with no embedded quotes; command-line-level quoting is
/// handled by std's process builder.
fn named_value(key: &str, value: &str) -> String {
    format!("{key}={value}")
}

/// Render multiple profiles in a fixed order; duplicates are kept once, and
/// `any` is never mixed with concrete profiles.
fn render_profiles(profiles: Option<&[FirewallProfile]>) -> String {
    match profiles {
        None => "any".into(),
        Some(profiles) => {
            let mut ordered = [
                FirewallProfile::Domain,
                FirewallProfile::Private,
                FirewallProfile::Public,
            ]
            .into_iter()
            .filter(|profile| profiles.contains(profile))
            .collect::<Vec<_>>();
            ordered.dedup();
            if ordered.is_empty() {
                "any".into()
            } else {
                ordered
                    .iter()
                    .map(|profile| profile.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            }
        }
    }
}

/// A controlled netsh firewall command (planned form; execution in [exec]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirewallRuleCommand {
    Add { rule: FirewallRule },
    Delete { name: String },
}

impl FirewallRuleCommand {
    /// netsh arguments (including the `advfirewall firewall add/delete rule`
    /// prefix; the plan and the future execution layer share the same
    /// construction to avoid argument drift).
    pub fn args(&self) -> Vec<String> {
        let mut args = vec!["advfirewall".into(), "firewall".into()];
        match self {
            FirewallRuleCommand::Add { rule } => {
                args.extend(["add".into(), "rule".into()]);
                args.push(named_value("name", &rule.name));
                args.push(format!("dir={}", rule.direction.as_str()));
                args.push(format!("action={}", rule.action.as_str()));
                args.push(format!("protocol={}", rule.protocol.as_str()));
                // ICMPv4 has no concept of ports: omit localport/remoteport
                // for `icmpv4:8,any` (netsh does not accept port tokens with
                // an ICMP protocol).
                if !matches!(rule.protocol, FirewallProtocol::IcmpV4) {
                    args.push(named_value("localport", &rule.local_port));
                    args.push(named_value("remoteport", &rule.remote_port));
                }
                args.push(format!(
                    "profile={}",
                    render_profiles(rule.profiles.as_deref())
                ));
                if let Some(local_ip) = rule.local_ip {
                    args.push(format!("localip={local_ip}"));
                }
                if let Some(description) = &rule.description {
                    args.push(named_value("description", description));
                }
            }
            FirewallRuleCommand::Delete { name } => {
                args.extend(["delete".into(), "rule".into()]);
                args.push(named_value("name", name));
            }
        }
        args
    }

    /// Operation name (used to name things in error messages).
    pub fn operation(&self) -> &'static str {
        match self {
            FirewallRuleCommand::Add { .. } => "firewall rule add",
            FirewallRuleCommand::Delete { .. } => "firewall rule delete",
        }
    }

    /// Managed rule name (used to name things in error messages).
    pub fn name(&self) -> &str {
        match self {
            FirewallRuleCommand::Add { rule } => &rule.name,
            FirewallRuleCommand::Delete { name } => name,
        }
    }

    pub fn is_delete(&self) -> bool {
        matches!(self, FirewallRuleCommand::Delete { .. })
    }
}

/// Mesh reachability safeguard commands (AGENT-FW-1).
///
/// Background (2026-10-30 in practice): Windows classifies the wg interface
/// as the **Public** category, whose default inbound policy blocks ICMP —
/// the dev->win wg tunnel handshake worked but ping did not, until a
/// `Meshlet-ICMPv4-In` rule was created by hand. Root-cause fix = set the
/// interface's network category to **Private** (the Private category allows
/// ICMP by default) plus an explicit inbound ICMPv4 allow rule as a second
/// line of defense.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeshFirewallCommand {
    /// `Set-NetConnectionProfile -InterfaceAlias <if> -NetworkCategory Private`.
    ///
    /// PowerShell rather than netsh: NetworkCategory is a **network
    /// category** property and netsh has no matching subcommand; the set
    /// semantics are naturally idempotent (setting Private on an already
    /// Private connection still succeeds).
    SetNetworkCategoryPrivate { interface: String },
    /// `netsh advfirewall firewall add rule`: allow inbound ICMP for
    /// `Meshlet-ICMPv4-In`, restricted to the device overlay address (see
    /// [mesh_icmp_rule]); idempotency comes from the caller probing the
    /// rule in the `INetFwRules` store first and deciding whether to issue
    /// it.
    AddIcmpRule { rule: FirewallRule },
    /// `netsh advfirewall firewall delete rule`: delete the ICMP rule with
    /// this name. Leftovers from an address change or a disabled stale rule
    /// are deleted then recreated (audit finding #1); netsh delete removes
    /// every rule with that name, so exactly one remains after the rebuild.
    DeleteIcmpRule { name: String },
}

impl MeshFirewallCommand {
    /// Build the category command after validating the interface name
    /// (quotes and whitespace are rejected to prevent `-Command`
    /// injection).
    pub fn set_network_category_private(interface: &str) -> Result<Self, NetworkError> {
        validate_tunnel_interface(interface)?;
        Ok(Self::SetNetworkCategoryPrivate {
            interface: interface.into(),
        })
    }

    /// argv (without the program name): the category command goes through
    /// `powershell`, ICMP rules through `netsh`.
    pub fn args(&self) -> Vec<String> {
        match self {
            Self::SetNetworkCategoryPrivate { interface } => vec![
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                format!(
                    "Set-NetConnectionProfile -InterfaceAlias '{interface}' \
                     -NetworkCategory Private"
                ),
            ],
            Self::AddIcmpRule { rule } => FirewallRuleCommand::Add { rule: rule.clone() }.args(),
            Self::DeleteIcmpRule { name } => {
                FirewallRuleCommand::Delete { name: name.clone() }.args()
            }
        }
    }

    pub fn operation(&self) -> &'static str {
        match self {
            Self::SetNetworkCategoryPrivate { .. } => "network category set private",
            Self::AddIcmpRule { .. } => "firewall rule add",
            Self::DeleteIcmpRule { .. } => "firewall rule delete",
        }
    }

    /// Whether this command goes through netsh (otherwise PowerShell).
    pub fn uses_netsh(&self) -> bool {
        matches!(self, Self::AddIcmpRule { .. } | Self::DeleteIcmpRule { .. })
    }
}

/// Validate a managed tunnel interface name: the Windows tunnel name
/// character set (`wg-meshlet`), rejecting quotes and whitespace — the
/// interface name goes into a PowerShell single-quoted string, so this is
/// injection defense.
fn validate_tunnel_interface(interface: &str) -> Result<(), NetworkError> {
    if interface.is_empty()
        || !interface
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'.')
    {
        return Err(NetworkError::ApplyRejected(
            "invalid tunnel interface name".into(),
        ));
    }
    Ok(())
}

/// Name of the direct-connect UDP allow rule (batch 4 Windows wiring). The
/// fixed name is half of the idempotency probe:
/// `netsh advfirewall firewall show rule name=<this name>` plus a port
/// cross-check.
pub const DIRECT_UDP_RULE_NAME: &str = "Meshlet-Direct-UDP-In";

/// Inbound allow rule for the direct-connect UDP port (P2P §12, batch 4,
/// Windows side): inbound / allow / `protocol=udp` / `localport=<port>`,
/// with no profile binding (any) — the wg adapter is classified by Windows
/// as the Public category, so inbound packets of a direct-connect handshake
/// are dropped under the default inbound policy. Same discipline as
/// [mesh_icmp_rule]: controlled named arguments, and the caller probes for
/// presence before adding.
pub fn direct_udp_rule(port: u16) -> FirewallRule {
    FirewallRule {
        name: DIRECT_UDP_RULE_NAME.into(),
        direction: FirewallDirection::Inbound,
        action: FirewallAction::Allow,
        protocol: FirewallProtocol::Udp,
        local_port: port.to_string(),
        remote_port: "any".into(),
        profiles: None,
        description: Some(
            "meshlet direct connect: inbound UDP on the data-plane listen port".into(),
        ),
        local_ip: None,
    }
}

/// Inbound mesh ICMP allow rule (`Meshlet-ICMPv4-In`): inbound / allow /
/// `icmpv4:8,any`, with `localip` restricted to the device overlay address —
/// netsh cannot restrict per interface, and
/// `localip=<device address>` is the equivalent with a security boundary
/// (only packets destined for that mesh address match).
pub fn mesh_icmp_rule(device_addr: std::net::Ipv4Addr) -> FirewallRule {
    FirewallRule {
        name: "Meshlet-ICMPv4-In".into(),
        direction: FirewallDirection::Inbound,
        action: FirewallAction::Allow,
        protocol: FirewallProtocol::IcmpV4,
        local_port: "any".into(),
        remote_port: "any".into(),
        profiles: None, // any: the Private category is the main fix, this rule is the second line of defense, no profile binding
        description: Some(
            "meshlet mesh reachability: inbound ICMP echo to the wg interface".into(),
        ),
        local_ip: Some(device_addr),
    }
}

/// Presence state of the ICMP rule with this name (probe -> plan,
/// AGENT-FW-1 audit finding #1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcmpRuleState {
    /// No rule named `Meshlet-ICMPv4-In` exists — add one directly.
    Absent,
    /// Present, enabled, and localip matches the current device address —
    /// satisfied, leave it alone.
    Satisfied,
    /// A rule with this name is present but unsatisfied (leftover from an
    /// address change / disabled) — delete then recreate; otherwise judging
    /// presence by name alone would skip creation and inbound ping to the
    /// current address would not be guaranteed.
    Stale,
}

/// Pure planning (AGENT-FW-1, unit-tested across platforms): given the
/// category and the rule state, produce the safeguard commands.
///
/// The caller probes `category_is_private` and the ICMP rule presence state
/// ([IcmpRuleState]) first; this function only performs a deterministic
/// mapping — fully idempotent (an already-satisfied state -> an empty
/// plan).
pub fn mesh_reachability_commands(
    interface: &str,
    device_addr: std::net::Ipv4Addr,
    category_is_private: bool,
    icmp_rule_state: IcmpRuleState,
) -> Result<Vec<MeshFirewallCommand>, NetworkError> {
    validate_tunnel_interface(interface)?;
    let mut commands = Vec::new();
    if !category_is_private {
        commands.push(MeshFirewallCommand::set_network_category_private(
            interface,
        )?);
    }
    match icmp_rule_state {
        IcmpRuleState::Satisfied => {}
        IcmpRuleState::Absent => commands.push(MeshFirewallCommand::AddIcmpRule {
            rule: mesh_icmp_rule(device_addr),
        }),
        IcmpRuleState::Stale => {
            commands.push(MeshFirewallCommand::DeleteIcmpRule {
                name: mesh_icmp_rule(device_addr).name,
            });
            commands.push(MeshFirewallCommand::AddIcmpRule {
                rule: mesh_icmp_rule(device_addr),
            });
        }
    }
    Ok(commands)
}

/// The typed COM twin of a plan rule — the controlled fields of a rule
/// write, mapped from the plan model (direction / action / protocol enum →
/// wire i32, profile list → bitmask, port tokens passed through unchanged).
/// The exec layer hands the result to
/// [windows_firewall_com::add_firewall_rule](crate::windows_firewall_com::add_firewall_rule);
/// the netsh `args()` renderer stays as the plan fixture that pins these
/// same values on the argv channel.
pub fn spec_from(rule: &FirewallRule) -> crate::windows_firewall_com::FirewallRuleSpec {
    use crate::windows_firewall_com::{
        FirewallRuleSpec, PROTOCOL_ANY, PROTOCOL_ICMPV4, PROTOCOL_TCP, PROTOCOL_UDP,
    };
    FirewallRuleSpec {
        name: rule.name.clone(),
        direction_in: matches!(rule.direction, FirewallDirection::Inbound),
        allow: matches!(rule.action, FirewallAction::Allow),
        protocol: match rule.protocol {
            FirewallProtocol::Any => PROTOCOL_ANY,
            FirewallProtocol::Tcp => PROTOCOL_TCP,
            FirewallProtocol::Udp => PROTOCOL_UDP,
            FirewallProtocol::IcmpV4 => PROTOCOL_ICMPV4,
        },
        local_ports: rule.local_port.clone(),
        remote_ports: rule.remote_port.clone(),
        profiles: crate::windows_firewall_com::FirewallRuleSpec::profiles_mask(
            rule.profiles.as_deref(),
        ),
        description: rule.description.clone().unwrap_or_default(),
        local_ip: rule.local_ip,
        icmp_type_code: matches!(rule.protocol, FirewallProtocol::IcmpV4)
            .then(|| (8, "any".to_string())),
    }
}

/// Classify a firewall HRESULT: an absent rule on a delete is idempotent
/// success (`E_FILE_NOT_FOUND`, the documented `INetFwRules::Item`
/// no-match code — the API twin of the netsh "no rules match" text this
/// replaced); privilege HRESULTs land in
/// [`NetworkError::InsufficientPrivileges`]; anything else fails closed as
/// [`NetworkError::ApplyRejected`] carrying the operation, the subject name
/// and the raw code (unknown does not mean success, §8.3). The code channel
/// is authoritative — locale-independent, unlike the netsh text matching.
pub fn classify_hresult(code: i32, operation: &str, subject: &str) -> Result<(), NetworkError> {
    if code == crate::windows_firewall_com::E_FILE_NOT_FOUND && operation.ends_with("delete") {
        return Ok(());
    }
    if code == crate::windows_firewall_com::E_ACCESSDENIED
        || code == crate::windows_firewall_com::E_ELEVATION_REQUIRED
    {
        return Err(NetworkError::InsufficientPrivileges(format!(
            "{operation} for `{subject}` requires administrator privileges \
             (run from an elevated shell); HRESULT {code:#010x}"
        )));
    }
    Err(NetworkError::ApplyRejected(format!(
        "{operation} for `{subject}` failed (HRESULT {code:#010x})"
    )))
}

/// Execution layer (`#[cfg(windows)]`): in-process COM through
/// [windows_firewall_com](crate::windows_firewall_com) — no netsh/PowerShell
/// spawn, no active-code-page output, no localized-text parsing. A failure
/// arrives as an HRESULT and goes straight to [classify_hresult] (the same
/// "exec hands back raw codes, the plan layer classifies" discipline as
/// [crate::windows_routes::exec]).
///
/// Real-machine provenance of the chain these wrappers carry: 2026-10-26
/// Chinese Windows Server ran add / show read-back / delete / idempotent
/// re-delete end to end through netsh; the e2e tests re-walk the same chain
/// through the COM exec on the CI's administrator machine (TODO #123 real-
/// machine acceptance). TODO #52 stays unchecked: wiring into
/// [crate::SystemBackend] still awaits full acceptance.
#[cfg(target_os = "windows")]
pub mod exec {
    use super::{classify_hresult, spec_from, FirewallRuleCommand, MeshFirewallCommand};
    use crate::windows_firewall_com::{
        add_firewall_rule, remove_firewall_rule, set_network_category_private,
    };
    use crate::{ApplyResult, NetworkError};

    /// Execute one controlled firewall command: success / idempotent
    /// success / classified failure. The add is fully specified by the typed
    /// spec (batch 4 COM); the delete drains every same-name rule and treats
    /// an absent name as idempotent success — driving the cleanup path to an
    /// empty state is not a failure (§10.3).
    pub fn run_firewall_command(
        command: &FirewallRuleCommand,
    ) -> Result<ApplyResult, NetworkError> {
        let result = match command {
            FirewallRuleCommand::Add { rule } => add_firewall_rule(&spec_from(rule)),
            FirewallRuleCommand::Delete { name } => remove_firewall_rule(name),
        };
        if let Err(code) = result {
            classify_hresult(code, command.operation(), command.name())?;
        }
        Ok(ApplyResult::ok())
    }

    /// Execute one mesh reachability command (AGENT-FW-1): the network
    /// category set through NLM (`INetwork::SetCategory(Private)` —
    /// naturally idempotent, so no absent branch) and the ICMP rule through
    /// `INetFwPolicy2`, each with success / classified failure states.
    ///
    /// The interface name is injection-validated by the plan layer
    /// (MeshFirewallCommand::set_network_category_private) and resolved to
    /// an interface GUID by GetIfTable2 inside
    /// [crate::windows_firewall_com] — there is no command line left.
    pub fn run_mesh_firewall_command(
        command: &MeshFirewallCommand,
    ) -> Result<ApplyResult, NetworkError> {
        let result = match command {
            MeshFirewallCommand::SetNetworkCategoryPrivate { interface } => {
                set_network_category_private(interface)
            }
            MeshFirewallCommand::AddIcmpRule { rule } => add_firewall_rule(&spec_from(rule)),
            MeshFirewallCommand::DeleteIcmpRule { name } => remove_firewall_rule(name),
        };
        let subject = match command {
            MeshFirewallCommand::SetNetworkCategoryPrivate { interface } => interface.as_str(),
            MeshFirewallCommand::AddIcmpRule { rule } => rule.name.as_str(),
            MeshFirewallCommand::DeleteIcmpRule { name } => name.as_str(),
        };
        if let Err(code) = result {
            classify_hresult(code, command.operation(), subject)?;
        }
        Ok(ApplyResult::ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_udp_rule_renders_inbound_udp_allow_on_the_port() {
        let rule = direct_udp_rule(51820);
        assert_eq!(rule.name, DIRECT_UDP_RULE_NAME);
        assert_eq!(rule.direction, FirewallDirection::Inbound);
        assert_eq!(rule.action, FirewallAction::Allow);
        assert_eq!(rule.protocol, FirewallProtocol::Udp);
        assert_eq!(rule.local_port, "51820");
        let args = FirewallRuleCommand::Add { rule: rule.clone() }.args();
        let joined = args.join(" ");
        assert!(joined.contains("dir=in"), "{joined}");
        assert!(joined.contains("action=allow"), "{joined}");
        assert!(joined.contains("protocol=udp"), "{joined}");
        assert!(joined.contains("localport=51820"), "{joined}");
    }

    #[cfg(target_os = "windows")]
    mod exec_tests {
        use super::super::*;
        use super::rule;
        use crate::{ApplyResult, NetworkError};

        /// Compile-time lock on the exec entry points: each only accepts a
        /// planned command and returns a plan-layer result, so the test
        /// never reaches the COM store (the exec layer runs in the e2e
        /// integration tests on the administrator machine).
        #[test]
        fn exec_entrypoints_take_planned_commands_and_return_planned_results() {
            fn assert_firewall(
                _run: fn(&FirewallRuleCommand) -> Result<ApplyResult, NetworkError>,
            ) {
            }
            fn assert_mesh(_run: fn(&MeshFirewallCommand) -> Result<ApplyResult, NetworkError>) {}
            assert_firewall(super::super::exec::run_firewall_command);
            assert_mesh(super::super::exec::run_mesh_firewall_command);
        }

        /// The exec layer's classification stays pinned to the plan-layer
        /// classifier the signature above returns (privilege HRESULTs →
        /// InsufficientPrivileges, unknown → fail closed).
        #[test]
        fn exec_classification_preserves_privilege_mapping() {
            let command = FirewallRuleCommand::Add { rule: rule() };
            assert!(matches!(
                classify_hresult(
                    crate::windows_firewall_com::E_ACCESSDENIED,
                    command.operation(),
                    command.name()
                ),
                Err(NetworkError::InsufficientPrivileges(_))
            ));
        }
    }

    fn rule() -> FirewallRule {
        FirewallRule {
            name: "Meshlet WireGuard".into(),
            direction: FirewallDirection::Inbound,
            action: FirewallAction::Allow,
            protocol: FirewallProtocol::Udp,
            local_port: "51820".into(),
            remote_port: "any".into(),
            profiles: Some(vec![
                FirewallProfile::Public,
                FirewallProfile::Domain,
                FirewallProfile::Public,
            ]),
            description: Some("Meshlet managed inbound tunnel".into()),
            local_ip: None,
        }
    }

    #[test]
    fn add_renders_all_parameters_in_deterministic_order() {
        let command = FirewallRuleCommand::Add { rule: rule() };
        assert_eq!(
            command.args(),
            vec![
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=Meshlet WireGuard",
                "dir=in",
                "action=allow",
                "protocol=udp",
                "localport=51820",
                "remoteport=any",
                "profile=domain,public",
                "description=Meshlet managed inbound tunnel",
            ]
        );
    }

    #[test]
    fn delete_renders_only_the_controlled_rule_name() {
        let command = FirewallRuleCommand::Delete {
            name: "Meshlet WireGuard".into(),
        };
        assert_eq!(
            command.args(),
            vec![
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                "name=Meshlet WireGuard",
            ]
        );
    }

    #[test]
    fn planning_is_deterministic() {
        let command = FirewallRuleCommand::Add { rule: rule() };
        assert_eq!(command.args(), command.args());
    }

    #[test]
    fn rule_name_with_spaces_remains_one_named_argv_token() {
        let args = FirewallRuleCommand::Add { rule: rule() }.args();
        assert_eq!(args[4], "name=Meshlet WireGuard");
        assert!(!args[4].contains('"'));
    }

    #[test]
    fn absent_rule_on_delete_is_idempotent_success() {
        // The documented `INetFwRules::Item` no-match code — the API twin
        // of the netsh "no rules match" text this replaced (the exec loop
        // only reaches the classifier with an absence code from a Remove
        // that lost a race against a vanished rule; a plainly absent name
        // returns Ok before any error).
        assert!(classify_hresult(
            crate::windows_firewall_com::E_FILE_NOT_FOUND,
            "firewall rule delete",
            "Meshlet WireGuard"
        )
        .is_ok());
    }

    #[test]
    fn absence_code_does_not_succeed_for_add() {
        assert!(matches!(
            classify_hresult(
                crate::windows_firewall_com::E_FILE_NOT_FOUND,
                "firewall rule add",
                "Meshlet WireGuard"
            ),
            Err(NetworkError::ApplyRejected(detail)) if detail.contains("80070002")
        ));
    }

    /// Privilege HRESULTs land in the privilege class with the subject
    /// named — the locale-independent code channel replaces the localized
    /// elevation wording the netsh classifier matched (both privilege
    /// spellings map to these two codes).
    #[test]
    fn privilege_hresult_maps_to_privileges() {
        for code in [
            crate::windows_firewall_com::E_ACCESSDENIED,
            crate::windows_firewall_com::E_ELEVATION_REQUIRED,
        ] {
            assert!(matches!(
                classify_hresult(code, "firewall rule add", "Meshlet WireGuard"),
                Err(NetworkError::InsufficientPrivileges(detail))
                    if detail.contains("`Meshlet WireGuard`")
            ));
        }
    }

    #[test]
    fn unknown_hresult_fails_closed_with_the_raw_code() {
        // E_INVALIDARG: fail closed carrying the operation, the subject and
        // the raw HRESULT (unknown does not mean success, §8.3).
        assert!(matches!(
            classify_hresult(
                crate::windows_firewall_com::E_INVALIDARG,
                "firewall rule add",
                "Meshlet WireGuard"
            ),
            Err(NetworkError::ApplyRejected(detail))
                if detail.contains("firewall rule add")
                    && detail.contains("`Meshlet WireGuard`")
                    && detail.contains("80070057")
        ));
    }

    #[test]
    fn missing_profiles_render_any() {
        let mut value = rule();
        value.profiles = None;
        let args = FirewallRuleCommand::Add { rule: value }.args();
        assert_eq!(args[10], "profile=any");
    }

    const DEVICE_ADDR: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 240, 0, 5);

    #[test]
    fn icmp_rule_renders_protocol_and_localip_without_ports() {
        // netsh does not accept port tokens with an ICMP protocol:
        // localport/remoteport must be omitted; localip restricts the
        // allowance to the device overlay address (the netsh equivalent of
        // "restrict to the wg interface").
        let args = FirewallRuleCommand::Add {
            rule: mesh_icmp_rule(DEVICE_ADDR),
        }
        .args();
        assert_eq!(
            args,
            vec![
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=Meshlet-ICMPv4-In",
                "dir=in",
                "action=allow",
                "protocol=icmpv4:8,any",
                "profile=any",
                "localip=10.240.0.5",
                "description=meshlet mesh reachability: inbound ICMP echo to the wg interface",
            ]
        );
    }

    #[test]
    fn set_network_category_renders_powershell_command() {
        let command = MeshFirewallCommand::set_network_category_private("wg-meshlet").unwrap();
        assert_eq!(
            command.args(),
            vec![
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Set-NetConnectionProfile -InterfaceAlias 'wg-meshlet' -NetworkCategory Private",
            ]
        );
        assert!(!command.uses_netsh());
        assert_eq!(command.operation(), "network category set private");
    }

    #[test]
    fn mesh_reachability_plan_covers_all_current_states() {
        use IcmpRuleState::*;
        // Fully idempotent: category already Private and the rule already
        // satisfied -> empty plan; missing either -> only fill that gap.
        let none = mesh_reachability_commands("wg-meshlet", DEVICE_ADDR, true, Satisfied).unwrap();
        assert!(none.is_empty());

        let only_category =
            mesh_reachability_commands("wg-meshlet", DEVICE_ADDR, false, Satisfied).unwrap();
        assert_eq!(only_category.len(), 1);
        assert!(matches!(
            only_category[0],
            MeshFirewallCommand::SetNetworkCategoryPrivate { .. }
        ));

        let only_rule =
            mesh_reachability_commands("wg-meshlet", DEVICE_ADDR, true, Absent).unwrap();
        assert_eq!(only_rule.len(), 1);
        assert_eq!(
            only_rule[0],
            MeshFirewallCommand::AddIcmpRule {
                rule: mesh_icmp_rule(DEVICE_ADDR)
            }
        );

        let both = mesh_reachability_commands("wg-meshlet", DEVICE_ADDR, false, Absent).unwrap();
        assert_eq!(both.len(), 2);
    }

    #[test]
    fn mesh_reachability_stale_icmp_rule_is_delete_then_add() {
        // Audit finding #1: a lingering rule from an address change, or a
        // disabled rule with the same name -> delete then create, guaranteeing
        // exactly one.
        let commands =
            mesh_reachability_commands("wg-meshlet", DEVICE_ADDR, true, IcmpRuleState::Stale)
                .unwrap();
        assert_eq!(commands.len(), 2);
        assert_eq!(
            commands[0],
            MeshFirewallCommand::DeleteIcmpRule {
                name: mesh_icmp_rule(DEVICE_ADDR).name
            }
        );
        assert_eq!(
            commands[1],
            MeshFirewallCommand::AddIcmpRule {
                rule: mesh_icmp_rule(DEVICE_ADDR)
            }
        );
    }

    #[test]
    fn mesh_reachability_rejects_unsafe_interface_names() {
        // The interface name goes into a PowerShell single-quoted string:
        // quotes/whitespace must be rejected (injection defense).
        for bad in ["", "wg meshlet", "wg'x", "wg\"x", "wg;x", "$(x)", "wg|x"] {
            assert!(
                mesh_reachability_commands(bad, DEVICE_ADDR, false, IcmpRuleState::Absent).is_err(),
                "interface {bad:?} must be rejected"
            );
            assert!(MeshFirewallCommand::set_network_category_private(bad).is_err());
        }
        // Legal tunnel names (with dot / underscore) must pass through.
        for good in ["wg-meshlet", "wg0", "Meshlet.Tunnel_1"] {
            assert!(
                mesh_reachability_commands(good, DEVICE_ADDR, true, IcmpRuleState::Satisfied)
                    .is_ok()
            );
        }
    }

    /// The typed COM spec mirrors the plan rule exactly — the fields the
    /// `args()` fixtures above pin on the argv channel are the same fields
    /// `windows_firewall_com::add_firewall_rule` writes through INetFw
    /// (protocol enum → wire i32, profile list → bitmask, ICMP echo type
    /// code `8:*`).
    #[test]
    fn spec_from_maps_the_plan_rule_to_the_com_spec() {
        let spec = spec_from(&rule());
        assert_eq!(spec.name, "Meshlet WireGuard");
        assert!(spec.direction_in);
        assert!(spec.allow);
        assert_eq!(spec.protocol, crate::windows_firewall_com::PROTOCOL_UDP);
        assert_eq!(spec.local_ports, "51820");
        assert_eq!(spec.remote_ports, "any");
        // profiles [Public, Domain, Public] → domain|public (deduplicated,
        // fixed order), the COM twin of `profile=domain,public`.
        assert_eq!(spec.profiles, 1 | 4);
        assert_eq!(spec.description.as_str(), "Meshlet managed inbound tunnel");
        assert_eq!(spec.local_ip, None);
        assert_eq!(spec.icmp_type_code, None);

        let icmp = spec_from(&mesh_icmp_rule(DEVICE_ADDR));
        assert_eq!(icmp.protocol, crate::windows_firewall_com::PROTOCOL_ICMPV4);
        assert_eq!(icmp.profiles, 1 | 2 | 4); // profile=any
        assert_eq!(icmp.local_ip, Some(DEVICE_ADDR));
        assert_eq!(icmp.icmp_type_code, Some((8, "any".to_string())));
        assert_eq!(icmp.local_ports, "any");
    }
}
