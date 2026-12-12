//! AGENT-FW-1 real-machine acceptance (Windows, in the CI `windows-latest` administrator state):
//! the firewall/category commands produced by the planning layer run the full loop on a **real
//! Windows firewall** and are idempotent -- todo.md originally ruled that "the direct ping acceptance
//! needs a real Windows machine", and this file uses CI's real Windows machine to add the real-machine
//! evidence layer for "command shapes + idempotent re-runs" (the end-to-end ping is still judged by
//! real-machine acceptance). Since batch ④ the reads and writes are the in-process COM faces
//! (`INetFwPolicy2` rule store / Network List Manager), so the round-trip evidence now exercises the
//! exact code path the agent walks -- no netsh/PowerShell child process anywhere in this file. On
//! non-Windows targets the whole file is empty and Linux CI simply skips it.

#![cfg(windows)]

use meshlet_network::windows_firewall::{
    classify_hresult, exec::run_mesh_firewall_command, mesh_icmp_rule, IcmpRuleState,
    MeshFirewallCommand,
};
use meshlet_network::windows_firewall_com::{
    firewall_rule_satisfied, firewall_rule_state, network_category_is_private,
};
use meshlet_network::{ApplyResult, NetworkError};

/// Run a command and take the merged output (used only for the one-shot PowerShell setup helpers —
/// interface discovery / rename — never for the firewall/category reads under test).
fn run(program: &str, args: &[String]) -> (i32, String) {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .expect("spawn setup command");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    (output.status.code().unwrap_or(-1), text)
}

/// The real-machine full loop: add -> the store reads it back as present -> rerun the apply probe (the
/// rule already exists -> an empty, idempotent plan) -> delete -> the store reads it back as absent.
/// This is the shape validation, on a real firewall, of the "probe + idempotent catch-up" path the
/// agent walks on every apply round; the rule uses the production name `Meshlet-ICMPv4-In` with
/// `localip=127.0.0.1` (the test machine's loopback, never touching real subnets), and the test cleans
/// up at the end.
#[test]
fn icmp_rule_add_read_delete_roundtrip_is_idempotent_on_a_real_firewall() {
    let rule = mesh_icmp_rule("127.0.0.1".parse().unwrap());
    let name = rule.name.clone();
    // Starting cleanup: delete any leftover rule first (idempotent: succeeding even when absent).
    run_mesh_firewall_command(&MeshFirewallCommand::DeleteIcmpRule { name: name.clone() })
        .expect("starting cleanup delete (absent is OK)");

    // add (the real execution path of the agent's apply).
    let applied =
        run_mesh_firewall_command(&MeshFirewallCommand::AddIcmpRule { rule: rule.clone() })
            .expect("add Meshlet-ICMPv4-In");
    assert_eq!(applied, ApplyResult::ok());

    // Read back from the `INetFwRules` store: the rule really exists there.
    assert!(
        firewall_rule_state(&name).exists,
        "rule must be present after add"
    );

    // Idempotent rerun: the probe is already satisfied -> an empty plan (the agent never re-adds).
    // The state is derived from the same store predicates the planning layer uses (present +
    // enabled + localip matching).
    let device_addr = "127.0.0.1".parse().unwrap();
    let icmp_state = if firewall_rule_satisfied(&name, device_addr) {
        IcmpRuleState::Satisfied
    } else if firewall_rule_state(&name).exists {
        IcmpRuleState::Stale
    } else {
        IcmpRuleState::Absent
    };
    let plan = meshlet_network::windows_firewall::mesh_reachability_commands(
        "meshlet",
        device_addr,
        true,
        icmp_state,
    )
    .unwrap();
    assert!(
        plan.is_empty(),
        "satisfied probes must produce an empty (idempotent) plan"
    );

    // delete -> the store reads it back as absent (real-machine evidence for the revocation path).
    run_mesh_firewall_command(&MeshFirewallCommand::DeleteIcmpRule { name: name.clone() })
        .expect("delete Meshlet-ICMPv4-In");
    assert!(
        !firewall_rule_state(&name).exists,
        "rule must be absent after delete"
    );
}

/// Real-machine category: `SetNetworkCategoryPrivate` runs twice on a real interface (an
/// idempotent, re-runnable set through `INetwork::SetCategory`) and reads back as Private through
/// the same NLM face the agent's probe uses. The interface comes from `Get-NetConnectionProfile`
/// (guaranteeing a connection profile exists; the CI runner's Ethernet interface). A runner's
/// interface alias often contains spaces (`Ethernet 1`), which fails the planning layer's
/// injection-defense charset -- so it is renamed inline to a legal alias (one-shot; the runner is a
/// disposable machine).
#[test]
fn network_category_private_set_is_idempotent_on_a_real_interface() {
    // Find an interface with a connection profile (both the runner's physical and virtual NICs have one).
    let (_, profiles) = run(
        "powershell",
        &[
            "-NoProfile".to_string(),
            "-NonInteractive".to_string(),
            "-Command".to_string(),
            "(Get-NetConnectionProfile | Select-Object -First 1).InterfaceAlias".to_string(),
        ],
    );
    let interface = profiles.lines().map(str::trim).find(|l| !l.is_empty());
    let Some(interface) = interface else {
        panic!("no interface with a connection profile on this machine: {profiles:?}");
    };

    // The alias fails the planning layer's injection-defense charset (e.g. it has spaces) -> rename it to a legal name.
    let charset_ok = !interface.is_empty()
        && interface
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'.');
    let interface = if charset_ok {
        interface.to_string()
    } else {
        let (_, rename_out) = run(
            "powershell",
            &[
                "-NoProfile".to_string(),
                "-NonInteractive".to_string(),
                "-Command".to_string(),
                format!("Rename-NetAdapter -Name '{interface}' -NewName 'meshletci'"),
            ],
        );
        eprintln!("rename adapter output: {rename_out}");
        "meshletci".to_string()
    };

    // The interface name enters the planning layer's injection defense (validated there).
    let set = MeshFirewallCommand::set_network_category_private(&interface)
        .expect("planned interface name must pass injection validation");
    // Set it twice in a row: the second is the idempotent rerun (setting again while already Private still succeeds).
    run_mesh_firewall_command(&set).expect("first set");
    run_mesh_firewall_command(&set).expect("idempotent re-set");

    // Read the category back through the same NLM face the agent's probe uses.
    assert!(
        network_category_is_private(&interface).unwrap_or(false),
        "category must read Private after set for interface {interface:?}"
    );
}

/// Privilege-class HRESULTs still map to `InsufficientPrivileges` through the COM classifier (the
/// real `E_ACCESSDENIED` an unprivileged caller gets from `INetFwRules::Add` /
/// `INetwork::SetCategory`; the CI runner is an administrator, so this asserts against the planning
/// layer's classifier with the real privilege HRESULT, keeping the execution layer's classification
/// aligned with the real-machine failure channel).
#[test]
fn firewall_failure_classification_maps_denied_to_privileges() {
    let set = MeshFirewallCommand::set_network_category_private("meshlet-ci").unwrap();
    let error = classify_hresult(
        meshlet_network::windows_firewall_com::E_ACCESSDENIED,
        set.operation(),
        "meshlet-ci",
    )
    .unwrap_err();
    assert!(matches!(error, NetworkError::InsufficientPrivileges(_)));
}
