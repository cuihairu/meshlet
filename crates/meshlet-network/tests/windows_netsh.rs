//! **Real-machine** integration tests for the Windows route execution layer
//! ([ADR-008](../../docs/decisions/adr-008-windows-network-backend.md), TODO #52): the full
//! loop on a real machine — add -> show read-back -> delete -> idempotent re-delete — plus the
//! assertion that failure classification consumes real Windows *codes and messages* rather than
//! fixtures. Since batch 4 the loop runs through the in-process IpHelper API
//! (`windows_routes::exec`: `CreateIpForwardEntry2` / `DeleteIpForwardEntry2`); raw `netsh`
//! survives only as the independent "external viewpoint" probe (reading back through `show route`
//! and the original message of a netsh re-delete), so the API write and the netsh view of the
//! kernel table are cross-checked against each other.
//!
//! The discipline mirrors `backend_wiring.rs`: the path under test is `windows_routes::exec`
//! (the planning layer builds the target tuple and classifies the codes/messages), while raw netsh
//! never feeds the code under test.
//!
//! Platform and execution environment:
//! - Compiled and run on Windows only (a file-level `#![cfg]`; on Linux this binary is empty and the
//!   CI linux job is unaffected); the CI windows-latest job's `cargo test --workspace` really runs
//!   this file;
//! - Prerequisite: an elevated shell (a hosted runner satisfies that by default); the output language
//!   does not matter — the classification now leads with locale-independent Win32 codes, and the
//!   localized `FormatMessage` texts remain the second channel (the zh-CN evidence from 2026-10-25
//!   still pins that channel in `src/windows_routes.rs` unit tests).
//!
//! Test-network hygiene: the prefix is taken from the RFC 5737 documentation range (`192.0.2.0/24`,
//! never carrying real traffic); the interface is the always-present loopback interface; the API
//! write takes no store parameter (active store only — non-persistent, ADR-009; re-checked on the
//! #123 acceptance: a reboot must make the route disappear); the failure path is cleaned up by
//! `RouteGuard` (a Drop deletes the prefix), the re-delete is itself idempotent, and repeated
//! cleanup is harmless.
//!
//! **Still uncovered (an honestly kept gap; TODO #52 stays unchecked)**: the real privilege denial of
//! the permission-denied path — a hosted runner is elevated throughout, so `ERROR_ACCESS_DENIED` /
//! `ERROR_ELEVATION_REQUIRED` cannot arise naturally; that mapping is pinned by the
//! `src/windows_routes.rs` unit tests against both the codes and the canonical wording.

#![cfg(target_os = "windows")]

use std::process::Command;

use meshlet_network::windows_routes::exec::{
    interface_luid, ipv4_routes_on_interface, route_tuple_in_table, run_route_command,
};
use meshlet_network::windows_routes::{
    route_already_absent, route_prefixes_on_interface, RouteCommand,
};
use meshlet_network::{NetworkError, RouteConfig};

/// RFC 5737 TEST-NET-1: a documentation-reserved range that should never appear in a routing table; deleted right after use.
const TEST_PREFIX: &str = "192.0.2.0/24";
/// The always-present Windows loopback interface (a multi-word name, covering the alias → LUID resolution path).
const TEST_INTERFACE: &str = "Loopback Pseudo-Interface 1";
/// A nonexistent interface name: the evidence probe for a real missing-interface failure.
const MISSING_INTERFACE: &str = "meshlet-no-such-if-01";

/// Loopback evidence collected in practice (2026-10-16 CI runner, three rounds of messages —
/// kept as the forensics that pinned the contracts):
/// 1. an early planning-layer version embedded quotes around interface names containing spaces
///    (`interface="…"`); after std `Command` escaped them into `\"`, **netsh's own tokenizer did not
///    recognize them** and the tokens got shredded — the fragment `Loopback` landed in turn in the
///    nexthop / siteprefixlength slots, raising `Invalid nexthop parameter (Loopback)` and then
///    `Invalid siteprefixlength parameter (Loopback)` (the fix, in the `named_value` note: a key-value
///    pair stays a single argv token with no embedded quotes);
/// 2. with the tokenization fixed, netsh rejected a route with `nexthop=127.0.0.1` on loopback —
///    `The parameter is incorrect.` (netsh's nexthop validation on loopback);
/// 3. conclusion: the usable form on loopback is an **on-link route** (no next hop). All three
///    rounds of real text fell correctly through the classifier into `ApplyRejected` carrying the
///    original message — failure classification closed the loop on real Windows messages. Batch 4
///    retired the argv (there is nothing left to tokenize or quote); the tuple form of conclusion 3
///    is what `run_route_command` writes now.
fn test_route(interface: &str) -> RouteConfig {
    RouteConfig {
        destination: TEST_PREFIX.parse().unwrap(),
        interface: interface.into(),
        gateway: None,
    }
}

fn delete_command() -> RouteCommand {
    RouteCommand::Delete {
        destination: TEST_PREFIX.parse().unwrap(),
        interface: TEST_INTERFACE.into(),
        gateway: None,
    }
}

/// Raw netsh probe (bypassing the code under test): merges stdout+stderr and returns (exit, text).
fn netsh_raw(args: &[String]) -> (i32, String) {
    let output = Command::new("netsh")
        .args(args)
        .output()
        .expect("spawn netsh");
    let text = format!(
        "{}{}",
        meshlet_network::windows_console::decode_output(&output.stdout),
        meshlet_network::windows_console::decode_output(&output.stderr)
    );
    (output.status.code().unwrap_or(-1), text)
}

/// Keep only the lines carrying the test prefix/interface (for CI log evidence; do not dump the whole table).
fn relevant_lines(table: &str) -> String {
    table
        .lines()
        .filter(|l| l.contains(TEST_PREFIX) || l.contains(TEST_INTERFACE))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The netsh `show route` read-back of the test prefix on the test interface
/// (the "external viewpoint" over the kernel table the API wrote).
fn test_prefix_in_netsh_show_route() -> bool {
    let (_, table) = netsh_raw(&[
        "interface".into(),
        "ipv4".into(),
        "show".into(),
        "route".into(),
    ]);
    eprintln!(
        "netsh show route (relevant lines):\n{}",
        relevant_lines(&table)
    );
    route_prefixes_on_interface(&table, TEST_INTERFACE)
        .iter()
        .any(|p| p.to_string() == TEST_PREFIX)
}

/// Clean up even on failure: Drop makes a best-effort deletion of the test prefix (deleting a route
/// that is already absent counts as an idempotent success, so cleanup repeated by a panic and by the
/// normal path is harmless).
struct RouteGuard(RouteCommand);

impl Drop for RouteGuard {
    fn drop(&mut self) {
        let _ = run_route_command(&self.0);
    }
}

/// The acceptance backbone: add -> read back through `ipv4_routes_on_interface` **and** through the
/// independent netsh `show route` probe -> delete -> the prefix is gone -> the **real** re-delete
/// message (raw netsh, the original Windows text) still hits the idempotence verdict -> exec's
/// idempotent-success contract.
#[test]
fn add_show_readback_delete_and_idempotent_redelete() {
    let add = RouteCommand::Add {
        route: test_route(TEST_INTERFACE),
    };
    let delete = delete_command();

    // 0) The alias resolves to a kernel LUID (the multi-word loopback name exercises the
    //    GetIfTable2 alias scan).
    let luid = interface_luid(TEST_INTERFACE).expect("loopback alias must resolve to a LUID");
    assert_ne!(luid, 0, "LUID 0 is the null LUID");

    // 1) add: must succeed on the elevated runner (if InsufficientPrivileges shows up, the runner's
    //    context has changed -- the error detail carries the Win32 code and message).
    let result = run_route_command(&add).expect("add route must succeed on the elevated runner");
    assert!(result.applied);

    // The guard covers things from the moment the route exists: any later assertion failure still gets cleaned up.
    let _guard = RouteGuard(delete.clone());

    // 2) Read back through the API: the exact target tuple is in the kernel table.
    let target = add.target();
    assert!(
        route_tuple_in_table(luid, &target).expect("route table read"),
        "added route must read back through GetIpForwardTable2"
    );
    let prefixes = ipv4_routes_on_interface(TEST_INTERFACE).expect("GetIpForwardTable2 read");
    assert!(
        prefixes.iter().any(|p| p.to_string() == TEST_PREFIX),
        "added route must read back on `{TEST_INTERFACE}`; parsed: {prefixes:?}"
    );

    // 3) Cross-check through the independent netsh viewpoint: the same prefix is visible there too.
    assert!(
        test_prefix_in_netsh_show_route(),
        "added route must also read back through netsh show route"
    );

    // 4) delete -> applied; the tuple is gone from both viewpoints.
    let result = run_route_command(&delete).expect("delete route");
    assert!(result.applied);
    let target = delete.target();
    assert!(
        !route_tuple_in_table(luid, &target).expect("route table read"),
        "deleted route must be gone from GetIpForwardTable2"
    );
    assert!(
        !test_prefix_in_netsh_show_route(),
        "deleted route must be gone from netsh show route too"
    );

    // 5) Evidence from the real re-delete message: the raw Windows text for deleting an absent route
    //    must still hit route_already_absent (if the wording changes, this turns red -- better red
    //    than falsely green).
    let (code, text) = netsh_raw(&[
        "interface".into(),
        "ipv4".into(),
        "delete".into(),
        "route".into(),
        format!("prefix={TEST_PREFIX}"),
        format!("interface={TEST_INTERFACE}"),
        "store=active".into(),
    ]);
    eprintln!("re-delete exit={code} raw output: {text}");
    assert!(
        route_already_absent(code as u32, &text),
        "real Windows absence text must classify as idempotent delete: {text}"
    );

    // 6) exec's three-state contract: deleting an already-absent route again = Ok (failures are
    //    cleanable, §10.3).
    let result = run_route_command(&delete)
        .expect("re-delete of an absent route must be idempotent success");
    assert!(result.applied);
}

/// Classification evidence for a real Windows failure: adding a route on a nonexistent interface
/// fails closed into `ApplyRejected`, carrying the interface name and the Win32 code/message; it
/// must **not** be misjudged as a privilege class (a missing interface produces no privilege code —
/// this is the reverse assertion that the broad text match has no false positives).
#[test]
fn add_route_to_missing_interface_fails_closed_with_real_code() {
    let add = RouteCommand::Add {
        route: test_route(MISSING_INTERFACE),
    };
    match run_route_command(&add) {
        Err(NetworkError::ApplyRejected(detail)) => {
            assert!(detail.contains(MISSING_INTERFACE), "{detail}");
            assert!(
                detail.contains("Win32 error"),
                "the code channel must be carried: {detail}"
            );
        }
        Err(NetworkError::InsufficientPrivileges(detail)) => {
            panic!("runner is elevated; a privilege denial here is unexpected: {detail}")
        }
        other => panic!("add on a missing interface must fail closed, got {other:?}"),
    }
}
