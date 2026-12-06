//! NET-STAB-09 egress matrix (netns acceptance): the active-backup executor
//! ([todo.md](../../todo.md) NET-STAB-09) reads the kernel's default routes
//! as egress outlets and re-weights them so the wanted uplink order becomes
//! the active path.
//!
//! Rows proven here against the real kernel (one topology, steps in order):
//!
//! | Row                | Injected action                                   | Deterministic result                                   |
//! |--------------------|---------------------------------------------------|--------------------------------------------------------|
//! | outlets reading    | two defaults (up1@100, up2@200)                   | read sorted by metric, active = up1                    |
//! | rejections         | order names unknown up9 / empty order             | named error, kernel snapshot byte-identical            |
//! | idempotent no-op   | apply the already-current order                   | success, kernel snapshot byte-identical                |
//! | endpoint pin       | `203.0.113.10/32 dev up1`, then flip the defaults | `ip route get` still exits up1 (longest prefix wins)   |
//! | active-backup flip | apply `[up2, up1]`                                | metrics re-weighted, `route get` + ping follow up2     |
//! | partial order      | apply `[up2]` only                                | up2 active, up1 parked at 1000 (never wins by stale metric) |
//! | failback           | apply `[up1, up2]` again                          | traffic returns to up1                                 |
//!
//! The flip is driven through the real `LinuxNetworkBackend` bound to the
//! netns (`with_netns`), not through shell mocks — the executor's del+add
//! two-phase re-weight (see the netdriver `linux::egress` module doc for the
//! measured `ip route change` hazard) runs against the actual kernel.
//!
//! Topology: one netns (`mlte<pid>n`) behind **two** veth pairs; the host-side
//! legs are the gateways (10.199.8.1/24 and 10.199.9.1/24). `203.0.113.9/32`
//! rides on the host's loopback so a ping to it from the netns must take the
//! default route through whichever gateway is active (end-to-end transit, no
//! forwarding needed). Prerequisites: passwordless sudo, `ip`, `ping` —
//! anything missing prints `SKIP:` and returns (unprivileged CI stays green);
//! the acceptance run sets `MESHLET_REQUIRE_DATAPLANE=1` to require them.
//!
//! Prefix rule: `mlte` is not a prefix of any other netns test's objects
//! (`mlts`, `mltb`, `mlta`, `mltp`, `mltw`, `mlg`), and vice versa — preflight
//! sweeps by `starts_with` and must never touch another test's topology.

#![cfg(target_os = "linux")]

use std::net::Ipv4Addr;
use std::process::{Command, Output};

use meshlet_network::linux::{EgressRoute, LinuxNetworkBackend};

/// Name prefix shared by every object this test creates (see module doc).
const PREFIX: &str = "mlte";
/// Uplink A addressing: the host-side veth leg is the gateway.
const GW_A: Ipv4Addr = Ipv4Addr::new(10, 199, 8, 1);
const NS_A: Ipv4Addr = Ipv4Addr::new(10, 199, 8, 2);
/// Uplink B addressing: same pattern, distinct subnet.
const GW_B: Ipv4Addr = Ipv4Addr::new(10, 199, 9, 1);
const NS_B: Ipv4Addr = Ipv4Addr::new(10, 199, 9, 2);
/// Transit target on the host's loopback (TEST-NET-3): pinging it from the
/// netns exercises the default route end to end.
const TRANSIT: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);
/// Endpoint pin: a /32 route over up1 must survive every default re-weight.
const PINNED: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 10);

// ---------------------------------------------------------------- process helpers

fn sudo(args: &[&str]) -> Output {
    Command::new("sudo")
        .arg("-n")
        .args(args)
        .output()
        .expect("spawn sudo")
}

fn sudo_ok(args: &[&str]) -> bool {
    sudo(args).status.success()
}

fn netns_exec(ns: &str, args: &[&str]) -> Output {
    let mut full = vec!["ip", "netns", "exec", ns];
    full.extend_from_slice(args);
    sudo(&full)
}

fn require_ok(out: &Output, what: &str) {
    if !out.status.success() {
        panic!(
            "{what} failed (rc={:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn has(cmd: &str) -> bool {
    Command::new(cmd)
        .arg("-V")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

// ---------------------------------------------------------------- prerequisites / cleanup

fn owner_alive(name: &str) -> bool {
    let pid: String = name[PREFIX.len()..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    if pid.is_empty() {
        return false;
    }
    std::path::Path::new("/proc").join(pid).exists()
}

/// Remove stale `mlte*` objects whose owner pid is gone (a crashed earlier
/// run); objects owned by a live process belong to a concurrent run and are
/// kept.
fn preflight_cleanup() {
    let list = String::from_utf8_lossy(&sudo(&["ip", "netns", "list"]).stdout).to_string();
    for line in list.lines() {
        if let Some(name) = line.split_whitespace().next() {
            if name.starts_with(PREFIX) && !owner_alive(name) {
                let _ = sudo(&["ip", "netns", "del", name]);
            }
        }
    }
    let links = String::from_utf8_lossy(&sudo(&["ip", "-br", "link"]).stdout).to_string();
    for line in links.lines() {
        if let Some(name) = line.split_whitespace().next() {
            if name.starts_with(PREFIX) && !owner_alive(name) {
                let _ = sudo(&["ip", "link", "del", name]);
            }
        }
    }
}

fn prerequisites() -> Option<()> {
    if !sudo_ok(&["true"]) {
        assert!(
            std::env::var_os("MESHLET_REQUIRE_DATAPLANE").is_none(),
            "required dataplane prerequisite failed"
        );
        eprintln!("SKIP: passwordless sudo (sudo -n) unavailable");
        return None;
    }
    if !has("ip") || !has("ping") {
        assert!(
            std::env::var_os("MESHLET_REQUIRE_DATAPLANE").is_none(),
            "required dataplane prerequisite failed"
        );
        eprintln!("SKIP: iproute2 / ping unavailable");
        return None;
    }
    Some(())
}

// ---------------------------------------------------------------- topology

struct Topology {
    ns: String,
    veth_host_a: String,
    veth_host_b: String,
}

impl Drop for Topology {
    fn drop(&mut self) {
        let _ = sudo(&["ip", "netns", "del", &self.ns]);
        let _ = sudo(&["ip", "link", "del", &self.veth_host_a]);
        let _ = sudo(&["ip", "link", "del", &self.veth_host_b]);
        // The transit address is ours by convention (TEST-NET-3 never routes);
        // remove it so repeated runs stay clean.
        let _ = sudo(&["ip", "addr", "del", "203.0.113.9/32", "dev", "lo"]);
    }
}

fn setup() -> Option<Topology> {
    prerequisites()?;
    preflight_cleanup();

    let ns = format!("{PREFIX}{}n", std::process::id());
    let veth_host_a = format!("{PREFIX}{}0", std::process::id());
    let veth_ns_a = format!("{PREFIX}{}1", std::process::id());
    let veth_host_b = format!("{PREFIX}{}2", std::process::id());
    let veth_ns_b = format!("{PREFIX}{}3", std::process::id());

    let step = |out: &Output, what: &str| require_ok(out, what);

    require_ok(&sudo(&["ip", "netns", "add", &ns]), "netns add");
    for (host, ns_side, gw, ns_addr, iface) in [
        (&veth_host_a, &veth_ns_a, GW_A, NS_A, "up1"),
        (&veth_host_b, &veth_ns_b, GW_B, NS_B, "up2"),
    ] {
        step(
            &sudo(&[
                "ip", "link", "add", host, "type", "veth", "peer", "name", ns_side,
            ]),
            "veth add",
        );
        step(
            &sudo(&["ip", "link", "set", ns_side, "netns", &ns]),
            "veth into netns",
        );
        // The ns side keeps its pid-unique name after the move; rename it to
        // the stable uplink name the executor (and the default routes) use.
        step(
            &netns_exec(&ns, &["ip", "link", "set", ns_side, "name", iface]),
            "ns leg rename",
        );
        step(
            &sudo(&["ip", "addr", "add", &format!("{gw}/24"), "dev", host]),
            "host leg addr",
        );
        step(&sudo(&["ip", "link", "set", host, "up"]), "host leg up");
        step(
            &netns_exec(
                &ns,
                &["ip", "addr", "add", &format!("{ns_addr}/24"), "dev", iface],
            ),
            "ns leg addr",
        );
        step(
            &netns_exec(&ns, &["ip", "link", "set", iface, "up"]),
            "ns leg up",
        );
    }
    // The transit target lives on the host's loopback: replies come straight
    // back over the same leg, no ip_forward involved.
    step(
        &sudo(&["ip", "addr", "replace", "203.0.113.9/32", "dev", "lo"]),
        "host loopback transit addr",
    );
    // Two default routes, up1 preferred (metric 100 < 200).
    step(
        &netns_exec(
            &ns,
            &[
                "ip",
                "route",
                "add",
                "default",
                "via",
                "10.199.8.1",
                "dev",
                "up1",
                "metric",
                "100",
            ],
        ),
        "default via up1",
    );
    step(
        &netns_exec(
            &ns,
            &[
                "ip",
                "route",
                "add",
                "default",
                "via",
                "10.199.9.1",
                "dev",
                "up2",
                "metric",
                "200",
            ],
        ),
        "default via up2",
    );

    Some(Topology {
        ns,
        veth_host_a,
        veth_host_b,
    })
}

// ---------------------------------------------------------------- assertions

/// Kernel default-route snapshot text (byte-exact comparisons for the
/// "nothing was written" rows).
fn route_snapshot(ns: &str) -> String {
    stdout(&netns_exec(ns, &["ip", "-4", "route", "show", "default"]))
}

fn outlets(backend: &LinuxNetworkBackend) -> Vec<EgressRoute> {
    backend.egress_outlets_sync().expect("egress outlets read")
}

fn assert_active(ns: &str, iface: &str) {
    let transit = TRANSIT.to_string();
    let out = stdout(&netns_exec(ns, &["ip", "route", "get", transit.as_str()]));
    assert!(
        out.contains(&format!("dev {iface}")),
        "route get should exit via {iface}, got: {out}"
    );
}

fn ping_transit(ns: &str) {
    let transit = TRANSIT.to_string();
    let out = netns_exec(ns, &["ping", "-c", "1", "-W", "3", transit.as_str()]);
    require_ok(&out, "ping through the active default");
}

/// argv for pinning the endpoint /32 over up1 ([PINNED]).
fn pin_route_add_args() -> Vec<String> {
    vec![
        "ip".to_string(),
        "route".to_string(),
        "add".to_string(),
        format!("{PINNED}/32"),
        "dev".to_string(),
        "up1".to_string(),
    ]
}

/// argv for reading the pinned route's FIB decision ([PINNED]).
fn pin_route_get_args() -> Vec<String> {
    vec![
        "ip".to_string(),
        "route".to_string(),
        "get".to_string(),
        PINNED.to_string(),
    ]
}

/// Run argv (owned strings) inside the netns.
fn netns_exec_owned(ns: &str, args: &[String]) -> Output {
    let owned: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    netns_exec(ns, &owned)
}

// ---------------------------------------------------------------- the matrix

#[test]
fn egress_active_backup_matrix() {
    let Some(t) = setup() else { return };
    let backend = LinuxNetworkBackend::new()
        .with_netns(t.ns.clone())
        .with_sudo();

    // Row: outlets reading — sorted by metric, lowest first.
    let initial = outlets(&backend);
    assert_eq!(initial.len(), 2, "both defaults read");
    assert_eq!(initial[0].interface, "up1");
    assert_eq!(initial[0].metric, 100);
    assert_eq!(initial[0].gateway, Some(GW_A));
    assert_eq!(initial[1].interface, "up2");
    assert_eq!(initial[1].metric, 200);
    eprintln!("row outlets: read sorted, active = up1");

    let baseline = route_snapshot(&t.ns);

    // Row: rejections — named error, kernel untouched (byte-identical).
    let err = backend
        .apply_active_backup_sync(&["up9".to_string()])
        .expect_err("unknown uplink must be rejected");
    assert!(
        err.to_string().contains("up9"),
        "error names the cause: {err}"
    );
    assert_eq!(
        route_snapshot(&t.ns),
        baseline,
        "rejected order wrote nothing"
    );
    let err = backend
        .apply_active_backup_sync(&[])
        .expect_err("empty order must be rejected");
    assert!(
        err.to_string().contains("empty"),
        "error names the cause: {err}"
    );
    assert_eq!(
        route_snapshot(&t.ns),
        baseline,
        "rejected order wrote nothing"
    );
    eprintln!("row rejections: named errors, kernel byte-identical");

    // Row: idempotent no-op — the current order applies as zero deltas.
    let after_noop = backend
        .apply_active_backup_sync(&["up1".to_string(), "up2".to_string()])
        .expect("no-op apply succeeds");
    assert_eq!(after_noop[0].interface, "up1");
    assert_eq!(after_noop[0].metric, 100);
    assert_eq!(route_snapshot(&t.ns), baseline, "no-op apply wrote nothing");
    eprintln!("row idempotent: already-current order issues no writes");

    // Row: endpoint pin — a /32 over up1 must outlive every default swap.
    require_ok(
        &netns_exec_owned(&t.ns, &pin_route_add_args()),
        "pin endpoint route",
    );
    let pinned = stdout(&netns_exec_owned(&t.ns, &pin_route_get_args()));
    assert!(pinned.contains("dev up1"), "pin active pre-flip: {pinned}");

    // Row: active-backup flip — traffic and the FIB follow the new order.
    let flipped = backend
        .apply_active_backup_sync(&["up2".to_string(), "up1".to_string()])
        .expect("flip applies");
    assert_eq!(flipped[0].interface, "up2");
    assert_eq!(flipped[0].metric, 100, "up2 takes the active slot");
    assert_eq!(flipped[1].interface, "up1");
    assert_eq!(flipped[1].metric, 200, "up1 falls back, nexthop intact");
    assert_eq!(flipped[1].gateway, Some(GW_A), "up1 keeps its gateway");
    assert_active(&t.ns, "up2");
    ping_transit(&t.ns);
    let pinned = stdout(&netns_exec_owned(&t.ns, &pin_route_get_args()));
    assert!(
        pinned.contains("dev up1"),
        "endpoint /32 pin survives the default swap (longest prefix): {pinned}"
    );
    eprintln!("row flip: FIB + transit follow up2, /32 pin stays on up1");

    // Row: partial order — unnamed uplinks park below the order.
    let partial = backend
        .apply_active_backup_sync(&["up2".to_string()])
        .expect("partial order applies");
    assert_eq!(partial[0].interface, "up2");
    assert_eq!(partial[0].metric, 100);
    let parked = partial
        .iter()
        .find(|r| r.interface == "up1")
        .expect("up1 parked");
    assert_eq!(parked.metric, 1000, "unnamed uplink parked at the floor");
    assert_active(&t.ns, "up2");
    eprintln!("row partial: up1 parked at 1000, cannot win by stale metric");

    // Row: failback — the wanted order restores traffic to up1.
    let restored = backend
        .apply_active_backup_sync(&["up1".to_string(), "up2".to_string()])
        .expect("failback applies");
    assert_eq!(restored[0].interface, "up1");
    assert_eq!(restored[0].metric, 100);
    assert_eq!(restored[0].gateway, Some(GW_A));
    assert_active(&t.ns, "up1");
    ping_transit(&t.ns);
    eprintln!("row failback: up1 active again, transit verified");
}
