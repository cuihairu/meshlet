//! NET-STAB-07 fault matrix (netns acceptance): a **bad plan must not write the
//! kernel**, and an MTU change on the underlay must be re-derived and re-applied
//! ([todo.md](../../todo.md) NET-STAB-07).
//!
//! Fault rows proven here against the real kernel (the rejection rows are
//! each followed by a byte-for-byte snapshot comparison of links /
//! addresses / routes / filter rules / `ip_forward`):
//!
//! | Row                 | Injected fault                                             | Deterministic result                          |
//! |---------------------|------------------------------------------------------------|-----------------------------------------------|
//! | overlapping LAN     | overlay swallows the underlay subnet (and its gateway)     | `H2 … would capture host`, nothing written     |
//! | overlay-covered DNS | overlay prefix contains a resolver from `/etc/resolv.conf` | `H2 … DNS server`, nothing written             |
//! | full-tunnel default | plan route `0.0.0.0/0` over a real kernel default          | accepted (ADR-015): takes over as the managed interface's default, read back plan-identical |
//!
//! The full-tunnel row is A2's **positive leg** — after ADR-015 a planned
//! `0.0.0.0/0` is meant to absorb the host default, so the row proves the
//! takeover lands and reads back exactly instead of proving a rejection. It
//! runs **last** (after the MTU legs): its takeover replaces the netns's own
//! default route, which the MTU legs' underlay reads depend on.
//!
//! The same row also carries A4's **pin leg** (ADR-015 A3): the agent-side
//! `ensure_physical_pins` runs around that takeover — the pins land while the
//! physical default is still readable, survive the /0 (plan cleanup only
//! enumerates `proto 198` objects), `ip route get <endpoint>` keeps leaving
//! through the underlay, a second round converges through the pin-row
//! fallback, and switching the plan back sweeps every `proto 32` row.
//!
//! Plus the MTU leg of the matrix: shrink the underlay link to a PPPoE-like 1492,
//! read the path MTU back, derive the tunnel MTU from it (1412), and confirm the
//! value lands in the kernel; then restore 1500 and confirm the re-derived 1420
//! converges too ("after a network change the path and MTU are recalculated").
//!
//! Topology: one netns (`mlts<pid>n`) behind one veth pair; the host-side leg is
//! the underlay gateway (10.199.7.1/24). A kernel `default via 10.199.7.1` is kept
//! inside the netns for the whole run so the H2-gateway row is deterministic and
//! the full-tunnel row has a real host default to take over. Prerequisites:
//! passwordless sudo, `ip`, `ping`, `wg` — anything missing prints `SKIP:`
//! and returns (unprivileged CI stays green); the acceptance
//! run sets `MESHLET_REQUIRE_DATAPLANE=1` to require them.
//!
//! Prefix rule: `mlts` is not a prefix of any other netns test's objects (`mltb`,
//! `mlta`, `mltp`, `mltw`, `mlg`), and vice versa — preflight sweeps by
//! `starts_with` and must never touch another test's topology.

#![cfg(target_os = "linux")]

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::process::{Command, Output};

use meshlet_network::linux::LinuxNetworkBackend;
use meshlet_network::{
    derive_tunnel_mtu, DevicePlan, NetworkBackend, NetworkError, PeerConfig, RouteConfig,
    TunnelConfig, DEFAULT_TUNNEL_MTU,
};

/// Name prefix shared by every object this test creates (see module doc).
const PREFIX: &str = "mlts";
/// Underlay addressing: the host-side veth leg is the gateway.
const GW: Ipv4Addr = Ipv4Addr::new(10, 199, 7, 1);
const NS_ADDR: Ipv4Addr = Ipv4Addr::new(10, 199, 7, 2);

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

/// Remove stale `mlts*` objects whose owner pid is gone (a crashed earlier run);
/// objects owned by a live process belong to a concurrent run and are kept.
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
    match Command::new("wg").arg("--version").output() {
        Ok(o) if o.status.success() => {}
        _ => {
            assert!(
                std::env::var_os("MESHLET_REQUIRE_DATAPLANE").is_none(),
                "required dataplane prerequisite failed"
            );
            eprintln!("SKIP: wireguard-tools (wg) not installed");
            return None;
        }
    }
    if !sudo_ok(&["modprobe", "wireguard"])
        && !std::path::Path::new("/sys/module/wireguard").exists()
    {
        assert!(
            std::env::var_os("MESHLET_REQUIRE_DATAPLANE").is_none(),
            "required dataplane prerequisite failed"
        );
        eprintln!("SKIP: wireguard kernel module unavailable");
        return None;
    }
    Some(())
}

// ---------------------------------------------------------------- topology

struct Topology {
    ns: String,
    veth_host: String,
    veth_ns: String,
}

impl Drop for Topology {
    fn drop(&mut self) {
        let _ = sudo(&["ip", "netns", "del", &self.ns]);
        let _ = sudo(&["ip", "link", "del", &self.veth_host]);
    }
}

fn setup() -> Option<Topology> {
    prerequisites()?;
    preflight_cleanup();

    let ns = format!("{PREFIX}{}n", std::process::id());
    let veth_host = format!("{PREFIX}{}0", std::process::id());
    let veth_ns = format!("{PREFIX}{}1", std::process::id());

    require_ok(&sudo(&["ip", "netns", "add", &ns]), "netns add");
    if let Err(what) = build_underlay(&ns, &veth_host, &veth_ns) {
        panic!("{what}");
    }

    Some(Topology {
        ns,
        veth_host,
        veth_ns,
    })
}

fn build_underlay(ns: &str, veth_host: &str, veth_ns: &str) -> Result<(), String> {
    let step = |out: &Output, what: &str| -> Result<(), String> {
        if !out.status.success() {
            return Err(format!(
                "{what} failed (rc={:?}): {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        Ok(())
    };
    step(
        &sudo(&[
            "ip", "link", "add", veth_host, "type", "veth", "peer", "name", veth_ns,
        ]),
        "veth add",
    )?;
    step(
        &sudo(&["ip", "link", "set", veth_ns, "netns", ns]),
        "veth into netns",
    )?;
    step(
        &sudo(&["ip", "addr", "add", &format!("{GW}/24"), "dev", veth_host]),
        "host leg addr",
    )?;
    step(
        &sudo(&["ip", "link", "set", veth_host, "up"]),
        "host leg up",
    )?;
    step(
        &netns_exec(
            ns,
            &[
                "ip",
                "addr",
                "add",
                &format!("{NS_ADDR}/24"),
                "dev",
                veth_ns,
            ],
        ),
        "ns leg addr",
    )?;
    step(
        &netns_exec(ns, &["ip", "link", "set", veth_ns, "up"]),
        "ns leg up",
    )?;
    step(&netns_exec(ns, &["ip", "link", "set", "lo", "up"]), "lo up")?;
    // A real kernel default route: makes the H2 gateway row and the H3
    // default-route-hijack row deterministic for the whole run.
    step(
        &netns_exec(
            ns,
            &[
                "ip",
                "route",
                "add",
                "default",
                "via",
                &GW.to_string(),
                "dev",
                veth_ns,
            ],
        ),
        "default route",
    )?;
    Ok(())
}

// ---------------------------------------------------------------- observation

/// The kernel facts a rejected plan must leave byte-identical. `iptables` is
/// optional (an nft-only host simply leaves that row out of the comparison).
#[derive(Clone, PartialEq, Eq, Debug)]
struct KernelFacts {
    links: String,
    addrs: String,
    routes: String,
    filter: Option<String>,
    ip_forward: String,
    managed_link_exists: bool,
}

fn kernel_facts(ns: &str) -> KernelFacts {
    let links = stdout(&netns_exec(ns, &["ip", "-o", "link", "show"]));
    let addrs = stdout(&netns_exec(ns, &["ip", "-4", "addr", "show"]));
    let routes = stdout(&netns_exec(ns, &["ip", "-4", "route", "show"]));
    let filter_out = netns_exec(ns, &["iptables", "-S"]);
    let filter = filter_out.status.success().then(|| stdout(&filter_out));
    let ip_forward = stdout(&netns_exec(ns, &["sysctl", "-n", "net.ipv4.ip_forward"]));
    let managed_link_exists = netns_exec(ns, &["ip", "link", "show", "wg0"])
        .status
        .success();
    KernelFacts {
        links,
        addrs,
        routes,
        filter,
        ip_forward,
        managed_link_exists,
    }
}

/// Assert the rejection is the deterministic `ApplyRejected` carrying `needle`,
/// and that the kernel state did not move by a single byte.
fn expect_rejected_and_untouched(
    result: Result<(), NetworkError>,
    needle: &str,
    before: &KernelFacts,
    ns: &str,
) {
    let error = match result {
        Ok(()) => panic!("plan must be rejected, but apply reported success"),
        Err(NetworkError::ApplyRejected(msg)) => msg,
        Err(other) => panic!("expected ApplyRejected, got {other}"),
    };
    assert!(
        error.contains(needle),
        "rejection must name the fault ({needle:?}), got: {error}"
    );
    let after = kernel_facts(ns);
    assert_eq!(
        before, &after,
        "a rejected plan must not write the kernel (needle {needle:?})"
    );
    assert!(
        !before.managed_link_exists,
        "no managed interface may exist while the plan is being rejected"
    );
}

// ---------------------------------------------------------------- plans

fn wg_keypair() -> (String, String) {
    let private = {
        let out = Command::new("wg")
            .arg("genkey")
            .output()
            .expect("wg genkey");
        require_ok(&out, "wg genkey");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    use std::io::Write;
    let mut child = Command::new("wg")
        .arg("pubkey")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("wg pubkey");
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(private.as_bytes())
        .expect("feed wg pubkey");
    let out = child.wait_with_output().expect("wg pubkey");
    require_ok(&out, "wg pubkey");
    (
        private,
        String::from_utf8_lossy(&out.stdout).trim().to_string(),
    )
}

fn plan(address: Ipv4Addr, prefix: u8, mtu: u32, peer_key: &str) -> DevicePlan {
    DevicePlan {
        desired_revision: 0,
        hub_port: None,
        tunnel: TunnelConfig {
            name: "wg0".into(),
            address,
            address_prefix: prefix,
            listen_port: None,
            peers: vec![PeerConfig {
                public_key: peer_key.to_string(),
                allowed_ips: vec!["10.240.0.1/32".parse().unwrap()],
                endpoint: Some(format!("{GW}:16180")),
                persistent_keepalive_secs: None,
            }],
            mtu: Some(mtu),
            private_key: None,
        },
        routes: vec![RouteConfig {
            destination: "192.168.77.0/24".parse().unwrap(),
            interface: "wg0".into(),
            // The route gateway must be on-link for the tunnel address (the
            // kernel rejects a nexthop outside the interface's subnet).
            gateway: Some(Ipv4Addr::from(u32::from(address) & 0xFFFF_FF00 | 1)),
        }],
        nat_rules: Vec::new(),
        hub_address: Some(Ipv4Addr::from(u32::from(address) & 0xFFFF_FF00 | 1)),
        publish: None,
        ssh_config: None,
        relays: Vec::new(),
        relay_tcp_paths: Default::default(),
        desired_config_hash: "netstab07".into(),
    }
}

/// A default-route (`0.0.0.0/0`) route entry: the full-tunnel row's payload
/// (ADR-015: the takeover is accepted by design, H3 no longer conflicts on
/// `/0`). The tunnel address must pass H2 cleanly (see [safe_h2_address]).
///
/// The peer endpoint is a documentation-range address instead of the
/// underlay gateway: the gateway sits inside the netns's own /24, so the pin
/// planner would (correctly) skip it as already covered and the A4 pin leg
/// would have nothing to prove. `203.0.113.7` is outside every local subnet
/// and exception prefix, so it must come back as a pinned /32.
fn plan_with_default_route(address: Ipv4Addr, peer_key: &str) -> DevicePlan {
    let mut full = plan(address, 24, DEFAULT_TUNNEL_MTU, peer_key);
    full.tunnel.peers[0].endpoint = Some("203.0.113.7:51820".into());
    full.routes = vec![RouteConfig {
        destination: "0.0.0.0/0".parse().unwrap(),
        interface: "wg0".into(),
        // On-link for the tunnel address, same rule as [plan]: the kernel
        // rejects a nexthop outside the interface's subnet, and this row
        // really installs the route now.
        gateway: Some(Ipv4Addr::from(u32::from(address) & 0xFFFF_FF00 | 1)),
    }];
    full
}

/// The host's resolver addresses (the netns shares the mount namespace, so the
/// backend's H2 read sees exactly this file).
fn host_dns_servers() -> Vec<Ipv4Addr> {
    std::fs::read_to_string("/etc/resolv.conf")
        .map(|text| {
            text.lines()
                .filter(|line| line.split_whitespace().next() == Some("nameserver"))
                .filter_map(|line| line.split_whitespace().nth(1))
                .filter_map(|ip| ip.parse().ok())
                .collect()
        })
        .unwrap_or_default()
}

/// Whether a raw `ip -4 route show proto 32` row pins exactly `addr` as a
/// /32. iproute2 prints `addr/prefix` only when `rtm_dst_len != host_len` —
/// an IPv4 host route (prefix 32) comes back as the **bare address**, so
/// both spellings count as a /32 pin; any other prefix (`203.0.113.7/24`)
/// or a different address does not match.
fn row_pins_host(row: &str, addr: Ipv4Addr) -> bool {
    match row.split_whitespace().next() {
        Some(destination) => destination.strip_suffix("/32").map_or_else(
            || destination.parse::<Ipv4Addr>() == Ok(addr),
            |host| host.parse::<Ipv4Addr>() == Ok(addr),
        ),
        None => false,
    }
}

/// The owned pin rows (`ip -4 route show proto 32`) inside the netns, one
/// trimmed line each — the same reading `physical_pin_rows_sync` does.
fn pin_rows(ns: &str) -> Vec<String> {
    let out = netns_exec(ns, &["ip", "-4", "route", "show", "proto", "32"]);
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

/// `/24` around `addr` as a CIDR address (host bits forced to a fixed value).
fn addr_in_slash24(addr: Ipv4Addr) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(addr) & 0xFFFF_FF00 | 0x09)
}

/// The `0.0.0.0/0` row needs a tunnel address that passes H2 on *this* host:
/// the first candidate whose /24 holds neither the underlay nor a resolver.
fn safe_h2_address(dns_servers: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    [Ipv4Addr::new(172, 31, 77, 2), Ipv4Addr::new(192, 0, 2, 2)]
        .into_iter()
        .find(|candidate| {
            let net = addr_in_slash24(*candidate);
            let base = Ipv4Addr::from(u32::from(net) - 9);
            !dns_servers
                .iter()
                .any(|dns| u32::from(*dns) & 0xFFFF_FF00 == u32::from(base))
                && u32::from(base) != u32::from(GW) & 0xFFFF_FF00
        })
}

// ---------------------------------------------------------------- test

#[test]
fn netstab07_bad_plans_never_write_the_kernel_and_mtu_is_rederived() {
    let topo = match setup() {
        Some(t) => t,
        None => return, // printed SKIP already
    };
    let ns = topo.ns.as_str();
    let mut backend = LinuxNetworkBackend::new()
        .with_netns(ns)
        .with_sudo()
        .with_interface("wg0");
    let (private, _own) = wg_keypair();
    // The planned peer is the *other* side: a keypair of its own. Reusing our
    // own public key as the peer would be a self-peer, which the kernel silently
    // drops (rc 0) and which would make the read-back rows vacuous.
    let (_peer_private, peer_key) = wg_keypair();
    let keep_keys: BTreeSet<String> = BTreeSet::new();
    let dns_servers = host_dns_servers();

    // ---- row 1: overlay swallows the underlay LAN (and its gateway) ----
    let before = kernel_facts(ns);
    let lan_swallow = plan(NS_ADDR, 24, DEFAULT_TUNNEL_MTU, &peer_key);
    expect_rejected_and_untouched(
        backend
            .apply_device_plan_sync(&lan_swallow, Some(private.clone()), None, &keep_keys)
            .map(|_| ()),
        "would capture host",
        &before,
        ns,
    );

    // ---- row 2: overlay contains a resolver from /etc/resolv.conf ----
    match dns_servers.first() {
        Some(dns) => {
            let overlay = addr_in_slash24(*dns);
            let collides = u32::from(overlay) - 9 == u32::from(GW) & 0xFFFF_FF00;
            if collides {
                eprintln!("SKIP row: host resolver sits in the underlay's own /24");
            } else {
                let before = kernel_facts(ns);
                let dns_capture = plan(overlay, 24, DEFAULT_TUNNEL_MTU, &peer_key);
                expect_rejected_and_untouched(
                    backend
                        .apply_device_plan_sync(
                            &dns_capture,
                            Some(private.clone()),
                            None,
                            &keep_keys,
                        )
                        .map(|_| ()),
                    "DNS server",
                    &before,
                    ns,
                );
            }
        }
        None => eprintln!("SKIP row: /etc/resolv.conf has no nameserver to cover"),
    }

    // The `0.0.0.0/0` row's tunnel address (ADR-015 positive leg, applied
    // last — see below): the first candidate whose /24 holds neither the
    // underlay nor a resolver.
    let Some(h2_clean) = safe_h2_address(&dns_servers) else {
        panic!("no H2-clean tunnel address candidate for the default-route row");
    };

    // ---- MTU leg: PPPoE-like underlay shrink must be re-derived end to end ----
    for dev in [&topo.veth_host, &topo.veth_ns] {
        let set = if dev == &topo.veth_ns {
            netns_exec(ns, &["ip", "link", "set", "dev", dev, "mtu", "1492"])
        } else {
            sudo(&["ip", "link", "set", "dev", dev, "mtu", "1492"])
        };
        require_ok(&set, &format!("shrink {dev} mtu to 1492"));
    }
    assert_eq!(
        backend.underlay_path_mtu_sync(),
        Some(1492),
        "the path MTU read-back must see the shrunken underlay"
    );
    // DF probes ride the same path: the largest PPPoE datagram passes, one byte
    // of Ethernet headroom does not — the "large packet black hole" is visible.
    assert!(
        backend.mtu_probe_sync(GW, 1464),
        "1492B path must carry a 1464B DF payload (1492-28)"
    );
    assert!(
        !backend.mtu_probe_sync(GW, 1472),
        "1492B path must reject a 1472B DF payload (needs a 1500B path)"
    );
    let derived = derive_tunnel_mtu(1492);
    assert_eq!(derived, 1412, "PPPoE underlay must derive 1412");
    let small_mtu_plan = plan(h2_clean, 24, derived, &peer_key);
    backend
        .apply_device_plan_sync(&small_mtu_plan, Some(private.clone()), None, &keep_keys)
        .expect("the re-derived plan must apply cleanly");
    assert_eq!(
        backend.inspect_sync().expect("snapshot").tunnel_mtu,
        Some(1412),
        "the re-derived MTU must land in the kernel"
    );

    // ---- MTU leg: restore the Ethernet path, the re-derived value converges ----
    for dev in [&topo.veth_host, &topo.veth_ns] {
        let set = if dev == &topo.veth_ns {
            netns_exec(ns, &["ip", "link", "set", "dev", dev, "mtu", "1500"])
        } else {
            sudo(&["ip", "link", "set", "dev", dev, "mtu", "1500"])
        };
        require_ok(&set, &format!("restore {dev} mtu to 1500"));
    }
    assert_eq!(backend.underlay_path_mtu_sync(), Some(1500));
    assert!(
        backend.mtu_probe_sync(GW, 1472),
        "the restored 1500B path must carry a 1472B DF payload"
    );
    let restored = derive_tunnel_mtu(1500);
    assert_eq!(restored, 1420);
    let restored_plan = plan(h2_clean, 24, restored, &peer_key);
    backend
        .apply_device_plan_sync(&restored_plan, Some(private.clone()), None, &keep_keys)
        .expect("the re-derived plan must apply after the path changed back");
    let snapshot = backend.inspect_sync().expect("snapshot");
    assert_eq!(
        snapshot.tunnel_mtu,
        Some(1420),
        "the re-derived MTU must converge in the kernel after the path change"
    );
    // The read-back must judge the kernel plan-identical (no drift loop).
    let matches = backend
        .device_plan_matches_sync(&restored_plan, &keep_keys)
        .expect("read-back after apply");
    assert!(matches, "the applied kernel state must match the plan");

    // ---- full-tunnel row (ADR-015): a planned 0.0.0.0/0 takes over ----
    // The positive leg runs last: the takeover replaces the netns's own
    // default route, and the MTU legs above read the path MTU through it.
    // A planned /0 is *meant* to absorb the host default, so H3 no longer
    // conflicts on it — the row now proves the takeover lands and reads back
    // plan-identical instead of proving a rejection.
    let takeover = plan_with_default_route(h2_clean, &peer_key);

    // ---- A4 pin leg (ADR-015 A3): the agent's order is pin, then apply ----
    // `reconcile` runs `ensure_physical_pins` *before* any kernel write, so
    // the pins must land while the physical default is still readable.
    backend
        .ensure_physical_pins(&takeover)
        .expect("the pin must land while the netns still has a physical default");
    let pins_before = pin_rows(ns);
    assert!(
        pins_before
            .iter()
            .any(|row| row_pins_host(row, "203.0.113.7".parse().unwrap())),
        "the hub endpoint must be pinned as a /32, got {pins_before:?}"
    );
    assert!(
        pins_before
            .iter()
            .all(|row| row.contains(&format!("dev {}", topo.veth_ns))),
        "every pin must ride the physical leg, never the tunnel: {pins_before:?}"
    );
    assert!(
        !pin_rows(ns).is_empty()
            && host_dns_servers().iter().all(|dns| {
                // A resolver outside the overlay/LAN/exceptions must be pinned too;
                // covered ones (127.0.0.53, LAN gateways) must not be.
                let covered = dns.octets()[0] == 127
                    || u32::from(*dns) & 0xFFFF_FF00 == u32::from(NS_ADDR) & 0xFFFF_FF00;
                covered || pin_rows(ns).iter().any(|row| row_pins_host(row, *dns))
            }),
        "uncovered resolvers must be pinned, covered ones must not: {:?}",
        pin_rows(ns)
    );

    backend
        .apply_device_plan_sync(&takeover, Some(private.clone()), None, &keep_keys)
        .expect("a planned full-tunnel default must apply (H3 no longer conflicts on /0)");
    let snapshot = backend
        .inspect_sync()
        .expect("snapshot after the full-tunnel takeover");
    assert!(
        snapshot
            .installed_routes
            .contains(&"0.0.0.0/0".parse().unwrap()),
        "the /0 must be installed on the managed interface, got {:?}",
        snapshot.installed_routes
    );
    assert!(
        !snapshot
            .installed_routes
            .contains(&"192.168.77.0/24".parse().unwrap()),
        "the previous plan's route must be gone after the takeover"
    );
    assert!(
        backend
            .device_plan_matches_sync(&takeover, &keep_keys)
            .expect("read-back after the takeover"),
        "the takeover must read back plan-identical (no drift loop)"
    );
}
