//! ADR-015 A3: the full-tunnel physical pin — pure planning layer.
//!
//! With `full_tunnel` on, the managed `0.0.0.0/0` route captures every
//! destination — including this host's own WireGuard handshake packets to the
//! hub endpoint and its DNS queries. Both are agent-side facts the server
//! cannot know (the endpoint only exists in `[dataplane] hub_endpoint`, the
//! resolvers only in `/etc/resolv.conf` / `GetNetworkParams`), so the agent
//! pins them as /32 routes on the physical egress: longest-prefix beats the
//! /0 and the control channel keeps its underlay path (the consequence ADR-015
//! calls "a hard prerequisite for flipping the switch on a real host").
//!
//! Everything here is deterministic and unit-tested without a kernel; the
//! platform backends supply the readings ([`PhysicalEgress`]) and execute the
//! plan (Linux `ip route replace … proto <PHYSICAL_PIN_ROUTE_PROTO>`, Windows
//! `CreateIpForwardEntry2` rows tagged the same protocol).
//!
//! Ownership: every pin carries the route-protocol tag
//! [`PHYSICAL_PIN_ROUTE_PROTO`] — deliberately **not** `MESHLET_ROUTE_PROTO`
//! (198), whose read-back lives on the managed interface and whose stale
//! cleanup would delete the pins as foreign plan state.
//!
//! What is *not* pinned (each case is covered by a route that already beats
//! the /0, so a pin would at best be redundant and at worst harmful):
//! addresses inside the overlay (cryptokey-routed anyway), inside a local
//! subnet (the connected route is more specific), and inside the built-in
//! exception prefixes (loopback — a pin for `127.0.0.53` would black-hole the
//! systemd-resolved stub — plus link-local/multicast/reserved).

use std::net::Ipv4Addr;

use meshlet_domain::peer_routes::FULL_TUNNEL_EXCEPTION_PREFIXES;
use meshlet_domain::{CoexistencePolicy, Ipv4Cidr};

use crate::plan::RouteConfig;

/// The route-protocol tag of every pin (Linux `proto 32`, Windows
/// `MIB_IPFORWARD_ROW2.Protocol = 32`): the ownership marker the read-back
/// enumerates. 32 is picked well outside the well-used range (kernel 2–4,
/// `MESHLET_ROUTE_PROTO` 198 on the managed interface) so neither side's
/// enumerations can ever see the other's objects.
pub const PHYSICAL_PIN_ROUTE_PROTO: i32 = 32;

/// The pin's route metric on both platforms. Against the /0 the metric is
/// irrelevant (longest-prefix wins across different prefix lengths) — it is
/// fixed only so `ip route replace` and the Windows tuple read-back have one
/// stable identity to converge on.
pub const PHYSICAL_PIN_ROUTE_METRIC: u32 = 42;

/// The physical egress a full-tunnel pin must ride on, plus the readings that
/// decide which candidates need no pin at all. `gateway = None` means an
/// interface-scoped default (`default dev eth0 scope link`): the pin installs
/// on-link, no next hop.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PhysicalEgress {
    /// Next hop of the physical default route (`None` = on-link egress).
    pub gateway: Option<Ipv4Addr>,
    /// The physical interface the default route leaves through (the pin's `dev`).
    pub interface: String,
    /// This host's system IPv4 name servers (the DNS half of the pin set).
    pub dns: Vec<Ipv4Addr>,
    /// This host's local subnets (the `LocalEgress` H2 reading): a candidate
    /// inside one is already covered by a connected route that beats the /0.
    pub subnets: Vec<Ipv4Cidr>,
}

/// One owned pin as read back from the kernel: destination, the interface it
/// sits on, and its next hop — the exact identity a stale delete addresses
/// (a delete by prefix alone could match a sibling route).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinRow {
    pub destination: Ipv4Cidr,
    pub interface: String,
    pub gateway: Option<Ipv4Addr>,
}

/// Whether a plan's routes carry the managed default — the switch's kernel
/// face (the server only ever emits `0.0.0.0/0` when `networks.full_tunnel`
/// is on). Every consumer keys on this one test so the pin, its stale sweep
/// and the agent's hard gate can never disagree about what "full tunnel"
/// means.
pub fn plan_is_full_tunnel(routes: &[RouteConfig]) -> bool {
    routes
        .iter()
        .any(|route| route.destination.prefix_len() == 0)
}

/// The host half of a `host:port` endpoint as a pinnable IPv4 address.
///
/// `None` means "nothing to pin": a hostname (nothing routes to a name before
/// DNS — that is what the DNS pins are for) or a non-IPv4 literal (IPv6 is out
/// of this v4 pin's scope). A string without a numeric port is taken as a
/// bare host; a colon with a non-numeric port is malformed and unpinnable.
fn endpoint_host_ipv4(endpoint: &str) -> Option<Ipv4Addr> {
    let host = match endpoint.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && port.parse::<u16>().is_ok() => host,
        _ => endpoint,
    };
    let host = host.trim().trim_matches(|c| c == '[' || c == ']');
    host.parse::<Ipv4Addr>().ok()
}

/// Whether a /32 pin for `ip` would be redundant or harmful because some
/// route that already beats `0.0.0.0/0` covers it: the overlay, a local
/// subnet (connected route), or a built-in exception prefix (loopback
/// etc. — the local table's `127.0.0.0/8` wins there, and a pin via the
/// physical gateway would black-hole the address instead).
fn covered_without_pin(ip: Ipv4Addr, egress: &PhysicalEgress, overlay: Option<&Ipv4Cidr>) -> bool {
    if overlay.is_some_and(|overlay| overlay.contains(ip)) {
        return true;
    }
    if egress.subnets.iter().any(|subnet| subnet.contains(ip)) {
        return true;
    }
    FULL_TUNNEL_EXCEPTION_PREFIXES
        .iter()
        .filter_map(|prefix| prefix.parse::<Ipv4Cidr>().ok())
        .any(|exception| exception.contains(ip))
}

/// The /32 destinations this round wants pinned (pure): the hub endpoint's
/// host plus every system resolver, deduplicated in canonical order.
///
/// - `full_tunnel` off → empty (and the caller's stale pass then removes
///   whatever an earlier full-tunnel round left behind);
/// - a hostname endpoint contributes nothing (unpinnable — see
///   [endpoint_host_ipv4]);
/// - candidates [covered_without_pin] contribute nothing (redundant or
///   harmful — see the module docs).
pub fn plan_physical_pins(
    full_tunnel: bool,
    hub_endpoint: Option<&str>,
    egress: &PhysicalEgress,
    overlay: Option<&Ipv4Cidr>,
) -> Vec<Ipv4Cidr> {
    plan_physical_pins_with(
        full_tunnel,
        hub_endpoint,
        egress,
        overlay,
        &CoexistencePolicy::default(),
    )
}

/// ADR-015 deferred split-tunnel + proxy-TUN coexistence: [`plan_physical_pins`]
/// plus the host-local [`CoexistencePolicy`] extras:
/// - `proxy_upstream_endpoints`: each literal IPv4 upstream of a local proxy
///   client (Clash / mihomo / sing-box) is pinned as `/32` onto the physical
///   egress so the proxy's own outbound leg is never captured by meshlet's
///   `/0` (which would loop or kill the proxy);
/// - `bypass_prefixes`: extra operator prefixes routed via the physical
///   egress. Prefixes that overlap the meshlet overlay, any local connected
///   subnet, a built-in exception block, or the proxy `fake-ip` pool
///   (`198.18.0.0/15`) are skipped — a pin there would be redundant or would
///   hijack traffic that belongs on another path.
pub fn plan_physical_pins_with(
    full_tunnel: bool,
    hub_endpoint: Option<&str>,
    egress: &PhysicalEgress,
    overlay: Option<&Ipv4Cidr>,
    coexistence: &CoexistencePolicy,
) -> Vec<Ipv4Cidr> {
    if !full_tunnel {
        return Vec::new();
    }
    let mut pins = Vec::new();
    if let Some(host) = hub_endpoint
        .and_then(endpoint_host_ipv4)
        .filter(|host| !covered_without_pin(*host, egress, overlay))
    {
        pins.push(Ipv4Cidr::new(host, 32).expect("a /32 is a valid CIDR"));
    }
    for server in &egress.dns {
        if covered_without_pin(*server, egress, overlay) {
            continue;
        }
        pins.push(Ipv4Cidr::new(*server, 32).expect("a /32 is a valid CIDR"));
    }
    for endpoint in &coexistence.proxy_upstream_endpoints {
        if let Some(host) =
            endpoint_host_ipv4(endpoint).filter(|host| !covered_without_pin(*host, egress, overlay))
        {
            pins.push(Ipv4Cidr::new(host, 32).expect("a /32 is a valid CIDR"));
        }
    }
    let fake_ip = CoexistencePolicy::fake_ip_prefix();
    let exceptions: Vec<Ipv4Cidr> = FULL_TUNNEL_EXCEPTION_PREFIXES
        .iter()
        .filter_map(|prefix| prefix.parse::<Ipv4Cidr>().ok())
        .collect();
    for prefix in &coexistence.bypass_prefixes {
        if prefix.prefix_len() == 0
            || prefix.overlaps(&fake_ip)
            || overlay.is_some_and(|ov| prefix.overlaps(ov))
            || egress.subnets.iter().any(|subnet| prefix.overlaps(subnet))
            || exceptions.iter().any(|ex| ex.contains_cidr(prefix))
        {
            continue;
        }
        pins.push(*prefix);
    }
    pins.sort_by_key(|cidr| (u32::from(cidr.network()), cidr.prefix_len()));
    pins.dedup();
    pins
}

/// The physical egress an owned pin set already names (the fallback reading
/// for after the /0 takeover: the managed interface *is* the default route's
/// egress then, but the pins installed before the takeover keep pointing at
/// the physical interface and gateway). Rows on the managed interface are
/// never an egress — a pin routed into the tunnel it protects would be the
/// routing loop the module docs warn about. The first remaining row wins:
/// every row of one round was installed on one egress, so any of them names
/// it.
pub fn egress_from_pin_rows(
    rows: &[PinRow],
    managed_interface: &str,
) -> Option<(Option<Ipv4Addr>, String)> {
    rows.iter()
        .find(|row| {
            !row.interface.is_empty() && !row.interface.eq_ignore_ascii_case(managed_interface)
        })
        .map(|row| (row.gateway, row.interface.clone()))
}

/// The owned pins a stale pass must delete (pure): rows this backend owns
/// (not on the managed interface — a case-insensitive compare, because
/// Windows aliases are) whose destination is no longer desired. The rows come
/// back whole so the caller can address each delete by exact identity.
pub fn stale_pins(
    existing: &[PinRow],
    desired: &[Ipv4Cidr],
    managed_interface: &str,
) -> Vec<PinRow> {
    existing
        .iter()
        .filter(|row| !row.interface.eq_ignore_ascii_case(managed_interface))
        .filter(|row| !desired.contains(&row.destination))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const OVERLAY: &str = "10.240.0.0/16";

    fn cidr(text: &str) -> Ipv4Cidr {
        text.parse().unwrap()
    }

    fn egress(dns: &[&str]) -> PhysicalEgress {
        PhysicalEgress {
            gateway: Some("192.168.1.1".parse().unwrap()),
            interface: "eth0".into(),
            dns: dns.iter().map(|s| s.parse().unwrap()).collect(),
            subnets: vec![cidr("192.168.1.0/24")],
        }
    }

    #[test]
    fn full_tunnel_detection_keys_on_the_planned_default() {
        let off = vec![RouteConfig {
            destination: cidr("10.240.0.0/16"),
            interface: "wg0".into(),
            gateway: Some("10.240.0.1".parse().unwrap()),
        }];
        assert!(!plan_is_full_tunnel(&off));
        let mut on = off.clone();
        on.push(RouteConfig {
            destination: cidr("0.0.0.0/0"),
            interface: "wg0".into(),
            gateway: Some("10.240.0.1".parse().unwrap()),
        });
        assert!(plan_is_full_tunnel(&on));
    }

    #[test]
    fn endpoint_host_is_the_ipv4_form_only() {
        assert_eq!(
            endpoint_host_ipv4("203.0.113.7:51820"),
            Some("203.0.113.7".parse().unwrap())
        );
        assert_eq!(
            endpoint_host_ipv4("203.0.113.7"),
            Some("203.0.113.7".parse().unwrap()),
            "a bare address survives (no port to strip)"
        );
        assert_eq!(
            endpoint_host_ipv4("hub.example.com:51820"),
            None,
            "a hostname has no address to pin — the DNS pins cover its resolution"
        );
        assert_eq!(
            endpoint_host_ipv4("[2001:db8::1]:51820"),
            None,
            "IPv6 is out of this v4 pin's scope"
        );
        assert_eq!(
            endpoint_host_ipv4("203.0.113.7:notaport"),
            None,
            "a colon with a non-numeric port is malformed, never guessed at"
        );
    }

    #[test]
    fn plan_is_empty_without_full_tunnel() {
        let reading = egress(&["8.8.8.8"]);
        assert!(
            plan_physical_pins(false, Some("203.0.113.7:51820"), &reading, None).is_empty(),
            "no /0 in the plan → no pins (and the stale pass clears any old ones)"
        );
    }

    #[test]
    fn plan_pins_endpoint_and_resolvers_once_each() {
        // The endpoint host doubles as a resolver here: it must appear once.
        let reading = egress(&["8.8.8.8", "203.0.113.7"]);
        let pins = plan_physical_pins(true, Some("203.0.113.7:51820"), &reading, None);
        let strings: Vec<String> = pins.iter().map(ToString::to_string).collect();
        assert_eq!(
            strings,
            vec!["8.8.8.8/32", "203.0.113.7/32"],
            "endpoint + resolver, deduplicated, canonical order (stable across rounds)"
        );
    }

    #[test]
    fn plan_skips_hostname_endpoints_and_overlay_resolvers() {
        let overlay = cidr(OVERLAY);
        let reading = egress(&["10.240.0.5", "114.114.114.114"]);
        let pins = plan_physical_pins(
            true,
            Some("hub.example.com:51820"),
            &reading,
            Some(&overlay),
        );
        assert_eq!(
            pins,
            vec![cidr("114.114.114.114/32")],
            "hostname endpoint unpinnable; an overlay resolver rides the tunnel, not the underlay"
        );
    }

    #[test]
    fn plan_skips_addresses_a_more_specific_route_already_covers() {
        let overlay = cidr(OVERLAY);
        let reading = PhysicalEgress {
            gateway: Some("192.168.1.1".parse().unwrap()),
            interface: "eth0".into(),
            // The LAN half carries the local gateway itself and the stub
            // resolver: both already beat the /0 (connected / local routes).
            dns: vec![
                "127.0.0.53".parse().unwrap(),
                "192.168.1.1".parse().unwrap(),
                "8.8.8.8".parse().unwrap(),
            ],
            subnets: vec![cidr("192.168.1.0/24")],
        };
        let pins = plan_physical_pins(true, Some("192.168.1.50:51820"), &reading, Some(&overlay));
        assert_eq!(
            pins,
            vec![cidr("8.8.8.8/32")],
            "loopback stub, LAN gateway and LAN endpoint are covered; only the public resolver needs a pin"
        );
    }

    #[test]
    fn coexistence_pins_proxy_upstreams_and_bypass_prefixes_safely() {
        let overlay = cidr(OVERLAY);
        let reading = egress(&["8.8.8.8"]);
        let policy = CoexistencePolicy {
            proxy_upstream_endpoints: vec![
                "198.51.100.10:443".into(),
                "198.51.100.11".into(),
                // A hostname has no literal IPv4 to pin (DNS pins cover it).
                "proxy.example.com:443".into(),
                // An upstream on the overlay rides the tunnel, not the underlay.
                "10.240.0.1:8443".into(),
            ],
            bypass_prefixes: vec![
                cidr("10.10.0.0/16"),   // corporate intranet via physical gw → pinned
                cidr("10.240.1.0/24"),  // overlaps overlay → skipped
                cidr("192.168.1.0/24"), // local connected subnet → already covered
                cidr("198.18.0.0/16"),  // Clash fake-ip pool → must enter proxy TUN
                cidr("127.0.0.0/8"),    // built-in exception → skipped
                cidr("0.0.0.0/0"),      // full-tunnel default itself → skipped
            ],
            ..CoexistencePolicy::default()
        };
        let pins = plan_physical_pins_with(
            true,
            Some("203.0.113.7:51820"),
            &reading,
            Some(&overlay),
            &policy,
        );
        assert_eq!(
            pins,
            vec![
                cidr("8.8.8.8/32"),
                cidr("10.10.0.0/16"),
                cidr("198.51.100.10/32"),
                cidr("198.51.100.11/32"),
                cidr("203.0.113.7/32"),
            ],
            "sorted by (network, prefix_len), only safe upstreams + non-overlapping bypasses"
        );
        // full_tunnel off → no pins even when extras are configured (stale sweep clears).
        assert!(plan_physical_pins_with(
            false,
            Some("203.0.113.7:51820"),
            &reading,
            Some(&overlay),
            &policy,
        )
        .is_empty());
    }

    #[test]
    fn stale_pins_drop_ours_but_never_the_managed_interface() {
        let desired = vec![cidr("8.8.8.8/32")];
        let existing = vec![
            PinRow {
                destination: cidr("8.8.8.8/32"),
                interface: "eth0".into(),
                gateway: Some("10.0.0.1".parse().unwrap()),
            },
            PinRow {
                destination: cidr("1.1.1.1/32"),
                interface: "eth0".into(),
                gateway: Some("10.0.0.1".parse().unwrap()),
            },
            PinRow {
                destination: cidr("9.9.9.9/32"),
                interface: "wg0".into(),
                gateway: None,
            },
        ];
        let stale = stale_pins(&existing, &desired, "wg0");
        assert_eq!(stale.len(), 1, "only the unowned, undesired pin goes");
        assert_eq!(stale[0].destination, cidr("1.1.1.1/32"));
        assert_eq!(stale[0].interface, "eth0");
        assert_eq!(
            stale[0].gateway,
            Some("10.0.0.1".parse().unwrap()),
            "the next hop travels with the row so the delete matches the exact tuple"
        );
    }

    #[test]
    fn stale_pins_compare_the_interface_case_insensitively() {
        // Windows aliases are case-insensitive (`meshlet` vs `Meshlet` — the
        // same tolerance `luid_of_alias` applies when resolving).
        let existing = vec![PinRow {
            destination: cidr("1.1.1.1/32"),
            interface: "Meshlet".into(),
            gateway: None,
        }];
        assert!(
            stale_pins(&existing, &[], "meshlet").is_empty(),
            "a pin on the managed interface is never ours to delete"
        );
    }

    #[test]
    fn egress_falls_back_to_the_previous_rounds_pin_rows() {
        let rows = vec![PinRow {
            destination: cidr("8.8.8.8/32"),
            interface: "eth0".into(),
            gateway: Some("192.168.1.1".parse().unwrap()),
        }];
        assert_eq!(
            egress_from_pin_rows(&rows, "wg0"),
            Some((Some("192.168.1.1".parse().unwrap()), "eth0".to_string())),
            "a surviving pin names the physical egress after the takeover"
        );
        assert_eq!(
            egress_from_pin_rows(&[], "wg0"),
            None,
            "no pins and no readable default: nothing to fall back to"
        );
        let on_managed = vec![PinRow {
            destination: cidr("8.8.8.8/32"),
            interface: "WG0".into(),
            gateway: None,
        }];
        assert_eq!(
            egress_from_pin_rows(&on_managed, "wg0"),
            None,
            "a pin on the managed interface names no physical egress (case-insensitive, like stale_pins)"
        );
    }
}
