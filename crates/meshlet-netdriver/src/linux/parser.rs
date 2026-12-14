use super::egress::EgressRoute;
use crate::physical_pin::PHYSICAL_PIN_ROUTE_PROTO;
use crate::{WgPeerDiagnostic, DEFAULT_TUNNEL_MTU};
use meshlet_domain::Ipv4Cidr;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};

/// Parse the actual MTU reading out of `ip link show <if>` output (the first
/// line looks like `3: wg0: <...> mtu 1420 qdisc noqueue ...`). Returns
/// `None` when no `mtu` field can be read or parsed — the caller treats that
/// as "reading unavailable" rather than assuming a default value.
pub(crate) fn parse_link_mtu(link_show: &str) -> Option<u32> {
    let mut tokens = link_show.split_whitespace();
    while let Some(token) = tokens.next() {
        if token == "mtu" {
            return tokens.next().and_then(|v| v.parse().ok());
        }
    }
    None
}

/// Parse the default route's outgoing interface out of `ip -4 route show
/// default` (the first line looks like `default via 10.0.0.1 dev ens18
/// proto dhcp ...`). Returns `None` when no `dev` can be parsed — the caller
/// treats that as "reading unavailable" rather than guessing an interface name.
pub(crate) fn parse_default_route_interface(route_show: &str) -> Option<String> {
    let line = route_show.lines().next()?;
    let mut tokens = line.split_whitespace();
    while let Some(token) = tokens.next() {
        if token == "dev" {
            return tokens.next().map(str::to_string);
        }
    }
    None
}

/// Parse **every** default route out of `ip -4 route show default` (one line
/// per route; multi-uplink hosts carry several, each an egress outlet for
/// NET-STAB-09's active-backup). Lines look like
/// `default via 10.199.8.1 dev up1 metric 100`, or the interface-scoped
/// `default dev up3 scope link metric 300` (no `via`). A missing `metric`
/// reads as 0 (the kernel's default priority); a line without `dev` is
/// skipped — it cannot be re-weighted (`ip route add/del` need the device)
/// and inventing one is not an option. Kernel order preserved; sorting is
/// the reader's concern ([`super::egress`]). Pure function, covered by unit
/// tests.
pub(crate) fn parse_default_routes(route_show: &str) -> Vec<EgressRoute> {
    let mut routes = Vec::new();
    for line in route_show.lines() {
        let mut tokens = line.split_whitespace();
        if tokens.next() != Some("default") {
            continue;
        }
        let mut gateway = None;
        let mut interface = None;
        let mut metric = 0;
        while let Some(token) = tokens.next() {
            match token {
                "via" => gateway = tokens.next().and_then(|v| v.parse().ok()),
                "dev" => interface = tokens.next().map(str::to_string),
                "metric" => metric = tokens.next().and_then(|v| v.parse().ok()).unwrap_or(0),
                _ => {}
            }
        }
        if let Some(interface) = interface {
            routes.push(EgressRoute {
                interface,
                gateway,
                metric,
            });
        }
    }
    routes
}

/// Parse `(interface, IPv4 address)` pairs out of `ip -4 -o addr show`
/// output (only `inet` lines). Lines look like
/// `2: eth0    inet 192.168.1.50/24 ...` (`-o` puts one address per line).
pub(crate) fn parse_ip_octet_addrs(output: &str) -> Vec<(String, Ipv4Addr)> {
    output
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 4 || fields[2] != "inet" {
                return None;
            }
            let ifname = fields[1].to_string();
            let addr: Ipv4Addr = fields[3].split('/').next()?.parse().ok()?;
            Some((ifname, addr))
        })
        .collect()
}

/// Same as [`parse_ip_octet_addrs`], but keeps the prefix length
/// (`192.168.1.50/24` -> the subnet). Only valid subnets are parsed
/// (prefix 0-32); lines that fail to parse are skipped (the caller treats
/// that as "this subnet is unknown" rather than inventing one).
pub(crate) fn parse_ip_octet_subnets(output: &str) -> Vec<(String, Ipv4Cidr)> {
    output
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 4 || fields[2] != "inet" {
                return None;
            }
            let ifname = fields[1].to_string();
            // An interface address looks like `10.98.0.20/24` — the host bits are
            // never zero, so `Ipv4Cidr::from_str` (which requires a canonical
            // network address) cannot be used; mask out the containing network
            // from "address + prefix" instead (`10.98.0.0/24`).
            let (addr, prefix) = fields[3].split_once('/')?;
            let addr: std::net::Ipv4Addr = addr.parse().ok()?;
            let prefix: u8 = prefix.parse().ok()?;
            let subnet = meshlet_domain::Ipv4Cidr::from_host_address(addr, prefix).ok()?;
            Some((ifname, subnet))
        })
        .collect()
}

/// Candidate LAN interfaces: exclude loopback, the managed tunnel, and
/// virtual interfaces from containers/virtualization/VPN that would never
/// carry a peer's direct connection (`docker*`/`br-*`/`veth*`/`virbr*`/
/// `vmbr*`/`tailscale*`/`wg*`).
///
/// **Foreign overlays are out too** (`zt*` = ZeroTier, which on Linux is
/// always `zt` plus a random suffix): treating its subnet as the local LAN
/// would classify the peer's ZeroTier address as "same-subnet direct", and
/// the WG endpoint would then point into the other tunnel — with the two
/// tunnels serving as each other's path they encapsulate each other into a
/// loop (2026-11-23 real-machine incident: inner/physical 185:1). ADR-014's
/// "mutual backup, no route contention" also requires the two to take their
/// own paths rather than transit through each other.
pub(crate) fn is_lan_interface(ifname: &str, wg_interface: &str) -> bool {
    if ifname == "lo" || ifname == wg_interface {
        return false;
    }
    for prefix in [
        "docker",
        "br-",
        "veth",
        "virbr",
        "vmbr",
        "tailscale",
        "wg",
        "zt",
    ] {
        if ifname.starts_with(prefix) {
            return false;
        }
    }
    true
}

/// The MTU the agent enforces. An unset plan value means the WireGuard default
/// ([`DEFAULT_TUNNEL_MTU`]), not "leave the interface alone" — see
/// [`mtu_matches_planned`].
pub(crate) fn enforced_tunnel_mtu(planned: Option<u32>) -> u32 {
    planned.unwrap_or(DEFAULT_TUNNEL_MTU)
}

/// Readback half of MTU convergence: true only when the interface carries the
/// MTU the plan intends. The default is enforced like an explicit value, so an
/// interface left at a higher MTU (by an older plan or a manual `ip link set`)
/// is seen as drifted on the next reconcile instead of matching the plan.
pub(crate) fn mtu_matches_planned(link_show: &str, planned: Option<u32>) -> bool {
    parse_link_mtu(link_show) == Some(enforced_tunnel_mtu(planned))
}

/// ISO-8601 string of the current UTC time (second precision, `Z` suffix) —
/// the diagnostic collection timestamp. chrono is deliberately not pulled in
/// (meshlet-network is a pure command-execution layer); the local UTC time is
/// read with the `date` command, falling back to formatting `SystemTime`
/// epoch seconds on failure (displayed only as the collection timestamp).
pub(crate) fn chrono_now_iso() -> String {
    if let Ok(out) = std::process::Command::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            let text = text.trim();
            if !text.is_empty() {
                return text.to_string();
            }
        }
    }
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}")
}

/// Parse the first RTT (milliseconds) out of `ping` output. Supports both
/// `time=12.3 ms` and `time<1 ms` (iputils on Linux expresses sub-millisecond
/// latency this way); returns `None` when there is no reading.
///
/// `pub` (not `pub(crate)`): both the probe layer ([`crate::probe`]) and the
/// netns integration tests (`tests/probe_netns.rs`) reuse this parser directly.
pub fn parse_ping_rtt_ms(text: &str) -> Option<u128> {
    let start = text.find("time")?;
    let rest = &text[start + 4..];
    let digit_start = rest.find(|c: char| c.is_ascii_digit())?;
    let value = &rest[digit_start..];
    let end = value
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(value.len());
    value[..end].parse::<f64>().ok().map(|v| v.round() as u128)
}

/// SEL-001 probe-layer transport: measures ICMP RTT (milliseconds) with a
/// direct `ping -c 1 -W 1`, bypassing the backend (no sudo / netns prefix).
/// The agent's probe thread uses this function to probe candidate endpoint
/// IPs (a candidate is an ordinary unicast address — reachable from the
/// agent process is enough; the wg interface is not needed). The timeout is
/// 1s — probing is a high-frequency lightweight operation, and a 2s
/// diagnostics-grade wait would slow the probe thread down.
pub fn run_ping_rtt(target: Ipv4Addr) -> Option<u128> {
    let out = Command::new("ping")
        .args(["-c", "1", "-W", "1", &target.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .ok()?;
    parse_ping_rtt_ms(&String::from_utf8_lossy(&out.stdout))
}

/// Same probe as [`run_ping_rtt`], but pinned to one interface (`ping -I
/// <iface>`): the egress prober (NET-STAB-09) asks each uplink's own gateway
/// through that uplink, so a dead primary cannot mask a live backup (an
/// unpinned ping would ride the lowest-metric default and answer for it).
/// `None` = no reply inside the 1s budget (or ping failed to spawn / parse).
pub fn run_ping_rtt_on_interface(target: Ipv4Addr, interface: &str) -> Option<u128> {
    let out = Command::new("ping")
        .args(["-I", interface, "-c", "1", "-W", "1", &target.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .ok()?;
    parse_ping_rtt_ms(&String::from_utf8_lossy(&out.stdout))
}

/// Parse a peer line of `wg show <if> dump` into diagnostic readings (pure
/// function, testable on a Linux host). Whitespace separated:
/// `pubkey preshared endpoint allowed-ips latest-handshake rx tx keepalive`;
/// the same public-key criterion as the existing Linux peer dump parser, with
/// missing columns filled in as 0/empty.
pub(crate) fn parse_wg_dump_diag_line(line: &str) -> Option<WgPeerDiagnostic> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    let public_key = fields.first()?;
    if public_key.len() != 44 || !public_key.ends_with('=') {
        return None;
    }
    let endpoint = fields.get(2).unwrap_or(&"").to_string();
    let allowed_ips = fields.get(3).unwrap_or(&"").to_string();
    let last_handshake: u64 = fields.get(4).and_then(|v| v.parse().ok()).unwrap_or(0);
    let rx_bytes: u64 = fields.get(5).and_then(|v| v.parse().ok()).unwrap_or(0);
    let tx_bytes: u64 = fields.get(6).and_then(|v| v.parse().ok()).unwrap_or(0);
    Some(WgPeerDiagnostic {
        public_key: public_key.to_string(),
        endpoint,
        allowed_ips,
        last_handshake,
        rx_bytes,
        tx_bytes,
    })
}

/// Kernel-selected source for the actual destination, not an address inside its prefix.
pub(crate) fn route_source(route_get: &str, tunnel: &str) -> Option<Ipv4Addr> {
    let fields: Vec<_> = route_get.split_whitespace().collect();
    if matches!(
        fields.first().copied(),
        Some("local" | "broadcast" | "unreachable" | "blackhole" | "prohibit")
    ) {
        return None;
    }
    let dev = fields.windows(2).find(|p| p[0] == "dev")?[1];
    if dev == tunnel || dev == "lo" {
        return None;
    }
    let source: Ipv4Addr = fields.windows(2).find(|p| p[0] == "src")?[1].parse().ok()?;
    (!source.is_unspecified() && !source.is_loopback()).then_some(source)
}

/// Legacy exact-prefix conflict check (§18.3). H3 now uses
/// [`overlapping_route_conflict`] in production, which also catches subnet and
/// supernet takeovers; this helper is kept only for the regression tests that
/// document the old fail-closed behaviour of lines without a `dev` field.
#[cfg(test)]
pub(crate) fn foreign_route_line(line: &str, interface: &str) -> Option<String> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    match tokens
        .iter()
        .position(|t| *t == "dev")
        .and_then(|i| tokens.get(i + 1))
    {
        Some(dev) if *dev == interface => None,
        _ => Some(line.trim().to_string()),
    }
}

/// H2 preflight: parse the next-hop IPv4 of `ip -4 route show default`
/// (`default via 10.0.0.1 dev eth0 proto dhcp ...`). The overlay must not
/// contain this address — a wg connected route covering the gateway would
/// pull the host's egress into the tunnel and cut outbound traffic.
pub(crate) fn parse_default_gateway(route_show: &str) -> Option<Ipv4Addr> {
    let line = route_show.lines().find(|line| {
        let line = line.trim_start();
        line == "default" || line.starts_with("default ")
    })?;
    let tokens: Vec<&str> = line.split_whitespace().collect();
    tokens
        .iter()
        .position(|token| *token == "via")
        .and_then(|index| tokens.get(index + 1))
        .and_then(|addr| addr.parse().ok())
}

/// H2 preflight: parse `nameserver <ip>` lines from `/etc/resolv.conf`.
/// DNS servers are as critical as the gateway: an overlay covering them
/// makes name resolution travel through an unestablished tunnel.
pub(crate) fn parse_dns_servers(resolv_conf: &str) -> Vec<Ipv4Addr> {
    resolv_conf
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            match (fields.next(), fields.next()) {
                (Some("nameserver"), Some(addr)) => addr.parse().ok(),
                _ => None,
            }
        })
        .collect()
}

/// The host paths that a Meshlet overlay must never capture (H2 preflight).
/// Pure data so the decision is unit-testable without touching the kernel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LocalEgress {
    pub gateway: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    pub subnets: Vec<Ipv4Cidr>,
}

impl LocalEgress {
    /// Name the first host object that `overlay` would capture, if any.
    /// `None` means the overlay is safe to install.
    pub(crate) fn conflict(&self, overlay: &Ipv4Cidr) -> Option<String> {
        if let Some(gateway) = self.gateway {
            if overlay.contains(gateway) {
                return Some(format!("default gateway {gateway}"));
            }
        }
        for dns in &self.dns {
            if overlay.contains(*dns) {
                return Some(format!("DNS server {dns}"));
            }
        }
        // Only reject when the overlay swallows a whole physical LAN. The
        // reverse case (a large corporate LAN containing a smaller overlay,
        // e.g. 10.0.0.0/8 vs 10.240.0.0/16) is common and safe as long as the
        // gateway and DNS are outside the overlay — those are checked above.
        // Using plain `overlaps()` here would reject that legitimate layout.
        for subnet in &self.subnets {
            if overlay.contains_cidr(subnet) {
                return Some(format!("local subnet {subnet}"));
            }
        }
        None
    }
}

/// H3 preflight: parse one `ip -4 route show` line's destination. `default`
/// and non-destination lines (`broadcast`, `blackhole` without a prefix, …)
/// return `None`: a universal default route coexists with every specific
/// Meshlet route, so treating it as an overlapping foreign route would reject
/// every plan. The caller special-cases `default` for a planned `/0` instead.
pub(crate) fn parse_route_line_destination(line: &str) -> Option<Ipv4Cidr> {
    let mut tokens = line.split_whitespace();
    let token = tokens.next()?;
    if token == "default" {
        return None;
    }
    let as_cidr = |text: &str| match text.parse::<Ipv4Addr>() {
        Ok(addr) => Ipv4Cidr::new(addr, 32).ok(),
        Err(_) => text.parse().ok(),
    };
    if let Some(cidr) = as_cidr(token) {
        return Some(cidr);
    }
    // `blackhole`/`unreachable`/`prohibit <dst>` have no `dev` field; their
    // destination is the next token. These objects do capture traffic, so
    // they must be recognized as conflicts rather than silently skipped.
    // `broadcast`/`local` kernel rows are host-address reflections, not
    // competing paths, and deliberately stay unparsed.
    if matches!(token, "blackhole" | "unreachable" | "prohibit") {
        return tokens.next().and_then(as_cidr);
    }
    None
}

/// H3 preflight: decide whether one `ip -4 route show` line conflicts with a
/// planned route by **prefix overlap**, not just exact-prefix equality. A
/// planned `192.168.1.0/24` inside a physical `192.168.0.0/16` is a conflict:
/// the longer prefix would win longest-prefix matching and hijack the host's
/// gateway traffic. Routes through the managed interface are Meshlet's own
/// objects (idempotent rewrite, not a conflict); lines without a `dev` (e.g.
/// `blackhole`) fail closed as foreign objects. Returns the raw line so the
/// rejection message can name it.
///
/// The full-tunnel exception ([ADR-015](../../../docs/decisions/adr-015-full-tunnel.md)):
/// a planned `0.0.0.0/0` **necessarily** overlaps every existing route — that
/// is the point of the default-route takeover — so a default destination never
/// conflicts with anything. The takeover itself stays deliberate: it only ever
/// enters a plan through the per-network `full_tunnel` switch, and the
/// agent-side endpoint pin keeps the underlay path authoritative for the hub
/// address.
pub(crate) fn overlapping_route_conflict(
    line: &str,
    destination: &Ipv4Cidr,
    interface: &str,
) -> Option<String> {
    let text = line.trim();
    if text.is_empty() {
        return None;
    }
    let tokens: Vec<&str> = text.split_whitespace().collect();
    // Meshlet-owned pin rows (tagged `proto <PHYSICAL_PIN_ROUTE_PROTO>`) are
    // our own objects on the physical egress — the same "not foreign" verdict
    // the managed interface's lines get below (§10.3). A planned prefix that
    // overlaps one must not reject the plan: the pin is the /0's escape hatch,
    // installed by this same agent, and rejecting over it would black-hole the
    // very handshake path the pin exists to protect (ADR-015 A3).
    if tokens
        .windows(2)
        .any(|pair| pair[0] == "proto" && pair[1].parse::<i32>() == Ok(PHYSICAL_PIN_ROUTE_PROTO))
    {
        return None;
    }
    if destination.prefix_len() == 0 {
        // Full tunnel: the planned default absorbs every foreign path on
        // purpose (see the function doc); no line is a conflict.
        return None;
    }
    if let Some(dev) = tokens
        .iter()
        .position(|token| *token == "dev")
        .and_then(|index| tokens.get(index + 1))
    {
        if *dev == interface {
            return None;
        }
    }
    let existing = parse_route_line_destination(text)?;
    existing.overlaps(destination).then(|| text.to_string())
}
