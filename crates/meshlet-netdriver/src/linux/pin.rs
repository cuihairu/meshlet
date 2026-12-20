//! Linux execution half of the full-tunnel physical pin (ADR-015 A3).
//!
//! The decision half — which /32s to pin, which rows are stale — lives in the
//! platform-neutral [`crate::physical_pin`]; this module only turns those
//! decisions into `ip` argv and parses the readings back.
//!
//! Ownership marker: every pin is installed with `proto
//! [PHYSICAL_PIN_ROUTE_PROTO]` and read back through the same filter, so the
//! enumeration can never see the managed interface's `MESHLET_ROUTE_PROTO`
//! (198) routes — the two markers are deliberately distinct namespaces, the
//! same discipline as the `meshlet alias` / `meshlet hub-egress` comment split
//! in the NAT layer.
//!
//! A pin must land on the **physical** egress, never on the tunnel: if the
//! default route's `dev` is the managed interface (the /0 takeover already
//! happened), the default-reading half alone returns no egress — the caller
//! falls back to the previous round's own pin rows, which still name the
//! physical interface and gateway (`egress_from_pin_rows`), and only when
//! those are gone too does it report "no physical default route to pin
//! onto" and retry next round. A pin routed into the very tunnel it is
//! supposed to protect would be a no-op at best and a routing loop at worst.

use std::net::Ipv4Addr;

use meshlet_domain::Ipv4Cidr;

use meshlet_domain::ProxyTunMode;

use crate::link::is_proxy_tun;
use crate::physical_pin::{
    egress_from_pin_rows, plan_is_full_tunnel, plan_physical_pins_with, stale_pins, PhysicalEgress,
    PinRow, PHYSICAL_PIN_ROUTE_METRIC, PHYSICAL_PIN_ROUTE_PROTO,
};
use crate::{DevicePlan, NetworkError};

use super::parser::{parse_default_routes, parse_dns_servers};

/// The owning-interface filter: `ip -4 route show proto <PHYSICAL_PIN_ROUTE_PROTO>`
/// (the API twin of `routes_on_interface`'s `proto 198` filter, but for the
/// physical side's own marker).
pub(crate) fn physical_pin_rows(show_output: &str) -> Vec<PinRow> {
    show_output
        .lines()
        .filter_map(|line| {
            let mut tokens = line.split_whitespace();
            // iproute2 prints `addr/prefix` only when `rtm_dst_len != host_len`
            // — an IPv4 host route (prefix 32) comes back as the **bare
            // address**, so a bare token is the same /32 pin (the same
            // fallback `parse_route_line_destination` applies to route lines).
            let destination = {
                let token = tokens.next()?;
                match token.parse::<Ipv4Cidr>() {
                    Ok(cidr) => cidr,
                    Err(_) => Ipv4Cidr::new(token.parse::<Ipv4Addr>().ok()?, 32).ok()?,
                }
            };
            let mut interface = String::new();
            let mut gateway = None;
            while let Some(token) = tokens.next() {
                match token {
                    "dev" => interface = tokens.next()?.to_string(),
                    "via" => gateway = tokens.next().and_then(|g| g.parse::<Ipv4Addr>().ok()),
                    _ => {}
                }
            }
            (!interface.is_empty()).then_some(PinRow {
                destination,
                interface,
                gateway,
            })
        })
        .collect()
}

/// `ip route replace <dst>/32 [via <gw>] dev <iface> metric <m> proto <pin>` —
/// the add/replace argv (the `replace` verb makes a re-pin after an external
/// flush idempotent, the same discipline as `apply_routes_sync`).
pub(crate) fn physical_pin_replace_cmd(
    destination: Ipv4Cidr,
    gateway: Option<Ipv4Addr>,
    interface: &str,
) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "ip".into(),
        "route".into(),
        "replace".into(),
        destination.to_string(),
    ];
    if let Some(gateway) = gateway {
        args.extend(["via".into(), gateway.to_string()]);
    }
    args.extend([
        "dev".into(),
        interface.to_string(),
        "metric".into(),
        PHYSICAL_PIN_ROUTE_METRIC.to_string(),
        "proto".into(),
        PHYSICAL_PIN_ROUTE_PROTO.to_string(),
    ]);
    args
}

/// `ip route del <dst>/32 [via <gw>] dev <iface> proto <pin>` — the stale-pin
/// delete argv. The `proto` tag is repeated so a delete can only ever match
/// an object this module installed, never a hand-added route with the same
/// prefix (the §10.3 "Meshlet-owned objects only" rule).
pub(crate) fn physical_pin_route_cmd(
    destination: Ipv4Cidr,
    gateway: Option<Ipv4Addr>,
    interface: &str,
) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "ip".into(),
        "route".into(),
        "del".into(),
        destination.to_string(),
    ];
    if let Some(gateway) = gateway {
        args.extend(["via".into(), gateway.to_string()]);
    }
    args.extend([
        "dev".into(),
        interface.to_string(),
        "proto".into(),
        PHYSICAL_PIN_ROUTE_PROTO.to_string(),
    ]);
    args
}

impl super::LinuxNetworkBackend {
    /// The reading half: the physical egress (next hop + `dev` of the default
    /// route) and the host's resolvers, plus the local subnets the pin planner
    /// uses to skip already-covered candidates.
    ///
    /// The kernel may hold **several** default rows at once — the /0 takeover
    /// adds the managed interface's default alongside the physical one rather
    /// than necessarily replacing it — so every `default` line is read and the
    /// managed interface's own row (if any) is dropped before the lowest-metric
    /// remainder is taken: a default through the managed interface is **not** a
    /// physical egress. What remains is `interface`-empty, and the caller falls
    /// back to the previous round's pins ([`egress_from_pin_rows`]) or reports
    /// the missing reading.
    pub(super) fn physical_egress_sync(&self) -> Result<PhysicalEgress, NetworkError> {
        let default = self
            .run(&["ip", "-4", "route", "show", "default"])
            .map(|out| String::from_utf8_lossy(&out.stdout).to_string())
            .unwrap_or_default();
        let mut outlets = parse_default_routes(&default);
        // Coexistence (Clash/mihomo/sing-box): a proxy TUN often installs a
        // lower-metric default of its own — pinning hub/DNS onto it would
        // loop the tunnel through the proxy. `Pin` mode instead selects only
        // the operator-pinned physical NIC.
        outlets.retain(|route| {
            let proxy = self.coexistence.proxy_tun_mode != ProxyTunMode::Off
                && (self.coexistence.is_protected(&route.interface)
                    || is_proxy_tun(&route.interface));
            route.interface != self.interface
                && !proxy
                && (self.coexistence.proxy_tun_mode != ProxyTunMode::Pin
                    || self
                        .coexistence
                        .pin_interface
                        .as_deref()
                        .is_some_and(|pin| route.interface == pin))
        });
        outlets.sort_by_key(|route| route.metric);
        let physical = outlets.first();
        let gateway = physical.and_then(|route| route.gateway);
        let interface = physical
            .map(|route| route.interface.clone())
            .unwrap_or_default();
        let dns = std::fs::read_to_string("/etc/resolv.conf")
            .map(|text| parse_dns_servers(&text))
            .unwrap_or_default();
        let subnets = self
            .run(&["ip", "-4", "-o", "addr", "show"])
            .ok()
            .map(|out| super::parse_ip_octet_subnets(&String::from_utf8_lossy(&out.stdout)))
            .unwrap_or_default()
            .into_iter()
            .filter(|(interface, _)| super::is_lan_interface(interface, &self.interface))
            .map(|(_, subnet)| subnet)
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
    /// `dev` and [`Self::physical_egress_sync`] returns an empty `interface` —
    /// but the pins installed **before** the takeover still name the physical
    /// interface and gateway, so the previous round's own pin rows become the
    /// egress reading (`egress_from_pin_rows`). Without pins either (a
    /// takeover from an external flush) the caller reports the missing
    /// reading — it never guesses an egress.
    fn pin_egress_with_fallback(&self) -> Result<PhysicalEgress, NetworkError> {
        let mut egress = self.physical_egress_sync()?;
        if !egress.interface.is_empty() {
            return Ok(egress);
        }
        let rows = self.physical_pin_rows_sync()?;
        if let Some((gateway, interface)) = egress_from_pin_rows(&rows, &self.interface) {
            egress.gateway = gateway;
            egress.interface = interface;
            return Ok(egress);
        }
        Ok(egress)
    }

    /// The owned pins currently on the kernel (`proto <pin>` rows).
    pub(super) fn physical_pin_rows_sync(&self) -> Result<Vec<PinRow>, NetworkError> {
        let out = self.run(&[
            "ip",
            "-4",
            "route",
            "show",
            "proto",
            &PHYSICAL_PIN_ROUTE_PROTO.to_string(),
        ])?;
        Ok(physical_pin_rows(&String::from_utf8_lossy(&out.stdout)))
    }

    /// The command core of [`crate::NetworkBackend::ensure_physical_pins`]:
    /// sweep the stale owned pins, then (re-)install the desired ones on the
    /// physical egress. A failure is the caller's to gate on — this method
    /// only reports it, never half-claims success.
    pub(super) fn ensure_physical_pins_sync(&self, plan: &DevicePlan) -> Result<(), NetworkError> {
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
        for row in stale_pins(&existing, &desired, &self.interface) {
            let argv = physical_pin_route_cmd(row.destination, row.gateway, &row.interface);
            let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
            self.run(&argv)?;
        }

        if !full_tunnel {
            return Ok(());
        }
        // Re-read after the sweep (a stale delete can change the table) —
        // through the same takeover fallback, never a bare reading that could
        // hand an empty interface to the install loop.
        let egress = self.pin_egress_with_fallback()?;
        if egress.interface.is_empty() {
            return Err(NetworkError::ApplyRejected(
                "full-tunnel pin: physical default route vanished before install (the managed \
                 interface is currently the egress and no pin rows survive); retrying next round"
                    .to_string(),
            ));
        }
        for destination in desired {
            let argv = physical_pin_replace_cmd(destination, egress.gateway, &egress.interface);
            let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
            self.run(&argv)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(text: &str) -> Ipv4Cidr {
        text.parse().unwrap()
    }

    #[test]
    fn pin_rows_parse_gateway_and_on_link_forms() {
        // Real newlines, not `\` continuations: a `\`-continued literal is one
        // single line (the continuation eats the newline and the next line's
        // indentation), which would collapse this three-row fixture into one
        // parsed row and read the later `dev` tokens into the first row.
        let show = "8.8.8.8/32 via 192.168.1.1 dev eth0 proto 32 metric 42\n\
                    1.1.1.1/32 dev eth0 proto 32 metric 42\n\
                    9.9.9.9/32 dev wg0 proto 198 metric 0\n";
        // The filter runs in the kernel (`show proto 32`); here we feed the
        // already-filtered text, but a stray 198 row must still parse (the
        // caller never sees one — defense in depth, not a contract).
        let rows = physical_pin_rows(show);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].destination, cidr("8.8.8.8/32"));
        assert_eq!(rows[0].interface, "eth0");
        assert_eq!(rows[0].gateway, Some("192.168.1.1".parse().unwrap()));
        assert_eq!(rows[1].destination, cidr("1.1.1.1/32"));
        assert_eq!(rows[1].gateway, None, "an on-link pin carries no via");
        assert_eq!(rows[2].interface, "wg0");
        assert!(physical_pin_rows("").is_empty());
        // A line without `dev` (blackhole etc.) is not a pin row.
        assert!(physical_pin_rows("blackhole 203.0.113.0/24 proto 32\n").is_empty());
    }

    #[test]
    fn replace_cmd_carries_the_pin_proto_and_optional_via() {
        assert_eq!(
            physical_pin_replace_cmd(
                cidr("8.8.8.8/32"),
                Some("192.168.1.1".parse().unwrap()),
                "eth0"
            ),
            vec![
                "ip",
                "route",
                "replace",
                "8.8.8.8/32",
                "via",
                "192.168.1.1",
                "dev",
                "eth0",
                "metric",
                "42",
                "proto",
                "32",
            ]
        );
        assert_eq!(
            physical_pin_replace_cmd(cidr("1.1.1.1/32"), None, "eth0"),
            vec![
                "ip",
                "route",
                "replace",
                "1.1.1.1/32",
                "dev",
                "eth0",
                "metric",
                "42",
                "proto",
                "32"
            ],
            "an on-link egress installs without a via"
        );
    }

    #[test]
    fn delete_cmd_repeats_the_proto_tag_so_only_ours_can_match() {
        assert_eq!(
            physical_pin_route_cmd(
                cidr("8.8.8.8/32"),
                Some("192.168.1.1".parse().unwrap()),
                "eth0"
            ),
            vec![
                "ip",
                "route",
                "del",
                "8.8.8.8/32",
                "via",
                "192.168.1.1",
                "dev",
                "eth0",
                "proto",
                "32",
            ]
        );
    }
}
