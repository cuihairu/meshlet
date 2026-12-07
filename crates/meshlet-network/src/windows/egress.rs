//! NET-STAB-09 egress active-backup primitives for Windows — the platform
//! counterpart of meshlet-netdriver's Linux module
//! ([`meshlet_netdriver::linux::egress`]).
//!
//! The kernel lever differs by platform, and that difference is the point:
//!
//! - **Linux** re-weights the *default routes themselves* (`ip route del/add`
//!   by full identity) because route metrics are per-route there.
//! - **Windows** composes the effective metric as `RouteMetric +
//!   InterfaceMetric`, and the route-level metric can never dominate an
//!   interface whose own metric is 9999+ (e.g. a virtual adapter). The only
//!   lever that always wins is the **interface metric**, so this module
//!   re-weights `Get-NetIPInterface` metrics through
//!   `netsh interface ipv4 set interface ... metric=N store=active`.
//!
//! `store=active` keeps the semantics of ADR-009: nothing survives a reboot,
//! and the agent replay re-arms the configured order.
//!
//! Same discipline as the Linux executor primitive: the plan is a pure
//! function ([plan_interface_metrics]), the apply is a delta-only, idempotent
//! `netsh` invocation set, and success is claimed only after a **read-back
//! gate** — the kernel's default-route ordering must agree with the plan or
//! the error is named, never a silent win.
//!
//! Probes are interface-pinned: `ping -S <interface-ipv4> <gateway>` (the
//! Windows spelling of Linux's `ping -I <iface>`), so an outlet is judged on
//! its own path, not on whatever the kernel currently prefers.

use std::net::Ipv4Addr;
use std::process::Command;

use meshlet_netdriver::{DefaultRoute, MediaType};

use crate::windows_console::NoWindowCommand;
use crate::NetworkError;

/// Ordered outlets get interface metrics `100, 200, 300, …` (same ladder as
/// the Linux planner, so the numbers read the same in evidence on both
/// platforms).
const EGRESS_METRIC_STEP: u32 = 100;
/// Outlets the order does not name are parked at `1000 + 10·k` — below the
/// classic virtual-adapter 9999 but never competing with an ordered uplink.
const EGRESS_UNORDERED_METRIC_BASE: u32 = 1000;
const EGRESS_UNORDERED_METRIC_STEP: u32 = 10;

/// One Windows egress outlet: a kernel IPv4 default route plus the effective
/// metric the kernel currently orders it by, and the interface's physical
/// medium. The gateway is `None` for an on-link default (no nexthop to
/// probe — a `probeless` outlet).
///
/// The medium matters: a virtual overlay (ZeroTier, Tailscale, Hyper-V,
/// WireGuard …) rides on a physical uplink, so it is **not** an independent
/// failover path — when the uplink dies, the overlay dies with it. The
/// planner rejects any order that names a virtual outlet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsEgressOutlet {
    pub interface: String,
    pub gateway: Option<Ipv4Addr>,
    /// Effective metric (RouteMetric + InterfaceMetric); `0` = unknown.
    pub metric: u32,
    /// Physical medium of the interface (from `Get-NetAdapter
    /// PhysicalMediaType`, name-based classification as the fallback).
    pub media: MediaType,
}

/// Read every kernel IPv4 default route as outlets, lowest effective metric
/// first (the kernel's own pick order). No default route is a valid reading —
/// a host without one simply yields an empty list. Multiple rows on one
/// interface are legal here (the diagnostics layer flags the drift).
pub fn read_default_routes_sync() -> Vec<DefaultRoute> {
    super::diagnostics::powershell_json(
        "Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { [PSCustomObject]@{ via=$_.NextHop; interface=$_.InterfaceAlias; metric=([int]$_.RouteMetric + [int]$_.InterfaceMetric) } } | ConvertTo-Json -Compress",
    )
    .map(parse_default_routes_json)
    .unwrap_or_default()
}

/// Parse the `Get-NetRoute` JSON (single object when one route exists,
/// array otherwise). `via` values that name no IPv4 gateway (`0.0.0.0`,
/// empty, localized "on-link" text) become `None` in
/// [`WindowsEgressOutlet::gateway`]; the raw text stays available to the
/// diagnostics layer through [`DefaultRoute`].
pub fn parse_default_routes_json(value: serde_json::Value) -> Vec<DefaultRoute> {
    let rows: Vec<serde_json::Value> = match value {
        serde_json::Value::Array(arr) => arr,
        obj @ serde_json::Value::Object(_) => vec![obj],
        _ => Vec::new(),
    };
    rows.into_iter()
        .map(|item| {
            let obj = match item.as_object() {
                Some(o) => o,
                None => {
                    return DefaultRoute {
                        via: String::new(),
                        interface: String::new(),
                        metric: 0,
                    }
                }
            };
            let str_field = |key: &str| {
                obj.get(key)
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string()
            };
            let metric = obj
                .get("metric")
                .and_then(|v| v.as_u64())
                .unwrap_or_default() as u32;
            DefaultRoute {
                via: str_field("via"),
                interface: str_field("interface"),
                metric,
            }
        })
        .collect()
}

/// Parse the `Get-NetIPInterface` JSON into `(interface, metric)` rows.
pub fn parse_interface_metrics_json(value: serde_json::Value) -> Vec<(String, u32)> {
    let rows: Vec<serde_json::Value> = match value {
        serde_json::Value::Array(arr) => arr,
        obj @ serde_json::Value::Object(_) => vec![obj],
        _ => Vec::new(),
    };
    rows.into_iter()
        .filter_map(|item| {
            let obj = item.as_object()?;
            let interface = obj.get("interface")?.as_str()?.to_string();
            let metric = obj.get("metric")?.as_u64()? as u32;
            Some((interface, metric))
        })
        .collect()
}

/// Parse the `Get-NetIPAddress` JSON into the interface's first IPv4 address
/// (the `-S` source for the pinned probe). Empty/absent yields `None`.
pub fn parse_interface_ipv4_json(value: serde_json::Value) -> Option<String> {
    let rows: Vec<serde_json::Value> = match value {
        serde_json::Value::Array(arr) => arr,
        obj @ serde_json::Value::Object(_) => vec![obj],
        _ => Vec::new(),
    };
    rows.into_iter().find_map(|item| {
        let obj = item.as_object()?;
        let ip = obj.get("ip_address")?.as_str()?;
        ip.parse::<Ipv4Addr>().ok().map(|_| ip.to_string())
    })
}

/// The pinned-probe source lookup script: enumerate every IPv4 address and
/// pick the first row whose `InterfaceAlias` **equals** the interface name.
/// `-eq` is plain string equality, so bracketed aliases (`ZeroTier One
/// [db64858f…]`) match literally — `Get-NetIPAddress -InterfaceAlias
/// '<alias>'` would instead read the alias as a wildcard pattern and match
/// nothing, silently degrading the probe to probeless (the same trap that
/// moved the diagnostics collector onto `InterfaceIndex`). Matching by
/// equality keeps this read free of any outlet-structure change (no
/// interface index threaded through [`WindowsEgressOutlet`]). Single-quote
/// escaping keeps an alias containing a quote from breaking out of the
/// PowerShell string literal.
fn interface_ipv4_script(interface: &str) -> String {
    let alias = interface.replace('\'', "''");
    format!(
        "Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | \
         Where-Object {{ $_.InterfaceAlias -eq '{alias}' }} | \
         Select-Object -First 1 | \
         ForEach-Object {{ [PSCustomObject]@{{ ip_address=$_.IPAddress }} }} | \
         ConvertTo-Json -Compress"
    )
}

/// Parse the `Get-NetAdapter` JSON into `(interface, physical media)` rows.
pub fn parse_adapter_media_json(value: serde_json::Value) -> Vec<(String, String)> {
    let rows: Vec<serde_json::Value> = match value {
        serde_json::Value::Array(arr) => arr,
        obj @ serde_json::Value::Object(_) => vec![obj],
        _ => Vec::new(),
    };
    rows.into_iter()
        .filter_map(|item| {
            let obj = item.as_object()?;
            let interface = obj.get("interface")?.as_str()?.to_string();
            let media = obj
                .get("media")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            Some((interface, media))
        })
        .collect()
}

/// Map a `PhysicalMediaType` reading (with the interface alias for the
/// name-based fallback) onto the shared [`MediaType`] classification:
///
/// - `Native802.11` / `802.11` → Wi-Fi (a physical radio)
/// - `802.3` → Ethernet (a physical NIC)
/// - empty / `Unspecified` → fall back to the interface-name classifier
///   (`classify_media`), which catches the well-known virtual overlays
///   (ZeroTier, Tailscale, vEthernet, WireGuard, TAP …) by name;
/// - anything else → `Virtual` (a software adapter reporting an exotic
///   medium is never treated as an independent uplink).
pub fn media_from_physical(physical: &str, interface: &str) -> MediaType {
    let lowered = physical.trim().to_lowercase();
    if lowered.contains("802.11") {
        MediaType::Wifi
    } else if lowered == "802.3" {
        MediaType::Ethernet
    } else if lowered.is_empty() || lowered == "unspecified" {
        meshlet_netdriver::classify_media(interface)
    } else {
        MediaType::Virtual
    }
}

/// Read every adapter's physical medium (`Get-NetAdapter PhysicalMediaType`).
/// A failed query yields an empty map — the name-based fallback then drives
/// the classification (never a fabricated "physical" verdict).
pub fn read_adapter_media_sync() -> Vec<(String, MediaType)> {
    super::diagnostics::powershell_json(
        "Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object { [PSCustomObject]@{ interface=$_.InterfaceAlias; media=[string]$_.PhysicalMediaType } } | ConvertTo-Json -Compress",
    )
    .map(|v| {
        parse_adapter_media_json(v)
            .into_iter()
            .map(|(interface, media)| {
                let kind = media_from_physical(&media, &interface);
                (interface, kind)
            })
            .collect()
    })
    .unwrap_or_default()
}

/// Turn a diagnostics-layer default-route reading into outlets (the kernel
/// face the planner works on), joined with the adapters' physical media.
/// Localized on-link gateways (`0.0.0.0`, empty, non-IPv4 text) become
/// `None` — a probeless outlet by design.
pub fn outlets_from_default_routes(
    routes: &[DefaultRoute],
    media: &[(String, MediaType)],
) -> Vec<WindowsEgressOutlet> {
    let mut outlets: Vec<WindowsEgressOutlet> = routes
        .iter()
        .map(|r| {
            let interface_media = media
                .iter()
                .find(|(name, _)| name == &r.interface)
                .map(|(_, m)| *m)
                // No adapter reading: fall back to the name classifier so a
                // missing Get-NetAdapter row never upgrades an overlay to
                // "physical".
                .unwrap_or_else(|| meshlet_netdriver::classify_media(&r.interface));
            WindowsEgressOutlet {
                interface: r.interface.clone(),
                gateway: parse_gateway(&r.via),
                metric: r.metric,
                media: interface_media,
            }
        })
        .collect();
    outlets.sort_by_key(|o| o.metric);
    outlets
}

fn parse_gateway(via: &str) -> Option<Ipv4Addr> {
    match via.trim() {
        "" | "0.0.0.0" => None,
        text => text.parse::<Ipv4Addr>().ok(),
    }
}

/// Plan the interface-metric deltas that turn the current outlets into the
/// wanted order. Pure function (unit-tested directly);
/// [`WindowsNetworkBackend::apply_active_backup_sync`] executes it.
///
/// `order` is priority order: entry 0 gets interface metric 100, entry 1 gets
/// 200, …. Outlets the order does not name are parked at 1000+ (original
/// relative order preserved). Only *deltas* are returned — an interface
/// already at its target metric is skipped (idempotent re-apply issues no
/// commands).
///
/// Rejections (all [`NetworkError::Io`] with a named cause, kernel untouched):
/// an empty order, duplicate entries, an order naming an uplink that has no
/// kernel default route (we never invent one), an order naming an uplink that
/// is not positively physical — a virtual overlay or an `Unknown` medium
/// (`plan_interface_metrics` refuses to arm a failover path it cannot
/// identify, and re-weights nothing that is not a real NIC), an ordered
/// interface whose metrics cannot be read, and planned metrics colliding.
pub fn plan_interface_metrics(
    outlets: &[WindowsEgressOutlet],
    if_metrics: &[(String, u32)],
    order: &[String],
) -> Result<Vec<(String, u32)>, NetworkError> {
    if order.is_empty() {
        return Err(NetworkError::Io(
            "active-backup order is empty: name at least one uplink".to_string(),
        ));
    }
    for (i, name) in order.iter().enumerate() {
        if order[..i].iter().any(|n| n == name) {
            return Err(NetworkError::Io(format!(
                "active-backup order names {name} twice"
            )));
        }
        let outlet = match outlets.iter().find(|r| r.interface == *name) {
            Some(o) => o,
            None => {
                let observed = outlets
                    .iter()
                    .map(|r| r.interface.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(NetworkError::Io(format!(
                    "active-backup order names uplink {name} which has no kernel default route (observed: {observed})"
                )));
            }
        };
        // Only a positively-identified physical NIC may be armed: a virtual
        // overlay rides on a physical uplink (when the uplink dies the overlay
        // dies with it, so it is never an independent failover path), and an
        // `Unknown` medium means `Get-NetAdapter` reported neither 802.11 nor
        // 802.3 and the name classifier matched nothing — no evidence this is
        // a real uplink, so fail closed. Reject before any kernel change
        // (named cause, never a silent skip).
        let non_physical = match outlet.media {
            MediaType::Virtual => {
                Some("is a virtual overlay (rides on a physical uplink)")
            }
            MediaType::Unknown => Some(
                "has no positive physical-medium evidence (Get-NetAdapter reported neither Wi-Fi nor Ethernet)",
            ),
            MediaType::Wifi | MediaType::Ethernet => None,
        };
        if let Some(reason) = non_physical {
            return Err(NetworkError::Io(format!(
                "active-backup order names uplink {name} which {reason}; only physical NICs (Wi-Fi / Ethernet) are failover outlets"
            )));
        }
    }

    let mut target: std::collections::BTreeMap<String, u32> = std::collections::BTreeMap::new();
    for (pos, name) in order.iter().enumerate() {
        target.insert(name.clone(), EGRESS_METRIC_STEP * (pos as u32 + 1));
    }
    let mut unordered = EGRESS_UNORDERED_METRIC_BASE;
    for outlet in outlets {
        if target.contains_key(&outlet.interface) {
            continue;
        }
        // Virtual overlays manage their own metrics (ZeroTier pins 9999 to
        // stay below physical paths), and an `Unknown` medium has no evidence
        // it is a real uplink: neither is something we may re-weight. Leave
        // the interface metric untouched.
        if !matches!(outlet.media, MediaType::Wifi | MediaType::Ethernet) {
            continue;
        }
        target.insert(outlet.interface.clone(), unordered);
        unordered += EGRESS_UNORDERED_METRIC_STEP;
    }

    let mut seen = std::collections::BTreeSet::new();
    for metric in target.values() {
        if !seen.insert(*metric) {
            return Err(NetworkError::Io(format!(
                "planned egress metrics collide at {metric} (too many ordered uplinks)"
            )));
        }
    }

    // Only deltas are executed. An ordered uplink whose interface metrics
    // cannot be read cannot be re-weighted — a named failure, never a silent
    // skip (the kernel stays untouched); unordered outlets without readings
    // are best-effort and simply stay where they are.
    let mut deltas: Vec<(String, u32)> = Vec::new();
    for (name, want) in &target {
        match if_metrics.iter().find(|(n, _)| n == name) {
            Some((_, current)) if current != want => deltas.push((name.clone(), *want)),
            Some(_) => {}
            None => {
                if order.contains(name) {
                    return Err(NetworkError::Io(format!(
                        "active-backup order names uplink {name} whose interface metrics cannot be read (Get-NetIPInterface)"
                    )));
                }
            }
        }
    }
    deltas.sort_by_key(|(_, metric)| *metric);
    Ok(deltas)
}

/// Verify the post-apply default-route ordering agrees with `order`: every
/// ordered outlet must be present with a readable effective metric, must sit
/// strictly below the next one, and must beat every other physical outlet we
/// re-weighted. Any of those failing is a named error — the read-back gate
/// that lets the caller claim success.
///
/// The metric compared here is the kernel's **effective** metric
/// (`RouteMetric + InterfaceMetric`), read straight off the routes. That is
/// what the ladder is worth nothing without: an interface metric of 100 is
/// only a preference when the route's own metric does not add enough to put
/// it below a neighbour parked at 1000 — so the gate checks the composed
/// value, never the interface metric alone.
///
/// Outlets we never manage are not gated: a virtual overlay keeps its own
/// metric by design (`plan_interface_metrics` leaves it untouched), and an
/// outlet with an unreadable metric is simply unverifiable — we cannot claim
/// the ladder did not put it first, but failing the whole apply over a bad
/// reading is worse than letting a verified ordered ladder stand.
pub fn verify_ordering(
    after: &[WindowsEgressOutlet],
    order: &[String],
) -> Result<(), NetworkError> {
    let mut present: Vec<(&String, u32)> = Vec::new();
    for name in order {
        let outlet = after
            .iter()
            .find(|o| &o.interface == name)
            .ok_or_else(|| {
                NetworkError::Io(format!(
                    "active-backup read-back mismatch: ordered uplink {name} has no default route after the re-weight (the kernel revoked it; the plan layer refuses to re-arm an absent uplink)"
                ))
            })?;
        // `0` is the "metric not obtained" reading; a route whose effective
        // metric we cannot read cannot be verified to sit where we put it.
        if outlet.metric == 0 {
            return Err(NetworkError::Io(format!(
                "active-backup read-back mismatch: ordered uplink {name} has an unreadable effective metric (the gate cannot verify where the kernel put it)"
            )));
        }
        present.push((name, outlet.metric));
    }
    for pair in present.windows(2) {
        if pair[0].1 >= pair[1].1 {
            return Err(NetworkError::Io(format!(
                "active-backup read-back mismatch: {} sits at metric {} (>= {} of {})",
                pair[0].0, pair[0].1, pair[1].1, pair[1].0
            )));
        }
    }
    // The ordered ladder must also beat every physical outlet the planner
    // parked below it. A neighbour whose route metric is large enough to put
    // it above an ordered uplink would silently win the kernel's path choice
    // — exactly the defect this read-back exists to catch.
    if let Some(top) = present.last().map(|(_, metric)| *metric) {
        for outlet in after {
            if order.iter().any(|n| n == &outlet.interface) {
                continue;
            }
            if outlet.media != MediaType::Wifi && outlet.media != MediaType::Ethernet {
                continue;
            }
            if outlet.metric == 0 {
                continue;
            }
            if outlet.metric <= top {
                return Err(NetworkError::Io(format!(
                    "active-backup read-back mismatch: unordered uplink {} sits at metric {} (<= {} of {}), so the re-weight did not put the configured order first",
                    outlet.interface, outlet.metric, top, order.iter().last().map(String::as_str).unwrap_or_default()
                )));
            }
        }
    }
    Ok(())
}

/// The named-argument form of netsh (`interface=WLAN 7` stays one argv
/// token; command-line quoting belongs to the process builder — the same
/// field-tested discipline as [crate::windows_routes]).
fn named_value(key: &str, value: &str) -> String {
    format!("{key}={value}")
}

fn set_interface_metric(interface: &str, metric: u32) -> Result<(), NetworkError> {
    let out = Command::new("netsh")
        .args([
            "interface",
            "ipv4",
            "set",
            "interface",
            &named_value("interface", interface),
            &format!("metric={metric}"),
            "store=active",
        ])
        .no_window()
        .output()
        .map_err(|error| NetworkError::Io(format!("spawn netsh: {error}")))?;
    if !out.status.success() {
        return Err(crate::windows_routes::classify_netsh_route_failure(
            out.status.code().unwrap_or(1),
            &crate::windows_console::decode_output(&out.stderr),
            "set interface metric",
            interface,
        ));
    }
    Ok(())
}

impl super::backend::WindowsNetworkBackend {
    /// Read every kernel IPv4 default route as outlets, lowest effective
    /// metric first — the readings the manager bootstrap-verifies and probes.
    /// Each outlet carries its physical medium (the planner uses it to keep
    /// virtual overlays out of the failover set).
    pub fn egress_outlets_sync(&self) -> Result<Vec<WindowsEgressOutlet>, NetworkError> {
        Ok(outlets_from_default_routes(
            &read_default_routes_sync(),
            &read_adapter_media_sync(),
        ))
    }

    /// NET-STAB-09 executor primitive (Windows): re-weight the outlets'
    /// **interface metrics** so `order` becomes the active path
    /// (active-backup). Delta-only and idempotent — interfaces already at
    /// their target metric issue no netsh command, and virtual overlays are
    /// never re-weighted (only physical NICs are eligible).
    ///
    /// Returns the post-apply outlets **after a read-back gate**: success is
    /// claimed only when the kernel's default-route ordering agrees with the
    /// plan — a mismatch is a named error, never a silent win.
    pub fn apply_active_backup_sync(
        &self,
        order: &[String],
    ) -> Result<Vec<WindowsEgressOutlet>, NetworkError> {
        let media = read_adapter_media_sync();
        let before = read_default_routes_sync();
        let outlets = outlets_from_default_routes(&before, &media);

        let metrics_value = super::diagnostics::powershell_json(
            "Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { [PSCustomObject]@{ interface=$_.InterfaceAlias; metric=[int]$_.InterfaceMetric } } | ConvertTo-Json -Compress",
        )
        .ok_or_else(|| {
            NetworkError::Io("cannot read interface metrics (Get-NetIPInterface)".to_string())
        })?;
        let if_metrics = parse_interface_metrics_json(metrics_value);

        let deltas = plan_interface_metrics(&outlets, &if_metrics, order)?;

        for (interface, metric) in &deltas {
            set_interface_metric(interface, *metric)?;
        }

        let after = outlets_from_default_routes(&read_default_routes_sync(), &media);
        verify_ordering(&after, order)?;
        Ok(after)
    }

    /// The pinned-probe source: the interface's first IPv4 address. `None`
    /// when the interface has none (no pinned probe is possible — the manager
    /// treats the outlet as probeless evidence, never as healthy).
    pub fn interface_ipv4_sync(&self, interface: &str) -> Option<String> {
        let value = super::diagnostics::powershell_json(&interface_ipv4_script(interface))?;
        parse_interface_ipv4_json(value)
    }

    /// One interface-pinned probe (`ping -S <interface-ip> <gateway>`);
    /// `None` = no reply (or no source address to pin).
    pub fn probe_outlet_sync(&self, gateway: Ipv4Addr, interface: &str) -> Option<u128> {
        let source = self.interface_ipv4_sync(interface)?;
        let out = Command::new("ping")
            .args(["-S", &source, "-n", "1", "-w", "1000", &gateway.to_string()])
            .no_window()
            .output()
            .ok()?;
        crate::windows_probe::parse_ping_rtt_ms(&crate::windows_console::decode_output(&out.stdout))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outlet(interface: &str, gateway: Option<&str>, metric: u32) -> WindowsEgressOutlet {
        WindowsEgressOutlet {
            interface: interface.to_string(),
            gateway: gateway.map(|g| g.parse().unwrap()),
            metric,
            media: MediaType::Ethernet,
        }
    }

    fn wifi_outlet(interface: &str, gateway: Option<&str>, metric: u32) -> WindowsEgressOutlet {
        WindowsEgressOutlet {
            media: MediaType::Wifi,
            ..outlet(interface, gateway, metric)
        }
    }

    fn virtual_outlet(interface: &str, gateway: Option<&str>, metric: u32) -> WindowsEgressOutlet {
        WindowsEgressOutlet {
            media: MediaType::Virtual,
            ..outlet(interface, gateway, metric)
        }
    }

    #[test]
    fn plan_orders_outlets_by_ladder() {
        let outlets = vec![
            wifi_outlet("WLAN 7", Some("192.168.88.1"), 35),
            wifi_outlet("WLAN 9", Some("192.168.89.1"), 4000),
        ];
        let if_metrics = vec![("WLAN 7".to_string(), 25), ("WLAN 9".to_string(), 25)];
        let deltas = plan_interface_metrics(
            &outlets,
            &if_metrics,
            &["WLAN 7".to_string(), "WLAN 9".to_string()],
        )
        .unwrap();
        // WLAN 7 -> 100, WLAN 9 -> 200 (both physical radios; both move).
        assert_eq!(
            deltas,
            vec![("WLAN 7".to_string(), 100), ("WLAN 9".to_string(), 200)]
        );
    }

    #[test]
    fn plan_is_idempotent_when_already_ordered() {
        let outlets = vec![
            outlet("wan", Some("192.168.1.1"), 110),
            outlet("lte", Some("10.0.0.1"), 210),
        ];
        let if_metrics = vec![("wan".to_string(), 100), ("lte".to_string(), 200)];
        let deltas = plan_interface_metrics(
            &outlets,
            &if_metrics,
            &["wan".to_string(), "lte".to_string()],
        )
        .unwrap();
        assert!(deltas.is_empty(), "already-ordered plan must issue nothing");
    }

    #[test]
    fn plan_rejects_virtual_overlay_in_order() {
        let outlets = vec![
            wifi_outlet("WLAN 7", Some("192.168.88.1"), 35),
            virtual_outlet(
                "ZeroTier One [db64858fedb29f06]",
                Some("25.255.255.254"),
                10034,
            ),
        ];
        let metrics = vec![
            ("WLAN 7".to_string(), 25),
            ("ZeroTier One [db64858fedb29f06]".to_string(), 9999),
        ];
        let err = plan_interface_metrics(
            &outlets,
            &metrics,
            &[
                "WLAN 7".to_string(),
                "ZeroTier One [db64858fedb29f06]".to_string(),
            ],
        )
        .unwrap_err();
        // The overlay rides on the Wi-Fi uplink: failing the Wi-Fi fails the
        // overlay too, so it must never be armed as a failover path.
        let text = format!("{err}");
        assert!(text.contains("virtual overlay"), "{text}");
        assert!(text.contains("physical"), "{text}");
    }

    #[test]
    fn plan_leaves_unnamed_virtual_metrics_untouched() {
        let outlets = vec![
            wifi_outlet("WLAN 7", Some("192.168.88.1"), 35),
            virtual_outlet(
                "ZeroTier One [db64858fedb29f06]",
                Some("25.255.255.254"),
                10034,
            ),
        ];
        let metrics = vec![
            ("WLAN 7".to_string(), 25),
            ("ZeroTier One [db64858fedb29f06]".to_string(), 9999),
        ];
        let deltas = plan_interface_metrics(&outlets, &metrics, &["WLAN 7".to_string()]).unwrap();
        // WLAN 7 moves to 100; the overlay's own metric is never touched.
        assert_eq!(deltas, vec![("WLAN 7".to_string(), 100)]);
    }

    #[test]
    fn plan_parks_unordered_outlets_below_ordered() {
        let outlets = vec![
            outlet("wan", Some("192.168.1.1"), 35),
            outlet("stray", Some("172.16.0.1"), 4000),
        ];
        let if_metrics = vec![("wan".to_string(), 25), ("stray".to_string(), 9999)];
        let deltas = plan_interface_metrics(&outlets, &if_metrics, &["wan".to_string()]).unwrap();
        assert_eq!(
            deltas,
            vec![("wan".to_string(), 100), ("stray".to_string(), 1000)]
        );
    }

    #[test]
    fn plan_rejects_empty_dup_and_absent() {
        let outlets = vec![outlet("wan", Some("192.168.1.1"), 35)];
        let metrics = vec![("wan".to_string(), 25)];
        assert!(plan_interface_metrics(&outlets, &metrics, &[]).is_err());
        assert!(plan_interface_metrics(
            &outlets,
            &metrics,
            &["wan".to_string(), "wan".to_string()]
        )
        .is_err());
        let err = plan_interface_metrics(&outlets, &metrics, &["lte".to_string()]).unwrap_err();
        assert!(
            format!("{err}").contains("no kernel default route"),
            "{err}"
        );
    }

    #[test]
    fn plan_rejects_unknown_interface_metrics() {
        let outlets = vec![outlet("wan", Some("192.168.1.1"), 35)];
        let err = plan_interface_metrics(&outlets, &[], &["wan".to_string()]).unwrap_err();
        // An ordered uplink whose interface metrics cannot be read cannot be
        // re-weighted: named failure, kernel untouched.
        assert!(format!("{err}").contains("cannot be read"), "{err}");
    }

    #[test]
    fn verify_ordering_gate() {
        let after = vec![
            outlet("wan", Some("192.168.1.1"), 110),
            outlet("lte", Some("10.0.0.1"), 210),
        ];
        verify_ordering(&after, &["wan".to_string(), "lte".to_string()]).unwrap();

        // Equal metrics: the kernel's pick order is undefined — gate fails.
        let tie = vec![
            outlet("wan", Some("192.168.1.1"), 200),
            outlet("lte", Some("10.0.0.1"), 200),
        ];
        assert!(verify_ordering(&tie, &["wan".to_string(), "lte".to_string()]).is_err());

        // An ordered outlet vanishing IS a gate failure: the caller must not
        // claim a switch to an uplink the kernel no longer routes through
        // (the plan layer already refuses to re-arm an absent one).
        let vanished = vec![outlet("lte", Some("10.0.0.1"), 210)];
        let err = verify_ordering(&vanished, &["wan".to_string(), "lte".to_string()]).unwrap_err();
        assert!(format!("{err}").contains("has no default route"), "{err}");
    }

    #[test]
    fn verify_ordering_beats_unordered_effective_metrics() {
        // An interface metric is a preference, not a guarantee: the ladder put
        // `wan` at interface metric 100, but its route metric composes to an
        // effective 1600 — below the neighbour parked at 1000. The kernel
        // would pick the neighbour, so the gate must say the re-weight failed.
        let offset = vec![
            outlet("wan", Some("192.168.1.1"), 1600),
            outlet("stray", Some("172.16.0.1"), 1000),
        ];
        let err = verify_ordering(&offset, &["wan".to_string()]).unwrap_err();
        assert!(
            format!("{err}").contains("did not put the configured order first"),
            "{err}"
        );

        // The same reading with a good ladder passes.
        let good = vec![
            outlet("wan", Some("192.168.1.1"), 100),
            outlet("stray", Some("172.16.0.1"), 1000),
        ];
        verify_ordering(&good, &["wan".to_string()]).unwrap();

        // A virtual overlay keeps its own metric by design (the planner never
        // re-weights it), so it is not gated — no false failure.
        let overlay = vec![
            outlet("wan", Some("192.168.1.1"), 100),
            virtual_outlet(
                "ZeroTier One [db64858fedb29f06]",
                Some("25.255.255.254"),
                34,
            ),
        ];
        verify_ordering(&overlay, &["wan".to_string()]).unwrap();

        // An unreadable ordered metric cannot be verified — never a silent win.
        let unreadable = vec![outlet("wan", Some("192.168.1.1"), 0)];
        let err = verify_ordering(&unreadable, &["wan".to_string()]).unwrap_err();
        assert!(format!("{err}").contains("unreadable"), "{err}");
    }

    #[test]
    fn plan_rejects_unknown_media_in_order() {
        let outlets = vec![WindowsEgressOutlet {
            media: MediaType::Unknown,
            ..outlet("以太网", Some("192.168.1.1"), 35)
        }];
        let metrics = vec![("以太网".to_string(), 25)];
        let err = plan_interface_metrics(&outlets, &metrics, &["以太网".to_string()]).unwrap_err();
        // No positive physical-medium evidence is no evidence at all: an
        // adapter whose medium we cannot identify is not armed as a failover
        // path (the name classifier misses localized NIC names).
        let text = format!("{err}");
        assert!(text.contains("physical-medium evidence"), "{text}");
    }

    #[test]
    fn plan_leaves_unknown_media_metrics_untouched() {
        let outlets = vec![
            wifi_outlet("WLAN 7", Some("192.168.88.1"), 35),
            WindowsEgressOutlet {
                media: MediaType::Unknown,
                ..outlet("以太网", Some("192.168.1.1"), 4000)
            },
        ];
        let metrics = vec![("WLAN 7".to_string(), 25), ("以太网".to_string(), 9999)];
        let deltas = plan_interface_metrics(&outlets, &metrics, &["WLAN 7".to_string()]).unwrap();
        // Only the positively-physical uplink is re-weighted.
        assert_eq!(deltas, vec![("WLAN 7".to_string(), 100)]);
    }

    #[test]
    fn parse_default_routes_single_object_and_array() {
        let single = serde_json::json!({
            "via": "192.168.88.1", "interface": "WLAN 7", "metric": 35
        });
        let routes = parse_default_routes_json(single);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].via, "192.168.88.1");
        assert_eq!(routes[0].interface, "WLAN 7");
        assert_eq!(routes[0].metric, 35);

        let arr = serde_json::json!([
            {"via": "25.255.255.254", "interface": "ZeroTier One [db64858fedb29f06]", "metric": 10034},
            {"via": "", "interface": "Ethernet", "metric": 0}
        ]);
        let routes = parse_default_routes_json(arr);
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].interface, "ZeroTier One [db64858fedb29f06]");
    }

    #[test]
    fn outlets_sort_by_metric_and_classify_gateways() {
        let routes = vec![
            DefaultRoute {
                via: "0.0.0.0".into(),
                interface: "onlink".into(),
                metric: 10,
            },
            DefaultRoute {
                via: "25.255.255.254".into(),
                interface: "ZeroTier".into(),
                metric: 10034,
            },
            DefaultRoute {
                via: "192.168.88.1".into(),
                interface: "WLAN 7".into(),
                metric: 35,
            },
        ];
        let outlets = outlets_from_default_routes(&routes, &[]);
        assert_eq!(outlets.len(), 3);
        // Lowest effective metric first (kernel pick order).
        assert_eq!(outlets[0].interface, "onlink");
        assert_eq!(outlets[0].gateway, None, "0.0.0.0 is an on-link default");
        assert_eq!(outlets[1].interface, "WLAN 7");
        assert_eq!(outlets[1].gateway, Some("192.168.88.1".parse().unwrap()));
        assert_eq!(outlets[2].interface, "ZeroTier");
        assert_eq!(outlets[2].gateway, Some("25.255.255.254".parse().unwrap()));
    }

    #[test]
    fn outlets_join_physical_media_with_name_fallback() {
        let routes = vec![
            DefaultRoute {
                via: "192.168.88.1".into(),
                interface: "WLAN 7".into(),
                metric: 100,
            },
            DefaultRoute {
                via: "192.168.1.1".into(),
                interface: "以太网".into(),
                metric: 200,
            },
            DefaultRoute {
                via: "25.255.255.254".into(),
                interface: "ZeroTier One [x]".into(),
                metric: 300,
            },
        ];
        // Adapter readings for Wi-Fi and Ethernet; ZeroTier has no row, so
        // the name classifier must catch it (never upgraded to physical).
        let media = vec![
            ("WLAN 7".to_string(), MediaType::Wifi),
            ("以太网".to_string(), MediaType::Ethernet),
        ];
        let outlets = outlets_from_default_routes(&routes, &media);
        assert_eq!(outlets[0].media, MediaType::Wifi);
        assert_eq!(outlets[1].media, MediaType::Ethernet);
        assert_eq!(outlets[2].media, MediaType::Virtual);
    }

    #[test]
    fn media_from_physical_maps_ndis_kinds() {
        assert_eq!(media_from_physical("Native802.11", "any"), MediaType::Wifi);
        assert_eq!(media_from_physical("802.3", "any"), MediaType::Ethernet);
        // Unspecified/empty: the name classifier decides.
        assert_eq!(
            media_from_physical("Unspecified", "ZeroTier One [x]"),
            MediaType::Virtual
        );
        assert_eq!(
            media_from_physical("", "vEthernet (WSL)"),
            MediaType::Virtual
        );
        assert_eq!(
            media_from_physical("Unspecified", "WLAN 7"),
            MediaType::Wifi
        );
        // An exotic medium is never treated as an independent uplink.
        assert_eq!(media_from_physical("Tunnel", "any"), MediaType::Virtual);
    }

    #[test]
    fn parse_adapter_media_single_and_array() {
        let single = serde_json::json!({"interface": "WLAN 7", "media": "Native802.11"});
        assert_eq!(
            parse_adapter_media_json(single),
            vec![("WLAN 7".to_string(), "Native802.11".to_string())]
        );
        let arr = serde_json::json!([
            {"interface": "以太网", "media": "802.3"},
            {"interface": "vEthernet (WSL)", "media": ""}
        ]);
        assert_eq!(parse_adapter_media_json(arr).len(), 2);
    }

    #[test]
    fn parse_interface_metrics_single_and_array() {
        let single = serde_json::json!({"interface": "WLAN 7", "metric": 25});
        assert_eq!(
            parse_interface_metrics_json(single),
            vec![("WLAN 7".to_string(), 25)]
        );
        let arr = serde_json::json!([
            {"interface": "wan", "metric": 100},
            {"interface": "broken", "metric": "n/a"}
        ]);
        assert_eq!(
            parse_interface_metrics_json(arr),
            vec![("wan".to_string(), 100)]
        );
    }

    #[test]
    fn parse_interface_ipv4_first_address() {
        let single = serde_json::json!({"ip_address": "192.168.88.20"});
        assert_eq!(
            parse_interface_ipv4_json(single),
            Some("192.168.88.20".to_string())
        );
        let arr = serde_json::json!([
            {"ip_address": "fe80::1"},
            {"ip_address": "192.168.88.20"}
        ]);
        assert_eq!(
            parse_interface_ipv4_json(arr),
            Some("192.168.88.20".to_string())
        );
        assert_eq!(parse_interface_ipv4_json(serde_json::json!(null)), None);
    }

    #[test]
    fn interface_ipv4_script_matches_alias_exactly_not_as_wildcard() {
        // A bracketed alias is a wildcard character class for `-InterfaceAlias`,
        // so the script must compare by equality and carry the alias verbatim.
        let script = interface_ipv4_script("ZeroTier One [db64858fedb29f06]");
        assert!(
            script.contains("-eq 'ZeroTier One [db64858fedb29f06]'"),
            "{script}"
        );
        assert!(!script.contains("-InterfaceAlias"), "{script}");
        // A quote in the alias cannot break out of the PowerShell literal.
        let quoted = interface_ipv4_script("it's");
        assert!(quoted.contains("-eq 'it''s'"), "{quoted}");
    }
}
