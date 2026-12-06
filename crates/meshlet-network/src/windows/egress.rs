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

use meshlet_netdriver::DefaultRoute;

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
/// metric the kernel currently orders it by. The gateway is `None` for an
/// on-link default (no nexthop to probe — a `probeless` outlet).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsEgressOutlet {
    pub interface: String,
    pub gateway: Option<Ipv4Addr>,
    /// Effective metric (RouteMetric + InterfaceMetric); `0` = unknown.
    pub metric: u32,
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

/// Turn a diagnostics-layer default-route reading into outlets (the kernel
/// face the planner works on). Localized on-link gateways (`0.0.0.0`, empty,
/// non-IPv4 text) become `None` — a probeless outlet by design.
pub fn outlets_from_default_routes(routes: &[DefaultRoute]) -> Vec<WindowsEgressOutlet> {
    let mut outlets: Vec<WindowsEgressOutlet> = routes
        .iter()
        .map(|r| WindowsEgressOutlet {
            interface: r.interface.clone(),
            gateway: parse_gateway(&r.via),
            metric: r.metric,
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
/// kernel default route (we never invent one), an ordered interface whose
/// metrics cannot be read, and planned metrics colliding.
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
        if !outlets.iter().any(|r| r.interface == *name) {
            let observed = outlets
                .iter()
                .map(|r| r.interface.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            return Err(NetworkError::Io(format!(
                "active-backup order names uplink {name} which has no kernel default route (observed: {observed})"
            )));
        }
    }

    let mut target: std::collections::BTreeMap<String, u32> = std::collections::BTreeMap::new();
    for (pos, name) in order.iter().enumerate() {
        target.insert(name.clone(), EGRESS_METRIC_STEP * (pos as u32 + 1));
    }
    let mut unordered = EGRESS_UNORDERED_METRIC_BASE;
    for outlet in outlets {
        if !target.contains_key(&outlet.interface) {
            target.insert(outlet.interface.clone(), unordered);
            unordered += EGRESS_UNORDERED_METRIC_STEP;
        }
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
/// ordered outlet that still has a default route must sit strictly below the
/// next one. A vanished route or a non-ascending order is a named error —
/// the read-back gate that lets the caller claim success.
pub fn verify_ordering(
    after: &[WindowsEgressOutlet],
    order: &[String],
) -> Result<(), NetworkError> {
    let mut present: Vec<(&String, u32)> = Vec::new();
    for name in order {
        // An ordered outlet losing its default route after a re-weight is the
        // kernel revoking the path; the manager re-reads outlets next round
        // and the plan layer refuses to invent one. Not a gate failure by
        // itself.
        if let Some(outlet) = after.iter().find(|o| &o.interface == name) {
            present.push((name, outlet.metric));
        }
    }
    for pair in present.windows(2) {
        if pair[0].1 >= pair[1].1 {
            return Err(NetworkError::Io(format!(
                "active-backup read-back mismatch: {} sits at metric {} (>= {} of {})",
                pair[0].0, pair[0].1, pair[1].1, pair[1].0
            )));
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
    pub fn egress_outlets_sync(&self) -> Result<Vec<WindowsEgressOutlet>, NetworkError> {
        Ok(outlets_from_default_routes(&read_default_routes_sync()))
    }

    /// NET-STAB-09 executor primitive (Windows): re-weight the outlets'
    /// **interface metrics** so `order` becomes the active path
    /// (active-backup). Delta-only and idempotent — interfaces already at
    /// their target metric issue no netsh command.
    ///
    /// Returns the post-apply outlets **after a read-back gate**: success is
    /// claimed only when the kernel's default-route ordering agrees with the
    /// plan — a mismatch is a named error, never a silent win.
    pub fn apply_active_backup_sync(
        &self,
        order: &[String],
    ) -> Result<Vec<WindowsEgressOutlet>, NetworkError> {
        let before = read_default_routes_sync();
        let outlets = outlets_from_default_routes(&before);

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

        let after = outlets_from_default_routes(&read_default_routes_sync());
        verify_ordering(&after, order)?;
        Ok(after)
    }

    /// The pinned-probe source: the interface's first IPv4 address. `None`
    /// when the interface has none (no pinned probe is possible — the manager
    /// treats the outlet as probeless evidence, never as healthy).
    pub fn interface_ipv4_sync(&self, interface: &str) -> Option<String> {
        // Single-quote escaping keeps an interface alias containing a quote
        // from breaking out of the PowerShell string literal.
        let alias = interface.replace('\'', "''");
        let value = super::diagnostics::powershell_json(&format!(
            "Get-NetIPAddress -InterfaceAlias '{alias}' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1 | ForEach-Object {{ [PSCustomObject]@{{ ip_address=$_.IPAddress }} }} | ConvertTo-Json -Compress"
        ))?;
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
        crate::windows_probe::parse_ping_rtt_ms(&crate::windows_console::decode_output(
            &out.stdout,
        ))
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
        }
    }

    #[test]
    fn plan_orders_outlets_by_ladder() {
        let outlets = vec![
            outlet("WLAN 7", Some("192.168.88.1"), 35),
            outlet("ZeroTier", Some("25.255.255.254"), 10034),
        ];
        let if_metrics = vec![("WLAN 7".to_string(), 25), ("ZeroTier".to_string(), 9999)];
        let deltas = plan_interface_metrics(
            &outlets,
            &if_metrics,
            &["WLAN 7".to_string(), "ZeroTier".to_string()],
        )
        .unwrap();
        // WLAN 7 -> 100, ZeroTier -> 200 (both move; current metrics differ).
        assert_eq!(
            deltas,
            vec![
                ("WLAN 7".to_string(), 100),
                ("ZeroTier".to_string(), 200)
            ]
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
    fn plan_parks_unordered_outlets_below_ordered() {
        let outlets = vec![
            outlet("wan", Some("192.168.1.1"), 35),
            outlet("stray", Some("172.16.0.1"), 4000),
        ];
        let if_metrics = vec![("wan".to_string(), 25), ("stray".to_string(), 9999)];
        let deltas =
            plan_interface_metrics(&outlets, &if_metrics, &["wan".to_string()]).unwrap();
        assert_eq!(deltas, vec![("wan".to_string(), 100), ("stray".to_string(), 1000)]);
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
        assert!(format!("{err}").contains("no kernel default route"), "{err}");
    }

    #[test]
    fn plan_rejects_unknown_interface_metrics() {
        let outlets = vec![outlet("wan", Some("192.168.1.1"), 35)];
        let err = plan_interface_metrics(&outlets, &[], &["wan".to_string()]).unwrap_err();
        // An ordered uplink whose interface metrics cannot be read cannot be
        // re-weighted: named failure, kernel untouched.
        assert!(
            format!("{err}").contains("cannot be read"),
            "{err}"
        );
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

        // An ordered outlet vanishing is not a gate failure by itself.
        let vanished = vec![outlet("lte", Some("10.0.0.1"), 210)];
        verify_ordering(&vanished, &["wan".to_string(), "lte".to_string()]).unwrap();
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
            DefaultRoute { via: "0.0.0.0".into(), interface: "onlink".into(), metric: 10 },
            DefaultRoute { via: "25.255.255.254".into(), interface: "ZeroTier".into(), metric: 10034 },
            DefaultRoute { via: "192.168.88.1".into(), interface: "WLAN 7".into(), metric: 35 },
        ];
        let outlets = outlets_from_default_routes(&routes);
        assert_eq!(outlets.len(), 3);
        // Lowest effective metric first (kernel pick order).
        assert_eq!(outlets[0].interface, "onlink");
        assert_eq!(outlets[0].gateway, None, "0.0.0.0 is an on-link default");
        assert_eq!(outlets[1].interface, "WLAN 7");
        assert_eq!(
            outlets[1].gateway,
            Some("192.168.88.1".parse().unwrap())
        );
        assert_eq!(outlets[2].interface, "ZeroTier");
        assert_eq!(
            outlets[2].gateway,
            Some("25.255.255.254".parse().unwrap())
        );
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
}
