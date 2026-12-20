//! NET-STAB-09: egress active-backup primitives at the route layer.
//!
//! The domain model ([meshlet-domain `networking::egress`]) holds the decision
//! types (`EgressTable::decide_switch`, thresholds, failback stability); this
//! module is its kernel half: read every IPv4 default route as an *outlet*,
//! and re-weight them so the wanted uplink order becomes the active path.
//!
//! The primitive is deliberately narrow — **re-weight, never create**: only
//! default routes observed at read time are touched, each keeping its exact
//! nexthop (`via` / `dev`) while only its metric moves. A default route for an
//! interface that has none is never invented (that would be a foreign-route
//! takeover, the H3 class of failure).
//!
//! Why del+add and not `ip route change` (measured in a scratch netns,
//! 2026-12-06): `change` matches by (prefix, metric). Re-weighting wants to
//! move a route *onto* a metric that is typically still occupied — and the
//! kernel then rewrites the *occupant's* nexthop instead: with
//! up1@100 / up2@200, `change default via <gwB> dev up2 metric 100`
// silently turned up1's default into a second up2 route (both defaults
//! pointing at up2, up1's path gone, rc=0). And with an unoccupied metric,
//! `change` fails ENOENT — it can never move a metric at all. So the only
//! correct reorder is: delete each moving route by its **full identity**
//! (prefix + nexthop + old metric — cannot match a sibling), then re-add the
//! same nexthop at the new metric. All deletions precede all additions, so no
//! target metric is ever still occupied (`ip route add` is exclusive on
//! (prefix, metric)); a crash between the phases loses at most one of several
//! defaults — the active-backup redundancy itself keeps the host routed.

use super::backend::LinuxNetworkBackend;
use super::parser::parse_default_routes;
use crate::link::is_proxy_tun;
use crate::NetworkError;
use meshlet_domain::{CoexistencePolicy, ProxyTunMode};
use std::collections::{BTreeMap, BTreeSet};

/// Metric step between consecutive entries of the wanted order (kernel rule:
/// among equal-prefix routes the lowest metric wins, so the first entry at
/// 100 always beats the second at 200).
pub const EGRESS_METRIC_STEP: u32 = 100;
/// Metric floor for uplinks the wanted order does not name: parked at 1000+
/// so a stale low metric on an unnamed uplink can never beat the order.
pub const EGRESS_UNORDERED_METRIC_BASE: u32 = 1000;

/// One kernel IPv4 default route (`ip -4 route show default` lists one line
/// per route; multi-uplink hosts carry several). This is the reading that
/// feeds the domain's health tracking and the re-weighting executor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressRoute {
    /// Outgoing interface (`dev`) — the outlet's identity.
    pub interface: String,
    /// Nexthop (`via`); `None` for an interface-scoped default
    /// (`default dev up3 scope link metric 300`).
    pub gateway: Option<std::net::Ipv4Addr>,
    /// Route priority (`metric`; kernel default 0 when unstated).
    pub metric: u32,
}

/// Plan the metric deltas that turn the current outlets into the wanted
/// order. Pure function (unit-tested directly); [LinuxNetworkBackend::
/// apply_active_backup_sync] executes it.
///
/// `order` is priority order: entry 0 gets metric 100, entry 1 gets 200, ….
/// Outlets the order does not name are parked at 1000+ (original relative
/// order preserved). Only *deltas* are returned — a route already at its
/// target metric is skipped (idempotent re-apply issues no commands).
///
/// Rejections (all `NetworkError::Io` with a named cause, kernel untouched):
/// an empty order, duplicate entries, an order naming an uplink that has no
/// kernel default route (we never invent one), and planned metrics colliding
/// (only reachable with ≥10 ordered uplinks running into the 1000 floor).
#[cfg(test)]
pub(crate) fn plan_active_backup(
    outlets: &[EgressRoute],
    order: &[String],
) -> Result<Vec<(EgressRoute, u32)>, NetworkError> {
    plan_active_backup_with_policy(
        outlets,
        order,
        &CoexistencePolicy {
            proxy_tun_mode: ProxyTunMode::Off,
            ..CoexistencePolicy::default()
        },
    )
}

/// Clash / proxy-TUN coexistence variant of [`plan_active_backup`]:
/// - `Yield` / `Pin`: protected interfaces and any interface recognised by
///   [`is_proxy_tun`] are **never** ordered and **never parked** at 1000+ —
///   their kernel metric belongs to the proxy and is left untouched;
/// - `Pin`: `order` may only name the pinned physical NIC (`pin_interface`).
pub(crate) fn plan_active_backup_with_policy(
    outlets: &[EgressRoute],
    order: &[String],
    coexistence: &CoexistencePolicy,
) -> Result<Vec<(EgressRoute, u32)>, NetworkError> {
    if order.is_empty() {
        return Err(NetworkError::Io(
            "active-backup order is empty: name at least one uplink".to_string(),
        ));
    }
    if coexistence.proxy_tun_mode == ProxyTunMode::Pin {
        let pin = coexistence.pin_interface.as_deref().unwrap_or_default();
        if let Some(other) = order.iter().find(|name| name.as_str() != pin) {
            return Err(NetworkError::Io(format!(
                "coexistence pin mode pins egress to {pin:?}; refusing to re-weight {other:?}"
            )));
        }
    }
    let is_protected = |iface: &str| {
        coexistence.is_protected(iface)
            || (coexistence.proxy_tun_mode != ProxyTunMode::Off && is_proxy_tun(iface))
    };
    for (i, name) in order.iter().enumerate() {
        if order[..i].iter().any(|n| n == name) {
            return Err(NetworkError::Io(format!(
                "active-backup order names {name} twice"
            )));
        }
        if is_protected(name) {
            return Err(NetworkError::Io(format!(
                "active-backup order names protected proxy-TUN interface {name} (coexistence {})",
                coexistence.proxy_tun_mode.as_str()
            )));
        }
        if !outlets.iter().any(|r| &r.interface == name) {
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

    let mut target: BTreeMap<String, u32> = BTreeMap::new();
    for (pos, name) in order.iter().enumerate() {
        target.insert(name.clone(), EGRESS_METRIC_STEP * (pos as u32 + 1));
    }
    let mut unordered = EGRESS_UNORDERED_METRIC_BASE;
    for route in outlets {
        if is_protected(&route.interface) {
            continue;
        }
        if !target.contains_key(&route.interface) {
            target.insert(route.interface.clone(), unordered);
            unordered += EGRESS_METRIC_STEP;
        }
    }

    let mut seen = BTreeSet::new();
    for metric in target.values() {
        if !seen.insert(*metric) {
            return Err(NetworkError::Io(format!(
                "planned egress metrics collide at {metric} (too many ordered uplinks)"
            )));
        }
    }

    Ok(outlets
        .iter()
        .filter_map(|route| {
            // Protected proxy-TUN routes were skipped above (they never enter
            // `target`), so `get` yields None for them: zero delta, the kernel
            // metric stays untouched — exactly the "never parked" contract.
            let want = *target.get(&route.interface)?;
            (route.metric != want).then(|| (route.clone(), want))
        })
        .collect())
}

impl LinuxNetworkBackend {
    /// Read every kernel IPv4 default route as outlets, lowest metric first
    /// (the kernel's own pick order; a stable sort keeps kernel order for
    /// equal metrics). No default route is a valid reading — a host without
    /// one simply yields an empty list.
    pub fn egress_outlets_sync(&self) -> Result<Vec<EgressRoute>, NetworkError> {
        let out = self.run(&["ip", "-4", "route", "show", "default"])?;
        let mut routes = parse_default_routes(&String::from_utf8_lossy(&out.stdout));
        routes.sort_by_key(|r| r.metric);
        Ok(routes)
    }

    /// NET-STAB-09 executor primitive: re-weight the kernel's default routes
    /// so `order` becomes the active path (active-backup). See the module
    /// doc for why this is del+add by full identity rather than `change`.
    ///
    /// Returns the post-apply outlets **after a read-back gate**: success is
    /// claimed only when the kernel's metrics agree with the plan — a
    /// mismatch or a vanished route is a named error, never a silent win.
    pub fn apply_active_backup_sync(
        &self,
        order: &[String],
    ) -> Result<Vec<EgressRoute>, NetworkError> {
        let outlets = self.egress_outlets_sync()?;
        let deltas = plan_active_backup_with_policy(&outlets, order, &self.coexistence)?;

        // Phase 1 — delete every moving route by its full identity
        // (prefix + nexthop + old metric): the del can only match the exact
        // route read above, never a sibling default.
        for (route, _) in &deltas {
            self.default_route_cmd("del", route, route.metric)?;
        }
        // Phase 2 — re-add the same nexthops at the new metrics (all dels
        // done, so no target metric is still occupied).
        for (route, metric) in &deltas {
            self.default_route_cmd("add", route, *metric)?;
        }

        let after = self.egress_outlets_sync()?;
        for (route, metric) in &deltas {
            match after
                .iter()
                .find(|r| r.interface == route.interface && r.gateway == route.gateway)
            {
                Some(r) if r.metric == *metric => {}
                Some(r) => {
                    return Err(NetworkError::Io(format!(
                        "active-backup read-back mismatch: {} default sits at metric {}, expected {metric}",
                        route.interface, r.metric
                    )));
                }
                None => {
                    return Err(NetworkError::Io(format!(
                        "active-backup read-back mismatch: {} default vanished during re-weight",
                        route.interface
                    )));
                }
            }
        }
        Ok(after)
    }

    /// One `ip -4 route <verb> default [via gw] dev iface metric <m>` —
    /// the argv builder shared by the del and add phases (no shell, §4.3).
    fn default_route_cmd(
        &self,
        verb: &str,
        route: &EgressRoute,
        metric: u32,
    ) -> Result<(), NetworkError> {
        let mut args: Vec<String> = vec![
            "ip".into(),
            "-4".into(),
            "route".into(),
            verb.into(),
            "default".into(),
        ];
        if let Some(gw) = route.gateway {
            args.push("via".into());
            args.push(gw.to_string());
        }
        args.push("dev".into());
        args.push(route.interface.clone());
        args.push("metric".into());
        args.push(metric.to_string());
        let argv: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        self.run(&argv)?;
        Ok(())
    }
}
