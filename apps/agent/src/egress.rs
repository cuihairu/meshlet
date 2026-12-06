//! NET-STAB-09: the egress active-backup manager — the agent-side loop that
//! turns the domain's decision types into kernel route re-weights.
//!
//! Per round (cadence-gated, [`EGRESS_PROBE_INTERVAL`]):
//! 1. **Read reality** — kernel default routes as outlets (via the backend's
//!    `egress_outlets_sync`). No readings → named error, no probes.
//! 2. **Probe** — each configured uplink's own gateway *through that uplink*
//!    (`ping -I iface gw`), so a dead primary cannot mask a live backup. Plan
//!    rows without a kernel default route are **not outlets**: they are never
//!    registered in the decision table (a ghost-Healthy outlet could win
//!    bootstrap and then be rejected by the executor), and surface as
//!    `absent` in the evidence instead.
//! 3. **Decide** — [`meshlet_domain::egress::EgressTable::decide_switch`]
//!    (hysteresis, failback stability, anti-flap: all domain-owned).
//! 4. **Execute** — on a switch, apply the reordered plan through the
//!    backend's `apply_active_backup_sync` (del+add by full identity, read-back
//!    gated — see the netdriver `linux::egress` module doc). A failed apply
//!    resets the table's active slot so the next round re-attempts; the error
//!    is surfaced, never swallowed.
//!
//! Evidence discipline: an outlet with an interface-scoped default (no
//! gateway) has **no probe source by design** — it registers without probe
//! evidence and is marked `probeless` in the snapshot. The domain never ages
//! an outlet that has no evidence at all (fresh = trusted is permanent for a
//! never-probed outlet), so a probeless outlet keeps its kernel slot and its
//! bootstrap eligibility but is visible as probeless to the operator; no
//! probe result is ever faked for it.
//!
//! Observation surface: the SLO snapshot (host-level evidence — the same
//! recorded decision as the STUN/NAT line: no honest peer key exists for a
//! host-level state, so the decision log stays untouched).

use meshlet_domain::egress::{ActiveBackupPlan, EgressTable, SwitchDecision, SwitchReason};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Probe cadence: each outlet's gateway is pinged at most once per window.
/// The domain's stale-evidence window (90s) tolerates three missed rounds;
/// the failback stability window (60s) spans two.
pub const EGRESS_PROBE_INTERVAL: Duration = Duration::from_secs(30);

/// One kernel default-route reading, narrowed to what the manager needs
/// (platform-neutral shape; the Linux backend converts its `EgressRoute`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutletReading {
    pub interface: String,
    pub gateway: Option<Ipv4Addr>,
}

/// The kernel face the manager needs. Production binds the Linux backend
/// ([`LinuxEgressKernel`]); tests substitute recorders.
pub trait EgressKernel: Send {
    /// Current kernel default routes (the outlet readings).
    fn outlets(&self) -> Result<Vec<OutletReading>, meshlet_network::NetworkError>;
    /// Re-weight the kernel's default routes into this priority order.
    fn apply_order(&self, order: &[String]) -> Result<(), meshlet_network::NetworkError>;
    /// One interface-pinned probe (`ping -I iface gw`); `None` = no reply.
    fn probe(&self, interface: &str, gateway: Ipv4Addr) -> Option<u128>;
}

/// Production kernel face: the agent's Linux network backend (a `Clone`, so
/// the manager owns its own copy and never aliases the agent's).
#[cfg(target_os = "linux")]
pub struct LinuxEgressKernel(pub meshlet_network::SystemBackend);

#[cfg(target_os = "linux")]
impl EgressKernel for LinuxEgressKernel {
    fn outlets(&self) -> Result<Vec<OutletReading>, meshlet_network::NetworkError> {
        Ok(self
            .0
            .egress_outlets_sync()?
            .into_iter()
            .map(|r| OutletReading {
                interface: r.interface,
                gateway: r.gateway,
            })
            .collect())
    }

    fn apply_order(&self, order: &[String]) -> Result<(), meshlet_network::NetworkError> {
        self.0.apply_active_backup_sync(order).map(|_| ())
    }

    fn probe(&self, interface: &str, gateway: Ipv4Addr) -> Option<u128> {
        meshlet_network::linux::run_ping_rtt_on_interface(gateway, interface)
    }
}

/// Per-outlet evidence row (the SLO snapshot's egress section, per outlet).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutletHealth {
    pub interface: String,
    /// `healthy` / `suspect` / `down` (the domain's labels), or `absent`
    /// when the kernel has no default route for this configured name.
    pub health: String,
    /// Last probe's RTT reading; `None` when the last probe failed or the
    /// outlet has no probe source (`probeless` / `absent`).
    pub rtt_ms: Option<u128>,
    /// The outlet has a kernel default but no gateway to probe
    /// (interface-scoped default): no evidence source by design.
    pub probeless: bool,
}

/// The manager's observation surface (SLO snapshot section; `None` there =
/// not configured).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressEvidence {
    pub order: Vec<String>,
    /// The outlet the decision layer currently holds active.
    pub active: Option<String>,
    /// The last decision rendering (`bootstrap -> wan` / `hold active=wan` /
    /// `switch to lte failed: …`).
    pub last_decision: String,
    /// The last named failure (readings read / executor apply); cleared by
    /// the next clean round.
    pub last_error: Option<String>,
    /// How many switch orders the executor accepted.
    pub applied_switches: u32,
    pub outlets: Vec<OutletHealth>,
}

fn health_label(h: meshlet_domain::egress::EgressHealth) -> &'static str {
    match h {
        meshlet_domain::egress::EgressHealth::Healthy => "healthy",
        meshlet_domain::egress::EgressHealth::Suspect => "suspect",
        meshlet_domain::egress::EgressHealth::Down => "down",
    }
}

fn reason_label(r: SwitchReason) -> &'static str {
    match r {
        SwitchReason::Bootstrap => "bootstrap",
        SwitchReason::ActiveDown => "active_down",
        SwitchReason::FailbackStable => "failback_stable",
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The egress active-backup manager (one per agent, only when configured).
pub struct EgressManager {
    kernel: Box<dyn EgressKernel>,
    /// Configured priority order (the plan).
    order: Vec<String>,
    table: EgressTable,
    last_round: Option<Instant>,
    evidence: EgressEvidence,
}

impl EgressManager {
    /// Build from the configured priority order. Every name must be distinct
    /// and non-empty (the config layer already enforces this; re-checked here
    /// so a programmatically-built manager cannot bypass it).
    pub fn new(order: Vec<String>, kernel: Box<dyn EgressKernel>) -> Result<Self, String> {
        if order.is_empty() {
            return Err("egress active_backup order is empty".to_string());
        }
        for (i, name) in order.iter().enumerate() {
            if order[..i].contains(name) {
                return Err(format!("egress active_backup names {name} twice"));
            }
            if name.is_empty() {
                return Err("egress active_backup must not contain empty names".to_string());
            }
        }
        Ok(Self {
            kernel,
            order: order.clone(),
            table: EgressTable::new(ActiveBackupPlan::new(order.clone())),
            last_round: None,
            evidence: EgressEvidence {
                order,
                active: None,
                last_decision: "no round yet".to_string(),
                last_error: None,
                applied_switches: 0,
                outlets: Vec::new(),
            },
        })
    }

    /// One cadence-gated round (the reconcile cycle calls this every tick;
    /// the probing / reading / decision work runs at most once per window).
    pub fn round(&mut self) {
        let now = Instant::now();
        if let Some(t) = self.last_round {
            if now.duration_since(t) < EGRESS_PROBE_INTERVAL {
                return;
            }
        }
        self.last_round = Some(now);
        self.round_inner(now_unix_secs());
    }

    /// The ungated round body (`now_secs` drives all domain timers).
    fn round_inner(&mut self, now_secs: u64) {
        // 1. Read reality. Without outlet readings nothing can be probed or
        //    re-weighted — surfacing the error is the round.
        let readings = match self.kernel.outlets() {
            Ok(r) => r,
            Err(e) => {
                self.evidence.last_error = Some(format!("egress outlets read failed: {e}"));
                return;
            }
        };
        let by_iface: BTreeMap<String, Option<Ipv4Addr>> = readings
            .into_iter()
            .map(|r| (r.interface, r.gateway))
            .collect();

        // 2. Probe. Configured names without a kernel default route are not
        //    outlets: skipped entirely (never registered — a ghost-Healthy
        //    outlet could win bootstrap and then be rejected by the executor).
        self.evidence.outlets.clear();
        for id in &self.order {
            let gateway = by_iface.get(id).copied();
            let Some(present) = gateway else {
                self.evidence.outlets.push(OutletHealth {
                    interface: id.clone(),
                    health: "absent".to_string(),
                    rtt_ms: None,
                    probeless: true,
                });
                continue;
            };
            match present {
                Some(gw) => {
                    let rtt = self.kernel.probe(id, gw);
                    self.table.record_probe(id, rtt.is_some(), now_secs);
                    self.evidence.outlets.push(OutletHealth {
                        interface: id.clone(),
                        health: health_label(self.table.outlets[id].health).to_string(),
                        rtt_ms: rtt,
                        probeless: false,
                    });
                }
                // Interface-scoped default: no gateway to probe — register
                // without evidence (fresh=trusted; domain aging doubts it on
                // silence), never fake a probe result.
                None => {
                    self.table.ensure_outlet(id, now_secs);
                    self.evidence.outlets.push(OutletHealth {
                        interface: id.clone(),
                        health: health_label(self.table.outlets[id].health).to_string(),
                        rtt_ms: None,
                        probeless: true,
                    });
                }
            }
        }

        // 3. Decide (domain-owned: hysteresis, failback, anti-flap).
        let decision = self.table.decide_switch(now_secs);

        // 4. Execute.
        match decision {
            SwitchDecision::Hold => {
                let active = self
                    .table
                    .active
                    .clone()
                    .unwrap_or_else(|| "none".to_string());
                self.evidence.last_decision = format!("hold active={active}");
            }
            SwitchDecision::Switch { to, reason } => {
                // Only outlets the kernel actually has get named (the
                // executor rejects unknown names by design).
                let mut wanted = vec![to.clone()];
                for id in &self.order {
                    if *id != to && by_iface.contains_key(id) {
                        wanted.push(id.clone());
                    }
                }
                match self.kernel.apply_order(&wanted) {
                    Ok(()) => {
                        self.evidence.applied_switches += 1;
                        self.evidence.last_decision = format!("{} -> {}", reason_label(reason), to);
                        self.evidence.last_error = None;
                    }
                    Err(e) => {
                        // The kernel may be mid-way through the del+add
                        // phases: distrust the table's active slot and let
                        // the next round's reading + bootstrap re-attempt
                        // reconcile with reality.
                        self.table.active = None;
                        self.table.active_since_secs = None;
                        self.evidence.last_decision = format!("switch to {to} failed");
                        self.evidence.last_error = Some(format!("egress apply failed: {e}"));
                    }
                }
            }
        }
        self.evidence.active = self.table.active.clone();
    }

    /// The observation surface for the SLO snapshot.
    pub fn evidence(&self) -> &EgressEvidence {
        &self.evidence
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    fn gw(octet: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 199, octet, 1)
    }

    /// One probe's scripted answer: interface + gateway → RTT (None = silence).
    type ProbeFn = Box<dyn Fn(&str, Ipv4Addr) -> Option<u128> + Send>;

    /// Test-shared state (the manager owns the kernel; tests keep a handle).
    struct Inner {
        probe_calls: AtomicUsize,
        probe_result: Mutex<ProbeFn>,
        orders: Mutex<Vec<Vec<String>>>,
        fail_apply: Mutex<bool>,
    }

    struct MockKernel {
        readings: Vec<OutletReading>,
        inner: Arc<Inner>,
    }

    impl MockKernel {
        fn new(readings: Vec<OutletReading>) -> (Self, Arc<Inner>) {
            let inner = Arc::new(Inner {
                probe_calls: AtomicUsize::new(0),
                probe_result: Mutex::new(Box::new(|iface: &str, _gw: Ipv4Addr| {
                    Some(if iface == "up1" { 12 } else { 40 })
                })),
                orders: Mutex::new(Vec::new()),
                fail_apply: Mutex::new(false),
            });
            (
                Self {
                    readings,
                    inner: Arc::clone(&inner),
                },
                inner,
            )
        }
    }

    impl EgressKernel for MockKernel {
        fn outlets(&self) -> Result<Vec<OutletReading>, meshlet_network::NetworkError> {
            Ok(self.readings.clone())
        }
        fn apply_order(&self, order: &[String]) -> Result<(), meshlet_network::NetworkError> {
            self.inner.orders.lock().unwrap().push(order.to_vec());
            if *self.inner.fail_apply.lock().unwrap() {
                return Err(meshlet_network::NetworkError::Io(
                    "mock apply failure".to_string(),
                ));
            }
            Ok(())
        }
        fn probe(&self, interface: &str, gateway: Ipv4Addr) -> Option<u128> {
            self.inner.probe_calls.fetch_add(1, Ordering::SeqCst);
            (self.inner.probe_result.lock().unwrap())(interface, gateway)
        }
    }

    fn two_outlets() -> Vec<OutletReading> {
        vec![
            OutletReading {
                interface: "up1".to_string(),
                gateway: Some(gw(8)),
            },
            OutletReading {
                interface: "up2".to_string(),
                gateway: Some(gw(9)),
            },
        ]
    }

    fn manager(readings: Vec<OutletReading>) -> (EgressManager, Arc<Inner>) {
        let (k, inner) = MockKernel::new(readings);
        let m =
            EgressManager::new(vec!["up1".to_string(), "up2".to_string()], Box::new(k)).unwrap();
        (m, inner)
    }

    #[test]
    fn empty_or_duplicate_order_is_rejected() {
        let (k, _) = MockKernel::new(two_outlets());
        assert!(EgressManager::new(vec![], Box::new(k)).is_err());
        let (k, _) = MockKernel::new(two_outlets());
        assert!(
            EgressManager::new(vec!["up1".to_string(), "up1".to_string()], Box::new(k)).is_err()
        );
    }

    #[test]
    fn bootstrap_probes_and_applies_the_configured_order() {
        let (mut m, inner) = manager(two_outlets());
        m.round_inner(1_000);
        assert_eq!(
            inner.orders.lock().unwrap().as_slice(),
            [vec!["up1".to_string(), "up2".to_string()]],
            "bootstrap activates the primary and keeps the backup in slot 2"
        );
        let e = m.evidence();
        assert_eq!(e.active.as_deref(), Some("up1"));
        assert!(e.last_decision.contains("bootstrap -> up1"));
        assert_eq!(e.applied_switches, 1);
        assert_eq!(e.outlets[0].rtt_ms, Some(12));
        assert_eq!(e.outlets[0].health, "healthy");
        // A hold round never re-applies (no deltas at the executor).
        m.round_inner(1_100);
        assert_eq!(inner.orders.lock().unwrap().len(), 1);
        assert!(m.evidence().last_decision.contains("hold active=up1"));
    }

    #[test]
    fn primary_hard_down_fails_over_to_the_backup() {
        let (mut m, inner) = manager(two_outlets());
        m.round_inner(1_000); // bootstrap up1
        *inner.probe_result.lock().unwrap() = Box::new(|iface: &str, _gw: Ipv4Addr| {
            if iface == "up1" {
                None // primary dead
            } else {
                Some(40)
            }
        });
        for t in [2_000u64, 2_050, 2_100] {
            m.round_inner(t);
        }
        let orders = inner.orders.lock().unwrap();
        assert_eq!(orders.len(), 2, "bootstrap + failover");
        assert_eq!(orders[1], vec!["up2".to_string(), "up1".to_string()]);
        let e = m.evidence();
        assert_eq!(e.active.as_deref(), Some("up2"));
        assert!(e.last_decision.contains("active_down -> up2"));
        assert_eq!(e.outlets[0].health, "down");
        assert_eq!(e.outlets[0].rtt_ms, None);
    }

    #[test]
    fn executor_failure_resurfaces_and_reattempts() {
        let (mut m, inner) = manager(two_outlets());
        *inner.fail_apply.lock().unwrap() = true;
        m.round_inner(1_000);
        let e = m.evidence();
        assert_eq!(e.applied_switches, 0);
        assert_eq!(
            e.active, None,
            "distrust the active slot after a failed apply"
        );
        assert!(e
            .last_error
            .as_deref()
            .unwrap()
            .contains("mock apply failure"));
        // Next round: reality is re-read and bootstrap is attempted again.
        *inner.fail_apply.lock().unwrap() = false;
        m.round_inner(2_000);
        let e = m.evidence();
        assert_eq!(e.active.as_deref(), Some("up1"));
        assert_eq!(e.last_error, None);
        assert_eq!(inner.orders.lock().unwrap().len(), 2);
    }

    #[test]
    fn outlets_read_failure_surfaces_without_probing() {
        struct BrokenKernel;
        impl EgressKernel for BrokenKernel {
            fn outlets(&self) -> Result<Vec<OutletReading>, meshlet_network::NetworkError> {
                Err(meshlet_network::NetworkError::Io("no readings".to_string()))
            }
            fn apply_order(&self, _order: &[String]) -> Result<(), meshlet_network::NetworkError> {
                panic!("must not be called without readings");
            }
            fn probe(&self, _interface: &str, _gateway: Ipv4Addr) -> Option<u128> {
                panic!("must not be called without readings");
            }
        }
        let mut m = EgressManager::new(vec!["up1".to_string()], Box::new(BrokenKernel)).unwrap();
        m.round_inner(1_000);
        assert!(m
            .evidence()
            .last_error
            .as_deref()
            .unwrap()
            .contains("no readings"));
    }

    #[test]
    fn configured_name_without_kernel_route_stays_absent_and_unnamed() {
        let (mut m, inner) = manager(vec![OutletReading {
            interface: "up1".to_string(),
            gateway: Some(gw(8)),
        }]);
        // up2 is configured but has no kernel default route.
        m.round_inner(1_000);
        assert_eq!(
            inner.orders.lock().unwrap().as_slice(),
            [vec!["up1".to_string()]],
            "the executor never names an outlet the kernel does not have"
        );
        let e = m.evidence();
        assert_eq!(e.outlets.len(), 2);
        assert_eq!(e.outlets[1].interface, "up2");
        assert_eq!(e.outlets[1].health, "absent");
        assert_eq!(e.active.as_deref(), Some("up1"));
    }

    #[test]
    fn probeless_outlet_registers_without_fake_evidence() {
        let (mut m, inner) = manager(vec![
            OutletReading {
                interface: "up1".to_string(),
                gateway: Some(gw(8)),
            },
            OutletReading {
                interface: "up2".to_string(),
                gateway: None, // interface-scoped default: no probe source
            },
        ]);
        m.round_inner(1_000);
        assert_eq!(
            inner.probe_calls.load(Ordering::SeqCst),
            1,
            "only up1 probed"
        );
        let e = m.evidence();
        assert!(e.outlets[1].probeless);
        assert_eq!(e.outlets[1].rtt_ms, None);
        assert_eq!(
            e.outlets[1].health, "healthy",
            "no evidence = fresh = trusted"
        );
        // The domain never ages an outlet that has no evidence at all: the
        // probeless outlet keeps its slot (and stays visible as probeless).
        m.round_inner(1_000 + 90);
        let e = m.evidence();
        assert_eq!(e.outlets[1].health, "healthy");
    }

    #[test]
    fn cadence_gate_skips_rounds_inside_the_window() {
        let (mut m, inner) = manager(two_outlets());
        m.round();
        assert_eq!(inner.probe_calls.load(Ordering::SeqCst), 2);
        // An immediate second round is skipped entirely.
        m.round();
        assert_eq!(inner.probe_calls.load(Ordering::SeqCst), 2);
        assert_eq!(m.evidence().applied_switches, 1, "no second apply either");
    }
}
