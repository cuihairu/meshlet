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
//! 5. **Verify (two-phase, WireGuard)** — the FIB moving is only phase one.
//!    Every round reads the tunnel's freshest handshake age and judges the
//!    last applied switch with [`meshlet_domain::egress::verify_switch`]:
//!    a handshake completing after the flip is the proof the new egress
//!    carries the overlay (`verified`); none inside the WG session window
//!    (`180s`) is `broken`; before that it stays `pending`. A `broken` verdict
//!    never becomes a *switch* (no new switch source — route decisions stay
//!    with the domain's table); it can trigger at most a cadence-bounded
//!    **remedial re-apply** of the same decided order (`EGRESS_REAPPLY_REPAIR_SECS`),
//!    which re-pins the route and re-initiates the handshake the flip already
//!    asked for. A `pending`/`verified` verdict never repairs anything.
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
use meshlet_domain::{CoexistencePolicy, ProxyTunMode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Probe cadence: each outlet's gateway is pinged at most once per window.
/// The domain's stale-evidence window (90s) tolerates three missed rounds;
/// the failback stability window (60s) spans two.
pub const EGRESS_PROBE_INTERVAL: Duration = Duration::from_secs(30);

/// Remedial re-apply cadence after a `broken` two-phase verdict: the decided
/// route order is re-pinned at most once per window, so a tunnel that keeps
/// failing to re-key gets a bounded repair rhythm instead of a re-apply storm.
/// Matches the decision layer's anti-flap interval.
pub const EGRESS_REAPPLY_REPAIR_SECS: u64 = 30;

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
    /// Smallest handshake age (seconds) across the managed tunnel's peers
    /// (`wg show <if> latest-handshakes`); `None` = no peer has ever
    /// handshaken. The two-phase switch verifier consumes this.
    fn freshest_handshake_age(&self) -> Result<Option<u64>, meshlet_network::NetworkError>;
    /// Push the latest coexistence policy (with newly detected proxy-TUN
    /// interfaces in `protected_interfaces`) into the executor so re-weighting
    /// never touches them. Default = no-op (mock kernels).
    fn update_coexistence(&mut self, _policy: CoexistencePolicy) {}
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

    fn freshest_handshake_age(&self) -> Result<Option<u64>, meshlet_network::NetworkError> {
        Ok(self.0.handshake_ages_sync()?.values().min().copied())
    }

    fn update_coexistence(&mut self, policy: CoexistencePolicy) {
        let backend = std::mem::take(&mut self.0).with_coexistence(policy);
        self.0 = backend;
    }
}

/// Production kernel face on Windows: interface-metric re-weighting through
/// the netsh plan layer (the platform counterpart of [`LinuxEgressKernel`];
/// Windows re-weights **interface** metrics instead of route metrics, see the
/// `windows/egress` module docs in meshlet-network for why).
#[cfg(target_os = "windows")]
pub struct WindowsEgressKernel(pub meshlet_network::SystemBackend);

#[cfg(target_os = "windows")]
impl EgressKernel for WindowsEgressKernel {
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
        self.0.probe_outlet_sync(gateway, interface)
    }

    fn freshest_handshake_age(&self) -> Result<Option<u64>, meshlet_network::NetworkError> {
        Ok(self.0.handshake_ages_sync()?.values().min().copied())
    }

    fn update_coexistence(&mut self, policy: CoexistencePolicy) {
        let backend = std::mem::take(&mut self.0).with_coexistence(policy);
        self.0 = backend;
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
    /// The operator declared this link cost-metered (cellular): the decision
    /// layer only spends it once every unmetered outlet is hard down. This is
    /// the configured billing class, independent of kernel presence.
    pub metered: bool,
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
    /// Two-phase verification of the last applied switch
    /// (`pending` / `verified` / `broken`, the domain's
    /// [`meshlet_domain::egress::SwitchVerification`] labels); `None` while
    /// no switch is armed or the last apply failed.
    pub verification: Option<String>,
    /// Smallest handshake age across the tunnel's peers from the last round;
    /// `None` = no peer has ever handshaken (or the read failed).
    pub freshest_handshake_age_secs: Option<u64>,
    /// How many times a `broken` two-phase verdict triggered a remedial
    /// re-apply of the already-decided order (see
    /// [`EGRESS_REAPPLY_REPAIR_SECS`]). This is a repair counter, never a
    /// switch count: `applied_switches` keeps its decision-layer meaning.
    #[serde(default)]
    pub broken_reapplies: u32,
    pub outlets: Vec<OutletHealth>,
    /// Proxy-TUN coexistence evidence (`None` = policy inactive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coexistence: Option<CoexistenceEvidence>,
}

/// Coexistence observation on the SLO egress section (host-level evidence,
/// never a peer label).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoexistenceEvidence {
    pub mode: String,
    /// Proxy-TUN adapters observed on default routes this round.
    pub detected_proxy_tuns: Vec<String>,
    /// Interfaces whose metrics meshlet refuses to touch.
    pub protected_interfaces: Vec<String>,
    pub pinned_interface: Option<String>,
    pub bypass_prefixes: usize,
    pub proxy_upstreams: usize,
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

fn verification_label(v: meshlet_domain::egress::SwitchVerification) -> &'static str {
    match v {
        meshlet_domain::egress::SwitchVerification::Pending => "pending",
        meshlet_domain::egress::SwitchVerification::Verified => "verified",
        meshlet_domain::egress::SwitchVerification::Broken => "broken",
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
    /// Subset of `order` the operator declared cost-metered (cellular).
    metered: Vec<String>,
    table: EgressTable,
    last_round: Option<Instant>,
    /// Absolute unix seconds of the switch awaiting two-phase verification
    /// (`None` = nothing armed — no apply yet, or the last apply failed).
    verify_switch_at: Option<u64>,
    /// The order the armed switch actually applied — what a remedial re-apply
    /// re-pins when the tunnel fails to re-key across the flip.
    armed_order: Option<Vec<String>>,
    /// When the last remedial re-apply ran (its anti-storm gate).
    last_repair_at: Option<u64>,
    /// Proxy-TUN coexistence policy (`yield` default = proxy adapters are
    /// neither probed nor re-weighted).
    coexistence: CoexistencePolicy,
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
            metered: Vec::new(),
            table: EgressTable::new(ActiveBackupPlan::new(order.clone())),
            last_round: None,
            verify_switch_at: None,
            armed_order: None,
            last_repair_at: None,
            coexistence: CoexistencePolicy::default(),
            evidence: EgressEvidence {
                order,
                active: None,
                last_decision: "no round yet".to_string(),
                last_error: None,
                applied_switches: 0,
                verification: None,
                freshest_handshake_age_secs: None,
                broken_reapplies: 0,
                outlets: Vec::new(),
                coexistence: None,
            },
        })
    }

    /// Apply the proxy-TUN coexistence policy. In `Pin` mode the managed
    /// egress order collapses to the single pinned physical NIC.
    pub fn with_coexistence(mut self, policy: CoexistencePolicy) -> Self {
        if policy.proxy_tun_mode == ProxyTunMode::Pin {
            if let Some(pin) = policy.pin_interface.clone() {
                self.order = vec![pin];
                self.table = EgressTable::new(ActiveBackupPlan::new(self.order.clone()));
                self.evidence.order = self.order.clone();
            }
        }
        self.coexistence = policy;
        self
    }

    /// Declare the cost-metered subset (NET-STAB-09): names must already be in
    /// `order` (the config layer enforces this). Unset = no cost constraint.
    pub fn with_metered(mut self, ids: Vec<String>) -> Self {
        self.metered = ids;
        self
    }

    /// Whether an outlet id is in the configured metered subset.
    fn is_metered(&self, id: &str) -> bool {
        self.metered.iter().any(|m| m == id)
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
        // Coexistence: detect proxy-TUN adapters on default routes and mark
        // them protected — neither probed above nor re-weighted/parked by the
        // executor below. `Pin` mode additionally narrows outlets to the
        // pinned physical NIC.
        let mut detected_proxy: Vec<String> = readings
            .iter()
            .map(|r| r.interface.clone())
            .filter(|name| meshlet_network::is_proxy_tun(name))
            .collect();
        detected_proxy.sort();
        detected_proxy.dedup();
        if self.coexistence.proxy_tun_mode != ProxyTunMode::Off {
            self.coexistence.protected_interfaces = detected_proxy.clone();
            self.kernel.update_coexistence(self.coexistence.clone());
            self.evidence.coexistence = Some(CoexistenceEvidence {
                mode: self.coexistence.proxy_tun_mode.as_str().to_string(),
                detected_proxy_tuns: detected_proxy,
                protected_interfaces: self.coexistence.protected_interfaces.clone(),
                pinned_interface: self.coexistence.pin_interface.clone(),
                bypass_prefixes: self.coexistence.bypass_prefixes.len(),
                proxy_upstreams: self.coexistence.proxy_upstream_endpoints.len(),
            });
        } else {
            self.evidence.coexistence = None;
        }
        let by_iface: BTreeMap<String, Option<Ipv4Addr>> = readings
            .into_iter()
            .filter(|r| {
                !self.coexistence.is_protected(&r.interface)
                    && (self.coexistence.proxy_tun_mode != ProxyTunMode::Pin
                        || self
                            .coexistence
                            .pin_interface
                            .as_deref()
                            .is_some_and(|pin| r.interface.eq_ignore_ascii_case(pin)))
            })
            .map(|r| (r.interface, r.gateway))
            .collect();

        // 1.5. Sync the configured billing class into the table (idempotent;
        //      applies to outlets registered later this round too).
        self.table.set_metered(&self.metered);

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
                    metered: self.is_metered(id),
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
                        metered: self.is_metered(id),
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
                        metered: self.is_metered(id),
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
                        // A switch ONTO the metered link is a cost event: the
                        // observation surface names it loudly.
                        let metered_note = if self.is_metered(&to) {
                            " [metered]"
                        } else {
                            ""
                        };
                        self.evidence.last_decision =
                            format!("{} -> {}{}", reason_label(reason), to, metered_note);
                        self.evidence.last_error = None;
                        // Arm two-phase verification: the FIB moved (phase
                        // one); the tunnel's next handshake is phase two.
                        // The applied order is kept for a remedial re-apply.
                        self.verify_switch_at = Some(now_secs);
                        self.armed_order = Some(wanted.clone());
                        self.evidence.verification = Some("pending".to_string());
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
                        // Nothing was applied — no switch to verify.
                        self.verify_switch_at = None;
                        self.armed_order = None;
                        self.evidence.verification = None;
                    }
                }
            }
        }
        self.evidence.active = self.table.active.clone();

        // 5. Two-phase verification: judge the armed switch from the tunnel's
        //    freshest handshake. A `broken` verdict never becomes a *switch*
        //    (route decisions stay with the domain's table); it triggers at
        //    most a cadence-bounded remedial re-apply of the same decided
        //    order — re-pinning the route the kernel should already hold
        //    re-initiates the WireGuard handshake the same switch would have.
        match self.kernel.freshest_handshake_age() {
            Ok(freshest) => {
                self.evidence.freshest_handshake_age_secs = freshest;
                if let Some(switch_at) = self.verify_switch_at {
                    let verdict = meshlet_domain::egress::verify_switch(
                        now_secs.saturating_sub(switch_at),
                        freshest,
                    );
                    self.evidence.verification = Some(verification_label(verdict).to_string());
                    if matches!(verdict, meshlet_domain::egress::SwitchVerification::Broken)
                        && self.last_repair_at.is_none_or(|t| {
                            now_secs.saturating_sub(t) >= EGRESS_REAPPLY_REPAIR_SECS
                        })
                    {
                        let Some(order) = self.armed_order.clone() else {
                            self.evidence.verification = None;
                            return;
                        };
                        match self.kernel.apply_order(&order) {
                            Ok(()) => {
                                // A re-apply is not a decision-layer switch:
                                // `applied_switches` keeps its meaning; the
                                // dedicated counter is the observation.
                                self.evidence.broken_reapplies += 1;
                                self.last_repair_at = Some(now_secs);
                                self.evidence.last_error = None;
                            }
                            Err(e) => {
                                self.evidence.last_error =
                                    Some(format!("egress remedial re-apply failed: {e}"));
                                // Retry next round: the cadence gate only
                                // advances on a successful re-apply. Nothing
                                // follows the verdict match, so an early
                                // exit is equivalent to skipping the rest.
                                self.last_repair_at = None;
                            }
                        }
                    }
                }
            }
            Err(e) => {
                self.evidence.last_error = Some(format!("egress handshake read failed: {e}"));
            }
        }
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
        /// Scripted freshest handshake age (`None` = never handshaken).
        freshest: Mutex<Option<u64>>,
        fail_handshake: Mutex<bool>,
        probed: Mutex<Vec<String>>,
        coexistence: Mutex<Option<CoexistencePolicy>>,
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
                freshest: Mutex::new(Some(10)),
                fail_handshake: Mutex::new(false),
                probed: Mutex::new(Vec::new()),
                coexistence: Mutex::new(None),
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
            self.inner
                .probed
                .lock()
                .unwrap()
                .push(interface.to_string());
            (self.inner.probe_result.lock().unwrap())(interface, gateway)
        }
        fn freshest_handshake_age(&self) -> Result<Option<u64>, meshlet_network::NetworkError> {
            if *self.inner.fail_handshake.lock().unwrap() {
                return Err(meshlet_network::NetworkError::Io(
                    "mock handshake read failure".to_string(),
                ));
            }
            Ok(*self.inner.freshest.lock().unwrap())
        }
        fn update_coexistence(&mut self, policy: CoexistencePolicy) {
            *self.inner.coexistence.lock().unwrap() = Some(policy);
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

    fn manager_with_metered(
        readings: Vec<OutletReading>,
        metered: &[&str],
    ) -> (EgressManager, Arc<Inner>) {
        let (k, inner) = MockKernel::new(readings);
        let m = EgressManager::new(vec!["up1".to_string(), "up2".to_string()], Box::new(k))
            .unwrap()
            .with_metered(metered.iter().map(|s| s.to_string()).collect());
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
    fn broken_verification_reapplies_the_decided_order_without_a_switch() {
        // NET-STAB-09: a broken verdict must never invent a new switch
        // (route selection stays with the domain table) — it re-pins the
        // already-decided order instead.
        let (mut m, inner) = manager(two_outlets());
        *inner.freshest.lock().unwrap() = Some(200);
        m.round_inner(1_000); // bootstrap applied; handshake stale → broken
        let e = m.evidence();
        assert_eq!(e.verification.as_deref(), Some("broken"));
        assert_eq!(e.broken_reapplies, 1);
        assert_eq!(
            e.applied_switches, 1,
            "a remedial re-apply is not a decision-layer switch"
        );
        assert_eq!(
            e.active.as_deref(),
            Some("up1"),
            "the decision layer never changed"
        );
        assert_eq!(
            inner.orders.lock().unwrap().len(),
            2,
            "bootstrap + one remedial re-apply, same order"
        );
        assert_eq!(
            inner.orders.lock().unwrap()[1],
            vec!["up1".to_string(), "up2".to_string()],
            "the re-apply re-pins exactly the decided order"
        );
    }

    #[test]
    fn broken_repair_stops_when_verified_and_is_cadence_gated() {
        let (mut m, inner) = manager(two_outlets());
        // Broken at t=1000 (bootstrap armed at 1000, handshake 200s stale).
        *inner.freshest.lock().unwrap() = Some(200);
        m.round_inner(1_000);
        assert_eq!(m.evidence().broken_reapplies, 1);
        assert_eq!(m.evidence().verification.as_deref(), Some("broken"));

        // Still broken, but inside the repair window: no re-apply storm.
        m.round_inner(1_010);
        m.round_inner(1_020);
        assert_eq!(m.evidence().broken_reapplies, 1, "inside the repair window");
        assert_eq!(m.evidence().verification.as_deref(), Some("broken"));

        // A re-key after the re-apply → verified: the repair loop goes quiet
        // (it only ever reacts to `broken`).
        *inner.freshest.lock().unwrap() = Some(5);
        m.round_inner(1_050);
        assert_eq!(m.evidence().verification.as_deref(), Some("verified"));
        assert_eq!(m.evidence().broken_reapplies, 1);

        // Broken again (the tunnel never re-keys across the flip): exactly one
        // repair once the window has passed, then gated for another window.
        *inner.freshest.lock().unwrap() = Some(500);
        m.round_inner(1_100); // broken again, window passed → one repair
        assert_eq!(m.evidence().broken_reapplies, 2);
        assert_eq!(m.evidence().verification.as_deref(), Some("broken"));
        m.round_inner(1_110); // 10s later → gated
        assert_eq!(m.evidence().broken_reapplies, 2);
        m.round_inner(1_120); // 20s later → still gated
        assert_eq!(m.evidence().broken_reapplies, 2);
    }

    #[test]
    fn failed_remedial_reapply_surfaces_and_retries() {
        // A failed repair never advances the cadence gate: the next round
        // retries the re-apply, and the error is surfaced by name.
        let (mut m, inner) = manager(two_outlets());
        *inner.freshest.lock().unwrap() = Some(200);
        m.round_inner(1_000); // bootstrap applied; handshake stale → broken → repair
        *inner.fail_apply.lock().unwrap() = true;
        m.round_inner(1_100); // still broken; the repair apply fails
        let e = m.evidence();
        assert_eq!(e.broken_reapplies, 1, "the failed repair is not counted");
        assert!(e
            .last_error
            .as_deref()
            .unwrap()
            .contains("remedial re-apply failed"));
        m.round_inner(1_200); // retry — still failing, surfaced again
        let e = m.evidence();
        assert_eq!(e.broken_reapplies, 1);
        assert!(e
            .last_error
            .as_deref()
            .unwrap()
            .contains("remedial re-apply failed"));
    }

    #[test]
    fn metered_backup_is_spent_only_when_the_primary_dies() {
        // NET-STAB-09: the cellular backup must not be activated by anything
        // less than the primary actually dying — the metered link is the
        // emergency lever, not a load-sharing option.
        let (mut m, inner) = manager_with_metered(two_outlets(), &["up2"]);
        m.round_inner(1_000);
        assert_eq!(
            inner.orders.lock().unwrap().as_slice(),
            [vec!["up1".to_string(), "up2".to_string()]],
            "bootstrap keeps the metered backup in its slot"
        );
        let e = m.evidence();
        assert!(!e.outlets[0].metered);
        assert!(e.outlets[1].metered, "the billing class rides the row");

        // Primary dies → the metered link is exactly the lever this is for;
        // the decision surface names the cost event.
        *inner.probe_result.lock().unwrap() =
            Box::new(|iface: &str, _gw: Ipv4Addr| (iface == "up2").then_some(40));
        for t in [2_000u64, 2_050, 2_100] {
            m.round_inner(t);
        }
        let e = m.evidence();
        assert_eq!(e.active.as_deref(), Some("up2"));
        assert_eq!(e.last_decision, "active_down -> up2 [metered]");
    }

    #[test]
    fn metered_primary_is_deferred_while_the_unmetered_backup_is_usable() {
        // The operator put the cellular link first (it is also the failback
        // head), but the unmetered outlet is merely usable: bootstrap must
        // take the unmetered one — metered is only spent once everything
        // unmetered is hard down.
        let (mut m, inner) = manager_with_metered(two_outlets(), &["up1"]);
        m.round_inner(1_000);
        assert_eq!(
            inner.orders.lock().unwrap().as_slice(),
            [vec!["up2".to_string(), "up1".to_string()]],
            "bootstrap activates the unmetered outlet, metered head stays a backup"
        );
        let e = m.evidence();
        assert_eq!(e.active.as_deref(), Some("up2"));
        assert_eq!(e.last_decision, "bootstrap -> up2");
        assert!(e.outlets[0].metered);
        assert!(!e.outlets[1].metered);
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
            fn freshest_handshake_age(&self) -> Result<Option<u64>, meshlet_network::NetworkError> {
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

    #[test]
    fn switch_verifies_once_the_handshake_advances() {
        let (mut m, inner) = manager(two_outlets());
        // Bootstrap at t=1000 applies and arms verification; the freshest
        // handshake (10s) predates the zero-age switch → pending.
        *inner.freshest.lock().unwrap() = Some(10);
        m.round_inner(1_000);
        assert_eq!(m.evidence().verification.as_deref(), Some("pending"));
        // The tunnel re-keys through the new egress: age resets below the
        // (now growing) switch age → verified.
        *inner.freshest.lock().unwrap() = Some(5);
        m.round_inner(1_050);
        let e = m.evidence();
        assert_eq!(e.verification.as_deref(), Some("verified"));
        assert_eq!(e.freshest_handshake_age_secs, Some(5));
    }

    #[test]
    fn stale_handshake_after_switch_breaks_and_never_handshaken_waits_then_breaks() {
        // A stale pre-switch session (age ≥ WG_SESSION_STALE_SECS): no rekey
        // happened across the flip → broken immediately.
        let (mut m, inner) = manager(two_outlets());
        *inner.freshest.lock().unwrap() = Some(200);
        m.round_inner(1_000);
        assert_eq!(m.evidence().verification.as_deref(), Some("broken"));

        // Never-handshaken tunnel: pending inside the window, broken after.
        let (mut m, inner) = manager(two_outlets());
        *inner.freshest.lock().unwrap() = None;
        m.round_inner(1_000);
        assert_eq!(m.evidence().verification.as_deref(), Some("pending"));
        m.round_inner(1_000 + 179);
        assert_eq!(m.evidence().verification.as_deref(), Some("pending"));
        m.round_inner(1_000 + 180);
        assert_eq!(m.evidence().verification.as_deref(), Some("broken"));
    }

    #[test]
    fn pending_while_a_fresh_pre_switch_session_rides() {
        let (mut m, inner) = manager(two_outlets());
        *inner.freshest.lock().unwrap() = Some(60);
        m.round_inner(1_000);
        m.round_inner(1_050); // switch age 50 < handshake age 60 → not yet verified
        assert_eq!(m.evidence().verification.as_deref(), Some("pending"));
    }

    #[test]
    fn failed_apply_disarms_verification_and_read_error_surfaces() {
        // A failed apply leaves nothing to verify: the annotation clears.
        let (mut m, inner) = manager(two_outlets());
        *inner.fail_apply.lock().unwrap() = true;
        m.round_inner(1_000);
        assert_eq!(m.evidence().verification, None);
        *inner.fail_apply.lock().unwrap() = false;
        m.round_inner(1_100); // bootstrap succeeds now
        assert_eq!(m.evidence().verification.as_deref(), Some("pending"));

        // A handshake read failure surfaces by name and keeps the previous
        // annotation (a failed read is not a verdict).
        *inner.fail_handshake.lock().unwrap() = true;
        m.round_inner(1_200);
        let e = m.evidence();
        assert!(
            e.last_error
                .as_deref()
                .unwrap_or_default()
                .contains("handshake read failed"),
            "named error: {:?}",
            e.last_error
        );
        assert_eq!(e.verification.as_deref(), Some("pending"));
    }

    #[test]
    fn yield_mode_never_probes_or_orders_a_proxy_tun() {
        let mut readings = two_outlets();
        readings.push(OutletReading {
            interface: "Meta Tunnel".to_string(),
            gateway: Some("198.18.0.1".parse().unwrap()),
        });
        let (k, inner) = MockKernel::new(readings);
        let mut m = EgressManager::new(vec!["up1".to_string(), "up2".to_string()], Box::new(k))
            .unwrap()
            .with_coexistence(CoexistencePolicy {
                proxy_tun_mode: ProxyTunMode::Yield,
                ..CoexistencePolicy::default()
            });
        m.round_inner(1_000);
        assert_eq!(
            inner.probed.lock().unwrap().as_slice(),
            ["up1", "up2"],
            "the proxy TUN is never probed as a meshlet outlet"
        );
        assert_eq!(
            inner.orders.lock().unwrap().as_slice(),
            [vec!["up1".to_string(), "up2".to_string()]],
            "the proxy TUN is never passed to apply_order"
        );
        let pushed = inner.coexistence.lock().unwrap().clone().unwrap();
        assert_eq!(pushed.protected_interfaces, vec!["Meta Tunnel".to_string()]);
        let ev = m.evidence().coexistence.clone().unwrap();
        assert_eq!(ev.mode, "yield");
        assert_eq!(ev.detected_proxy_tuns, vec!["Meta Tunnel".to_string()]);
    }

    #[test]
    fn pin_mode_collapses_order_and_probing_to_the_pinned_nic() {
        let mut readings = two_outlets();
        readings.push(OutletReading {
            interface: "mihomo".to_string(),
            gateway: Some("198.18.0.1".parse().unwrap()),
        });
        let (k, inner) = MockKernel::new(readings);
        let mut m = EgressManager::new(vec!["up1".to_string(), "up2".to_string()], Box::new(k))
            .unwrap()
            .with_coexistence(CoexistencePolicy {
                proxy_tun_mode: ProxyTunMode::Pin,
                pin_interface: Some("up1".to_string()),
                ..CoexistencePolicy::default()
            });
        m.round_inner(1_000);
        assert_eq!(inner.probed.lock().unwrap().as_slice(), ["up1"]);
        assert_eq!(
            inner.orders.lock().unwrap().as_slice(),
            [vec!["up1".to_string()]]
        );
        let ev = m.evidence().coexistence.clone().unwrap();
        assert_eq!(ev.mode, "pin");
        assert_eq!(ev.pinned_interface.as_deref(), Some("up1"));
    }
}
