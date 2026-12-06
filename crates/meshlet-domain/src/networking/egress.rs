//! Egress active-backup (NET-STAB-09 domain slice): the broadband + cellular /
//! dedicated-line scenario where one host has several **egress outlets** and the
//! mesh keeps exactly one of them active at a time.
//!
//! What lives here (pure, no I/O, no clock — the caller supplies `now_secs`):
//! per-outlet probe health with hysteresis ([`EgressHealth`] thresholds), the
//! priority plan (primary first, backups after — [`ActiveBackupPlan`]), and the
//! switch decision ([`decide_switch`]): static active-backup (hold the primary
//! until it hard-fails) and dynamic failback (return to the primary only after
//! its recovery holds stable), with an anti-flap minimum-switch interval. A
//! plan id can be declared **metered** (cellular / pay-per-byte): selection
//! then spends it only once every unmetered outlet is hard Down.
//!
//! What explicitly does **not** live here:
//! - **No aggregation.** The todo pins this: 主备及动态主备 only, never bonding
//!   several outlets into one pipe. `decide_switch` returns at most one active
//!   outlet, and nothing in this module computes combined bandwidth.
//! - **No route/WireGuard execution.** An outlet switch still has to satisfy the
//!   two wiring constraints the todo names — endpoint route isolation (a target
//!   that entered via outlet A's source address must never leak out of outlet B)
//!   and the WireGuard two-phase validation (apply route, verify handshake before
//!   tearing the old outlet down). Both belong to the executor face in
//!   `apps/agent` / `meshlet-network`; this module only decides *which* outlet is
//!   active and *when* a switch is worth the blip.
//!
//! Health semantics mirror the failure-visibility discipline used elsewhere
//! (NET-STAB-05's "absence of evidence is not evidence of failure"): probes that
//! stop arriving age the outlet to [`EgressHealth::Suspect`], never straight to
//! Down — a dead prober must not fail over the mesh by itself.

/// A failing outlet reaches [`EgressHealth::Down`] only after this many
/// consecutive failed probes. Below the threshold it degrades to Suspect, so one
/// lost probe packet never flips the whole mesh to the backup link.
pub const DOWN_THRESHOLD_FAILS: u32 = 3;

/// A recovering outlet returns to [`EgressHealth::Healthy`] only after this many
/// consecutive successful probes (recovery must be proven, not assumed).
pub const UP_THRESHOLD_SUCCESSES: u32 = 2;

/// Probe-evidence freshness: an outlet whose last probe is older than this ages
/// from whatever it was to Suspect on the next decision (30s probe cadence × 3).
pub const PROBE_STALE_SECS: u64 = 90;

/// Dynamic failback hysteresis: the primary (or any higher-priority outlet) must
/// have held Healthy continuously for this long before the switch decision
/// returns to it. Short flaps do not yank the active outlet back and forth.
pub const FAILBACK_STABLE_SECS: u64 = 60;

/// Anti-flap gate: two switches are at least this far apart **unless** the active
/// outlet is hard Down (a dead outlet switches immediately — staying on it is the
/// worse failure mode).
pub const MIN_SWITCH_INTERVAL_SECS: u64 = 30;

/// Per-outlet health, probe-evidence based.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EgressHealth {
    /// Proven usable (or never yet doubted: a fresh outlet starts here).
    Healthy,
    /// Doubted: some failures below the Down threshold, or evidence gone stale.
    /// Usable in an emergency, never preferred.
    Suspect,
    /// Consecutive failures reached [`DOWN_THRESHOLD_FAILS`] — hard failure.
    Down,
}

/// One egress outlet and its probe evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressOutlet {
    pub id: String,
    pub health: EgressHealth,
    /// The link is cost-metered (cellular / pay-per-byte): selection defers to
    /// every unmetered outlet that is merely *usable* and only takes this one
    /// when no unmetered outlet is better than Down (see
    /// [`EgressTable::unmetered_all_down`]). Set by the operator config, never
    /// by probe evidence.
    pub metered: bool,
    /// Consecutive failed probes (reset by any success).
    pub consecutive_failures: u32,
    /// Consecutive successful probes (reset by any failure).
    pub consecutive_successes: u32,
    /// When `health` last changed (Suspect↔Down↔Healthy transitions).
    pub health_since_secs: u64,
    /// When the last probe of any kind arrived (evidence freshness).
    pub last_probe_at_secs: Option<u64>,
}

impl EgressOutlet {
    pub fn new(id: impl Into<String>, now_secs: u64) -> Self {
        Self {
            id: id.into(),
            health: EgressHealth::Healthy,
            metered: false,
            consecutive_failures: 0,
            consecutive_successes: 0,
            health_since_secs: now_secs,
            last_probe_at_secs: None,
        }
    }

    /// Record one probe outcome. Failures accumulate toward Down; successes
    /// accumulate toward recovery; either resets the other counter, so an
    /// alternating probe stream can never cross a threshold. A success from Down
    /// demotes to Suspect immediately (one real reply is evidence the link
    /// answers) — full recovery to Healthy still needs [`UP_THRESHOLD_SUCCESSES`].
    pub fn record_probe(&mut self, ok: bool, now_secs: u64) {
        self.last_probe_at_secs = Some(now_secs);
        if ok {
            self.consecutive_failures = 0;
            self.consecutive_successes += 1;
            if self.health != EgressHealth::Healthy {
                if self.consecutive_successes >= UP_THRESHOLD_SUCCESSES {
                    self.health = EgressHealth::Healthy;
                    self.health_since_secs = now_secs;
                } else if self.health == EgressHealth::Down {
                    self.health = EgressHealth::Suspect;
                    self.health_since_secs = now_secs;
                }
            }
        } else {
            self.consecutive_successes = 0;
            self.consecutive_failures += 1;
            if self.consecutive_failures >= DOWN_THRESHOLD_FAILS {
                self.health = EgressHealth::Down;
                self.health_since_secs = now_secs;
            } else if self.health == EgressHealth::Healthy {
                self.health = EgressHealth::Suspect;
                self.health_since_secs = now_secs;
            }
        }
    }

    /// Age the outlet toward Suspect when probe evidence went silent (prober
    /// died, clock jump, queue stall). Down is never entered or exited here —
    /// only a real probe result may lift an outlet out of Down, and only real
    /// failures may drop it into Down.
    pub fn age_evidence(&mut self, now_secs: u64) {
        let stale = self
            .last_probe_at_secs
            .is_some_and(|t| now_secs.saturating_sub(t) >= PROBE_STALE_SECS);
        if stale && self.health == EgressHealth::Healthy {
            self.health = EgressHealth::Suspect;
            self.health_since_secs = now_secs;
        }
    }

    /// How long `health` has held unchanged.
    pub fn health_stable_for(&self, now_secs: u64) -> u64 {
        now_secs.saturating_sub(self.health_since_secs)
    }
}

/// Priority plan: the first id is the primary outlet, the rest are backups in
/// failover order. Ids not present in the table are ignored by the decision
/// (the plan may be written before the outlet reports its first probe).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ActiveBackupPlan {
    pub priority: Vec<String>,
}

impl ActiveBackupPlan {
    pub fn new(priority: Vec<String>) -> Self {
        Self { priority }
    }

    /// The primary outlet id, if the plan has one.
    pub fn primary(&self) -> Option<&str> {
        self.priority.first().map(String::as_str)
    }
}

/// The active-backup state: outlet health table, plan, the currently
/// active outlet, and the operator-declared metered set.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EgressTable {
    pub outlets: std::collections::BTreeMap<String, EgressOutlet>,
    pub plan: ActiveBackupPlan,
    pub active: Option<String>,
    /// When `active` last changed (the anti-flap gate anchors on this).
    pub active_since_secs: Option<u64>,
    /// Plan ids the operator declared cost-metered. Kept here (not only as
    /// [`EgressOutlet::metered`] flags) so a configured name carries its
    /// billing class even before the outlet reports its first reading.
    metered: std::collections::BTreeSet<String>,
}

impl EgressTable {
    pub fn new(plan: ActiveBackupPlan) -> Self {
        Self {
            outlets: Default::default(),
            plan,
            active: None,
            active_since_secs: None,
            metered: Default::default(),
        }
    }

    /// Declare the metered set (idempotent; re-applied each manager round).
    /// Flags on already-registered outlets are synced; names registered later
    /// pick the flag up from this set in [`Self::ensure_outlet`].
    pub fn set_metered(&mut self, ids: &[String]) {
        self.metered = ids.iter().cloned().collect();
        for (id, outlet) in &mut self.outlets {
            outlet.metered = self.metered.contains(id);
        }
    }

    /// Register (or keep) an outlet; an existing outlet keeps its health.
    pub fn ensure_outlet(&mut self, id: &str, now_secs: u64) {
        self.outlets
            .entry(id.to_string())
            .or_insert_with(|| EgressOutlet::new(id, now_secs))
            .metered = self.metered.contains(id);
    }

    /// True when every *unmetered* outlet in the plan is hard Down (plan rows
    /// with no registered outlet don't count: they can never be selected).
    /// **Vacuously true when there is no unmetered outlet at all** — that is
    /// the designed semantics, not an accident: an all-metered table has no
    /// cost-free alternative, so the cost constraint is inert and selection
    /// behaves exactly like the pre-metering rules.
    fn unmetered_all_down(&self) -> bool {
        self.plan
            .priority
            .iter()
            .filter_map(|id| self.outlets.get(id))
            .all(|o| o.metered || o.health == EgressHealth::Down)
    }

    /// Is `o` admissible as a selection target right now? A metered outlet is
    /// admissible only once every unmetered outlet is Down — cost is spent
    /// only when the free links are all proven dead.
    fn admissible(&self, o: &EgressOutlet) -> bool {
        !o.metered || self.unmetered_all_down()
    }

    /// Feed one probe result; unknown outlets are registered first.
    pub fn record_probe(&mut self, id: &str, ok: bool, now_secs: u64) {
        self.ensure_outlet(id, now_secs);
        self.outlets.get_mut(id).unwrap().record_probe(ok, now_secs);
    }

    /// Age every outlet's evidence (call once per decision tick).
    fn age_all(&mut self, now_secs: u64) {
        for outlet in self.outlets.values_mut() {
            outlet.age_evidence(now_secs);
        }
    }

    /// First outlet (by plan priority) that is Healthy **and** has held Healthy
    /// for [`FAILBACK_STABLE_SECS`]. Serves the **failback** path only: leaving
    /// a working outlet for a better one must clear the stability window, so a
    /// primary that flapped Healthy five seconds ago cannot yank the mesh back.
    /// Metered outlets are skipped (unless [`Self::admissible`]) so a metered
    /// plan head can never pull the mesh off a working unmetered outlet via
    /// failback.
    fn first_stable_healthy(&self, now_secs: u64) -> Option<&EgressOutlet> {
        self.plan.priority.iter().find_map(|id| {
            self.outlets.get(id).filter(|o| {
                self.admissible(o)
                    && o.health == EgressHealth::Healthy
                    && o.health_stable_for(now_secs) >= FAILBACK_STABLE_SECS
            })
        })
    }

    /// Any usable outlet by plan priority: first Healthy (any stability), else
    /// first Suspect. Serves the **rescue** paths — a hard-down active outlet
    /// must take the best alternative immediately; a freshly recovered primary
    /// is a perfectly good rescue target even though it has not held Healthy
    /// long enough for failback. Freshly registered outlets start Healthy, so
    /// this also covers bootstrap. Metered outlets are skipped while any
    /// unmetered outlet is merely *usable* — including Suspect: "usable in an
    /// emergency" describes exactly the situation the metered link exists for.
    fn first_usable(&self) -> Option<&EgressOutlet> {
        let mut suspect: Option<&EgressOutlet> = None;
        for id in &self.plan.priority {
            if let Some(o) = self.outlets.get(id) {
                if !self.admissible(o) {
                    continue;
                }
                match o.health {
                    EgressHealth::Healthy => return Some(o),
                    EgressHealth::Suspect => suspect = suspect.or(Some(o)),
                    EgressHealth::Down => {}
                }
            }
        }
        suspect
    }

    /// The active-backup switch decision for this tick.
    ///
    /// Rules, in order:
    /// 0. **Cost constraint (both selection helpers)**: metered outlets are
    ///    admissible only once every unmetered outlet in the plan is hard Down
    ///    ([`Self::unmetered_all_down`]; vacuously satisfied on an all-metered
    ///    plan = legacy behavior). A Suspect unmetered outlet still blocks the
    ///    metered one — Suspect means "usable in an emergency", and spending
    ///    the metered link *is* the emergency lever. Recovery off a metered
    ///    active still obeys the normal failback hysteresis (Healthy + stable
    ///    + anti-flap): no extra flap is invented just to save money faster.
    /// 1. Active hard Down → switch to the best alternative immediately
    ///    ([`Self::first_usable`]); no anti-flap wait, no alternative → hold.
    /// 2. No active yet (bootstrap) → activate the first usable outlet, else
    ///    stay unactivated (nothing usable: switching to nothing is not a thing,
    ///    the executor face alarms on this).
    /// 3. Dynamic failback: a **higher-priority** outlet held Healthy for
    ///    [`FAILBACK_STABLE_SECS`] ([`Self::first_stable_healthy`]) and the
    ///    anti-flap gate passes ([`MIN_SWITCH_INTERVAL_SECS`] since the last
    ///    switch) → return to it. Equal-or-lower priority candidates never
    ///    displace the active outlet — there is no quality-based reordering here,
    ///    that is the path layer's job (`quality.rs`), not egress selection.
    /// 4. Otherwise hold.
    pub fn decide_switch(&mut self, now_secs: u64) -> SwitchDecision {
        self.age_all(now_secs);
        let active = self.active.clone();
        let active_health = active
            .as_ref()
            .and_then(|id| self.outlets.get(id))
            .map(|o| o.health);

        let switch = |table: &mut Self, target: &str, reason: SwitchReason| {
            table.active = Some(target.to_string());
            table.active_since_secs = Some(now_secs);
            SwitchDecision::Switch {
                to: target.to_string(),
                reason,
            }
        };

        // 1. Active hard-down: switch away immediately, bypassing anti-flap.
        if active_health == Some(EgressHealth::Down) {
            if let Some(target) = self.first_usable() {
                let id = target.id.clone();
                return switch(self, &id, SwitchReason::ActiveDown);
            }
            return SwitchDecision::Hold;
        }

        // 2. Bootstrap: nothing active yet.
        let Some(active) = active else {
            if let Some(target) = self.first_usable() {
                let id = target.id.clone();
                return switch(self, &id, SwitchReason::Bootstrap);
            }
            return SwitchDecision::Hold;
        };

        // 3. Dynamic failback to a higher-priority stable-Healthy outlet.
        if let Some(c) = self.first_stable_healthy(now_secs) {
            if c.id != active
                && self.plan.priority.iter().position(|p| p == &c.id)
                    < self.plan.priority.iter().position(|p| p == &active)
                && self
                    .active_since_secs
                    .is_some_and(|t| now_secs.saturating_sub(t) >= MIN_SWITCH_INTERVAL_SECS)
            {
                let id = c.id.clone();
                return switch(self, &id, SwitchReason::FailbackStable);
            }
        }

        // 4. Hold: active is Healthy/Suspect and no better stable candidate.
        SwitchDecision::Hold
    }
}

/// Why the decision wants a switch (executor faces log this and pick the right
/// re-validation depth: bootstrap = first apply, ActiveDown = emergency switch
/// while the old route may be unusable, FailbackStable = planned return with the
/// old outlet still working — the two-phase WireGuard validation matters most
/// here, precisely because nothing is broken yet).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchReason {
    /// Nothing was active (first tick after boot).
    Bootstrap,
    /// The active outlet went hard Down.
    ActiveDown,
    /// A higher-priority outlet held Healthy for [`FAILBACK_STABLE_SECS`].
    FailbackStable,
}

/// Outcome of one decision tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwitchDecision {
    /// Keep the current active outlet (or keep nothing active).
    Hold,
    /// Activate this outlet for the given reason.
    Switch { to: String, reason: SwitchReason },
}

/// How long WireGuard tolerates a missing handshake before the session is
/// dead (the kernel discards session keys after 3 minutes without a
/// successful rekey). This is the deadline that turns "no handshake since
/// the switch" from pending into broken.
pub const WG_SESSION_STALE_SECS: u64 = 180;

/// Two-phase verification state for one applied switch. Phase one is the
/// route layer (the FIB moved — the executor's read-back gate); phase two is
/// the tunnel itself: a WireGuard handshake completing *after* the switch is
/// the only proof the new egress actually carries the overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchVerification {
    /// No post-switch handshake yet, and the pre-switch session is still
    /// inside its freshness window — the tunnel may simply be riding the old
    /// session without having needed a rekey, which proves nothing either way.
    Pending,
    /// The freshest handshake is newer than the switch: the tunnel re-keyed
    /// through the new egress. Monotone — once verified, always verified (the
    /// handshake age and the switch age grow at the same rate).
    Verified,
    /// No peer handshake has advanced within [`WG_SESSION_STALE_SECS`] of the
    /// switch — WireGuard re-keys continuously under keepalive traffic, so a
    /// session that never re-keyed across the window did not survive the
    /// switch on this egress. On a tunnel without persistent keepalive and
    /// idle traffic this can fire without the path actually being broken;
    /// consumers treat it as observation, not alarm.
    Broken,
}

/// Judge one applied switch from handshake ages. `switch_age_secs` is how
/// long ago the route flip was applied; `freshest_handshake_age_secs` is the
/// smallest age across the tunnel's peers (`None` = no peer has ever
/// handshaken). Pure function; the caller reads the ages each round and
/// applies this. Precedence:
///
/// 1. a handshake **strictly newer** than the switch (`age < switch_age`)
///    verifies, even if that handshake has since gone stale — it proved the
///    path once, and later staleness is the tunnel's own lifecycle;
/// 2. otherwise a handshake at or beyond [`WG_SESSION_STALE_SECS`], or no
///    handshake ever once the window has passed, breaks;
/// 3. anything else is pending.
pub fn verify_switch(
    switch_age_secs: u64,
    freshest_handshake_age_secs: Option<u64>,
) -> SwitchVerification {
    match freshest_handshake_age_secs {
        Some(age) if age < switch_age_secs => SwitchVerification::Verified,
        Some(age) if age >= WG_SESSION_STALE_SECS => SwitchVerification::Broken,
        None if switch_age_secs >= WG_SESSION_STALE_SECS => SwitchVerification::Broken,
        _ => SwitchVerification::Pending,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(primary: &str, backups: &[&str]) -> ActiveBackupPlan {
        ActiveBackupPlan::new(
            std::iter::once(primary.to_string())
                .chain(backups.iter().map(|s| s.to_string()))
                .collect(),
        )
    }

    fn table_with(primary: &str, backups: &[&str]) -> EgressTable {
        let mut t = EgressTable::new(plan(primary, backups));
        let now = 1_000;
        for id in t.plan.priority.clone() {
            t.ensure_outlet(&id, now);
        }
        t
    }

    #[test]
    fn health_thresholds_degrade_and_recover_with_hysteresis() {
        let mut o = EgressOutlet::new("wan", 0);
        o.record_probe(false, 10);
        assert_eq!(o.health, EgressHealth::Suspect);
        o.record_probe(false, 20);
        assert_eq!(o.health, EgressHealth::Suspect); // below DOWN_THRESHOLD_FAILS
        o.record_probe(false, 30);
        assert_eq!(o.health, EgressHealth::Down); // 3 consecutive fails

        // One success is not recovery (UP_THRESHOLD_SUCCESSES = 2).
        o.record_probe(true, 40);
        assert_eq!(o.health, EgressHealth::Suspect);
        o.record_probe(true, 50);
        assert_eq!(o.health, EgressHealth::Healthy);
        assert_eq!(o.health_since_secs, 50);

        // Alternating probes never cross a threshold (counters reset each other).
        let mut o = EgressOutlet::new("lte", 0);
        for t in [0, 10, 20, 30, 40, 50] {
            o.record_probe(t % 20 == 0, t);
        }
        assert_ne!(o.health, EgressHealth::Down);
    }

    #[test]
    fn stale_probe_evidence_ages_healthy_to_suspect_only() {
        let mut o = EgressOutlet::new("wan", 0);
        o.record_probe(true, 0);
        assert_eq!(o.health, EgressHealth::Healthy);
        o.age_evidence(PROBE_STALE_SECS); // exactly at the boundary: stale
        assert_eq!(o.health, EgressHealth::Suspect);

        // Staleness never lifts Down, and never *reaches* Down.
        let mut o = EgressOutlet::new("wan", 0);
        o.record_probe(false, 0);
        o.record_probe(false, 1);
        o.record_probe(false, 2);
        assert_eq!(o.health, EgressHealth::Down);
        o.age_evidence(10_000);
        assert_eq!(o.health, EgressHealth::Down);

        // A never-probed outlet has no evidence to age (fresh = trusted).
        let mut o = EgressOutlet::new("lte", 0);
        o.age_evidence(100_000);
        assert_eq!(o.health, EgressHealth::Healthy);
    }

    #[test]
    fn bootstrap_activates_primary_when_healthy() {
        let mut t = table_with("wan", &["lte"]);
        let d = t.decide_switch(1_000);
        assert_eq!(
            d,
            SwitchDecision::Switch {
                to: "wan".into(),
                reason: SwitchReason::Bootstrap
            }
        );
        assert_eq!(t.active.as_deref(), Some("wan"));
    }

    #[test]
    fn primary_hard_down_fails_over_to_backup_immediately() {
        let mut t = table_with("wan", &["lte"]);
        t.decide_switch(1_000); // bootstrap wan
        for tick in [2_000, 2_010, 2_020] {
            t.record_probe("wan", false, tick);
        }
        assert_eq!(t.outlets["wan"].health, EgressHealth::Down);
        let d = t.decide_switch(2_030);
        assert_eq!(
            d,
            SwitchDecision::Switch {
                to: "lte".into(),
                reason: SwitchReason::ActiveDown
            }
        );
        assert_eq!(t.active.as_deref(), Some("lte"));
    }

    #[test]
    fn suspect_primary_does_not_fail_over() {
        // One lost probe = Suspect: usable, not switched away from.
        let mut t = table_with("wan", &["lte"]);
        t.decide_switch(1_000);
        t.record_probe("wan", false, 2_000);
        let d = t.decide_switch(2_010);
        assert_eq!(d, SwitchDecision::Hold);
        assert_eq!(t.active.as_deref(), Some("wan"));
    }

    #[test]
    fn no_usable_outlet_holds_instead_of_switching_to_nothing() {
        let mut t = table_with("wan", &["lte"]);
        t.decide_switch(1_000);
        for id in ["wan", "lte"] {
            for tick in 0..u64::from(DOWN_THRESHOLD_FAILS) {
                t.record_probe(id, false, 2_000 + tick);
            }
        }
        let d = t.decide_switch(3_000);
        // wan is Down, lte just reached Down: no alternative → hold the dead one
        // (switching to nothing is not a decision this layer makes).
        assert_eq!(d, SwitchDecision::Hold);
        assert_eq!(t.active.as_deref(), Some("wan"));
    }

    #[test]
    fn failback_waits_for_primary_stability_window() {
        let mut t = table_with("wan", &["lte"]);
        t.decide_switch(1_000); // active = wan
                                // wan hard-downs, failover to lte.
        for tick in [2_000, 2_010, 2_020] {
            t.record_probe("wan", false, tick);
        }
        t.decide_switch(2_030); // active = lte

        // Primary recovers at 3_000: Healthy at 3_010 (2 successes).
        t.record_probe("wan", true, 3_000);
        t.record_probe("wan", true, 3_010);
        assert_eq!(t.outlets["wan"].health, EgressHealth::Healthy);

        // Still inside FAILBACK_STABLE_SECS: no failback yet.
        let d = t.decide_switch(3_050);
        assert_eq!(d, SwitchDecision::Hold);
        assert_eq!(t.active.as_deref(), Some("lte"));

        // stability held since 3_010; failback allowed at 3_070.
        let d = t.decide_switch(3_070);
        assert_eq!(
            d,
            SwitchDecision::Switch {
                to: "wan".into(),
                reason: SwitchReason::FailbackStable
            }
        );
        assert_eq!(t.active.as_deref(), Some("wan"));
    }

    #[test]
    fn primary_flap_resets_failback_window() {
        let mut t = table_with("wan", &["lte"]);
        t.decide_switch(1_000);
        for tick in [2_000, 2_010, 2_020] {
            t.record_probe("wan", false, tick);
        }
        t.decide_switch(2_030); // active = lte
        t.record_probe("wan", true, 3_000);
        t.record_probe("wan", true, 3_010); // Healthy since 3_010

        // Healthy through 3_060, then one failure at 3_070 → Suspect: window resets.
        t.decide_switch(3_060);
        t.record_probe("wan", false, 3_070);
        t.record_probe("wan", true, 3_080);
        t.record_probe("wan", true, 3_090); // Healthy again since 3_090
        let d = t.decide_switch(3_100);
        assert_eq!(d, SwitchDecision::Hold); // far inside the new window
        assert_eq!(t.active.as_deref(), Some("lte"));
    }

    #[test]
    fn anti_flap_gate_defers_failback_right_after_a_switch() {
        // Failback needs MIN_SWITCH_INTERVAL_SECS since the *last switch*, not
        // since the primary recovered — the two gates are independent.
        let mut t = table_with("wan", &["lte"]);
        t.decide_switch(1_000);
        // wan degrades to Suspect → stays active (suspect_primary_does_not_fail_over).
        // Bootstrap lte as stable-healthy long before: it becomes a stable candidate.
        for tick in 0..u64::from(UP_THRESHOLD_SUCCESSES) {
            t.record_probe("lte", true, 100 + tick * 10);
        }
        // Force wan down and back up quickly, landing the switch just now.
        for tick in [2_000, 2_010, 2_020] {
            t.record_probe("wan", false, tick);
        }
        let d = t.decide_switch(2_030); // active = lte (ActiveDown), active_since=2030
        assert!(matches!(d, SwitchDecision::Switch { .. }));
        // wan recovers instantly and holds Healthy far beyond FAILBACK_STABLE_SECS.
        for tick in [2_040, 2_050, 2_100, 3_000] {
            t.record_probe("wan", true, tick);
        }
        assert_eq!(t.outlets["wan"].health, EgressHealth::Healthy);
        // 3_060: stability window (2_040 + 60) passed, but only 30s... exactly at
        // the gate: 2_030 + 30 = 2_060 < 3_060 actually passes. Use an earlier tick.
        let d = t.decide_switch(2_055);
        assert_eq!(d, SwitchDecision::Hold); // 25s since switch < MIN_SWITCH_INTERVAL_SECS
        let d = t.decide_switch(3_060);
        assert!(matches!(
            d,
            SwitchDecision::Switch {
                reason: SwitchReason::FailbackStable,
                ..
            }
        ));
    }

    #[test]
    fn lower_priority_backup_never_displaces_active() {
        // lte active and healthy; wan (primary) is Down. lte must hold even
        // though it is "stable" — failback is priority-ordered, not quality-ordered.
        let mut t = table_with("wan", &["lte"]);
        t.decide_switch(1_000);
        for tick in [2_000, 2_010, 2_020] {
            t.record_probe("wan", false, tick);
        }
        t.decide_switch(2_030); // active = lte
        for tick in [2_100, 2_110, 3_000, 5_000] {
            t.record_probe("lte", true, tick);
        }
        let d = t.decide_switch(5_010);
        assert_eq!(d, SwitchDecision::Hold); // wan still Down: no candidate above lte
        assert_eq!(t.active.as_deref(), Some("lte"));
    }

    #[test]
    fn silent_plan_row_counts_as_fresh_and_out_of_plan_ids_never_selected() {
        // ghost-lte sits in the plan but has never probed: `ensure_outlet`
        // started it Healthy — a silent outlet is a fresh outlet (the same
        // discipline as post-boot before the first probe lands).
        let mut t = table_with("wan", &["ghost-lte"]);
        t.decide_switch(1_000); // bootstrap wan
        for tick in [2_000, 2_010, 2_020] {
            t.record_probe("wan", false, tick);
        }
        // A probed id outside the plan lands in the table (evidence is kept)
        // but selection iterates the plan only: rogue can never become active.
        t.record_probe("rogue", true, 2_025);
        let d = t.decide_switch(2_030);
        assert_eq!(
            d,
            SwitchDecision::Switch {
                to: "ghost-lte".into(),
                reason: SwitchReason::ActiveDown
            }
        );
        assert_eq!(t.active.as_deref(), Some("ghost-lte"));

        // rogue keeps probing fine; the (now Suspect) active still holds —
        // an out-of-plan outlet never displaces anything, and Suspect holds.
        for tick in [2_100, 2_200, 5_000] {
            t.record_probe("rogue", true, tick);
        }
        t.record_probe("ghost-lte", false, 2_100);
        let d = t.decide_switch(5_010);
        assert_eq!(d, SwitchDecision::Hold);
        assert_eq!(t.active.as_deref(), Some("ghost-lte"));
    }

    #[test]
    fn metered_outlet_is_skipped_while_an_unmetered_one_is_usable() {
        // Cellular first in the plan (the operator wanted it as fallback, the
        // order field is also the failback priority): the unmetered wan must
        // win bootstrap even from slot 2.
        let mut t = table_with("lte", &["wan"]);
        t.set_metered(&["lte".to_string()]);
        let d = t.decide_switch(1_000);
        assert_eq!(
            d,
            SwitchDecision::Switch {
                to: "wan".into(),
                reason: SwitchReason::Bootstrap
            }
        );
        assert_eq!(t.active.as_deref(), Some("wan"));
        assert!(t.outlets["lte"].metered, "the flag rides ensure_outlet");

        // A metered plan head never yanks the unmetered active via failback:
        // lte holds stable-Healthy forever, wan stays Healthy — hold.
        let d = t.decide_switch(5_000);
        assert_eq!(d, SwitchDecision::Hold);
        assert_eq!(t.active.as_deref(), Some("wan"));
    }

    #[test]
    fn metered_outlet_is_the_last_resort_once_unmetered_all_down() {
        let mut t = table_with("wan", &["lte"]);
        t.set_metered(&["lte".to_string()]);
        t.decide_switch(1_000); // bootstrap wan
        for tick in [2_000, 2_010, 2_020] {
            t.record_probe("wan", false, tick);
        }
        // wan hard Down, lte Healthy-but-metered: the metered link is exactly
        // the emergency lever this situation exists for.
        let d = t.decide_switch(2_030);
        assert_eq!(
            d,
            SwitchDecision::Switch {
                to: "lte".into(),
                reason: SwitchReason::ActiveDown
            }
        );
        assert_eq!(t.active.as_deref(), Some("lte"));
    }

    #[test]
    fn unmetered_recovery_pulls_the_mesh_off_the_metered_link_with_hysteresis() {
        let mut t = table_with("wan", &["lte"]);
        t.set_metered(&["lte".to_string()]);
        t.decide_switch(1_000);
        for tick in [2_000, 2_010, 2_020] {
            t.record_probe("wan", false, tick);
        }
        t.decide_switch(2_030); // active = lte (metered)

        // wan recovers: Healthy since 3_010 (2 successes).
        t.record_probe("wan", true, 3_000);
        t.record_probe("wan", true, 3_010);
        // Inside the stability window the mesh stays on metered — the normal
        // failback hysteresis applies, no money-saving shortcut.
        let d = t.decide_switch(3_050);
        assert_eq!(d, SwitchDecision::Hold);
        assert_eq!(t.active.as_deref(), Some("lte"));

        // Window clears: failback off the costly link.
        let d = t.decide_switch(3_070);
        assert_eq!(
            d,
            SwitchDecision::Switch {
                to: "wan".into(),
                reason: SwitchReason::FailbackStable
            }
        );
        assert_eq!(t.active.as_deref(), Some("wan"));
    }

    #[test]
    fn suspect_unmetered_still_blocks_the_metered_link() {
        // Suspect = "usable in an emergency": the mesh degrades to the suspect
        // unmetered outlet instead of spending the metered one.
        let mut t = table_with("lte", &["wan"]);
        t.set_metered(&["lte".to_string()]);
        t.record_probe("wan", false, 900);
        let d = t.decide_switch(1_000);
        assert_eq!(
            d,
            SwitchDecision::Switch {
                to: "wan".into(),
                reason: SwitchReason::Bootstrap
            }
        );
        assert_eq!(t.active.as_deref(), Some("wan"));
        assert_eq!(t.outlets["wan"].health, EgressHealth::Suspect);
    }

    #[test]
    fn all_metered_table_behaves_like_legacy() {
        // No unmetered outlet exists: the cost constraint is inert (vacuous
        // truth is the designed semantics) — plain priority order.
        let mut t = table_with("wan", &["lte"]);
        t.set_metered(&["wan".to_string(), "lte".to_string()]);
        let d = t.decide_switch(1_000);
        assert_eq!(
            d,
            SwitchDecision::Switch {
                to: "wan".into(),
                reason: SwitchReason::Bootstrap
            }
        );
        for tick in [2_000, 2_010, 2_020] {
            t.record_probe("wan", false, tick);
        }
        let d = t.decide_switch(2_030);
        assert!(matches!(
            d,
            SwitchDecision::Switch {
                to,
                reason: SwitchReason::ActiveDown
            } if to == "lte"
        ));
    }

    #[test]
    fn no_aggregation_surface_exists() {
        // The todo's red line: no outlet aggregation. The only multi-outlet
        // output this module can produce is a single switch target; the table
        // exposes exactly one active id at any time.
        let mut t = table_with("wan", &["lte", "spare"]);
        t.decide_switch(1_000);
        t.record_probe("lte", true, 1_100);
        t.record_probe("spare", true, 1_100);
        let d = t.decide_switch(2_000);
        assert_eq!(d, SwitchDecision::Hold); // two healthy backups ≠ merge; active stays primary
        assert_eq!(t.active.as_deref(), Some("wan"));
    }

    #[test]
    fn switch_verification_judges_handshake_against_the_switch() {
        // Right after the flip nothing can be verified yet (the freshest
        // handshake, however young, is older than a zero-age switch).
        assert_eq!(verify_switch(0, Some(0)), SwitchVerification::Pending);
        // A pre-switch session inside its freshness window stays pending —
        // riding the old session is not proof the new path carries traffic.
        assert_eq!(verify_switch(50, Some(60)), SwitchVerification::Pending);
        // Handshake completed after the switch → verified…
        assert_eq!(verify_switch(50, Some(5)), SwitchVerification::Verified);
        // …and monotone: both ages grow together, so it stays verified even
        // once that handshake has itself gone stale.
        assert_eq!(verify_switch(400, Some(200)), SwitchVerification::Verified);
        // Same-second boundary reads as pre-switch (strict <).
        assert_eq!(verify_switch(50, Some(50)), SwitchVerification::Pending);
        // No rekey inside the freshness window → broken…
        assert_eq!(verify_switch(200, Some(200)), SwitchVerification::Broken);
        assert_eq!(verify_switch(50, Some(180)), SwitchVerification::Broken);
        // …including never-handshaken tunnels once the window has passed.
        assert_eq!(verify_switch(100, None), SwitchVerification::Pending);
        assert_eq!(verify_switch(180, None), SwitchVerification::Broken);
    }
}
