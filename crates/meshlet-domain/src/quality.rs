//! Unified direct/relay path quality model and switching policy
//! ([todo NET-STAB-04](../../todo.md)).
//!
//! Both peers of a WireGuard session are evaluated through the **same** pipeline —
//! liveness first, quality second — so relay becomes a first-class path kind instead
//! of a fallback that only appears when direct fails:
//!
//! 1. **Safety/routing constraints stay upstream**: direct promotion still requires
//!    verified handshake plus empty AllowedIPs
//!    ([`crate::p2p::direct_peer_allowed_ips`] / [`crate::p2p::on_probe`]); this
//!    module never overrides a trust or routing decision.
//! 2. **Liveness comes from [crate::health] arbitration** (NET-STAB-06): a path must
//!    arbitrate to [`crate::PathVerdict::Up`] before the policy may switch to it. A
//!    path with missing evidence (unknown) can never be a switch target — *missing
//!    evidence never triggers a switch*.
//! 3. **Quality is this module**: among liveness-eligible paths, probe windows are
//!    scored (`rtt * (1 + loss * LOSS_WEIGHT) + jitter * JITTER_WEIGHT_MS`) and
//!    compared under a hysteresis policy — no single lowest-RTT sample ever switches.
//!
//! Policy gates, in the order they apply:
//!
//! - **Degraded-candidate gate**: a candidate whose window shows
//!   `loss_rate >= SWITCH_TARGET_MAX_LOSS_RATE` is never a voluntary switch target —
//!   a half-broken path must not be promoted onto (mirrors the executor's 20% loss
//!   spike threshold).
//! - **Improvement ratio**: the candidate must beat the current path by
//!   `>= MIN_IMPROVEMENT_RATIO` when leaving direct for relay (relay consumes hub
//!   bandwidth, so the expensive direction needs the bigger margin; near-equal
//!   quality keeps the cheaper direct path). Returning to direct only requires
//!   [`IMPROVEMENT_TO_DIRECT_RATIO`] — any confirmed improvement — because direct is
//!   the cheaper path.
//! - **Continuous confirmation**: the candidate must keep winning
//!   `CONFIRM_ROUNDS` consecutive rounds — one low-RTT sample never switches.
//! - **Cooldown**: after any executed action, voluntary switches are frozen for
//!   `SWITCH_COOLDOWN_SECS`. Safety fallback (current path dead) and rollback bypass
//!   the cooldown — a dead current path must not hold traffic hostage.
//! - **Rollback**: when the current path dies within the switch grace window after
//!   a voluntary switch and the previous path is live again, the policy rolls
//!   **back** once per switch episode instead of bouncing again.
//!
//! Pure functions, no I/O, no clock: the executor samples WireGuard and probes,
//! runs [`crate::arbitrate_path_health`] and [`score_path`] per round and feeds both
//! evaluations plus the round's epoch seconds into
//! [`PathSwitchPolicy::update`]. Agent wiring is deferred (same precedent as
//! [crate::health] / [crate::trust_boundary]: domain primitives land first,
//! executor integration follows in the NET-STAB-01 session).

use crate::health::{arbitrate_path_health, PathSignals, PathVerdict};

/// Minimum improvement ratio for switching **off direct onto relay** (the
/// "cost/ops constraint" of NET-STAB-04). Relay traffic bills through the hub, so
/// the expensive direction must beat direct by this margin to be worth the switch;
/// equal or near-equal quality keeps the cheaper direct path. The reverse
/// direction (relay -> direct) uses [`IMPROVEMENT_TO_DIRECT_RATIO`].
pub const MIN_IMPROVEMENT_RATIO: f64 = 1.3;
/// Improvement ratio for switching back **onto direct**: strictly better is enough
/// (`1.0`). Direct is the cheaper path (no hub bandwidth), so any confirmed
/// improvement wins the session back.
pub const IMPROVEMENT_TO_DIRECT_RATIO: f64 = 1.0;
/// Consecutive rounds the candidate must keep winning before a voluntary switch
/// ("不做单次最低 RTT 切换": one low-RTT sample never switches).
pub const CONFIRM_ROUNDS: u32 = 3;
/// Cooldown after any executed action before another voluntary switch (mirrors the
/// executor's `switch_cooldown_secs` in crates/meshlet-network/src/dial.rs).
pub const SWITCH_COOLDOWN_SECS: u64 = 30;
/// Maximum probe loss a switch candidate may carry and still be targeted: a
/// degraded path (half-broken, matching the executor's 20% loss-spike threshold)
/// is never promoted onto, regardless of its RTT samples.
pub const SWITCH_TARGET_MAX_LOSS_RATE: f64 = 0.2;
/// Loss weight in the effective-ms score: 50% loss triples effective RTT.
const LOSS_WEIGHT: f64 = 4.0;
/// Jitter weight in the effective-ms score: 1 ms of median jitter counts like
/// 1 ms of RTT (sustained jitter therefore loses to a stable path at equal
/// median RTT — "持续抖动不引发切换环").
const JITTER_WEIGHT_MS: f64 = 1.0;

/// Which kind of path a peer connection currently uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    /// The peer is reached through the hub relay.
    Relay,
    /// The peer is reached over the direct overlay path.
    Direct,
}

impl PathKind {
    pub fn as_str(self) -> &'static str {
        match self {
            PathKind::Relay => "relay",
            PathKind::Direct => "direct",
        }
    }

    /// The other path kind.
    pub fn other(self) -> Self {
        match self {
            PathKind::Relay => PathKind::Direct,
            PathKind::Direct => PathKind::Relay,
        }
    }
}

/// Aggregated probe-window quality for one path over one decision round.
///
/// Mirrors the executor's probe window summary (median RTT / median RTT deviation /
/// loss fraction); a window with `samples == 0` or a missing median RTT carries no
/// comparable reading and is treated as "no quality evidence" by [`score_path`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct QualityWindow {
    /// Median RTT of the window's successful probes, in ms. `None` when no probe
    /// in the window succeeded (or the probe tool failed) — there is no RTT to
    /// compare, only the loss rate.
    pub rtt_median_ms: Option<f64>,
    /// Median absolute RTT deviation (jitter) in ms. `None` when unknown.
    pub jitter_ms: Option<f64>,
    /// Fraction of probes lost in `0.0 ..= 1.0`. Windows with no real sample must
    /// pass `samples == 0` instead; a non-finite or out-of-range rate makes the
    /// window unusable.
    pub loss_rate: f64,
    /// Number of probes in the window. `0` means "no window" (carries no
    /// information, like [`crate::health::ProbeEvidence::NotProbed`]).
    pub samples: u32,
}

impl QualityWindow {
    /// A window with no samples: carries no quality information.
    pub fn none() -> Self {
        Self {
            rtt_median_ms: None,
            jitter_ms: None,
            loss_rate: 0.0,
            samples: 0,
        }
    }
}

/// One path's sampled evidence at a decision instant: NET-STAB-06 liveness signals
/// plus the NET-STAB-04 quality window.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PathEvaluation {
    /// Liveness arbitration input (handshake / probe window / traffic counters).
    pub signals: PathSignals,
    /// Quality window input for the scoring model.
    pub quality: QualityWindow,
}

impl PathEvaluation {
    /// The NET-STAB-06 liveness verdict for this path.
    pub fn verdict(&self) -> PathVerdict {
        arbitrate_path_health(&self.signals)
    }
}

/// The comparable quality score of one path (lower effective latency wins).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PathScore {
    /// Effective latency in ms:
    /// `rtt * (1 + loss * LOSS_WEIGHT) + jitter * JITTER_WEIGHT_MS`.
    pub effective_ms: f64,
    /// Median RTT the score was derived from.
    pub rtt_ms: f64,
    /// Loss rate the score was derived from.
    pub loss_rate: f64,
    /// Jitter the score was derived from.
    pub jitter_ms: f64,
}

/// Score one path's quality window. `None` means "no comparable reading": the
/// window is empty (`samples == 0`), has no successful probe (RTT unknown), or
/// carries non-finite/degenerate values. A `None` score can neither win a switch
/// (no reading to promote on) nor be compared against (no ratio to compute) — the
/// path in that state simply holds.
pub fn score_path(e: &PathEvaluation) -> Option<PathScore> {
    let q = &e.quality;
    if q.samples < 1 {
        return None;
    }
    let rtt = q.rtt_median_ms?;
    let usable = |v: f64| v.is_finite() && v >= 0.0;
    if !usable(rtt) || !usable(q.loss_rate) || !(0.0..=1.0).contains(&q.loss_rate) {
        return None;
    }
    let jitter = q.jitter_ms.unwrap_or(0.0);
    if !usable(jitter) {
        return None;
    }
    Some(PathScore {
        effective_ms: rtt * (1.0 + q.loss_rate * LOSS_WEIGHT) + jitter * JITTER_WEIGHT_MS,
        rtt_ms: rtt,
        loss_rate: q.loss_rate,
        jitter_ms: jitter,
    })
}

/// What the switching policy decided for one round.
#[derive(Debug, Clone, PartialEq)]
pub enum PathAction {
    /// Keep the current path.
    Hold,
    /// Switch to the other path after the policy gates passed.
    SwitchTo(PathKind),
    /// Return to the path this session came from (the current path died within
    /// the switch grace window and the previous path is live again).
    RollbackTo(PathKind),
}

impl PathAction {
    /// Stable string form for decision logs (`hold` / `switch:direct` / `rollback:relay`).
    pub fn as_str(&self) -> String {
        match self {
            PathAction::Hold => "hold".to_string(),
            PathAction::SwitchTo(kind) => format!("switch:{}", kind.as_str()),
            PathAction::RollbackTo(kind) => format!("rollback:{}", kind.as_str()),
        }
    }
}

/// One round's decision with its diagnosable reason (gate that held, ratio that
/// won, evidence that fell back).
#[derive(Debug, Clone, PartialEq)]
pub struct QualityDecision {
    /// The action for this round.
    pub action: PathAction,
    /// Why: the deciding gate and its numbers. Feeds the decision log
    /// (agent-decisions.jsonl) so a switch is replayable.
    pub reason: String,
}

/// Stateful direct/relay switching policy over [`PathEvaluation`] pairs.
///
/// Deterministic and pure: same evaluations + same `now_secs` in, same decision
/// out. The caller owns one policy instance per peer and feeds it one round at a
/// time (30s probe cadence in the executor).
#[derive(Debug, Clone, PartialEq)]
pub struct PathSwitchPolicy {
    /// The path kind the session currently uses.
    pub current: PathKind,
    /// The path kind used before the most recent executed action (`None` until
    /// the first one). Rollback only targets this path.
    pub previous: Option<PathKind>,
    /// Set when a rollback was executed for the current switch episode; cleared
    /// by the next voluntary switch. Bounds the episode to one rollback.
    pub rolled_back: bool,
    /// Epoch seconds of the last executed action (cooldown anchor; `None` before
    /// the first one).
    pub last_action_at_secs: Option<u64>,
    /// Consecutive rounds the current candidate has won the improvement
    /// comparison (for decision-log reporting).
    pub streak: u32,
    candidate: Option<PathKind>,
}

impl Default for PathSwitchPolicy {
    fn default() -> Self {
        Self::new(PathKind::Relay)
    }
}

impl PathSwitchPolicy {
    /// Policy for a session that starts on `initial` (relay is the normal start
    /// because direct is not established yet; the caller moves the policy to
    /// [`PathKind::Direct`] only after the handshake-verified promotion).
    pub fn new(initial: PathKind) -> Self {
        Self {
            current: initial,
            previous: None,
            rolled_back: false,
            last_action_at_secs: None,
            candidate: None,
            streak: 0,
        }
    }

    /// Evaluate one decision round and advance the policy state.
    ///
    /// `direct` / `relay` are this peer's sampled evidence for both path kinds;
    /// `now_secs` is the round's epoch seconds (passed in, never read from a
    /// clock — the executor owns time).
    pub fn update(
        &mut self,
        direct: &PathEvaluation,
        relay: &PathEvaluation,
        now_secs: u64,
    ) -> QualityDecision {
        let (cur_eval, other_eval, other_kind) = match self.current {
            PathKind::Direct => (direct, relay, PathKind::Relay),
            PathKind::Relay => (relay, direct, PathKind::Direct),
        };
        let cur_verdict = cur_eval.verdict();
        let other_verdict = other_eval.verdict();

        // Rule 1: the current path is demonstrably dead. Fall back to the other
        // path as soon as it shows live evidence. Bypasses the cooldown — a dead
        // current path must not hold traffic hostage. NET-STAB-06 guarantees
        // "down" requires prior success, so this never fires for a path that
        // never handshook.
        if matches!(cur_verdict, PathVerdict::Down { .. }) {
            if matches!(other_verdict, PathVerdict::Up { .. }) {
                let within_grace = self.within_grace(now_secs);
                let rollback =
                    self.previous == Some(other_kind) && !self.rolled_back && within_grace;
                let (action, reason) = if rollback {
                    (
                        PathAction::RollbackTo(other_kind),
                        format!(
                            "rollback {}->{}: current {} dead ({}) within switch grace {}s; {} live ({}); one rollback per switch episode",
                            self.current.as_str(),
                            other_kind.as_str(),
                            self.current.as_str(),
                            cur_verdict.reason(),
                            now_secs.saturating_sub(self.last_action_at_secs.unwrap_or(now_secs)),
                            other_kind.as_str(),
                            other_verdict.reason(),
                        ),
                    )
                } else {
                    let mut reason = format!(
                        "fallback {}->{}: current {} dead ({}); {} live ({})",
                        self.current.as_str(),
                        other_kind.as_str(),
                        self.current.as_str(),
                        cur_verdict.reason(),
                        other_kind.as_str(),
                        other_verdict.reason(),
                    );
                    if self.previous == Some(other_kind) && !within_grace {
                        reason.push_str(" (outside switch grace, plain fallback)");
                    } else if self.rolled_back && self.previous == Some(other_kind) {
                        reason.push_str(" (rollback already spent this episode)");
                    }
                    (PathAction::SwitchTo(other_kind), reason)
                };
                self.commit(other_kind, now_secs);
                if rollback {
                    self.rolled_back = true;
                }
                return QualityDecision { action, reason };
            }
            // Both paths dead/unknown: hold. Moving to another non-live path is
            // not an action; the last-good plan keeps the interface in place.
            self.reset_streak();
            return QualityDecision {
                action: PathAction::Hold,
                reason: format!(
                    "hold: current {} dead ({}); other {} {} — no live fallback path",
                    self.current.as_str(),
                    cur_verdict.reason(),
                    other_kind.as_str(),
                    other_verdict.reason(),
                ),
            };
        }

        // Rule 2: voluntary improvement switch. Eligibility first — the other
        // path must arbitrate Up (missing evidence never switches).
        if !matches!(other_verdict, PathVerdict::Up { .. }) {
            self.reset_streak();
            return QualityDecision {
                action: PathAction::Hold,
                reason: format!(
                    "hold: candidate {} not eligible ({} — {})",
                    other_kind.as_str(),
                    other_verdict.as_str(),
                    other_verdict.reason(),
                ),
            };
        }
        let Some(other_score) = score_path(other_eval) else {
            self.reset_streak();
            return QualityDecision {
                action: PathAction::Hold,
                reason: format!(
                    "hold: candidate {} live but has no comparable quality reading — cannot compare",
                    other_kind.as_str(),
                ),
            };
        };
        // A degraded candidate is never a voluntary target regardless of RTT.
        if other_score.loss_rate >= SWITCH_TARGET_MAX_LOSS_RATE {
            self.reset_streak();
            return QualityDecision {
                action: PathAction::Hold,
                reason: format!(
                    "hold: candidate {} degraded (loss {}% >= {}%) — never a switch target",
                    other_kind.as_str(),
                    rate_pct(other_score.loss_rate),
                    rate_pct(SWITCH_TARGET_MAX_LOSS_RATE),
                ),
            };
        }
        // The current path needs a comparable reading too, otherwise there is no
        // ratio to beat (the "current path has no window" case: hold, never
        // guess — same semantics as the executor's no-baseline-no-action rule).
        let Some(cur_score) = score_path(cur_eval) else {
            self.reset_streak();
            return QualityDecision {
                action: PathAction::Hold,
                reason: format!(
                    "hold: current {} has no comparable quality reading — cannot compare",
                    self.current.as_str(),
                ),
            };
        };

        // Improvement ratio gate, asymmetric by direction (direct is cheaper).
        let threshold = match other_kind {
            PathKind::Relay => MIN_IMPROVEMENT_RATIO,
            PathKind::Direct => IMPROVEMENT_TO_DIRECT_RATIO,
        };
        let ratio = cur_score.effective_ms / other_score.effective_ms;
        let beats = other_score.effective_ms < cur_score.effective_ms / threshold;
        if !beats {
            self.reset_streak();
            return QualityDecision {
                action: PathAction::Hold,
                reason: format!(
                    "hold: candidate {} {}ms vs current {} {}ms, ratio {:.2} < {:.2} (streak {}/{})",
                    other_kind.as_str(),
                    fmt_ms(other_score.effective_ms),
                    self.current.as_str(),
                    fmt_ms(cur_score.effective_ms),
                    ratio,
                    threshold,
                    self.streak,
                    CONFIRM_ROUNDS,
                ),
            };
        }

        // Continuous confirmation: the candidate must keep winning.
        if self.candidate == Some(other_kind) {
            self.streak += 1;
        } else {
            self.candidate = Some(other_kind);
            self.streak = 1;
        }
        if self.streak < CONFIRM_ROUNDS {
            return QualityDecision {
                action: PathAction::Hold,
                reason: format!(
                    "hold: candidate {} confirmed {}/{} rounds ({}ms vs {}ms, ratio {:.2})",
                    other_kind.as_str(),
                    self.streak,
                    CONFIRM_ROUNDS,
                    fmt_ms(other_score.effective_ms),
                    fmt_ms(cur_score.effective_ms),
                    ratio,
                ),
            };
        }

        // Cooldown after the last executed action.
        if let Some(last) = self.last_action_at_secs {
            let elapsed = now_secs.saturating_sub(last);
            if elapsed < SWITCH_COOLDOWN_SECS {
                return QualityDecision {
                    action: PathAction::Hold,
                    reason: format!(
                        "hold: cooldown {}s remaining after last action",
                        SWITCH_COOLDOWN_SECS - elapsed,
                    ),
                };
            }
        }

        let reason = format!(
            "switch {}->{}: {} {}ms vs current {}ms (ratio {:.2} >= {:.2}) for {} rounds",
            self.current.as_str(),
            other_kind.as_str(),
            other_kind.as_str(),
            fmt_ms(other_score.effective_ms),
            fmt_ms(cur_score.effective_ms),
            ratio,
            threshold,
            self.streak,
        );
        self.commit(other_kind, now_secs);
        self.rolled_back = false;
        QualityDecision {
            action: PathAction::SwitchTo(other_kind),
            reason,
        }
    }

    /// Whether the last executed action happened inside the switch grace window
    /// (same `SWITCH_COOLDOWN_SECS` bound as the executor's rollback grace).
    fn within_grace(&self, now_secs: u64) -> bool {
        match self.last_action_at_secs {
            Some(last) => now_secs.saturating_sub(last) < SWITCH_COOLDOWN_SECS,
            None => false,
        }
    }

    /// Record an executed action and reset the per-round bookkeeping.
    fn commit(&mut self, to: PathKind, now_secs: u64) {
        self.previous = Some(self.current);
        self.current = to;
        self.candidate = None;
        self.streak = 0;
        self.last_action_at_secs = Some(now_secs);
    }

    fn reset_streak(&mut self) {
        self.candidate = None;
        self.streak = 0;
    }
}

/// Percentage form of a loss rate for reason strings.
fn rate_pct(loss_rate: f64) -> String {
    format!("{}%", (loss_rate * 100.0).round() as i64)
}

/// Compact ms formatting for reason strings.
fn fmt_ms(ms: f64) -> String {
    format!("{ms:.1}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::{HandshakeEvidence, PathSignals, ProbeEvidence, TrafficEvidence};
    use crate::p2p::{DIRECT_HEALTH_WINDOW_SECS, DIRECT_PROBE_INTERVAL_SECS};

    /// A path proven live by advancing traffic, with a quality window attached.
    fn live(rtt_ms: f64, jitter_ms: Option<f64>, loss_rate: f64, samples: u32) -> PathEvaluation {
        let mut signals = PathSignals::quiet();
        signals.traffic = TrafficEvidence::Advancing {
            rx_bytes: 4096,
            tx_bytes: 2048,
        };
        PathEvaluation {
            signals,
            quality: QualityWindow {
                rtt_median_ms: Some(rtt_ms),
                jitter_ms,
                loss_rate,
                samples,
            },
        }
    }

    /// A path proven live by a fresh handshake only (probes fine, no app
    /// traffic): its verdict reason names the handshake, not the traffic.
    fn live_quiet(rtt_ms: f64) -> PathEvaluation {
        let mut signals = PathSignals::quiet();
        signals.handshake = HandshakeEvidence::Observed { age_secs: 30 };
        signals.probe = ProbeEvidence::Window {
            loss_rate: 0.0,
            samples: 10,
        };
        signals.traffic = TrafficEvidence::Frozen {
            rx_bytes: 1024,
            tx_bytes: 512,
        };
        PathEvaluation {
            signals,
            quality: QualityWindow {
                rtt_median_ms: Some(rtt_ms),
                jitter_ms: Some(0.0),
                loss_rate: 0.0,
                samples: 10,
            },
        }
    }

    /// A path proven live by handshake only: no probe window at all.
    fn live_no_window() -> PathEvaluation {
        let mut signals = PathSignals::quiet();
        signals.handshake = HandshakeEvidence::Observed { age_secs: 30 };
        signals.traffic = TrafficEvidence::Advancing {
            rx_bytes: 4096,
            tx_bytes: 2048,
        };
        PathEvaluation {
            signals,
            quality: QualityWindow::none(),
        }
    }

    /// A dead path: stale handshake, total probe loss, no traffic (NET-STAB-06
    /// "down" requires prior success — the observed handshake provides it).
    fn dead() -> PathEvaluation {
        let mut signals = PathSignals::quiet();
        signals.handshake = HandshakeEvidence::Observed {
            age_secs: DIRECT_HEALTH_WINDOW_SECS + 60,
        };
        signals.probe = ProbeEvidence::Window {
            loss_rate: 1.0,
            samples: 12,
        };
        signals.traffic = TrafficEvidence::Frozen {
            rx_bytes: 1024,
            tx_bytes: 512,
        };
        PathEvaluation {
            signals,
            quality: QualityWindow {
                rtt_median_ms: None,
                jitter_ms: None,
                loss_rate: 1.0,
                samples: 12,
            },
        }
    }

    /// Run `rounds` rounds of the same pair, returning the last decision.
    fn run(
        policy: &mut PathSwitchPolicy,
        direct: &PathEvaluation,
        relay: &PathEvaluation,
        rounds: u32,
        start: u64,
    ) -> QualityDecision {
        let mut decision = None;
        for i in 0..u64::from(rounds) {
            decision = Some(policy.update(direct, relay, start + i * DIRECT_PROBE_INTERVAL_SECS));
        }
        decision.unwrap()
    }

    #[test]
    fn effective_score_combines_loss_and_jitter() {
        // 20ms, 10% loss, 2ms jitter -> 20 * 1.4 + 2 = 30.0
        let e = live(20.0, Some(2.0), 0.1, 10);
        let score = score_path(&e).expect("comparable window");
        assert!((score.effective_ms - 30.0).abs() < 1e-9);
        assert_eq!(score.rtt_ms, 20.0);
        assert_eq!(score.loss_rate, 0.1);
        assert_eq!(score.jitter_ms, 2.0);
    }

    #[test]
    fn empty_or_unreadable_windows_have_no_score() {
        assert!(score_path(&live_no_window()).is_none());
        let mut e = live(10.0, None, 0.0, 5);
        e.quality.samples = 0;
        assert!(score_path(&e).is_none());
        let mut e = live(10.0, None, 0.0, 5);
        e.quality.rtt_median_ms = None;
        assert!(score_path(&e).is_none());
        let mut e = live(10.0, None, 0.0, 5);
        e.quality.loss_rate = f64::NAN;
        assert!(score_path(&e).is_none());
        let mut e = live(10.0, None, 0.0, 5);
        e.quality.loss_rate = 1.5;
        assert!(score_path(&e).is_none());
        let mut e = live(10.0, Some(-1.0), 0.0, 5);
        e.quality.jitter_ms = Some(-1.0);
        assert!(score_path(&e).is_none());
    }

    #[test]
    fn jitter_weighs_equally_with_rtt_at_equal_median() {
        // Sustained jitter must lose to a stable path at equal median RTT:
        // 25ms/0ms jitter beats 20ms/8ms jitter (20+8=28 > 25).
        let stable = live(25.0, Some(0.0), 0.0, 10);
        let jittery = live(20.0, Some(8.0), 0.0, 10);
        let s = score_path(&stable).unwrap();
        let j = score_path(&jittery).unwrap();
        assert!(s.effective_ms < j.effective_ms);
    }

    /// direct 20ms / relay 10ms: relay is 2x better (>= 1.3) — after
    /// confirmation rounds the policy switches to relay.
    #[test]
    fn materially_better_relay_wins_after_confirmation() {
        let direct = live(20.0, Some(0.0), 0.0, 10);
        let relay = live(10.0, Some(0.0), 0.0, 10);
        let mut policy = PathSwitchPolicy::new(PathKind::Direct);
        // One low-RTT sample never switches: rounds 1-2 hold with a growing streak.
        let d1 = policy.update(&direct, &relay, 100);
        assert_eq!(d1.action, PathAction::Hold);
        assert_eq!(policy.streak, 1);
        let d2 = policy.update(&direct, &relay, 100 + DIRECT_PROBE_INTERVAL_SECS);
        assert_eq!(d2.action, PathAction::Hold);
        assert_eq!(policy.streak, 2);
        let d3 = policy.update(&direct, &relay, 100 + 2 * DIRECT_PROBE_INTERVAL_SECS);
        assert_eq!(d3.action, PathAction::SwitchTo(PathKind::Relay));
        assert_eq!(policy.current, PathKind::Relay);
        assert_eq!(policy.previous, Some(PathKind::Direct));
        assert!(d3.reason.contains("ratio 2.00 >= 1.30"));
    }

    /// The mirror scenario: relay 20ms / direct 10ms — direct only needs to be
    /// strictly better to take the session back.
    #[test]
    fn better_direct_takes_the_session_back_from_relay() {
        let direct = live(10.0, Some(0.0), 0.0, 10);
        let relay = live(20.0, Some(0.0), 0.0, 10);
        let mut policy = PathSwitchPolicy::new(PathKind::Relay);
        let d = run(&mut policy, &direct, &relay, 3, 500);
        assert_eq!(d.action, PathAction::SwitchTo(PathKind::Direct));
        assert_eq!(policy.current, PathKind::Direct);
    }

    /// direct 20ms / relay 19ms: relay is better but not by the 1.3 margin —
    /// cost priority keeps the cheaper direct path.
    #[test]
    fn near_parity_keeps_the_cheaper_direct_path() {
        let direct = live(20.0, Some(0.0), 0.0, 10);
        let relay = live(19.0, Some(0.0), 0.0, 10);
        let mut policy = PathSwitchPolicy::new(PathKind::Direct);
        let d = run(&mut policy, &direct, &relay, 5, 200);
        assert_eq!(d.action, PathAction::Hold);
        assert_eq!(policy.current, PathKind::Direct);
        assert!(d.reason.contains("ratio 1.05 < 1.30"));
    }

    /// A degraded relay (loss >= 20%, matching the executor's loss-spike
    /// threshold) is never selected onto, even with a spectacular single low
    /// RTT sample.
    #[test]
    fn degraded_relay_is_never_a_switch_target() {
        let direct = live(20.0, Some(0.0), 0.0, 10);
        let relay = live(1.0, Some(0.0), 0.9, 3);
        let mut policy = PathSwitchPolicy::new(PathKind::Direct);
        let d = run(&mut policy, &direct, &relay, 5, 300);
        assert_eq!(d.action, PathAction::Hold);
        assert_eq!(policy.current, PathKind::Direct);
        assert!(d.reason.contains("degraded"));
        assert!(d.reason.contains("never a switch target"));
    }

    /// Sustained quality alternation (each round the other path looks better)
    /// must not flip the session: the streak resets whenever the leader changes.
    #[test]
    fn alternating_quality_does_not_flip_flop() {
        let good = live(10.0, Some(0.0), 0.0, 10);
        let bad = live(20.0, Some(0.0), 0.0, 10);
        let mut policy = PathSwitchPolicy::new(PathKind::Direct);
        let mut now = 1000;
        for i in 0..12 {
            // Alternate which side looks better every round, faster than the
            // cooldown: the streak never reaches CONFIRM_ROUNDS.
            let (direct, relay) = if i % 2 == 0 {
                (&good, &bad)
            } else {
                (&bad, &good)
            };
            let d = policy.update(direct, relay, now);
            assert_eq!(d.action, PathAction::Hold, "alternating pair must hold");
            now += 5;
        }
        assert_eq!(policy.current, PathKind::Direct);
    }

    /// A fixed leader switching faster than the cooldown can fire at most one
    /// switch; the cooldown holds the rest (no flip loop).
    #[test]
    fn cooldown_bounds_voluntary_switch_rate() {
        let direct = live(10.0, Some(0.0), 0.0, 10);
        let relay = live(50.0, Some(0.0), 0.0, 10);
        let mut policy = PathSwitchPolicy::new(PathKind::Relay);
        // Round 3: direct confirmed better (10ms vs 50ms) -> switch.
        let d = run(&mut policy, &direct, &relay, 3, 4000);
        assert_eq!(d.action, PathAction::SwitchTo(PathKind::Direct));
        let t0 = 4000 + 2 * DIRECT_PROBE_INTERVAL_SECS;

        // Quality flips to favor relay. Confirmation accrues first ("1/3",
        // "2/3") — one low-RTT sample never switches...
        let direct = live(50.0, Some(0.0), 0.0, 10);
        let relay = live(10.0, Some(0.0), 0.0, 10);
        let d = policy.update(&direct, &relay, t0 + 5);
        assert_eq!(d.action, PathAction::Hold);
        assert!(d.reason.contains("confirmed 1/3"));
        let d = policy.update(&direct, &relay, t0 + 10);
        assert_eq!(d.action, PathAction::Hold);
        assert!(d.reason.contains("confirmed 2/3"));
        // ...then the cooldown holds the confirmed switch until it elapses...
        let d = policy.update(&direct, &relay, t0 + 15);
        assert_eq!(d.action, PathAction::Hold);
        assert!(d.reason.contains("cooldown"));
        let d = policy.update(&direct, &relay, t0 + 25);
        assert_eq!(d.action, PathAction::Hold);
        assert!(d.reason.contains("cooldown"));
        // ...and the switch fires on the first round after the cooldown passes.
        let d = policy.update(&direct, &relay, t0 + 30);
        assert_eq!(d.action, PathAction::SwitchTo(PathKind::Relay));
    }

    /// Missing evidence never switches: a never-handshook direct (unknown under
    /// NET-STAB-06) cannot be promoted onto, relay stays the fallback.
    #[test]
    fn never_handshook_direct_cannot_be_promoted() {
        let direct = PathEvaluation {
            signals: PathSignals::quiet(),
            quality: live(5.0, Some(0.0), 0.0, 10).quality,
        };
        let relay = live(20.0, Some(0.0), 0.0, 10);
        let mut policy = PathSwitchPolicy::new(PathKind::Relay);
        let d = run(&mut policy, &direct, &relay, 5, 700);
        assert_eq!(d.action, PathAction::Hold);
        assert_eq!(policy.current, PathKind::Relay);
        assert!(d.reason.contains("not eligible"));
        assert!(d.reason.contains("unknown"));
    }

    /// A handshake-only live path has no comparable quality reading: it can be a
    /// safety fallback target (proven live) but never a voluntary switch target.
    #[test]
    fn handshake_only_path_is_fallback_not_voluntary_target() {
        let direct = live_no_window();
        let relay = live(20.0, Some(0.0), 0.0, 10);
        // Voluntary direction: direct is live but unreadable — cannot compare.
        let mut policy = PathSwitchPolicy::new(PathKind::Relay);
        let d = run(&mut policy, &direct, &relay, 5, 800);
        assert_eq!(d.action, PathAction::Hold);
        assert!(d.reason.contains("no comparable quality reading"));

        // Safety direction: relay dies, direct is live by handshake — fall back.
        let mut policy = PathSwitchPolicy::new(PathKind::Relay);
        let d = policy.update(&direct, &dead(), 900);
        assert_eq!(d.action, PathAction::SwitchTo(PathKind::Direct));
        assert!(d.reason.contains("fallback"));
    }

    /// The current path without a quality window cannot be left: no ratio to
    /// beat, hold (same semantics as the executor's no-baseline-no-action rule).
    #[test]
    fn current_without_window_holds() {
        let direct = live(10.0, Some(0.0), 0.0, 10);
        let relay = live_no_window();
        let mut policy = PathSwitchPolicy::new(PathKind::Relay);
        let d = run(&mut policy, &direct, &relay, 5, 600);
        assert_eq!(d.action, PathAction::Hold);
        assert!(d
            .reason
            .contains("current relay has no comparable quality reading"));
    }

    /// A dead current path falls back to the live other path immediately
    /// (no confirmation rounds, no cooldown): "失败时 relay 保底".
    #[test]
    fn dead_current_falls_back_to_live_relay() {
        let direct = dead();
        let relay = live_quiet(30.0);
        let mut policy = PathSwitchPolicy::new(PathKind::Direct);
        let d = policy.update(&direct, &relay, 1000);
        assert_eq!(d.action, PathAction::SwitchTo(PathKind::Relay));
        assert_eq!(policy.current, PathKind::Relay);
        assert!(d.reason.contains("fallback"));
        assert!(d.reason.contains("handshake fresh"));
    }

    /// Both paths dead: hold (moving to another dead path is not an action).
    #[test]
    fn both_paths_dead_holds() {
        let mut policy = PathSwitchPolicy::new(PathKind::Direct);
        let d = policy.update(&dead(), &dead(), 1100);
        assert_eq!(d.action, PathAction::Hold);
        assert!(d.reason.contains("no live fallback path"));
    }

    /// After a voluntary switch, the new path dying within the grace window with
    /// the previous path live again rolls back — once per episode.
    #[test]
    fn rollback_within_grace_is_once_per_episode() {
        // t0: direct 20ms vs relay 10ms — relay wins after 3 confirmed rounds.
        let direct_good = live(20.0, Some(0.0), 0.0, 10);
        let relay_good = live(10.0, Some(0.0), 0.0, 10);
        let mut policy = PathSwitchPolicy::new(PathKind::Direct);
        let d = run(&mut policy, &direct_good, &relay_good, 3, 2000);
        assert_eq!(d.action, PathAction::SwitchTo(PathKind::Relay));
        let t0 = 2000 + 2 * DIRECT_PROBE_INTERVAL_SECS;

        // t0+10s: relay dies, direct is live again — roll back within grace.
        let d = policy.update(&direct_good, &dead(), t0 + 10);
        assert_eq!(d.action, PathAction::RollbackTo(PathKind::Direct));
        assert_eq!(policy.current, PathKind::Direct);
        assert!(d.reason.contains("rollback"));
        assert!(d.reason.contains("one rollback per switch episode"));

        // The direct path dies again with relay live: the rollback was spent, so
        // this is a plain fallback (no ping-pong loop).
        let d = policy.update(&dead(), &relay_good, t0 + 15);
        assert_eq!(d.action, PathAction::SwitchTo(PathKind::Relay));
        assert!(d.reason.contains("rollback already spent"));
    }

    /// A fallback outside the grace window (previous path long gone) is a plain
    /// switch, not a rollback.
    #[test]
    fn fallback_outside_grace_is_not_rollback() {
        let direct_good = live(20.0, Some(0.0), 0.0, 10);
        let relay_good = live(10.0, Some(0.0), 0.0, 10);
        let mut policy = PathSwitchPolicy::new(PathKind::Direct);
        let d = run(&mut policy, &direct_good, &relay_good, 3, 3000);
        assert_eq!(d.action, PathAction::SwitchTo(PathKind::Relay));
        let t0 = 3000 + 2 * DIRECT_PROBE_INTERVAL_SECS;

        // Grace window is 30s; at t0+60s the previous path coming back is a
        // plain fallback (the episode is old), not a rollback.
        let d = policy.update(&direct_good, &dead(), t0 + 60);
        assert_eq!(d.action, PathAction::SwitchTo(PathKind::Direct));
        assert!(d.reason.contains("outside switch grace"));
    }

    #[test]
    fn path_kind_strings_and_default_start() {
        assert_eq!(PathKind::Relay.as_str(), "relay");
        assert_eq!(PathKind::Direct.as_str(), "direct");
        assert_eq!(PathKind::Direct.other(), PathKind::Relay);
        assert_eq!(PathKind::Relay.other(), PathKind::Direct);
        let policy = PathSwitchPolicy::default();
        assert_eq!(policy.current, PathKind::Relay);
        assert_eq!(policy.previous, None);
        assert!(!policy.rolled_back);
        assert_eq!(policy.last_action_at_secs, None);
    }

    #[test]
    fn decision_and_action_strings() {
        assert_eq!(PathAction::Hold.as_str(), "hold");
        assert_eq!(
            PathAction::SwitchTo(PathKind::Relay).as_str(),
            "switch:relay"
        );
        assert_eq!(
            PathAction::RollbackTo(PathKind::Direct).as_str(),
            "rollback:direct"
        );
        let d = QualityDecision {
            action: PathAction::Hold,
            reason: "hold: x".to_string(),
        };
        assert_eq!(d.action.as_str(), "hold");
        assert_eq!(d.reason, "hold: x");
    }
}
