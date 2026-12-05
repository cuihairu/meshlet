//! NET-STAB-04: shadow-mode wiring of the domain direct/relay switching policy.
//!
//! [`meshlet_domain::PathSwitchPolicy`] decides direct/relay switches from a
//! pair of [`PathEvaluation`]s. This module is its per-peer home in the agent:
//! one policy instance per managed peer, fed once per direct reconcile round
//! with that round's real readings. **Shadow only** — the resulting decision
//! is appended to the decision journal (`agent-decisions.jsonl`, action
//! `shadow`) and nothing else. Zero new switch sources: the executor's own
//! gates (recovery gate, backoff, SEL-002/003) stay the only actors, and any
//! flip they cause surfaces here as a **resync** — the policy is rebuilt from
//! the manager's actual link state, never allowed to contradict reality.
//!
//! Evidence honesty mirrors the SLO collector's path rows:
//!
//! - The **direct path** carries what this round actually read: the issued
//!   face's probe window (active endpoint for verified links, the recorded
//!   pending endpoint for `direct_pending` — its peer entry exists and that
//!   face is probed), the peer's handshake age and overlay counters. While
//!   riding relay there is no peer entry (removed on demote) and no issued
//!   face — the readings are `Never`/`NotProbed`/`NoCounters`, the health
//!   model answers `Unknown`, and `Unknown` never switches. The shadow log
//!   names that evidence gap per round instead of pretending a switchable
//!   comparison exists.
//! - The **relay path** carries a live reading only while the session rides
//!   it (the overlay VIP ping rides the active path, so in relay state that
//!   outcome IS the relay path's measurement — see [`crate::relay_quality`]);
//!   in direct state there is no relay measurement this round (a stale
//!   direct-era window is not a live measurement) and the evaluation is
//!   quiet.

use std::collections::BTreeMap;

use meshlet_domain::{
    HandshakeEvidence, PathEvaluation, PathKind, PathSignals, PathSwitchPolicy, ProbeEvidence,
    QualityDecision, QualityWindow, TrafficEvidence,
};
use meshlet_network::probe::ProbeWindow;

/// One shadow round's outcome: the domain policy's decision plus whether the
/// home had to resync to an externally-caused link flip this round.
pub struct ShadowDecision {
    /// What the policy decided (hold / switch / rollback — never acted on).
    pub decision: QualityDecision,
    /// `true` = the policy's current path disagreed with the manager's actual
    /// link state (an executor demote/promote, a hand-run `wg set`, a ledger
    /// restart) and was rebuilt from the actual state before this update.
    pub resynced: bool,
}

/// Per-peer home of [`PathSwitchPolicy`] instances (one per managed peer),
/// advanced one shadow round at a time.
pub struct ShadowPathPolicies {
    policies: BTreeMap<String, PathSwitchPolicy>,
}

impl Default for ShadowPathPolicies {
    fn default() -> Self {
        Self::new()
    }
}

impl ShadowPathPolicies {
    pub fn new() -> Self {
        Self {
            policies: BTreeMap::new(),
        }
    }

    /// Drop policies of peers no longer managed (mirrors
    /// [`crate::relay_quality::RelayQualityWindows::retain`]).
    pub fn retain(&mut self, live: &[String]) {
        self.policies
            .retain(|key, _| live.iter().any(|live_key| live_key == key));
    }

    /// Advance one peer's shadow round. `actual` is the manager's link state
    /// for this peer (`Direct` for verified links; `Relay` for relay AND
    /// `direct_pending` — a pending peer carries no AllowedIPs yet, its
    /// traffic still rides the hub route). A policy that starts fresh, or
    /// whose current path disagrees with `actual`, is (re)built from
    /// `actual` and reports `resynced`.
    pub fn evaluate(
        &mut self,
        public_key: &str,
        actual: PathKind,
        direct: &PathEvaluation,
        relay: &PathEvaluation,
        now_secs: u64,
    ) -> ShadowDecision {
        let policy = self
            .policies
            .entry(public_key.to_string())
            .or_insert_with(|| PathSwitchPolicy::new(actual));
        let resynced = if policy.current != actual {
            *policy = PathSwitchPolicy::new(actual);
            true
        } else {
            false
        };
        let decision = policy.update(direct, relay, now_secs);
        ShadowDecision { decision, resynced }
    }
}

/// The direct-path evaluation for one round, from readings that actually
/// exist. `link_state` is the manager's status string (`direct` /
/// `direct_pending` / `relay`); a verified link whose handshake reading is
/// missing is `Unreadable` (an established link lost its reading), a pending
/// link without one simply never handshook (`Never`).
pub fn direct_evaluation(
    link_state: &str,
    handshake_age_secs: Option<u64>,
    probe: ProbeEvidence,
    traffic: TrafficEvidence,
    quality: QualityWindow,
    control_plane_online: Option<bool>,
    underlay_changed: bool,
) -> PathEvaluation {
    let mut signals = PathSignals::quiet();
    signals.handshake = match handshake_age_secs {
        Some(age_secs) => HandshakeEvidence::Observed { age_secs },
        None if link_state == "direct" => HandshakeEvidence::Unreadable,
        None => HandshakeEvidence::Never,
    };
    signals.probe = probe;
    signals.traffic = traffic;
    signals.control_plane_online = control_plane_online;
    signals.underlay_changed = underlay_changed;
    PathEvaluation { signals, quality }
}

/// The relay-path evaluation for one round. While the session rides relay
/// (`riding = true`), the overlay probe outcome window passed in IS the relay
/// path's measurement (handshake/counters have no peer entry to read); in
/// direct state there is no live relay measurement this round — the window
/// is ignored and the evaluation stays quiet (missing evidence, never a
/// fabricated reading).
pub fn relay_evaluation(
    riding: bool,
    window: Option<&ProbeWindow>,
    control_plane_online: Option<bool>,
    underlay_changed: bool,
) -> PathEvaluation {
    let mut signals = PathSignals::quiet();
    let quality = match window.filter(|w| !w.is_empty()).filter(|_| riding) {
        Some(w) => {
            signals.probe = ProbeEvidence::Window {
                loss_rate: w.loss_rate(),
                samples: w.samples().len() as u32,
            };
            quality_window(w)
        }
        None => QualityWindow::none(),
    };
    signals.control_plane_online = control_plane_online;
    signals.underlay_changed = underlay_changed;
    PathEvaluation { signals, quality }
}

/// The comparable quality window of one probe window (mirrors the SLO
/// collector's mapping; an empty window stays `none`).
pub fn quality_window(w: &ProbeWindow) -> QualityWindow {
    QualityWindow {
        rtt_median_ms: w.rtt_ms().map(|ms| ms as f64),
        jitter_ms: w.jitter_ms(),
        loss_rate: w.loss_rate(),
        samples: w.samples().len() as u32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshlet_domain::{PathAction, CONFIRM_ROUNDS};

    /// A live path (fresh handshake + probe window + advancing traffic) with
    /// a quality window attached.
    fn live(rtt_ms: f64) -> PathEvaluation {
        let mut signals = PathSignals::quiet();
        signals.handshake = HandshakeEvidence::Observed { age_secs: 30 };
        signals.probe = ProbeEvidence::Window {
            loss_rate: 0.0,
            samples: 10,
        };
        signals.traffic = TrafficEvidence::Advancing {
            rx_bytes: 4096,
            tx_bytes: 2048,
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

    /// A path with no evidence at all: the health model answers Unknown.
    fn blind() -> PathEvaluation {
        PathEvaluation {
            signals: PathSignals::quiet(),
            quality: QualityWindow::none(),
        }
    }

    #[test]
    fn confirmation_builds_and_an_external_flip_resets_it() {
        let mut home = ShadowPathPolicies::new();

        // Riding direct, relay is eligible and 3x better: the streak builds
        // (the log shows the confirming holds; acting is the caller's choice
        // and the caller only logs).
        for (at, streak) in [(1000u64, 1), (1030, 2)] {
            let shadow = home.evaluate("peer-a", PathKind::Direct, &live(60.0), &live(20.0), at);
            assert!(!shadow.resynced);
            assert_eq!(shadow.decision.action, PathAction::Hold);
            assert!(shadow
                .decision
                .reason
                .contains(&format!("confirmed {streak}/{CONFIRM_ROUNDS}")));
        }

        // The executor demoted meanwhile: the home resyncs to relay; the
        // fresh policy starts over and direct at 60ms does not beat relay at
        // 20ms (no confirmation, a plain ratio hold).
        let resync = home.evaluate("peer-a", PathKind::Relay, &live(60.0), &live(20.0), 1060);
        assert!(resync.resynced, "the flip came from outside the policy");
        assert_eq!(resync.decision.action, PathAction::Hold);
        assert!(resync.decision.reason.contains("ratio"));

        // Direct improves: from relay, any confirmed improvement wins, and on
        // the CONFIRM_ROUNDS-th winning round the policy WOULD switch — the
        // shadow decision says so, and the agent still logs it instead of
        // acting.
        let mut would = None;
        for at in [1090u64, 1120, 1150] {
            would = Some(home.evaluate("peer-a", PathKind::Relay, &live(15.0), &live(20.0), at));
            assert!(!would.as_ref().unwrap().resynced);
        }
        assert_eq!(
            would.expect("rounds ran").decision.action,
            PathAction::SwitchTo(PathKind::Direct)
        );
    }

    #[test]
    fn matching_state_never_resyncs() {
        let mut home = ShadowPathPolicies::new();
        // Relay at 40ms never beats direct at 50ms by MIN_IMPROVEMENT_RATIO,
        // so the policy holds every round while the state stays consistent.
        for at in [1000u64, 1030, 1060] {
            let shadow = home.evaluate("peer-a", PathKind::Direct, &live(50.0), &live(40.0), at);
            assert!(!shadow.resynced);
            assert_eq!(shadow.decision.action, PathAction::Hold);
        }
    }

    #[test]
    fn retain_drops_unmanaged_peers() {
        let mut home = ShadowPathPolicies::new();
        home.evaluate("peer-a", PathKind::Relay, &blind(), &blind(), 1000);
        home.evaluate("peer-b", PathKind::Relay, &blind(), &blind(), 1000);
        home.retain(&["peer-a".to_string()]);
        home.evaluate("peer-a", PathKind::Relay, &blind(), &blind(), 1030);
    }

    #[test]
    fn direct_evaluation_maps_missing_handshakes_by_link_state() {
        let base = |link_state: &str, age: Option<u64>| {
            direct_evaluation(
                link_state,
                age,
                ProbeEvidence::NotProbed,
                TrafficEvidence::NoCounters,
                QualityWindow::none(),
                None,
                false,
            )
        };
        assert_eq!(
            base("direct", None).signals.handshake,
            HandshakeEvidence::Unreadable,
            "an established link lost its reading"
        );
        assert_eq!(
            base("direct_pending", None).signals.handshake,
            HandshakeEvidence::Never,
            "a pending link may simply never have handshook"
        );
        assert_eq!(
            base("relay", None).signals.handshake,
            HandshakeEvidence::Never,
            "no peer entry exists to read a handshake from"
        );
        assert_eq!(
            base("direct", Some(42)).signals.handshake,
            HandshakeEvidence::Observed { age_secs: 42 }
        );
    }

    #[test]
    fn relay_evaluation_requires_an_actual_ride() {
        let window = probe_window(&[Some(100), Some(110)]);
        let riding = relay_evaluation(true, Some(&window), None, false);
        assert_eq!(
            riding.signals.probe,
            ProbeEvidence::Window {
                loss_rate: 0.0,
                samples: 2
            }
        );
        assert_eq!(riding.quality.samples, 2);
        assert_eq!(riding.quality.rtt_median_ms, Some(105.0));

        let direct_state = relay_evaluation(false, Some(&window), None, false);
        assert_eq!(direct_state.signals.probe, ProbeEvidence::NotProbed);
        assert_eq!(direct_state.signals.handshake, HandshakeEvidence::Never);
        assert_eq!(direct_state.quality, QualityWindow::none());

        let empty = relay_evaluation(true, None, None, false);
        assert_eq!(empty.quality, QualityWindow::none());
    }

    fn probe_window(rtts: &[Option<u64>]) -> ProbeWindow {
        let mut w = ProbeWindow::new(rtts.len());
        for rtt in rtts {
            match rtt {
                Some(ms) => w.record(meshlet_network::probe::ProbeSample::Rtt(*ms)),
                None => w.record(meshlet_network::probe::ProbeSample::Lost),
            }
        }
        w
    }
}
