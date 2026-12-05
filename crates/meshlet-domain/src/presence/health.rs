//! Multi-signal path health arbitration ([todo NET-STAB-06](../../todo.md)).
//!
//! A path verdict must combine several independent signals and state **which
//! kind of evidence** it holds, in the same spirit as [crate::presence] for
//! device status. The three-state wording follows the todo's arbitration rules:
//!
//! - **up** — there is positive evidence the path carries data right now;
//! - **unknown** — evidence is missing or partial; *missing evidence never
//!   triggers a path switch*;
//! - **down** — a previously working path is demonstrably broken.
//!
//! The arbitration rules, in priority order (first match wins):
//!
//! 1. **Real traffic bytes are the strongest liveness evidence**: overlay
//!    interface counters advancing ⇒ up, regardless of any other signal.
//! 2. **A fresh WireGuard handshake proves the path**: it is *never* overridden
//!    by a probe window with total loss (ICMP/UDP probes may be swallowed by a
//!    middlebox while encrypted data flows fine).
//! 3. **Down requires prior success**: a stale (or unreadable) handshake, a
//!    probe window with total loss, and no advancing traffic together mean the
//!    path that once worked is now broken. A peer that has *never* handshaked
//!    stays unknown — "broken" cannot be told apart from "never established".
//! 4. Everything else (partial loss, missing windows, unreadable counters,
//!    no handshake ever) ⇒ **unknown**, with the reason naming what is missing.
//!
//! Control-plane state (`control_plane_online`) and underlay topology changes
//! (`underlay_changed`) are **diagnostic context only**: they are appended to
//! unknown/down reasons to make the verdict diagnosable, but never flip a
//! verdict (control-plane offline is not data-plane evidence).
//!
//! Pure function, no I/O: the caller samples WireGuard, probes and interface
//! counters and hands in the observations; thresholds reuse
//! [crate::p2p::DIRECT_HEALTH_WINDOW_SECS] so this module and the probe
//! classifier agree on what "fresh" means.

use crate::p2p::DIRECT_HEALTH_WINDOW_SECS;

/// WireGuard handshake observation for one peer path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeEvidence {
    /// A handshake was recorded, `age_secs` seconds ago. Counts as *fresh*
    /// while `age_secs <= DIRECT_HEALTH_WINDOW_SECS`, stale afterwards.
    Observed {
        /// Seconds since the latest handshake.
        age_secs: u64,
    },
    /// No handshake has ever been recorded for this path.
    Never,
    /// The handshake timestamp was read before but is unreadable right now
    /// (tool failure, permission loss). Never treated as a failure signal.
    Unreadable,
}

/// Overlay/underlay probe window for one peer path.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ProbeEvidence {
    /// A probe window completed with `samples` probes and `loss_rate` in
    /// `0.0 ..= 1.0` lost. A window with `samples == 0` or a NaN rate carries
    /// no information and is treated like [`ProbeEvidence::NotProbed`].
    Window {
        /// Fraction of probes lost (`0.0` = none, `1.0` = all).
        loss_rate: f64,
        /// Number of probes in the window (>= 1 for a real window).
        samples: u32,
    },
    /// No probe result available for this path.
    NotProbed,
}

/// Overlay interface byte-counter observation for one peer path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficEvidence {
    /// Counters advanced since the previous sample: real application data
    /// flowed through the overlay. Strongest liveness evidence.
    Advancing {
        /// Rx bytes at the latest sample (for diagnostics/reasons).
        rx_bytes: u64,
        /// Tx bytes at the latest sample (for diagnostics/reasons).
        tx_bytes: u64,
    },
    /// Counters are readable but unchanged: no application data flowed during
    /// the window. *Silence is not failure* — it only removes one supporting
    /// signal from the down-arbitration.
    Frozen {
        /// Rx bytes at the latest sample (for diagnostics/reasons).
        rx_bytes: u64,
        /// Tx bytes at the latest sample (for diagnostics/reasons).
        tx_bytes: u64,
    },
    /// Byte counters are unreadable or unsupported on this platform.
    NoCounters,
}

/// All sampled signals for one peer path at one decision instant.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PathSignals {
    /// WireGuard latest-handshake observation.
    pub handshake: HandshakeEvidence,
    /// Probe window observation.
    pub probe: ProbeEvidence,
    /// Overlay byte-counter observation.
    pub traffic: TrafficEvidence,
    /// `Some(false)` = the control plane (server/presence) is offline right
    /// now. Context only — never a data-plane verdict input.
    pub control_plane_online: Option<bool>,
    /// The underlay path changed recently (route/NIC event). Context only —
    /// explains *why* a path went quiet, never decides the verdict.
    pub underlay_changed: bool,
}

impl PathSignals {
    /// Quiet-path baseline: no handshake ever, no probe, no counters, no
    /// context. Tests and callers start from this and override fields.
    pub fn quiet() -> Self {
        Self {
            handshake: HandshakeEvidence::Never,
            probe: ProbeEvidence::NotProbed,
            traffic: TrafficEvidence::NoCounters,
            control_plane_online: None,
            underlay_changed: false,
        }
    }
}

/// Verdict on one peer path, carrying the evidence that supports it.
#[derive(Debug, Clone, PartialEq)]
pub enum PathVerdict {
    /// The path demonstrably works; `on` names the winning evidence.
    Up {
        /// Evidence that proves the path is up (data source + observation).
        on: String,
    },
    /// Evidence is missing or partial. Callers must **not** trigger a path
    /// switch from this state; `why` names what is missing.
    Unknown {
        /// Why no firm verdict is possible.
        why: String,
    },
    /// A previously working path is demonstrably broken; `why` names the
    /// converging failure signals (the diagnosable cause).
    Down {
        /// Evidence of the failure.
        why: String,
    },
}

impl PathVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            PathVerdict::Up { .. } => "up",
            PathVerdict::Unknown { .. } => "unknown",
            PathVerdict::Down { .. } => "down",
        }
    }

    /// The evidence/reason string regardless of verdict kind.
    pub fn reason(&self) -> &str {
        match self {
            PathVerdict::Up { on } => on,
            PathVerdict::Unknown { why } => why,
            PathVerdict::Down { why } => why,
        }
    }
}

/// Arbitrate one path's health from all sampled signals (see module docs for
/// the ordered rules).
pub fn arbitrate_path_health(signals: &PathSignals) -> PathVerdict {
    // Rule 1: real traffic bytes override everything.
    if let TrafficEvidence::Advancing { rx_bytes, tx_bytes } = signals.traffic {
        return PathVerdict::Up {
            on: format!("traffic advancing (rx={rx_bytes} tx={tx_bytes})"),
        };
    }

    // Rule 2: a fresh handshake proves the path even against total probe loss
    // (ICMP all-lost never overrides a fresh handshake).
    if let HandshakeEvidence::Observed { age_secs } = signals.handshake {
        if age_secs <= DIRECT_HEALTH_WINDOW_SECS {
            return PathVerdict::Up {
                on: format!("handshake fresh (age {age_secs}s)"),
            };
        }
    }

    // Rule 3: prior success + total probe loss + no traffic = down.
    // Requires the handshake to prove the path worked before (stale observed,
    // or unreadable where a working path was known); "never" stays unknown.
    let handshake_dead = match signals.handshake {
        HandshakeEvidence::Observed { age_secs } => age_secs > DIRECT_HEALTH_WINDOW_SECS,
        HandshakeEvidence::Unreadable => true,
        HandshakeEvidence::Never => false,
    };
    let probe_dead = match signals.probe {
        ProbeEvidence::Window { loss_rate, samples } => samples >= 1 && loss_rate >= 1.0,
        ProbeEvidence::NotProbed => false,
    };
    let traffic_silent = matches!(
        signals.traffic,
        TrafficEvidence::Frozen { .. } | TrafficEvidence::NoCounters
    );
    if handshake_dead && probe_dead && traffic_silent {
        let hs = match signals.handshake {
            HandshakeEvidence::Observed { age_secs } => {
                format!("handshake stale (age {age_secs}s)")
            }
            _ => "handshake unreadable".to_string(),
        };
        let probe = match signals.probe {
            ProbeEvidence::Window { loss_rate, samples } => {
                format!("probe window lost {}/{}", rate_pct(loss_rate), samples)
            }
            _ => "probe window missing".to_string(),
        };
        let traffic = match signals.traffic {
            TrafficEvidence::Frozen { rx_bytes, tx_bytes } => {
                format!("counters frozen (rx={rx_bytes} tx={tx_bytes})")
            }
            _ => "no traffic counters".to_string(),
        };
        return PathVerdict::Down {
            why: with_context(signals, &format!("{hs}, {probe}, {traffic}")),
        };
    }

    // Rule 4: everything else is unknown; name what is missing. Reaching here
    // with an observed handshake means it is stale (fresh was caught above).
    let mut missing: Vec<&'static str> = Vec::new();
    match signals.handshake {
        HandshakeEvidence::Observed { .. } => missing.push("handshake stale"),
        HandshakeEvidence::Never => missing.push("no handshake ever recorded"),
        HandshakeEvidence::Unreadable => missing.push("handshake unreadable"),
    }
    match signals.probe {
        ProbeEvidence::NotProbed => missing.push("no probe window"),
        ProbeEvidence::Window {
            loss_rate: _,
            samples: 0,
        } => missing.push("empty probe window"),
        ProbeEvidence::Window { loss_rate, .. } if loss_rate >= 1.0 => {
            // Total loss but no prior success (never handshaked) or a missing
            // supporting signal: still not decidable as down.
            missing.push("probe window total loss without prior handshake")
        }
        ProbeEvidence::Window { loss_rate, .. } if loss_rate > 0.0 => {
            missing.push("probe window partial loss")
        }
        ProbeEvidence::Window { .. } => {} // probes fine; evidence missing elsewhere
    }
    match signals.traffic {
        TrafficEvidence::NoCounters => missing.push("no traffic counters"),
        TrafficEvidence::Frozen { .. } => missing.push("traffic frozen"),
        TrafficEvidence::Advancing { .. } => {} // unreachable: rule 1 returned
    }
    let why = if missing.is_empty() {
        "no decisive evidence combination".to_string()
    } else {
        missing.join(", ")
    };
    PathVerdict::Unknown {
        why: with_context(signals, &why),
    }
}

/// Percentage form of a loss rate for reason strings.
fn rate_pct(loss_rate: f64) -> String {
    format!("{}%", (loss_rate * 100.0).round() as i64)
}

/// Append diagnostic context (control plane, underlay change) to an
/// unknown/down reason. Context is never allowed to decide the verdict.
fn with_context(signals: &PathSignals, why: &str) -> String {
    let mut out = why.to_string();
    if signals.control_plane_online == Some(false) {
        out.push_str("; control plane offline (context only, not data-plane evidence)");
    }
    if signals.underlay_changed {
        out.push_str("; underlay path changed");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observed(age_secs: u64) -> HandshakeEvidence {
        HandshakeEvidence::Observed { age_secs }
    }

    fn window(loss_rate: f64, samples: u32) -> ProbeEvidence {
        ProbeEvidence::Window { loss_rate, samples }
    }

    fn advancing() -> TrafficEvidence {
        TrafficEvidence::Advancing {
            rx_bytes: 1024,
            tx_bytes: 512,
        }
    }

    fn frozen() -> TrafficEvidence {
        TrafficEvidence::Frozen {
            rx_bytes: 1024,
            tx_bytes: 512,
        }
    }

    fn arbitrate(
        handshake: HandshakeEvidence,
        probe: ProbeEvidence,
        traffic: TrafficEvidence,
    ) -> PathVerdict {
        let mut signals = PathSignals::quiet();
        signals.handshake = handshake;
        signals.probe = probe;
        signals.traffic = traffic;
        arbitrate_path_health(&signals)
    }

    /// Real business traffic keeps flowing while probes all fail and the
    /// handshake went stale: traffic bytes are the strongest evidence.
    #[test]
    fn real_traffic_overrides_everything() {
        let v = arbitrate(
            observed(DIRECT_HEALTH_WINDOW_SECS + 60),
            window(1.0, 12),
            advancing(),
        );
        assert_eq!(v.as_str(), "up");
        assert!(v.reason().contains("traffic advancing"));
    }

    /// ICMP disabled / swallowed: total probe loss must not override a fresh
    /// handshake.
    #[test]
    fn fresh_handshake_survives_total_probe_loss() {
        let v = arbitrate(observed(60), window(1.0, 12), frozen());
        assert_eq!(v.as_str(), "up");
        assert!(v.reason().contains("handshake fresh"));
    }

    #[test]
    fn fresh_handshake_with_no_other_evidence_is_up() {
        let v = arbitrate(
            observed(DIRECT_HEALTH_WINDOW_SECS),
            ProbeEvidence::NotProbed,
            TrafficEvidence::NoCounters,
        );
        assert_eq!(v.as_str(), "up");
    }

    /// No application load (frozen counters) with a fresh handshake is still
    /// an up path: silence is not failure.
    #[test]
    fn frozen_traffic_with_fresh_handshake_is_up() {
        let v = arbitrate(observed(30), window(0.0, 12), frozen());
        assert_eq!(v.as_str(), "up");
    }

    /// Only the underlay is broken: handshake went stale past the health
    /// window, every probe lost, no traffic flowing — that is down.
    #[test]
    fn underlay_only_failure_classifies_down() {
        let mut signals = PathSignals::quiet();
        signals.handshake = observed(DIRECT_HEALTH_WINDOW_SECS + 1);
        signals.probe = window(1.0, 12);
        signals.traffic = frozen();
        let v = arbitrate_path_health(&signals);
        assert_eq!(v.as_str(), "down");
        assert!(v.reason().contains("handshake stale"));
        assert!(v.reason().contains("probe window lost 100%/12"));
        assert!(v.reason().contains("counters frozen"));
    }

    #[test]
    fn unreadable_handshake_with_total_loss_is_down() {
        let v = arbitrate(
            HandshakeEvidence::Unreadable,
            window(1.0, 6),
            TrafficEvidence::NoCounters,
        );
        assert_eq!(v.as_str(), "down");
        assert!(v.reason().contains("handshake unreadable"));
        assert!(v.reason().contains("no traffic counters"));
    }

    /// Partial probe loss is "temporarily unknown", never a switch trigger.
    #[test]
    fn partial_probe_loss_stays_unknown() {
        let v = arbitrate(
            observed(DIRECT_HEALTH_WINDOW_SECS + 30),
            window(0.5, 10),
            frozen(),
        );
        assert_eq!(v.as_str(), "unknown");
        assert!(v.reason().contains("partial loss"));
    }

    #[test]
    fn stale_handshake_without_probe_is_unknown() {
        let v = arbitrate(
            observed(DIRECT_HEALTH_WINDOW_SECS * 2),
            ProbeEvidence::NotProbed,
            frozen(),
        );
        assert_eq!(v.as_str(), "unknown");
        assert!(v.reason().contains("no probe window"));
    }

    /// A peer that never handshaked cannot be declared down even with total
    /// probe loss: "broken" cannot be told apart from "never established".
    #[test]
    fn never_handshook_with_total_loss_is_unknown_not_down() {
        let v = arbitrate(HandshakeEvidence::Never, window(1.0, 12), frozen());
        assert_eq!(v.as_str(), "unknown");
    }

    #[test]
    fn no_evidence_at_all_is_unknown() {
        let v = arbitrate(
            HandshakeEvidence::Never,
            ProbeEvidence::NotProbed,
            TrafficEvidence::NoCounters,
        );
        assert_eq!(v.as_str(), "unknown");
        assert!(v.reason().contains("no handshake ever"));
        assert!(v.reason().contains("no probe window"));
        assert!(v.reason().contains("no traffic counters"));
    }

    /// Degenerate windows (zero samples) carry no information.
    #[test]
    fn zero_sample_window_is_not_probe_evidence_of_failure() {
        let v = arbitrate(
            observed(DIRECT_HEALTH_WINDOW_SECS + 10),
            window(1.0, 0),
            frozen(),
        );
        assert_eq!(v.as_str(), "unknown");
    }

    /// Server stopped while the data plane demonstrably works: verdict stays
    /// up and the reason carries no control-plane note.
    #[test]
    fn control_plane_offline_does_not_flip_data_plane() {
        let mut signals = PathSignals::quiet();
        signals.handshake = observed(45);
        signals.probe = window(0.0, 8);
        signals.traffic = advancing();
        signals.control_plane_online = Some(false);
        let v = arbitrate_path_health(&signals);
        assert_eq!(v.as_str(), "up");
        assert!(!v.reason().contains("control plane"));
    }

    /// On an unknown verdict the offline control plane and an underlay change
    /// appear as diagnosable context — appended, never flipping the verdict.
    #[test]
    fn control_plane_and_underlay_are_context_in_unknown_reason() {
        let mut signals = PathSignals::quiet();
        signals.handshake = HandshakeEvidence::Never;
        signals.probe = window(0.3, 10);
        signals.traffic = frozen();
        signals.control_plane_online = Some(false);
        signals.underlay_changed = true;
        let v = arbitrate_path_health(&signals);
        assert_eq!(v.as_str(), "unknown");
        assert!(v.reason().contains("control plane offline"));
        assert!(v.reason().contains("underlay path changed"));
    }
}
