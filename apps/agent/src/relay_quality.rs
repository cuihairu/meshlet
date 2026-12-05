//! NET-STAB-04: relay-path quality measurement.
//!
//! A relayed peer has no per-spoke WireGuard peer entry (the spoke's peer is
//! removed on demote and the hub's whole-range route carries the traffic), so
//! handshake ages and byte counters cannot describe the relay path. The
//! background overlay-VIP ping, however, rides the **active** path: while a
//! peer is in the `Relay` state that reading IS the relay path's quality.
//! Per-peer sliding windows accumulate the measured outcomes so the SLO
//! snapshot can publish relay loss/RTT/jitter and the unified quality score
//! on the same footing as the direct path's probe window.
//!
//! Measured outcomes only: a round whose probe is still in flight
//! ([`RttSource::Unprobed`]) records nothing — an unmeasured round is never
//! folded in as a fabricated loss.

use std::collections::BTreeMap;

use meshlet_network::probe::{ProbeSample, ProbeWindow};

use crate::direct_rtt::{RttProbe, RttSource};

/// Sliding per-peer windows of measured relay-path outcomes (one window per
/// managed peer; recordings happen only while the peer rides the relay).
pub struct RelayQualityWindows {
    windows: BTreeMap<String, ProbeWindow>,
    capacity: usize,
}

impl RelayQualityWindows {
    /// `capacity` = the last N measured outcomes kept per peer (floored at 1).
    pub fn new(capacity: usize) -> Self {
        Self {
            windows: BTreeMap::new(),
            capacity: capacity.max(1),
        }
    }

    /// Fold one background RTT reading into the peer's relay window when it is
    /// a **measured** outcome: `probe_ok` = a latency sample, `probe_failed` =
    /// a real loss (the relay path stayed silent). `unprobed` (probe still in
    /// flight) records nothing — see the module docs.
    pub fn record_probe(&mut self, public_key: &str, probe: RttProbe) {
        match probe.source {
            RttSource::Overlay => self.record(public_key, probe.rtt_ms),
            RttSource::Unreachable => self.record(public_key, None),
            RttSource::Unprobed => {}
        }
    }

    /// Record one measured outcome: `Some(ms)` = a successful relay-path ping,
    /// `None` = the relay path did not answer (a loss).
    fn record(&mut self, public_key: &str, rtt_ms: Option<u64>) {
        let window = self
            .windows
            .entry(public_key.to_string())
            .or_insert_with(|| ProbeWindow::new(self.capacity));
        match rtt_ms {
            Some(ms) => window.record(ProbeSample::Rtt(ms)),
            None => window.record(ProbeSample::Lost),
        }
    }

    /// The peer's relay window (`None` = never measured).
    pub fn window(&self, public_key: &str) -> Option<&ProbeWindow> {
        self.windows.get(public_key)
    }

    /// The whole window map (the SLO collector reads it).
    pub fn windows(&self) -> &BTreeMap<String, ProbeWindow> {
        &self.windows
    }

    /// Drop windows of peers no longer managed.
    pub fn retain(&mut self, live: &[String]) {
        self.windows
            .retain(|key, _| live.iter().any(|live_key| live_key == key));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(ms: u64) -> RttProbe {
        RttProbe {
            rtt_ms: Some(ms),
            source: RttSource::Overlay,
        }
    }

    #[test]
    fn measured_outcomes_fill_the_window() {
        let mut windows = RelayQualityWindows::new(4);
        windows.record_probe("peer-a", probe(10));
        windows.record_probe("peer-a", probe(20));
        windows.record_probe("peer-a", probe(30));
        windows.record_probe(
            "peer-a",
            RttProbe {
                rtt_ms: None,
                source: RttSource::Unreachable,
            },
        );
        let w = windows.window("peer-a").expect("window exists");
        assert_eq!(w.samples().len(), 4);
        assert!((w.loss_rate() - 0.25).abs() < 1e-9, "one lost of four");
        assert_eq!(w.rtt_ms(), Some(20), "median of [10, 20, 30]");
        assert!((w.jitter_ms().unwrap() - 10.0).abs() < 1e-9, "mean |diff|");
    }

    #[test]
    fn unprobed_rounds_record_nothing() {
        let mut windows = RelayQualityWindows::new(4);
        windows.record_probe("peer-a", RttProbe::unknown());
        assert!(
            windows.window("peer-a").is_none(),
            "an in-flight probe is not a measurement, never a fabricated loss"
        );
    }

    #[test]
    fn window_capacity_bounds_the_history() {
        let mut windows = RelayQualityWindows::new(2);
        for ms in [10, 20, 30, 40] {
            windows.record_probe("peer-a", probe(ms));
        }
        let w = windows.window("peer-a").expect("window exists");
        assert_eq!(w.samples().len(), 2, "only the last two outcomes kept");
        assert_eq!(w.rtt_ms(), Some(35), "median of the last two [30, 40]");
    }

    #[test]
    fn retain_drops_unmanaged_peers() {
        let mut windows = RelayQualityWindows::new(4);
        windows.record_probe("peer-a", probe(10));
        windows.record_probe(
            "peer-b",
            RttProbe {
                rtt_ms: None,
                source: RttSource::Unreachable,
            },
        );
        windows.retain(&["peer-a".to_string()]);
        assert!(windows.window("peer-a").is_some());
        assert!(windows.window("peer-b").is_none());
    }
}
