//! Endpoint refresh ledger (NET-STAB-05 domain slice): how a host's own LAN/underlay
//! endpoint set absorbs DHCP renewals, Wi-Fi roams, NIC changes and wg listen-port
//! changes **without a restart**, and how stale candidates leave the beacon.
//!
//! The rule the todo pins down: an observation can only add or re-stamp entries —
//! an address that disappeared from the latest scan is *not* removed by that fact
//! (a scan race or a transient enumeration failure must not wipe the beacon);
//! removal is always TTL's job ([`ENDPOINT_TTL_SECS`]). And a failed discovery
//! ([`RefreshInput::DiscoveryFailed`]) touches nothing at all — 发现失败不影响
//! relay, nor the beacon the relay peers still dial.
//!
//! Pure state, no I/O and no clock: the caller (interface scanner) supplies
//! `now_secs`. The executor face — feeding scans per heartbeat and rebuilding the
//! beacon on change — is wired in `apps/agent`, which is out of scope here.

use std::net::Ipv4Addr;

use crate::p2p::{EndpointCandidate, EndpointKind};

/// How long an un-refreshed candidate stays advertised after its last observation.
///
/// 300s spans several heartbeat scan cycles and sits comfortably beyond the direct
/// health window ([`DIRECT_HEALTH_WINDOW_SECS`] = 240s), so a stale LAN address never
/// outlives the evidence the link-liveness model would have used to drop the path.
pub const ENDPOINT_TTL_SECS: u64 = 300;

/// One advertised candidate plus when it was last observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StampedEndpoint {
    pub candidate: EndpointCandidate,
    pub observed_at_secs: u64,
}

/// Input of one refresh cycle: what the interface scan produced, or the fact that it failed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum RefreshInput {
    /// The scan succeeded with this candidate set (may be empty — a machine with no
    /// usable interface addresses is a legitimate observation, distinct from a failed scan).
    Observation(Vec<EndpointCandidate>),
    /// The scan itself failed (interface enumeration error, permission denial, ...).
    /// The ledger is untouched: last-known candidates keep serving until their TTL runs out.
    #[default]
    DiscoveryFailed,
}

/// Result of one refresh cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshOutcome {
    /// Observation applied. `added` = new entries, `refreshed` = existing entries
    /// re-stamped, `ignored_invalid` = loopback/unspecified addresses dropped from
    /// the input. Entries absent from the observation are neither counted nor touched.
    Applied {
        added: usize,
        refreshed: usize,
        ignored_invalid: usize,
    },
    /// Discovery failed; the ledger kept serving what it had.
    Kept,
}

/// A candidate is stale once its age reaches [ENDPOINT_TTL_SECS]. Clock regression
/// (`now` before the observation) yields age 0, i.e. fresh — never expired.
fn is_stale(stamped: &StampedEndpoint, now_secs: u64) -> bool {
    now_secs.saturating_sub(stamped.observed_at_secs) >= ENDPOINT_TTL_SECS
}

fn entry_key(candidate: &EndpointCandidate) -> (EndpointKind, Ipv4Addr, u16) {
    (candidate.kind, candidate.ip, candidate.port)
}

/// The refresh ledger behind the LAN beacon: current own-host candidates, each
/// stamped with its last observation time. Entries enter only via
/// [`EndpointLedger::refresh`] and leave only via TTL expiry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EndpointLedger {
    entries: Vec<StampedEndpoint>,
}

impl EndpointLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Number of stamped entries, **including** expired ones not yet swept by
    /// [`EndpointLedger::expire`] — for liveness use [`EndpointLedger::live`].
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Candidates still inside their TTL, in deterministic (kind, ip, port) order.
    pub fn live(&self, now_secs: u64) -> Vec<EndpointCandidate> {
        self.entries
            .iter()
            .filter(|e| !is_stale(e, now_secs))
            .map(|e| e.candidate)
            .collect()
    }

    /// Absorb one scan cycle. Per the module rule, an observation only adds or
    /// re-stamps entries; absent entries stay and age out via TTL, and a failed
    /// scan changes nothing.
    pub fn refresh(&mut self, input: RefreshInput, now_secs: u64) -> RefreshOutcome {
        let candidates = match input {
            RefreshInput::DiscoveryFailed => return RefreshOutcome::Kept,
            RefreshInput::Observation(candidates) => candidates,
        };
        let mut added = 0;
        let mut refreshed = 0;
        let mut ignored_invalid = 0;
        // Dedup within one observation: the same (kind, ip, port) twice is one entry.
        let mut seen: Vec<EndpointCandidate> = Vec::new();
        for candidate in candidates {
            if candidate.ip.is_loopback() || candidate.ip.is_unspecified() {
                ignored_invalid += 1;
                continue;
            }
            if seen.iter().any(|c| entry_key(c) == entry_key(&candidate)) {
                continue;
            }
            seen.push(candidate);
        }
        for candidate in seen {
            match self
                .entries
                .iter_mut()
                .find(|e| entry_key(&e.candidate) == entry_key(&candidate))
            {
                Some(entry) => {
                    entry.observed_at_secs = now_secs;
                    refreshed += 1;
                }
                None => {
                    self.entries.push(StampedEndpoint {
                        candidate,
                        observed_at_secs: now_secs,
                    });
                    added += 1;
                }
            }
        }
        self.sort_entries();
        RefreshOutcome::Applied {
            added,
            refreshed,
            ignored_invalid,
        }
    }

    /// Sweep expired entries; returns how many were removed. Callers drive this on
    /// their own cadence — [`EndpointLedger::live`] filters stale entries regardless.
    pub fn expire(&mut self, now_secs: u64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| !is_stale(e, now_secs));
        before - self.entries.len()
    }

    fn sort_entries(&mut self) {
        self.entries.sort_by_key(|e| entry_key(&e.candidate));
        self.entries
            .dedup_by(|a, b| entry_key(&a.candidate) == entry_key(&b.candidate));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_000_000;

    fn lan(ip: &str, port: u16) -> EndpointCandidate {
        EndpointCandidate::lan(ip.parse().unwrap(), port)
    }

    fn underlay(ip: &str, port: u16) -> EndpointCandidate {
        EndpointCandidate::underlay(ip.parse().unwrap(), port)
    }

    #[test]
    fn discovery_failure_keeps_the_last_known_set() {
        let mut ledger = EndpointLedger::new();
        ledger.refresh(
            RefreshInput::Observation(vec![lan("192.168.1.20", 51820)]),
            T0,
        );
        let outcome = ledger.refresh(RefreshInput::DiscoveryFailed, T0 + 10);
        assert_eq!(outcome, RefreshOutcome::Kept);
        assert_eq!(ledger.live(T0 + 10), vec![lan("192.168.1.20", 51820)]);
    }

    #[test]
    fn repeated_failures_do_not_freshen_staleness() {
        // Failures keep the set but never re-stamp it: past the TTL with no
        // successful scan in between, the beacon legitimately goes quiet.
        let mut ledger = EndpointLedger::new();
        ledger.refresh(
            RefreshInput::Observation(vec![lan("192.168.1.20", 51820)]),
            T0,
        );
        for i in 1..4u64 {
            assert_eq!(
                ledger.refresh(RefreshInput::DiscoveryFailed, T0 + i * 100),
                RefreshOutcome::Kept
            );
        }
        assert!(ledger.live(T0 + ENDPOINT_TTL_SECS).is_empty());
    }

    #[test]
    fn dhcp_new_address_is_served_immediately() {
        let mut ledger = EndpointLedger::new();
        ledger.refresh(
            RefreshInput::Observation(vec![lan("192.168.1.20", 51820)]),
            T0,
        );
        let outcome = ledger.refresh(
            RefreshInput::Observation(vec![lan("192.168.1.20", 51820), lan("192.168.1.21", 51820)]),
            T0 + 30,
        );
        assert_eq!(
            outcome,
            RefreshOutcome::Applied {
                added: 1,
                refreshed: 1,
                ignored_invalid: 0
            }
        );
        assert!(ledger.live(T0 + 30).contains(&lan("192.168.1.21", 51820)));
    }

    #[test]
    fn absent_entries_expire_by_ttl_not_by_absence() {
        let mut ledger = EndpointLedger::new();
        ledger.refresh(
            RefreshInput::Observation(vec![lan("192.168.1.20", 51820), lan("192.168.1.21", 51820)]),
            T0,
        );
        // The NIC for .21 disappeared: the very next scan no longer lists it, yet
        // the beacon must not drop it on that fact alone.
        ledger.refresh(
            RefreshInput::Observation(vec![lan("192.168.1.20", 51820)]),
            T0 + 30,
        );
        assert!(ledger.live(T0 + 30).contains(&lan("192.168.1.21", 51820)));
        // Inside the TTL it still serves; at exactly TTL age it is stale.
        assert!(ledger
            .live(T0 + ENDPOINT_TTL_SECS - 1)
            .contains(&lan("192.168.1.21", 51820)));
        assert!(!ledger
            .live(T0 + ENDPOINT_TTL_SECS)
            .contains(&lan("192.168.1.21", 51820)));
    }

    #[test]
    fn port_change_swaps_candidates_within_one_ttl() {
        // wg listen port moved (restart of the dataplane, port taken by something
        // else): the new-port candidate is dialable immediately, the old-port one
        // lingers only until its TTL — no restart of the refresh loop needed.
        let mut ledger = EndpointLedger::new();
        ledger.refresh(
            RefreshInput::Observation(vec![lan("192.168.1.20", 51820)]),
            T0,
        );
        ledger.refresh(
            RefreshInput::Observation(vec![lan("192.168.1.20", 60000)]),
            T0 + 60,
        );
        let live = ledger.live(T0 + 60);
        assert!(live.contains(&lan("192.168.1.20", 60000)));
        assert!(live.contains(&lan("192.168.1.20", 51820)));
        // At the old entry's TTL boundary only it is stale (the new entry is 60s younger).
        assert_eq!(ledger.expire(T0 + ENDPOINT_TTL_SECS), 1);
        assert_eq!(
            ledger.live(T0 + ENDPOINT_TTL_SECS),
            vec![lan("192.168.1.20", 60000)]
        );
    }

    #[test]
    fn restamp_extends_freshness() {
        let mut ledger = EndpointLedger::new();
        ledger.refresh(
            RefreshInput::Observation(vec![lan("192.168.1.20", 51820)]),
            T0,
        );
        // Re-observed at T0+200: fresh until T0+200+300, not until T0+300.
        ledger.refresh(
            RefreshInput::Observation(vec![lan("192.168.1.20", 51820)]),
            T0 + 200,
        );
        assert_eq!(
            ledger.live(T0 + 200 + ENDPOINT_TTL_SECS - 1),
            vec![lan("192.168.1.20", 51820)]
        );
        assert!(ledger.live(T0 + 200 + ENDPOINT_TTL_SECS).is_empty());
    }

    #[test]
    fn steady_state_observation_refreshes_everything_and_adds_nothing() {
        let mut ledger = EndpointLedger::new();
        let scan = vec![lan("192.168.1.20", 51820), underlay("10.10.0.5", 51820)];
        ledger.refresh(RefreshInput::Observation(scan.clone()), T0);
        let outcome = ledger.refresh(RefreshInput::Observation(scan), T0 + 30);
        assert_eq!(
            outcome,
            RefreshOutcome::Applied {
                added: 0,
                refreshed: 2,
                ignored_invalid: 0
            }
        );
    }

    #[test]
    fn loopback_and_unspecified_observations_are_ignored() {
        let mut ledger = EndpointLedger::new();
        let outcome = ledger.refresh(
            RefreshInput::Observation(vec![
                lan("127.0.0.1", 51820),
                lan("0.0.0.0", 51820),
                lan("192.168.1.20", 51820),
            ]),
            T0,
        );
        assert_eq!(
            outcome,
            RefreshOutcome::Applied {
                added: 1,
                refreshed: 0,
                ignored_invalid: 2
            }
        );
        assert_eq!(ledger.live(T0), vec![lan("192.168.1.20", 51820)]);
    }

    #[test]
    fn duplicate_candidates_in_one_observation_dedup() {
        let mut ledger = EndpointLedger::new();
        let outcome = ledger.refresh(
            RefreshInput::Observation(vec![lan("192.168.1.20", 51820), lan("192.168.1.20", 51820)]),
            T0,
        );
        assert_eq!(
            outcome,
            RefreshOutcome::Applied {
                added: 1,
                refreshed: 0,
                ignored_invalid: 0
            }
        );
        assert_eq!(ledger.len(), 1);
    }

    #[test]
    fn failure_then_successful_scan_resumes_refresh() {
        let mut ledger = EndpointLedger::new();
        ledger.refresh(
            RefreshInput::Observation(vec![lan("192.168.1.20", 51820)]),
            T0,
        );
        ledger.refresh(RefreshInput::DiscoveryFailed, T0 + 30);
        let outcome = ledger.refresh(
            RefreshInput::Observation(vec![lan("192.168.1.20", 51820)]),
            T0 + 60,
        );
        assert_eq!(
            outcome,
            RefreshOutcome::Applied {
                added: 0,
                refreshed: 1,
                ignored_invalid: 0
            }
        );
        assert!(!ledger.live(T0 + 60 + ENDPOINT_TTL_SECS - 1).is_empty());
    }

    #[test]
    fn stale_entries_are_never_served_by_live() {
        let mut ledger = EndpointLedger::new();
        ledger.refresh(
            RefreshInput::Observation(vec![lan("192.168.1.20", 51820)]),
            T0,
        );
        ledger.refresh(
            RefreshInput::Observation(vec![lan("192.168.1.21", 51820)]),
            T0 + ENDPOINT_TTL_SECS + 30,
        );
        // .20 is past its TTL but expire() was never called: live() still filters it.
        assert_eq!(
            ledger.live(T0 + ENDPOINT_TTL_SECS + 30),
            vec![lan("192.168.1.21", 51820)]
        );
        assert_eq!(ledger.len(), 2);
    }

    #[test]
    fn expire_removes_only_stale_entries() {
        let mut ledger = EndpointLedger::new();
        ledger.refresh(
            RefreshInput::Observation(vec![lan("192.168.1.20", 51820)]),
            T0,
        );
        ledger.refresh(
            RefreshInput::Observation(vec![lan("192.168.1.21", 51820)]),
            T0 + ENDPOINT_TTL_SECS + 30,
        );
        assert_eq!(ledger.expire(T0 + ENDPOINT_TTL_SECS + 30), 1);
        assert_eq!(ledger.len(), 1);
        assert_eq!(
            ledger.live(T0 + ENDPOINT_TTL_SECS + 30),
            vec![lan("192.168.1.21", 51820)]
        );
    }

    #[test]
    fn live_output_is_deterministically_sorted() {
        let mut ledger = EndpointLedger::new();
        ledger.refresh(
            RefreshInput::Observation(vec![
                underlay("10.10.0.5", 51820),
                lan("192.168.1.21", 51820),
                lan("192.168.1.20", 51820),
                EndpointCandidate::public(Ipv4Addr::new(203, 0, 113, 9), 51820),
            ]),
            T0,
        );
        assert_eq!(
            ledger.live(T0),
            vec![
                lan("192.168.1.20", 51820),
                lan("192.168.1.21", 51820),
                EndpointCandidate::public(Ipv4Addr::new(203, 0, 113, 9), 51820),
                underlay("10.10.0.5", 51820),
            ]
        );
    }

    #[test]
    fn default_ledger_is_empty_and_serves_nothing() {
        let ledger = EndpointLedger::default();
        assert!(ledger.is_empty());
        assert_eq!(ledger.live(T0), Vec::new());
    }

    #[test]
    fn clock_regression_never_expires_entries() {
        let mut ledger = EndpointLedger::new();
        ledger.refresh(
            RefreshInput::Observation(vec![lan("192.168.1.20", 51820)]),
            T0 + ENDPOINT_TTL_SECS,
        );
        // A now earlier than the last observation must read as fresh, not expired.
        assert_eq!(ledger.live(T0), vec![lan("192.168.1.20", 51820)]);
        assert_eq!(ledger.expire(T0), 0);
    }
}
