//! Control-plane offline autonomy and the local trust boundary
//! ([todo NET-STAB-03](../../todo.md)).
//!
//! While the control plane (server/presence channel) is unreachable, the agent
//! must keep running on the last-good local state: the last-good plan, the
//! relay set and its authorization stay trusted, because *the absence of a
//! server answer is not a verdict*. The boundary between "temporarily
//! unreachable" and "explicitly deauthorized" is the whole item:
//!
//! - **Transient transport failures** (DNS failure, connect/TLS timeout, HTTP
//!   408/429/5xx, ambiguous 404) mean *no verdict was received* → keep the
//!   local state and the data plane running. They must never be read as
//!   revocation;
//! - **Explicit revocation** (HTTP 401/403/410) voids local authorization
//!   immediately;
//! - **Credential expiry** is decidable locally without the server: when the
//!   enrollment/token expiry timestamp has passed, local authorization is void
//!   even if the control plane is reachable — and the agent refuses to restart
//!   from local state alone;
//! - when the control plane comes back, plans converge **by revision**: the
//!   same revision applies nothing (no spurious re-apply after recovery), a
//!   newer revision converges forward, an older one is held as a rollback flag
//!   instead of unconditionally rebuilding the tunnel;
//! - offline windows are recorded (longest offline duration, recovery time) so
//!   the autonomy behaviour stays diagnosable.
//!
//! Pure function, no I/O: timestamps are ISO-8601 strings as in
//! [crate::entities::Timestamp]; durations are computed with chrono like
//! [crate::presence].

use crate::entities::Timestamp;
use chrono::DateTime;
use chrono::FixedOffset;

/// One control-plane contact attempt outcome. The caller maps its transport
/// errors here ([crate::presence] classifies device status the same way).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlPlaneObservation {
    /// No server verdict was received: DNS/transport/TLS/connect/timeout
    /// failure. **Never** treated as revocation.
    Transport,
    /// The server answered with an HTTP status.
    Status(u16),
}

impl ControlPlaneObservation {
    /// Convenience for a plain status answer.
    pub fn status(code: u16) -> Self {
        Self::Status(code)
    }

    /// Statuses that explicitly void local authorization. 401/403/410 are
    /// unambiguous "not authorized / gone"; anything else keeps the boundary.
    pub fn is_explicit_denial(self) -> bool {
        matches!(self, Self::Status(401 | 403 | 410))
    }
}

impl std::fmt::Display for ControlPlaneObservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport => write!(f, "transport failure (no server verdict)"),
            Self::Status(code) => write!(f, "HTTP {code}"),
        }
    }
}

/// What the local trust boundary decides for one control-plane observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlPlaneEffect {
    /// Control plane unreachable (or answered ambiguously): the last-good
    /// plan and authorization stay locally trusted; the data plane keeps
    /// running. Offline autonomy continues.
    KeepLocalState,
    /// Control plane reachable and not denying: authorization unchanged; the
    /// caller converges plans by revision ([converge_revision]).
    ReachableHealthy,
    /// Explicit server revocation (401/403/410): local authorization is void;
    /// the agent must not restart from local state alone.
    Revoked,
    /// Credential expired locally: authorization is void even without any
    /// server contact.
    Expired,
}

impl ControlPlaneEffect {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::KeepLocalState => "keep_local_state",
            Self::ReachableHealthy => "reachable_healthy",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
        }
    }

    /// Authorization is void — local state must not be reused for restart.
    pub fn voids_authorization(self) -> bool {
        matches!(self, Self::Revoked | Self::Expired)
    }
}

/// Inputs of one local-trust decision.
pub struct LocalTrustInputs<'a> {
    /// Latest control-plane contact attempt.
    pub observation: &'a ControlPlaneObservation,
    /// Enrollment/token expiry known from the last-good plan, if any.
    /// `None` means "no known expiry" — never treated as already expired.
    pub credential_expires_at: Option<&'a Timestamp>,
    /// Decision instant (ISO-8601).
    pub now: &'a Timestamp,
}

/// Decide the local trust boundary for one observation: explicit revocation
/// wins; local credential expiry is checked second (it is decidable without
/// the server); everything else keeps the local state.
pub fn decide_local_trust(inputs: &LocalTrustInputs<'_>) -> ControlPlaneEffect {
    if inputs.observation.is_explicit_denial() {
        return ControlPlaneEffect::Revoked;
    }
    if inputs
        .credential_expires_at
        .is_some_and(|expires_at| !credential_not_expired(expires_at, inputs.now))
    {
        return ControlPlaneEffect::Expired;
    }
    match inputs.observation {
        ControlPlaneObservation::Status(200 | 202) => ControlPlaneEffect::ReachableHealthy,
        _ => ControlPlaneEffect::KeepLocalState,
    }
}

/// Plan convergence after the control plane comes back: converge **by
/// revision**, never by unconditional rebuild.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevisionConvergence {
    /// The server offers the revision we already run: nothing to apply.
    Same,
    /// The server offers a newer revision: converge forward.
    Forward {
        /// Revision already running locally.
        from: u64,
        /// Revision offered by the control plane.
        to: u64,
    },
    /// The server offers an older revision than local (stale server / rollback):
    /// hold the local plan and flag it; do not downgrade automatically.
    Rollback {
        /// Revision running locally.
        local: u64,
        /// Revision offered by the control plane.
        offered: u64,
    },
}

impl RevisionConvergence {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Same => "same",
            Self::Forward { .. } => "forward",
            Self::Rollback { .. } => "rollback",
        }
    }
}

/// Classify the offered revision against the locally running one.
pub fn converge_revision(local: u64, offered: u64) -> RevisionConvergence {
    match offered.cmp(&local) {
        std::cmp::Ordering::Equal => RevisionConvergence::Same,
        std::cmp::Ordering::Greater => RevisionConvergence::Forward {
            from: local,
            to: offered,
        },
        std::cmp::Ordering::Less => RevisionConvergence::Rollback { local, offered },
    }
}

/// Autonomy bookkeeping: records offline windows (longest offline duration,
/// recovery time) and the revocation/expiry events, so offline autonomy stays
/// diagnosable ("记录最长离线时间和恢复时间").
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AutonomyLedger {
    /// When the current offline window started, if any.
    offline_since: Option<Timestamp>,
    /// Number of offline windows started.
    pub offline_windows: u32,
    /// Number of transient control-plane failures observed while offline.
    pub transient_failures: u32,
    /// Number of explicit revocations / expiries observed.
    pub authorization_voided: u32,
    /// Longest offline duration measured so far, in seconds.
    pub max_offline_secs: Option<i64>,
    /// Duration of the most recent offline window, in seconds.
    pub last_recovery_secs: Option<i64>,
}

impl AutonomyLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// True while an offline window is open.
    pub fn is_offline(&self) -> bool {
        self.offline_since.is_some()
    }

    /// Record one trust decision's effect (see [decide_local_trust]).
    pub fn record(&mut self, effect: ControlPlaneEffect, now: &Timestamp) {
        match effect {
            ControlPlaneEffect::KeepLocalState => {
                if self.offline_since.is_none() {
                    self.offline_since = Some(now.clone());
                    self.offline_windows += 1;
                }
                self.transient_failures += 1;
            }
            ControlPlaneEffect::Revoked | ControlPlaneEffect::Expired => {
                if self.offline_since.is_some() {
                    self.close_window(now);
                }
                self.authorization_voided += 1;
            }
            ControlPlaneEffect::ReachableHealthy => {
                if self.offline_since.is_some() {
                    self.close_window(now);
                }
            }
        }
    }

    /// Close the current offline window and measure it.
    fn close_window(&mut self, now: &Timestamp) {
        let Some(start) = self.offline_since.take() else {
            return;
        };
        let secs = signed_secs(now, &start);
        self.last_recovery_secs = Some(secs);
        self.max_offline_secs = Some(self.max_offline_secs.map_or(secs, |m| m.max(secs)));
    }
}

/// Local expiry check (decidable without the server): the credential has not
/// lapsed while `now <= expires_at` (the boundary instant is not yet expired).
/// Unparseable timestamps carry no expiry evidence: keep trusting the local
/// state rather than voiding authorization on garbage input.
fn credential_not_expired(expires_at: &str, now: &str) -> bool {
    match (parse(expires_at), parse(now)) {
        (Some(ts), Some(now)) => now.signed_duration_since(ts).num_seconds() <= 0,
        _ => true,
    }
}

/// Signed second difference `a - b` (positive when `a` is later than `b`).
fn signed_secs(a: &str, b: &str) -> i64 {
    match (parse(a), parse(b)) {
        (Some(a), Some(b)) => a.signed_duration_since(b).num_seconds(),
        _ => 0,
    }
}

fn parse(ts: &str) -> Option<DateTime<FixedOffset>> {
    DateTime::parse_from_rfc3339(ts).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(s: &str) -> Timestamp {
        s.to_string()
    }

    fn inputs<'a>(
        observation: &'a ControlPlaneObservation,
        expires_at: Option<&'a Timestamp>,
        now: &'a Timestamp,
    ) -> LocalTrustInputs<'a> {
        LocalTrustInputs {
            observation,
            credential_expires_at: expires_at,
            now,
        }
    }

    #[test]
    fn transport_failure_keeps_local_state() {
        let now = ts("2026-12-05T00:00:00Z");
        let effect = decide_local_trust(&inputs(&ControlPlaneObservation::Transport, None, &now));
        assert_eq!(effect, ControlPlaneEffect::KeepLocalState);
        assert!(!effect.voids_authorization());
    }

    #[test]
    fn transient_http_statuses_are_not_revocation() {
        let now = ts("2026-12-05T00:00:00Z");
        for code in [404, 408, 429, 500, 502, 503] {
            let obs = ControlPlaneObservation::status(code);
            let effect = decide_local_trust(&inputs(&obs, None, &now));
            assert_eq!(effect, ControlPlaneEffect::KeepLocalState, "HTTP {code}");
            assert!(!effect.voids_authorization());
        }
    }

    #[test]
    fn explicit_denial_voids_authorization() {
        let now = ts("2026-12-05T00:00:00Z");
        for code in [401, 403, 410] {
            let obs = ControlPlaneObservation::status(code);
            let effect = decide_local_trust(&inputs(&obs, None, &now));
            assert_eq!(effect, ControlPlaneEffect::Revoked, "HTTP {code}");
            assert!(effect.voids_authorization());
        }
    }

    #[test]
    fn healthy_status_keeps_authorization() {
        let now = ts("2026-12-05T00:00:00Z");
        let effect = decide_local_trust(&inputs(&ControlPlaneObservation::status(200), None, &now));
        assert_eq!(effect, ControlPlaneEffect::ReachableHealthy);
    }

    #[test]
    fn expired_credential_voids_authorization_without_server() {
        let now = ts("2026-12-05T00:00:00Z");
        let expires_at = ts("2026-12-01T00:00:00Z");
        // Even with the control plane answering 200, the local expiry decides.
        let effect = decide_local_trust(&inputs(
            &ControlPlaneObservation::status(200),
            Some(&expires_at),
            &now,
        ));
        assert_eq!(effect, ControlPlaneEffect::Expired);
        assert!(effect.voids_authorization());
    }

    #[test]
    fn not_yet_expired_credential_stays_valid() {
        let now = ts("2026-12-05T00:00:00Z");
        let expires_at = ts("2026-12-31T00:00:00Z");
        let effect = decide_local_trust(&inputs(
            &ControlPlaneObservation::Transport,
            Some(&expires_at),
            &now,
        ));
        assert_eq!(effect, ControlPlaneEffect::KeepLocalState);
    }

    #[test]
    fn unknown_expiry_is_not_treated_as_expired() {
        let now = ts("2026-12-05T00:00:00Z");
        let effect = decide_local_trust(&inputs(&ControlPlaneObservation::status(200), None, &now));
        assert_eq!(effect, ControlPlaneEffect::ReachableHealthy);
    }

    #[test]
    fn converge_revision_same_forward_rollback() {
        assert_eq!(converge_revision(7, 7), RevisionConvergence::Same);
        assert_eq!(
            converge_revision(7, 9),
            RevisionConvergence::Forward { from: 7, to: 9 }
        );
        assert_eq!(
            converge_revision(7, 5),
            RevisionConvergence::Rollback {
                local: 7,
                offered: 5
            }
        );
    }

    #[test]
    fn ledger_records_offline_windows_and_recovery() {
        let mut ledger = AutonomyLedger::new();
        let t0 = ts("2026-12-05T00:00:00Z");
        let t1 = ts("2026-12-05T00:05:00Z");
        let t2 = ts("2026-12-05T00:20:00Z");

        ledger.record(ControlPlaneEffect::KeepLocalState, &t0);
        assert!(ledger.is_offline());
        assert_eq!(ledger.offline_windows, 1);
        assert_eq!(ledger.transient_failures, 1);

        ledger.record(ControlPlaneEffect::ReachableHealthy, &t1);
        assert!(!ledger.is_offline());
        assert_eq!(ledger.last_recovery_secs, Some(300));

        // A second, longer window.
        // A second, longer window: the longest duration must be retained.
        ledger.record(ControlPlaneEffect::KeepLocalState, &t1);
        ledger.record(ControlPlaneEffect::KeepLocalState, &t2);
        ledger.record(ControlPlaneEffect::ReachableHealthy, &t2);
        assert_eq!(ledger.offline_windows, 2);
        assert_eq!(ledger.last_recovery_secs, Some(900));
        assert_eq!(ledger.max_offline_secs, Some(900));
    }

    #[test]
    fn revocation_closes_window_and_is_counted() {
        let mut ledger = AutonomyLedger::new();
        let t0 = ts("2026-12-05T00:00:00Z");
        let t1 = ts("2026-12-05T00:10:00Z");

        ledger.record(ControlPlaneEffect::KeepLocalState, &t0);
        ledger.record(ControlPlaneEffect::Revoked, &t1);
        assert!(!ledger.is_offline());
        assert_eq!(ledger.authorization_voided, 1);
        // The window was closed by the revocation, not by a healthy recovery.
        assert_eq!(ledger.last_recovery_secs, Some(600));

        // A subsequent healthy contact must not be treated as the end of the
        // same window again (the ledger is already back online).
        ledger.record(ControlPlaneEffect::ReachableHealthy, &t1);
        assert_eq!(ledger.offline_windows, 1);
    }
}
