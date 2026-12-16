//! Hole-punch session ledger (P1 打洞引擎弱 ②, 2026-12-15 architecture
//! review: "无打洞事务/双向 rendezvous" → 带 TTL/取消/预算的 PunchSession).
//!
//! Pure logic, no IO and no clock: the caller drives rounds (the agent's
//! 30s direct reconcile calls [`PunchSessionRegistry::tick`] once per
//! round) — same discipline as [`crate::p2p::FaceStabilizer`] and the
//! FLIP-002 backoff table.
//!
//! What a session **is**: one promote attempt at a peer's *public* face (a
//! real NAT-mapping spend — same-LAN / trusted-underlay / memory-face
//! promotes never open one). A session opens on the first public promote,
//! stays alive while the face is offered, and closes on
//! `handshake_verified` / `demote` / `cancel` / `stale`. Only **open**
//! sessions count against [`MAX_OPEN_PUNCH_SESSIONS`] — a dead face must
//! not lock a peer out of every future round.
//!
//! Lifecycle (one verdict per peer per round, fed by the planner):
//! - `Promote` (public) → open / supersede at the new face;
//! - `PendingKeep` → refresh the idle clock (the handshake gate may wait
//!   indefinitely; an in-flight link must never self-expire);
//! - `HandshakeVerified` / `Demoted` / `Cancel` → close (kept one round
//!   for diagnostics, reaped by the next [`PunchSessionRegistry::tick`]);
//! - `StaleCheck` → idle beyond [`PUNCH_SESSION_TTL_ROUNDS`] closes as
//!   `stale` (safety net for a session left open with no verdict).

use std::collections::BTreeMap;

use crate::p2p::endpoint::EndpointCandidate;
use crate::p2p::evidence::PunchCounters;

/// Idle rounds a session may go unrefreshed before it is judged stale
/// (3 × the 30s probe cadence ≈ 90s, the same order as
/// [`crate::p2p::MAX_PROMOTE_ATTEMPTS`]).
pub const PUNCH_SESSION_TTL_ROUNDS: u8 = 3;
/// Budget: at most this many **open** sessions at once (our dials plus
/// any peer-initiated punches tracked by [`PunchSessionRegistry::note_peer_initiated`]).
/// Beyond it the next public promote is deferred — a decision-log verdict,
/// never an error, and only on the Relay→public promote side (pending /
/// established links keep waiting on their own evidence clock, same rule
/// as the NET-STAB-11 NAT-evidence gate).
pub const MAX_OPEN_PUNCH_SESSIONS: usize = 4;

/// Terminal state of a punch session (diagnostics + budget accounting).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum PunchSessionEnd {
    /// WireGuard handshake seen on the promoted face — the spend landed.
    #[serde(rename = "handshake")]
    HandshakeVerified,
    /// Promote attempts exhausted / degraded / peer died — fell back.
    #[serde(rename = "demote")]
    Demoted,
    /// A new face superseded it, the peer left the candidate set, or the
    /// direct toggle switched off (never an error).
    #[serde(rename = "cancel")]
    Cancelled,
    /// No refresh within [`PUNCH_SESSION_TTL_ROUNDS`]; the session closed
    /// itself and the next round may reopen.
    #[serde(rename = "stale")]
    Stale,
}

impl PunchSessionEnd {
    /// Contract label for the decision log (`handshake` / `demote` /
    /// `cancel` / `stale`).
    pub fn as_str(self) -> &'static str {
        match self {
            PunchSessionEnd::HandshakeVerified => "handshake",
            PunchSessionEnd::Demoted => "demote",
            PunchSessionEnd::Cancelled => "cancel",
            PunchSessionEnd::Stale => "stale",
        }
    }
}

/// One hole-punch attempt at a public face.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PunchSession {
    /// Peer wg public key (the session's peer identity).
    pub public_key: String,
    /// The public face being dialed (`ip:port`).
    pub target: EndpointCandidate,
    /// Round the session was opened (first promote) — the TTL clock.
    pub opened_round: u8,
    /// Round of the last refresh (Keep / re-promote refreshes it).
    pub last_seen_round: u8,
    /// Opened by a peer-initiated punch landing on us (the bidirectional
    /// rendezvous half) rather than our own dial.
    pub peer_initiated: bool,
    /// Closed — kept one round for diagnostics, excluded from the budget.
    pub ended: Option<PunchSessionEnd>,
}

impl PunchSession {
    /// Rounds since the session was opened.
    pub fn age_rounds(&self, now_round: u8) -> u8 {
        now_round.wrapping_sub(self.opened_round)
    }

    /// Rounds since the last refresh (a Keep refreshes it, so an in-flight
    /// pending link never ages out while the handshake gate waits).
    pub fn idle_rounds(&self, now_round: u8) -> u8 {
        now_round.wrapping_sub(self.last_seen_round)
    }
}

/// Outcome of feeding one round to a session: whether the round kept the
/// session in flight, plus an optional terminal verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PunchRoundOutcome {
    /// The round kept the session open (a promote / pending Keep).
    pub spent: bool,
    /// The session terminated this round (`None` = still open / no session).
    pub ended: Option<PunchSessionEnd>,
}

impl PunchRoundOutcome {
    const OPEN: Self = Self {
        spent: false,
        ended: None,
    };
    const CLOSED: Self = Self {
        spent: false,
        ended: Some(PunchSessionEnd::Cancelled),
    };

    fn ended_with(end: PunchSessionEnd) -> Self {
        Self {
            spent: false,
            ended: Some(end),
        }
    }
}

/// What the planner saw for one peer this round (the session verdict).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PunchRound {
    /// A public promote was issued this round (budget spend + TTL start).
    Promote,
    /// Still DirectPending: the handshake gate is waiting — refresh idle.
    PendingKeep,
    /// Fresh handshake on the promoted face — the spend landed.
    HandshakeVerified,
    /// Fell back to relay (attempts exhausted / degraded / dead).
    Demoted,
    /// Administrative cancel (peer left the set / face superseded /
    /// toggle off).
    Cancel,
    /// TTL check for a session with no verdict this round.
    StaleCheck,
}

/// Punch session table (public key → session), retained across rounds by
/// the agent's direct manager. One session per peer: a new face supersedes
/// the old one with [`PunchSessionEnd::Cancelled`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PunchSessionRegistry {
    sessions: BTreeMap<String, PunchSession>,
    /// Current round counter (advanced by [`PunchSessionRegistry::tick`],
    /// once per reconcile round — the TTL clock).
    round: u8,
    /// Cumulative transaction outcomes since start (P1 ③ evidence chain).
    counters: PunchCounters,
}

impl PunchSessionRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Advance one round: reap the sessions that closed last round (one
    /// round of diagnostic visibility) and tick the TTL clock. Called once
    /// per direct-reconcile round by the owner.
    pub fn tick(&mut self) {
        self.reap_closed();
        self.round = self.round.wrapping_add(1);
    }

    /// The current round (diagnostics / tests).
    pub fn round(&self) -> u8 {
        self.round
    }

    /// Cumulative transaction counters (SLO / evidence chain).
    pub fn counters(&self) -> PunchCounters {
        self.counters
    }

    /// Record one gate defer verdict (planner-side refusal: full budget or
    /// both-ends Costly) in the evidence chain.
    pub fn note_defer(&mut self, by_nat: bool) {
        if by_nat {
            self.counters.nat_defers = self.counters.nat_defers.saturating_add(1);
        } else {
            self.counters.budget_defers = self.counters.budget_defers.saturating_add(1);
        }
    }

    /// Sessions currently counting against the budget (open only).
    pub fn open_count(&self) -> usize {
        self.sessions.values().filter(|s| s.ended.is_none()).count()
    }

    /// The live session of one peer (`None` = none / already closed).
    pub fn get(&self, public_key: &str) -> Option<&PunchSession> {
        self.sessions.get(public_key).filter(|s| s.ended.is_none())
    }

    /// The latest session of one peer including a just-closed one
    /// (diagnostics).
    pub fn latest(&self, public_key: &str) -> Option<&PunchSession> {
        self.sessions.get(public_key)
    }

    /// Open sessions, sorted by peer key (deterministic).
    pub fn open(&self) -> Vec<&PunchSession> {
        self.sessions
            .values()
            .filter(|s| s.ended.is_none())
            .collect()
    }

    /// Whether a new public promote fits the budget (open < max). Callers
    /// only consult this on the Relay→public promote side — an existing
    /// pending/established link never gets yanked by the budget.
    pub fn can_spend(&self) -> bool {
        self.open_count() < MAX_OPEN_PUNCH_SESSIONS
    }

    /// Open (or supersede at the new face) a session for a public promote.
    /// Same face = keep the original TTL clock; a different face closes the
    /// old session with [`PunchSessionEnd::Cancelled`] and opens fresh.
    pub fn begin(&mut self, public_key: &str, target: EndpointCandidate) -> PunchRoundOutcome {
        self.observe(public_key, target, PunchRound::Promote)
    }

    /// Track a punch the **peer** landed toward us (the bidirectional
    /// rendezvous half: the peer spends its own budget; we only mirror the
    /// session so the evidence chain sees both directions). Refreshes an
    /// existing session on the same face, otherwise opens one.
    pub fn note_peer_initiated(&mut self, public_key: &str, target: EndpointCandidate) {
        let same_face = self
            .sessions
            .get(public_key)
            .is_some_and(|s| s.ended.is_none() && s.target == target);
        if same_face {
            if let Some(session) = self.sessions.get_mut(public_key) {
                session.last_seen_round = self.round;
                session.peer_initiated = true;
            }
            return;
        }
        if let Some(session) = self.sessions.get_mut(public_key) {
            if session.ended.is_none() {
                session.ended = Some(PunchSessionEnd::Cancelled);
                self.counters.cancelled = self.counters.cancelled.saturating_add(1);
            }
        }
        self.counters.peer_initiated = self.counters.peer_initiated.saturating_add(1);
        self.sessions.insert(
            public_key.to_string(),
            PunchSession {
                public_key: public_key.to_string(),
                target,
                opened_round: self.round,
                last_seen_round: self.round,
                peer_initiated: true,
                ended: None,
            },
        );
    }

    /// Advance one round for one peer (the planner's per-peer verdict):
    ///
    /// - `Promote` → open / supersede at the promoted face (`spent`);
    /// - `PendingKeep` → refresh idle, keep open (`spent` while in flight);
    /// - `HandshakeVerified` / `Demoted` / `Cancel` → close (no spend);
    /// - `StaleCheck` → close as [`PunchSessionEnd::Stale`] when idle
    ///   beyond [`PUNCH_SESSION_TTL_ROUNDS`], else keep (`spent`);
    /// - no live session → nothing spent, nothing minted (absence of
    ///   evidence never invents a session — except `Promote`, which *is*
    ///   the evidence and opens one).
    pub fn observe(
        &mut self,
        public_key: &str,
        target: EndpointCandidate,
        round: PunchRound,
    ) -> PunchRoundOutcome {
        match round {
            PunchRound::HandshakeVerified => match self.sessions.get_mut(public_key) {
                Some(session) if session.ended.is_none() => {
                    session.last_seen_round = self.round;
                    let outcome = PunchRoundOutcome::ended_with(PunchSessionEnd::HandshakeVerified);
                    session.ended = outcome.ended;
                    self.counters.handshake_verified =
                        self.counters.handshake_verified.saturating_add(1);
                    outcome
                }
                _ => PunchRoundOutcome::OPEN,
            },
            PunchRound::Demoted => match self.sessions.get_mut(public_key) {
                Some(session) if session.ended.is_none() => {
                    let outcome = PunchRoundOutcome::ended_with(PunchSessionEnd::Demoted);
                    session.ended = outcome.ended;
                    self.counters.demoted = self.counters.demoted.saturating_add(1);
                    outcome
                }
                _ => PunchRoundOutcome::OPEN,
            },
            PunchRound::Cancel => match self.sessions.get_mut(public_key) {
                Some(session) if session.ended.is_none() => {
                    let outcome = PunchRoundOutcome::CLOSED;
                    session.ended = outcome.ended;
                    self.counters.cancelled = self.counters.cancelled.saturating_add(1);
                    outcome
                }
                _ => PunchRoundOutcome::OPEN,
            },
            PunchRound::Promote => {
                let same_face = self
                    .sessions
                    .get(public_key)
                    .is_some_and(|s| s.ended.is_none() && s.target == target);
                if same_face {
                    if let Some(session) = self.sessions.get_mut(public_key) {
                        session.last_seen_round = self.round;
                    }
                    return PunchRoundOutcome {
                        spent: true,
                        ended: None,
                    };
                }
                // No session, a closed one, or a different face: open fresh
                // (a supersede cancels the old spend via `begin`'s insert).
                if let Some(session) = self.sessions.get_mut(public_key) {
                    if session.ended.is_none() {
                        session.ended = Some(PunchSessionEnd::Cancelled);
                        self.counters.cancelled = self.counters.cancelled.saturating_add(1);
                    }
                }
                self.counters.public_promotes = self.counters.public_promotes.saturating_add(1);
                self.sessions.insert(
                    public_key.to_string(),
                    PunchSession {
                        public_key: public_key.to_string(),
                        target,
                        opened_round: self.round,
                        last_seen_round: self.round,
                        peer_initiated: false,
                        ended: None,
                    },
                );
                PunchRoundOutcome {
                    spent: true,
                    ended: None,
                }
            }
            PunchRound::PendingKeep => {
                let live = self.sessions.get(public_key).filter(|s| s.ended.is_none());
                match live {
                    // Refresh the same face (or a peer-initiated session
                    // whose face the planner sees differently).
                    Some(session) if session.target == target || session.peer_initiated => {
                        if let Some(session) = self.sessions.get_mut(public_key) {
                            session.last_seen_round = self.round;
                        }
                        PunchRoundOutcome {
                            spent: true,
                            ended: None,
                        }
                    }
                    // A different face while pending: supersede.
                    Some(_) => self.observe(public_key, target, PunchRound::Promote),
                    // No session (pending via a LAN/underlay promote — no
                    // NAT spend, so no session): mint nothing.
                    None => PunchRoundOutcome::OPEN,
                }
            }
            PunchRound::StaleCheck => match self.sessions.get_mut(public_key) {
                Some(session) if session.ended.is_none() => {
                    if session.idle_rounds(self.round) > PUNCH_SESSION_TTL_ROUNDS {
                        let outcome = PunchRoundOutcome::ended_with(PunchSessionEnd::Stale);
                        session.ended = outcome.ended;
                        self.counters.stale = self.counters.stale.saturating_add(1);
                        outcome
                    } else {
                        PunchRoundOutcome {
                            spent: true,
                            ended: None,
                        }
                    }
                }
                _ => PunchRoundOutcome::OPEN,
            },
        }
    }

    /// Cancel every session not in `wanted` (peer left the candidate set /
    /// revoked / direct toggle off). Returns the keys cancelled (decision
    /// log / evidence chain).
    pub fn retain_live(&mut self, wanted: &[String]) -> Vec<String> {
        let wanted: std::collections::BTreeSet<&str> = wanted.iter().map(|k| k.as_str()).collect();
        let mut cancelled = Vec::new();
        for (key, session) in &mut self.sessions {
            if session.ended.is_none() && !wanted.contains(key.as_str()) {
                session.ended = Some(PunchSessionEnd::Cancelled);
                self.counters.cancelled = self.counters.cancelled.saturating_add(1);
                cancelled.push(key.clone());
            }
        }
        cancelled
    }

    /// Drop terminal sessions (called by [`PunchSessionRegistry::tick`] so
    /// each close stays visible for exactly one round).
    pub fn reap_closed(&mut self) {
        self.sessions.retain(|_, session| session.ended.is_none());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::test_support::public;

    fn face(port: u16) -> EndpointCandidate {
        public("203.0.113.7", port)
    }

    #[test]
    fn begin_opens_a_session_and_spends_budget_once() {
        let mut reg = PunchSessionRegistry::new();
        let out = reg.begin("peer-a", face(51820));
        assert!(out.spent);
        assert_eq!(out.ended, None);
        assert_eq!(reg.open_count(), 1);
        assert!(reg.can_spend());

        // Same face again: keeps the original TTL clock, still one session.
        let again = reg.begin("peer-a", face(51820));
        assert!(again.spent);
        assert_eq!(reg.open_count(), 1);
        assert_eq!(reg.get("peer-a").unwrap().opened_round, reg.round());
    }

    #[test]
    fn a_new_face_supersedes_the_old_session_with_cancel() {
        let mut reg = PunchSessionRegistry::new();
        reg.begin("peer-a", face(51820));
        reg.tick();
        let out = reg.begin("peer-a", face(40001));
        assert!(out.spent);
        let latest = reg.latest("peer-a").unwrap();
        assert_eq!(latest.target, face(40001));
        assert_eq!(latest.ended, None);
        // One entry per peer: the budget counts exactly the new spend.
        assert_eq!(reg.open_count(), 1);
    }

    #[test]
    fn handshake_verdict_closes_the_session_and_frees_budget() {
        let mut reg = PunchSessionRegistry::new();
        reg.begin("peer-a", face(51820));
        reg.tick();
        let out = reg.observe("peer-a", face(51820), PunchRound::HandshakeVerified);
        assert!(!out.spent);
        assert_eq!(out.ended, Some(PunchSessionEnd::HandshakeVerified));
        assert_eq!(reg.open_count(), 0, "closed sessions leave the budget");
        assert!(reg.can_spend());
        // Diagnostics keep the terminal record until the next tick.
        assert_eq!(
            reg.latest("peer-a").unwrap().ended,
            Some(PunchSessionEnd::HandshakeVerified)
        );
        reg.tick();
        assert!(reg.latest("peer-a").is_none(), "reaped after one round");
    }

    #[test]
    fn stale_after_idle_beyond_the_ttl_rounds() {
        let mut reg = PunchSessionRegistry::new();
        reg.begin("peer-a", face(51820));
        // Idle rounds 1..=TTL: still open.
        for _ in 0..PUNCH_SESSION_TTL_ROUNDS {
            reg.tick();
            let out = reg.observe("peer-a", face(51820), PunchRound::StaleCheck);
            assert!(out.spent, "round {} must keep the session", reg.round());
            assert_eq!(out.ended, None);
        }
        // One round further: idle > TTL → stale.
        reg.tick();
        let out = reg.observe("peer-a", face(51820), PunchRound::StaleCheck);
        assert!(!out.spent);
        assert_eq!(out.ended, Some(PunchSessionEnd::Stale));
        assert_eq!(reg.open_count(), 0);
        // A stale face is not a lock-out: the next promote reopens.
        assert!(reg.can_spend());
        assert!(reg.begin("peer-a", face(51820)).spent);
    }

    #[test]
    fn pending_keep_refreshes_the_idle_clock() {
        let mut reg = PunchSessionRegistry::new();
        reg.begin("peer-a", face(51820));
        // The handshake gate legitimately waits: Keep every round refreshes
        // idle, so an in-flight link never self-expires.
        for _ in 0..10 {
            reg.tick();
            let out = reg.observe("peer-a", face(51820), PunchRound::PendingKeep);
            assert!(out.spent, "round {}", reg.round());
            assert_eq!(out.ended, None);
        }
        assert_eq!(reg.open_count(), 1);
        // Only silence (no Keep) ages the session out.
        for _ in 0..PUNCH_SESSION_TTL_ROUNDS {
            reg.tick();
            let out = reg.observe("peer-a", face(51820), PunchRound::StaleCheck);
            assert_eq!(out.ended, None, "idle {} still fresh", reg.round());
        }
        reg.tick();
        let out = reg.observe("peer-a", face(51820), PunchRound::StaleCheck);
        assert_eq!(out.ended, Some(PunchSessionEnd::Stale));
    }

    #[test]
    fn pending_keep_without_a_session_mints_nothing() {
        // A pending promote through a LAN/underlay face never opened a
        // session (no NAT spend): PendingKeep must not invent one.
        let mut reg = PunchSessionRegistry::new();
        let out = reg.observe("peer-lan", face(51820), PunchRound::PendingKeep);
        assert!(!out.spent);
        assert_eq!(out.ended, None);
        assert!(reg.sessions.is_empty());
        assert_eq!(reg.open_count(), 0);
    }

    #[test]
    fn budget_gate_defers_the_next_public_promote_at_max_open() {
        let mut reg = PunchSessionRegistry::new();
        for i in 0..MAX_OPEN_PUNCH_SESSIONS {
            assert!(reg.can_spend(), "session {i} fits");
            reg.begin(&format!("peer-{i}"), face(51820));
        }
        assert!(!reg.can_spend(), "budget is full");
        // Closing one frees exactly one slot.
        reg.observe("peer-0", face(51820), PunchRound::Demoted);
        assert!(reg.can_spend());
    }

    #[test]
    fn retain_live_cancels_peers_outside_the_candidate_set() {
        let mut reg = PunchSessionRegistry::new();
        reg.begin("peer-a", face(51820));
        reg.begin("peer-b", face(51821));
        let cancelled = reg.retain_live(&["peer-a".to_string()]);
        assert_eq!(cancelled, vec!["peer-b".to_string()]);
        assert_eq!(reg.open_count(), 1);
        assert_eq!(
            reg.latest("peer-b").unwrap().ended,
            Some(PunchSessionEnd::Cancelled)
        );
        // The next tick reaps the cancelled record.
        reg.tick();
        assert!(reg.latest("peer-b").is_none());
    }

    #[test]
    fn demote_and_cancel_close_without_spending() {
        let mut reg = PunchSessionRegistry::new();
        reg.begin("peer-a", face(51820));
        let demote = reg.observe("peer-a", face(51820), PunchRound::Demoted);
        assert!(!demote.spent);
        assert_eq!(demote.ended, Some(PunchSessionEnd::Demoted));

        reg.begin("peer-b", face(51820));
        let cancel = reg.observe("peer-b", face(51820), PunchRound::Cancel);
        assert!(!cancel.spent);
        assert_eq!(cancel.ended, Some(PunchSessionEnd::Cancelled));
        assert_eq!(reg.open_count(), 0);
    }

    #[test]
    fn observe_without_a_live_session_spends_nothing() {
        let mut reg = PunchSessionRegistry::new();
        // Terminal verdicts on an unknown peer: no entry minted, no budget
        // spent (absence of evidence never invents a session).
        for round in [
            PunchRound::HandshakeVerified,
            PunchRound::Demoted,
            PunchRound::Cancel,
            PunchRound::StaleCheck,
        ] {
            let out = reg.observe("ghost", face(51820), round);
            assert!(!out.spent, "{round:?}");
        }
        assert!(reg.sessions.is_empty());
        // A promote is the evidence itself: it opens a session even from
        // nothing, and PendingKeep on a *different* face supersedes it.
        assert!(reg.observe("peer-x", face(1), PunchRound::Promote).spent);
        let out = reg.observe("peer-x", face(2), PunchRound::PendingKeep);
        assert!(out.spent);
        assert_eq!(reg.latest("peer-x").unwrap().target, face(2));
    }

    #[test]
    fn peer_initiated_sessions_are_tracked_and_refreshed() {
        let mut reg = PunchSessionRegistry::new();
        reg.note_peer_initiated("peer-a", face(51820));
        assert_eq!(reg.open_count(), 1);
        assert!(reg.get("peer-a").unwrap().peer_initiated);
        // The peer's own dial keeps the idle clock fresh even when the
        // planner sees no local promote for that face.
        reg.tick();
        let out = reg.observe("peer-a", face(51820), PunchRound::PendingKeep);
        assert!(out.spent);
        assert_eq!(reg.get("peer-a").unwrap().last_seen_round, reg.round());
        // A handshake verdict closes it like any other session.
        let out = reg.observe("peer-a", face(51820), PunchRound::HandshakeVerified);
        assert_eq!(out.ended, Some(PunchSessionEnd::HandshakeVerified));
        assert_eq!(reg.open_count(), 0);
    }

    #[test]
    fn end_labels_are_the_decision_log_contract() {
        assert_eq!(PunchSessionEnd::HandshakeVerified.as_str(), "handshake");
        assert_eq!(PunchSessionEnd::Demoted.as_str(), "demote");
        assert_eq!(PunchSessionEnd::Cancelled.as_str(), "cancel");
        assert_eq!(PunchSessionEnd::Stale.as_str(), "stale");
    }

    #[test]
    fn age_and_idle_counters_wrap_safely() {
        let session = PunchSession {
            public_key: "p".into(),
            target: face(1),
            opened_round: 250,
            last_seen_round: 254,
            peer_initiated: false,
            ended: None,
        };
        // Wrapping subtraction: round 2 after 250 = 8 rounds; round 2 after
        // 254 = 4 idle rounds.
        assert_eq!(session.age_rounds(2), 8);
        assert_eq!(session.idle_rounds(2), 4);
    }

    #[test]
    fn counters_track_every_lifecycle_transition() {
        let mut reg = PunchSessionRegistry::new();
        assert_eq!(reg.counters(), PunchCounters::default());
        reg.begin("a", face(1));
        reg.begin("b", face(2));
        reg.begin("b", face(3)); // supersedes b → cancelled + public_promotes
        reg.begin("c", face(4));
        reg.note_peer_initiated("d", face(5)); // peer_initiated
        reg.observe("a", face(1), PunchRound::HandshakeVerified);
        reg.observe("c", face(4), PunchRound::Demoted);
        for _ in 0..=PUNCH_SESSION_TTL_ROUNDS {
            reg.tick();
        }
        reg.observe("b", face(3), PunchRound::StaleCheck);
        reg.retain_live(&["a".to_string()]); // cancels "d"
        let c = reg.counters();
        assert_eq!(c.public_promotes, 4, "a + b + b supersede + c");
        assert_eq!(c.handshake_verified, 1);
        assert_eq!(c.demoted, 1);
        assert_eq!(c.peer_initiated, 1);
        assert_eq!(c.stale, 1);
        assert_eq!(c.cancelled, 2, "b supersede + d retain_live");
        assert_eq!(c.handshake_rate_pct(), Some(33.3));
        reg.note_defer(true);
        reg.note_defer(false);
        assert_eq!(reg.counters().nat_defers, 1);
        assert_eq!(reg.counters().budget_defers, 1);
    }
}
