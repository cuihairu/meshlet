//! Unified hole-punch evidence chain (P1 打洞引擎弱 ③, 2026-12-15
//! architecture review: "③统一打洞证据链；cone NAT 先做，对称 NAT 继续走中继").
//!
//! Pure data + formatting, no IO and no clock. One evidence vocabulary spans
//! the whole punch lifecycle so a post-mortem can answer *why* a public dial
//! was tried or refused without scraping free-text logs:
//!
//! 1. **Candidate provenance** ([`CandidateOrigin`]): was the dialed face a
//!    real NAT mapping read back from the hub's WireGuard kernel
//!    ([`CandidateOrigin::WgReadback`]), or only the hub's HTTP source-IP +
//!    listen-port guess ([`CandidateOrigin::HeartbeatGuess`]), or a LAN /
//!    trusted-underlay / discovered / remembered face?
//! 2. **Two-ended NAT evidence**: the local STUN verdict and the peer's
//!    presence-shared verdict, plus the `punch_worth_attempting` gate result.
//! 3. **Punch transaction** ([`PunchSessionSnapshot`]): the open (or
//!    just-closed) [`crate::p2p::PunchSession`], who initiated it (our dial vs
//!    the peer's rendezvous half) and how it ended.
//! 4. **Budget & outcome accounting** ([`PunchCounters`]): open sessions vs
//!    `MAX_OPEN_PUNCH_SESSIONS`, plus cumulative promotes / handshakes /
//!    demotes / cancels / stales / budget & NAT defers.
//!
//! Wire-compatibility red line: [`crate::p2p::EndpointKind`] and
//! [`crate::p2p::EndpointCandidate`] keep their exact serde shapes (older
//! builds reject unknown enum variants, so *provenance* rides in its own
//! `#[serde(default)]` structures rather than a new `EndpointKind` variant).
//! Every new wire field defaults cleanly on older peers, and `None` / empty
//! values are skipped on serialize so an uninstrumented round stays compact.

use serde::{Deserialize, Serialize};

use crate::p2p::endpoint::EndpointCandidate;
use crate::p2p::nat::PunchSuitability;
use crate::p2p::punch::{PunchSession, PunchSessionEnd};

/// Where a candidate face came from (provenance, not a new endpoint class).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum CandidateOrigin {
    /// RFC1918 address self-reported by the peer's heartbeat.
    SelfReportLan,
    /// Public IP observed on the peer's HTTP heartbeat + its reported wg
    /// listen port — a *guess* at the NAT mapping (the HTTP source port is
    /// not the UDP mapping port).
    HeartbeatGuess,
    /// Operator-trusted third-party overlay address (`trusted_underlays`).
    TrustedUnderlay,
    /// Real WireGuard peer endpoint read back from the hub's kernel — the
    /// actual NAT mapping (including the real UDP port) peers dial.
    WgReadback,
    /// Discovered locally on the LAN via the discovery beacon (matched by
    /// authorized WireGuard public key).
    LanDiscovery,
    /// Remembered active face from the last established direct link.
    MemoryFace,
}

impl CandidateOrigin {
    /// Snake-case contract label (decision log / heartbeat / SLO).
    pub fn as_str(self) -> &'static str {
        match self {
            CandidateOrigin::SelfReportLan => "self_report_lan",
            CandidateOrigin::HeartbeatGuess => "heartbeat_guess",
            CandidateOrigin::TrustedUnderlay => "trusted_underlay",
            CandidateOrigin::WgReadback => "wg_readback",
            CandidateOrigin::LanDiscovery => "lan_discovery",
            CandidateOrigin::MemoryFace => "memory_face",
        }
    }

    /// Whether the face is backed by a kernel read-back rather than an
    /// inference/guess (only [`CandidateOrigin::WgReadback`] today).
    pub fn is_kernel_verified(self) -> bool {
        matches!(self, CandidateOrigin::WgReadback)
    }
}

/// One candidate face paired with its provenance (hub → agent distribution).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CandidateOriginEntry {
    /// The candidate face (`ip:port` + endpoint kind).
    pub candidate: EndpointCandidate,
    /// How this face was obtained.
    pub origin: CandidateOrigin,
}

/// Wire-safe snapshot of one hole-punch session (live or just closed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PunchSessionSnapshot {
    /// The public face being dialed.
    pub target: EndpointCandidate,
    /// Provenance of `target` (`None` = face not seen in this hub's list,
    /// e.g. a peer-initiated face outside the advertised table).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<CandidateOrigin>,
    /// True when the peer's own punch opened/refreshed this session (the
    /// bidirectional rendezvous half).
    pub peer_initiated: bool,
    /// Round the session was opened.
    pub opened_round: u8,
    /// Round of the last refresh.
    pub last_seen_round: u8,
    /// Terminal state (`None` = still open).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<PunchSessionEnd>,
}

impl PunchSessionSnapshot {
    /// Snapshot a session with its known provenance.
    pub fn of(session: &PunchSession, origin: Option<CandidateOrigin>) -> Self {
        Self {
            target: session.target,
            origin,
            peer_initiated: session.peer_initiated,
            opened_round: session.opened_round,
            last_seen_round: session.last_seen_round,
            ended: session.ended,
        }
    }
}

/// The unified per-peer punch evidence for one reconcile round: candidate
/// provenance + two-ended NAT verdicts + transaction snapshot + budget
/// headroom. Attached to `PeerDecisionRecord` (agent), `DecisionEvent`
/// (`agent-decisions.jsonl`) and `DirectLinkStatus` (heartbeat → hub/console).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PunchEvidence {
    /// The face this verdict concerns (`None` = no direct face / pure relay).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<EndpointCandidate>,
    /// Provenance of `candidate` (`None` = unknown / legacy hub).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<CandidateOrigin>,
    /// Local STUN punch-suitability verdict (`None` = not configured / not run).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_nat: Option<PunchSuitability>,
    /// Peer's shared STUN verdict (`None` = not reported by the peer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_nat: Option<PunchSuitability>,
    /// Result of the two-ended NAT gate (`None` = not a public hole punch).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_punch: Option<bool>,
    /// The peer's live (or just-closed) punch session this round.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<PunchSessionSnapshot>,
    /// Open punch sessions on this host (budget numerator).
    pub open_sessions: usize,
    /// Maximum concurrent open punch sessions (budget denominator).
    pub max_sessions: usize,
}

/// Punch-session budget headroom for one host (`open` / `max`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PunchBudget {
    /// Open punch sessions right now.
    pub open: usize,
    /// Maximum concurrent open punch sessions.
    pub max: usize,
}

impl PunchBudget {
    pub fn new(open: usize, max: usize) -> Self {
        Self { open, max }
    }
}

impl PunchEvidence {
    /// Assemble the round's evidence for one peer.
    pub fn new(
        candidate: Option<EndpointCandidate>,
        origin: Option<CandidateOrigin>,
        local_nat: Option<PunchSuitability>,
        peer_nat: Option<PunchSuitability>,
        is_public_punch: bool,
        session: Option<PunchSessionSnapshot>,
        budget: PunchBudget,
    ) -> Self {
        let can_punch = if is_public_punch {
            Some(crate::p2p::punch_worth_attempting(
                local_nat.as_ref(),
                peer_nat.as_ref(),
            ))
        } else {
            None
        };
        Self {
            candidate,
            origin,
            local_nat,
            peer_nat,
            can_punch,
            session,
            open_sessions: budget.open,
            max_sessions: budget.max,
        }
    }

    /// True when every optional section is empty (nothing worth serializing).
    pub fn is_empty(&self) -> bool {
        self.candidate.is_none()
            && self.origin.is_none()
            && self.local_nat.is_none()
            && self.peer_nat.is_none()
            && self.can_punch.is_none()
            && self.session.is_none()
            && self.open_sessions == 0
    }

    /// Compact one-line summary for logs/CLI (never an input to switching):
    /// `face=wg_readback nat=ok budget=1/4 session=open@r1 (peer_initiated)`
    /// or `face=heartbeat_guess nat=blocked(costly/costly) budget=0/4`.
    pub fn summary(&self) -> String {
        let face = self.origin.map(|o| o.as_str()).unwrap_or("unknown");
        let nat = match (self.can_punch, &self.local_nat, &self.peer_nat) {
            (Some(false), l, r) => {
                format!(
                    "blocked({}/{})",
                    nat_label(l.as_ref()),
                    nat_label(r.as_ref())
                )
            }
            (Some(true), l, r) => {
                format!("ok({}/{})", nat_label(l.as_ref()), nat_label(r.as_ref()))
            }
            (None, _, _) => "n/a".to_string(),
        };
        let session = match &self.session {
            None => "none".to_string(),
            Some(s) => match s.ended {
                None => format!(
                    "open@r{}{}",
                    s.opened_round,
                    if s.peer_initiated {
                        "(peer_initiated)"
                    } else {
                        ""
                    }
                ),
                Some(end) => format!("ended:{}", end.as_str()),
            },
        };
        format!(
            "face={face} nat={nat} budget={}/{} session={session}",
            self.open_sessions, self.max_sessions
        )
    }
}

/// Compact NAT verdict label for [`PunchEvidence::summary`].
fn nat_label(verdict: Option<&PunchSuitability>) -> &'static str {
    match verdict {
        Some(PunchSuitability::Suitable { .. }) => "suitable",
        Some(PunchSuitability::Costly { .. }) => "costly",
        Some(PunchSuitability::Undetermined { .. }) => "undetermined",
        Some(PunchSuitability::NoEvidence { .. }) => "no_evidence",
        None => "unknown",
    }
}

/// Cumulative punch-transaction counters since process start (resets on
/// restart, same discipline as [`crate::p2p::PunchSessionRegistry`]).
/// Pure counters — observation only, never a switching input.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PunchCounters {
    /// Public promotes that opened (or superseded) a session.
    #[serde(default)]
    pub public_promotes: u64,
    /// Sessions closed by a fresh WireGuard handshake (the punch landed).
    #[serde(default)]
    pub handshake_verified: u64,
    /// Sessions closed by falling back to relay (attempts exhausted / degraded).
    #[serde(default)]
    pub demoted: u64,
    /// Sessions closed administratively (face superseded / peer left / toggle off).
    #[serde(default)]
    pub cancelled: u64,
    /// Sessions closed by the idle TTL safety net.
    #[serde(default)]
    pub stale: u64,
    /// Peer-initiated punch sessions mirrored (the bidirectional half).
    #[serde(default)]
    pub peer_initiated: u64,
    /// Public promotes deferred because the session budget was full.
    #[serde(default)]
    pub budget_defers: u64,
    /// Public promotes deferred because both ends reported Costly mappings.
    #[serde(default)]
    pub nat_defers: u64,
}

impl PunchCounters {
    /// Punch success rate over *resolved* spends (handshake / demote / stale;
    /// administrative cancels are not counted as failures):
    /// `handshake_verified / (handshake_verified + demoted + stale) * 100`.
    /// `None` when no spend has resolved yet (honest "no sample", not 0%).
    pub fn handshake_rate_pct(&self) -> Option<f64> {
        let resolved = self
            .handshake_verified
            .saturating_add(self.demoted)
            .saturating_add(self.stale);
        if resolved == 0 {
            return None;
        }
        let pct = (self.handshake_verified as f64 * 1000.0 / resolved as f64).round() / 10.0;
        Some(pct)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::nat::NatMappingBehavior;
    use crate::p2p::punch::PunchSessionRegistry;
    use crate::p2p::test_support::{lan, public};

    fn costly() -> PunchSuitability {
        PunchSuitability::Costly {
            behavior: NatMappingBehavior::AddressAndPortDependent,
        }
    }

    #[test]
    fn origin_labels_and_kernel_verified_contract() {
        assert_eq!(CandidateOrigin::SelfReportLan.as_str(), "self_report_lan");
        assert_eq!(CandidateOrigin::HeartbeatGuess.as_str(), "heartbeat_guess");
        assert_eq!(
            CandidateOrigin::TrustedUnderlay.as_str(),
            "trusted_underlay"
        );
        assert_eq!(CandidateOrigin::WgReadback.as_str(), "wg_readback");
        assert_eq!(CandidateOrigin::LanDiscovery.as_str(), "lan_discovery");
        assert_eq!(CandidateOrigin::MemoryFace.as_str(), "memory_face");
        assert!(CandidateOrigin::WgReadback.is_kernel_verified());
        assert!(!CandidateOrigin::HeartbeatGuess.is_kernel_verified());
    }

    #[test]
    fn evidence_carries_both_ends_nat_gate_only_for_public_punches() {
        // Both Costly → can_punch = Some(false), summary names both sides.
        let ev = PunchEvidence::new(
            Some(public("203.0.113.7", 51820)),
            Some(CandidateOrigin::HeartbeatGuess),
            Some(costly()),
            Some(costly()),
            true,
            None,
            PunchBudget::new(0, 4),
        );
        assert_eq!(ev.can_punch, Some(false));
        assert_eq!(
            ev.summary(),
            "face=heartbeat_guess nat=blocked(costly/costly) budget=0/4 session=none"
        );

        // LAN face → NAT gate not applicable (None), never blocks.
        let lan_ev = PunchEvidence::new(
            Some(lan("192.168.1.50", 51820)),
            Some(CandidateOrigin::SelfReportLan),
            Some(costly()),
            Some(costly()),
            false,
            None,
            PunchBudget::new(2, 4),
        );
        assert_eq!(lan_ev.can_punch, None);
        assert!(lan_ev.summary().contains("nat=n/a"));

        // Missing verdicts never invent a block.
        let unknown = PunchEvidence::new(
            Some(public("203.0.113.7", 51820)),
            Some(CandidateOrigin::WgReadback),
            None,
            Some(costly()),
            true,
            None,
            PunchBudget::new(0, 4),
        );
        assert_eq!(unknown.can_punch, Some(true));
        assert!(unknown.summary().contains("nat=ok(unknown/costly)"));
    }

    #[test]
    fn session_snapshot_marks_open_and_ended_states() {
        let mut reg = PunchSessionRegistry::new();
        reg.begin("peer-a", public("203.0.113.7", 51820));
        let live = PunchSessionSnapshot::of(
            reg.get("peer-a").unwrap(),
            Some(CandidateOrigin::WgReadback),
        );
        assert_eq!(live.ended, None);
        assert!(!live.peer_initiated);
        let ev = PunchEvidence::new(
            Some(live.target),
            live.origin,
            None,
            None,
            true,
            Some(live.clone()),
            PunchBudget::new(1, 4),
        );
        assert_eq!(
            ev.summary(),
            "face=wg_readback nat=ok(unknown/unknown) budget=1/4 session=open@r0"
        );

        let mut reg = PunchSessionRegistry::new();
        reg.note_peer_initiated("peer-b", public("203.0.113.8", 51821));
        reg.observe(
            "peer-b",
            public("203.0.113.8", 51821),
            crate::p2p::PunchRound::Demoted,
        );
        let closed = PunchSessionSnapshot::of(reg.latest("peer-b").unwrap(), None);
        assert_eq!(closed.ended, Some(PunchSessionEnd::Demoted));
        assert!(closed.peer_initiated);
        let ev2 = PunchEvidence::new(
            Some(closed.target),
            None,
            None,
            None,
            true,
            Some(closed),
            PunchBudget::new(0, 4),
        );
        assert_eq!(
            ev2.summary(),
            "face=unknown nat=ok(unknown/unknown) budget=0/4 session=ended:demote"
        );
    }

    #[test]
    fn counters_handshake_rate_excludes_cancels_and_handles_zero_samples() {
        let mut c = PunchCounters::default();
        assert_eq!(c.handshake_rate_pct(), None, "no sample is honest None");
        c.handshake_verified = 3;
        c.demoted = 1;
        c.stale = 0;
        c.cancelled = 10; // administrative closes never count as punch failures
        assert_eq!(c.handshake_rate_pct(), Some(75.0));
        c.stale = 1;
        assert_eq!(c.handshake_rate_pct(), Some(60.0));
    }

    #[test]
    fn serde_round_trip_and_legacy_missing_fields_default() {
        // Legacy JSON without `punch` / `origin` / `candidate_origins` deserializes.
        let legacy_link = r#"{"public_key":"pk","virtual_ipv4":"10.240.0.3","link_state":"relay"}"#;
        let link: crate::p2p::DirectLinkStatus = serde_json::from_str(legacy_link).unwrap();
        assert_eq!(link.punch, None);

        let legacy_peer =
            r#"{"device_id":"d1","public_key":"pk","virtual_ipv4":"10.240.0.3","endpoints":[]}"#;
        let peer: crate::p2p::PeerEndpoints = serde_json::from_str(legacy_peer).unwrap();
        assert!(peer.candidate_origins.is_empty());

        // Round-trip of a fully populated evidence value.
        let ev = PunchEvidence::new(
            Some(public("203.0.113.7", 51820)),
            Some(CandidateOrigin::WgReadback),
            Some(PunchSuitability::Suitable {
                mapping: "203.0.113.7:51820".parse().unwrap(),
            }),
            None,
            true,
            None,
            PunchBudget::new(1, 4),
        );
        let json = serde_json::to_string(&ev).unwrap();
        assert!(
            !json.contains("\"session\""),
            "None fields are skipped: {json}"
        );
        let back: PunchEvidence = serde_json::from_str(&json).unwrap();
        assert_eq!(back, ev);

        // Default counters survive a legacy JSON `{}`.
        let c: PunchCounters = serde_json::from_str("{}").unwrap();
        assert_eq!(c, PunchCounters::default());
    }
}
