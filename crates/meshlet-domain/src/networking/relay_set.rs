//! Multi-relay standby model ([todo NET-STAB-02](../../../todo.md)).
//!
//! Today the relay is a single hub: one WireGuard identity, at most several
//! endpoints. This module models the *standby* form the todo asks for — a
//! **set of relays, each with its own independent WireGuard identity** — plus
//! the local switching decision that moves the session from a failed relay to
//! a handshake-verified backup **without asking the control plane**.
//!
//! Red lines pinned in the types:
//!
//! - **Independent identities**: two relays sharing a public key are the same
//!   relay misconfigured, not redundancy — [`RelaySet::new`] rejects it.
//! - **Relays never hold node secrets**: [`RelayDescriptor`] carries only the
//!   relay's *public* identity; there is no field that could hold any node's
//!   private key, and the persisted form (serde) cannot grow one implicitly.
//! - **No blind switching**: a backup without a fresh handshake is never
//!   promoted — the switch input is handshake evidence, reusing
//!   [`crate::health::HandshakeEvidence`] so this module and the multi-signal
//!   arbitrator (NET-STAB-06) read "fresh" identically.
//! - **Missing evidence never switches**: an *unreadable* handshake on the
//!   active relay is not a failure signal; a relay absent from the signal
//!   list is read as "never handshook" (accurate for a local ledger).
//! - **Stability**: a working relay is never left (no freshness-driven
//!   failback — returning to the primary happens through a plan revision or
//!   through the backup failing, never through the primary merely looking
//!   healthy again), and switches are rate-limited by
//!   [`RELAY_SWITCH_COOLDOWN_SECS`].
//!
//! The control plane has **no seat in this decision**: nothing here consults
//! server reachability. The set itself is the offline authority —
//! `Serialize`/`Deserialize` so the agent can persist it verbatim (the agent
//! wiring itself belongs to the NET-STAB-01 session face).
//!
//! Pure function, no I/O: the caller samples handshakes per relay and hands
//! in the observations.

use crate::health::HandshakeEvidence;
use crate::p2p::DIRECT_HEALTH_WINDOW_SECS;

/// Anti-flap window between relay switches (seconds). The active-relay
/// failure gate (handshake stale past [`DIRECT_HEALTH_WINDOW_SECS`]) already
/// costs far more than this before any switch is even considered, so the
/// cooldown only bounds pathological ping-pong between two flapping relays.
pub const RELAY_SWITCH_COOLDOWN_SECS: u64 = 30;

/// One relay with its own independent WireGuard identity.
///
/// `public_key` is **the** identity (44-character base64 WireGuard public
/// key, validated); `overlay_address` is the relay's IPAM-allocated overlay
/// address; `endpoints` are the underlay `ip:port` sockets this relay
/// announces. A relay may announce several endpoints — that is still *one*
/// relay; identity multiplicity would defeat the standby purpose.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RelayDescriptor {
    /// The relay's WireGuard public key (its identity in the mesh).
    pub public_key: String,
    /// The relay's overlay address inside the network.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub overlay_address: std::net::Ipv4Addr,
    /// Underlay endpoints this relay announces (at least one).
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    pub endpoints: Vec<std::net::SocketAddr>,
}

/// A validated ordered relay set: index 0 is the **primary**, the rest are
/// backups in priority order.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RelaySet {
    relays: Vec<RelayDescriptor>,
}

/// Why a relay set was rejected at construction.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RelaySetError {
    /// A standby set with zero relays has nothing to fall back to.
    #[error("relay set must contain at least one relay")]
    Empty,
    /// Two relays sharing a public key are not independent identities.
    #[error("duplicate relay identity (public key): {0}")]
    DuplicateIdentity(String),
    /// Two relays claiming the same overlay address cannot both be routed to.
    #[error("duplicate relay overlay address: {0}")]
    DuplicateOverlay(std::net::Ipv4Addr),
    /// A relay without any announced endpoint is undialable.
    #[error("relay {0} announces no endpoint")]
    NoEndpoint(String),
    /// The public key is not a 44-character base64 WireGuard key.
    #[error("relay public key is not a valid WireGuard public key: {0}")]
    BadPublicKey(String),
}

impl RelaySet {
    /// Validate and build a relay set (priority = slice order).
    pub fn new(relays: Vec<RelayDescriptor>) -> Result<Self, RelaySetError> {
        if relays.is_empty() {
            return Err(RelaySetError::Empty);
        }
        let mut seen_keys: Vec<&str> = Vec::new();
        let mut seen_addrs: Vec<std::net::Ipv4Addr> = Vec::new();
        for r in &relays {
            if !is_wg_public_key(&r.public_key) {
                return Err(RelaySetError::BadPublicKey(r.public_key.clone()));
            }
            if r.endpoints.is_empty() {
                return Err(RelaySetError::NoEndpoint(r.public_key.clone()));
            }
            if seen_keys.contains(&r.public_key.as_str()) {
                return Err(RelaySetError::DuplicateIdentity(r.public_key.clone()));
            }
            if seen_addrs.contains(&r.overlay_address) {
                return Err(RelaySetError::DuplicateOverlay(r.overlay_address));
            }
            seen_keys.push(&r.public_key);
            seen_addrs.push(r.overlay_address);
        }
        Ok(Self { relays })
    }

    /// The primary relay (index 0); always present on a validated set.
    pub fn primary(&self) -> &RelayDescriptor {
        &self.relays[0]
    }

    /// All relays in priority order (primary first).
    pub fn ordered(&self) -> &[RelayDescriptor] {
        &self.relays
    }

    /// Look a relay up by its public key.
    pub fn by_public_key(&self, public_key: &str) -> Option<&RelayDescriptor> {
        self.relays.iter().find(|r| r.public_key == public_key)
    }
}

/// WireGuard public key shape: 44 base64 characters ending in `=` (32 bytes
/// encoded). A charset check only — no decode, no new dependency; the key's
/// *validity* is proven by the handshake itself, this only rejects garbage.
pub(crate) fn is_wg_public_key(key: &str) -> bool {
    key.len() == 44
        && key.ends_with('=')
        && key[..43]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

/// Per-relay handshake evidence at one decision instant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelaySignal {
    /// The relay's public key this signal belongs to.
    pub public_key: String,
    /// Latest-handshake observation (same vocabulary as NET-STAB-06).
    pub handshake: HandshakeEvidence,
}

impl RelaySignal {
    /// A fresh-verified observation (handshake within the health window).
    pub fn verified(public_key: impl Into<String>, age_secs: u64) -> Self {
        Self {
            public_key: public_key.into(),
            handshake: HandshakeEvidence::Observed { age_secs },
        }
    }
}

/// The relay-set decision at one instant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayDecision {
    /// Keep the current anchoring (active relay, or none at bootstrap).
    /// `reason` is diagnosable and names the gate that held.
    Keep {
        /// Why no switch happened.
        reason: String,
    },
    /// Move the session onto another relay (verified, priority-ordered).
    Switch {
        /// The target relay's public key.
        to: String,
        /// Why this target and not another.
        reason: String,
    },
}

impl RelayDecision {
    /// Stable string form for decision logs (`keep` / `switch`).
    pub fn as_str(&self) -> &'static str {
        match self {
            RelayDecision::Keep { .. } => "keep",
            RelayDecision::Switch { .. } => "switch",
        }
    }

    /// The reason/evidence string regardless of decision kind.
    pub fn reason(&self) -> &str {
        match self {
            RelayDecision::Keep { reason } => reason,
            RelayDecision::Switch { reason, .. } => reason,
        }
    }
}

/// Is this evidence a *fresh verified handshake* (positive proof the relay
/// works right now)?
fn verified(sig: &HandshakeEvidence) -> bool {
    matches!(sig, HandshakeEvidence::Observed { age_secs } if *age_secs <= DIRECT_HEALTH_WINDOW_SECS)
}

/// Is this evidence a *demonstrated failure*? Only a stale observed handshake
/// qualifies — it proves the relay worked before and stopped. `Never` and
/// `Unreadable` are missing evidence, never failure (health.rs rule 3).
fn failed(sig: &HandshakeEvidence) -> bool {
    matches!(sig, HandshakeEvidence::Observed { age_secs } if *age_secs > DIRECT_HEALTH_WINDOW_SECS)
}

/// Decide whether to keep the active relay or switch to a verified backup.
///
/// Ordered rules (first match wins):
///
/// 1. **Bootstrap / unanchored** (`active` is `None` or names a relay no
///    longer in the set — e.g. after a plan revision): anchor onto the first
///    *verified* relay in priority order; none verified → keep unanchored.
/// 2. **Cooldown** (`secs_since_last_switch` inside
///    [`RELAY_SWITCH_COOLDOWN_SECS`]): hold — the failure is persistent
///    (staleness only grows), the next round executes after the window.
/// 3. **No failure, no switch**: fresh handshake → keep. `Unreadable` → keep
///    (missing evidence is not failure). `Never` on the active relay is
///    not kept *when a verified backup exists* — moving to positive evidence
///    is not a blind switch; with none verified, keep.
/// 4. **Failure + verified alternative**: switch to the first verified relay
///    in priority order (primary first among equals).
pub fn decide_relay(
    set: &RelaySet,
    active: Option<&str>,
    signals: &[RelaySignal],
    secs_since_last_switch: Option<u64>,
) -> RelayDecision {
    let signal_for = |public_key: &str| -> HandshakeEvidence {
        signals
            .iter()
            .find(|s| s.public_key == public_key)
            .map(|s| s.handshake)
            .unwrap_or(HandshakeEvidence::Never)
    };

    // Rule 1: bootstrap / unanchored — anchor onto the first verified relay.
    let active_in_set = active.and_then(|pk| set.by_public_key(pk));
    if active.is_none() || active_in_set.is_none() {
        if let Some(target) = set
            .ordered()
            .iter()
            .find(|r| verified(&signal_for(&r.public_key)))
        {
            let why = if active.is_none() {
                "bootstrap: anchoring onto first verified relay".to_string()
            } else {
                format!(
                    "active relay {} is not in the local set; anchoring onto first verified",
                    active.unwrap_or("?")
                )
            };
            return RelayDecision::Switch {
                to: target.public_key.clone(),
                reason: why,
            };
        }
        return RelayDecision::Keep {
            reason: "no verified relay to anchor onto".to_string(),
        };
    }
    let active_pk = active_in_set
        .map(|r| r.public_key.as_str())
        .unwrap_or_default();

    // Rule 2: anti-flap cooldown.
    if let Some(secs) = secs_since_last_switch {
        if secs < RELAY_SWITCH_COOLDOWN_SECS {
            return RelayDecision::Keep {
                reason: format!("switch cooldown held ({secs}s < {RELAY_SWITCH_COOLDOWN_SECS}s)"),
            };
        }
    }

    let active_evidence = signal_for(active_pk);

    // Rule 3a: fresh — nothing to do.
    if verified(&active_evidence) {
        let age = active_evidence_age(&active_evidence);
        return RelayDecision::Keep {
            reason: format!("active relay handshake fresh ({age})"),
        };
    }
    // Rule 3b: unreadable — missing evidence, never a failure signal.
    if matches!(active_evidence, HandshakeEvidence::Unreadable) {
        return RelayDecision::Keep {
            reason: "active handshake unreadable (missing evidence is not failure)".to_string(),
        };
    }

    // Rule 4: the active relay demonstrably failed (stale) or never came up
    // (`Never`) — a switch needs a *verified* alternative, never a blind one.
    let failed_note = if failed(&active_evidence) {
        format!(
            "active relay {} failed ({})",
            active_pk,
            active_evidence_age(&active_evidence)
        )
    } else {
        format!("active relay {active_pk} never handshook")
    };
    if let Some(target) = set
        .ordered()
        .iter()
        .filter(|r| r.public_key != active_pk)
        .find(|r| verified(&signal_for(&r.public_key)))
    {
        let age = match signal_for(&target.public_key) {
            HandshakeEvidence::Observed { age_secs } => age_secs,
            _ => unreachable!("target passed the verified() gate"),
        };
        return RelayDecision::Switch {
            to: target.public_key.clone(),
            reason: format!(
                "{failed_note}; backup {} handshake verified (age {age}s)",
                target.public_key
            ),
        };
    }
    RelayDecision::Keep {
        reason: format!("{failed_note}; no handshake-verified backup available"),
    }
}

/// Readable age for reason strings.
fn active_evidence_age(evidence: &HandshakeEvidence) -> String {
    match *evidence {
        HandshakeEvidence::Observed { age_secs } => format!("handshake age {age_secs}s"),
        HandshakeEvidence::Never => "no handshake ever".to_string(),
        HandshakeEvidence::Unreadable => "handshake unreadable".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> String {
        // 43 base64 chars + '=' — shape-valid, distinct per seed.
        const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let body: String = (0..43)
            .map(|i| ALPHA[(i + seed as usize) % ALPHA.len()] as char)
            .collect();
        format!("{body}=")
    }

    fn relay(seed: u8, addr: [u8; 4]) -> RelayDescriptor {
        RelayDescriptor {
            public_key: key(seed),
            overlay_address: addr.into(),
            endpoints: vec!["203.0.113.1:51820".parse().unwrap()],
        }
    }

    fn set3() -> RelaySet {
        RelaySet::new(vec![
            relay(1, [10, 240, 0, 1]),
            relay(2, [10, 240, 0, 2]),
            relay(3, [10, 240, 0, 3]),
        ])
        .unwrap()
    }

    fn sig(pk: &str, age_secs: u64) -> RelaySignal {
        RelaySignal::verified(pk, age_secs)
    }

    #[test]
    fn duplicate_public_key_rejected_as_one_identity() {
        let mut relays = vec![relay(1, [10, 240, 0, 1])];
        let mut same = relay(1, [10, 240, 0, 2]);
        same.endpoints.push("203.0.113.9:51820".parse().unwrap());
        relays.push(same);
        assert_eq!(
            RelaySet::new(relays).unwrap_err(),
            RelaySetError::DuplicateIdentity(key(1))
        );
    }

    #[test]
    fn duplicate_overlay_address_rejected() {
        let err =
            RelaySet::new(vec![relay(1, [10, 240, 0, 1]), relay(2, [10, 240, 0, 1])]).unwrap_err();
        assert!(matches!(err, RelaySetError::DuplicateOverlay(_)));
    }

    #[test]
    fn empty_set_and_endpointless_relay_rejected() {
        assert_eq!(RelaySet::new(Vec::new()).unwrap_err(), RelaySetError::Empty);
        let mut no_ep = relay(1, [10, 240, 0, 1]);
        no_ep.endpoints.clear();
        assert_eq!(
            RelaySet::new(vec![no_ep]).unwrap_err(),
            RelaySetError::NoEndpoint(key(1))
        );
    }

    #[test]
    fn malformed_public_key_rejected() {
        let mut bad = relay(1, [10, 240, 0, 1]);
        bad.public_key = "short-key".into();
        assert!(matches!(
            RelaySet::new(vec![bad]).unwrap_err(),
            RelaySetError::BadPublicKey(_)
        ));
    }

    #[test]
    fn set_persist_roundtrip_keeps_order_and_fields() {
        let set = set3();
        let json = serde_json::to_string(&set).unwrap();
        let back: RelaySet = serde_json::from_str(&json).unwrap();
        assert_eq!(back, set);
        assert_eq!(back.primary().public_key, key(1));
        assert_eq!(back.ordered().len(), 3);
    }

    /// ADR-010 adjacent: the persisted relay set must not carry secret-key
    /// material anywhere in its shape (relays never hold node secrets).
    #[test]
    fn serialized_set_carries_no_secret_key_field() {
        let json = serde_json::to_string(&set3()).unwrap().to_lowercase();
        assert!(!json.contains("private"));
        assert!(!json.contains("secret"));
    }

    #[test]
    fn fresh_active_relay_is_kept() {
        let set = set3();
        let signals = vec![sig(&key(1), 10)];
        let d = decide_relay(&set, Some(&key(1)), &signals, Some(999));
        assert_eq!(d.as_str(), "keep");
        assert!(d.reason().contains("handshake fresh"));
    }

    #[test]
    fn failed_primary_switches_to_highest_priority_verified_backup() {
        let set = set3();
        let signals = vec![
            sig(&key(1), DIRECT_HEALTH_WINDOW_SECS + 1), // primary stale
            sig(&key(2), 20),                            // backup 1 verified
            sig(&key(3), 10),                            // backup 2 verified
        ];
        let d = decide_relay(&set, Some(&key(1)), &signals, Some(999));
        match d {
            RelayDecision::Switch { to, reason } => {
                assert_eq!(
                    to,
                    key(2),
                    "priority order decides between verified backups"
                );
                assert!(reason.contains("failed"));
                assert!(reason.contains("verified"));
            }
            other => panic!("expected switch, got {other:?}"),
        }
    }

    #[test]
    fn failed_primary_with_unverified_backups_is_never_blind_switched() {
        let set = set3();
        let signals = vec![
            sig(&key(1), DIRECT_HEALTH_WINDOW_SECS + 60), // primary failed
            sig(&key(2), DIRECT_HEALTH_WINDOW_SECS + 5),  // backup 1 stale too
                                                          // backup 3: absent from signals = never handshook
        ];
        let d = decide_relay(&set, Some(&key(1)), &signals, Some(999));
        assert_eq!(d.as_str(), "keep");
        assert!(d.reason().contains("no handshake-verified backup"));
    }

    #[test]
    fn unreadable_active_handshake_is_missing_evidence_not_failure() {
        let set = set3();
        let signals = vec![
            RelaySignal {
                public_key: key(1),
                handshake: HandshakeEvidence::Unreadable,
            },
            sig(&key(2), 10),
        ];
        let d = decide_relay(&set, Some(&key(1)), &signals, Some(999));
        assert_eq!(d.as_str(), "keep");
        assert!(d.reason().contains("unreadable"));
    }

    /// `Never` on the active relay is not kept when positive evidence exists
    /// elsewhere — moving to a *verified* relay is evidence-based, not blind.
    #[test]
    fn never_handshook_active_moves_only_to_verified_backup() {
        let set = set3();
        let signals = vec![
            RelaySignal {
                public_key: key(1),
                handshake: HandshakeEvidence::Never,
            },
            sig(&key(2), 15),
        ];
        let d = decide_relay(&set, Some(&key(1)), &signals, Some(999));
        match d {
            RelayDecision::Switch { to, .. } => assert_eq!(to, key(2)),
            other => panic!("expected switch, got {other:?}"),
        }

        // Without any verified backup: keep (nothing known to work).
        let signals = vec![RelaySignal {
            public_key: key(1),
            handshake: HandshakeEvidence::Never,
        }];
        let d = decide_relay(&set, Some(&key(1)), &signals, Some(999));
        assert_eq!(d.as_str(), "keep");
        assert!(d.reason().contains("never handshook"));
    }

    #[test]
    fn bootstrap_anchors_first_verified_by_priority() {
        let set = set3();
        let signals = vec![sig(&key(3), 5)];
        let d = decide_relay(&set, None, &signals, None);
        match d {
            RelayDecision::Switch { to, reason } => {
                assert_eq!(to, key(3), "the only verified relay wins");
                assert!(reason.contains("bootstrap"));
            }
            other => panic!("expected switch, got {other:?}"),
        }

        // Nothing verified: stay unanchored.
        let d = decide_relay(&set, None, &[], None);
        assert_eq!(d.as_str(), "keep");
        assert!(d.reason().contains("no verified relay"));
    }

    /// After a plan revision drops the active relay from the set, the local
    /// set is authoritative and re-anchors onto a verified relay.
    #[test]
    fn active_outside_the_set_reanchors_like_bootstrap() {
        let set =
            RelaySet::new(vec![relay(2, [10, 240, 0, 2]), relay(3, [10, 240, 0, 3])]).unwrap();
        let signals = vec![sig(&key(3), 8)];
        let d = decide_relay(&set, Some(&key(1)), &signals, Some(999));
        match d {
            RelayDecision::Switch { to, reason } => {
                assert_eq!(to, key(3));
                assert!(reason.contains("not in the local set"));
            }
            other => panic!("expected switch, got {other:?}"),
        }
    }

    #[test]
    fn cooldown_holds_the_switch_until_the_window_passes() {
        let set = set3();
        let signals = vec![
            sig(&key(1), DIRECT_HEALTH_WINDOW_SECS + 1),
            sig(&key(2), 10),
        ];
        // 1s before the boundary: held.
        let held = decide_relay(
            &set,
            Some(&key(1)),
            &signals,
            Some(RELAY_SWITCH_COOLDOWN_SECS - 1),
        );
        assert_eq!(held.as_str(), "keep");
        assert!(held.reason().contains("cooldown"));
        // At the boundary the switch executes (staleness only grows; the next
        // round after the window is the deterministic execution point).
        let switched = decide_relay(
            &set,
            Some(&key(1)),
            &signals,
            Some(RELAY_SWITCH_COOLDOWN_SECS),
        );
        assert_eq!(switched.as_str(), "switch");
    }

    /// Stability: a recovered primary does not pull the session back by
    /// freshness — failback is plan-driven or failure-driven only.
    #[test]
    fn recovered_primary_triggers_no_gratuitous_failback() {
        let set = set3();
        let signals = vec![
            sig(&key(1), 5), // primary healthy again
            sig(&key(2), 8), // active backup healthy
        ];
        let d = decide_relay(&set, Some(&key(2)), &signals, Some(999));
        assert_eq!(d.as_str(), "keep");
    }
}
