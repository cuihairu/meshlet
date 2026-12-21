//! NET-STAB-02 / ADR-018: agent-local sticky relay failover.
//!
//! The server delivers the network's dialable relays (`DevicePlan.relays`,
//! sticky home first, sticky backup second) and the agent keeps every relay
//! handshaking in the kernel (`peers[0]` = active relay holding all shared
//! prefixes; backups hold only their own `/32` + 25s keepalive).
//!
//! This module decides **locally, without asking the control plane** whether
//! the active relay must move to a handshake-verified backup
//! ([`meshlet_domain::networking::relay_set::decide_relay`]):
//!
//! - **No blind switching**: only a fresh kernel handshake (`age <=
//!   DIRECT_HEALTH_WINDOW_SECS`) verifies a backup;
//! - **Missing evidence is never failure**: a failed `wg show` read maps to
//!   `Unreadable` (holds the incumbent), never to a switch;
//! - **No gratuitous failback**: a healthy incumbent is kept even when the
//!   primary recovers; only a stale/`Never` incumbent or a plan revision that
//!   removes the incumbent triggers a move;
//! - **Anti-flap**: failure-driven switches are rate-limited by
//!   `RELAY_SWITCH_COOLDOWN_SECS`, persisted in `{state_dir}/relay-set.json`
//!   (atomic tmp+rename, public identity only — never any private key).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use meshlet_domain::health::HandshakeEvidence;
use meshlet_domain::networking::relay_set::{
    decide_relay, RelayDecision, RelayDescriptor, RelaySet, RelaySignal,
};
use serde::{Deserialize, Serialize};

/// Active-relay selection ledger (`{state_dir}/relay-set.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RelaySetLedger {
    /// The currently active relay's WireGuard public key.
    pub active_public_key: String,
    /// Unix ms of the last **failure-driven** switch. `0` when the anchor came
    /// from bootstrap / re-anchoring after a plan revision, so a dead primary
    /// on a fresh start fails over as soon as a backup verifies (no cooldown
    /// carried over from initial anchoring).
    pub switched_at_ms: u64,
    /// Last delivered relay set (diagnostics; public identity/endpoints only).
    #[serde(default)]
    pub relays: Vec<RelayDescriptor>,
}

/// Ledger path: `{state_dir}/relay-set.json`.
pub(crate) fn ledger_path(state_dir: &str) -> PathBuf {
    Path::new(state_dir).join("relay-set.json")
}

/// Read the ledger: missing or corrupt → `None` (re-evaluate from live
/// handshake evidence next round, never trust a corrupt anchor).
pub(crate) fn load(state_dir: &str) -> Option<RelaySetLedger> {
    let raw = std::fs::read_to_string(ledger_path(state_dir)).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Atomic persist (tmp + rename), same convention as `applied.json`.
pub(crate) fn save(state_dir: &str, ledger: &RelaySetLedger) -> Result<(), String> {
    let path = ledger_path(state_dir);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension("json.tmp");
    let body =
        serde_json::to_string_pretty(ledger).map_err(|e| format!("serialize relay-set: {e}"))?;
    std::fs::write(&tmp, body).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("rename into {}: {e}", path.display()))
}

/// One local relay-selection outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RelaySelection {
    /// The relay public key to promote to `peers[0]`.
    pub active_public_key: String,
    /// Whether the active key changed from the persisted anchor (the caller
    /// forces a kernel replay so the promoted peer takes over shared prefixes).
    pub switched: bool,
    /// Whether this was a failure-driven switch away from a live-set incumbent
    /// (counted in the SLO; bootstrap/re-anchoring is not a failover).
    pub failover: bool,
    /// Diagnosable gate/target explanation from `decide_relay`.
    pub reason: String,
}

/// Evaluate the local relay set against kernel handshake evidence.
///
/// - `ages`: `Ok(map)` = kernel handshake read succeeded (peers absent from
///   `map` never handshook → `Never`); `Err(())` = kernel read failed → every
///   relay is `Unreadable` (missing evidence holds the incumbent).
/// - Returns `None` when `relays` is empty (legacy single-hub plan) or fails
///   `RelaySet` validation (caller keeps the server peer table untouched).
/// - The second tuple element is `Some(ledger)` **only** when the ledger needs
///   a disk write (anchor changed or relay descriptors changed); steady-state
///   `Keep` rounds return `None` and never touch the disk.
pub(crate) fn select_active_relay(
    relays: &[RelayDescriptor],
    persisted: Option<&RelaySetLedger>,
    ages: Result<&BTreeMap<String, u64>, ()>,
    now_ms: u64,
) -> Option<(RelaySelection, Option<RelaySetLedger>)> {
    let set = RelaySet::new(relays.to_vec()).ok()?;
    let signals: Vec<RelaySignal> = set
        .ordered()
        .iter()
        .map(|r| {
            let handshake = match ages {
                Ok(map) => match map.get(&r.public_key) {
                    Some(&age_secs) => HandshakeEvidence::Observed { age_secs },
                    None => HandshakeEvidence::Never,
                },
                Err(()) => HandshakeEvidence::Unreadable,
            };
            RelaySignal {
                public_key: r.public_key.clone(),
                handshake,
            }
        })
        .collect();

    let active = persisted.map(|p| p.active_public_key.as_str());
    let secs_since_switch = persisted
        .filter(|p| p.switched_at_ms > 0)
        .map(|p| now_ms.saturating_sub(p.switched_at_ms) / 1000);
    let anchored_in_set = active.is_some_and(|pk| set.by_public_key(pk).is_some());

    match decide_relay(&set, active, &signals, secs_since_switch) {
        RelayDecision::Switch { to, reason } => {
            let switched = active != Some(to.as_str());
            let failover = switched && anchored_in_set;
            let switched_at_ms = if failover { now_ms } else { 0 };
            let next = RelaySetLedger {
                active_public_key: to.clone(),
                switched_at_ms,
                relays: relays.to_vec(),
            };
            let write = persisted != Some(&next);
            Some((
                RelaySelection {
                    active_public_key: to,
                    switched,
                    failover,
                    reason,
                },
                write.then_some(next),
            ))
        }
        RelayDecision::Keep { reason } => {
            let active_pk = match active.filter(|pk| set.by_public_key(pk).is_some()) {
                Some(pk) => pk.to_string(),
                // Bootstrap (no anchor yet): dial the server's primary
                // (sticky home) first, but do NOT persist an unverified
                // anchor — the next round re-reads evidence.
                //
                // An anchor the plan revision dropped is a different story:
                // the selection target moves off it onto the plan's primary,
                // which is exactly the re-anchor `Reason::RelayFailedOver`
                // names ("removed from the plan's relay set"). It must count
                // as a switch AND persist the new anchor — otherwise every
                // later round re-reports the same re-anchor and forces a
                // needless replay forever.
                None => {
                    let primary = set.primary().public_key.clone();
                    let dropped = active.is_some();
                    let reason = if dropped {
                        format!(
                            "active relay {} removed from the plan's relay set; re-anchoring onto the plan's primary",
                            active.unwrap_or("?")
                        )
                    } else {
                        reason
                    };
                    let write = dropped.then(|| RelaySetLedger {
                        active_public_key: primary.clone(),
                        // Plan-revision re-anchoring is not failure-driven:
                        // no cooldown is carried over (same footing as
                        // bootstrap, per `switched_at_ms`'s doc).
                        switched_at_ms: 0,
                        relays: relays.to_vec(),
                    });
                    return Some((
                        RelaySelection {
                            active_public_key: primary,
                            switched: dropped,
                            failover: false,
                            reason,
                        },
                        write,
                    ));
                }
            };
            let next = RelaySetLedger {
                active_public_key: active_pk.clone(),
                switched_at_ms: persisted.map(|p| p.switched_at_ms).unwrap_or(0),
                relays: relays.to_vec(),
            };
            let write = persisted != Some(&next);
            Some((
                RelaySelection {
                    active_public_key: active_pk,
                    switched: false,
                    failover: false,
                    reason,
                },
                write.then_some(next),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshlet_domain::networking::relay_set::RELAY_SWITCH_COOLDOWN_SECS;
    use meshlet_domain::p2p::DIRECT_HEALTH_WINDOW_SECS;

    fn key(seed: u8) -> String {
        data_encoding::BASE64.encode(&[seed; 32])
    }

    fn relays() -> Vec<RelayDescriptor> {
        (1u8..=3)
            .map(|seed| RelayDescriptor {
                public_key: key(seed),
                overlay_address: format!("10.240.0.{seed}").parse().unwrap(),
                endpoints: vec![format!("203.0.113.{seed}:51820").parse().unwrap()],
            })
            .collect()
    }

    fn ages(pairs: &[(u8, u64)]) -> BTreeMap<String, u64> {
        pairs.iter().map(|(s, a)| (key(*s), *a)).collect()
    }

    #[test]
    fn empty_or_invalid_set_is_skipped() {
        assert!(select_active_relay(&[], None, Ok(&BTreeMap::new()), 1_000).is_none());
        let mut dup = relays();
        dup[1].public_key = dup[0].public_key.clone();
        assert!(select_active_relay(&dup, None, Ok(&BTreeMap::new()), 1_000).is_none());
    }

    #[test]
    fn bootstrap_anchors_verified_home_without_cooldown_or_unverified_write() {
        let rs = relays();
        // Nothing verified yet (tunnel not up): dial primary, do NOT persist.
        let empty = BTreeMap::new();
        let (sel, write) = select_active_relay(&rs, None, Ok(&empty), 10_000).unwrap();
        assert_eq!(sel.active_public_key, key(1));
        assert!(!sel.switched && !sel.failover);
        assert!(write.is_none());

        // Kernel read failed (interface absent before first apply): Unreadable,
        // still dials primary without persisting an unverified anchor.
        let (sel, write) = select_active_relay(&rs, None, Err(()), 10_000).unwrap();
        assert_eq!(sel.active_public_key, key(1));
        assert!(write.is_none());

        // Backup verified while primary is dead on arrival: anchors backup
        // with switched_at_ms = 0 (bootstrap is not a failure-driven switch).
        let map = ages(&[(2, 5)]);
        let (sel, write) = select_active_relay(&rs, None, Ok(&map), 10_000).unwrap();
        assert_eq!(sel.active_public_key, key(2));
        assert!(sel.switched && !sel.failover);
        let ledger = write.expect("anchor persisted");
        assert_eq!(ledger.switched_at_ms, 0);
    }

    #[test]
    fn stale_primary_fails_over_to_verified_backup_and_respects_cooldown() {
        let rs = relays();
        let stale = DIRECT_HEALTH_WINDOW_SECS + 1;
        let map = ages(&[(1, stale), (2, 8)]);
        let home = RelaySetLedger {
            active_public_key: key(1),
            switched_at_ms: 0,
            relays: rs.clone(),
        };
        let (sel, write) = select_active_relay(&rs, Some(&home), Ok(&map), 50_000).unwrap();
        assert_eq!(sel.active_public_key, key(2));
        assert!(sel.switched && sel.failover);
        let switched = write.expect("switch persisted");
        assert_eq!(switched.switched_at_ms, 50_000);

        // Backup now goes stale inside the 30s cooldown: held.
        let map2 = ages(&[(1, stale + 10), (2, stale)]);
        let (held, write) =
            select_active_relay(&rs, Some(&switched), Ok(&map2), 50_000 + 5_000).unwrap();
        assert_eq!(held.active_public_key, key(2));
        assert!(!held.switched);
        assert!(held.reason.contains("cooldown"));
        assert!(write.is_none(), "steady hold never rewrites the ledger");

        // After the cooldown, switches back to the now-verified primary.
        let map3 = ages(&[(1, 4), (2, stale)]);
        let (back, _) = select_active_relay(
            &rs,
            Some(&switched),
            Ok(&map3),
            50_000 + RELAY_SWITCH_COOLDOWN_SECS * 1000,
        )
        .unwrap();
        assert_eq!(back.active_public_key, key(1));
        assert!(back.failover);
    }

    #[test]
    fn unreadable_read_never_switches_and_recovered_primary_does_not_fail_back() {
        let rs = relays();
        let on_backup = RelaySetLedger {
            active_public_key: key(2),
            switched_at_ms: 1_000,
            relays: rs.clone(),
        };
        // wg show failed → Unreadable on all relays → hold backup.
        let (held, write) = select_active_relay(&rs, Some(&on_backup), Err(()), 999_000).unwrap();
        assert_eq!(held.active_public_key, key(2));
        assert!(!held.switched);
        assert!(write.is_none());

        // Primary healthy again, backup healthy → still no gratuitous failback.
        let map = ages(&[(1, 3), (2, 5)]);
        let (kept, write) = select_active_relay(&rs, Some(&on_backup), Ok(&map), 999_000).unwrap();
        assert_eq!(kept.active_public_key, key(2));
        assert!(!kept.switched);
        assert!(write.is_none());
    }

    /// A plan revision that removes the anchored relay re-anchors onto the
    /// plan's primary as a **switch** (NET-STAB-02 d4) and persists the new
    /// anchor with no cooldown; the next round must hold, not re-report.
    #[test]
    fn plan_revision_dropping_the_anchor_reanchors_once_without_cooldown() {
        // The delivered plan now carries only the primary (key(1)); the
        // persisted anchor is the dropped relay (key(2)).
        let mut plan = relays();
        plan.truncate(1);
        let on_dropped = RelaySetLedger {
            active_public_key: key(2),
            switched_at_ms: 0,
            relays: relays(),
        };
        // Nothing verified yet (plan just changed): re-anchor onto primary.
        let (sel, write) =
            select_active_relay(&plan, Some(&on_dropped), Ok(&BTreeMap::new()), 50_000).unwrap();
        assert_eq!(sel.active_public_key, key(1));
        assert!(sel.switched, "re-anchor must count as a switch");
        assert!(!sel.failover, "revision re-anchor is not a failover");
        assert!(sel.reason.contains("removed from the plan's relay set"));
        let ledger = write.expect("new anchor persisted");
        assert_eq!(ledger.active_public_key, key(1));
        assert_eq!(ledger.switched_at_ms, 0, "no cooldown carried over");

        // Next round: the persisted anchor is inside the set → hold, no
        // second report, no ledger rewrite.
        let (held, write) =
            select_active_relay(&plan, Some(&ledger), Ok(&BTreeMap::new()), 50_100).unwrap();
        assert_eq!(held.active_public_key, key(1));
        assert!(!held.switched);
        assert!(write.is_none(), "steady hold never rewrites the ledger");
    }

    #[test]
    fn ledger_round_trips_atomically_and_carries_no_secret_fields() {
        let dir = std::env::temp_dir().join(format!("meshlet-relay-set-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let dir_str = dir.to_str().unwrap();
        assert_eq!(load(dir_str), None);
        let ledger = RelaySetLedger {
            active_public_key: key(2),
            switched_at_ms: 42_000,
            relays: relays(),
        };
        save(dir_str, &ledger).unwrap();
        assert_eq!(load(dir_str), Some(ledger));
        let raw = std::fs::read_to_string(ledger_path(dir_str)).unwrap();
        assert!(!raw.contains("private") && !raw.contains("secret"));
        assert!(!dir.join("relay-set.json.tmp").exists());
        std::fs::write(ledger_path(dir_str), "{broken").unwrap();
        assert_eq!(load(dir_str), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
