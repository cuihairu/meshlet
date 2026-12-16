//! P2P direct-connection manager (§12): drives the domain-layer state machine per
//! directly-connectable peer ([on_probe]) and translates state transitions into `wg
//! set` kernel calls (via the `meshlet_network` backend). Pure logic
//! ([plan_updates], [DirectManager] state retention) is separated from IO (fetching
//! endpoints, `wg set`): the former is unit-testable without privileges, the latter
//! is executed in [crate::agent::Agent]. Each cycle:
//! - pull the directly-connectable candidates published by the server
//!   (advice, not a promise);
//! - per candidate peer: `decide_direct_path` (same LAN / public hole punch /
//!   relay) → `classify_probe` (handshake age) → `on_probe` (state
//!   transition) → actions;
//! - peers no longer in the candidate set (revoked/offline): fall back to hub
//!   and remove;
//! - actions are **local** wg config additions/removals (allowed-ips only
//!   carries the peer `/32`); never touches other nodes nor the server plan
//!   (§12).
//!
//! Restart recovery: direct peers are persisted in the local
//! ledger (`{state_dir}/direct.json`, keep set only) — after a restart the ledger
//! restores them as "established" (Direct); the next cycle converges on handshake
//! health (stale → fall back, healthy → keep). **Never guess from the kernel**: if
//! any non-hub kernel peer were treated as an owned direct peer, drift detection
//! for foreign peers would be defeated (a live-machine test once caught exactly
//! that regression).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::Path;

use meshlet_domain::{
    arbitrate_path_health, classify_probe, classify_promote_probe, decide_direct_path_with_trust,
    direct_peer_allowed_ips, is_lan_reachable, is_trusted_underlay, on_probe, CandidateOrigin,
    DirectDecision, DirectLinkStatus, EndpointCandidate, EndpointKind, HandshakeEvidence, Ipv4Cidr,
    PathSignals, PathVerdict, PeerEndpoints, PeerLinkAction, PeerLinkState, ProbeEvidence,
    PunchCounters, PunchEvidence, PunchRound, PunchSessionEnd, PunchSessionRegistry,
    PunchSessionSnapshot, TrafficEvidence, DIRECT_HEALTH_WINDOW_SECS,
    DIRECT_PERSISTENT_KEEPALIVE_SECS, DIRECT_PROMOTE_FRESH_SECS, MAX_OPEN_PUNCH_SESSIONS,
    MAX_PROMOTE_ATTEMPTS, PUNCH_SESSION_TTL_ROUNDS,
};

/// Per-peer direct-connection management state (domain state machine state +
/// the peer's overlay address).
#[derive(Debug, Clone, PartialEq)]
pub struct DirectPeer {
    /// Peer overlay address (source of the AllowedIPs `/32`; the domain layer
    /// guarantees it is within the routed range).
    pub virtual_ipv4: Ipv4Addr,
    /// Current direct link state.
    pub state: PeerLinkState,
    /// Direct handshake age (seconds) at the last probe. Snapshotted at probe
    /// time (not re-read from the kernel at heartbeat time — the state
    /// machine's decision input and the reported signal share one source);
    /// `None` = pending or read failure.
    pub last_handshake_age_secs: Option<u64>,
    /// Peer name (R-DIAG-2 display; read from candidates).
    pub peer_name: String,
    /// Current direct endpoint (`ip:port`); empty when not established / no
    /// candidate.
    pub endpoint: String,
    /// Measured RTT (ms) on the last direct path probe.
    pub rtt_ms: Option<u64>,
    /// RTT source (`overlay` / `endpoint` / `unreachable`; `None` = unprobed).
    pub rtt_source: Option<String>,
    /// Last handshake Unix timestamp (seconds).
    pub last_handshake_at: Option<u64>,
    /// Total received bytes (wg reading).
    pub rx_bytes: u64,
    /// Total sent bytes (wg reading).
    pub tx_bytes: u64,
    /// SEL-004 candidate endpoint details (endpoint/RTT/loss/selected and
    /// reason); filled by the agent probe cycle
    /// ([DirectManager::record_candidates]).
    pub candidates: Vec<meshlet_domain::DirectCandidateStatus>,
    /// Memory face: the endpoint actually in use by the last direct link
    /// (recorded on promote, refreshed by kernel readings as wg roams).
    /// Re-promotion after falling back to relay prefers it — such faces
    /// (especially kernel-roamed source faces) are often absent from the
    /// server candidate table, and are the safest face against "no probe
    /// target → ever-present SEL-003 misjudgment"; picking SameLan by lowest
    /// IP from the candidate table would let a 10.x ZT face outrank it
    /// (2026-11-13 stranded incident). Cleared when pending verification
    /// fails (3 rounds without a handshake) — a dead face must not deadlock.
    /// Reset after restart (not persisted in the ledger).
    pub last_direct: Option<meshlet_domain::EndpointCandidate>,
    /// Task #84: face-stickiness state — holds the committed direct face across
    /// rounds so a jittering candidate set cannot flip LAN↔underlay endpoints on
    /// a healthy link. Reset after restart (not persisted in the ledger).
    pub face_stability: meshlet_domain::FaceStabilizer,
}

/// Direct manager: peer public key → management state. Retained across cycles
/// (the state machine must remember pending attempt counts).
#[derive(Debug, Default)]
pub struct DirectManager {
    peers: BTreeMap<String, DirectPeer>,
    /// Operator-trusted third-party underlay CIDRs. Underlay faces are eligible
    /// only when their address falls inside one of these (AGENT-ISO-2 still
    /// absolutely excludes the meshlet overlay itself). Set once at construction.
    trusted_underlays: Vec<Ipv4Cidr>,
    /// NET-STAB-06: previous wg-dump byte counters per peer (the delta source
    /// for the traffic evidence below; the first sample has no delta yet).
    traffic_prev: BTreeMap<String, (u64, u64)>,
    /// NET-STAB-06: per-peer overlay traffic evidence derived from consecutive
    /// `record_peer_status` samples (advancing bytes = strongest liveness
    /// evidence; frozen = silence, not failure; no previous sample = no
    /// counter evidence).
    traffic_evidence: BTreeMap<String, TrafficEvidence>,
    /// NET-STAB-11: literal `ipv4:port` STUN servers (validated at assembly;
    /// empty = the NAT evidence round never runs and the verdict stays `None`).
    stun_servers: Vec<SocketAddrV4>,
    /// NET-STAB-11: the latest punch-suitability verdict from the STUN evidence
    /// round, cached for the SLO snapshot. `None` = not configured (or no round
    /// ran yet).
    nat_verdict: Option<meshlet_domain::PunchSuitability>,
    /// NET-STAB-11: when the last STUN evidence round ran (the cadence gate).
    last_nat_probe: Option<std::time::Instant>,
    /// P1 打洞事务 (PunchSession): one open hole-punch spend per peer at a
    /// *public* face — TTL / cancel / budget ledger, round-driven by
    /// [`DirectManager::apply_plan`] (one reconcile round per call, same
    /// discipline as the FLIP-002 backoff). Public promotes open / supersede,
    /// pending keeps refresh the idle clock, terminal verdicts close, and the
    /// budget gates the next Relay→public promote. `Default` = empty registry
    /// (restart starts with zero open sessions).
    punch_sessions: PunchSessionRegistry,
    /// P1 ③ unified punch evidence chain: provenance of every known candidate
    /// face (`(public_key, candidate) -> origin`), refreshed from each round's
    /// `PeerEndpoints::candidate_origins` (+ LAN discovery / candidate table).
    candidate_origins: BTreeMap<(String, EndpointCandidate), CandidateOrigin>,
    /// P1 ③ unified punch evidence chain: each peer's presence-shared STUN
    /// verdict from the latest round, cached so heartbeat-time
    /// [`DirectManager::link_statuses`] can render the two-ended NAT evidence.
    peer_nat: BTreeMap<String, meshlet_domain::PunchSuitability>,
}

/// NET-STAB-11: STUN evidence cadence — one round per interval (NAT mappings
/// move on network events, not per tick).
const NAT_PROBE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);
/// NET-STAB-11: per-server budget of one STUN exchange (single send, bounded
/// wait; 500ms keeps a 2-server round ≈1s worst case, same order as the
/// SEL-001 ping cycle).
const NAT_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

/// NET-STAB-06: the per-path evidence the direct manager cannot sample itself,
/// handed in once per reconcile round. Traffic evidence is manager-owned
/// (sampled by [`DirectManager::record_peer_status`]) and added inside
/// [`DirectManager::apply_plan`].
pub struct PathHealthContext<'a> {
    /// Peer → active-path probe evidence (the current endpoint's window only;
    /// same active-path scope as the SEL-003 degraded map; absent = not probed).
    pub probe: &'a BTreeMap<String, ProbeEvidence>,
    /// Peer → overlay traffic evidence (manager-owned; merged in apply_plan).
    pub traffic: &'a BTreeMap<String, TrafficEvidence>,
    /// `Some(false)` = the control plane is offline in the autonomy ledger's
    /// view. Context only — never a data-plane verdict input.
    pub control_plane_online: Option<bool>,
    /// The underlay changed recently (route/NIC event). Context only —
    /// explains *why* a path went quiet, never decides the verdict.
    pub underlay_changed: bool,
}

impl PathHealthContext<'_> {
    /// Evidence-free context (legacy callers / tests): nothing probed, no
    /// context. The arbitration can never produce an `Up` verdict from it, so
    /// the demote guard is a no-op — exactly the pre-wiring behavior.
    pub fn inert() -> Self {
        static EMPTY: std::sync::OnceLock<BTreeMap<String, ProbeEvidence>> =
            std::sync::OnceLock::new();
        static EMPTY_TRAFFIC: std::sync::OnceLock<BTreeMap<String, TrafficEvidence>> =
            std::sync::OnceLock::new();
        Self {
            probe: EMPTY.get_or_init(BTreeMap::new),
            traffic: EMPTY_TRAFFIC.get_or_init(BTreeMap::new),
            control_plane_online: None,
            underlay_changed: false,
        }
    }
}

/// Direct actions for one cycle (the executor issues `wg set` from these).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectUpdate {
    /// Establish or probe a direct link. `verified=false` installs the peer
    /// with an **empty** allowed-ips set: WireGuard can complete a handshake,
    /// but routing still prefers the hub's whole-range route. Only once the
    /// handshake is verified (`verified=true`) is the peer `/32` installed and
    /// traffic actually steered onto the direct path.
    Promote {
        public_key: String,
        allowed_ips: Vec<Ipv4Cidr>,
        endpoint: SocketAddrV4,
        verified: bool,
    },
    /// Fall back to hub: remove the peer's direct peer entry (the hub's whole
    /// routed range takes over automatically).
    Demote { public_key: String },
}

impl DirectManager {
    /// Build an empty manager (at agent startup).
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach operator-trusted underlay CIDRs (builder, called once at agent
    /// construction). Empty = legacy behaviour (underlay faces never eligible).
    pub fn with_trusted_underlays(mut self, trusted: Vec<Ipv4Cidr>) -> Self {
        self.trusted_underlays = trusted;
        self
    }

    /// Attach literal STUN server addresses for the NAT-behavior evidence
    /// round (builder, called once at agent construction — the caller parsed
    /// `dataplane.direct_connect.stun_servers` and warned about every dropped
    /// non-literal entry).
    pub fn with_stun_servers(mut self, servers: Vec<SocketAddrV4>) -> Self {
        self.stun_servers = servers;
        self
    }

    /// NET-STAB-11: at most one STUN evidence round per [`NAT_PROBE_INTERVAL`];
    /// the outcomes go straight to the domain's punch-suitability verdict and
    /// are cached for the SLO snapshot. Advisory only — no candidate, no
    /// switch, no peer state is touched (zero new switch sources).
    pub fn record_nat_evidence(&mut self) {
        if self.stun_servers.is_empty() {
            return;
        }
        let now = std::time::Instant::now();
        if self
            .last_nat_probe
            .is_some_and(|at| now.duration_since(at) < NAT_PROBE_INTERVAL)
        {
            return;
        }
        self.last_nat_probe = Some(now);
        let outcomes = meshlet_network::stun::probe_all(&self.stun_servers, NAT_PROBE_TIMEOUT);
        self.nat_verdict = Some(meshlet_domain::punch_suitability(&outcomes));
    }

    /// NET-STAB-11: the cached NAT verdict (`None` = not configured / no round yet).
    pub fn nat_verdict(&self) -> Option<&meshlet_domain::PunchSuitability> {
        self.nat_verdict.as_ref()
    }

    /// NET-STAB-11: how many STUN servers the NAT evidence round uses.
    pub fn stun_server_count(&self) -> usize {
        self.stun_servers.len()
    }

    /// Public keys of direct peers that should survive a plan replay
    /// (non-Relay state = we want them present).
    pub fn keep_keys(&self) -> BTreeSet<String> {
        self.peers
            .iter()
            .filter(|(_, peer)| peer.state != PeerLinkState::Relay)
            .map(|(key, _)| key.clone())
            .collect()
    }
    /// Whether this host can still reach a peer directly (for tray/diag;
    /// currently just "state is not Relay").
    pub fn is_direct(&self, public_key: &str) -> bool {
        self.peers
            .get(public_key)
            .is_some_and(|peer| peer.state == PeerLinkState::Direct)
    }

    /// A peer's current management state (for judging `peer dial` results).
    /// Returns `None` when the peer is unmanaged — not a candidate (outside
    /// this cycle's candidate set), so the dial result is reported as failed.
    pub fn status_of(&self, public_key: &str) -> Option<&DirectPeer> {
        self.peers.get(public_key)
    }

    /// One cycle: pull candidates → domain state machine → in-place update →
    /// return pending actions and decision records. See
    /// [plan_updates_logged]; the executor issues `wg set` per action
    /// (failures are only logged), and decision records are persisted after
    /// the executor fills in the evidence summary (decision log + mode-flip
    /// events).
    #[allow(clippy::too_many_arguments)]
    pub fn apply_plan(
        &mut self,
        wanted: &[PeerEndpoints],
        my_lan_subnets: &[Ipv4Cidr],
        scope: Ipv4Cidr,
        self_vip: Ipv4Addr,
        handshake_ages: &BTreeMap<String, u64>,
        degraded: &BTreeMap<String, bool>,
        unhealthy_faces: &BTreeSet<(String, EndpointCandidate)>,
        hold_relay: &BTreeSet<String>,
        suppress_promote: &BTreeMap<String, String>,
        health: &PathHealthContext,
    ) -> (Vec<DirectUpdate>, Vec<PeerDecisionRecord>) {
        // NET-STAB-06: the traffic evidence is manager-owned (sampled by
        // record_peer_status); the probe/context evidence arrives per round.
        let health = PathHealthContext {
            probe: health.probe,
            control_plane_online: health.control_plane_online,
            underlay_changed: health.underlay_changed,
            traffic: &self.traffic_evidence,
        };
        // P1 ③ unified punch evidence chain: refresh candidate provenance and
        // the peers' shared NAT verdicts for this round (retained afterwards so
        // heartbeat-time `link_statuses` sees the same two-ended picture).
        for peer in wanted {
            for entry in &peer.candidate_origins {
                self.candidate_origins
                    .insert((peer.public_key.clone(), entry.candidate), entry.origin);
            }
            if let Some(verdict) = peer.punch_suitability {
                self.peer_nat.insert(peer.public_key.clone(), verdict);
            } else {
                self.peer_nat.remove(&peer.public_key);
            }
        }
        // P1 打洞事务: one registry round per reconcile — reap the sessions
        // that closed *last* round (a terminal record keeps one full round of
        // diagnostic visibility, reaped here) and advance the TTL clock before
        // this round's verdicts observe it.
        self.punch_sessions.tick();
        // P1 打洞事务: free PunchSession slots at round start — the planner
        // decrements once per public promote, so one busy round can never
        // oversubscribe MAX_OPEN_PUNCH_SESSIONS (the registry records the
        // spends only after the batch).
        let free_punch_slots =
            MAX_OPEN_PUNCH_SESSIONS.saturating_sub(self.punch_sessions.open_count());
        let (updates, mut records) = plan_updates_logged_with_trust(
            wanted,
            my_lan_subnets,
            &self.trusted_underlays,
            scope,
            self_vip,
            &mut self.peers,
            handshake_ages,
            degraded,
            unhealthy_faces,
            hold_relay,
            suppress_promote,
            &health,
            self.nat_verdict.as_ref(),
            free_punch_slots,
        );
        // NET-STAB-11: advisory NAT-evidence annotation on punch-exhausted
        // demotes (the decision log and mode_flip events render this reason).
        self.annotate_punch_failure(&mut records);
        // P1 打洞事务: feed one PunchSession verdict per managed peer per
        // round (the planner produced the batch; the registry records the
        // spend / refresh / close). Verdict priority follows what this round
        // actually did: a demote closes, a promote opens (public face) or
        // supersedes (LAN/underlay face — no NAT spend), otherwise the state
        // itself is the verdict (pending keeps the idle clock fresh, direct
        // closes as handshake-verified, relay runs the TTL stale check).
        for peer in wanted {
            let key = peer.public_key.as_str();
            let state = self
                .peers
                .get(key)
                .map(|p| p.state)
                .unwrap_or(PeerLinkState::Relay);
            let promote_issued = updates.iter().any(
                |u| matches!(u, DirectUpdate::Promote { public_key, .. } if public_key == key),
            );
            let demote_issued = updates
                .iter()
                .any(|u| matches!(u, DirectUpdate::Demote { public_key } if public_key == key));
            let session_face = self.punch_sessions.latest(key).map(|s| s.target);
            let active_face = self.peers.get(key).and_then(|p| p.last_direct);
            if demote_issued {
                // Fell back this round (attempts exhausted / degraded /
                // handshake stale): close the spend. Evictions outside the
                // candidate set are not in `wanted` — retain_live cancels
                // those below.
                if let Some(target) = session_face.or(active_face) {
                    self.punch_sessions
                        .observe(key, target, PunchRound::Demoted);
                }
                continue;
            }
            if promote_issued {
                // The face actually dialed this round (the planner commits
                // every promote variant to `last_direct`).
                let Some(face) = active_face else {
                    continue;
                };
                // Pending → Direct verification also issues a Promote (the
                // /32 install after the fresh handshake): that is the spend
                // landing, not a new one — close as handshake-verified.
                let pending_verified = records.iter().any(|r| {
                    r.public_key == key
                        && r.action == "promote"
                        && r.from_mode == "direct_pending"
                        && r.to_mode == "p2p_direct"
                });
                if pending_verified {
                    if let Some(target) = session_face.or(active_face) {
                        self.punch_sessions
                            .observe(key, target, PunchRound::HandshakeVerified);
                    }
                    continue;
                }
                if face.kind == EndpointKind::Public {
                    self.punch_sessions.observe(key, face, PunchRound::Promote);
                } else {
                    // LAN / trusted-underlay face: no NAT mapping is spent,
                    // so no session opens — and any open public session for
                    // this peer is superseded by the new face.
                    self.punch_sessions.observe(key, face, PunchRound::Cancel);
                }
                continue;
            }
            let Some(target) = session_face.or(active_face) else {
                continue;
            };
            let round = match state {
                PeerLinkState::DirectPending { .. } => PunchRound::PendingKeep,
                PeerLinkState::Direct => PunchRound::HandshakeVerified,
                // Relay with no action this round: TTL safety net (a session
                // left open with no verdict goes stale after
                // PUNCH_SESSION_TTL_ROUNDS and frees its budget slot; no
                // session = a no-op).
                PeerLinkState::Relay => PunchRound::StaleCheck,
            };
            self.punch_sessions.observe(key, target, round);
        }
        // Peers that left the candidate set: cancel their sessions here (the
        // planner's stale demote already covers the update side) — before the
        // end-label pass so an eviction's `cancel` verdict rides its demote
        // record.
        let wanted_keys: Vec<String> = wanted.iter().map(|p| p.public_key.clone()).collect();
        self.punch_sessions.retain_live(&wanted_keys);
        // P1 打洞事务: terminal closes append the end label to
        // the planner's terminal record (after annotate_punch_failure, so
        // `records.last()` still holds the planner's own record for existing
        // assertions); stale closes get one diagnostic record each. All
        // appended after the planner wrote the batch.
        let mut end_labels: Vec<(usize, String)> = Vec::new();
        for (idx, record) in records.iter().enumerate() {
            let Some(session) = self.punch_sessions.latest(&record.public_key) else {
                continue;
            };
            let Some(end) = session.ended else {
                continue;
            };
            // Only the record that *caused* (or survived alongside) the close
            // claims the label — a different-action record in the same batch
            // must not. `stale` never rides a planner record: it gets its own
            // `punch_stale` diagnostic below.
            let matches_action = matches!(
                (record.action, end),
                (
                    "demote",
                    PunchSessionEnd::Demoted | PunchSessionEnd::Cancelled
                ) | (
                    "promote",
                    PunchSessionEnd::HandshakeVerified | PunchSessionEnd::Cancelled
                )
            );
            if !matches_action {
                continue;
            }
            // One label per peer per batch: the record that ends the batch for
            // this peer (planner records are per-peer sequential).
            let last = records[idx + 1..]
                .iter()
                .all(|l| l.public_key != record.public_key);
            if last {
                end_labels.push((idx, format!("; punch session: {}", end.as_str())));
            }
        }
        for (idx, label) in end_labels {
            records[idx].reason.push_str(&label);
        }
        // Stale closes (TTL exceeded): the planner issued no terminal this
        // round, so one diagnostic record per affected peer stands in for
        // them. The session stays visible one more round (reaped by the
        // next tick) for `open_count` / latest() consumers.
        let stale_keys: Vec<String> = self
            .peers
            .keys()
            .filter(|key| {
                self.punch_sessions
                    .latest(key)
                    .is_some_and(|s| s.ended == Some(PunchSessionEnd::Stale))
            })
            .cloned()
            .collect();
        for key in stale_keys {
            let peer = self.peers.get(&key);
            let from_mode = peer.map(|p| mode_str(p.state)).unwrap_or("hub_relay");
            records.push(PeerDecisionRecord {
                public_key: key,
                peer_name: peer.map(|p| p.peer_name.clone()).unwrap_or_default(),
                from_mode,
                to_mode: from_mode,
                action: "punch_stale",
                reason: format!(
                    "punch session closed: stale (idle > {PUNCH_SESSION_TTL_ROUNDS} rounds)"
                ),
                handshake_age_secs: None,
                degraded: false,
                endpoint: peer.map(|p| p.endpoint.clone()).unwrap_or_default(),
                punch: None,
            });
        }
        // P1 ③ unified punch evidence chain: attach the structured evidence
        // (provenance + two-ended NAT + session snapshot + budget headroom) to
        // every record of this round, and tally planner gate refusals.
        for record in &mut records {
            if record.action == "defer" && record.reason.starts_with("punch deferred") {
                let by_nat = record.reason.contains("nat evidence");
                self.punch_sessions.note_defer(by_nat);
            }
            let wanted_peer = wanted.iter().find(|p| p.public_key == record.public_key);
            let (candidate, origin) =
                self.resolve_record_face(wanted_peer, &record.public_key, &record.endpoint);
            record.punch = self.punch_evidence_for(&record.public_key, candidate, origin);
        }
        (updates, records)
    }

    /// P1 ③: resolve the candidate face (and its provenance) behind a decision
    /// record's `endpoint` (`ip:port` string; empty = no explicit face).
    /// Prefers the hub/discovered candidate table, then the session target,
    /// then the remembered face (`CandidateOrigin::MemoryFace`).
    fn resolve_record_face(
        &self,
        peer: Option<&PeerEndpoints>,
        key: &str,
        endpoint: &str,
    ) -> (Option<EndpointCandidate>, Option<CandidateOrigin>) {
        let addr = endpoint.parse::<SocketAddrV4>().ok();
        if let (Some(peer), Some(addr)) = (peer, addr) {
            if let Some(entry) = peer
                .candidate_origins
                .iter()
                .find(|e| e.candidate.socket() == addr)
            {
                return (Some(entry.candidate), Some(entry.origin));
            }
            if let Some(c) = peer.endpoints.iter().find(|c| c.socket() == addr) {
                let origin = self.candidate_origins.get(&(key.to_string(), *c)).copied();
                return (Some(*c), origin);
            }
        }
        if let Some(session) = self.punch_sessions.latest(key) {
            if addr.is_none() || session.target.socket() == addr.unwrap() {
                let origin = self
                    .candidate_origins
                    .get(&(key.to_string(), session.target))
                    .copied();
                return (Some(session.target), origin);
            }
        }
        let memory = self.peers.get(key).and_then(|p| p.last_direct);
        if let Some(face) = memory {
            if addr.is_none() || face.socket() == addr.unwrap() {
                let origin = self
                    .candidate_origins
                    .get(&(key.to_string(), face))
                    .copied()
                    .or(Some(CandidateOrigin::MemoryFace));
                return (Some(face), origin);
            }
        }
        // Gate-defer records from Relay carry no active endpoint; still name
        // the public candidate that was refused so the evidence chain shows
        // its provenance and `can_punch = Some(false)` on both-Costly defers.
        if addr.is_none() {
            if let Some(face) = peer.and_then(|p| {
                p.endpoints
                    .iter()
                    .find(|c| c.kind == EndpointKind::Public)
                    .copied()
            }) {
                let origin = self
                    .candidate_origins
                    .get(&(key.to_string(), face))
                    .copied();
                return (Some(face), origin);
            }
        }
        (None, None)
    }

    /// P1 ③: build the unified punch evidence for one peer (used by both the
    /// decision records and the heartbeat `link_statuses` report).
    fn punch_evidence_for(
        &self,
        key: &str,
        candidate: Option<EndpointCandidate>,
        origin: Option<CandidateOrigin>,
    ) -> Option<PunchEvidence> {
        let session = self.punch_sessions.latest(key).map(|s| {
            let origin = self
                .candidate_origins
                .get(&(key.to_string(), s.target))
                .copied();
            PunchSessionSnapshot::of(s, origin)
        });
        let is_public =
            candidate.is_some_and(|c| c.kind == EndpointKind::Public) || session.is_some();
        let evidence = PunchEvidence::new(
            candidate,
            origin,
            self.nat_verdict,
            self.peer_nat.get(key).copied(),
            is_public,
            session,
            meshlet_domain::PunchBudget::new(
                self.punch_sessions.open_count(),
                MAX_OPEN_PUNCH_SESSIONS,
            ),
        );
        if evidence.is_empty() {
            None
        } else {
            Some(evidence)
        }
    }

    /// P1 ③: cumulative punch-transaction counters (for the SLO snapshot).
    pub fn punch_counters(&self) -> PunchCounters {
        self.punch_sessions.counters()
    }

    /// NET-STAB-11: the advisory punch-failure annotation derived from the
    /// NAT verdict. Only the two `Costly` states assert anything — a
    /// per-destination mapping means the hub-observed public mapping is
    /// unlikely to accept peer-initiated punches, so punch rounds exhausted
    /// on our own dials close the case with a named cause. `Suitable` /
    /// `Undetermined` assert nothing, and STUN failures (`NoEvidence`) must
    /// not colour the IPv4/relay story (the row's red line), so both map to
    /// no note.
    fn punch_failure_note(&self) -> Option<String> {
        match self.nat_verdict.as_ref()? {
            meshlet_domain::PunchSuitability::Costly { behavior } => Some(format!(
                "; nat evidence: {} mapping (per-destination): the hub-observed public mapping is unlikely to accept peer-initiated punches, and our own dials did not land either",
                behavior.as_str()
            )),
            _ => None,
        }
    }

    /// Append the annotation to punch-exhausted demote reasons (the
    /// direct_pending → hub_relay fallback after all promote rounds failed).
    /// Annotation only: the demote decision itself is unchanged (zero new
    /// switch sources); other demotes (an established direct dying, peer
    /// evictions) are not punch failures and stay untouched.
    fn annotate_punch_failure(&self, records: &mut [PeerDecisionRecord]) {
        let Some(note) = self.punch_failure_note() else {
            return;
        };
        for record in records {
            if record.action == "demote" && record.from_mode == "direct_pending" {
                record.reason.push_str(&note);
            }
        }
    }

    /// Direct toggle turned off: clear management state and fall back all
    /// established direct links (hand back to hub). Returns the actions to
    /// issue (all [DirectUpdate::Demote]). Every open punch session is
    /// cancelled too — the toggle off is an administrative cancel (P1
    /// 打洞事务), never a stale/TTL death.
    pub fn demote_all(&mut self) -> Vec<DirectUpdate> {
        let keys: Vec<String> = self.peers.keys().cloned().collect();
        for key in &keys {
            self.punch_sessions.observe(
                key,
                EndpointCandidate::public(Ipv4Addr::UNSPECIFIED, 0),
                PunchRound::Cancel,
            );
        }
        self.peers.clear();
        keys.into_iter()
            .map(|public_key| DirectUpdate::Demote { public_key })
            .collect()
    }

    /// P1 打洞事务: the open punch-session count (SLO / diagnostics).
    pub fn open_punch_sessions(&self) -> usize {
        self.punch_sessions.open_count()
    }

    /// P1 打洞事务: this peer's live punch session (`None` = none / closed).
    pub fn punch_session(&self, public_key: &str) -> Option<&meshlet_domain::PunchSession> {
        self.punch_sessions.get(public_key)
    }

    /// P1 打洞事务: record a punch the **peer** landed toward us (the
    /// bidirectional rendezvous half — the peer spends its own budget, we
    /// mirror the session so the evidence chain sees both directions).
    pub fn note_peer_punch(&mut self, public_key: &str, target: EndpointCandidate) {
        self.punch_sessions.note_peer_initiated(public_key, target);
    }

    /// Persist the keep set (`{state_dir}/direct.json`): the restart recovery
    /// source for "established". Writes only non-Relay peers; write failure
    /// is merely reported for the caller to log (the ledger is an
    /// accelerator, not the source of truth — losing it costs at most one
    /// extra probe cycle to rebuild direct links).
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        #[derive(serde::Serialize)]
        struct Entry<'a> {
            public_key: &'a str,
            virtual_ipv4: Ipv4Addr,
        }
        let peers: Vec<Entry> = self
            .peers
            .iter()
            .filter(|(_, peer)| peer.state != PeerLinkState::Relay)
            .map(|(key, peer)| Entry {
                public_key: key,
                virtual_ipv4: peer.virtual_ipv4,
            })
            .collect();
        std::fs::write(path, serde_json::to_vec(&peers).unwrap_or_default())
    }

    /// Restore from the ledger (agent startup): all registered peers are held
    /// as "established" (Direct); the next cycle converges on handshake
    /// health. Missing/corrupt file → empty manager (leftover direct peers in
    /// the kernel get swept as drift by reconciliation, then rebuilt by the
    /// probe cycle — self-healing, no guessing).
    pub fn load(path: &Path) -> Self {
        #[derive(serde::Deserialize)]
        struct Entry {
            public_key: String,
            #[serde(default)]
            virtual_ipv4: Option<Ipv4Addr>,
        }
        let mut manager = Self::new();
        let Ok(raw) = std::fs::read(path) else {
            return manager;
        };
        let Ok(entries) = serde_json::from_slice::<Vec<Entry>>(&raw) else {
            return manager;
        };
        for entry in entries {
            manager.peers.insert(
                entry.public_key,
                DirectPeer {
                    virtual_ipv4: entry.virtual_ipv4.unwrap_or(Ipv4Addr::UNSPECIFIED),
                    state: PeerLinkState::Direct,
                    last_handshake_age_secs: None,
                    peer_name: String::new(),
                    endpoint: String::new(),
                    rtt_ms: None,
                    rtt_source: None,
                    last_handshake_at: None,
                    rx_bytes: 0,
                    tx_bytes: 0,
                    candidates: vec![],
                    last_direct: None,
                    face_stability: Default::default(),
                },
            );
        }
        manager
    }

    /// §12.3 link status report: one entry per managed peer (sorted by public
    /// key, deterministic). Carried to the hub with the heartbeat (console
    /// shows P2P/relay). Relay-state peers are not listed — they have no
    /// direct link, and the UI shows them as "relay" by default.
    pub fn link_statuses(&self) -> Vec<DirectLinkStatus> {
        self.peers
            .iter()
            .filter(|(_, peer)| peer.state != PeerLinkState::Relay)
            .map(|(key, peer)| {
                let origin = peer
                    .last_direct
                    .and_then(|c| self.candidate_origins.get(&(key.clone(), c)).copied());
                let punch = self
                    .punch_evidence_for(key, peer.last_direct, origin)
                    .filter(|p| p.session.is_some() || p.local_nat.is_some() || p.origin.is_some());
                DirectLinkStatus {
                    public_key: key.clone(),
                    virtual_ipv4: peer.virtual_ipv4,
                    link_state: peer.state.as_str().to_string(),
                    last_handshake_age_secs: peer.last_handshake_age_secs,
                    peer_name: peer.peer_name.clone(),
                    connection_mode: match peer.state {
                        PeerLinkState::Direct => "p2p_direct".into(),
                        PeerLinkState::DirectPending { .. } => "direct_pending".into(),
                        PeerLinkState::Relay => "hub_relay".into(),
                    },
                    endpoint: peer.endpoint.clone(),
                    rtt_ms: peer.rtt_ms,
                    rtt_source: peer.rtt_source.clone(),
                    last_handshake_at: peer.last_handshake_at,
                    rx_bytes: peer.rx_bytes,
                    tx_bytes: peer.tx_bytes,
                    candidates: peer.candidates.clone(),
                    punch,
                }
            })
            .collect()
    }

    /// SEL-004: fill in a peer's candidate endpoint details (called by the
    /// executor each probe cycle). No-op when the peer is unmanaged or in
    /// Relay (no direct link to show).
    pub fn record_candidates(
        &mut self,
        public_key: &str,
        candidates: Vec<meshlet_domain::DirectCandidateStatus>,
    ) {
        if let Some(peer) = self.peers.get_mut(public_key) {
            if peer.state != PeerLinkState::Relay {
                peer.candidates = candidates;
            }
        }
    }

    /// Peers currently in a direct-related state (non-Relay): public key +
    /// overlay address, for the probe cycle's kernel readings and direct-path
    /// latency measurements (R-DIAG-2).
    pub fn direct_candidates(&self) -> Vec<(String, Ipv4Addr)> {
        self.peers
            .iter()
            .filter(|(_, peer)| peer.state != PeerLinkState::Relay)
            .map(|(key, peer)| (key.clone(), peer.virtual_ipv4))
            .collect()
    }

    /// NET-STAB-04: overlay VIPs of **all** managed peers regardless of link
    /// state. Relay-state peers stay in the RTT candidate set so the
    /// background ping keeps measuring the path they actually ride — the
    /// overlay reading is the relay path's quality while relaying (no
    /// per-spoke wg peer entry exists to read counters from).
    pub fn managed_vips(&self) -> Vec<(String, Ipv4Addr)> {
        self.peers
            .iter()
            .map(|(key, peer)| (key.clone(), peer.virtual_ipv4))
            .collect()
    }

    /// Record the established direct endpoint (called by the executor after a
    /// successful Promote and on kernel-reading refreshes; §12.3 status
    /// report and console/CLI display). No-op when the peer is unmanaged or
    /// in Relay (no direct link). The memory face tracks kernel reality — the
    /// real source face after wg roaming (often absent from the candidate
    /// table) is exactly what re-promotion must be able to select again.
    pub fn record_endpoint(&mut self, public_key: &str, endpoint: String) {
        if let Some(peer) = self.peers.get_mut(public_key) {
            if peer.state != PeerLinkState::Relay {
                peer.last_direct = crate::agent::endpoint::parse_endpoint_candidate_with_trust(
                    &endpoint,
                    &self.trusted_underlays,
                );
                peer.endpoint = endpoint;
            }
        }
    }

    /// Clear the direct endpoint and RTT (called by the executor after a
    /// Demote falls back to hub).
    pub fn clear_endpoint(&mut self, public_key: &str) {
        if let Some(peer) = self.peers.get_mut(public_key) {
            peer.endpoint.clear();
            peer.rtt_ms = None;
            peer.rtt_source = None;
        }
    }

    /// Refresh direct status readings (called by the executor each probe
    /// cycle): measured direct-path RTT (ms) + source (honest four states:
    /// `probe_ok` / `handshake_fresh` / `probe_failed` / `unprobed`, see
    /// [`crate::direct_rtt::RttSource`]), last handshake Unix seconds, and
    /// total rx/tx bytes (wg readings). No-op when the peer is unmanaged or
    /// in Relay (no direct link to measure).
    pub fn record_peer_status(
        &mut self,
        public_key: &str,
        rtt_ms: Option<u64>,
        rtt_source: Option<&str>,
        last_handshake_at: Option<u64>,
        rx_bytes: u64,
        tx_bytes: u64,
    ) {
        if let Some(peer) = self.peers.get_mut(public_key) {
            if peer.state != PeerLinkState::Relay {
                peer.rtt_ms = rtt_ms;
                peer.rtt_source = rtt_source.map(str::to_string);
                peer.last_handshake_at = last_handshake_at;
                peer.rx_bytes = rx_bytes;
                peer.tx_bytes = tx_bytes;
                // NET-STAB-06: compare against the previous wg-dump sample to
                // turn cumulative counters into an advancing/frozen verdict.
                // Silence is *not* failure (it only removes a supporting signal),
                // and the first sample has no delta yet, so it carries no
                // traffic evidence at all.
                let evidence = match self.traffic_prev.get(public_key) {
                    Some(&(prev_rx, prev_tx))
                        if rx_bytes.saturating_add(tx_bytes) > prev_rx.saturating_add(prev_tx) =>
                    {
                        TrafficEvidence::Advancing { rx_bytes, tx_bytes }
                    }
                    Some(_) => TrafficEvidence::Frozen { rx_bytes, tx_bytes },
                    None => TrafficEvidence::NoCounters,
                };
                self.traffic_prev
                    .insert(public_key.to_string(), (rx_bytes, tx_bytes));
                self.traffic_evidence
                    .insert(public_key.to_string(), evidence);
            }
        }
    }

    /// NET-STAB-06: this peer's overlay traffic evidence (the latest
    /// sample-delta verdict; `NoCounters` when it has never been sampled).
    pub fn traffic_evidence(&self, public_key: &str) -> TrafficEvidence {
        self.traffic_evidence
            .get(public_key)
            .copied()
            .unwrap_or(TrafficEvidence::NoCounters)
    }

    /// NET-STAB-06: every peer's traffic evidence (the SLO snapshot collects
    /// one row per managed link).
    pub fn traffic_evidences(&self) -> BTreeMap<String, TrafficEvidence> {
        self.traffic_evidence.clone()
    }
}

/// Replay record of one peer decision (produced by every branch of [`plan_updates_logged`]; the executor writes them to the
/// `agent-decisions.jsonl` decision log, with mode flips converted into
/// switch-events). Post-mortems can replay the reasons and evidence inputs
/// even without a console context (Windows service / schtasks SYSTEM) — a
/// diagnostic gap from the 2026-11-14 inspection sheet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerDecisionRecord {
    /// Peer wg public key.
    pub public_key: String,
    /// Peer name (display name read from candidates).
    pub peer_name: String,
    /// Mode before the decision (`p2p_direct` / `direct_pending` /
    /// `hub_relay`).
    pub from_mode: &'static str,
    /// Mode after the decision.
    pub to_mode: &'static str,
    /// Action: `promote` / `demote` / `hold_relay` / `probe` / `defer`.
    pub action: &'static str,
    /// Reason for the decision (human-readable).
    pub reason: String,
    /// Evidence input: last direct handshake age (seconds; kernel snapshot).
    pub handshake_age_secs: Option<u64>,
    /// Evidence input: SEL-003 probe-window degradation verdict.
    pub degraded: bool,
    /// Endpoint involved (promote target; the active face on demote; empty =
    /// none).
    pub endpoint: String,
    /// P1 ③ unified punch evidence chain: candidate provenance, two-ended NAT
    /// verdicts, the punch-session snapshot and budget headroom for this
    /// round. `None` = no punch evidence (legacy / nothing to report).
    pub punch: Option<PunchEvidence>,
}

/// [`PeerLinkState`] → ledger/report mode string (shared by decision records
/// and events).
fn mode_str(state: PeerLinkState) -> &'static str {
    match state {
        PeerLinkState::Direct => "p2p_direct",
        PeerLinkState::DirectPending { .. } => "direct_pending",
        PeerLinkState::Relay => "hub_relay",
    }
}
/// State-transition plan for one cycle (pure function, no IO; returns peers sorted by
/// public key, deterministic). For the replay-augmented version see
/// [`plan_updates_logged`].
///
/// Parameters:
/// - `wanted`: directly-connectable candidates published by the server
///   (already filtered to this device's routed range);
/// - `my_lan_subnets`: local LAN subnets (for same-subnet checks);
/// - `scope` / `self_vip`: this device's routable range and its own overlay
///   address (for AllowedIPs `/32` conflict checks);
/// - `current`: the manager's current state (**updated in place**, retained
///   across cycles);
/// - `handshake_ages`: seconds since each peer's last handshake (kernel
///   readings).
///
/// Behavior:
/// - peers outside the candidate set (revoked/offline/moved segments) → fall
///   back and remove;
/// - inside the set: `decide_direct_path` with no viable path → stay on relay
///   (no error); a path exists → `on_probe` transition (Relay→Promote,
///   Pending timeout→Demote, Direct broken→Demote, recovered→Promote again).
/// - `unhealthy_faces`: (public key, candidate face) pairs the probe window
///   deems degraded (promote prefers healthy faces: pre-filter for promotion
///   path selection). Probing off / empty set = no filtering (legacy
///   behavior).
/// - `suppress_promote`: the FLIP-002 demote-backoff suppression table
///   (public key → defer reason string). Suppressed peers **do not start a
///   promote** this cycle (stay on relay, keep the memory face) — it only
///   affects the promote side; degradation checks / demote are untouched.
///   Empty table = no suppression (legacy behavior).
#[allow(clippy::too_many_arguments)]
pub fn plan_updates_logged(
    wanted: &[PeerEndpoints],
    my_lan_subnets: &[Ipv4Cidr],
    scope: Ipv4Cidr,
    self_vip: Ipv4Addr,
    current: &mut BTreeMap<String, DirectPeer>,
    handshake_ages: &BTreeMap<String, u64>,
    degraded: &BTreeMap<String, bool>,
    unhealthy_faces: &BTreeSet<(String, EndpointCandidate)>,
    hold_relay: &BTreeSet<String>,
    suppress_promote: &BTreeMap<String, String>,
) -> (Vec<DirectUpdate>, Vec<PeerDecisionRecord>) {
    plan_updates_logged_with_trust(
        wanted,
        my_lan_subnets,
        &[],
        scope,
        self_vip,
        current,
        handshake_ages,
        degraded,
        unhealthy_faces,
        hold_relay,
        suppress_promote,
        &PathHealthContext::inert(),
        // Legacy callers pass no local NAT evidence: the punch-budget gate
        // then cannot fire (absence of evidence never suppresses a punch).
        None,
        // ...and no punch-session table: an unlimited slot budget, so the
        // session-budget defer never fires either (tests / callers without
        // the registry keep pre-PunchSession behaviour).
        usize::MAX,
    )
}

/// Like [plan_updates_logged] but honours operator-trusted underlay faces.
#[allow(clippy::too_many_arguments)]
pub fn plan_updates_logged_with_trust(
    wanted: &[PeerEndpoints],
    my_lan_subnets: &[Ipv4Cidr],
    trusted_underlays: &[Ipv4Cidr],
    scope: Ipv4Cidr,
    self_vip: Ipv4Addr,
    current: &mut BTreeMap<String, DirectPeer>,
    handshake_ages: &BTreeMap<String, u64>,
    degraded: &BTreeMap<String, bool>,
    unhealthy_faces: &BTreeSet<(String, EndpointCandidate)>,
    hold_relay: &BTreeSet<String>,
    suppress_promote: &BTreeMap<String, String>,
    health: &PathHealthContext,
    // NET-STAB-11: the local STUN punch-suitability verdict (`None` = no
    // evidence). Paired with each peer's shared verdict (from PeerEndpoints)
    // in the punch-budget gate below — only both ends `Costly` defers a
    // public punch.
    nat_verdict: Option<&meshlet_domain::PunchSuitability>,
    // P1 打洞事务: free PunchSession slots at round start (open sessions <
    // MAX_OPEN_PUNCH_SESSIONS). Consulted in the same Relay→HolePunch arm as
    // the NAT-evidence gate — pending / established links keep waiting on
    // their own evidence clock, never yanked by the budget. Decremented once
    // per public promote this round, so one busy round can never oversubscribe
    // the budget (the registry records the spends only after the batch).
    // `usize::MAX` = no gate (legacy callers).
    punch_budget: usize,
) -> (Vec<DirectUpdate>, Vec<PeerDecisionRecord>) {
    let mut punch_budget = punch_budget;
    let mut updates = Vec::new();
    let mut records = Vec::new();

    // Outside the candidate set: fall back and remove (collect first to avoid
    // borrow conflicts).
    let wanted_keys: BTreeMap<&str, ()> = wanted
        .iter()
        .map(|peer| (peer.public_key.as_str(), ()))
        .collect();
    let stale: Vec<(String, PeerLinkState, String)> = current
        .iter()
        .filter(|(key, _)| !wanted_keys.contains_key(key.as_str()))
        .map(|(key, entry)| (key.clone(), entry.state, entry.peer_name.clone()))
        .collect();
    for (key, state, peer_name) in stale {
        let handshake_age_secs = handshake_ages.get(&key).copied();
        current.remove(&key);
        records.push(PeerDecisionRecord {
            public_key: key.clone(),
            peer_name,
            from_mode: mode_str(state),
            to_mode: "hub_relay",
            action: "demote",
            reason: "peer left the candidate set".into(),
            handshake_age_secs,
            degraded: false,
            endpoint: String::new(),
            punch: None,
        });
        updates.push(DirectUpdate::Demote { public_key: key });
    }

    for peer in wanted {
        let key = peer.public_key.clone();
        let state = current
            .get(&key)
            .map(|entry| entry.state)
            .unwrap_or(PeerLinkState::Relay);
        // Task #84: carry the per-peer face-stickiness state across rounds. It is
        // snapshotted here (before any `current.insert` in this round) so every
        // branch below persists the same state; `observe` advances it at the
        // decision point.
        let mut face_stability = current
            .get(&key)
            .map(|entry| entry.face_stability.clone())
            .unwrap_or_default();
        // Decide the direct path. Re-promotion after falling back to relay
        // prefers the memory face: the endpoint actually used by the last
        // direct link (including kernel-roamed faces absent from the server
        // candidate table). The candidate-table decision is only the fallback
        // when there is no memory (first promotion / memory already cleared
        // by failed verification).
        //
        // Promote prefers healthy faces (2026-11-14 inspection sheet
        // nov14-1410 delegated decision, option two of three): if the memory
        // face / candidate face is currently degraded per the probe window
        // (unhealthy_faces), do not pick it this cycle — re-promoting on a
        // degraded face just degrades again immediately (the flip loop of
        // SEL-003 demote → memory-face fallback → degrade again, recorded in
        // the 930f137 decision log). If healthy faces remain after filtering,
        // use them; if only degraded faces remain → defer this cycle (stay on
        // relay until faces recover, recorded in the decision log). Faces
        // without a baseline / with probing off are not in unhealthy_faces
        // (never blanket-blacklist them), matching legacy behavior.
        let mut used_memory_face = false;
        let mut deferred_face: Option<EndpointCandidate> = None;
        // AGENT-ISO-2: an endpoint inside the local overlay range = using an
        // in-tunnel address as the tunnel endpoint — packets must first enter
        // the tunnel to reach it, pure hairpin waste. Measured on the imac
        // 2026-11-23: 1750ms RTT in this shape vs 19ms same-subnet direct.
        // Filter both candidate faces and the memory face: the memory face
        // bypasses decide_direct_path and is picked directly, so filtering
        // candidates alone cannot stop it from coming back.
        // `scope` is exactly the whole overlay of a single-segment network (the owning
        // segment prefix for segmented networks), which is precisely the
        // semantics needed here.
        let candidates: Vec<EndpointCandidate> = peer
            .endpoints
            .iter()
            .copied()
            .filter(|c| !scope.contains(c.ip))
            .collect();
        let unhealthy = |c: &EndpointCandidate| unhealthy_faces.contains(&(key.clone(), *c));
        // The memory face is only reusable if it is **still qualified**: it
        // was written by history/kernel roaming and is picked directly,
        // bypassing decide_direct_path — without re-checking, a stale address
        // from before the LAN-criteria change (e.g. the peer's ZeroTier
        // address, no longer same-subnet to us) would keep getting selected,
        // and the physical face would never be reached. Same criterion as the
        // source filter ([is_viable_endpoint]).
        let memory = current
            .get(&key)
            .and_then(|entry| entry.last_direct)
            .filter(|c| is_viable_endpoint(c, my_lan_subnets, trusted_underlays, scope));
        let mut decision = match state {
            PeerLinkState::Relay => {
                match memory {
                    Some(c) if !unhealthy(&c) => {
                        used_memory_face = true;
                        // Rebuild the decision variant from the face's kind so an
                        // underlay memory face stays classified correctly.
                        memory_decision(c, trusted_underlays)
                    }
                    _ => {
                        let healthy: Vec<_> = candidates
                            .iter()
                            .copied()
                            .filter(|c| !unhealthy(c))
                            .collect();
                        let filtered = decide_direct_path_with_trust(
                            my_lan_subnets,
                            trusted_underlays,
                            &healthy,
                        );
                        if matches!(filtered, DirectDecision::Relay) {
                            let full = decide_direct_path_with_trust(
                                my_lan_subnets,
                                trusted_underlays,
                                &candidates,
                            );
                            if let DirectDecision::SameLan(c)
                            | DirectDecision::TrustedUnderlay(c)
                            | DirectDecision::HolePunch(c) = full
                            {
                                deferred_face = Some(c);
                            } else if let Some(c) = memory {
                                // No candidate-table path and the memory face
                                // was vetoed as degraded: the bad point is the
                                // memory face.
                                deferred_face = Some(c);
                            }
                        }
                        filtered
                    }
                }
            }
            _ => decide_direct_path_with_trust(my_lan_subnets, trusted_underlays, &candidates),
        };
        // Task #84: face stickiness. `decision` re-picks the highest-priority
        // face every round; hold the committed face until a challenger wins N
        // consecutive rounds and the cooldown elapsed. Apply only to the
        // candidate-table decision — memory-face re-promotion (already sticky)
        // is handled above and must not be overridden by a stale committed face.
        if !used_memory_face {
            // A probe-confirmed degraded committed face is a hard signal: release
            // stickiness so a healthy face can take over this round (same class
            // as Relay / a vanished face).
            if let Some(committed) = face_stability.committed() {
                if unhealthy(&committed) {
                    face_stability.release(committed);
                }
            }
            decision = face_stability.observe(
                decision,
                &candidates,
                meshlet_domain::FACE_SWITCH_CONFIRM_ROUNDS,
                meshlet_domain::FACE_SWITCH_COOLDOWN_ROUNDS,
            );
        }
        // SEL-003 recovery gate: fewer than N consecutive healthy rounds since
        // falling back to relay → stay on relay (no immediate switch back;
        // debouncing). The state machine may Promote again only once health
        // is stable (ready). The memory face persists through the hold —
        // re-promotion after the gate opens still prefers it.
        if hold_relay.contains(&key) && matches!(state, PeerLinkState::Relay) {
            let last_direct = current.get(&key).and_then(|entry| entry.last_direct);
            records.push(PeerDecisionRecord {
                public_key: key.clone(),
                peer_name: peer.name.clone(),
                from_mode: "hub_relay",
                to_mode: "hub_relay",
                action: "hold_relay",
                reason: "recovery gate: not yet N consecutive healthy rounds".into(),
                handshake_age_secs: handshake_ages.get(&key).copied(),
                degraded: degraded.get(&key).copied().unwrap_or(false),
                endpoint: String::new(),
                punch: None,
            });
            current.insert(
                key.clone(),
                DirectPeer {
                    virtual_ipv4: peer.virtual_ipv4,
                    state: PeerLinkState::Relay,
                    last_handshake_age_secs: None,
                    peer_name: peer.name.clone(),
                    endpoint: String::new(),
                    rtt_ms: None,
                    rtt_source: None,
                    last_handshake_at: None,
                    rx_bytes: 0,
                    tx_bytes: 0,
                    candidates: vec![],
                    last_direct,
                    face_stability: face_stability.clone(),
                },
            );
            continue;
        }
        // FLIP-002 demote backoff: suppressed peers do not promote this cycle
        // (stay on relay, keep the memory face) — exponential backoff widens
        // the retry interval, turning minute-scale futile retry loops on a
        // degraded face into single-digit attempts. Only promotes are
        // blocked: degradation checks and demote are unaffected.
        if matches!(state, PeerLinkState::Relay) {
            if let Some(reason) = suppress_promote.get(&key) {
                let last_direct = current.get(&key).and_then(|entry| entry.last_direct);
                records.push(PeerDecisionRecord {
                    public_key: key.clone(),
                    peer_name: peer.name.clone(),
                    from_mode: "hub_relay",
                    to_mode: "hub_relay",
                    action: "defer",
                    reason: reason.clone(),
                    handshake_age_secs: handshake_ages.get(&key).copied(),
                    degraded: degraded.get(&key).copied().unwrap_or(false),
                    endpoint: String::new(),
                    punch: None,
                });
                current.insert(
                    key.clone(),
                    DirectPeer {
                        virtual_ipv4: peer.virtual_ipv4,
                        state: PeerLinkState::Relay,
                        last_handshake_age_secs: None,
                        peer_name: peer.name.clone(),
                        endpoint: String::new(),
                        rtt_ms: None,
                        rtt_source: None,
                        last_handshake_at: None,
                        rx_bytes: 0,
                        tx_bytes: 0,
                        candidates: vec![],
                        last_direct,
                        face_stability: face_stability.clone(),
                    },
                );
                continue;
            }
        }
        // NET-STAB-11 punch budget over the presence-shared verdicts: with
        // BOTH ends' per-destination mappings the hub-observed endpoint is the
        // wrong door in both directions, so a public punch can never land and
        // every promote round just burns punch attempts ("减少无效打洞"). Only a
        // `HolePunch` decision punches through NAT mappings — same-LAN /
        // trusted-underlay faces and the verified memory face are untouched.
        // No verdict on either side (no STUN configured / probes failed /
        // older peer) keeps attempting: absence of evidence never suppresses
        // the punch (the row's red line). Defer only — the peer stays on
        // relay, demote and degradation checks are untouched.
        //
        // P1 打洞事务: the same Relay→HolePunch arm also consults the
        // PunchSession budget (open sessions < MAX_OPEN_PUNCH_SESSIONS) — a
        // half-open punch transaction is a spend, and beyond the budget the
        // next public promote waits a round instead of piling on. Same
        // defer-only shape: pending / established links are never yanked
        // (they keep their own evidence clock, exactly like the NAT gate).
        if matches!(state, PeerLinkState::Relay)
            && matches!(decision, DirectDecision::HolePunch(_))
            && (punch_budget == 0
                || !meshlet_domain::punch_worth_attempting(
                    nat_verdict,
                    peer.punch_suitability.as_ref(),
                ))
        {
            let behavior_label = |v: Option<&meshlet_domain::PunchSuitability>| match v {
                Some(meshlet_domain::PunchSuitability::Costly { behavior }) => behavior.as_str(),
                _ => "unknown",
            };
            let last_direct = current.get(&key).and_then(|entry| entry.last_direct);
            records.push(PeerDecisionRecord {
                public_key: key.clone(),
                peer_name: peer.name.clone(),
                from_mode: "hub_relay",
                to_mode: "hub_relay",
                action: "defer",
                reason: if punch_budget == 0 {
                    format!(
                        "punch deferred: open punch sessions at budget ({MAX_OPEN_PUNCH_SESSIONS})"
                    )
                } else {
                    format!(
                        "punch deferred by nat evidence: local {} and remote {} mappings both per-destination — hub-observed endpoints miss in both directions",
                        behavior_label(nat_verdict),
                        behavior_label(peer.punch_suitability.as_ref()),
                    )
                },
                handshake_age_secs: handshake_ages.get(&key).copied(),
                degraded: degraded.get(&key).copied().unwrap_or(false),
                endpoint: String::new(),
                punch: None,
            });
            current.insert(
                key.clone(),
                DirectPeer {
                    virtual_ipv4: peer.virtual_ipv4,
                    state: PeerLinkState::Relay,
                    last_handshake_age_secs: None,
                    peer_name: peer.name.clone(),
                    endpoint: String::new(),
                    rtt_ms: None,
                    rtt_source: None,
                    last_handshake_at: None,
                    rx_bytes: 0,
                    tx_bytes: 0,
                    candidates: vec![],
                    last_direct,
                    face_stability: face_stability.clone(),
                },
            );
            continue;
        }
        // Promote defer: only degraded faces remain among candidates → no
        // promotion this cycle (stay on relay until faces recover). Do not
        // hole-punch/handshake on a degraded face — SEL-003 would just
        // degrade it again into flip noise. The memory face is kept, not
        // cleared (once faces recover, the memory face is preferred again as
        // usual).
        if let Some(face) = deferred_face {
            let last_direct = current.get(&key).and_then(|entry| entry.last_direct);
            records.push(PeerDecisionRecord {
                public_key: key.clone(),
                peer_name: peer.name.clone(),
                from_mode: "hub_relay",
                to_mode: "hub_relay",
                action: "defer",
                reason: "promote deferred: candidate face degraded (probe window)".into(),
                handshake_age_secs: handshake_ages.get(&key).copied(),
                degraded: true,
                endpoint: face.socket().to_string(),
                punch: None,
            });
            current.insert(
                key.clone(),
                DirectPeer {
                    virtual_ipv4: peer.virtual_ipv4,
                    state: PeerLinkState::Relay,
                    last_handshake_age_secs: None,
                    peer_name: peer.name.clone(),
                    endpoint: String::new(),
                    rtt_ms: None,
                    rtt_source: None,
                    last_handshake_at: None,
                    rx_bytes: 0,
                    tx_bytes: 0,
                    candidates: vec![],
                    last_direct,
                    face_stability: face_stability.clone(),
                },
            );
            continue;
        }
        // SEL-003: direct degradation (loss spike / timeout / deeply degraded
        // RTT) → fall back to relay immediately, don't wait for handshake
        // expiry. (Degradation has top priority: even with fresh handshake
        // evidence, degradation still falls back — the demotion criteria are
        // not relaxed. This closes the "fresh handshake short-circuit" hole:
        // freshness alone must not judge Healthy; probing must participate —
        // the 2026-11-13 SEL-002 two-machine acceptance run pinned the direct
        // link with a handshake frozen at 133–203s, exactly the missing
        // latency/probe veto path.)
        if degraded.get(&key).copied().unwrap_or(false)
            && matches!(
                state,
                PeerLinkState::Direct | PeerLinkState::DirectPending { .. }
            )
        {
            // Memory face on a degradation fallback: keep it for established
            // Direct links (the face is probably still there; if truly dead,
            // the next promote's failed verification clears it naturally);
            // discard it for pending — an interrupted endpoint has never
            // verified a handshake.
            let mut last_direct = current.get(&key).and_then(|entry| entry.last_direct);
            if matches!(state, PeerLinkState::DirectPending { .. }) {
                last_direct = None;
            }
            let prev_endpoint = current
                .get(&key)
                .map(|e| e.endpoint.clone())
                .unwrap_or_default();
            records.push(PeerDecisionRecord {
                public_key: key.clone(),
                peer_name: peer.name.clone(),
                from_mode: mode_str(state),
                to_mode: "hub_relay",
                action: "demote",
                reason: "sel003 degraded: probe window (consecutive-lost / median-rtt gate)".into(),
                handshake_age_secs: handshake_ages.get(&key).copied(),
                degraded: true,
                endpoint: prev_endpoint,
                punch: None,
            });
            current.insert(
                key.clone(),
                DirectPeer {
                    virtual_ipv4: peer.virtual_ipv4,
                    state: PeerLinkState::Relay,
                    last_handshake_age_secs: None,
                    peer_name: peer.name.clone(),
                    endpoint: String::new(),
                    rtt_ms: None,
                    rtt_source: None,
                    last_handshake_at: None,
                    rx_bytes: 0,
                    tx_bytes: 0,
                    candidates: vec![],
                    last_direct,
                    face_stability: face_stability.clone(),
                },
            );
            updates.push(DirectUpdate::Demote { public_key: key });
            continue;
        }
        // Probe interpretation: pending uses a **handshake-evidence-first**
        // promotion gate (a fresh recent handshake counts as direct-link
        // verification success; ICMP probe failure/unavailability does not
        // block promotion — the Windows mesh firewall drops 100% of packets
        // to the wg interface, per imac forensics 2026-11-07); other states
        // keep the health-window criteria (Direct broken → fall back, etc.).
        let handshake_age = handshake_ages.get(&key).copied();
        let probe = match state {
            PeerLinkState::DirectPending { .. } => classify_promote_probe(
                handshake_age,
                DIRECT_PROMOTE_FRESH_SECS,
                DIRECT_HEALTH_WINDOW_SECS,
            ),
            _ => classify_probe(state, handshake_age, DIRECT_HEALTH_WINDOW_SECS),
        };
        let (next_state, mut action) = on_probe(state, decision, probe, MAX_PROMOTE_ATTEMPTS);
        // NET-STAB-06: an **established** direct link judged dead by handshake
        // age alone still goes through the full multi-signal arbitration before
        // falling back. Advancing overlay traffic is the strongest liveness
        // evidence and withholds the demote (a path carrying real application
        // data is demonstrably not dead). Everything else (frozen/no counters,
        // unknown) keeps the legacy handshake-only demote: SEL-001-off
        // deployments must not lose their true-death fallback, and "unknown"
        // only means the arbitration refuses to *confirm* the death — it does
        // not overturn the classifier either. Only the health-window demote is
        // guarded: the SEL-003 degradation fallback above stays byte-blind by
        // design (a lossy-but-flowing path is degraded, not alive).
        let mut arbitration_note = String::new();
        if matches!(action, PeerLinkAction::Demote) && state == PeerLinkState::Direct {
            let signals = PathSignals {
                handshake: match handshake_age {
                    Some(age_secs) => HandshakeEvidence::Observed { age_secs },
                    // An established link lost its reading: unreadable, never
                    // "never" (the link was verified when it was promoted).
                    None => HandshakeEvidence::Unreadable,
                },
                probe: health
                    .probe
                    .get(&key)
                    .copied()
                    .unwrap_or(ProbeEvidence::NotProbed),
                traffic: health
                    .traffic
                    .get(&key)
                    .copied()
                    .unwrap_or(TrafficEvidence::NoCounters),
                control_plane_online: health.control_plane_online,
                underlay_changed: health.underlay_changed,
            };
            let verdict = arbitrate_path_health(&signals);
            match verdict {
                PathVerdict::Up { on } => {
                    tracing::info!(
                        public_key = %key,
                        evidence = %on,
                        "demote withheld: path health arbitration holds the direct link up"
                    );
                    records.push(PeerDecisionRecord {
                        public_key: key.clone(),
                        peer_name: peer.name.clone(),
                        from_mode: mode_str(state),
                        to_mode: mode_str(state),
                        action: "keep",
                        reason: format!("demote withheld by path health arbitration: {on}"),
                        handshake_age_secs: handshake_age,
                        degraded: degraded.get(&key).copied().unwrap_or(false),
                        endpoint: current
                            .get(&key)
                            .map(|e| e.endpoint.clone())
                            .unwrap_or_default(),
                        punch: None,
                    });
                    continue;
                }
                ref v => {
                    arbitration_note = format!("; path arbitration: {}", v.reason());
                }
            }
        }
        // AGENT-ISO-3: force re-selection when the active face is unqualified.
        // A bad face left by history / kernel roaming (the peer's ZeroTier
        // // address, self-overlay hairpin) stays `Keep`ed by the state machine // as long as its handshake is healthy —
        // the source filter never gets a // chance to apply (2026-11-23: the endpoint survived a restart // unchanged). Add
        // a correction here: if a qualified alternative face // exists, Promote over it directly (no Demote first, keeping the
        // // existing handshake). Once switched, the active face qualifies and // this stops firing — convergent, no flapping; if
        // the active face // cannot be read, do not act arbitrarily (§7.5), keep the original // action.
        if matches!(action, PeerLinkAction::Keep) {
            let current_viable = current
                .get(&key)
                .and_then(|entry| {
                    crate::agent::endpoint::parse_endpoint_candidate_with_trust(
                        &entry.endpoint,
                        trusted_underlays,
                    )
                })
                .map(|c| is_viable_endpoint(&c, my_lan_subnets, trusted_underlays, scope))
                .unwrap_or(true);
            if !current_viable
                && matches!(
                    decision,
                    DirectDecision::SameLan(_)
                        | DirectDecision::TrustedUnderlay(_)
                        | DirectDecision::HolePunch(_)
                )
            {
                tracing::info!(
                    public_key = %key,
                    current = %current.get(&key).map(|e| e.endpoint.as_str()).unwrap_or(""),
                    "direct endpoint not viable; re-selecting"
                );
                action = PeerLinkAction::Promote(decision);
            } else if matches!(state, PeerLinkState::DirectPending { .. })
                && matches!(next_state, PeerLinkState::Direct)
            {
                // The handshake has now been verified. The peer was installed
                // without AllowedIPs during DirectPending, so promote it to a
                // real /32 route only here. Without this step the direct peer
                // would never carry traffic.
                action = PeerLinkAction::Promote(decision);
            }
        }
        // Memory-face maintenance: promote records the face being dialed; a
        // pending verification failure discards the memory (that endpoint
        // never established a handshake; a dead face must not lock up
        // re-promotion); a fallback from an established direct link keeps it
        // (the face is probably still there; same semantics as the
        // degradation branch).
        let mut last_direct = current.get(&key).and_then(|entry| entry.last_direct);
        match &action {
            PeerLinkAction::Promote(path) => {
                if let DirectDecision::SameLan(c)
                | DirectDecision::TrustedUnderlay(c)
                | DirectDecision::HolePunch(c) = *path
                {
                    last_direct = Some(c);
                }
            }
            PeerLinkAction::Demote => {
                if matches!(state, PeerLinkState::DirectPending { .. }) {
                    last_direct = None;
                }
            }
            PeerLinkAction::Keep => {}
        }
        let prev_endpoint = current
            .get(&key)
            .map(|e| e.endpoint.clone())
            .unwrap_or_default();
        current.insert(
            key.clone(),
            DirectPeer {
                virtual_ipv4: peer.virtual_ipv4,
                state: next_state,
                last_handshake_age_secs: handshake_age,
                peer_name: peer.name.clone(),
                // endpoint is provided by the Promote action; Relay/Demote
                // keep the last value, and the executor clears it on Demote
                // (see agent.apply_direct_update).
                endpoint: prev_endpoint.clone(),
                rtt_ms: None,
                rtt_source: None,
                last_handshake_at: None,
                rx_bytes: 0,
                tx_bytes: 0,
                candidates: vec![],
                last_direct,
                face_stability: face_stability.clone(),
            },
        );
        // Ledger the decision: record one entry for any state transition or
        // non-Keep action (evidence inputs like probe window / handshake age
        // are filled in by the executor before persisting; see
        // agent.reconcile_direct).
        if next_state != state || !matches!(action, PeerLinkAction::Keep) {
            let (action_str, reason) = match &action {
                PeerLinkAction::Promote(_) => (
                    "promote",
                    if matches!(state, PeerLinkState::Relay) {
                        format!(
                            "promote attempt via {} (probe {probe:?})",
                            if used_memory_face {
                                "memory face (last_direct)"
                            } else {
                                "candidate table"
                            }
                        )
                    } else {
                        format!("pending verified: fresh handshake (probe {probe:?})")
                    },
                ),
                PeerLinkAction::Demote => (
                    "demote",
                    match state {
                        PeerLinkState::Direct => {
                            format!("handshake stale beyond health window (probe {probe:?}){arbitration_note}")
                        }
                        PeerLinkState::DirectPending { attempts } => {
                            format!("pending attempts exhausted after {attempts} rounds (probe {probe:?})")
                        }
                        PeerLinkState::Relay => "relay demoted".into(),
                    },
                ),
                PeerLinkAction::Keep => {
                    // Keep with a state change = pending gate verdict:
                    // verified (→Direct) or keep waiting (attempts+1).
                    // Verification is promote-like in nature (promotion).
                    if matches!(next_state, PeerLinkState::Direct) {
                        (
                            "promote",
                            format!("pending verified: fresh handshake (probe {probe:?})"),
                        )
                    } else if let PeerLinkState::DirectPending { attempts } = next_state {
                        (
                            "probe",
                            format!("waiting for handshake (attempt {attempts})"),
                        )
                    } else {
                        ("probe", "state advanced (probe gate)".into())
                    }
                }
            };
            records.push(PeerDecisionRecord {
                public_key: key.clone(),
                peer_name: peer.name.clone(),
                from_mode: mode_str(state),
                to_mode: mode_str(next_state),
                action: action_str,
                reason,
                handshake_age_secs: handshake_age,
                degraded: degraded.get(&key).copied().unwrap_or(false),
                endpoint: match &action {
                    PeerLinkAction::Promote(path) => path_endpoint(*path).to_string(),
                    _ => prev_endpoint.clone(),
                },
                punch: None,
            });
        }
        match action {
            PeerLinkAction::Keep => {}
            PeerLinkAction::Demote => updates.push(DirectUpdate::Demote { public_key: key }),
            PeerLinkAction::Promote(path) => {
                // Conflict boundaries (self / outside the routed range) are
                // re-checked by the domain layer; on error, give up the direct
                // link (stay on relay — never issue an out-of-range or
                // self-referential peer).
                let Ok(allowed_ips) = direct_peer_allowed_ips(scope, self_vip, peer.virtual_ipv4)
                else {
                    continue;
                };
                updates.push(DirectUpdate::Promote {
                    public_key: key,
                    allowed_ips,
                    endpoint: path_endpoint(path),
                    // A first attempt from Relay is unverified: install the
                    // peer for handshake only. Any promote issued from an
                    // already-pending/established peer has handshake evidence
                    // (or is an endpoint re-selection) and may own the /32.
                    verified: !matches!(state, PeerLinkState::Relay),
                });
                // P1 打洞事务: a Relay→public (HolePunch) promote spends one
                // session slot this round; LAN / underlay faces spend nothing
                // (no NAT mapping). Decremented here so a busy round can never
                // oversubscribe MAX_OPEN_PUNCH_SESSIONS — the registry records
                // the spends after the batch.
                if punch_budget != usize::MAX
                    && matches!(state, PeerLinkState::Relay)
                    && matches!(path, DirectDecision::HolePunch(_))
                {
                    punch_budget = punch_budget.saturating_sub(1);
                }
            }
        }
    }
    (updates, records)
}

/// Convenience wrapper returning only the action sequence (entry point for
/// callers that do not need decision records).
#[allow(clippy::too_many_arguments)]
pub fn plan_updates(
    wanted: &[PeerEndpoints],
    my_lan_subnets: &[Ipv4Cidr],
    scope: Ipv4Cidr,
    self_vip: Ipv4Addr,
    current: &mut BTreeMap<String, DirectPeer>,
    handshake_ages: &BTreeMap<String, u64>,
    degraded: &BTreeMap<String, bool>,
    unhealthy_faces: &BTreeSet<(String, EndpointCandidate)>,
    hold_relay: &BTreeSet<String>,
    suppress_promote: &BTreeMap<String, String>,
) -> Vec<DirectUpdate> {
    plan_updates_logged(
        wanted,
        my_lan_subnets,
        scope,
        self_vip,
        current,
        handshake_ages,
        degraded,
        unhealthy_faces,
        hold_relay,
        suppress_promote,
    )
    .0
}

/// Whether an endpoint still qualifies as a direct face (AGENT-ISO-3, shared
/// by the source filter and the memory-face re-check).
///
/// Same criterion as [decide_direct_path_with_trust]: same-subnet reachable,
/// public and hole-punchable, or explicitly trusted as an underlay. This rejects
/// hairpin endpoints inside the local overlay and foreign private subnets that
/// are neither locally reachable nor trusted.
///
/// `scope` = the local overlay routable range (the whole overlay for a
/// single-segment network). AGENT-ISO-2's overlay exclusion stays absolute — a
/// trusted underlay can never be the meshlet overlay itself.
pub(crate) fn is_viable_endpoint(
    candidate: &EndpointCandidate,
    my_lan_subnets: &[Ipv4Cidr],
    trusted_underlays: &[Ipv4Cidr],
    scope: Ipv4Cidr,
) -> bool {
    // Absolute: the meshlet overlay is never a valid face, trusted or not.
    if scope.contains(candidate.ip) {
        return false;
    }
    is_lan_reachable(my_lan_subnets, candidate)
        || candidate.kind == EndpointKind::Public
        || is_trusted_underlay(trusted_underlays, candidate)
}

/// Alias kept for callers that use the explicit `_with_trust` name (the
/// `DirectContext` snapshot routes viability through here). Same semantics as
/// [`is_viable_endpoint`].
pub(crate) fn is_viable_endpoint_with_trust(
    candidate: &EndpointCandidate,
    my_lan_subnets: &[Ipv4Cidr],
    trusted_underlays: &[Ipv4Cidr],
    scope: Ipv4Cidr,
) -> bool {
    is_viable_endpoint(candidate, my_lan_subnets, trusted_underlays, scope)
}

/// The endpoint of the decision path (SameLan / TrustedUnderlay / HolePunch each
/// yield a direct address).
fn path_endpoint(path: DirectDecision) -> SocketAddrV4 {
    match path {
        DirectDecision::SameLan(candidate)
        | DirectDecision::TrustedUnderlay(candidate)
        | DirectDecision::HolePunch(candidate) => candidate.socket(),
        DirectDecision::Relay => {
            // `on_probe` only issues Promote on a non-Relay decision; this
            // arm is unreachable.
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)
        }
    }
}

/// Rebuild a decision variant for a remembered face. A trusted-underlay face
/// stays classified as `TrustedUnderlay`; everything else keeps the legacy
/// `SameLan` treatment (the memory face only supplies an endpoint, so the exact
/// variant does not change behaviour).
fn memory_decision(candidate: EndpointCandidate, trusted: &[Ipv4Cidr]) -> DirectDecision {
    if is_trusted_underlay(trusted, &candidate) {
        DirectDecision::TrustedUnderlay(candidate)
    } else {
        DirectDecision::SameLan(candidate)
    }
}

/// Fallback merge of handshake readings (pure function): when `dedicated`
/// (the `wg show latest-handshakes` dedicated reading) is empty or missing a
/// peer, fill in the age derived from the diagnostic dump (`wg show dump`,
/// another projection of the same kernel reading). During Windows tunnel
// / service reinstall churn, latest-handshakes can be unreadable ("Unable to / access interface", imac forensics 2026-11-07) — a failed dedicated reading / must
// not lose the handshake evidence wholesale, otherwise the promotion / gate gets no input and the direct link stays stuck on "dialing".
pub fn merge_handshake_ages(
    dedicated: BTreeMap<String, u64>,
    dump: BTreeMap<String, u64>,
) -> BTreeMap<String, u64> {
    let mut merged = dedicated;
    for (key, age) in dump {
        merged.entry(key).or_insert(age);
    }
    merged
}

/// Keepalive period (domain-layer constant; the executor issues it).
pub fn keepalive_secs() -> u32 {
    DIRECT_PERSISTENT_KEEPALIVE_SECS
}

#[cfg(test)]
mod tests;
