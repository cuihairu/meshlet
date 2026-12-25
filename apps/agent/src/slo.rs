//! NET-STAB-01: stability SLO snapshot — one bounded, label-safe export of the metrics the
//! stability work needs as a common baseline: direct/relay mix, per-path RTT/loss/jitter,
//! switch reasons and outcomes, handshake age, control-plane last success, promote/demote/
//! backoff state, and config-recovery + agent-restart counters.
//!
//! Design points:
//! - **Pure collector** ([collect_snapshot]): every field is derived from caller-supplied
//!   state (link statuses, probe windows, event log, counters) — no kernel reads, no
//!   network, unit-testable with fixed inputs;
//! - **Bounded labels**: per-peer entries are keyed by WireGuard public key (the authorized
//!   peer set, bounded by the plan). Endpoints never become labels — they appear only as the
//!   value of the single latest switch event (diagnostic detail, not a cardinality axis);
//! - **Bounded sources**: the snapshot reads the switch-event log (size-capped, rolls to
//!   `.json.1`) and the applied ledger (single small file). Nothing here can grow unbounded;
//! - **A gain, never a dependency**: the boot ledger and snapshot writes are best-effort
//!   (atomic tmp+rename); a failure logs and never disturbs the data-plane loop;
//! - **Runtime counters reset on restart** — that is exactly what [`AgentBootLedger`]
//!   (persistent boot count) disambiguates: `boot_count` tells the reader which process
//!   produced the counters.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use meshlet_domain::{
    arbitrate_path_health, score_path, DirectLinkStatus, EndpointCandidate, HandshakeEvidence,
    PathEvaluation, PathSignals, ProbeEvidence, PunchCounters, PunchSuitability, QualityWindow,
    TrafficEvidence, MAX_OPEN_PUNCH_SESSIONS,
};
use meshlet_network::dial::SwitchEvent;
use meshlet_network::probe::{ProbeTarget, ProbeWindow};
use serde::{Deserialize, Serialize};

use crate::backoff::BackoffPeerView;
use crate::reconcile::AgentState;

/// Snapshot file path: `{state_dir}/slo.json`.
pub fn slo_path(state_dir: &Path) -> PathBuf {
    state_dir.join("slo.json")
}

/// The current Unix millis (0 only if the clock is before the epoch, same as the rest of the agent).
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn rfc3339_now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// One decimal place (percent-style rounding for ratio/loss/jitter outputs).
fn round1(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

// ---------------------------------------------------------------------------
// Runtime counters (since process start; `boot_count` disambiguates restarts)
// ---------------------------------------------------------------------------

/// Counters and last-success timestamps accumulated by the running process. Every field
/// resets to zero/`None` on restart; the persistent [`AgentBootLedger`] records which boot
/// produced them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SloCounters {
    /// Last successful plan pull (control plane reachable; Unix ms).
    pub last_plan_fetch_ok_ms: Option<u64>,
    /// Last successful heartbeat delivery (Unix ms).
    pub last_heartbeat_ok_ms: Option<u64>,
    /// Plan pulls that failed since boot (server unreachable / request error).
    pub plan_fetch_failures_total: u64,
    /// Heartbeats that failed to deliver since boot.
    pub heartbeat_failures_total: u64,
    /// Kernel replays that applied successfully since boot.
    pub applies_total: u64,
    /// Kernel replays that failed since boot (including failed last-good restores).
    pub apply_failures_total: u64,
    /// Last successful apply (Unix ms).
    pub last_apply_ok_ms: Option<u64>,
    /// Last failed apply (Unix ms).
    pub last_apply_fail_ms: Option<u64>,
    /// Times a failed transition was rolled back to the last-good plan since boot.
    pub last_good_restores_total: u64,
    /// Hub endpoint rotations since boot (multi-endpoint failover).
    pub hub_endpoint_rotations_total: u64,
    /// NET-STAB-02: failure-driven active-relay switches since boot.
    pub relay_switches_total: u64,
    /// ADR-018 §6.2: device WG-UDP ↔ WSS/TLS-443 carrier switches since boot.
    pub transport_switches_total: u64,
    /// Direct promotes applied to the kernel since boot.
    pub promote_total: u64,
    /// Direct demotes applied to the kernel since boot.
    pub demote_total: u64,
}

impl SloCounters {
    /// A plan pull succeeded (including the "pending approval" 404: the server answered).
    pub fn note_plan_fetch(&mut self, ok: bool, now_ms: u64) {
        if ok {
            self.last_plan_fetch_ok_ms = Some(now_ms);
        } else {
            self.plan_fetch_failures_total = self.plan_fetch_failures_total.saturating_add(1);
        }
    }

    /// A heartbeat delivery succeeded/failed.
    pub fn note_heartbeat(&mut self, ok: bool, now_ms: u64) {
        if ok {
            self.last_heartbeat_ok_ms = Some(now_ms);
        } else {
            self.heartbeat_failures_total = self.heartbeat_failures_total.saturating_add(1);
        }
    }

    /// A kernel replay attempt succeeded (only actual applies count, not no-op rounds).
    pub fn note_apply(&mut self, ok: bool, now_ms: u64) {
        if ok {
            self.applies_total = self.applies_total.saturating_add(1);
            self.last_apply_ok_ms = Some(now_ms);
        } else {
            self.apply_failures_total = self.apply_failures_total.saturating_add(1);
            self.last_apply_fail_ms = Some(now_ms);
        }
    }

    /// A failed transition was rolled back to the last-good plan.
    pub fn note_last_good_restore(&mut self) {
        self.last_good_restores_total = self.last_good_restores_total.saturating_add(1);
    }

    /// The hub failover rotated to another endpoint.
    pub fn note_hub_rotation(&mut self) {
        self.hub_endpoint_rotations_total = self.hub_endpoint_rotations_total.saturating_add(1);
    }

    /// NET-STAB-02: a failure-driven switch moved to a verified backup relay.
    pub fn note_relay_switch(&mut self) {
        self.relay_switches_total = self.relay_switches_total.saturating_add(1);
    }

    /// ADR-018 §6.2: the device carrier switched (UDP→TCP fallback or TCP→UDP
    /// recovery) and forced a kernel endpoint replay.
    pub fn note_transport_switch(&mut self) {
        self.transport_switches_total = self.transport_switches_total.saturating_add(1);
    }

    /// A direct promote reached the kernel.
    pub fn note_promote(&mut self) {
        self.promote_total = self.promote_total.saturating_add(1);
    }

    /// A direct demote reached the kernel.
    pub fn note_demote(&mut self) {
        self.demote_total = self.demote_total.saturating_add(1);
    }
}

/// Persistent boot ledger (`{state_dir}/agent-runtime.json`): how many times this agent
/// started on this machine. Any process start counts (crash or clean) — that is the point:
/// a restart is a restart regardless of how it ended.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentBootLedger {
    /// Number of agent starts recorded so far (this boot included after [`Self::increment`]).
    #[serde(default)]
    pub boot_count: u64,
    /// This boot's instant (Unix ms).
    #[serde(default)]
    pub last_boot_at_ms: u64,
    /// This boot's instant (RFC3339 UTC; human-readable companion of `last_boot_at_ms`).
    #[serde(default)]
    pub last_boot_at: String,
}

impl AgentBootLedger {
    /// Ledger path: `{state_dir}/agent-runtime.json`.
    pub fn path(state_dir: &Path) -> PathBuf {
        state_dir.join("agent-runtime.json")
    }

    /// Read the ledger; a missing or corrupt file counts as "no previous boots" (the SLO is
    /// a gain — a corrupt ledger never blocks startup, it only restarts the count at 1).
    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default()
    }

    /// Atomic persist (tmp + rename), same convention as the applied ledger.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        }
        let tmp = path.with_extension("json.tmp");
        let body = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(&tmp, body).map_err(|e| format!("write {}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, path).map_err(|e| format!("rename into {}: {e}", path.display()))?;
        Ok(())
    }

    /// Record one boot: load → +1 → stamp → persist. Persist failure is returned as `Err`
    /// but the caller proceeds with the incremented value (the count lives for this boot
    /// even if the file write failed).
    pub fn increment(path: &Path) -> (Self, Result<(), String>) {
        let prev = Self::load(path);
        let now = now_ms();
        let next = Self {
            boot_count: prev.boot_count.saturating_add(1),
            last_boot_at_ms: now,
            last_boot_at: rfc3339_now(),
        };
        let saved = next.save(path);
        (next, saved)
    }
}

/// The agent's SLO runtime: process-start instant + boot ledger + the live counters.
/// Held by the agent; the note_* methods are called from the tick/apply paths.
#[derive(Debug)]
pub struct SloRuntime {
    started_at: Instant,
    boot: AgentBootLedger,
    counters: SloCounters,
}

impl SloRuntime {
    /// Start the runtime: record this boot in the ledger (`{state_dir}/agent-runtime.json`).
    /// A ledger failure logs and continues — observation never blocks startup.
    pub fn start(state_dir: &Path) -> Self {
        let (boot, saved) = AgentBootLedger::increment(&AgentBootLedger::path(state_dir));
        if let Err(e) = saved {
            tracing::warn!(error = %e, "agent boot ledger not written; restart count may reset");
        }
        Self {
            started_at: Instant::now(),
            boot,
            counters: SloCounters::default(),
        }
    }

    /// Persistent boot count (this process is the Nth start).
    pub fn boot_count(&self) -> u64 {
        self.boot.boot_count
    }

    /// This boot's instant (RFC3339 UTC).
    pub fn last_boot_at(&self) -> &str {
        &self.boot.last_boot_at
    }

    /// Process uptime in seconds.
    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    /// Read-only counters (for the collector input).
    pub fn counters(&self) -> &SloCounters {
        &self.counters
    }

    /// A plan pull succeeded/failed.
    pub fn note_plan_fetch(&mut self, ok: bool) {
        let now = now_ms();
        self.counters.note_plan_fetch(ok, now);
    }

    /// A heartbeat delivery succeeded/failed.
    pub fn note_heartbeat(&mut self, ok: bool) {
        let now = now_ms();
        self.counters.note_heartbeat(ok, now);
    }

    /// A kernel replay attempt succeeded/failed.
    pub fn note_apply(&mut self, ok: bool) {
        let now = now_ms();
        self.counters.note_apply(ok, now);
    }

    /// A failed transition was rolled back to the last-good plan.
    pub fn note_last_good_restore(&mut self) {
        self.counters.note_last_good_restore();
    }

    /// The hub failover rotated to another endpoint.
    pub fn note_hub_rotation(&mut self) {
        self.counters.note_hub_rotation();
    }

    /// NET-STAB-02: a failure-driven switch moved to a verified backup relay.
    pub fn note_relay_switch(&mut self) {
        self.counters.note_relay_switch();
    }

    /// ADR-018 §6.2: the device carrier switched (UDP→TCP fallback or TCP→UDP
    /// recovery) and forced a kernel endpoint replay.
    pub fn note_transport_switch(&mut self) {
        self.counters.note_transport_switch();
    }

    /// A direct promote reached the kernel.
    pub fn note_promote(&mut self) {
        self.counters.note_promote();
    }

    /// A direct demote reached the kernel.
    pub fn note_demote(&mut self) {
        self.counters.note_demote();
    }
}

// ---------------------------------------------------------------------------
// Snapshot types
// ---------------------------------------------------------------------------

/// The unified stability SLO snapshot (NET-STAB-01). Written to `{state_dir}/slo.json`
/// every reconcile round; read by MCP (`slo` tool), ops scripts, and soak analysis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SloSnapshot {
    /// Snapshot instant (RFC3339 UTC).
    pub generated_at: String,
    /// Snapshot instant (Unix ms; the sortable companion of `generated_at`).
    pub generated_at_ms: u64,
    /// Producing process's uptime (seconds; counters are since this instant's start).
    pub process_uptime_secs: u64,
    /// Persistent boot count: this process is the Nth start on this machine.
    pub boot_count: u64,
    /// This boot's instant (RFC3339 UTC).
    pub last_boot_at: String,
    /// direct/relay mix over the managed peer set.
    pub links: LinkModeCounts,
    /// Per-peer path quality (keyed by public key — a bounded label set; endpoints never
    /// become labels).
    pub paths: Vec<PathQuality>,
    /// Switch reasons and outcomes, derived from the (size-capped) switch-event log.
    pub switches: SwitchStats,
    /// Control-plane reachability timing.
    pub control_plane: ControlPlaneHealth,
    /// Config-apply / last-good recovery state.
    pub config: ConfigStats,
    /// Promotion/demotion gating: backoff and recovery-gate state per peer.
    pub gating: GatingSnapshot,
    /// NET-STAB-11: NAT-behavior evidence from the STUN round (`None` = not
    /// configured / no round yet; advisory only, never a candidate source).
    pub nat: Option<NatEvidence>,
    /// NET-STAB-09: egress active-backup evidence (`None` = not configured;
    /// host-level observation, never a candidate source).
    pub egress: Option<crate::egress::EgressEvidence>,
    /// P1 ③ unified punch evidence chain: session-budget headroom, cumulative
    /// transaction outcomes (handshake rate / demotes / cancels / stales /
    /// gate defers) and active-face provenance mix. `None` = not reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub punch: Option<PunchEvidenceSummary>,
    /// Built-in host doctor summary (data-plane vs stats-handle split,
    /// diagnostic codes, bounded repair counters). `None` on legacy producers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doctor: Option<crate::doctor::DoctorSummary>,
}

/// P1 ③: one bounded view of the hole-punch engine's health for the SLO
/// snapshot — pure observation, never a switching input.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PunchEvidenceSummary {
    /// Open punch sessions right now.
    pub open_sessions: usize,
    /// Budget ceiling (`MAX_OPEN_PUNCH_SESSIONS`).
    pub max_sessions: usize,
    /// Whether another public promote fits the budget.
    pub can_spend: bool,
    /// Cumulative transaction counters since process start.
    pub counters: PunchCounters,
    /// Handshake success rate over resolved spends (0..=100, 1 decimal);
    /// `None` = no spend resolved yet.
    pub handshake_rate_pct: Option<f64>,
    /// Provenance mix of currently established/pending direct faces
    /// (`wg_readback` / `heartbeat_guess` / `self_report_lan` / ...).
    pub active_face_origins: BTreeMap<String, usize>,
}

impl PunchEvidenceSummary {
    /// Assemble from the manager's registry counters and live link statuses.
    pub fn from_parts(
        open_sessions: usize,
        counters: PunchCounters,
        links: &[DirectLinkStatus],
    ) -> Self {
        let mut active_face_origins: BTreeMap<String, usize> = BTreeMap::new();
        for link in links {
            if let Some(origin) = link.punch.as_ref().and_then(|p| p.origin) {
                *active_face_origins
                    .entry(origin.as_str().to_string())
                    .or_default() += 1;
            }
        }
        let handshake_rate_pct = counters.handshake_rate_pct().map(round1);
        Self {
            open_sessions,
            max_sessions: MAX_OPEN_PUNCH_SESSIONS,
            can_spend: open_sessions < MAX_OPEN_PUNCH_SESSIONS,
            counters,
            handshake_rate_pct,
            active_face_origins,
        }
    }
}

/// direct/relay usage mix over the managed peers (the heartbeat-reported set).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinkModeCounts {
    /// Managed peers total (all link statuses reported by the direct manager).
    pub managed: usize,
    /// Established direct links.
    pub direct: usize,
    /// Direct links waiting for handshake verification.
    pub direct_pending: usize,
    /// Peers riding the hub relay.
    pub hub_relay: usize,
    /// Unrecognized mode strings (forward compatibility: never misclassified silently).
    pub other: usize,
    /// Direct share of the managed set, percent (0 peers → 0.0).
    pub direct_ratio_pct: f64,
}

/// One peer's path quality. `rtt_*` is the agent's honest-RTT reading (overlay/endpoint
/// ping with a labelled source); `probe_*` is the SEL-001 candidate probe window of the
/// **active** path (median RTT / loss / jitter). A `None` probe field means "no window for
/// the active face", never a fabricated zero.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathQuality {
    /// Peer wg public key (the bounded label).
    pub public_key: String,
    /// Peer display name (empty when unknown).
    pub peer_name: String,
    /// Link mode (`direct` / `direct_pending` / `relay`).
    pub mode: String,
    /// Direct handshake age (seconds); `None` = no reading yet.
    pub handshake_age_secs: Option<u64>,
    /// Measured RTT (ms) of the direct path, with its source label.
    pub rtt_ms: Option<u64>,
    /// RTT source (`probe_ok` / `handshake_fresh` / `probe_failed` / `unprobed`).
    pub rtt_source: Option<String>,
    /// Active-path probe window median RTT (ms).
    pub probe_rtt_ms: Option<u64>,
    /// Active-path probe window loss (percent, one decimal).
    pub probe_loss_pct: Option<f64>,
    /// Active-path probe window jitter (ms, one decimal).
    pub probe_jitter_ms: Option<f64>,
    /// Cumulative received bytes on the direct peer (kernel reading; 0 when relaying).
    pub rx_bytes: u64,
    /// Cumulative sent bytes on the direct peer (kernel reading; 0 when relaying).
    pub tx_bytes: u64,
    /// NET-STAB-06 multi-signal health verdict (`up` / `unknown` / `down`);
    /// `None` = relaying (no direct path to arbitrate).
    pub verdict: Option<String>,
    /// The evidence behind that verdict (traffic/handshake/probe observations;
    /// missing-signal lists for unknown, converging-failure evidence for down).
    pub verdict_reason: Option<String>,
    /// NET-STAB-04: relay-path window median RTT (ms). Relay-mode rows only —
    /// the window accumulates while the peer rides the relay (the overlay VIP
    /// ping rides the active path), so a relay-mode row's window is fresh by
    /// construction; other modes carry no relay reading (a stale direct-era
    /// window is not a live measurement). `None` = no measured relay window.
    pub relay_rtt_ms: Option<u64>,
    /// Relay-path window loss (percent, one decimal); relay-mode rows only.
    pub relay_loss_pct: Option<f64>,
    /// Relay-path window jitter (ms, one decimal); relay-mode rows only.
    pub relay_jitter_ms: Option<f64>,
    /// NET-STAB-04: the unified quality score of the path this row actually
    /// rides (`score_path`: `rtt * (1 + loss * 4) + jitter`, lower is better).
    /// Direct/direct_pending rows score the active-path probe window; relay
    /// rows score the relay window. `None` = no comparable reading.
    pub effective_ms: Option<f64>,
}

/// Switch statistics from the switch-event log (bounded file; the roll drops the oldest
/// events, so `events_in_log` is a lower bound on lifetime totals).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwitchStats {
    /// Events currently retained in the log.
    pub events_in_log: usize,
    /// Mode flips (promote/demote) in the last 24h.
    pub mode_flips_24h: u64,
    /// Endpoint roams (SEL-002 hysteresis switching + grace rollback) in the last 24h.
    pub endpoint_roams_24h: u64,
    /// The most recent switch event (its `from`/`to` are values of this one record, not labels).
    pub last: Option<LastSwitchEvent>,
}

/// The latest switch event, verbatim (reason = why; from/to = what moved).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastSwitchEvent {
    /// Event time (Unix millis as a string, the log's native format).
    pub at_ms: String,
    /// Event time (RFC3339 UTC; older events may lack it).
    pub ts: Option<String>,
    /// Event kind (`mode_flip` = promote/demote, `endpoint_roam` = face change).
    pub kind: String,
    /// Before the switch (endpoint, or mode for `mode_flip`).
    pub from: String,
    /// After the switch.
    pub to: String,
    /// Why the switch happened (gate reason string).
    pub reason: String,
    /// Correlation id tying this event to its reconcile round's decision log entries.
    pub correlation_id: Option<String>,
}

/// Control-plane reachability: when did the agent last successfully talk to the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlPlaneHealth {
    /// Last successful plan pull (Unix ms; `None` = none since boot).
    pub last_plan_fetch_ok_at_ms: Option<u64>,
    /// Age of that success (seconds).
    pub last_plan_fetch_ok_age_secs: Option<u64>,
    /// Last successful heartbeat delivery (Unix ms).
    pub last_heartbeat_ok_at_ms: Option<u64>,
    /// Age of that success (seconds).
    pub last_heartbeat_ok_age_secs: Option<u64>,
    /// Failed plan pulls since boot.
    pub plan_fetch_failures_total: u64,
    /// Failed heartbeat deliveries since boot.
    pub heartbeat_failures_total: u64,
    /// NET-STAB-03 offline-autonomy ledger (since boot, in memory).
    pub autonomy: AutonomySummary,
}

/// NET-STAB-03 offline-autonomy bookkeeping: how long and how often the
/// control plane went without a usable verdict, and whether authorization was
/// ever explicitly voided (401/403/410).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AutonomySummary {
    /// True while an offline window is open.
    pub offline: bool,
    /// Offline windows started since boot.
    pub offline_windows: u32,
    /// Transient control-plane failures observed while offline.
    pub transient_failures: u32,
    /// Explicit revocations/expiries observed since boot.
    pub authorization_voided: u32,
    /// Longest offline window so far (seconds).
    pub max_offline_secs: Option<i64>,
    /// Duration of the most recent offline window (seconds).
    pub last_recovery_secs: Option<i64>,
}

/// Config-apply and last-good recovery state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigStats {
    /// Whether a last-good plan exists in the applied ledger (the rollback source).
    pub last_good_plan_present: bool,
    /// Ledger timestamp of the last successful apply (RFC3339 UTC; persistent across restarts).
    pub last_apply_at: String,
    /// Successful kernel replays since boot.
    pub applies_total: u64,
    /// Failed kernel replays since boot.
    pub apply_failures_total: u64,
    /// Last successful apply since boot (Unix ms).
    pub last_apply_ok_at_ms: Option<u64>,
    /// Last failed apply since boot (Unix ms).
    pub last_apply_fail_at_ms: Option<u64>,
    /// Last-good restorations since boot.
    pub last_good_restores_total: u64,
    /// Hub endpoint rotations since boot (multi-endpoint failover).
    pub hub_endpoint_rotations_total: u64,
    /// NET-STAB-02: failure-driven active-relay switches since boot.
    #[serde(default)]
    pub relay_switches_total: u64,
    /// ADR-018 §6.2: device WG-UDP ↔ WSS/TLS-443 carrier switches since boot.
    #[serde(default)]
    pub transport_switches_total: u64,
}

/// Promotion/demotion gating state (who is held back, and by what).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatingSnapshot {
    /// Direct promotes applied since boot.
    pub promote_total: u64,
    /// Direct demotes applied since boot.
    pub demote_total: u64,
    /// Peers currently in the demote-backoff chain (FLIP-002).
    pub backoff: Vec<BackoffPeerView>,
    /// Peers tracked by the recovery gate (SEL-003).
    pub recovery: Vec<RecoveryPeerView>,
}

/// One peer's recovery-gate state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryPeerView {
    /// Peer wg public key (the bounded label).
    pub public_key: String,
    /// Consecutive healthy rounds so far.
    pub streak: usize,
    /// Rounds required before switching back.
    pub required: usize,
    /// Whether the gate currently allows switching back.
    pub ready: bool,
}

/// NET-STAB-11: the NAT-behavior evidence section of the snapshot (`None` =
/// no STUN servers configured, or the first evidence round has not run yet).
/// Advisory measurement only — same surface as the relay-quality windows: it
/// reports what the network does to our sockets, never names candidates (the
/// hub observation stays the only candidate source) and has no path into a
/// switching decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NatEvidence {
    /// How many STUN servers the evidence round probes.
    pub servers: usize,
    /// Punch-suitability verdict (`suitable` / `undetermined` / `costly` /
    /// `no_evidence`).
    pub verdict: String,
    /// Derived RFC 4787 mapping behavior when the verdict rests on a
    /// classification (`endpoint_independent` / `address_dependent` /
    /// `address_and_port_dependent`).
    pub behavior: Option<String>,
    /// The observed public mapping (for `suitable` / `undetermined`).
    pub mapped: Option<String>,
    /// The real probe failure status when there is no evidence
    /// (`timeout` / `unreachable` / `not_stun`); `None` elsewhere.
    pub failure: Option<String>,
    /// One-line diagnostic reason (the wording the decision log pairs with
    /// probe backoff).
    pub reason: String,
}

impl NatEvidence {
    /// Flatten the domain's punch-suitability verdict for the snapshot surface.
    /// `None` verdict (not configured / no round yet) maps to no section.
    pub fn from_verdict(servers: usize, verdict: Option<&PunchSuitability>) -> Option<Self> {
        let verdict = verdict?;
        let (kind, behavior, mapped, failure) = match verdict {
            // Suitable is endpoint-independent mapping by construction (≥2
            // servers agreeing on one ip:port) — carry the classification.
            PunchSuitability::Suitable { mapping } => (
                "suitable",
                Some(meshlet_domain::NatMappingBehavior::EndpointIndependent.as_str()),
                Some(mapping.to_string()),
                None,
            ),
            PunchSuitability::Undetermined { mapping } => {
                ("undetermined", None, Some(mapping.to_string()), None)
            }
            PunchSuitability::Costly { behavior } => {
                ("costly", Some(behavior.as_str()), None, None)
            }
            PunchSuitability::NoEvidence { failure } => {
                ("no_evidence", None, None, failure.map(|f| f.as_str()))
            }
        };
        Some(NatEvidence {
            servers,
            verdict: kind.to_string(),
            behavior: behavior.map(str::to_string),
            mapped,
            failure: failure.map(str::to_string),
            reason: verdict.reason(),
        })
    }
}

// ---------------------------------------------------------------------------
// Collector (pure: fixed inputs in, snapshot out)
// ---------------------------------------------------------------------------

/// Collector input: everything read from the agent's state sources, pre-resolved by the
/// caller (the only impure step is the caller reading its own state). See
/// `agent::slo::publish_slo` for the production wiring.
pub struct SloInput<'a> {
    /// Snapshot instant (Unix ms; also the 24h window anchor for switch stats).
    pub now_ms: u64,
    /// Producing process's uptime (seconds).
    pub uptime_secs: u64,
    /// Persistent boot count.
    pub boot_count: u64,
    /// This boot's instant (RFC3339 UTC).
    pub last_boot_at: &'a str,
    /// Runtime counters.
    pub counters: &'a SloCounters,
    /// Current link statuses (one per managed peer).
    pub links: &'a [DirectLinkStatus],
    /// Each peer's active-path candidate (parsed from its current endpoint; a peer absent
    /// here has no selectable face and gets no probe fields).
    pub active_faces: &'a BTreeMap<String, EndpointCandidate>,
    /// SEL-001 probe windows, keyed by (public key, candidate face).
    pub windows: &'a BTreeMap<ProbeTarget, ProbeWindow>,
    /// Demote-backoff views (FLIP-002).
    pub backoff: &'a [BackoffPeerView],
    /// Recovery-gate streaks (peer → consecutive healthy rounds).
    pub recovery_streaks: &'a BTreeMap<String, usize>,
    /// Healthy rounds the recovery gate requires.
    pub recovery_required: usize,
    /// Switch-event log contents (already bounded by the append-side size cap).
    pub switch_events: &'a [SwitchEvent],
    /// NET-STAB-03 offline-autonomy ledger view (since boot).
    pub autonomy: AutonomySummary,
    /// NET-STAB-06: per-peer overlay traffic evidence (sample deltas from the
    /// direct manager; absent = never sampled).
    pub traffic: &'a BTreeMap<String, TrafficEvidence>,
    /// NET-STAB-06: control-plane online view (`Some(false)` = the autonomy
    /// ledger holds an open offline window). Context only in the arbitration.
    pub control_plane_online: Option<bool>,
    /// NET-STAB-06: the underlay changed recently (route/NIC event). Context
    /// only in the arbitration.
    pub underlay_changed: bool,
    /// NET-STAB-04: measured relay-path windows keyed by public key (the
    /// overlay VIP ping rides the active path = relay while relaying; recording
    /// happens only in Relay state and only for measured outcomes).
    pub relay_windows: &'a BTreeMap<String, ProbeWindow>,
    /// The applied ledger (`None` = unreadable/absent: reported honestly, not guessed).
    pub applied: Option<&'a AgentState>,
    /// NET-STAB-11: the direct manager's cached NAT verdict (`None` = not
    /// configured / no round yet).
    pub nat: Option<NatEvidence>,
    /// NET-STAB-09: egress active-backup evidence (`None` = not configured).
    pub egress: Option<crate::egress::EgressEvidence>,
    /// P1 ③: unified punch-transaction evidence summary (`None` = not collected).
    pub punch: Option<PunchEvidenceSummary>,
    /// Built-in host doctor summary (`None` = not collected yet).
    pub doctor: Option<crate::doctor::DoctorSummary>,
}

/// Derive the full SLO snapshot from the resolved state sources. Pure: no IO, no clocks —
/// `now_ms` is injected, so tests pin every derived age/window.
pub fn collect_snapshot(input: &SloInput) -> SloSnapshot {
    let links = collect_link_counts(input.links);
    let paths = collect_paths(input);
    let switches = collect_switch_stats(input.switch_events, input.now_ms);
    let control_plane = ControlPlaneHealth {
        last_plan_fetch_ok_at_ms: input.counters.last_plan_fetch_ok_ms,
        last_plan_fetch_ok_age_secs: age_secs(input.counters.last_plan_fetch_ok_ms, input.now_ms),
        last_heartbeat_ok_at_ms: input.counters.last_heartbeat_ok_ms,
        last_heartbeat_ok_age_secs: age_secs(input.counters.last_heartbeat_ok_ms, input.now_ms),
        plan_fetch_failures_total: input.counters.plan_fetch_failures_total,
        heartbeat_failures_total: input.counters.heartbeat_failures_total,
        autonomy: input.autonomy.clone(),
    };
    let config = ConfigStats {
        last_good_plan_present: input
            .applied
            .is_some_and(|ledger| ledger.last_good_plan.is_some()),
        last_apply_at: input
            .applied
            .map(|ledger| ledger.applied_at.clone())
            .unwrap_or_default(),
        applies_total: input.counters.applies_total,
        apply_failures_total: input.counters.apply_failures_total,
        last_apply_ok_at_ms: input.counters.last_apply_ok_ms,
        last_apply_fail_at_ms: input.counters.last_apply_fail_ms,
        last_good_restores_total: input.counters.last_good_restores_total,
        hub_endpoint_rotations_total: input.counters.hub_endpoint_rotations_total,
        relay_switches_total: input.counters.relay_switches_total,
        transport_switches_total: input.counters.transport_switches_total,
    };
    let gating = GatingSnapshot {
        promote_total: input.counters.promote_total,
        demote_total: input.counters.demote_total,
        backoff: input.backoff.to_vec(),
        recovery: input
            .recovery_streaks
            .iter()
            .map(|(public_key, streak)| RecoveryPeerView {
                public_key: public_key.clone(),
                streak: *streak,
                required: input.recovery_required,
                ready: *streak >= input.recovery_required,
            })
            .collect(),
    };
    SloSnapshot {
        generated_at: rfc3339_now(),
        generated_at_ms: input.now_ms,
        process_uptime_secs: input.uptime_secs,
        boot_count: input.boot_count,
        last_boot_at: input.last_boot_at.to_string(),
        links,
        paths,
        switches,
        control_plane,
        config,
        gating,
        nat: input.nat.clone(),
        egress: input.egress.clone(),
        punch: input.punch.clone(),
        doctor: input.doctor.clone(),
    }
}

fn collect_link_counts(links: &[DirectLinkStatus]) -> LinkModeCounts {
    let mut counts = LinkModeCounts {
        managed: links.len(),
        direct: 0,
        direct_pending: 0,
        hub_relay: 0,
        other: 0,
        direct_ratio_pct: 0.0,
    };
    for link in links {
        match link.link_state.as_str() {
            "direct" => counts.direct += 1,
            "direct_pending" => counts.direct_pending += 1,
            "relay" => counts.hub_relay += 1,
            _ => counts.other += 1,
        }
    }
    if counts.managed > 0 {
        counts.direct_ratio_pct = round1(counts.direct as f64 * 100.0 / counts.managed as f64);
    }
    counts
}

fn collect_paths(input: &SloInput) -> Vec<PathQuality> {
    input
        .links
        .iter()
        .map(|link| {
            let window = input
                .active_faces
                .get(&link.public_key)
                .and_then(|face| input.windows.get(&(link.public_key.clone(), *face)));
            let (probe_rtt_ms, probe_loss_pct, probe_jitter_ms) = match window {
                Some(w) if !w.is_empty() => (
                    w.rtt_ms(),
                    Some(round1(w.loss_rate() * 100.0)),
                    w.jitter_ms().map(round1),
                ),
                _ => (None, None, None),
            };
            // NET-STAB-04: the relay path's measured window. The window only
            // accumulates while the peer rides the relay, so a relay-mode
            // row's window is fresh by construction; other modes show no
            // relay reading (a stale direct-era window is not a live
            // measurement).
            let relay_window = if link.link_state == "relay" {
                input.relay_windows.get(&link.public_key)
            } else {
                None
            };
            let (relay_rtt_ms, relay_loss_pct, relay_jitter_ms) = match relay_window {
                Some(w) if !w.is_empty() => (
                    w.rtt_ms(),
                    Some(round1(w.loss_rate() * 100.0)),
                    w.jitter_ms().map(round1),
                ),
                _ => (None, None, None),
            };
            // NET-STAB-04: the unified quality score over the path this row
            // actually rides — the active-path probe window for direct faces,
            // the relay window for relay rows (no SEL-001 candidate faces are
            // recorded in relay state, so the probe window is absent there).
            let scored = if link.link_state == "relay" {
                relay_window
            } else {
                window
            };
            let quality = match scored {
                Some(w) if !w.is_empty() => QualityWindow {
                    rtt_median_ms: w.rtt_ms().map(|ms| ms as f64),
                    jitter_ms: w.jitter_ms(),
                    loss_rate: w.loss_rate(),
                    samples: w.samples().len() as u32,
                },
                _ => QualityWindow::none(),
            };
            let effective_ms = score_path(&PathEvaluation {
                signals: PathSignals::quiet(),
                quality,
            })
            .map(|score| round1(score.effective_ms));
            // NET-STAB-06: the multi-signal verdict for this peer's direct
            // path. Relay links have no direct path to arbitrate — the fields
            // stay absent rather than carrying a fabricated label.
            let (verdict, verdict_reason) = if link.link_state == "relay" {
                (None, None)
            } else {
                let probe_evidence = match window {
                    Some(w) if !w.is_empty() => ProbeEvidence::Window {
                        loss_rate: w.loss_rate(),
                        samples: w.samples().len() as u32,
                    },
                    _ => ProbeEvidence::NotProbed,
                };
                let signals = PathSignals {
                    handshake: match link.last_handshake_age_secs {
                        Some(age_secs) => HandshakeEvidence::Observed { age_secs },
                        // An established direct link lost its reading:
                        // unreadable. A pending link simply never handshook.
                        None if link.link_state == "direct" => HandshakeEvidence::Unreadable,
                        None => HandshakeEvidence::Never,
                    },
                    probe: probe_evidence,
                    traffic: input
                        .traffic
                        .get(&link.public_key)
                        .copied()
                        .unwrap_or(TrafficEvidence::NoCounters),
                    control_plane_online: input.control_plane_online,
                    underlay_changed: input.underlay_changed,
                };
                let v = arbitrate_path_health(&signals);
                (Some(v.as_str().to_string()), Some(v.reason().to_string()))
            };
            PathQuality {
                public_key: link.public_key.clone(),
                peer_name: link.peer_name.clone(),
                mode: link.link_state.clone(),
                handshake_age_secs: link.last_handshake_age_secs,
                rtt_ms: link.rtt_ms,
                rtt_source: link.rtt_source.clone(),
                probe_rtt_ms,
                probe_loss_pct,
                probe_jitter_ms,
                rx_bytes: link.rx_bytes,
                tx_bytes: link.tx_bytes,
                verdict,
                verdict_reason,
                relay_rtt_ms,
                relay_loss_pct,
                relay_jitter_ms,
                effective_ms,
            }
        })
        .collect()
}

fn collect_switch_stats(events: &[SwitchEvent], now_ms: u64) -> SwitchStats {
    const DAY_MS: u64 = 24 * 60 * 60 * 1000;
    let mut mode_flips_24h = 0;
    let mut endpoint_roams_24h = 0;
    let mut last: Option<(&SwitchEvent, u64)> = None;
    for event in events {
        let at = event.at_ms.parse::<u64>().unwrap_or(0);
        if now_ms.saturating_sub(at) <= DAY_MS {
            match event.kind.as_deref() {
                Some("mode_flip") => mode_flips_24h += 1,
                _ => endpoint_roams_24h += 1,
            }
        }
        if last.is_none_or(|(_, last_at)| at > last_at) {
            last = Some((event, at));
        }
    }
    SwitchStats {
        events_in_log: events.len(),
        mode_flips_24h,
        endpoint_roams_24h,
        last: last.map(|(event, _)| LastSwitchEvent {
            at_ms: event.at_ms.clone(),
            ts: event.ts.clone(),
            kind: event
                .kind
                .clone()
                .unwrap_or_else(|| "endpoint_roam".to_string()),
            from: event.from.clone(),
            to: event.to.clone(),
            reason: event.reason.clone(),
            correlation_id: event.correlation_id.clone(),
        }),
    }
}

fn age_secs(at_ms: Option<u64>, now_ms: u64) -> Option<u64> {
    at_ms.map(|at| now_ms.saturating_sub(at) / 1000)
}

// ---------------------------------------------------------------------------
// Publish (atomic single-file write)
// ---------------------------------------------------------------------------

/// Atomically write the snapshot to `{state_dir}/slo.json` (tmp + rename, so a reader
/// never sees a half-written file).
pub fn write_snapshot(state_dir: &Path, snapshot: &SloSnapshot) -> Result<(), String> {
    let path = slo_path(state_dir);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    }
    let tmp = path.with_extension("json.tmp");
    let body = serde_json::to_string_pretty(snapshot).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, body).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("rename into {}: {e}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshlet_network::probe::{ProbeSample, ProbeWindow};
    use std::net::{Ipv4Addr, SocketAddrV4};

    const NOW_MS: u64 = 1_800_000_000_000; // arbitrary fixed instant

    fn link(public_key: &str, mode: &str) -> DirectLinkStatus {
        DirectLinkStatus {
            public_key: public_key.into(),
            virtual_ipv4: "10.0.0.1".parse().unwrap(),
            link_state: mode.into(),
            last_handshake_age_secs: Some(12),
            peer_name: format!("{public_key}-name"),
            connection_mode: "test".into(),
            endpoint: String::new(),
            rtt_ms: Some(20),
            rtt_source: Some("probe_ok".into()),
            last_handshake_at: Some(1),
            rx_bytes: 100,
            tx_bytes: 200,
            candidates: Vec::new(),
            punch: None,
        }
    }

    fn lan_face(ip: &str) -> EndpointCandidate {
        EndpointCandidate::lan(ip.parse().unwrap(), 51821)
    }

    fn window(samples: &[ProbeSample]) -> ProbeWindow {
        let mut w = ProbeWindow::new(8);
        for s in samples {
            w.record(*s);
        }
        w
    }

    fn counters() -> SloCounters {
        let mut c = SloCounters::default();
        c.note_plan_fetch(true, NOW_MS - 5_000);
        c.note_heartbeat(true, NOW_MS - 61_000);
        c.note_apply(true, NOW_MS - 120_000);
        c.note_promote();
        c.note_promote();
        c.note_demote();
        c.note_last_good_restore();
        c.note_hub_rotation();
        c
    }

    fn event(kind: Option<&str>, at_ms: u64) -> SwitchEvent {
        SwitchEvent {
            public_key: "peer-a".into(),
            from: "192.168.1.50:51821".into(),
            to: "192.168.1.60:51821".into(),
            reason: "score 60 beats 100".into(),
            at_ms: at_ms.to_string(),
            kind: kind.map(Into::into),
            detail: None,
            ts: None,
            correlation_id: Some("round-1".into()),
        }
    }

    /// A peer held in the demote-backoff chain (the FLIP-002 gating view).
    /// Owned per-test gating views (the `input` helper borrows them; one struct
    /// keeps the helper within the argument-count lint).
    #[derive(Default)]
    struct TestViews {
        backoff: Vec<BackoffPeerView>,
        streaks: BTreeMap<String, usize>,
        traffic: BTreeMap<String, TrafficEvidence>,
        relay_windows: BTreeMap<String, ProbeWindow>,
    }

    impl TestViews {
        /// `peer-c` held in the demote-backoff chain (demote 2, cooling) and two
        /// healthy recovery rounds of the three required.
        fn with_gating() -> Self {
            Self {
                traffic: BTreeMap::new(),
                relay_windows: BTreeMap::new(),
                backoff: vec![BackoffPeerView {
                    public_key: "peer-c".into(),
                    demotes: 2,
                    health_streak: 1,
                    suppressed: true,
                    cooling_secs: 50,
                }],
                streaks: BTreeMap::from([("peer-c".to_string(), 2)]),
            }
        }
    }

    fn input<'a>(
        links: &'a [DirectLinkStatus],
        faces: &'a BTreeMap<String, EndpointCandidate>,
        windows: &'a BTreeMap<ProbeTarget, ProbeWindow>,
        events: &'a [SwitchEvent],
        counters: &'a SloCounters,
        applied: Option<&'a AgentState>,
        views: &'a TestViews,
    ) -> SloInput<'a> {
        static EMPTY_TRAFFIC: std::sync::OnceLock<BTreeMap<String, TrafficEvidence>> =
            std::sync::OnceLock::new();
        let empty = EMPTY_TRAFFIC.get_or_init(BTreeMap::new);
        let traffic = if views.traffic.is_empty() {
            empty
        } else {
            &views.traffic
        };
        SloInput {
            now_ms: NOW_MS,
            uptime_secs: 3600,
            boot_count: 7,
            last_boot_at: "2026-12-04T00:00:00Z",
            counters,
            links,
            active_faces: faces,
            windows,
            backoff: &views.backoff,
            recovery_streaks: &views.streaks,
            recovery_required: 3,
            switch_events: events,
            autonomy: AutonomySummary::default(),
            traffic,
            control_plane_online: None,
            underlay_changed: false,
            relay_windows: &views.relay_windows,
            applied,
            nat: None,
            egress: None,
            punch: None,
            doctor: None,
        }
    }

    #[test]
    fn snapshot_carries_the_autonomy_ledger() {
        let faces = BTreeMap::new();
        let windows = BTreeMap::new();
        let events = Vec::new();
        let counters = counters();
        let views = TestViews::default();
        let mut input = input(&[], &faces, &windows, &events, &counters, None, &views);
        input.autonomy = AutonomySummary {
            offline: true,
            offline_windows: 2,
            transient_failures: 7,
            authorization_voided: 1,
            max_offline_secs: Some(90),
            last_recovery_secs: Some(31),
        };
        let snap = collect_snapshot(&input);
        let autonomy = &snap.control_plane.autonomy;
        assert!(autonomy.offline);
        assert_eq!(autonomy.offline_windows, 2);
        assert_eq!(autonomy.transient_failures, 7);
        assert_eq!(autonomy.authorization_voided, 1);
        assert_eq!(autonomy.max_offline_secs, Some(90));
        assert_eq!(autonomy.last_recovery_secs, Some(31));
    }

    #[test]
    fn snapshot_arbitrates_path_verdicts() {
        let mut stale_direct = link("peer-a", "direct");
        stale_direct.last_handshake_age_secs = Some(meshlet_domain::DIRECT_HEALTH_WINDOW_SECS + 60);
        let relay = link("peer-z", "relay");
        let links = vec![stale_direct, relay];
        let mut faces = BTreeMap::new();
        faces.insert("peer-a".to_string(), lan_face("192.168.1.50"));
        let windows = BTreeMap::new(); // probe off / no window: NotProbed
        let events = Vec::new();
        let counters = counters();
        let mut views = TestViews::default();
        // Real application traffic flowing: the strongest liveness evidence
        // holds the path up even with a stale handshake and no probe window.
        views.traffic.insert(
            "peer-a".to_string(),
            TrafficEvidence::Advancing {
                rx_bytes: 1024,
                tx_bytes: 512,
            },
        );
        let snap = collect_snapshot(&input(
            &links, &faces, &windows, &events, &counters, None, &views,
        ));
        let paths = &snap.paths;
        assert_eq!(paths.len(), 2);
        let direct = paths.iter().find(|p| p.public_key == "peer-a").unwrap();
        assert_eq!(direct.verdict.as_deref(), Some("up"));
        assert!(direct
            .verdict_reason
            .as_deref()
            .unwrap()
            .contains("traffic advancing"));
        let relay_row = paths.iter().find(|p| p.public_key == "peer-z").unwrap();
        assert_eq!(
            relay_row.verdict, None,
            "relay links have no direct path to arbitrate"
        );

        // Silence (frozen counters) is not failure, but it also supports
        // nothing: stale handshake + no probe window stays unknown.
        views.traffic.insert(
            "peer-a".to_string(),
            TrafficEvidence::Frozen {
                rx_bytes: 1024,
                tx_bytes: 512,
            },
        );
        let snap = collect_snapshot(&input(
            &links, &faces, &windows, &events, &counters, None, &views,
        ));
        let direct = snap
            .paths
            .iter()
            .find(|p| p.public_key == "peer-a")
            .unwrap();
        assert_eq!(direct.verdict.as_deref(), Some("unknown"));
        assert!(direct
            .verdict_reason
            .as_deref()
            .unwrap()
            .contains("no probe window"));
    }

    #[test]
    fn snapshot_scores_the_measured_path() {
        // A direct peer with an active-path probe window: the unified score
        // derives from that window (rtt * (1 + loss*4) + jitter).
        let direct = link("peer-a", "direct");
        let mut faces = BTreeMap::new();
        faces.insert("peer-a".to_string(), lan_face("192.168.1.50"));
        let mut windows = BTreeMap::new();
        windows.insert(
            ("peer-a".to_string(), lan_face("192.168.1.50")),
            window(&[ProbeSample::Rtt(10), ProbeSample::Rtt(30)]),
        );
        // A relay peer with a measured relay window (overlay VIP ping rides
        // the active path = relay), plus a relay peer with no window yet.
        let relay = link("peer-z", "relay");
        let unmeasured = link("peer-q", "relay");
        let mut views = TestViews::default();
        views.relay_windows.insert(
            "peer-z".to_string(),
            window(&[
                ProbeSample::Rtt(10),
                ProbeSample::Rtt(30),
                ProbeSample::Lost,
            ]),
        );
        let links = vec![direct, relay, unmeasured];
        let events = Vec::new();
        let counters = counters();
        let snap = collect_snapshot(&input(
            &links, &faces, &windows, &events, &counters, None, &views,
        ));
        let paths = &snap.paths;

        // Direct row: score over the active-path window — median 20, loss 0,
        // jitter |10-30| = 20 → 20 * 1.0 + 20 = 40. No relay reading (the
        // window only accumulates while relaying).
        let direct = paths.iter().find(|p| p.public_key == "peer-a").unwrap();
        assert_eq!(direct.probe_rtt_ms, Some(20));
        assert_eq!(direct.effective_ms, Some(40.0));
        assert_eq!(direct.relay_rtt_ms, None);
        assert_eq!(direct.relay_loss_pct, None);

        // Relay row: score over the relay window — median 20, loss 1/3,
        // jitter |10-30| / 1 = 20 → 20 * (1 + (1/3)*4) + 20 = 66.7.
        let relay_row = paths.iter().find(|p| p.public_key == "peer-z").unwrap();
        assert_eq!(relay_row.relay_rtt_ms, Some(20));
        assert!((relay_row.relay_loss_pct.unwrap() - 33.3).abs() < 0.05);
        assert_eq!(relay_row.relay_jitter_ms, Some(20.0));
        assert!((relay_row.effective_ms.unwrap() - 66.7).abs() < 0.05);
        // The SEL-001 window is absent in relay state (no candidate faces).
        assert_eq!(relay_row.probe_rtt_ms, None);

        // An unmeasured relay peer stays honest: no fabricated zeros.
        let unmeasured_row = paths.iter().find(|p| p.public_key == "peer-q").unwrap();
        assert_eq!(unmeasured_row.relay_rtt_ms, None);
        assert_eq!(unmeasured_row.relay_loss_pct, None);
        assert_eq!(unmeasured_row.effective_ms, None);
    }

    #[test]
    fn snapshot_counts_link_modes_and_ratio() {
        let links = vec![
            link("peer-a", "direct"),
            link("peer-b", "direct"),
            link("peer-c", "direct_pending"),
            link("peer-d", "relay"),
            link("peer-e", "future_mode"),
        ];
        let faces = BTreeMap::new();
        let windows = BTreeMap::new();
        let events = Vec::new();
        let counters = SloCounters::default();
        let views = TestViews::default();
        let snap = collect_snapshot(&input(
            &links, &faces, &windows, &events, &counters, None, &views,
        ));
        assert_eq!(snap.links.managed, 5);
        assert_eq!(snap.links.direct, 2);
        assert_eq!(snap.links.direct_pending, 1);
        assert_eq!(snap.links.hub_relay, 1);
        assert_eq!(snap.links.other, 1, "unknown mode counted, not dropped");
        assert_eq!(snap.links.direct_ratio_pct, 40.0);
        // Zero peers must not divide by zero.
        let links = Vec::new();
        let counters = SloCounters::default();
        let snap = collect_snapshot(&input(
            &links, &faces, &windows, &events, &counters, None, &views,
        ));
        assert_eq!(snap.links.managed, 0);
        assert_eq!(snap.links.direct_ratio_pct, 0.0);
    }

    #[test]
    fn snapshot_attaches_active_path_probe_window() {
        let links = vec![link("peer-a", "direct"), link("peer-b", "relay")];
        let mut faces = BTreeMap::new();
        faces.insert("peer-a".to_string(), lan_face("192.168.1.60"));
        let mut windows = BTreeMap::new();
        windows.insert(
            ("peer-a".to_string(), lan_face("192.168.1.60")),
            window(&[
                ProbeSample::Rtt(20),
                ProbeSample::Rtt(30),
                ProbeSample::Lost,
            ]),
        );
        // A non-active face's window must not leak into the peer's row.
        windows.insert(
            ("peer-a".to_string(), lan_face("10.9.9.9")),
            window(&[ProbeSample::Rtt(1)]),
        );
        let events = Vec::new();
        let counters = SloCounters::default();
        let views = TestViews::default();
        let snap = collect_snapshot(&input(
            &links, &faces, &windows, &events, &counters, None, &views,
        ));
        let a = &snap.paths[0];
        assert_eq!(a.public_key, "peer-a");
        assert_eq!(a.mode, "direct");
        assert_eq!(a.handshake_age_secs, Some(12));
        assert_eq!(a.probe_rtt_ms, Some(25), "median of [20, 30]");
        assert_eq!(a.probe_loss_pct, Some(33.3), "1 lost of 3, one decimal");
        assert_eq!(a.probe_jitter_ms, Some(10.0), "|20-30| over 1 gap");
        // Relay peer: no active face → probe fields stay None (never fabricated zeros).
        let b = &snap.paths[1];
        assert_eq!(b.mode, "relay");
        assert_eq!(b.probe_rtt_ms, None);
        assert_eq!(b.probe_loss_pct, None);
        assert_eq!(b.probe_jitter_ms, None);
        assert_eq!((b.rx_bytes, b.tx_bytes), (100, 200));
    }

    #[test]
    fn snapshot_counts_switches_by_kind_within_24h() {
        let events = vec![
            event(Some("mode_flip"), NOW_MS - 3_600_000), // 1h ago
            event(None, NOW_MS - 7_200_000),              // 2h ago (endpoint roam)
            event(Some("mode_flip"), NOW_MS - 25 * 3_600_000), // 25h ago: out of window
        ];
        let links = Vec::new();
        let faces = BTreeMap::new();
        let windows = BTreeMap::new();
        let counters = SloCounters::default();
        let views = TestViews::default();
        let snap = collect_snapshot(&input(
            &links, &faces, &windows, &events, &counters, None, &views,
        ));
        assert_eq!(snap.switches.events_in_log, 3);
        assert_eq!(snap.switches.mode_flips_24h, 1, "only the 1h-old flip");
        assert_eq!(snap.switches.endpoint_roams_24h, 1, "only the 2h-old roam");
        let last = snap.switches.last.as_ref().expect("newest event reported");
        assert_eq!(last.kind, "mode_flip");
        assert_eq!(last.correlation_id.as_deref(), Some("round-1"));
        assert_eq!(last.at_ms, (NOW_MS - 3_600_000).to_string());
    }

    #[test]
    fn snapshot_reports_control_plane_config_and_gating() {
        let links = vec![link("peer-a", "direct"), link("peer-c", "relay")];
        let faces = BTreeMap::new();
        let windows = BTreeMap::new();
        let events = Vec::new();
        let counters = counters();
        let applied = AgentState {
            applied_at: "2026-12-03T10:00:00Z".into(),
            last_good_plan: None,
            ..Default::default()
        };
        let views = TestViews::with_gating();
        let snap = collect_snapshot(&input(
            &links,
            &faces,
            &windows,
            &events,
            &counters,
            Some(&applied),
            &views,
        ));
        // Control plane: last successes and their ages from the fixed now.
        assert_eq!(
            snap.control_plane.last_plan_fetch_ok_at_ms,
            Some(NOW_MS - 5_000)
        );
        assert_eq!(snap.control_plane.last_plan_fetch_ok_age_secs, Some(5));
        assert_eq!(snap.control_plane.last_heartbeat_ok_age_secs, Some(61));
        assert_eq!(snap.control_plane.plan_fetch_failures_total, 0);
        // Config: ledger has no last-good plan → reported as absent, apply stats counted.
        assert!(!snap.config.last_good_plan_present);
        assert_eq!(snap.config.last_apply_at, "2026-12-03T10:00:00Z");
        assert_eq!(snap.config.applies_total, 1);
        assert_eq!(snap.config.last_good_restores_total, 1);
        assert_eq!(snap.config.hub_endpoint_rotations_total, 1);
        // Gating: counters + backoff + recovery views (streak 2 < required 3 → not ready).
        assert_eq!(snap.gating.promote_total, 2);
        assert_eq!(snap.gating.demote_total, 1);
        assert_eq!(snap.gating.backoff.len(), 1);
        assert_eq!(snap.gating.backoff[0].public_key, "peer-c");
        assert_eq!(snap.gating.recovery.len(), 1);
        assert_eq!(snap.gating.recovery[0].streak, 2);
        assert_eq!(snap.gating.recovery[0].required, 3);
        assert!(!snap.gating.recovery[0].ready);
        // Identity fields.
        assert_eq!(snap.boot_count, 7);
        assert_eq!(snap.process_uptime_secs, 3600);
        assert_eq!(snap.generated_at_ms, NOW_MS);
    }

    #[test]
    fn boot_ledger_increments_and_survives_corruption() {
        let dir = std::env::temp_dir().join(format!("meshlet-slo-boot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = AgentBootLedger::path(&dir);
        let (first, saved) = AgentBootLedger::increment(&path);
        saved.unwrap();
        assert_eq!(first.boot_count, 1);
        let (second, saved) = AgentBootLedger::increment(&path);
        saved.unwrap();
        assert_eq!(second.boot_count, 2, "count survives restarts");
        assert_eq!(
            AgentBootLedger::load(&path),
            second,
            "the persisted ledger matches the last increment"
        );
        std::fs::write(&path, "not json").unwrap();
        let (after_corruption, _) = AgentBootLedger::increment(&path);
        assert_eq!(
            after_corruption.boot_count, 1,
            "a corrupt ledger restarts the count instead of failing startup"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_write_is_atomic_and_round_trips() {
        let dir = std::env::temp_dir().join(format!("meshlet-slo-write-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let links = vec![link("peer-a", "direct")];
        let faces = BTreeMap::new();
        let windows = BTreeMap::new();
        let events = Vec::new();
        let counters = SloCounters::default();
        let views = TestViews::default();
        let snap = collect_snapshot(&input(
            &links, &faces, &windows, &events, &counters, None, &views,
        ));
        write_snapshot(&dir, &snap).unwrap();
        let raw = std::fs::read_to_string(slo_path(&dir)).unwrap();
        let back: SloSnapshot = serde_json::from_str(&raw).unwrap();
        assert_eq!(back, snap);
        // No tmp file left behind by the rename.
        assert!(!slo_path(&dir).with_extension("json.tmp").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
    // ------------------------------------------------------------ nat ----

    fn nat_suitable() -> PunchSuitability {
        PunchSuitability::Suitable {
            mapping: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 40000),
        }
    }

    #[test]
    fn nat_evidence_maps_the_suitable_verdict() {
        let n = NatEvidence::from_verdict(2, Some(&nat_suitable())).unwrap();
        assert_eq!(n.servers, 2);
        assert_eq!(n.verdict, "suitable");
        assert_eq!(n.behavior.as_deref(), Some("endpoint_independent"));
        assert_eq!(n.mapped.as_deref(), Some("198.51.100.7:40000"));
        assert_eq!(n.failure, None);
        assert!(n.reason.contains("endpoint-independent"));
    }

    #[test]
    fn nat_evidence_maps_the_symmetric_costly_verdict() {
        let v = PunchSuitability::Costly {
            behavior: meshlet_domain::NatMappingBehavior::AddressAndPortDependent,
        };
        let n = NatEvidence::from_verdict(2, Some(&v)).unwrap();
        assert_eq!(n.verdict, "costly");
        assert_eq!(n.behavior.as_deref(), Some("address_and_port_dependent"));
        assert_eq!(n.mapped, None);
        assert_eq!(n.failure, None);
        assert!(n.reason.contains("symmetric nat"));
    }

    #[test]
    fn nat_evidence_names_the_real_probe_failure() {
        let v = PunchSuitability::NoEvidence {
            failure: Some(meshlet_domain::StunFailure::Timeout),
        };
        let n = NatEvidence::from_verdict(2, Some(&v)).unwrap();
        assert_eq!(n.verdict, "no_evidence");
        assert_eq!(n.behavior, None);
        assert_eq!(n.mapped, None);
        assert_eq!(n.failure.as_deref(), Some("timeout"));
    }

    #[test]
    fn nat_evidence_is_absent_without_a_verdict() {
        assert_eq!(NatEvidence::from_verdict(0, None), None);
    }

    #[test]
    fn egress_evidence_passes_through_to_the_snapshot() {
        // NET-STAB-09: the evidence struct is already the snapshot shape —
        // the snapshot surface just carries it (host-level observation).
        let faces = BTreeMap::new();
        let windows = BTreeMap::new();
        let events = Vec::new();
        let counters = counters();
        let views = TestViews::default();
        let mut input = input(&[], &faces, &windows, &events, &counters, None, &views);
        input.egress = Some(crate::egress::EgressEvidence {
            order: vec!["wan".to_string(), "lte".to_string()],
            active: Some("wan".to_string()),
            last_decision: "bootstrap -> wan".to_string(),
            last_error: None,
            applied_switches: 1,
            verification: Some("verified".to_string()),
            broken_reapplies: 0,
            freshest_handshake_age_secs: Some(5),
            outlets: vec![crate::egress::OutletHealth {
                interface: "wan".to_string(),
                health: "healthy".to_string(),
                rtt_ms: Some(12),
                probeless: false,
                metered: false,
            }],
            coexistence: None,
        });
        let snap = collect_snapshot(&input);
        let e = snap.egress.expect("egress section present");
        assert_eq!(e.active.as_deref(), Some("wan"));
        assert_eq!(e.outlets[0].rtt_ms, Some(12));
        assert_eq!(e.order, vec!["wan".to_string(), "lte".to_string()]);
        assert_eq!(e.verification.as_deref(), Some("verified"));
        assert_eq!(e.freshest_handshake_age_secs, Some(5));
        assert_eq!(e.broken_reapplies, 0, "repair counter rides the snapshot");
    }

    #[test]
    fn punch_evidence_summary_counts_origins_rate_and_budget() {
        use meshlet_domain::{CandidateOrigin, PunchEvidence};
        let mut links = vec![
            link("pk-readback", "direct"),
            link("pk-guess", "direct_pending"),
            link("pk-lan", "direct"),
        ];
        for (l, origin) in links
            .iter_mut()
            .zip([CandidateOrigin::WgReadback, CandidateOrigin::HeartbeatGuess])
        {
            l.punch = Some(PunchEvidence::new(
                Some(lan_face("203.0.113.7")),
                Some(origin),
                None,
                None,
                true,
                None,
                meshlet_domain::PunchBudget::new(1, MAX_OPEN_PUNCH_SESSIONS),
            ));
        }
        // pk-lan has no punch evidence: omitted from origin mix.
        let punch_counters = PunchCounters {
            public_promotes: 5,
            handshake_verified: 3,
            demoted: 1,
            cancelled: 2,
            stale: 1,
            peer_initiated: 1,
            budget_defers: 1,
            nat_defers: 2,
        };
        let summary = PunchEvidenceSummary::from_parts(1, punch_counters, &links);
        assert_eq!(summary.open_sessions, 1);
        assert_eq!(summary.max_sessions, MAX_OPEN_PUNCH_SESSIONS);
        assert!(summary.can_spend);
        assert_eq!(summary.handshake_rate_pct, Some(60.0));
        assert_eq!(summary.active_face_origins.get("wg_readback"), Some(&1));
        assert_eq!(summary.active_face_origins.get("heartbeat_guess"), Some(&1));
        assert_eq!(summary.active_face_origins.len(), 2);

        let faces = BTreeMap::new();
        let windows = BTreeMap::new();
        let events = Vec::new();
        let counters_in = counters();
        let views = TestViews::default();
        let mut input = input(&[], &faces, &windows, &events, &counters_in, None, &views);
        input.punch = Some(summary);
        let snap = collect_snapshot(&input);
        let p = snap.punch.expect("punch section rides the snapshot");
        assert_eq!(p.handshake_rate_pct, Some(60.0));
        assert_eq!(p.counters.nat_defers, 2);
    }
}
