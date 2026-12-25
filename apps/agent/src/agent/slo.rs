//! NET-STAB-01: build and publish the stability SLO snapshot.
//!
//! This module only resolves the agent's state sources and hands them to the pure
//! collector in [`crate::slo`]: no kernel reads here (the direct manager and the
//! probe runtime already carry the latest readings), no network, and a write
//! failure is logged only — the SLO is observation, never a dependency of the
//! data-plane loop.

use std::collections::BTreeMap;
use std::path::Path;

use meshlet_domain::EndpointCandidate;
use meshlet_network::dial;

use crate::reconcile::AgentState;
use crate::slo::{self, SloInput};

impl super::Agent {
    /// Publish the SLO snapshot to `{state_dir}/slo.json` (atomic write).
    ///
    /// Inputs, all read-only projections of state the agent already maintains:
    /// - **link mix / handshake / RTT**: the direct manager's link statuses;
    /// - **probe RTT/loss/jitter**: the SEL-001 windows of the *active* path only
    ///   (a backup face's window is not the path's quality);
    /// - **switch reasons and outcomes**: the switch-event log (size-capped);
    /// - **control plane / config recovery / restarts**: the runtime counters +
    ///   the boot ledger + the applied ledger;
    /// - **promote/demote/backoff**: the backoff table and the recovery gate.
    ///
    /// Labels stay bounded: per-peer rows are keyed by WireGuard public key
    /// (authorized peers only). Endpoints appear only as the values of the single
    /// latest switch event, never as labels.
    pub fn publish_slo(&self) {
        let now_ms = slo::now_ms();
        let links = self.direct.link_statuses();
        let mut active_faces: BTreeMap<String, EndpointCandidate> = BTreeMap::new();
        for status in &links {
            if status.endpoint.is_empty() {
                continue;
            }
            if let Some(face) = crate::agent::endpoint::parse_endpoint_candidate_with_trust(
                &status.endpoint,
                &self.trusted_underlays,
            ) {
                active_faces.insert(status.public_key.clone(), face);
            }
        }
        let windows = self.probe.snapshot();
        // NET-STAB-04: the measured relay-path windows (the overlay VIP ping
        // rides the active path = relay while relaying).
        let relay_windows = self.relay_quality.windows();
        let backoff = self.backoff.snapshot(now_ms);
        let recovery_streaks = self.recovery.streaks().clone();
        let events = dial::load_switch_events(Path::new(&self.state_dir));
        let applied = AgentState::load(&self.state_path).ok();
        // NET-STAB-03: the offline-autonomy ledger view (offline windows,
        // transient failures, explicit revocations) rides in the snapshot.
        let control_plane_online = {
            let ledger = self.autonomy.borrow();
            Some(!ledger.is_offline())
        };
        let autonomy = {
            let ledger = self.autonomy.borrow();
            slo::AutonomySummary {
                offline: ledger.is_offline(),
                offline_windows: ledger.offline_windows,
                transient_failures: ledger.transient_failures,
                authorization_voided: ledger.authorization_voided,
                max_offline_secs: ledger.max_offline_secs,
                last_recovery_secs: ledger.last_recovery_secs,
            }
        };
        // NET-STAB-06: the per-path verdicts arbitrate from the same evidence
        // the state machine sees — traffic deltas (direct manager), the active
        // path's probe window (already snapshotted above) and the two context
        // signals (ledger + net watcher).
        let traffic = self.direct.traffic_evidences();
        // NET-STAB-11: the NAT-behavior evidence rides the snapshot like the
        // relay-quality windows — measurement only, never a decision input.
        let nat = slo::NatEvidence::from_verdict(
            self.direct.stun_server_count(),
            self.direct.nat_verdict(),
        );
        // NET-STAB-09: the egress active-backup evidence rides the snapshot
        // the same way — host-level observation, never a decision input.
        let egress = self.egress.as_ref().map(|m| m.evidence().clone());
        // P1 ③: unified punch evidence summary (budget headroom + outcome
        // counters + active-face provenance mix). Observation only.
        let punch = Some(slo::PunchEvidenceSummary::from_parts(
            self.direct.open_punch_sessions(),
            self.direct.punch_counters(),
            &links,
        ));
        let underlay_changed = self.last_net_wake.is_some_and(|at| {
            at.elapsed() < std::time::Duration::from_secs(meshlet_domain::DIRECT_HEALTH_WINDOW_SECS)
        });
        let input = SloInput {
            now_ms,
            uptime_secs: self.slo.uptime_secs(),
            boot_count: self.slo.boot_count(),
            last_boot_at: self.slo.last_boot_at(),
            counters: self.slo.counters(),
            links: &links,
            active_faces: &active_faces,
            windows: &windows,
            backoff: &backoff,
            recovery_streaks: &recovery_streaks,
            recovery_required: self.recovery.required(),
            switch_events: &events,
            autonomy,
            traffic: &traffic,
            control_plane_online,
            underlay_changed,
            relay_windows,
            applied: applied.as_ref(),
            nat,
            egress,
            punch,
            doctor: self
                .doctor
                .report()
                .as_ref()
                .map(crate::doctor::DoctorSummary::from),
        };
        let snapshot = slo::collect_snapshot(&input);
        if let Err(e) = slo::write_snapshot(Path::new(&self.state_dir), &snapshot) {
            tracing::warn!(error = %e, "slo snapshot not written");
        }
    }
}
