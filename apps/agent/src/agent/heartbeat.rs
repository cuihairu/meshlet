//! Heartbeat and publish reporting.

use std::net::Ipv4Addr;

use meshlet_domain::{
    DataplaneEvidence, DirectEndpointReport, DirectLinkStatus, EndpointCandidate, EndpointKind,
    EndpointLedger, RefreshInput,
};
use meshlet_network::DevicePlan;
use std::path::Path;

use crate::agent::direct_report::direct_report_from;
use crate::agent::evidence::probe_decision;
use crate::server;

/// NET-STAB-05: absorb one heartbeat's LAN scan into the own-endpoint refresh
/// ledger. A successful scan only adds or re-stamps entries — an address that
/// vanished from this scan is *not* removed by that fact (removal is always
/// TTL's job, [`meshlet_domain::ENDPOINT_TTL_SECS`]); a failed scan is
/// [`RefreshInput::DiscoveryFailed`] and touches nothing, so a transient
/// enumeration error never wipes the beacon relay peers still dial.
/// Non-private addresses never enter the ledger (the beacon advertises the
/// RFC1918/underlay-private set only, same filter as the startup scan).
fn feed_endpoint_ledger<E>(
    ledger: &mut EndpointLedger,
    scan: &Result<Vec<Ipv4Addr>, E>,
    listen_port: u16,
    now_secs: u64,
) {
    let candidates = match scan {
        Err(_) => {
            ledger.refresh(RefreshInput::DiscoveryFailed, now_secs);
            return;
        }
        Ok(addrs) => addrs
            .iter()
            .filter(|ip| meshlet_domain::is_private_ip(**ip))
            .map(|ip| EndpointCandidate::lan(*ip, listen_port))
            .collect::<Vec<_>>(),
    };
    ledger.refresh(RefreshInput::Observation(candidates), now_secs);
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// NET-DIAG-4: how many pending ledger rows one heartbeat may carry as the
/// backlog upload (oldest first). The unsent tail simply stays pending and
/// rides the next heartbeat — the flag only flips for rows actually delivered.
const NETCHECK_BACKLOG_CAP: usize = 100;

/// NET-DIAG-4: minimum spacing between offline auto-rechecks. A heartbeat
/// failure triggers the full probe pipeline (three legs, ~3 s worst case);
/// with the backoff loop retrying every few seconds while offline, the gate
/// keeps the probing from becoming its own load on a marginal link.
const OFFLINE_NETCHECK_MIN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// Locally collected heartbeat payload + the journal/state context needed to
/// acknowledge delivered netcheck rows and publish the version snapshot.
/// Fully owned and `Send`, so the cancellable control plane can deliver it
/// off the reconcile thread.
pub(crate) struct PreparedHeartbeat {
    last_handshake_at: Option<String>,
    evidence: DataplaneEvidence,
    direct: Option<DirectEndpointReport>,
    direct_links: Vec<DirectLinkStatus>,
    diagnostics: Option<meshlet_network::NetworkDiagnostics>,
    hostname: Option<String>,
    batch: Option<(Vec<i64>, Vec<meshlet_network::NetCheckReport>)>,
    journal: Option<meshlet_netjournal::NetJournal>,
    state_dir: String,
    device_name: Option<String>,
}

impl PreparedHeartbeat {
    #[cfg(test)]
    pub(crate) fn for_test(hostname: &str) -> Self {
        Self {
            last_handshake_at: None,
            evidence: DataplaneEvidence {
                tunnel_mtu: None,
                nat_rules_present: None,
                nat_snat_rules_present: None,
                mtu_probe_payload: None,
            },
            direct: None,
            direct_links: Vec::new(),
            diagnostics: None,
            hostname: Some(hostname.to_string()),
            batch: None,
            journal: None,
            state_dir: std::env::temp_dir().to_string_lossy().into_owned(),
            device_name: None,
        }
    }

    /// Deliver the heartbeat over HTTP and apply the receipt (netcheck acks +
    /// version snapshot). Runs on the control-plane worker.
    pub(crate) fn send(
        self,
        server_url: &str,
        token: &str,
        compat: &server::HubCompat,
    ) -> Result<(), String> {
        let receipt = server::heartbeat(
            server_url,
            token,
            self.last_handshake_at,
            Some(self.evidence),
            self.direct,
            self.direct_links,
            self.diagnostics,
            self.hostname,
            self.batch.as_ref().map(|(_, reports)| reports.as_slice()),
            compat,
        )
        .map_err(|e| format!("heartbeat failed: {e}"))?;
        if let (Some(journal), Some((local_ids, reports)), Some(ack)) =
            (&self.journal, self.batch, receipt.netcheck_ack.as_ref())
        {
            let ack: std::collections::HashSet<_> = ack.iter().map(String::as_str).collect();
            let confirmed = local_ids
                .into_iter()
                .zip(reports.iter())
                .filter_map(|(id, report)| ack.contains(report.id.as_str()).then_some(id));
            if let Err(error) = journal.mark_reported(confirmed) {
                tracing::debug!(%error, "netcheck ledger mark-reported failed");
            }
        }
        // The receipt carries the hub's and every node's build version: publish
        // them for the local tray. A write failure only logs - versions are a
        // display concern and must not fail the heartbeat.
        let snapshot = super::versions::build_snapshot(
            self.device_name.as_deref().unwrap_or_default(),
            chrono::Utc::now().to_rfc3339(),
            &receipt,
        );
        if let Err(error) = super::versions::write_snapshot(Path::new(&self.state_dir), &snapshot) {
            tracing::debug!(%error, "versions snapshot not published");
        }
        Ok(())
    }
}

impl super::Agent {
    /// NET-DIAG-4: when the control plane breaks, answer "断在哪一层" by
    /// running the full netcheck pipeline (snapshot + three probe legs:
    /// physical-uplink gateway / public anycast / system DNS) and recording the
    /// verdict in the local ledger as pending — the backlog upload delivers it
    /// once the hub is reachable again. Throttled so a marginal link (the
    /// backoff loop retrying every few seconds) does not turn the probing
    /// itself into load; failures only log and never touch the dataplane.
    pub(super) fn run_offline_netcheck(&self, trigger: &str) {
        if let Some(last) = self.last_offline_netcheck.get() {
            if last.elapsed() < OFFLINE_NETCHECK_MIN_INTERVAL {
                return;
            }
        }
        self.last_offline_netcheck
            .set(Some(std::time::Instant::now()));
        let diag = match self.writer.reader().diagnostics_sync() {
            Ok(diag) => diag,
            Err(error) => {
                tracing::debug!(%error, trigger, "offline auto-netcheck: no diagnostics snapshot");
                return;
            }
        };
        let probes = meshlet_network::netcheck_probe::probe_connectivity(&diag);
        let verdict = meshlet_network::classify_netcheck(&diag, Some(&probes), now_secs());
        let finding_ids: Vec<&str> = verdict.findings.iter().map(|f| f.id.as_str()).collect();
        tracing::warn!(
            trigger,
            overall = verdict.overall.as_str(),
            score = verdict.score,
            ?finding_ids,
            "offline auto-netcheck: control plane broken, layer verdict recorded locally"
        );
        match meshlet_netjournal::NetJournal::open_in(&self.state_dir) {
            Ok(journal) => {
                if let Err(error) = journal.append_if_changed(
                    &verdict,
                    now_secs() as i64,
                    meshlet_netjournal::LEDGER_DEDUP_SECS,
                ) {
                    tracing::debug!(%error, "offline netcheck ledger append failed");
                }
            }
            Err(error) => tracing::debug!(%error, "netcheck ledger unavailable"),
        }
    }

    /// Heartbeat report (§12.4/§14.1): carries the last handshake time read locally + dataplane measured
    /// evidence (§7.5: kernel readings + a planned-MTU large-packet probe) + the P2P direct candidate endpoints (§12).
    /// Synchronous entry point (used by diagnostics/tests); `tick()` prepares
    /// the same payload and delivers it on the cancellable control plane.
    pub fn heartbeat(&self, plan: Option<&DevicePlan>) -> Result<(), String> {
        self.prepare_heartbeat(plan)
            .send(&self.server_url, &self.token, &self.hub_compat)
    }

    /// Collect the heartbeat payload from local kernel/journal state (no HTTP).
    /// The returned [`PreparedHeartbeat`] is `Send` and owns its journal
    /// handle, so the control plane can deliver it without borrowing `Agent`.
    pub(crate) fn prepare_heartbeat(&self, plan: Option<&DevicePlan>) -> PreparedHeartbeat {
        let evidence = self.collect_evidence(plan);
        let direct = self.direct_report();
        // §12.3: report each peer's direct link status (P2P/relay) with the heartbeat, for console display.
        // The status is the result of the most recent 30s probe - the heartbeat is denser than the probe, so what is reported is the last known state.
        let direct_links = self.direct.link_statuses();
        // R-DIAG: report the three local network diagnostics snapshots (routing table / interfaces / wg readings)
        // with the heartbeat. A collection failure is reported as `None` (server and console show "no snapshot",
        // so the missing evidence is visible), and never swallows the heartbeat itself.
        let mut diagnostics = self.writer.reader().diagnostics_sync().ok();
        let journal = meshlet_netjournal::NetJournal::open_in(&self.state_dir)
            .map_err(|error| tracing::debug!(%error, "netcheck journal unavailable"))
            .ok();
        // The live snapshot still serves the diagnostics page. Durable history
        // comes from the journal, with the oldest pending entries sent first.
        if let Some(diag) = diagnostics.as_mut() {
            let now = now_secs();
            let verdict = meshlet_network::classify_netcheck(diag, None, now);
            if let Some(journal) = &journal {
                if let Err(error) = journal.append_if_changed(
                    &verdict,
                    now as i64,
                    meshlet_netjournal::LEDGER_DEDUP_SECS,
                ) {
                    tracing::debug!(%error, "netcheck ledger append failed");
                }
            }
            diag.netcheck = Some(verdict);
        }
        let batch = journal.as_ref().and_then(|journal| {
            (|| {
                let namespace = journal.journal_id()?;
                let rows = journal.pending_rows(NETCHECK_BACKLOG_CAP)?;
                let (local_ids, reports): (Vec<_>, Vec<_>) = rows
                    .into_iter()
                    .map(|row| {
                        (
                            row.id,
                            meshlet_network::NetCheckReport {
                                id: format!("{namespace}:{}", row.id),
                                verdict: row.verdict,
                            },
                        )
                    })
                    .unzip();
                Ok::<_, meshlet_netjournal::LedgerError>((local_ids, reports))
            })()
            .map_err(|error| tracing::debug!(%error, "netcheck backlog unavailable"))
            .ok()
        });
        PreparedHeartbeat {
            last_handshake_at: self.last_handshake(),
            evidence,
            direct,
            direct_links,
            diagnostics,
            hostname: crate::ssh_sync::local_hostname(),
            batch,
            journal,
            state_dir: self.state_dir.clone(),
            device_name: self.device_name.clone(),
        }
    }

    /// §12 P2P: this machine's direct candidate endpoints (the WireGuard listen port + RFC1918 LAN addresses).
    /// Returns `None` when direct connect is disabled, the effective port is unresolved, or all candidates are
    /// blocked (WIN-PORT-1 B2) - the report is then omitted, the server treats it as unreported, and no endpoint
    /// is fabricated; a LAN enumeration failure only records empty candidates and never swallows the heartbeat.
    pub fn direct_report(&self) -> Option<DirectEndpointReport> {
        if !self.dataplane.direct_connect.enabled {
            return None;
        }
        let trusted = &self.dataplane.direct_connect.trusted_underlays;
        let underlay_addrs = self
            .writer
            .reader()
            .underlay_addresses_sync(trusted)
            .unwrap_or_default();
        let lan_scan = self.writer.reader().lan_addresses_sync();
        let lan_addrs = self.refresh_own_endpoints(&lan_scan);
        let nat_verdict = self.direct.nat_verdict().cloned();
        direct_report_from(
            self.resolved_direct_port,
            lan_addrs,
            underlay_addrs,
            nat_verdict,
        )
    }

    /// NET-STAB-05 wiring: feed this scan cycle into the endpoint refresh
    /// ledger, then hand the ledger's live view to the LAN beacon. The beacon
    /// stops advertising frozen startup addresses — DHCP/Wi-Fi/NIC and listen
    /// port changes flow through on the next heartbeat, and stale entries age
    /// out via [`meshlet_domain::ENDPOINT_TTL_SECS`] (an empty live view
    /// quiets the beacon instead of selling dead faces). Returns the fresh
    /// scan result: the report always carries the truth of *this* scan, not
    /// the TTL-extended ledger view.
    fn refresh_own_endpoints<E>(&self, scan: &Result<Vec<Ipv4Addr>, E>) -> Vec<Ipv4Addr> {
        let now = now_secs();
        let port = self
            .resolved_direct_port
            .unwrap_or(self.dataplane.direct_connect.listen_port);
        let mut ledger = self.endpoint_ledger.borrow_mut();
        feed_endpoint_ledger(&mut ledger, scan, port, now);
        if let Some(runtime) = &self.lan_discovery {
            let live = ledger
                .live(now)
                .iter()
                .filter(|c| c.kind == EndpointKind::Lan)
                .map(|c| c.ip)
                .collect::<Vec<_>>();
            runtime.set_addresses(live);
        }
        match scan {
            Ok(addrs) => addrs.clone(),
            Err(_) => Vec::new(),
        }
    }

    /// §12.3: this device's current direct link statuses per peer (for the heartbeat report and diagnostics export).
    /// Empty = all relay (no direct links). The status is the result of the most recent 30s probe.
    pub fn direct_link_statuses(&self) -> Vec<DirectLinkStatus> {
        self.direct.link_statuses()
    }

    /// Dataplane measured evidence (§7.5): kernel readings + the large-packet probe. A reading failure is
    /// reported as `None` (so the missing evidence is visible), and default values are never guessed - a failed
    /// probe and a missing probe are indistinguishable to the server, and both are treated as "not proven".
    pub fn collect_evidence(&self, plan: Option<&DevicePlan>) -> DataplaneEvidence {
        let snapshot = self.writer.reader().inspect_sync().ok();
        DataplaneEvidence {
            tunnel_mtu: snapshot.as_ref().and_then(|s| s.tunnel_mtu),
            // The evidence's shape is unchanged (a boolean), but it is derived from the rule fingerprint set: a controlled SNAT
            // action appearing in a fingerprint means "an SNAT rule is present", which is closer to the semantics than enumerating the POSTROUTING chain alone.
            nat_rules_present: snapshot.as_ref().map(|s| !s.nat_rules.is_empty()),
            nat_snat_rules_present: snapshot.as_ref().map(|s| {
                s.nat_rules
                    .iter()
                    .any(|signature| signature.contains("|snat_to_gateway_lan|"))
            }),
            mtu_probe_payload: plan.and_then(|p| {
                // The underlay MTU is read only once (lane/dataplane-speed): the default-route interface's
                // MTU lets the probe payload adapt to jumbo/PPPoE underlays when the plan does not pin one;
                // if it cannot be read, fall back to the default size without guessing.
                let underlay = self.writer.reader().underlay_path_mtu_sync();
                let (target, payload) = probe_decision(p, underlay)?;
                self.writer
                    .reader()
                    .mtu_probe_sync(target, payload)
                    .then_some(payload)
            }),
        }
    }

    /// Latest handshake time (ISO-8601) across all tunnel peers, read through
    /// the backend's `handshake_ages_sync` (wireguard-nt driver on Windows,
    /// `wg show` on Linux — one platform-neutral interface, no hardcoded
    /// `wg` spawn); omitted when unavailable (the server treats that as
    /// "not obtained" and never fabricates online evidence). The reported
    /// time is derived from the newest handshake's age (`now - min(age)`),
    /// matching the old `wg show latest-handshakes` max-timestamp semantics.
    pub(super) fn last_handshake(&self) -> Option<String> {
        let ages = self.writer.reader().handshake_ages_sync().ok()?;
        // The newest handshake = the smallest age; `now - min(age)` is the
        // newest timestamp, matching `wg show latest-handshakes`' max output.
        let newest = ages.values().copied().min()?;
        let ts = now_secs().saturating_sub(newest);
        if ts == 0 {
            return None;
        }
        chrono::DateTime::from_timestamp(i64::try_from(ts).ok()?, 0).map(|d| d.to_rfc3339())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshlet_domain::ENDPOINT_TTL_SECS;

    const T0: u64 = 1_000_000;
    const PORT: u16 = 51820;

    fn scan(addrs: &[&str]) -> Result<Vec<Ipv4Addr>, String> {
        Ok(addrs.iter().map(|a| a.parse().unwrap()).collect())
    }

    fn lan(ip: &str) -> EndpointCandidate {
        EndpointCandidate::lan(ip.parse().unwrap(), PORT)
    }

    #[test]
    fn scan_feeds_ledger_and_new_addresses_are_live_immediately() {
        let mut ledger = EndpointLedger::new();
        feed_endpoint_ledger(&mut ledger, &scan(&["192.168.1.20"]), PORT, T0);
        feed_endpoint_ledger(
            &mut ledger,
            &scan(&["192.168.1.20", "192.168.1.21"]),
            PORT,
            T0 + 30,
        );
        // DHCP handed out .21: advertised on the very next beacon without a restart.
        assert_eq!(
            ledger.live(T0 + 30),
            vec![lan("192.168.1.20"), lan("192.168.1.21")]
        );
    }

    #[test]
    fn failed_scan_keeps_serving_and_never_restamps() {
        let mut ledger = EndpointLedger::new();
        feed_endpoint_ledger(&mut ledger, &scan(&["192.168.1.20"]), PORT, T0);
        for i in 1..4u64 {
            feed_endpoint_ledger(
                &mut ledger,
                &Err("enumerate failed".to_string()),
                PORT,
                T0 + i * 100,
            );
        }
        // Inside the TTL the last-known set still serves the beacon.
        assert_eq!(
            ledger.live(T0 + ENDPOINT_TTL_SECS - 1),
            vec![lan("192.168.1.20")]
        );
        // Failures never re-stamp: past the TTL with no successful scan, quiet.
        assert!(ledger.live(T0 + ENDPOINT_TTL_SECS).is_empty());
    }

    #[test]
    fn absent_address_survives_by_ttl_not_by_absence() {
        let mut ledger = EndpointLedger::new();
        feed_endpoint_ledger(
            &mut ledger,
            &scan(&["192.168.1.20", "192.168.1.21"]),
            PORT,
            T0,
        );
        // The NIC holding .21 disappeared: this scan no longer lists it, yet the
        // beacon must not drop it on that fact alone.
        feed_endpoint_ledger(&mut ledger, &scan(&["192.168.1.20"]), PORT, T0 + 30);
        assert_eq!(
            ledger.live(T0 + 30),
            vec![lan("192.168.1.20"), lan("192.168.1.21")]
        );
        assert!(ledger
            .live(T0 + ENDPOINT_TTL_SECS - 1)
            .contains(&lan("192.168.1.21")));
        assert!(!ledger
            .live(T0 + ENDPOINT_TTL_SECS)
            .contains(&lan("192.168.1.21")));
    }

    #[test]
    fn listen_port_change_swaps_candidates_within_one_ttl() {
        let mut ledger = EndpointLedger::new();
        feed_endpoint_ledger(&mut ledger, &scan(&["192.168.1.20"]), PORT, T0);
        // The effective port moved (probe-bind fallback): the new-port entry is
        // served immediately, the old one lingers only until its own TTL.
        feed_endpoint_ledger(&mut ledger, &scan(&["192.168.1.20"]), 52931, T0 + 60);
        let live = ledger.live(T0 + 60);
        assert!(live.contains(&EndpointCandidate::lan(
            "192.168.1.20".parse().unwrap(),
            52931
        )));
        assert!(live.contains(&lan("192.168.1.20")));
        assert_eq!(ledger.expire(T0 + ENDPOINT_TTL_SECS), 1);
        assert_eq!(
            ledger.live(T0 + ENDPOINT_TTL_SECS),
            vec![EndpointCandidate::lan(
                "192.168.1.20".parse().unwrap(),
                52931
            )]
        );
    }

    #[test]
    fn non_private_addresses_never_enter_the_ledger() {
        let mut ledger = EndpointLedger::new();
        feed_endpoint_ledger(
            &mut ledger,
            &scan(&["127.0.0.1", "8.8.8.8", "192.168.1.20"]),
            PORT,
            T0,
        );
        assert_eq!(ledger.live(T0), vec![lan("192.168.1.20")]);
    }
}
