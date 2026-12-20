//! reconcile
use crate::agent::direct_port::{self, PortResolution};
use crate::agent::hub_failover::{self, HUB_HANDSHAKE_STALE_SECS};
use crate::agent::plan_adapter::{enforce_hub_keepalive, plan_with_hub_endpoint};
use crate::reconcile::{AgentState, Decision};

use meshlet_config::TunnelBackend;
use meshlet_network::{DevicePlan, NetworkBackend};

use crate::reconcile::{needs_apply, stale_owners};

impl super::Agent {
    pub fn reconcile(&mut self, plan: &DevicePlan) -> Result<Decision, String> {
        let ledger = AgentState::load(&self.state_path);
        let state = ledger.clone().unwrap_or_default();
        let ledger_present = ledger.is_ok();
        let last_good = match ledger.as_ref() {
            Ok(entry) => entry.last_good_plan.clone(),
            Err(_) => None,
        };
        // Startup-disconnect tracing (user directive 2026-12-01): record the
        // plan as received before any kernel work, so a drop during apply
        // leaves a "plan arrived" breadcrumb in the log even when the apply
        // itself fails before writing anything.
        tracing::info!(
            revision = plan.desired_revision,
            peers = plan.tunnel.peers.len(),
            interface = %plan.tunnel.name,
            "reconcile: plan received"
        );
        let snapshot = self
            .writer
            .reader()
            .inspect_sync()
            .map_err(|e| format!("inspect the local network state: {e}"))?;
        // §12: the direct keep-set comes from **ledger recovery + the probe-cycle state machine**, never
        // guessed from the kernel - a non-hub peer in the kernel that is not one of our own directs must be
        // cleared as drift (real-machine acceptance of injected foreign peers). The keep set is passed to the
        // kernel reconciliation: direct peers are preserved and not washed away by the replay.
        let direct_keys = self.direct.keep_keys();
        // Hub endpoint fallback + multi-endpoint failover (`hub_endpoint = "a:51820,b:51820"`):
        // with a single/zero endpoints the behavior is byte-identical to the old version (no handshake
        // lookup, no ledger write, no forced replay); with multiple endpoints, rotate candidates by the
        // incumbent's handshake age (incumbent dead -> next one), and a rotation forces a replay.
        let (hub_endpoint, hub_rotated) = self.select_hub_endpoint(plan);
        let mut local_plan = plan_with_hub_endpoint(plan, hub_endpoint.as_deref());
        // NET-STAB-02 / ADR-018: local sticky relay failover. Every relay stays
        // in the kernel peer table (backups hold only their own /32 + keepalive
        // so their handshakes stay warm); the handshake-verified active relay
        // is promoted to peers[0] owning all shared prefixes. Single-hub plans
        // (`plan.relays` empty) skip this entirely.
        let mut relay_switched = false;
        let mut active_relay_key: Option<String> = None;
        if !plan.relays.is_empty() {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let ages = self.writer.reader().handshake_ages_sync().map_err(|_| ());
            let persisted = super::relay_failover::load(&self.state_dir);
            match super::relay_failover::select_active_relay(
                &plan.relays,
                persisted.as_ref(),
                ages.as_ref().map_err(|_| ()),
                now_ms,
            ) {
                Some((selection, next_ledger)) => {
                    if let Some(ledger) = next_ledger {
                        if let Err(error) = super::relay_failover::save(&self.state_dir, &ledger) {
                            tracing::warn!(error = %error, "relay-set ledger not saved");
                        }
                        if selection.failover {
                            self.slo.note_relay_switch();
                        }
                        if selection.switched {
                            tracing::info!(
                                from = ?persisted.as_ref().map(|p| p.active_public_key.as_str()),
                                to = %selection.active_public_key,
                                reason = %selection.reason,
                                "relay failover: active relay switched"
                            );
                        } else {
                            tracing::debug!(
                                active = %selection.active_public_key,
                                reason = %selection.reason,
                                "relay selection held"
                            );
                        }
                    }
                    relay_switched = selection.switched;
                    active_relay_key = Some(selection.active_public_key.clone());
                    if !meshlet_network::apply_active_relay_to_peers(
                        &mut local_plan.tunnel.peers,
                        &plan.relays,
                        &selection.active_public_key,
                    ) {
                        tracing::warn!("relay peer table arrangement declined; keeping plan peers");
                    }
                }
                None => {
                    tracing::warn!("plan carries an invalid relay set; keeping plan peers");
                }
            }
        }
        local_plan.tunnel.name = self.dataplane.interface.clone();
        // SEL-003 hub fallback: the hub peer's keepalive never drops - any value in the plan below the constant
        // (or an old-version plan's default `None`) is forcibly raised to [meshlet_network::HUB_KEEPALIVE_SECS].
        enforce_hub_keepalive(&mut local_plan);
        // ADR-018 §6.2: device WG-UDP → WSS/TLS-443 → WG-UDP carrier fallback.
        // Native UDP steady state spawns zero tasks; only after 3 confirmed UDP
        // failure rounds on the active relay (with `[dataplane.transport]`
        // enabled and TCP-capable relays in the plan) do loopback pumps start
        // and rewrite the relay peer endpoints. Like hub rotation, the local
        // override is excluded from the desired hash, so an actual endpoint
        // change (or teardown on UDP recovery) forces one replay.
        let mut transport_switched = false;
        if !plan.relay_tcp_paths.is_empty() {
            let active_key = active_relay_key.or_else(|| {
                local_plan
                    .tunnel
                    .peers
                    .first()
                    .map(|p| p.public_key.clone())
            });
            if let Some(active_key) = active_key {
                let now_unix = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                let ages = self.writer.reader().handshake_ages_sync();
                let cp_handle = self.cp.runtime_handle();
                let cp_cancel = self.cp.cancellation_token();
                match self.device_transport.prepare_and_observe(
                    super::device_transport::TransportRuntime {
                        handle: &cp_handle,
                        cancel: &cp_cancel,
                    },
                    plan,
                    &active_key,
                    &ages,
                    now_unix,
                    std::time::Instant::now(),
                ) {
                    Ok(true) => {
                        self.slo.note_transport_switch();
                        transport_switched = true;
                    }
                    Ok(false) => {}
                    Err(error) => {
                        tracing::warn!(%error, "device TCP transport preparation failed");
                    }
                }
                if self.device_transport.rewrite_endpoints(&mut local_plan) {
                    transport_switched = true;
                }
            }
        }
        // §12: with direct connect on, pin the wg interface to the "effective listen port" - the conf rendering, the
        // firewall allow (ensure_direct_udp_firewall_sync inside apply_device_plan_sync), and the direct_report
        // report must all use the same port (the WIN-PORT-1 B2 hard invariant). The effective port is resolved
        // here every round (on Windows, when the configured port is blocked by an excluded range or an occupant, a
        // probe fallback kicks in to prevent a `WireGuardTunnel$` 0xc0000022 bind failure; Linux always takes the
        // configured port, behavior unchanged). The local rewrite does not affect the desired hash (the same
        // footing as the hub_endpoint fallback).
        //
        // The nt model (tunnel_backend="nt") always needs a concrete listen port for its adapter:
        // wireguard-nt's `SetInterface.listen_port: None` does not mean "let the OS choose" but lands on the
        // default 51820 (design doc §2.5), and multiple networks (multiple adapters) landing there are guaranteed
        // to collide. So even with direct connect off, the nt model goes through the same probe-bind resolution to
        // allocate a collision-free port; that port does not become a direct candidate - direct_report is still
        // gated on direct_connect.enabled, and the firewall allow was always a precondition for the adapter
        // receiving packets (hub relay included). Linux behavior is unchanged (nt only applies to Windows).
        let nt_needs_port =
            cfg!(target_os = "windows") && self.dataplane.tunnel_backend == TunnelBackend::Nt;
        if self.dataplane.direct_connect.enabled || nt_needs_port {
            let configured = self.dataplane.direct_connect.listen_port;
            let is_windows = cfg!(target_os = "windows");
            let persisted = direct_port::load(&self.state_dir);
            match direct_port::resolve(
                configured,
                snapshot.tunnel_listen_port,
                persisted,
                is_windows,
                &direct_port::probe_bind,
            ) {
                PortResolution::Port(port) => {
                    // The ledger is written only on Windows (incumbency evidence against churn; Linux behavior
                    // unchanged), and only when the resolution changes - the 30s poll does not write repeatedly.
                    if is_windows && persisted != Some(port) {
                        if let Err(error) = direct_port::save(&self.state_dir, Some(port)) {
                            tracing::warn!(error = %error, "direct-port ledger not saved");
                        }
                        tracing::info!(port, configured, "direct listen port resolved");
                    }
                    if self.direct_port_blocked {
                        tracing::info!(port, "direct listen port recovered");
                        self.direct_port_blocked = false;
                    }
                    local_plan.tunnel.listen_port = Some(port);
                    self.resolved_direct_port = Some(port);
                    // Plan A: Windows probe-bind may pick a different port than
                    // config. Keep LAN beacons honest about the real listening
                    // port so neighbours never probe a stale 51820.
                    if let Some(runtime) = &self.lan_discovery {
                        runtime.set_listen_port(port);
                    }
                }
                PortResolution::Blocked => {
                    // Report the error explicitly (recorded once when entering the state, never spammed every
                    // round): direct connect is gated shut - the plan pins no port (the hub relay's overlay is
                    // unaffected), and direct_report reports no candidates (reporting a port this machine cannot
                    // bind just points the peer at a dead port).
                    if !self.direct_port_blocked {
                        tracing::error!(
                            configured,
                            "direct connect blocked: no bindable UDP listen port (configured \
                             port and fallbacks all rejected); inspect with `netsh interface \
                             ipv4 show excludedportrange protocol=udp`"
                        );
                        self.direct_port_blocked = true;
                        if is_windows {
                            if let Err(error) = direct_port::save(&self.state_dir, None) {
                                tracing::warn!(error = %error, "direct-port ledger not saved");
                            }
                        }
                    }
                    local_plan.tunnel.listen_port = None;
                    self.resolved_direct_port = None;
                }
            }
        }
        for route in &mut local_plan.routes {
            route.interface = self.dataplane.interface.clone();
        }
        for rule in &mut local_plan.nat_rules {
            // `-i` only applies to PREROUTING (the same footing as `iptables_args`); rewriting the lazy
            // metadata of POSTROUTING rules would only make the fingerprints disagree with the kernel.
            if rule.chain == meshlet_network::nat::NatChain::Prerouting {
                rule.incoming_interface = Some(self.dataplane.interface.clone());
            }
        }
        local_plan.tunnel.private_key = self.private_key.clone();
        // ADR-015 A3: the full-tunnel physical pin runs **every round** and —
        // with the switch on — **before any kernel write**. The /0's takeover
        // can consume the physical default route (`ip route replace` on an
        // equal-metric default; the adapter allowed-ips swap on Windows), so
        // the pins must land while the underlay default is still readable:
        // installing them after the takeover would make the first round fail
        // with no egress to pin onto and leave the handshake black-holed —
        // exactly the failure ADR-015 calls "a hard prerequisite". With the
        // switch off this call is only the hygiene sweep of leftover pins;
        // a failure is logged and the round continues (turning the switch off
        // must never be blocked by cleanup).
        //
        // Single data-plane writer: from physical pins through drift check,
        // stale cleanup, apply, readback and any last-good rollback, this
        // thread holds the one write gate — no direct promote/demote or
        // egress re-weight can interleave mid-transition.
        let auth_voided = self.auth_voided;
        let private_key = self.private_key.clone();
        let mut writer_guard = self.writer.lock();
        if let Err(error) = writer_guard.ensure_physical_pins(&local_plan) {
            if meshlet_network::physical_pin::plan_is_full_tunnel(&local_plan.routes) {
                return Err(Self::fail_transition(
                    &mut writer_guard,
                    &mut self.slo,
                    auth_voided,
                    &direct_keys,
                    private_key.as_deref(),
                    last_good.as_ref(),
                    format!("install the full-tunnel physical pin: {error}"),
                ));
            }
            tracing::warn!(%error, "full-tunnel physical pin sweep failed");
        }
        // Compare against `local_plan`, not the raw server plan: the ledger
        // recorded `local_plan` (relay-arranged peer order/allowed-ips, hub
        // endpoint, listen port), so hashing the raw plan would flag every
        // relay-arranged round as `DesiredConfigChanged` and bury the real
        // cause of a failover replay.
        let mut decision = needs_apply(&state, &snapshot, &local_plan, &direct_keys);
        // Active-relay switch: like the hub endpoint rotation, promoting a
        // backup moves the shared prefixes to peers[0]; force one replay so
        // the new anchor lands in the kernel immediately (judged before the
        // generic readback check so the decision log names the real cause).
        // Unconditional: the switch itself is the replay's true cause even
        // when the ledger's desired hash already changed this round.
        if relay_switched {
            decision = Decision {
                needs_apply: true,
                reason: crate::reconcile::Reason::RelayFailedOver,
            };
        }
        if !decision.needs_apply && transport_switched {
            decision = Decision {
                needs_apply: true,
                reason: crate::reconcile::Reason::TransportSwitched,
            };
        }
        if !decision.needs_apply
            && !writer_guard
                .device_plan_matches_sync(&local_plan, &direct_keys)
                .unwrap_or(false)
        {
            decision = Decision {
                needs_apply: true,
                reason: crate::reconcile::Reason::KernelDrift,
            };
        }
        // Hub endpoint rotation: the local fallback takes no part in the desired hash (the same footing as the
        // hub_endpoint fallback), so the ledger's drift verdict cannot see the new endpoint - the rotation must
        // explicitly force one replay to push the new endpoint down to the kernel.
        if !decision.needs_apply && hub_rotated {
            decision = Decision {
                needs_apply: true,
                reason: crate::reconcile::Reason::HubEndpointRotated,
            };
        }
        if !decision.needs_apply {
            return Ok(decision);
        }
        // First clean up mapping units that vanished from the plan, by ownership (§12.6), then replay tunnel/routing/NAT.
        let kernel_nat_owners = writer_guard
            .meshlet_nat_owners_sync()
            .map_err(|e| format!("enumerate meshlet nat owners: {e}"))?;
        for owner in stale_owners(&state, plan, &kernel_nat_owners, ledger_present) {
            if let Err(error) = writer_guard.remove_nat_sync(&owner) {
                return Err(Self::fail_transition(
                    &mut writer_guard,
                    &mut self.slo,
                    auth_voided,
                    &direct_keys,
                    private_key.as_deref(),
                    last_good.as_ref(),
                    format!("remove meshlet nat rules of {owner}: {error}"),
                ));
            }
            tracing::info!(owner = %owner, "removed stale meshlet nat rules");
        }
        if let Err(error) = writer_guard.remove_stale_meshlet_routes_sync(&local_plan.routes) {
            return Err(Self::fail_transition(
                &mut writer_guard,
                &mut self.slo,
                auth_voided,
                &direct_keys,
                private_key.as_deref(),
                last_good.as_ref(),
                format!("remove stale meshlet routes: {error}"),
            ));
        }
        // Hub entry-address fallback (§16.4: the server does not deliver the agent's network location): when the
        // plan carries no endpoint, fill it from the local `[dataplane] hub_endpoint` - this only affects this
        // kernel push; the ledger still records the server's original plan (desired_config_hash does not change because of it).
        // Startup-disconnect tracing: the apply is the kernel-touching moment
        // — the exact window where "start it and the network drops" happens.
        // Record what we are about to push, then whether it landed.
        tracing::info!(
            interface = %local_plan.tunnel.name,
            peers = local_plan.tunnel.peers.len(),
            routes = local_plan.routes.len(),
            "reconcile: applying plan to kernel"
        );
        let transition = writer_guard.apply_device_plan_sync(
            &local_plan,
            private_key.clone(),
            None,
            &direct_keys,
        );
        if let Err(error) = transition {
            tracing::error!(%error, "reconcile: kernel apply FAILED");
            return Err(Self::fail_transition(
                &mut writer_guard,
                &mut self.slo,
                auth_voided,
                &direct_keys,
                private_key.as_deref(),
                last_good.as_ref(),
                format!("apply the desired plan: {error}"),
            ));
        }
        tracing::info!("reconcile: kernel apply OK");
        let matches = writer_guard
            .device_plan_matches_sync(&local_plan, &direct_keys)
            .map_err(|error| {
                Self::fail_transition(
                    &mut writer_guard,
                    &mut self.slo,
                    auth_voided,
                    &direct_keys,
                    private_key.as_deref(),
                    last_good.as_ref(),
                    format!("read back the desired plan: {error}"),
                )
            })?;
        if !matches {
            return Err(Self::fail_transition(
                &mut writer_guard,
                &mut self.slo,
                auth_voided,
                &direct_keys,
                private_key.as_deref(),
                last_good.as_ref(),
                "applied plan did not match kernel readback".to_string(),
            ));
        }
        drop(writer_guard);
        let mut ledger_plan = local_plan;
        ledger_plan.tunnel.private_key = None;
        // The local public key fingerprint enters the ledger (BUG(2) drift detection): reconciliation uses it to
        // recognize a manual tunnel where "the peers match but this machine's private key was swapped". On a
        // derivation failure (missing wg, etc.), leave it empty - the drift verdict skips empty fingerprints and
        // the value is backfilled after a successful replay next round.
        let mut ledger = AgentState::from_plan(&ledger_plan);
        if let Some(key) = &self.private_key {
            if let Ok(public_key) = self.writer.reader().public_key_from_private(key) {
                ledger.local_public_key = public_key;
            }
        }
        ledger.save(&self.state_path)?;
        tracing::info!(
            desired_config_hash = %plan.desired_config_hash,
            routes = plan.routes.len(),
            nat_rules = plan.nat_rules.len(),
            reason = ?decision.reason,
            "applied the desired device plan"
        );
        Ok(decision)
    }

    /// Hub endpoint fallback selection (with multi-endpoint failover, UI batch B3).
    ///
    /// Returns `(selected endpoint, whether a rotation happened)`. Single/zero endpoints: no handshake
    /// lookup, no ledger write, take the configured value directly (byte-identical to the old
    /// `plan_with_hub_endpoint(plan, hub_endpoint)` behavior); multiple endpoints: read the hub handshake age
    /// and rotate via [`hub_failover::decide`], persisting the rotation/preference in the ledger
    /// (`{state_dir}/hub-endpoint.json`).
    fn select_hub_endpoint(&mut self, plan: &DevicePlan) -> (Option<String>, bool) {
        let endpoints = self.dataplane.hub_endpoints();
        if endpoints.is_empty() {
            return (None, false);
        }
        if endpoints.len() == 1 {
            return (Some(endpoints[0].clone()), false);
        }
        // Health is only consulted with multiple endpoints (a single endpoint costs nothing extra - the old
        // behavior is unchanged). The hub peer is always plan tunnel.peers[0] (the server plan is built with a single hub peer).
        let hub_public_key = plan.tunnel.peers.first().map(|p| p.public_key.clone());
        let hub_age = match hub_public_key {
            Some(key) => self
                .writer
                .reader()
                .handshake_ages_sync()
                .ok()
                .and_then(|ages| ages.get(&key).copied()),
            None => None,
        };
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        // Grace period after a rotation while waiting for the first handshake: two polling periods (floor 60s)
        // - enough margin for a fresh start and the handshake after the first apply, so a rotation is never spurious.
        let grace_ms = (2 * self.dataplane.poll_interval_secs * 1000).max(60_000);
        let current = hub_failover::load(&self.state_dir);
        let decision = hub_failover::decide(
            &endpoints,
            current.as_ref(),
            hub_age,
            now_ms,
            HUB_HANDSHAKE_STALE_SECS,
            grace_ms,
        );
        if decision.save {
            if let Err(error) = hub_failover::save(&self.state_dir, &decision.ledger) {
                tracing::warn!(error = %error, "hub-endpoint ledger not saved");
            }
            // NET-STAB-01: a rotation is a path switch — count it for the SLO.
            if decision.rotate {
                self.slo.note_hub_rotation();
            }
            tracing::info!(
                index = decision.index,
                endpoint = %decision.endpoint,
                rotated = decision.rotate,
                "hub endpoint selected"
            );
        }
        (Some(decision.endpoint), decision.rotate)
    }

    /// Roll back to `last_good` on a failed transition. The caller already
    /// holds the single data-plane writer gate (`backend` is the locked
    /// writer guard), so the rollback cannot interleave with direct/egress
    /// writes either. Takes disjoint field borrows (`slo`, `auth_voided`,
    /// `direct_keys`) so it can run while `self.writer` is mutably borrowed.
    fn fail_transition(
        backend: &mut meshlet_network::SystemBackend,
        slo: &mut crate::slo::SloRuntime,
        auth_voided: bool,
        direct_keys: &std::collections::BTreeSet<String>,
        private_key: Option<&str>,
        last_good: Option<&DevicePlan>,
        transition_error: String,
    ) -> String {
        match last_good {
            None => transition_error,
            Some(last_good) => {
                // NET-STAB-03: an explicitly voided authorization (401/403/410)
                // means the agent must not restart from local state alone —
                // the last-good restore is exactly that. The void survives
                // transient control-plane outages and is lifted only by a
                // healthy contact (tick sets/clears `auth_voided`).
                if auth_voided {
                    tracing::warn!(
                        error = %transition_error,
                        "authorization voided: withholding last-good restore (no restart from local state)"
                    );
                    return format!(
                        "{transition_error}; last good restore withheld: authorization voided"
                    );
                }
                match backend.apply_device_plan_sync(
                    last_good,
                    private_key.map(str::to_string),
                    None,
                    direct_keys,
                ) {
                    Ok(()) => {
                        let restored = backend
                            .device_plan_matches_sync(last_good, direct_keys)
                            .map_err(|e| e.to_string());
                        match restored {
                        Ok(true) => {
                            tracing::warn!(
                                error = %transition_error,
                                "restored the last successful device plan"
                            );
                            // NET-STAB-01: count the restore (a failed transition
                            // rolled back to the last-good plan and the readback
                            // confirmed it).
                            slo.note_last_good_restore();
                            format!("{transition_error}; restored last good plan")
                        }
                        Ok(false) => format!(
                            "{transition_error}; restore failed: kernel readback did not match last good plan"
                        ),
                        Err(error) => format!(
                            "{transition_error}; restore readback failed: {error}"
                        ),
                    }
                    }
                    Err(restore_error) => {
                        tracing::error!(
                            error = %transition_error,
                            restore_error = %restore_error,
                            "could not restore the last successful device plan"
                        );
                        format!("{transition_error}; restore failed: {restore_error}")
                    }
                }
            }
        }
    }
}
