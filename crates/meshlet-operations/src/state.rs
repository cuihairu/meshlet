//! In-memory MeshState aggregate and persistence-facing accessors.

use meshlet_domain::{
    AliasMapping, DesiredStateStatus, Device, DeviceDirectState, DeviceId, DeviceRegistration,
    DeviceRegistry, HostInfo, Invite, Ipam, LanRoute, Network, Segment, SegmentGrant,
};
use std::collections::{BTreeMap, HashMap};

use meshlet_network::NetworkDiagnostics;

use crate::error::ServiceError;

#[derive(Clone)]
pub struct MeshState {
    pub deployments: HashMap<String, crate::deployment::Deployment>,
    pub(crate) networks: HashMap<String, Network>,
    /// Invites are indexed by token digest (§11.3: redemption locates by digest, never exposing the raw token).
    pub(crate) invites: HashMap<String, Invite>,
    /// Invite id sequence (`inv-{seq}`, persisted to `mesh_meta.invite_seq`;
    /// deleted ids are never reused). Under sharded COW writes two networks
    /// stage concurrently, so `invites.len() + 1` would mint colliding ids.
    pub(crate) invite_seq: u64,
    pub(crate) ipams: HashMap<String, Ipam>,
    /// Device registry (`pub(crate)`: the agent heartbeat needs to read a device's network membership).
    pub registry: DeviceRegistry,
    /// LAN routes (Phase 3 control plane: add/remove lands in state first, application awaits the backend, ADR-005).
    pub lan_routes: HashMap<String, Vec<LanRoute>>,
    /// Alias mappings (Phase 4 control plane: one-to-one equal-length prefixes,
    /// ADR-006; ownership of the NAT rule — deletion cleans up the whole unit
    /// (alias + bound route), while the kernel rule is executed by the backend
    /// during a revision apply).
    pub aliases: HashMap<String, Vec<AliasMapping>>,
    /// Service publish objects (R-06: PortForward / HTTP route / probe / DNS
    /// record, indexed by network). Filtered per device when building the plan
    /// (`crate::publish`); they stop taking effect once the device is revoked.
    pub publishes: HashMap<String, crate::publish_models::PublishCatalog>,
    /// Segment trust groups (ADR-012), restored for startup validation and
    /// policy-plan work that follows.
    pub(crate) segments: HashMap<String, Vec<Segment>>,
    /// Directed segment grants (ADR-012), restored with segments.
    pub(crate) grants: HashMap<String, Vec<SegmentGrant>>,
    /// Route id sequence (globally monotonic; deleted ids are never reused).
    pub(crate) route_seq: u64,
    /// Publish object id sequence (`pf-` / `hr-` / `pb-` / `dn-` share one
    /// monotonic sequence; the prefixes differ so they cannot collide;
    /// persisted to `mesh_meta.publish_seq`, and deleted ids are never reused).
    publish_seq: u64,
    /// Online determination window (§12.4; defaults in
    /// [meshlet_domain::PresenceThresholds]). `pub(crate)`: the §12.7
    /// diagnostics items 4/8 judge handshake/report freshness against the same
    /// window.
    pub presence_thresholds: meshlet_domain::PresenceThresholds,
    /// Desired-config revision bookkeeping (ADR-009 state machine, §10).
    pub ledger: meshlet_domain::ConfigLedger,
    /// Bootstrap tokens (indexed by token digest; same digest-index discipline as invites, §11.3).
    pub bootstrap_tokens: std::collections::HashMap<String, meshlet_domain::BootstrapToken>,
    /// Bootstrap token sequence (`bt-N`, persisted to `mesh_meta`; deleted ids are never reused).
    pub(crate) bootstrap_seq: u64,
    /// Registration request sequence (`dev-reg-N`, persisted to `mesh_meta`;
    /// deleted ids are never reused). Its prefix does not collide with `bt-`, so
    /// each sequence being monotonic on its own is sufficient — no shared
    /// counter. The pending requests themselves live inside `registry`
    /// ([DeviceRegistry]).
    pub(crate) registration_seq: u64,
    /// §12 P2P direct-connect candidates (**in-memory state**, transient
    /// advisory data): re-reported on every heartbeat, so it is not persisted —
    /// persisting would only add staleness risk (after a disconnect, an old
    /// candidate would still be treated as valid by peers). The observed source
    /// address comes from the connection socket (public candidate), and LAN
    /// addresses are reported in the agent heartbeat. A `BTreeMap` is used to
    /// stay consistent with the domain-layer `peer_endpoints_for` (deterministic
    /// ordering).
    pub direct_states: BTreeMap<DeviceId, DeviceDirectState>,
    /// Each node's real hostname (**in-memory state**, same discipline as
    /// `direct_states`): reported in the agent heartbeat, and the default alias
    /// source for SSH alias distribution (hostname > peer name); not persisted —
    /// the next heartbeat after a hub restart restores it.
    pub device_hostnames: BTreeMap<DeviceId, String>,
    /// Each node's reported agent build version (**in-memory state**, same
    /// discipline as `device_hostnames`): reported in every heartbeat and
    /// handed back to the other nodes of the network so the tray can mark the
    /// ones behind the highest version. Not persisted - a hub restart is
    /// repaired by the next heartbeat of every node.
    pub device_versions: BTreeMap<DeviceId, String>,
    /// Each node's OS identity and exposed remote-access services (SSH/RDP),
    /// reported in every heartbeat and distributed with `PeerEndpoints`. In-memory
    /// only: a hub restart is repaired by the next heartbeat of each node.
    pub device_host_info: BTreeMap<DeviceId, HostInfo>,
    /// R-DIAG network diagnostics three snapshots (**in-memory state**, same
    /// discipline as `direct_states`): re-reported on every heartbeat and not
    /// persisted — persisting would only add staleness risk. A `None` report
    /// (collection failed) removes the entry.
    pub(crate) diagnostics: BTreeMap<DeviceId, NetworkDiagnostics>,
    /// Tasks (MT-002: dispatch → ack → run → result receipt, with the id as the
    /// idempotency key). Persisted under the same discipline as config revisions
    /// (a restart recovers the task queue, so re-dispatch after a disconnect
    /// loses nothing and duplicates nothing).
    pub tasks: HashMap<String, crate::task::TaskRecord>,
    /// Task id sequence (`task-{seq}`, persisted to `mesh_meta.task_seq`;
    /// deleted ids are never reused; an explicit idempotency id does not consume
    /// the sequence).
    pub(crate) task_seq: u64,
    /// P1 server scaling: per-network monotonic plan epoch (in-memory only).
    /// Bumped whenever any input of `build_device_plan` for that network may
    /// have changed (COW network commit / route/alias status settle / hub
    /// deployment update). Keyed by network id; absent = 0.
    pub(crate) network_epochs: HashMap<String, u64>,
    /// P1 server scaling: per-network monotonic epoch of heartbeat-sourced SSH
    /// alias inputs (`lan_addrs` / `underlay_addrs` / `device_hostnames`).
    /// Bumped ONLY when one of those values actually changes in THAT network —
    /// routine heartbeats never invalidate plans, and one network's SSH change
    /// never evicts another network's cached plans.
    pub(crate) ssh_inputs_epochs: HashMap<String, u64>,
    /// ADR-018 / NET-STAB-02: registered relays per network (ordered by
    /// `created_at, id`). Persisted in `relays` + `relay_connectors` (migration
    /// 024); part of the device-plan inputs so `/relays*` mutations advance
    /// `network_epoch` and invalidate the plan cache.
    pub relays: HashMap<String, Vec<meshlet_domain::networking::relay::RelayNode>>,
    /// ADR-018 / NET-STAB-02: sticky device → (home, backup) relay assignments
    /// per network (`device_id` → assignment), persisted in `device_home_relays`.
    pub home_relays:
        HashMap<String, BTreeMap<String, meshlet_domain::networking::relay::HomeRelayAssignment>>,
    /// ADR-018 §6.2: per-relay TLS-443 path-ticket HMAC keys (`relay_id` →
    /// 64-hex key). Kept off `RelayNode` so console/OpenAPI views never leak it.
    pub relay_ingress_keys: HashMap<String, String>,
}

impl MeshState {
    pub fn new(presence_thresholds: meshlet_domain::PresenceThresholds) -> Self {
        Self {
            deployments: HashMap::new(),
            networks: HashMap::new(),
            invites: HashMap::new(),
            invite_seq: 0,
            ipams: HashMap::new(),
            registry: DeviceRegistry::new(),
            lan_routes: HashMap::new(),
            aliases: HashMap::new(),
            publishes: HashMap::new(),
            segments: HashMap::new(),
            grants: HashMap::new(),
            route_seq: 0,
            publish_seq: 0,
            presence_thresholds,
            ledger: meshlet_domain::ConfigLedger::new(),
            bootstrap_tokens: HashMap::new(),
            bootstrap_seq: 0,
            registration_seq: 0,
            direct_states: BTreeMap::new(),
            device_hostnames: BTreeMap::new(),
            device_versions: BTreeMap::new(),
            device_host_info: BTreeMap::new(),
            diagnostics: BTreeMap::new(),
            tasks: HashMap::new(),
            task_seq: 0,
            network_epochs: HashMap::new(),
            ssh_inputs_epochs: HashMap::new(),
            relays: HashMap::new(),
            home_relays: HashMap::new(),
            relay_ingress_keys: HashMap::new(),
        }
    }

    /// P1 server scaling: current plan epoch of `network_id` (0 before its
    /// first commit).
    pub fn network_epoch(&self, network_id: &str) -> u64 {
        self.network_epochs.get(network_id).copied().unwrap_or(0)
    }

    /// P1 server scaling: current epoch of one network's heartbeat-sourced
    /// SSH alias inputs.
    pub fn ssh_inputs_epoch(&self, network_id: &str) -> u64 {
        self.ssh_inputs_epochs.get(network_id).copied().unwrap_or(0)
    }

    /// Bump a network's plan epoch (called after any direct in-place mutation
    /// that may affect `build_device_plan`, e.g. route/alias status settle).
    pub fn bump_network_epoch(&mut self, network_id: &str) {
        let epoch = self
            .network_epochs
            .entry(network_id.to_string())
            .or_default();
        *epoch = epoch.saturating_add(1);
    }

    /// Bump one network's heartbeat-sourced SSH alias inputs epoch.
    pub fn bump_ssh_inputs_epoch(&mut self, network_id: &str) {
        let epoch = self
            .ssh_inputs_epochs
            .entry(network_id.to_string())
            .or_default();
        *epoch = epoch.saturating_add(1);
    }

    /// P1 server scaling / network-scoped mutation: merge **only**
    /// `network_id`'s slice from a staged COW copy into the live state.
    ///
    /// Concurrent commits to *other* networks are never overwritten (unlike
    /// `*mesh = staged`, which lost updates whenever two networks committed in
    /// parallel), and global monotonic sequences only advance (`max`).
    /// Advances `network_id`'s plan epoch on every merge.
    pub fn merge_network_from(&mut self, network_id: &str, staged: &MeshState) {
        self.merge_network_slice(network_id, staged);
        self.bump_network_epoch(network_id);
    }

    /// Merge `network_id`'s slice **without** advancing `network_epoch` — used
    /// by COW mutations that cannot change any device dataplane/SSH plan
    /// (tasks, invites, bootstrap tokens, publish probe health, routine
    /// heartbeats), so they never evict hot `DevicePlanCache` entries.
    /// `ssh_inputs_epochs` still advances monotonically (`max`) so a heartbeat
    /// that changed LAN/underlay/hostname inputs still invalidates SSH plans.
    pub fn merge_network_slice(&mut self, network_id: &str, staged: &MeshState) {
        let nid = meshlet_domain::NetworkId(network_id.to_string());
        if let Some(row) = staged.networks.get(network_id) {
            self.networks.insert(network_id.to_string(), row.clone());
        }
        if let Some(ipam) = staged.ipams.get(network_id) {
            self.ipams.insert(network_id.to_string(), ipam.clone());
        }
        let devices: Vec<Device> = staged
            .registry
            .devices()
            .iter()
            .filter(|d| d.network_id == nid)
            .cloned()
            .collect();
        let registrations: Vec<DeviceRegistration> = staged
            .registry
            .registrations()
            .iter()
            .filter(|r| r.network_id == nid)
            .cloned()
            .collect();
        self.registry.replace_network(&nid, devices, registrations);
        match staged.lan_routes.get(network_id) {
            Some(routes) => {
                self.lan_routes
                    .insert(network_id.to_string(), routes.clone());
            }
            None => {
                self.lan_routes.remove(network_id);
            }
        }
        match staged.aliases.get(network_id) {
            Some(aliases) => {
                self.aliases.insert(network_id.to_string(), aliases.clone());
            }
            None => {
                self.aliases.remove(network_id);
            }
        }
        match staged.publishes.get(network_id) {
            Some(catalog) => {
                self.publishes
                    .insert(network_id.to_string(), catalog.clone());
            }
            None => {
                self.publishes.remove(network_id);
            }
        }
        match staged.segments.get(network_id) {
            Some(segments) => {
                self.segments
                    .insert(network_id.to_string(), segments.clone());
            }
            None => {
                self.segments.remove(network_id);
            }
        }
        match staged.grants.get(network_id) {
            Some(grants) => {
                self.grants.insert(network_id.to_string(), grants.clone());
            }
            None => {
                self.grants.remove(network_id);
            }
        }
        self.ledger.restore(staged.ledger.revisions(&nid).to_vec());
        match staged.deployments.get(network_id) {
            Some(deployment) => {
                self.deployments
                    .insert(network_id.to_string(), deployment.clone());
            }
            None => {
                self.deployments.remove(network_id);
            }
        }
        match staged.relays.get(network_id) {
            Some(relays) => {
                self.relays.insert(network_id.to_string(), relays.clone());
            }
            None => {
                self.relays.remove(network_id);
            }
        }
        match staged.home_relays.get(network_id) {
            Some(home) => {
                self.home_relays
                    .insert(network_id.to_string(), home.clone());
            }
            None => {
                self.home_relays.remove(network_id);
            }
        }
        let staged_relay_ids: std::collections::HashSet<&str> = staged
            .relays(network_id)
            .iter()
            .map(|r| r.id.as_str())
            .collect();
        let live_relay_ids: std::collections::HashSet<String> = self
            .relays(network_id)
            .iter()
            .map(|r| r.id.clone())
            .collect();
        self.relay_ingress_keys.retain(|rid, _| {
            !live_relay_ids.contains(rid) || staged_relay_ids.contains(rid.as_str())
        });
        for rid in &staged_relay_ids {
            if let Some(key) = staged.relay_ingress_key(rid) {
                self.relay_ingress_keys
                    .insert((*rid).to_string(), key.to_string());
            }
        }
        let staged_device_ids: std::collections::HashSet<&DeviceId> = staged
            .registry
            .devices()
            .iter()
            .filter(|d| d.network_id == nid)
            .map(|d| &d.id)
            .collect();
        self.direct_states.retain(|id, _| {
            !staged_device_ids.contains(id)
                && self
                    .registry
                    .find_by_id(id)
                    .is_none_or(|d| d.network_id != nid)
        });
        for (id, direct) in &staged.direct_states {
            if staged_device_ids.contains(id) {
                self.direct_states.insert(id.clone(), direct.clone());
            }
        }
        self.device_hostnames.retain(|id, _| {
            self.registry
                .find_by_id(id)
                .is_none_or(|d| d.network_id != nid)
        });
        for (id, hostname) in &staged.device_hostnames {
            if staged_device_ids.contains(id) {
                self.device_hostnames.insert(id.clone(), hostname.clone());
            }
        }
        self.device_versions.retain(|id, _| {
            self.registry
                .find_by_id(id)
                .is_none_or(|d| d.network_id != nid)
        });
        for (id, version) in &staged.device_versions {
            if staged_device_ids.contains(id) {
                self.device_versions.insert(id.clone(), version.clone());
            }
        }
        self.device_host_info.retain(|id, _| {
            self.registry
                .find_by_id(id)
                .is_none_or(|d| d.network_id != nid)
        });
        for (id, info) in &staged.device_host_info {
            if staged_device_ids.contains(id) {
                self.device_host_info.insert(id.clone(), info.clone());
            }
        }
        self.diagnostics.retain(|id, _| {
            self.registry
                .find_by_id(id)
                .is_none_or(|d| d.network_id != nid)
        });
        for (id, diag) in &staged.diagnostics {
            if staged_device_ids.contains(id) {
                self.diagnostics.insert(id.clone(), diag.clone());
            }
        }
        self.tasks.retain(|_, record| record.network_id != nid);
        for (id, record) in &staged.tasks {
            if record.network_id == nid {
                self.tasks.insert(id.clone(), record.clone());
            }
        }
        // Monotonic merge of redemption/revocation state (enroll COW commits
        // `invite.used_count`; create-network COW must never roll it back).
        // `max(used_count)` and `or(revoked_at)` are commutative & idempotent,
        // so concurrent commits in either order converge to the same state.
        for (hash, invite) in &staged.invites {
            if invite.network_id != nid {
                continue;
            }
            match self.invites.get_mut(hash) {
                Some(existing) => {
                    existing.used_count = existing.used_count.max(invite.used_count);
                    if existing.revoked_at.is_none() {
                        existing.revoked_at = invite.revoked_at.clone();
                    }
                }
                None => {
                    self.invites.insert(hash.clone(), invite.clone());
                }
            }
        }
        for (hash, token) in &staged.bootstrap_tokens {
            if token.network_id != nid {
                continue;
            }
            match self.bootstrap_tokens.get_mut(hash) {
                Some(existing) => {
                    existing.used_count = existing.used_count.max(token.used_count);
                    if existing.revoked_at.is_none() {
                        existing.revoked_at = token.revoked_at.clone();
                    }
                }
                None => {
                    self.bootstrap_tokens.insert(hash.clone(), token.clone());
                }
            }
        }
        self.route_seq = self.route_seq.max(staged.route_seq);
        self.publish_seq = self.publish_seq.max(staged.publish_seq);
        self.bootstrap_seq = self.bootstrap_seq.max(staged.bootstrap_seq);
        self.registration_seq = self.registration_seq.max(staged.registration_seq);
        self.task_seq = self.task_seq.max(staged.task_seq);
        self.invite_seq = self.invite_seq.max(staged.invite_seq);
        if let Some(&staged_ssh_epoch) = staged.ssh_inputs_epochs.get(network_id) {
            let slot = self
                .ssh_inputs_epochs
                .entry(network_id.to_string())
                .or_default();
            *slot = (*slot).max(staged_ssh_epoch);
        }
    }

    pub fn network(&self, id: &str) -> Result<&Network, ServiceError> {
        self.networks
            .get(id)
            .ok_or_else(|| ServiceError::NetworkNotFound(id.to_string()))
    }

    // -- Persistence support (§17.3) -------------------------------------------
    // Write path: after the handler finishes the state change inside the lock,
    // these read-only accessors extract the rows that need persisting (cloned),
    // and SQLite is written outside the lock. Startup path: `restore_*` pours
    // the DB rows back into state.

    /// Network row (shared by persistence/rebuild; returns `None` when absent).
    pub fn network_row(&self, id: &str) -> Option<&Network> {
        self.networks.get(id)
    }

    /// Network hub address (the first IPAM address; used for dataplane wiring, returns `None` when absent).
    pub fn hub_address(&self, id: &str) -> Option<std::net::Ipv4Addr> {
        self.ipams.get(id).map(|ipam| ipam.hub_address())
    }

    /// Invite row (located by token digest; enroll writes `used_count` back through it after redemption).
    pub fn invite_by_hash(&self, token_hash: &str) -> Option<&Invite> {
        self.invites.get(token_hash)
    }

    /// All invites (startup rebuild).
    pub fn invites(&self) -> impl Iterator<Item = &Invite> {
        self.invites.values()
    }

    /// Current invite id sequence (persisted to `mesh_meta.invite_seq`; never
    /// resets to zero and never reissues numbers across restarts).
    pub fn invite_seq(&self) -> u64 {
        self.invite_seq
    }

    pub(crate) fn set_invite_seq(&mut self, seq: u64) {
        self.invite_seq = seq;
    }

    /// Current route id sequence (persisted to `mesh_meta`; never resets to zero and never reissues numbers across restarts).
    pub fn route_seq(&self) -> u64 {
        self.route_seq
    }

    /// Current publish object id sequence (persisted to `mesh_meta`; never resets to zero and never reissues numbers across restarts).
    pub fn publish_seq(&self) -> u64 {
        self.publish_seq
    }

    /// Current task id sequence (persisted to `mesh_meta.task_seq`; never resets to zero and never reissues numbers across restarts).
    pub(crate) fn task_seq(&self) -> u64 {
        self.task_seq
    }

    pub(crate) fn set_task_seq(&mut self, seq: u64) {
        self.task_seq = seq;
    }

    pub fn set_publish_seq(&mut self, seq: u64) {
        self.publish_seq = seq;
    }

    /// Current bootstrap token sequence (persisted to `mesh_meta`).
    pub fn bootstrap_seq(&self) -> u64 {
        self.bootstrap_seq
    }

    pub(crate) fn set_bootstrap_seq(&mut self, seq: u64) {
        self.bootstrap_seq = seq;
    }

    /// Current registration request sequence (persisted to `mesh_meta`).
    pub fn registration_seq(&self) -> u64 {
        self.registration_seq
    }

    pub(crate) fn set_registration_seq(&mut self, seq: u64) {
        self.registration_seq = seq;
    }

    pub(crate) fn registration_count(&self) -> usize {
        self.registry.registrations().len()
    }

    pub(crate) fn segment_count(&self) -> usize {
        self.segments.values().map(Vec::len).sum()
    }

    pub fn segments(&self, network_id: &str) -> &[Segment] {
        self.segments
            .get(network_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn segment_grants(&self, network_id: &str) -> &[SegmentGrant] {
        self.grants
            .get(network_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub(crate) fn segment_grant_count(&self) -> usize {
        self.grants.values().map(Vec::len).sum()
    }

    /// Startup rebuild: pour back one pending registration request (it does not enter IPAM or the desired config).
    pub(crate) fn restore_registration(
        &mut self,
        r: DeviceRegistration,
    ) -> Result<(), ServiceError> {
        self.registry
            .add_registration(r)
            .map_err(ServiceError::from)
    }

    /// Startup rebuild (§17.3): pour back one network and its IPAM (the hub is
    /// recomputed and addresses are kept one by one — a revoked device's virtual
    /// IP still occupies its slot, matching runtime semantics).
    pub fn restore_network(&mut self, network: Network) -> Result<(), ServiceError> {
        let hub = network
            .overlay_cidr
            .iter_usable()
            .next()
            .expect("overlay has at least one usable address");
        let ipam = Ipam::new(network.overlay_cidr, hub)
            .map_err(|e| ServiceError::Internal(e.to_string()))?;
        let id = network.id.to_string();
        self.networks.insert(id.clone(), network);
        self.ipams.insert(id, ipam);
        Ok(())
    }

    /// Startup rebuild: pour back one device (IPAM keeps its virtual IP; the registry dedupes as usual).
    pub fn restore_device(&mut self, device: Device) -> Result<(), ServiceError> {
        let segments = self
            .segments
            .get(&device.network_id.to_string())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let network = self
            .networks
            .get(&device.network_id.to_string())
            .ok_or_else(|| ServiceError::Internal("network missing for device restore".into()))?;
        meshlet_domain::validate_device_segment(
            device.virtual_ipv4,
            &device.network_id,
            &device.segment_id,
            network.overlay_cidr,
            segments,
        )
        .map_err(|e| ServiceError::Internal(e.to_string()))?;
        let ipam = self
            .ipams
            .get_mut(&device.network_id.to_string())
            .ok_or_else(|| ServiceError::Internal("ipam missing for restore".to_string()))?;
        ipam.allocate_specific(device.virtual_ipv4)
            .map_err(|e| ServiceError::Internal(e.to_string()))?;
        self.registry.add(device).map_err(ServiceError::from)
    }

    /// Startup rebuild: pour back one LAN route.
    pub fn restore_route(&mut self, route: LanRoute) {
        self.lan_routes
            .entry(route.network_id.to_string())
            .or_default()
            .push(route);
    }

    /// Startup rebuild: pour back one Alias mapping.
    pub fn restore_alias(&mut self, alias: AliasMapping) {
        self.aliases
            .entry(alias.network_id.to_string())
            .or_default()
            .push(alias);
    }

    pub fn restore_segment(&mut self, segment: Segment) -> Result<(), ServiceError> {
        let network = self
            .networks
            .get(&segment.network_id.to_string())
            .ok_or_else(|| ServiceError::Internal("network missing for segment restore".into()))?;
        segment
            .validate_cidr(network.overlay_cidr)
            .map_err(|e| ServiceError::Internal(e.to_string()))?;
        self.segments
            .entry(segment.network_id.to_string())
            .or_default()
            .push(segment);
        Ok(())
    }

    pub fn restore_segment_grant(&mut self, grant: SegmentGrant) -> Result<(), ServiceError> {
        let segments = self
            .segments
            .get(&grant.network_id.to_string())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if !segments
            .iter()
            .any(|segment| segment.id == grant.source_segment_id)
            || !segments
                .iter()
                .any(|segment| segment.id == grant.destination_segment_id)
        {
            return Err(ServiceError::Internal(
                "segment grant references an unknown segment".into(),
            ));
        }
        self.grants
            .entry(grant.network_id.to_string())
            .or_default()
            .push(grant);
        Ok(())
    }

    /// Startup rebuild: pour back one invite (digest indexed; revoked/exhausted state is preserved as usual).
    pub(crate) fn restore_invite(&mut self, invite: Invite) {
        self.invites.insert(invite.token_hash.clone(), invite);
    }

    /// ADR-018: registered relays of `network_id` (empty when none registered —
    /// the legacy single-hub case).
    pub fn relays(&self, network_id: &str) -> &[meshlet_domain::networking::relay::RelayNode] {
        self.relays
            .get(network_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// ADR-018: sticky home/backup relay assignment of one device, if assigned.
    pub fn home_relay_for(
        &self,
        network_id: &str,
        device_id: &str,
    ) -> Option<&meshlet_domain::networking::relay::HomeRelayAssignment> {
        self.home_relays
            .get(network_id)
            .and_then(|m| m.get(device_id))
    }

    /// ADR-018 startup rebuild: pour back one relay (replacing any prior row
    /// with the same id; boot does not bump the plan epoch).
    pub fn restore_relay(&mut self, relay: meshlet_domain::networking::relay::RelayNode) {
        let list = self.relays.entry(relay.network_id.clone()).or_default();
        if let Some(existing) = list.iter_mut().find(|r| r.id == relay.id) {
            *existing = relay;
        } else {
            list.push(relay);
        }
    }

    /// ADR-018 §6.2: TLS-443 path-ticket HMAC key of `relay_id`, if provisioned.
    pub fn relay_ingress_key(&self, relay_id: &str) -> Option<&str> {
        self.relay_ingress_keys.get(relay_id).map(String::as_str)
    }

    /// ADR-018 §6.2 startup rebuild / create: record a relay's ingress HMAC key.
    pub fn restore_relay_ingress_key(&mut self, relay_id: &str, key_hex: &str) {
        self.relay_ingress_keys
            .insert(relay_id.to_string(), key_hex.to_string());
    }

    /// ADR-018 startup rebuild: pour back one sticky home-relay assignment.
    pub fn restore_home_relay(
        &mut self,
        network_id: &str,
        assignment: meshlet_domain::networking::relay::HomeRelayAssignment,
    ) {
        self.home_relays
            .entry(network_id.to_string())
            .or_default()
            .insert(assignment.device_id.clone(), assignment);
    }

    /// Startup rebuild: restore the route id sequence (deleted ids are never reused).
    pub(crate) fn set_route_seq(&mut self, seq: u64) {
        self.route_seq = seq;
    }

    // -- Startup summary counts (for BootState logging / test assertions) ------

    pub fn network_count(&self) -> usize {
        self.networks.len()
    }

    pub(crate) fn device_count(&self) -> usize {
        self.registry.devices().len()
    }

    pub(crate) fn route_count(&self) -> usize {
        self.lan_routes.values().map(Vec::len).sum()
    }

    pub(crate) fn alias_count(&self) -> usize {
        self.aliases.values().map(Vec::len).sum()
    }

    /// For startup rebuild: every registered route id (used to detect orphan Alias rows).
    pub(crate) fn bound_route_ids(&self) -> std::collections::HashSet<String> {
        self.lan_routes
            .values()
            .flat_map(|rs| rs.iter().map(|r| r.id.to_string()))
            .collect()
    }

    pub(crate) fn invite_count(&self) -> usize {
        self.invites.len()
    }

    pub(crate) fn revision_count(&self) -> usize {
        self.networks
            .keys()
            .map(|id| {
                self.ledger
                    .revisions(&meshlet_domain::NetworkId(id.clone()))
                    .len()
            })
            .sum()
    }
}

/// Network existence check (for reuse by other modules; a missing network → 404).
pub fn require_network(state: &MeshState, network_id: &str) -> Result<(), ServiceError> {
    state.network(network_id).map(|_| ())
}

/// Result of settling desired-item status: the route/mapping ids whose status
/// **changed**, together with the new status (for persistence).
#[derive(Debug, Default, Clone)]
pub struct DesiredStateSettle {
    pub routes: Vec<(String, DesiredStateStatus)>,
    pub aliases: Vec<(String, DesiredStateStatus)>,
}

/// Converge the outcome of one apply / rollback into each desired item's
/// `status` (the route/mapping layer mirror of §10.1's "writing to the DB is
/// not the same as being in effect").
///
/// - `applied = true` (the backend successfully pushed the config into the
///   kernel): routes whose gateway device is Active move to `Applied`, and the
///   aliases bound to them move to `Applied` in step — only now are these
///   prefixes genuinely usable by the agent dataplane
///   ([`meshlet_domain::peer_routes`] adopts only `Applied`);
/// - The gateway device is not Active (no peer to send to), or the apply failed
///   / was rolled back: move to `Failed` — the failure stays visible, and the
///   agent plan drops these prefixes, so it does not keep forwarding under a
///   config that never took effect;
/// - Unchanged status is not reported (an idempotent replay produces no
///   pointless writes to the DB).
pub fn settle_desired_state(
    state: &mut MeshState,
    network_id: &str,
    applied: bool,
) -> DesiredStateSettle {
    settle_desired_with_status(
        state,
        network_id,
        if applied {
            DesiredStateStatus::Applied
        } else {
            DesiredStateStatus::Failed
        },
    )
}

pub fn settle_desired_with_status(
    state: &mut MeshState,
    network_id: &str,
    status: DesiredStateStatus,
) -> DesiredStateSettle {
    let mut settle = DesiredStateSettle::default();
    // First compute each route's gateway availability and target status under an immutable borrow, then write everything back in one pass.
    let wanted: Vec<(String, bool, DesiredStateStatus)> = state
        .lan_routes
        .get(network_id)
        .map(|routes| {
            routes
                .iter()
                .map(|r| {
                    let gateway_ready = state
                        .registry
                        .find_by_id(&r.gateway_device_id)
                        .map(|d| d.is_active())
                        .unwrap_or(false);
                    let want = if gateway_ready {
                        status
                    } else {
                        DesiredStateStatus::Failed
                    };
                    (r.id.to_string(), r.status == want, want)
                })
                .collect()
        })
        .unwrap_or_default();
    if let Some(routes) = state.lan_routes.get_mut(network_id) {
        for (id, _, want) in &wanted {
            if let Some(route) = routes.iter_mut().find(|r| r.id.to_string() == *id) {
                if route.status != *want {
                    route.status = *want;
                    settle.routes.push((id.clone(), *want));
                }
            }
        }
    }
    // An Alias follows its bound route: if the route is in effect the mapping is in effect, otherwise the mapping is `Failed` (the translation was never pushed).
    let route_status: HashMap<String, DesiredStateStatus> = state
        .lan_routes
        .get(network_id)
        .map(|routes| {
            routes
                .iter()
                .map(|r| (r.id.to_string(), r.status))
                .collect()
        })
        .unwrap_or_default();
    if let Some(aliases) = state.aliases.get_mut(network_id) {
        for alias in aliases.iter_mut() {
            let want = match route_status.get(&alias.lan_route_id.to_string()) {
                Some(status) => *status,
                _ => DesiredStateStatus::Failed,
            };
            if alias.status != want {
                alias.status = want;
                settle.aliases.push((alias.id.to_string(), want));
            }
        }
    }
    if !settle.routes.is_empty() || !settle.aliases.is_empty() {
        state.bump_network_epoch(network_id);
    }
    settle
}

impl Default for MeshState {
    fn default() -> Self {
        Self::new(meshlet_domain::PresenceThresholds::default())
    }
}
