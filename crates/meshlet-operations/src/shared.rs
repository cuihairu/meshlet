//! Shared service-layer state handle and time helpers (P1 server scaling).
//!
//! Replaces the single global `Arc<Mutex<MeshState>>` + global `persist` mutex:
//! - **Snapshot reads**: [`SharedState::snapshot`] clones an `Arc<MeshState>`
//!   under a nanosecond read lock and releases it immediately — plan building,
//!   JSON serialization and hashing run *outside* the lock, and readers never
//!   block writers or other readers.
//! - **Network-scoped writes**: [`SharedState::network_write_lock`] serializes
//!   the COW mutation + SQLite commit of *one* network, so different networks
//!   persist concurrently instead of queuing behind one global `persist` lock.
//! - **Lossless COW commit**: [`SharedState::commit_network`] merges only that
//!   network's slice (advancing its plan epoch) instead of overwriting the
//!   whole `MeshState` (which lost concurrent updates from other networks).
//! - **Compatibility**: [`SharedState::lock`] keeps the legacy `.lock().unwrap()`
//!   call shape working for short in-memory reads/updates during the migration.

use std::collections::HashMap;
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Mutex, RwLock, RwLockWriteGuard};

use crate::state::MeshState;

pub fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

pub fn now_unix() -> i64 {
    chrono::Utc::now().timestamp()
}

struct SharedInner {
    state: RwLock<Arc<MeshState>>,
    /// Per-network async write + persist serialization gate (replaces the
    /// single global `AppState.persist` mutex for network-scoped mutations).
    network_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Global mutation gate for cross-network operations (create/delete
    /// network, cross-network prefix checks + global sequence allocation).
    global_write: Arc<tokio::sync::Mutex<()>>,
    /// High-water marks for globally-unique id sequences (`rt-N`, `al-N`,
    /// `seg-*-N`, `sg-N`, `pf/hr/pb/dn-N`, `bt-N`, `dev-reg-N`, `task-N`, `inv-N`).
    /// Under sharded writes two networks stage COW copies concurrently; each
    /// [`SharedState::stage_cow`] tracks the in-flight base so two networks
    /// never mint the same primary key. Aborted stages (validation error /
    /// early return) release their base on drop — sequential writes keep
    /// exact contiguous ids (`rt-1`, `al-2`), and committed ids are never reused.
    sequences: Mutex<GlobalSequences>,
}

const SEQUENCE_SLOTS: usize = 6;

#[derive(Default)]
struct GlobalSequences {
    committed: [u64; SEQUENCE_SLOTS],
    /// In-flight COW bases **per counter slot** (refcounted; each base spans
    /// up to `ROUTE_MAX_ALLOC` ids for slot 0, 1 id for slots 1..=5). The six counters own disjoint id prefixes
    /// (`rt/al/seg/sg`, `pf/hr/pb/dn`, `bt`, `dev-reg`, `task`, `inv`), so
    /// reserving a route id must never inflate `publish_seq` / `invite_seq` etc.
    in_flight: [HashMap<u64, usize>; SEQUENCE_SLOTS],
}

/// Per-slot high-water marks of `state` (never collapse distinct counters to a
/// single global `max`, which would inflate lower counters on startup/reload).
fn sequence_slots(state: &MeshState) -> [u64; SEQUENCE_SLOTS] {
    [
        state.route_seq(),
        state.publish_seq(),
        state.bootstrap_seq(),
        state.registration_seq(),
        state.task_seq(),
        state.invite_seq(),
    ]
}

/// Max ids one COW mutation can allocate in `route_seq` (`create_host_forward`
/// allocates 2: `rt-{seq+1}` + `al-{seq+2}`). Every other counter allocates at
/// most 1 id per mutation, so concurrent writers of those counters stay
/// contiguous (`inv-1..inv-N`) instead of skipping odd numbers.
const ROUTE_MAX_ALLOC: u64 = 2;

impl GlobalSequences {
    fn next_base(&self, slot: usize) -> u64 {
        let span = if slot == 0 { ROUTE_MAX_ALLOC } else { 1 };
        let mut base = self.committed[slot];
        for &start in self.in_flight[slot].keys() {
            base = base.max(start.saturating_add(span));
        }
        base
    }

    fn release(&mut self, bases: &[u64; SEQUENCE_SLOTS]) {
        for (slot, &base) in bases.iter().enumerate() {
            if let Some(count) = self.in_flight[slot].get_mut(&base) {
                *count -= 1;
                if *count == 0 {
                    self.in_flight[slot].remove(&base);
                }
            }
        }
    }
}

/// Cheap-clone shared handle to the mesh state (replaces `Arc<Mutex<MeshState>>`).
#[derive(Clone)]
pub struct SharedState {
    inner: Arc<SharedInner>,
}

impl std::fmt::Debug for SharedState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedState")
            .field("networks", &self.snapshot().network_count())
            .finish()
    }
}

impl Default for SharedState {
    fn default() -> Self {
        Self::new(MeshState::default())
    }
}

impl SharedState {
    pub fn new(initial: MeshState) -> Self {
        let committed = sequence_slots(&initial);
        Self {
            inner: Arc::new(SharedInner {
                state: RwLock::new(Arc::new(initial)),
                network_locks: Mutex::new(HashMap::new()),
                global_write: Arc::new(tokio::sync::Mutex::new(())),
                sequences: Mutex::new(GlobalSequences {
                    committed,
                    in_flight: Default::default(),
                }),
            }),
        }
    }

    /// Snapshot `MeshState` for a COW mutation with a **collision-free global
    /// id base** reserved (see [`GlobalSequences`]). Dropping the returned
    /// [`CowStage`] without calling [`Self::commit_network`] releases the
    /// reservation (e.g. validation failure → zero id gap).
    pub fn stage_cow(&self) -> CowStage {
        let mut staged = (*self.snapshot()).clone();
        let bases = {
            let mut seqs = self
                .inner
                .sequences
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut bases = [0u64; SEQUENCE_SLOTS];
            for (slot, base) in bases.iter_mut().enumerate() {
                *base = seqs.next_base(slot);
                *seqs.in_flight[slot].entry(*base).or_default() += 1;
            }
            bases
        };
        staged.set_route_seq(bases[0]);
        staged.set_publish_seq(bases[1]);
        staged.set_bootstrap_seq(bases[2]);
        staged.set_registration_seq(bases[3]);
        staged.set_task_seq(bases[4]);
        staged.set_invite_seq(bases[5]);
        CowStage {
            mesh: staged,
            shared: self.clone(),
            bases,
            committed: std::cell::Cell::new(false),
        }
    }

    /// Read-only point-in-time snapshot: clones the `Arc` under a short read
    /// lock. Hold this instead of a lock guard while building plans or hashing.
    pub fn snapshot(&self) -> Arc<MeshState> {
        Arc::clone(&self.inner.state.read().unwrap_or_else(|e| e.into_inner()))
    }

    /// Per-network write + persist lock: callers acquire this BEFORE taking a
    /// snapshot / staging a mutation and hold it until the DB commit and
    /// [`Self::commit_network`] finish. Two different networks never share a
    /// gate; two writers of the SAME network are strictly serialized.
    pub fn network_write_lock(&self, network_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self
            .inner
            .network_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            locks
                .entry(network_id.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    /// Global write gate for cross-network mutations (e.g. `create_network`).
    pub fn global_write_lock(&self) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(&self.inner.global_write)
    }

    /// Commit a COW-staged mutation for ONE network: merges only `network_id`'s
    /// slice from `staged` into the live state and advances its plan epoch.
    /// Concurrent commits to other networks are preserved.
    pub fn commit_network(&self, network_id: &str, staged: &CowStage) {
        self.commit_network_inner(network_id, staged, true);
    }

    /// Commit a COW-staged mutation that cannot alter any device plan (tasks,
    /// invites, bootstrap tokens, publish probe health, routine heartbeats):
    /// merges the network slice and any `ssh_inputs_epochs` advance without
    /// bumping `network_epoch`, keeping hot `DevicePlanCache` entries valid.
    pub fn commit_network_preserving_epoch(&self, network_id: &str, staged: &CowStage) {
        self.commit_network_inner(network_id, staged, false);
    }

    fn commit_network_inner(&self, network_id: &str, staged: &CowStage, bump_plan_epoch: bool) {
        {
            let mut guard = self.inner.state.write().unwrap_or_else(|e| e.into_inner());
            let live = Arc::make_mut(&mut guard);
            if bump_plan_epoch {
                live.merge_network_from(network_id, &staged.mesh);
            } else {
                live.merge_network_slice(network_id, &staged.mesh);
            }
        }
        let mut seqs = self
            .inner
            .sequences
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let after = sequence_slots(&staged.mesh);
        for (slot, (used, base)) in seqs
            .committed
            .iter_mut()
            .zip(after.into_iter().zip(staged.bases))
        {
            // Only advance the high-water mark when THIS mutation actually
            // consumed an id in `slot` (`used > base`). `stage_cow` pre-sets
            // every slot to its reserved base; committing an unrelated write
            // (e.g. a task staged while invites are in flight) must not commit
            // another writer's uncommitted reservation and punch id gaps.
            if used > base {
                *slot = (*slot).max(used);
            }
        }
        seqs.release(&staged.bases);
        staged.committed.set(true);
    }

    /// Compatibility guard for legacy `.mesh.lock().unwrap()` call sites.
    /// Prefer [`Self::snapshot`] (read-only) or [`Self::commit_network`]
    /// (network-scoped write) in new code.
    pub fn lock(&self) -> MeshWriteGuard<'_> {
        MeshWriteGuard {
            guard: self.inner.state.write().unwrap_or_else(|e| e.into_inner()),
            shared: self.clone(),
        }
    }
}

/// Write guard returned by [`SharedState::lock`]. Exposes `.unwrap()` as an
/// identity method so existing `state.mesh.lock().unwrap()` code keeps working.
pub struct MeshWriteGuard<'a> {
    guard: RwLockWriteGuard<'a, Arc<MeshState>>,
    shared: SharedState,
}

impl MeshWriteGuard<'_> {
    /// Compatibility shim for the old `Mutex::lock().unwrap()` idiom.
    pub fn unwrap(self) -> Self {
        self
    }

    /// Replace the whole state (e.g. hub-restart reload from SQLite) and
    /// resynchronize global sequence high-water marks from the reloaded state.
    pub fn replace_all(&mut self, staged: MeshState) {
        let committed = sequence_slots(&staged);
        *Arc::make_mut(&mut self.guard) = staged;
        let mut seqs = self
            .shared
            .inner
            .sequences
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        seqs.committed = committed;
        for inflight in &mut seqs.in_flight {
            inflight.clear();
        }
    }
}

/// RAII COW staging handle returned by [`SharedState::stage_cow`]. Derefs to
/// [`MeshState`] so `create_route(&mut staged, ...)` and
/// `commit_network(&net, &staged)` work unchanged; releases the id reservation
/// on drop if never committed.
pub struct CowStage {
    mesh: MeshState,
    shared: SharedState,
    bases: [u64; SEQUENCE_SLOTS],
    committed: std::cell::Cell<bool>,
}

impl Deref for CowStage {
    type Target = MeshState;

    fn deref(&self) -> &MeshState {
        &self.mesh
    }
}

impl DerefMut for CowStage {
    fn deref_mut(&mut self) -> &mut MeshState {
        &mut self.mesh
    }
}

impl Drop for CowStage {
    fn drop(&mut self) {
        if !self.committed.get() {
            let mut seqs = self
                .shared
                .inner
                .sequences
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            seqs.release(&self.bases);
        }
    }
}

impl Deref for MeshWriteGuard<'_> {
    type Target = MeshState;

    fn deref(&self) -> &MeshState {
        &self.guard
    }
}

impl DerefMut for MeshWriteGuard<'_> {
    fn deref_mut(&mut self) -> &mut MeshState {
        Arc::make_mut(&mut self.guard)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshots_are_isolated_and_commit_network_preserves_other_networks() {
        let shared = SharedState::default();
        {
            let mut mesh = shared.lock().unwrap();
            mesh.restore_network(meshlet_domain::Network::new(
                meshlet_domain::NetworkId("net-a".into()),
                "a",
                "10.10.0.0/24".parse().unwrap(),
                "2026-12-17T00:00:00Z".into(),
            ))
            .unwrap();
            mesh.restore_network(meshlet_domain::Network::new(
                meshlet_domain::NetworkId("net-b".into()),
                "b",
                "10.20.0.0/24".parse().unwrap(),
                "2026-12-17T00:00:00Z".into(),
            ))
            .unwrap();
        }
        let epoch_a0 = shared.snapshot().network_epoch("net-a");

        // Two writers stage from the SAME old snapshot concurrently.
        let mut stage_a = shared.stage_cow();
        let stage_b = shared.stage_cow();
        stage_a.bump_network_epoch("net-a"); // marker via direct helper
        let e_a1 = stage_a.network_epoch("net-a");
        assert!(e_a1 > epoch_a0);
        // Commit A then B: B's staged copy still carries epoch 0 for net-a,
        // but commit_network("net-b", ...) must NOT roll back net-a's commit.
        shared.commit_network("net-b", &stage_b);
        let after_b = shared.snapshot();
        assert_eq!(after_b.network_epoch("net-a"), 0);
        // Commit A after B: net-b's commit must still exist.
        shared.commit_network("net-a", &stage_a);
        let after_a = shared.snapshot();
        assert_eq!(after_a.network_epoch("net-a"), e_a1);
        assert!(after_a.network_row("net-b").is_some());
        assert!(after_a.network_row("net-a").is_some());
    }

    #[test]
    fn commit_network_merges_invite_redemption_monotonically() {
        let shared = SharedState::default();
        let invite = meshlet_domain::Invite::new(
            meshlet_domain::InviteId("inv-1".into()),
            meshlet_domain::NetworkId("net-a".into()),
            "raw-token",
            None,
            1,
            "2026-12-17T00:00:00Z".into(),
        );
        {
            let mut mesh = shared.lock().unwrap();
            mesh.restore_network(meshlet_domain::Network::new(
                meshlet_domain::NetworkId("net-a".into()),
                "a",
                "10.10.0.0/24".parse().unwrap(),
                "2026-12-17T00:00:00Z".into(),
            ))
            .unwrap();
            mesh.restore_invite(invite.clone());
        }
        // Staged enroll copy redeems the invite (used_count 0 → 1).
        let mut enroll_staged = shared.stage_cow();
        enroll_staged
            .invites
            .get_mut(&invite.token_hash)
            .unwrap()
            .used_count = 1;
        // Meanwhile another writer revokes the invite on live state.
        {
            let mut live = shared.lock().unwrap();
            live.invites.get_mut(&invite.token_hash).unwrap().revoked_at =
                Some("2026-12-17T01:00:00Z".into());
        }
        shared.commit_network("net-a", &enroll_staged);
        let merged = shared.snapshot();
        let got = merged.invites.get(&invite.token_hash).unwrap();
        assert_eq!(got.used_count, 1, "redemption from staged copy preserved");
        assert_eq!(
            got.revoked_at.as_deref(),
            Some("2026-12-17T01:00:00Z"),
            "concurrent revocation never rolled back"
        );
    }

    #[test]
    fn commit_network_preserving_epoch_keeps_plan_epoch_but_merges_ssh_epoch() {
        let shared = SharedState::default();
        {
            let mut mesh = shared.lock().unwrap();
            crate::operations::create_network(
                &mut mesh,
                crate::views::CreateNetworkRequest {
                    name: "a".into(),
                    overlay_cidr: "10.10.0.0/24".into(),
                    full_tunnel: false,
                },
            )
            .unwrap();
            mesh.restore_device(meshlet_domain::Device {
                id: meshlet_domain::DeviceId("dev-1".into()),
                network_id: meshlet_domain::NetworkId("net-1".into()),
                segment_id: meshlet_domain::default_segment_id(&meshlet_domain::NetworkId(
                    "net-1".into(),
                )),
                name: "spoke".into(),
                virtual_ipv4: "10.10.0.2".parse().unwrap(),
                public_key: "pub".into(),
                platform: meshlet_domain::Platform::Linux,
                status: meshlet_domain::DeviceStatus::Active,
                last_seen_at: None,
                last_handshake_at: None,
                last_report_at: None,
                dataplane_evidence: None,
                created_at: "2026-12-17T00:00:00Z".into(),
                approved_at: None,
                revoked_at: None,
                labels: Default::default(),
            })
            .unwrap();
        }
        let epoch0 = shared.snapshot().network_epoch("net-1");
        let ssh0 = shared.snapshot().ssh_inputs_epoch("net-1");

        let mut staged = shared.stage_cow();
        crate::operations::record_device_hostname(
            &mut staged,
            &meshlet_domain::DeviceId("dev-1".into()),
            Some("spoke-lan".into()),
        );
        crate::operations::record_diagnostics(
            &mut staged,
            &meshlet_domain::DeviceId("dev-1".into()),
            None,
        );
        assert_eq!(staged.ssh_inputs_epoch("net-1"), ssh0 + 1);
        shared.commit_network_preserving_epoch("net-1", &staged);

        let snap = shared.snapshot();
        assert_eq!(
            snap.network_epoch("net-1"),
            epoch0,
            "non-plan mutation must not evict cached device plans"
        );
        assert_eq!(snap.ssh_inputs_epoch("net-1"), ssh0 + 1);
        assert_eq!(
            snap.device_hostnames
                .get(&meshlet_domain::DeviceId("dev-1".into())),
            Some(&"spoke-lan".to_string())
        );
    }

    #[test]
    fn cow_sequence_slots_are_independent_and_aborted_stages_leave_no_gaps() {
        let shared = SharedState::default();
        {
            let mut mesh = shared.lock().unwrap();
            mesh.restore_network(meshlet_domain::Network::new(
                meshlet_domain::NetworkId("net-a".into()),
                "a",
                "10.10.0.0/24".parse().unwrap(),
                "2026-12-17T00:00:00Z".into(),
            ))
            .unwrap();
        }
        // Advance only route_seq to 3 through the staged commit path (e.g. routes/segments).
        let mut bump = shared.stage_cow();
        bump.set_route_seq(3);
        shared.commit_network_preserving_epoch("net-a", &bump);
        // An aborted stage reserves bases and releases them on drop.
        drop(shared.stage_cow());

        let staged = shared.stage_cow();
        assert_eq!(staged.route_seq(), 3, "route slot resumes from 3");
        assert_eq!(
            staged.publish_seq(),
            0,
            "route writes never inflate publish_seq"
        );
        assert_eq!(staged.bootstrap_seq(), 0);
        assert_eq!(staged.registration_seq(), 0);
        assert_eq!(staged.task_seq(), 0);
        assert_eq!(staged.invite_seq(), 0);
        // Mutating only publish_seq commits publish_seq=1 without touching route_seq.
        let mut staged = staged;
        staged.set_publish_seq(1);
        staged.set_invite_seq(7);
        shared.commit_network_preserving_epoch("net-a", &staged);
        let snap = shared.snapshot();
        assert_eq!(snap.publish_seq(), 1);
        assert_eq!(snap.route_seq(), 3);
        assert_eq!(snap.invite_seq(), 7);
        assert_eq!(snap.bootstrap_seq(), 0);
        assert_eq!(snap.registration_seq(), 0);
        assert_eq!(snap.task_seq(), 0);
    }

    #[test]
    fn unrelated_commit_does_not_consume_in_flight_invite_reservation() {
        let shared = SharedState::default();
        {
            let mut mesh = shared.lock().unwrap();
            crate::operations::create_network(
                &mut mesh,
                crate::views::CreateNetworkRequest {
                    name: "a".into(),
                    overlay_cidr: "10.10.0.0/24".into(),
                    full_tunnel: false,
                },
            )
            .unwrap();
        }
        // Two invites stage concurrently: inv-1 (base 0) and inv-2 (base 1).
        let mut inv1 = shared.stage_cow();
        crate::operations::create_invite(
            &mut inv1,
            "net-1",
            crate::views::CreateInviteRequest {
                max_uses: Some(1),
                expires_at: None,
            },
        )
        .unwrap();
        let mut inv2 = shared.stage_cow();
        let resp2 = crate::operations::create_invite(
            &mut inv2,
            "net-1",
            crate::views::CreateInviteRequest {
                max_uses: Some(1),
                expires_at: None,
            },
        )
        .unwrap();
        assert_eq!(resp2.invite_id, "inv-2");
        // inv-2 commits first; inv-1 is still in flight.
        shared.commit_network_preserving_epoch("net-1", &inv2);
        // An unrelated task write staged while inv-1 was in flight carries a
        // reserved invite base of 2 but allocates no invite: committing it
        // must NOT push committed invite_seq to 2 (which would skip inv-3).
        let mut task = shared.stage_cow();
        let next_task_seq = task.task_seq() + 1;
        task.set_task_seq(next_task_seq);
        shared.commit_network_preserving_epoch("net-1", &task);
        shared.commit_network_preserving_epoch("net-1", &inv1);

        let mut next = shared.stage_cow();
        let resp3 = crate::operations::create_invite(
            &mut next,
            "net-1",
            crate::views::CreateInviteRequest {
                max_uses: Some(1),
                expires_at: None,
            },
        )
        .unwrap();
        assert_eq!(resp3.invite_id, "inv-3", "no gap from unrelated commit");
    }

    #[test]
    fn new_and_replace_all_preserve_independent_slot_high_water_marks() {
        let mut initial = MeshState::default();
        initial.set_route_seq(9);
        initial.set_invite_seq(2);
        let shared = SharedState::new(initial);
        let staged = shared.stage_cow();
        assert_eq!(staged.route_seq(), 9);
        assert_eq!(staged.invite_seq(), 2);
        assert_eq!(staged.publish_seq(), 0);
        assert_eq!(staged.bootstrap_seq(), 0);
        assert_eq!(staged.registration_seq(), 0);
        assert_eq!(staged.task_seq(), 0);
        drop(staged);

        let mut reloaded = MeshState::default();
        reloaded.set_task_seq(4);
        reloaded.set_bootstrap_seq(11);
        {
            let mut guard = shared.lock().unwrap();
            guard.replace_all(reloaded);
        }
        let staged = shared.stage_cow();
        assert_eq!(staged.task_seq(), 4);
        assert_eq!(staged.bootstrap_seq(), 11);
        assert_eq!(staged.route_seq(), 0);
        assert_eq!(staged.invite_seq(), 0);
    }

    #[tokio::test]
    async fn network_locks_are_distinct_per_network_and_shared_within_one() {
        let shared = SharedState::default();
        let a1 = shared.network_write_lock("net-a");
        let a2 = shared.network_write_lock("net-a");
        let b1 = shared.network_write_lock("net-b");
        assert!(Arc::ptr_eq(&a1, &a2));
        assert!(!Arc::ptr_eq(&a1, &b1));
        let _guard = a1.lock().await;
        assert!(a2.try_lock().is_err(), "same network serializes");
        assert!(
            b1.try_lock().is_ok(),
            "different network proceeds in parallel"
        );
    }
}
