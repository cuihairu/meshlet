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
    /// `seg-*-N`, `sg-N`, `pf/hr/pb/dn-N`, `bt-N`, `dev-reg-N`, `task-N`).
    /// Under sharded writes two networks stage COW copies concurrently; each
    /// [`SharedState::stage_cow`] tracks the in-flight base so two networks
    /// never mint the same primary key. Aborted stages (validation error /
    /// early return) release their base on drop — sequential writes keep
    /// exact contiguous ids (`rt-1`, `al-2`), and committed ids are never reused.
    sequences: Mutex<GlobalSequences>,
}

#[derive(Default)]
struct GlobalSequences {
    committed: [u64; 5],
    /// In-flight COW bases (refcounted; each base spans up to `MAX_ALLOC` ids).
    in_flight: HashMap<u64, usize>,
}

/// Max ids one COW mutation can allocate (`create_host_forward` allocates 2:
/// `rt-{seq+1}` + `al-{seq+2}`; all other mutations allocate ≤ 1).
const MAX_ALLOC: u64 = 2;

impl GlobalSequences {
    fn next_base(&self) -> u64 {
        let mut base = *self.committed.iter().max().unwrap_or(&0);
        for &start in self.in_flight.keys() {
            base = base.max(start.saturating_add(MAX_ALLOC));
        }
        base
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
        let base = [
            initial.route_seq(),
            initial.publish_seq(),
            initial.bootstrap_seq(),
            initial.registration_seq(),
            initial.task_seq(),
        ]
        .into_iter()
        .max()
        .unwrap_or(0);
        Self {
            inner: Arc::new(SharedInner {
                state: RwLock::new(Arc::new(initial)),
                network_locks: Mutex::new(HashMap::new()),
                global_write: Arc::new(tokio::sync::Mutex::new(())),
                sequences: Mutex::new(GlobalSequences {
                    committed: [base; 5],
                    in_flight: HashMap::new(),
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
        let base = {
            let mut seqs = self
                .inner
                .sequences
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let base = seqs.next_base();
            *seqs.in_flight.entry(base).or_default() += 1;
            base
        };
        staged.set_route_seq(base);
        staged.set_publish_seq(base);
        staged.set_bootstrap_seq(base);
        staged.set_registration_seq(base);
        staged.set_task_seq(base);
        CowStage {
            mesh: staged,
            shared: self.clone(),
            base,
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
        {
            let mut guard = self.inner.state.write().unwrap_or_else(|e| e.into_inner());
            Arc::make_mut(&mut guard).merge_network_from(network_id, &staged.mesh);
        }
        let mut seqs = self
            .inner
            .sequences
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let allocated = [
            staged.mesh.route_seq(),
            staged.mesh.publish_seq(),
            staged.mesh.bootstrap_seq(),
            staged.mesh.registration_seq(),
            staged.mesh.task_seq(),
        ];
        for (slot, used) in seqs.committed.iter_mut().zip(allocated) {
            *slot = (*slot).max(used);
        }
        if let Some(count) = seqs.in_flight.get_mut(&staged.base) {
            *count -= 1;
            if *count == 0 {
                seqs.in_flight.remove(&staged.base);
            }
        }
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
        let base = [
            staged.route_seq(),
            staged.publish_seq(),
            staged.bootstrap_seq(),
            staged.registration_seq(),
            staged.task_seq(),
        ]
        .into_iter()
        .max()
        .unwrap_or(0);
        *Arc::make_mut(&mut self.guard) = staged;
        let mut seqs = self
            .shared
            .inner
            .sequences
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        seqs.committed = [base; 5];
        seqs.in_flight.clear();
    }
}

/// RAII COW staging handle returned by [`SharedState::stage_cow`]. Derefs to
/// [`MeshState`] so `create_route(&mut staged, ...)` and
/// `commit_network(&net, &staged)` work unchanged; releases the id reservation
/// on drop if never committed.
pub struct CowStage {
    mesh: MeshState,
    shared: SharedState,
    base: u64,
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
            if let Some(count) = seqs.in_flight.get_mut(&self.base) {
                *count -= 1;
                if *count == 0 {
                    seqs.in_flight.remove(&self.base);
                }
            }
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
