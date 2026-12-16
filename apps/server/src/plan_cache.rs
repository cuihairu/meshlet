//! Version-keyed device-plan cache and hub-key derivation cache (P1 server
//! scaling: "重复计划计算 → 计划缓存").
//!
//! Before this cache, every `GET /agent/device/desired` rebuilt the device's
//! plan under the global mesh lock, and every `convergence::status()` (called on
//! *each* agent apply receipt!) rebuilt the plan of **every** Active device in
//! the network — N agents converging cost O(N²) full plan builds (each also
//! spawning `wg pubkey` on Linux).
//!
//! Correctness model:
//! - Callers pass a point-in-time `&MeshState` snapshot. The cache key is
//!   `(network_id, device_id)`; validity is `(network_epoch, ssh_epoch)` read
//!   from that *same* snapshot — no stale hit is possible because a snapshot
//!   with an older epoch simply misses an entry written by a newer snapshot
//!   (and vice versa, an older snapshot after a newer commit also misses rather
//!   than serving a future plan).
//! - Routine heartbeats never bump `network_epoch`, and only bump `ssh_epoch`
//!   when SSH-relevant inputs (`lan_addrs` / `underlay_addrs` / hostname)
//!   actually change.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use meshlet_config::{DataPlaneConfig, SshDistributeConfig};
use meshlet_domain::DeviceId;
use meshlet_network::DevicePlan;

use crate::device_plan::build_device_plan;
use crate::service::MeshState;

/// Upper bound on cached device plans (bounded memory; entries for removed
/// devices/networks are reclaimed first when the cap is hit).
pub const MAX_CACHED_PLANS: usize = 4096;

#[derive(Clone)]
struct CachedPlan {
    network_epoch: u64,
    ssh_epoch: u64,
    seq: u64,
    plan: Arc<DevicePlan>,
}

/// Static per-request inputs to `build_device_plan` (bundled so cache entry
/// points stay within the argument-count lint).
#[derive(Clone, Copy)]
pub struct PlanBuildContext<'a> {
    pub dataplane: &'a DataPlaneConfig,
    pub tunnel_mtu: Option<u32>,
    pub hub_public_key: &'a str,
    pub ssh_distribute: Option<&'a SshDistributeConfig>,
}

/// Thread-safe device-plan cache shared by all handlers of one `AppState`.
#[derive(Default)]
pub struct DevicePlanCache {
    entries: Mutex<HashMap<(String, String), CachedPlan>>,
    seq: AtomicU64,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl DevicePlanCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// `(hits, misses)` since process start (diagnostics / tests).
    pub fn stats(&self) -> (u64, u64) {
        (
            self.hits.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
        )
    }

    /// Number of currently cached plans.
    pub fn len(&self) -> usize {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Drop all cached plans of one network (e.g. after network deletion).
    pub fn invalidate_network(&self, network_id: &str) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(net, _), _| net != network_id);
    }

    /// Return the cached plan for `(network_id, device_id)` when both epochs
    /// match the caller's snapshot; otherwise build it from that snapshot and
    /// store it. The expensive build runs without holding the cache mutex.
    pub fn get_or_build(
        &self,
        mesh: &MeshState,
        network_id: &str,
        device_id: &DeviceId,
        ctx: PlanBuildContext<'_>,
    ) -> Result<Arc<DevicePlan>, String> {
        let network_epoch = mesh.network_epoch(network_id);
        let ssh_epoch = if ctx.ssh_distribute.is_some() {
            mesh.ssh_inputs_epoch(network_id)
        } else {
            0
        };
        let key = (network_id.to_string(), device_id.0.clone());
        {
            let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(hit) = entries.get(&key) {
                if hit.network_epoch == network_epoch && hit.ssh_epoch == ssh_epoch {
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(Arc::clone(&hit.plan));
                }
            }
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        let built = Arc::new(build_device_plan(
            mesh,
            network_id,
            device_id,
            ctx.dataplane,
            ctx.tunnel_mtu,
            ctx.hub_public_key,
            ctx.ssh_distribute,
        )?);
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if entries.len() >= MAX_CACHED_PLANS && !entries.contains_key(&key) {
            // Reclaim entries belonging to devices no longer in the mesh first.
            entries.retain(|(net, dev), _| {
                mesh.registry
                    .find_by_id(&DeviceId(dev.clone()))
                    .is_some_and(|d| d.network_id.0 == *net)
            });
            if entries.len() >= MAX_CACHED_PLANS {
                // Still full of live devices: evict the oldest quarter.
                let mut by_age: Vec<_> = entries.iter().map(|(k, v)| (v.seq, k.clone())).collect();
                by_age.sort_by_key(|(seq, _)| *seq);
                let evict = (MAX_CACHED_PLANS / 4).max(1);
                for (_, old_key) in by_age.into_iter().take(evict) {
                    entries.remove(&old_key);
                }
            }
        }
        entries.insert(
            key,
            CachedPlan {
                network_epoch,
                ssh_epoch,
                seq,
                plan: Arc::clone(&built),
            },
        );
        Ok(built)
    }

    /// `(device_id, desired_config_hash)` for every Active device of `network_id`
    /// — O(1) cache lookups on the steady state instead of O(N) plan rebuilds.
    pub fn active_device_hashes(
        &self,
        mesh: &MeshState,
        network_id: &str,
        ctx: PlanBuildContext<'_>,
    ) -> Result<Vec<(String, String)>, String> {
        mesh.registry
            .devices()
            .iter()
            .filter(|d| d.is_active() && d.network_id.0 == network_id)
            .map(|d| {
                self.get_or_build(mesh, network_id, &d.id, ctx)
                    .map(|p| (d.id.0.clone(), p.desired_config_hash.clone()))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::{create_network, CreateNetworkRequest};
    use meshlet_domain::{
        default_segment_id, Device, DeviceStatus, NetworkId, Platform, SegmentId,
    };

    fn fixture() -> (MeshState, DataPlaneConfig, DeviceId) {
        let mut mesh = MeshState::default();
        let net = create_network(
            &mut mesh,
            CreateNetworkRequest {
                name: "lab".into(),
                overlay_cidr: "10.240.0.0/16".into(),
                full_tunnel: false,
            },
        )
        .unwrap();
        let dev_id = DeviceId("dev-1".into());
        mesh.restore_device(Device {
            id: dev_id.clone(),
            network_id: NetworkId(net.id.clone()),
            name: "spoke-1".into(),
            virtual_ipv4: "10.240.0.2".parse().unwrap(),
            public_key: "63WKTVQHfLQMkXWNpBdDQqfWf2vN6VjYtYQjbfYnPEo=".into(),
            platform: Platform::Linux,
            status: DeviceStatus::Active,
            last_seen_at: None,
            last_handshake_at: None,
            last_report_at: None,
            dataplane_evidence: None,
            created_at: "2026-12-17T00:00:00Z".into(),
            approved_at: None,
            revoked_at: None,
            segment_id: SegmentId(default_segment_id(&NetworkId(net.id)).0),
            labels: Default::default(),
        })
        .unwrap();
        let dataplane = DataPlaneConfig {
            enabled: true,
            interface: "wg0".into(),
            listen_port: Some(51820),
            private_key_file: None,
        };
        (mesh, dataplane, dev_id)
    }

    fn ctx<'a>(dp: &'a DataPlaneConfig, mtu: Option<u32>) -> PlanBuildContext<'a> {
        PlanBuildContext {
            dataplane: dp,
            tunnel_mtu: mtu,
            hub_public_key: "hub-key",
            ssh_distribute: None,
        }
    }

    #[test]
    fn cache_hits_on_unchanged_epoch_and_misses_after_mutation() {
        let (mut mesh, dp, dev_id) = fixture();
        let cache = DevicePlanCache::new();
        let p1 = cache
            .get_or_build(&mesh, "net-1", &dev_id, ctx(&dp, Some(1420)))
            .unwrap();
        let p2 = cache
            .get_or_build(&mesh, "net-1", &dev_id, ctx(&dp, Some(1420)))
            .unwrap();
        assert!(Arc::ptr_eq(&p1, &p2), "second call must hit the cache");
        assert_eq!(cache.stats(), (1, 1));

        // A direct mutation + epoch bump invalidates the cached entry.
        let stale = mesh.clone();
        mesh.bump_network_epoch("net-1");
        let p3 = cache
            .get_or_build(&mesh, "net-1", &dev_id, ctx(&dp, Some(1420)))
            .unwrap();
        assert!(!Arc::ptr_eq(&p1, &p3));
        assert_eq!(cache.stats(), (1, 2));

        // A *stale* snapshot (older epoch) must NOT reuse the newer plan.
        let p_stale = cache
            .get_or_build(&stale, "net-1", &dev_id, ctx(&dp, Some(1420)))
            .unwrap();
        assert_eq!(p_stale.desired_config_hash, p1.desired_config_hash);
        assert_eq!(cache.stats(), (1, 3));
    }

    #[test]
    fn ssh_epoch_only_participates_when_ssh_distribution_is_enabled() {
        let (mut mesh, dp, dev_id) = fixture();
        let cache = DevicePlanCache::new();
        cache
            .get_or_build(&mesh, "net-1", &dev_id, ctx(&dp, None))
            .unwrap();
        for _ in 0..99 {
            mesh.bump_ssh_inputs_epoch("net-1");
        }
        // SSH disabled: ssh_inputs_epoch is ignored → still a hit.
        cache
            .get_or_build(&mesh, "net-1", &dev_id, ctx(&dp, None))
            .unwrap();
        assert_eq!(cache.stats(), (1, 1));

        let ssh = SshDistributeConfig::default();
        let ssh_ctx = PlanBuildContext {
            ssh_distribute: Some(&ssh),
            ..ctx(&dp, None)
        };
        // First SSH-enabled build misses (ssh_epoch 0 → 99), second hits.
        cache
            .get_or_build(&mesh, "net-1", &dev_id, ssh_ctx)
            .unwrap();
        cache
            .get_or_build(&mesh, "net-1", &dev_id, ssh_ctx)
            .unwrap();
        assert_eq!(cache.stats(), (2, 2));
    }
}
