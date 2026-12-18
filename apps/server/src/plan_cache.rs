//! Version-keyed device-plan cache, hub-key derivation cache, and the
//! secret-free relay-plan cache (P1 server scaling: "重复计划计算 → 计划缓存").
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
//!
//! [`RelayPlanCache`] follows the same contract for the ADR-018 standalone
//! relay-agent plan: key = `(network_id, relay_id, transport_override)`,
//! validity = `network_epoch`. It stores only the **secret-free** plan (no
//! `transport_ingress` / `path_tickets` / `udp_probe_targets` /
//! `peer_transports`); `GET /agent/relay/desired` attaches those four fields
//! *after* the lookup so cached plans never serve expired tickets, and
//! `POST /agent/relay/applied` validates receipts against exactly this cached
//! hash — the four fields are excluded from `desired_config_hash`, so the
//! hash is identical either way.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use meshlet_config::{DataPlaneConfig, SshDistributeConfig};
use meshlet_domain::networking::relay::{RelayPlan, TransportProtocol};
use meshlet_domain::DeviceId;
use meshlet_network::DevicePlan;

use crate::agent::AgentApiError;
use crate::device_plan::build_device_plan;
use crate::relay_agent::build_secret_free_relay_plan;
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

// ---------------------------------------------------------------------------
// Relay-plan cache (ADR-018 standalone relay-agent pulls)
// ---------------------------------------------------------------------------

/// Upper bound on cached secret-free relay plans (bounded memory; entries for
/// relays removed from the mesh are reclaimed first when the cap is hit).
pub const MAX_CACHED_RELAY_PLANS: usize = 1024;

#[derive(Clone)]
struct CachedRelayPlan {
    network_epoch: u64,
    seq: u64,
    plan: Arc<RelayPlan>,
}

/// Cache key: `(network_id, relay_id, transport_override)` — the three inputs
/// of `build_secret_free_relay_plan` besides the snapshot itself.
type RelayPlanKey = (String, String, Option<TransportProtocol>);

/// Thread-safe secret-free [`RelayPlan`] cache shared by all handlers of one
/// `AppState`.
///
/// Only the hash-relevant plan is cached: the four agent-secret fields
/// (`transport_ingress` / `path_tickets` / `udp_probe_targets` /
/// `peer_transports`) are attached **after** every lookup by
/// `relay_agent::attach_relay_secrets`, so a cache hit can never serve an
/// expired path ticket and the `desired_config_hash` stays byte-identical
/// (those fields are excluded from the hash).
#[derive(Default)]
pub struct RelayPlanCache {
    entries: Mutex<HashMap<RelayPlanKey, CachedRelayPlan>>,
    seq: AtomicU64,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl RelayPlanCache {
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
            .retain(|(net, _, _), _| net != network_id);
    }

    /// Return the cached secret-free plan for
    /// `(network_id, relay_id, transport_override)` when its epoch matches the
    /// caller's snapshot; otherwise build it from that snapshot and store it.
    /// The expensive build runs without holding the cache mutex.
    pub fn get_or_build(
        &self,
        mesh: &MeshState,
        network_id: &str,
        relay_id: &str,
        transport_override: Option<TransportProtocol>,
        tunnel_mtu: Option<u32>,
    ) -> Result<Arc<RelayPlan>, AgentApiError> {
        let network_epoch = mesh.network_epoch(network_id);
        let key = (
            network_id.to_string(),
            relay_id.to_string(),
            transport_override,
        );
        {
            let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(hit) = entries.get(&key) {
                if hit.network_epoch == network_epoch {
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(Arc::clone(&hit.plan));
                }
            }
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        let built = Arc::new(build_secret_free_relay_plan(
            mesh,
            tunnel_mtu,
            network_id,
            relay_id,
            transport_override,
        )?);
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if entries.len() >= MAX_CACHED_RELAY_PLANS && !entries.contains_key(&key) {
            // Reclaim entries belonging to relays no longer in the mesh first.
            entries.retain(|(net, relay, _), _| mesh.relays(net).iter().any(|r| r.id == *relay));
            if entries.len() >= MAX_CACHED_RELAY_PLANS {
                // Still full of live relays: evict the oldest quarter.
                let mut by_age: Vec<_> = entries.iter().map(|(k, v)| (v.seq, k.clone())).collect();
                by_age.sort_by_key(|(seq, _)| *seq);
                let evict = (MAX_CACHED_RELAY_PLANS / 4).max(1);
                for (_, old_key) in by_age.into_iter().take(evict) {
                    entries.remove(&old_key);
                }
            }
        }
        entries.insert(
            key,
            CachedRelayPlan {
                network_epoch,
                seq,
                plan: Arc::clone(&built),
            },
        );
        Ok(built)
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

#[cfg(test)]
mod relay_cache_tests {
    use super::*;
    use crate::service::{create_network, CreateNetworkRequest};
    use meshlet_domain::networking::relay::{Connector, RelayNode, RelayStatus};

    fn wg_key(b: u8) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode([b; 32])
    }

    fn fixture() -> (MeshState, String) {
        let mut mesh = MeshState::default();
        let net = create_network(
            &mut mesh,
            CreateNetworkRequest {
                name: "relay-lab".into(),
                overlay_cidr: "10.250.0.0/24".into(),
                full_tunnel: false,
            },
        )
        .unwrap();
        mesh.restore_relay(RelayNode {
            id: "relay-1".into(),
            network_id: net.id.clone(),
            name: "edge-1".into(),
            public_key: wg_key(1),
            overlay_address: "10.250.0.10".parse().unwrap(),
            status: RelayStatus::Active,
            connectors: vec![Connector {
                id: "c-1".into(),
                transport: TransportProtocol::WgUdp,
                host: "203.0.113.10".into(),
                port: 51820,
            }],
        });
        (mesh, net.id)
    }

    #[test]
    fn relay_cache_hits_on_unchanged_epoch_and_misses_after_mutation() {
        let (mut mesh, net) = fixture();
        let cache = RelayPlanCache::new();
        let p1 = cache
            .get_or_build(&mesh, &net, "relay-1", None, Some(1420))
            .unwrap();
        let p2 = cache
            .get_or_build(&mesh, &net, "relay-1", None, Some(1420))
            .unwrap();
        assert!(Arc::ptr_eq(&p1, &p2), "second call must hit the cache");
        assert_eq!(cache.stats(), (1, 1));
        // The cached plan is secret-free: secrets are attached post-lookup.
        assert!(p1.transport_ingress.is_none());
        assert!(p1.path_tickets.is_empty());
        assert!(p1.udp_probe_targets.is_empty());
        assert!(p1.peer_transports.is_empty());
        assert!(!p1.desired_config_hash.is_empty());

        // A commit (epoch bump) invalidates the cached entry.
        let stale = mesh.clone();
        mesh.bump_network_epoch(&net);
        let p3 = cache
            .get_or_build(&mesh, &net, "relay-1", None, Some(1420))
            .unwrap();
        assert!(!Arc::ptr_eq(&p1, &p3));
        assert_eq!(cache.stats(), (1, 2));

        // A *stale* snapshot (older epoch) must NOT reuse the newer plan.
        let p_stale = cache
            .get_or_build(&stale, &net, "relay-1", None, Some(1420))
            .unwrap();
        assert_eq!(p_stale.desired_config_hash, p1.desired_config_hash);
        assert_eq!(cache.stats(), (1, 3));
    }

    #[test]
    fn relay_cache_keys_are_per_transport_override_and_per_relay() {
        let (mut mesh, net) = fixture();
        mesh.restore_relay(RelayNode {
            id: "relay-2".into(),
            network_id: net.clone(),
            name: "edge-2".into(),
            public_key: wg_key(2),
            overlay_address: "10.250.0.11".parse().unwrap(),
            status: RelayStatus::Active,
            connectors: vec![
                Connector {
                    id: "c-2u".into(),
                    transport: TransportProtocol::WgUdp,
                    host: "203.0.113.11".into(),
                    port: 51820,
                },
                Connector {
                    id: "c-2t".into(),
                    transport: TransportProtocol::Tls443,
                    host: "203.0.113.11".into(),
                    port: 443,
                },
            ],
        });
        let cache = RelayPlanCache::new();
        let udp = cache
            .get_or_build(&mesh, &net, "relay-1", None, None)
            .unwrap();
        let tls = cache
            .get_or_build(
                &mesh,
                &net,
                "relay-1",
                Some(TransportProtocol::Tls443),
                None,
            )
            .unwrap();
        let other = cache
            .get_or_build(&mesh, &net, "relay-2", None, None)
            .unwrap();
        assert_eq!(cache.stats(), (0, 3), "each key builds exactly once");
        assert_ne!(udp.desired_config_hash, tls.desired_config_hash);
        assert_ne!(udp.relay_id, other.relay_id);

        // Re-requesting each key hits without rebuilding.
        cache
            .get_or_build(&mesh, &net, "relay-1", None, None)
            .unwrap();
        cache
            .get_or_build(
                &mesh,
                &net,
                "relay-1",
                Some(TransportProtocol::Tls443),
                None,
            )
            .unwrap();
        cache
            .get_or_build(&mesh, &net, "relay-2", None, None)
            .unwrap();
        assert_eq!(cache.stats(), (3, 3));
    }

    #[test]
    fn relay_cache_invalidate_network_drops_only_that_network() {
        let (mut mesh, net) = fixture();
        // Second network with its own relay.
        let net2 = create_network(
            &mut mesh,
            CreateNetworkRequest {
                name: "relay-lab-2".into(),
                overlay_cidr: "10.251.0.0/24".into(),
                full_tunnel: false,
            },
        )
        .unwrap()
        .id;
        mesh.restore_relay(RelayNode {
            id: "relay-9".into(),
            network_id: net2.clone(),
            name: "edge-9".into(),
            public_key: wg_key(9),
            overlay_address: "10.251.0.10".parse().unwrap(),
            status: RelayStatus::Active,
            connectors: vec![Connector {
                id: "c-9".into(),
                transport: TransportProtocol::WgUdp,
                host: "203.0.113.19".into(),
                port: 51820,
            }],
        });
        let cache = RelayPlanCache::new();
        cache
            .get_or_build(&mesh, &net, "relay-1", None, None)
            .unwrap();
        cache
            .get_or_build(&mesh, &net2, "relay-9", None, None)
            .unwrap();
        assert_eq!(cache.len(), 2);

        cache.invalidate_network(&net);
        assert_eq!(cache.len(), 1);
        // The surviving entry still hits; the dropped one rebuilds.
        cache
            .get_or_build(&mesh, &net2, "relay-9", None, None)
            .unwrap();
        cache
            .get_or_build(&mesh, &net, "relay-1", None, None)
            .unwrap();
        assert_eq!(cache.stats(), (1, 3));
    }

    #[test]
    fn relay_cache_build_fails_for_unknown_relay() {
        let (mesh, net) = fixture();
        let cache = RelayPlanCache::new();
        let err = cache
            .get_or_build(&mesh, &net, "ghost", None, None)
            .unwrap_err();
        assert!(matches!(err, AgentApiError::NotFound(_)));
        assert!(cache.is_empty(), "failed builds are not cached");
        assert_eq!(cache.stats(), (0, 1));
    }
}
