//! LAN neighbour self-discovery (Plan A).
//!
//! Agents on the same physical L2 segment announce their direct-connect face
//! over a UDP broadcast: their WireGuard public key, their WireGuard listen
//! port, and the LAN IPv4 addresses they hold. A receiver can then hand those
//! addresses to the direct-planner as extra candidates **for a peer the hub
//! already authorized** — discovery never introduces a peer the hub did not
//! list (no trust is placed in a bare broadcast).
//!
//! Hard rules (2026-11-23 tunnel-in-tunnel incident):
//! - a beacon candidate is only matched to an authorized peer by exact WireGuard
//!   public key; unknown keys are ignored entirely;
//! - a discovered address must still pass the existing `is_viable_endpoint`
//!   filter (same physical subnet / trusted underlay, never the meshlet overlay
//!   scope) before it can be used;
//! - the runtime is best-effort: socket/bind failures disable discovery, they
//!   never affect the hub relay path. No control-plane load is added.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use meshlet_domain::{EndpointCandidate, PeerEndpoints};

/// Wire format version. Bumped when the beacon shape changes so old beacons are ignored.
pub const BEACON_VERSION: u8 = 1;

/// How long a discovered face stays valid without a refresh (seconds).
pub const BEACON_TTL_SECS: u64 = 90;
/// Broadcast interval (seconds) — comfortably inside the TTL.
const BROADCAST_INTERVAL_SECS: u64 = 20;

/// LAN discovery beacon payload (JSON over UDP). The public key is the identity
/// anchor: it is the same WireGuard key the hub knows for this device.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LanBeacon {
    pub v: u8,
    /// WireGuard public key (base64) of the sender.
    pub public_key: String,
    /// UDP listen port of the sender's wg interface.
    pub listen_port: u16,
    /// Sender's RFC1918 / underlay addresses (no port; `listen_port` applies).
    pub addresses: Vec<Ipv4Addr>,
}

impl LanBeacon {
    pub fn new(public_key: String, listen_port: u16, addresses: Vec<Ipv4Addr>) -> Self {
        Self {
            v: BEACON_VERSION,
            public_key,
            listen_port,
            addresses,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, String> {
        serde_json::to_vec(self).map_err(|e| format!("encode LAN beacon: {e}"))
    }

    /// Decode + validate a beacon. Any malformed / version-mismatched / empty
    /// payload is rejected (never trusted).
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let beacon: Self = serde_json::from_slice(bytes).ok()?;
        if beacon.v != BEACON_VERSION || beacon.listen_port == 0 || beacon.public_key.is_empty() {
            return None;
        }
        if beacon.addresses.is_empty() {
            return None;
        }
        Some(beacon)
    }

    /// This beacon's faces as endpoint candidates. LAN discovery only ever
    /// produces `Lan` faces — the trusted-underlay path is server-reported and
    /// must not be inferred from a bare broadcast.
    pub fn candidates(&self) -> Vec<EndpointCandidate> {
        self.addresses
            .iter()
            .map(|ip| EndpointCandidate::lan(*ip, self.listen_port))
            .collect()
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// In-memory beacon cache: public key → (beacon, received-at epoch secs).
type BeaconCache = BTreeMap<String, (LanBeacon, u64)>;

/// Pure merge: add discovered LAN faces to hub-authorized peers, matched by
/// exact public key. Unknown peers are ignored; expired entries are dropped;
/// existing server faces are never removed. Deterministic (sorted by key/addr).
pub fn merge_discovered_faces(
    wanted: &[PeerEndpoints],
    cache: &BeaconCache,
    now: u64,
) -> Vec<PeerEndpoints> {
    let mut out = wanted.to_vec();
    for peer in &mut out {
        let Some((beacon, seen_at)) = cache.get(&peer.public_key) else {
            continue;
        };
        if now.saturating_sub(*seen_at) > BEACON_TTL_SECS {
            continue;
        }
        for candidate in beacon.candidates() {
            if !peer.endpoints.contains(&candidate) {
                peer.endpoints.push(candidate);
            }
        }
        peer.endpoints.sort();
    }
    out
}

/// UDP broadcast runtime. Owns a socket on its own thread; the tick only
/// reads a snapshot (never blocks on a send/recv).
pub struct LanDiscoveryRuntime {
    cache: Arc<Mutex<BeaconCache>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    port: u16,
}

impl LanDiscoveryRuntime {
    /// Start broadcasting/listening on `port` if enabled; `None` when the
    /// socket cannot be bound (discovery is best-effort).
    pub fn start(
        port: u16,
        public_key: String,
        listen_port: u16,
        local_addresses: Vec<Ipv4Addr>,
    ) -> Option<Self> {
        if port == 0 {
            return None;
        }
        // Bind to all interfaces so broadcast datagrams from any LAN segment
        // arrive. SO_BROADCAST is set below before each send.
        let sock =
            UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)).ok()?;
        sock.set_broadcast(true).ok()?;
        sock.set_read_timeout(Some(Duration::from_millis(500)))
            .ok()?;
        let cache: Arc<Mutex<BeaconCache>> = Arc::new(Mutex::new(BTreeMap::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let beacon = LanBeacon::new(public_key, listen_port, local_addresses);
        let payload = beacon.encode().ok()?;
        let handle = {
            let cache = Arc::clone(&cache);
            let stop = Arc::clone(&stop);
            std::thread::Builder::new()
                .name("meshlet-lan-discovery".into())
                .spawn(move || {
                    let mut last_send = Instant::now()
                        .checked_sub(Duration::from_secs(BROADCAST_INTERVAL_SECS))
                        .unwrap_or_else(Instant::now);
                    let mut buf = [0u8; 4096];
                    while !stop.load(Ordering::Relaxed) {
                        // Non-blocking-ish receive (500ms timeout).
                        if let Ok((len, from)) = sock.recv_from(&mut buf) {
                            if let Some(seen) = LanBeacon::decode(&buf[..len]) {
                                // Ignore our own beacons and loopback sources.
                                let loopback = match from.ip() {
                                    IpAddr::V4(ip) => {
                                        ip.is_loopback() || seen.public_key == beacon.public_key
                                    }
                                    IpAddr::V6(_) => true,
                                };
                                if !loopback {
                                    let mut map = cache.lock().unwrap_or_else(|e| e.into_inner());
                                    map.insert(seen.public_key.clone(), (seen, now_secs()));
                                }
                            }
                        }
                        if last_send.elapsed() >= Duration::from_secs(BROADCAST_INTERVAL_SECS) {
                            // 255.255.255.255 reaches every attached broadcast domain;
                            // routers do not forward it, which is exactly the L2 scope
                            // we want for neighbour discovery.
                            let target = SocketAddrV4::new(Ipv4Addr::BROADCAST, port);
                            let _ = sock.send_to(&payload, target);
                            last_send = Instant::now();
                        }
                    }
                })
                .ok()
        };
        let handle = handle?;
        Some(Self {
            cache,
            stop,
            handle: Some(handle),
            port,
        })
    }

    /// Snapshot of currently-known beacons (never blocks on IO).
    pub fn snapshot(&self) -> BeaconCache {
        self.cache.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Merge discovered faces into hub-authorized peers.
    pub fn enrich(&self, wanted: &[PeerEndpoints]) -> Vec<PeerEndpoints> {
        merge_discovered_faces(wanted, &self.snapshot(), now_secs())
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for LanDiscoveryRuntime {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        drop(self.handle.take());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshlet_domain::{DeviceId, EndpointKind};

    fn peer(key: &str) -> PeerEndpoints {
        PeerEndpoints {
            device_id: DeviceId("dev".into()),
            public_key: key.into(),
            virtual_ipv4: "10.240.0.9".parse().unwrap(),
            name: String::new(),
            endpoints: vec![EndpointCandidate::public(
                "203.0.113.9".parse().unwrap(),
                51820,
            )],
        }
    }

    #[test]
    fn beacon_encode_decode_roundtrip_and_validation() {
        let beacon = LanBeacon::new(
            "PUBKEY==".into(),
            51820,
            vec!["192.168.1.50".parse().unwrap()],
        );
        let bytes = beacon.encode().unwrap();
        assert_eq!(LanBeacon::decode(&bytes), Some(beacon.clone()));
        // Empty / malformed / wrong version are rejected.
        assert_eq!(LanBeacon::decode(b"not json"), None);
        let mut bad = beacon;
        bad.v = 99;
        assert_eq!(LanBeacon::decode(&bad.encode().unwrap()), None);
        bad = LanBeacon::new("K".into(), 0, vec!["192.168.1.1".parse().unwrap()]);
        assert_eq!(LanBeacon::decode(&bad.encode().unwrap()), None);
    }

    #[test]
    fn beacon_candidates_are_lan_faces() {
        let beacon = LanBeacon::new("K".into(), 51820, vec!["192.168.1.50".parse().unwrap()]);
        let cands = beacon.candidates();
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].kind, EndpointKind::Lan);
        assert_eq!(cands[0].port, 51820);
    }

    #[test]
    fn merge_only_enriches_authorized_peers_and_expires() {
        let authorized = peer("AUTH-KEY");
        let now = 1000u64;
        let mut cache = BeaconCache::new();
        cache.insert(
            "AUTH-KEY".into(),
            (
                LanBeacon::new(
                    "AUTH-KEY".into(),
                    51820,
                    vec!["192.168.1.77".parse().unwrap()],
                ),
                now,
            ),
        );
        // Fresh entry for a peer not authorized (must be ignored).
        cache.insert(
            "ROGUE".into(),
            (
                LanBeacon::new("ROGUE".into(), 51820, vec!["192.168.1.9".parse().unwrap()]),
                now,
            ),
        );
        // Expired entry for the authorized peer (must be ignored).
        let mut expired = cache.clone();
        expired.insert(
            "AUTH-KEY".into(),
            (
                LanBeacon::new(
                    "AUTH-KEY".into(),
                    51820,
                    vec!["192.168.1.88".parse().unwrap()],
                ),
                now - BEACON_TTL_SECS - 1,
            ),
        );

        let merged = merge_discovered_faces(std::slice::from_ref(&authorized), &cache, now);
        assert_eq!(merged.len(), 1, "unknown peers are never introduced");
        assert!(merged[0]
            .endpoints
            .iter()
            .any(|c| c.ip.to_string() == "192.168.1.77"));

        let expired_merge =
            merge_discovered_faces(std::slice::from_ref(&authorized), &expired, now);
        assert_eq!(expired_merge.len(), 1);
        assert!(expired_merge[0]
            .endpoints
            .iter()
            .all(|c| c.ip.to_string() != "192.168.1.88"));
    }
}
