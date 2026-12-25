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
//!
//! Authentication (2026-12-03 review, recommendation #6): a bare UDP broadcast
//! is spoofable — any host on the L2 segment can claim an authorized peer's
//! public key with a rogue face. When `[dataplane.direct_connect]` sets a shared
//! `lan_discovery_psk`, every beacon carries an HMAC-SHA256 over (version, key,
//! port, addresses, timestamp) and a fresh timestamp; receivers verify both the
//! MAC and the freshness window before accepting. Without a configured PSK the
//! legacy source-address check still applies (degraded security, documented in
//! `docs/design/protocol-compatibility-matrix.md`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use data_encoding::HEXLOWER;
use hmac::{Hmac, Mac};
use meshlet_domain::{EndpointCandidate, PeerEndpoints};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Wire format version. Bumped when the beacon shape changes so old beacons are ignored.
pub const BEACON_VERSION: u8 = 1;

/// How long a discovered face stays valid without a refresh (seconds).
pub const BEACON_TTL_SECS: u64 = 90;
/// Broadcast interval (seconds) — comfortably inside the TTL.
const BROADCAST_INTERVAL_SECS: u64 = 20;
/// Sanity bound on addresses advertised in one beacon (a host rarely has more
/// than a handful of LAN faces; an unbounded list makes a malicious beacon
/// expensive to merge into every authorized peer).
const MAX_BEACON_ADDRESSES: usize = 32;
/// Allow a small clock skew before treating a timestamp from the future as
/// invalid; without this, a wall-clock rollback makes a beacon look fresh
/// forever (`saturating_sub` would keep returning 0).
const BEACON_CLOCK_SKEW_SECS: u64 = 5;

/// Maximum age (seconds) of a beacon timestamp before it is rejected as a
/// replay. Beacons are rebroadcast every 20s and cached 90s, so 90s is both
/// generous enough for normal operation and bounded against replay.
/// Keep in sync with `BEACON_TTL_SECS`.
const BEACON_SIG_MAX_AGE_SECS: u64 = BEACON_TTL_SECS;

/// LAN discovery beacon payload (JSON over UDP). The public key is the identity
/// anchor: it is the same WireGuard key the hub knows for this device.
///
/// `ts` / `sig` are `#[serde(default)]` so a legacy (unsigned) beacon still
/// decodes; signature enforcement is a receiver-side decision based on whether
/// a PSK is configured (see [`LanBeacon::verify`]).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LanBeacon {
    pub v: u8,
    /// WireGuard public key (base64) of the sender.
    pub public_key: String,
    /// UDP listen port of the sender's wg interface.
    pub listen_port: u16,
    /// Sender's RFC1918 / underlay addresses (no port; `listen_port` applies).
    pub addresses: Vec<Ipv4Addr>,
    /// Unix seconds when the beacon was signed (`0` = unsigned legacy beacon).
    #[serde(default)]
    pub ts: u64,
    /// Hex-encoded HMAC-SHA256 over the canonical form (empty = unsigned).
    #[serde(default)]
    pub sig: String,
}

impl LanBeacon {
    /// Unsigned beacon (legacy, used when no PSK is configured and in tests).
    pub fn new(public_key: String, listen_port: u16, addresses: Vec<Ipv4Addr>) -> Self {
        Self {
            v: BEACON_VERSION,
            public_key,
            listen_port,
            addresses,
            ts: 0,
            sig: String::new(),
        }
    }

    /// Canonical byte string covered by the MAC. Deterministic independent of
    /// address order (sorted) and of the `sig` field itself; includes `ts` so a
    /// captured beacon cannot be replayed outside the freshness window.
    fn signing_bytes(&self) -> Vec<u8> {
        let mut addrs: Vec<String> = self.addresses.iter().map(|a| a.to_string()).collect();
        addrs.sort();
        format!(
            "meshlet-lan-beacon-v{}|{}|{}|{}|{}",
            self.v,
            self.ts,
            self.public_key,
            self.listen_port,
            addrs.join(",")
        )
        .into_bytes()
    }

    fn compute_mac(psk: &[u8], beacon: &LanBeacon) -> String {
        let mut mac =
            <HmacSha256 as Mac>::new_from_slice(psk).expect("HMAC-SHA256 accepts any key length");
        mac.update(&beacon.signing_bytes());
        HEXLOWER.encode(&mac.finalize().into_bytes())
    }

    /// Stamp this beacon with the current timestamp and its HMAC. Called by the
    /// sender on every broadcast tick when a PSK is configured.
    pub fn sign(&mut self, psk: &[u8], now: u64) {
        self.ts = now;
        self.sig = Self::compute_mac(psk, self);
    }

    /// Receiver-side authentication. When `psk` is empty the beacon is accepted
    /// (legacy degraded mode); otherwise both the MAC and the freshness window
    /// must hold. Uses a constant-time-ish comparison via byte-wise XOR fold so
    /// a wrong signature does not leak position through early exit.
    pub fn verify(&self, psk: &[u8], now: u64) -> bool {
        if psk.is_empty() {
            return true; // legacy: no shared secret configured
        }
        if self.ts == 0 || now.abs_diff(self.ts) > BEACON_SIG_MAX_AGE_SECS {
            return false;
        }
        let expected = Self::compute_mac(psk, self);
        if expected.len() != self.sig.len() {
            return false;
        }
        let mut diff = 0u8;
        for (a, b) in expected.bytes().zip(self.sig.bytes()) {
            diff |= a ^ b;
        }
        diff == 0
    }

    pub fn encode(&self) -> Result<Vec<u8>, String> {
        serde_json::to_vec(self).map_err(|e| format!("encode LAN beacon: {e}"))
    }

    /// Decode + validate a beacon. Any malformed / version-mismatched / empty
    /// payload is rejected (never trusted). Signature verification is separate
    /// ([`LanBeacon::verify`]) because it depends on the receiver's PSK config.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let beacon: Self = serde_json::from_slice(bytes).ok()?;
        if beacon.v != BEACON_VERSION || beacon.listen_port == 0 || beacon.public_key.is_empty() {
            return None;
        }
        if beacon.addresses.is_empty() || beacon.addresses.len() > MAX_BEACON_ADDRESSES {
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

/// Decide whether an incoming beacon may enter the cache. Besides the wire
/// validation in [LanBeacon::decode], require that the UDP source address is
/// one of the addresses the sender advertises: a bare broadcast carries no
/// authentication, so an off-path/loopback source must not be able to inject
/// arbitrary faces for a known public key. Expired entries are pruned here so
/// a flood of distinct keys cannot grow the cache without bound.
fn accept_beacon(
    from: IpAddr,
    seen: LanBeacon,
    self_key: &str,
    now: u64,
    cache: &mut BeaconCache,
) -> bool {
    if seen.public_key == self_key {
        return false; // our own broadcast
    }
    let IpAddr::V4(source) = from else {
        return false;
    };
    if source.is_loopback() || source.is_unspecified() || !seen.addresses.contains(&source) {
        return false;
    }
    cache.retain(|_, (_, at)| {
        *at <= now + BEACON_CLOCK_SKEW_SECS && now.saturating_sub(*at) <= BEACON_TTL_SECS
    });
    cache.insert(seen.public_key.clone(), (seen, now));
    true
}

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
        // A clock rollback can leave `seen_at` in the future; `saturating_sub`
        // would report age 0 forever. Treat future timestamps as expired.
        if *seen_at > now + BEACON_CLOCK_SKEW_SECS || now.saturating_sub(*seen_at) > BEACON_TTL_SECS
        {
            continue;
        }
        for candidate in beacon.candidates() {
            if !peer.endpoints.contains(&candidate) {
                peer.endpoints.push(candidate);
                // P1 ③ evidence chain: faces learned from the LAN beacon carry
                // their own provenance (an existing hub face keeps its hub tag).
                peer.candidate_origins
                    .push(meshlet_domain::CandidateOriginEntry {
                        candidate,
                        origin: meshlet_domain::CandidateOrigin::LanDiscovery,
                    });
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
    /// Our own beacon, updated when the effective WireGuard listen port is
    /// resolved (Windows probe-bind can pick a different port than config).
    beacon: Arc<Mutex<LanBeacon>>,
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
        psk: Vec<u8>,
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
        let beacon = Arc::new(Mutex::new(LanBeacon::new(
            public_key.clone(),
            listen_port,
            local_addresses,
        )));
        let handle = {
            let cache = Arc::clone(&cache);
            let stop = Arc::clone(&stop);
            let beacon = Arc::clone(&beacon);
            let psk_for_thread = psk.clone();
            let self_key = public_key;
            std::thread::Builder::new()
                .name("meshlet-lan-discovery".into())
                .spawn(move || {
                    let mut last_send = Instant::now()
                        .checked_sub(Duration::from_secs(BROADCAST_INTERVAL_SECS))
                        .unwrap_or_else(Instant::now);
                    let mut buf = [0u8; 4096];
                    while !stop.load(Ordering::Relaxed) {
                        let now = now_secs();
                        // Non-blocking-ish receive (500ms timeout).
                        if let Ok((len, from)) = sock.recv_from(&mut buf) {
                            if let Some(seen) = LanBeacon::decode(&buf[..len]) {
                                if seen.verify(&psk_for_thread, now) {
                                    let mut map = cache.lock().unwrap_or_else(|e| e.into_inner());
                                    accept_beacon(from.ip(), seen, &self_key, now, &mut map);
                                }
                            }
                        }
                        if last_send.elapsed() >= Duration::from_secs(BROADCAST_INTERVAL_SECS) {
                            // 255.255.255.255 reaches every attached broadcast domain;
                            // routers do not forward it, which is exactly the L2 scope
                            // we want for neighbour discovery.
                            let target = SocketAddrV4::new(Ipv4Addr::BROADCAST, port);
                            let payload = {
                                let mut guard = beacon.lock().unwrap_or_else(|e| e.into_inner());
                                broadcast_payload(&mut guard, &psk_for_thread, now)
                            };
                            if let Some(payload) = payload {
                                let _ = sock.send_to(&payload, target);
                            }
                            last_send = Instant::now();
                        }
                    }
                })
                .ok()
        };
        let handle = handle?;
        Some(Self {
            cache,
            beacon,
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

    /// Update the advertised WireGuard port once the effective port has been
    /// resolved (Windows probe-bind may choose a different port than config).
    /// The next broadcast carries the corrected value; no socket restart.
    pub fn set_listen_port(&self, listen_port: u16) {
        if listen_port == 0 {
            return;
        }
        let mut beacon = self.beacon.lock().unwrap_or_else(|e| e.into_inner());
        if beacon.listen_port != listen_port {
            beacon.listen_port = listen_port;
        }
    }

    /// Replace the advertised address set with the endpoint refresh ledger's
    /// live view (NET-STAB-05 wiring). Sorted + deduped for a deterministic
    /// wire form and capped at [`MAX_BEACON_ADDRESSES`]. An empty set quiets
    /// the beacon: per the refresh-ledger rule a stale address must not stay
    /// advertised past its TTL, and with no live address there is nothing to
    /// announce.
    pub fn set_addresses(&self, addresses: Vec<Ipv4Addr>) {
        let mut addrs = addresses;
        addrs.sort_unstable();
        addrs.dedup();
        addrs.truncate(MAX_BEACON_ADDRESSES);
        let mut beacon = self.beacon.lock().unwrap_or_else(|e| e.into_inner());
        if beacon.addresses != addrs {
            beacon.addresses = addrs;
        }
    }
}

/// One broadcast tick's payload: sign when a PSK is configured; `None` when the
/// live address set is empty (quiet beacon — nothing to advertise, and peers
/// reject empty-address beacons on decode anyway).
fn broadcast_payload(beacon: &mut LanBeacon, psk: &[u8], now: u64) -> Option<Vec<u8>> {
    if beacon.addresses.is_empty() {
        return None;
    }
    if !psk.is_empty() {
        beacon.sign(psk, now);
    }
    beacon.encode().ok()
}

impl Drop for LanDiscoveryRuntime {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        drop(self.handle.take());
    }
}

#[cfg(test)]
impl LanDiscoveryRuntime {
    /// Test-only runtime without the socket thread: just the shared beacon,
    /// so `set_addresses` can be exercised without binding a UDP port (the
    /// broadcast loop itself is covered by the `broadcast_payload` tests).
    fn start_for_tests(
        public_key: String,
        listen_port: u16,
        addresses: Vec<Ipv4Addr>,
    ) -> Option<Self> {
        Some(Self {
            cache: Arc::new(Mutex::new(BTreeMap::new())),
            beacon: Arc::new(Mutex::new(LanBeacon::new(
                public_key,
                listen_port,
                addresses,
            ))),
            stop: Arc::new(AtomicBool::new(false)),
            handle: None,
            port: 0,
        })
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
            punch_suitability: None,
            candidate_origins: vec![],
            host_info: None,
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

    /// A legacy beacon (no `ts`/`sig` keys) still decodes — rolling upgrade must
    /// not drop unsigned neighbours. This is the exact wire shape pre-HMAC.
    #[test]
    fn legacy_unsigned_beacon_json_still_decodes() {
        let legacy =
            br#"{"v":1,"public_key":"K","listen_port":51820,"addresses":["192.168.1.50"]}"#;
        let beacon = LanBeacon::decode(legacy).expect("legacy beacon must decode");
        assert_eq!(beacon.ts, 0);
        assert_eq!(beacon.sig, "");
        // With no PSK configured everything is accepted (degraded legacy mode).
        assert!(beacon.verify(b"", 1000));
    }

    #[test]
    fn hmac_signature_accepts_valid_rejects_tamper_and_replay() {
        let psk = b"shared-l2-secret";
        let now = 1_700_000_000u64;
        let mut beacon = LanBeacon::new(
            "PEER-KEY".into(),
            51821,
            vec!["192.168.1.77".parse().unwrap()],
        );
        beacon.sign(psk, now);
        assert!(!beacon.sig.is_empty());

        // Fresh + correct MAC → accepted, and survives encode/decode round trip.
        let decoded = LanBeacon::decode(&beacon.encode().unwrap()).unwrap();
        assert!(decoded.verify(psk, now));
        assert!(decoded.verify(psk, now + BEACON_SIG_MAX_AGE_SECS));

        // Wrong key → rejected.
        assert!(!decoded.verify(b"wrong-secret", now));
        // Stale or future timestamp → rejected (replay window).
        assert!(!decoded.verify(psk, now + BEACON_SIG_MAX_AGE_SECS + 1));
        assert!(!decoded.verify(psk, now.saturating_sub(BEACON_SIG_MAX_AGE_SECS + 1)));

        // Tampering with a signed field invalidates the MAC.
        let mut tampered = decoded.clone();
        tampered.addresses = vec!["192.168.1.99".parse().unwrap()];
        assert!(!tampered.verify(psk, now));
        let mut tampered2 = decoded;
        tampered2.listen_port = 9999;
        assert!(!tampered2.verify(psk, now));
    }

    #[test]
    fn unsigned_beacon_rejected_when_psk_configured() {
        // A signed-only receiver must reject a legacy unsigned beacon (ts=0,
        // empty sig) — otherwise an attacker could downgrade by sending v1
        // beacons with no signature.
        let beacon = LanBeacon::new("K".into(), 51821, vec!["192.168.1.1".parse().unwrap()]);
        assert!(!beacon.verify(b"psk", 1_700_000_000));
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
        // Future timestamp (clock rollback) must not stay fresh forever.
        let mut future = cache.clone();
        future.insert(
            "AUTH-KEY".into(),
            (
                LanBeacon::new(
                    "AUTH-KEY".into(),
                    51820,
                    vec!["192.168.1.99".parse().unwrap()],
                ),
                now + 3600,
            ),
        );
        let future_merge = merge_discovered_faces(std::slice::from_ref(&authorized), &future, now);
        assert!(future_merge[0]
            .endpoints
            .iter()
            .all(|c| c.ip.to_string() != "192.168.1.99"));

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

    #[test]
    fn decode_rejects_unbounded_address_lists() {
        let beacon = LanBeacon::new(
            "K".into(),
            51820,
            vec!["192.168.1.1".parse().unwrap(); MAX_BEACON_ADDRESSES + 1],
        );
        assert_eq!(LanBeacon::decode(&beacon.encode().unwrap()), None);
    }

    #[test]
    fn accept_beacon_requires_advertised_source_and_prunes_expired() {
        let now = 10_000u64;
        let mut cache = BeaconCache::new();
        cache.insert(
            "OLD".into(),
            (
                LanBeacon::new("OLD".into(), 51820, vec!["192.168.1.9".parse().unwrap()]),
                now - BEACON_TTL_SECS - 1,
            ),
        );

        // Source not among the advertised addresses: rejected.
        let spoof = LanBeacon::new("PEER".into(), 51820, vec!["192.168.1.77".parse().unwrap()]);
        assert!(!accept_beacon(
            IpAddr::V4("192.168.1.1".parse().unwrap()),
            spoof.clone(),
            "SELF",
            now,
            &mut cache
        ));
        assert!(!cache.contains_key("PEER"));

        // Own beacon: rejected even though the source is advertised.
        assert!(!accept_beacon(
            IpAddr::V4("192.168.1.77".parse().unwrap()),
            spoof.clone(),
            "PEER",
            now,
            &mut cache
        ));

        // Valid beacon: accepted, and the expired entry is pruned.
        assert!(accept_beacon(
            IpAddr::V4("192.168.1.77".parse().unwrap()),
            spoof,
            "SELF",
            now,
            &mut cache
        ));
        assert!(cache.contains_key("PEER"));
        assert!(!cache.contains_key("OLD"), "expired entries must be pruned");
    }

    /// NET-STAB-05 wiring: the advertised set comes from the refresh ledger's
    /// live view — sorted, deduped, capped, and replaced wholesale on each push.
    #[test]
    fn set_addresses_sorts_dedups_and_replaces() {
        let runtime = LanDiscoveryRuntime::start_for_tests(
            "SELF".into(),
            51820,
            vec!["192.168.1.50".parse().unwrap()],
        )
        .expect("test runtime");
        runtime.set_addresses(vec![
            "192.168.1.9".parse().unwrap(),
            "192.168.1.2".parse().unwrap(),
            "192.168.1.9".parse().unwrap(),
        ]);
        {
            let beacon = runtime.beacon.lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(
                beacon.addresses,
                vec![Ipv4Addr::new(192, 168, 1, 2), Ipv4Addr::new(192, 168, 1, 9)]
            );
        }
        // Over the wire cap: truncated, never an unbounded advertisement
        // (distinct addresses — duplicates are already deduped away).
        let many: Vec<Ipv4Addr> = (0..MAX_BEACON_ADDRESSES + 5)
            .map(|i| Ipv4Addr::new(172, 16, (i / 256) as u8, (i % 256) as u8))
            .collect();
        runtime.set_addresses(many);
        let beacon = runtime.beacon.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(beacon.addresses.len(), MAX_BEACON_ADDRESSES);
    }

    /// Empty live set = quiet beacon: with nothing alive to advertise the tick
    /// sends no datagram at all (and never signs one).
    #[test]
    fn broadcast_payload_goes_quiet_when_no_addresses_are_live() {
        let now = 1_700_000_000u64;
        let mut beacon = LanBeacon::new("K".into(), 51820, Vec::new());
        assert_eq!(broadcast_payload(&mut beacon, b"psk", now), None);

        let mut beacon = LanBeacon::new("K".into(), 51820, vec!["192.168.1.5".parse().unwrap()]);
        let unsigned = broadcast_payload(&mut beacon, b"", now).expect("non-empty broadcasts");
        assert_eq!(beacon.ts, 0, "no PSK: unsigned legacy form");
        assert!(!unsigned.is_empty());

        let mut beacon = LanBeacon::new("K".into(), 51820, vec!["192.168.1.5".parse().unwrap()]);
        let signed = broadcast_payload(&mut beacon, b"psk", now).expect("non-empty broadcasts");
        assert!(
            beacon.ts == now && !beacon.sig.is_empty(),
            "signed for the MAC"
        );
        let decoded = LanBeacon::decode(&signed).unwrap();
        assert!(decoded.verify(b"psk", now));
    }
}
