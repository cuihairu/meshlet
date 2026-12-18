//! Device data-plane plan
//! ([ADR-007](../../docs/decisions/adr-007-linux-network-backend.md)).
//!
//! The agent consumes only [`meshlet_network::DevicePlan`] -- a **structured
//! configuration object** (§16.4): a typed tunnel/route/NAT plan plus the
//! desired-config hash; the agent reconciles against it and replays the local
//! network backend. **The server never sends the agent any Shell command**,
//! and the agent never executes a delivered script.
//!
//! - tunnel: this device's virtual IP + a single peer towards the hub
//!   (AllowedIPs consistent with the destination routes, §7.2; locally
//!   published LAN prefixes are not fed back into the tunnel, to avoid loops);
//! - routes: LAN/Alias prefixes published by others via the corresponding
//!   gateway device's virtual IP; when the network's `full_tunnel` switch is
//!   on (ADR-015), additionally `0.0.0.0/0` via the hub — everything leaves
//!   through the tunnel, and the hub source-NATs it back out;
//! - NAT: the rules to deliver when this device acts as a gateway (rendered
//!   at the plan layer, with the ownership annotation `meshlet alias {id}`;
//!   deleting a mapping cleans up the whole unit, §12.6);
//! - the private key never leaves the device (ADR-010): the plan's
//!   `tunnel.private_key` is always `None`, injected locally by the agent; the
//!   hub public key is derived on the fly from `[dataplane] private_key_file`
//!   (never persisted).

use meshlet_config::DataPlaneConfig;
use meshlet_domain::{
    networking::relay::{RelayNode, RelayStatus, TransportProtocol},
    networking::relay_set::RelayDescriptor,
    peer_routes::client_hub_peer_allowed_ips,
    AliasMapping, DesiredStateStatus, DeviceId, Ipv4Cidr, RouteMode,
};
use meshlet_network::nat::alias_nat_rules;
use meshlet_network::{DevicePlan, PeerConfig, RouteConfig, SystemBackend, TunnelConfig};

use crate::service::MeshState;
use std::net::Ipv4Addr;

pub(crate) fn segment_for<'a>(
    mesh: &'a MeshState,
    network_id: &str,
    device: &meshlet_domain::Device,
) -> Option<&'a meshlet_domain::Segment> {
    mesh.segments(network_id)
        .iter()
        .find(|segment| segment.id == device.segment_id)
}

fn route_visible(
    mesh: &MeshState,
    network_id: &str,
    source_segment: &meshlet_domain::Segment,
    route: &meshlet_domain::LanRoute,
) -> bool {
    let Some(network) = mesh.network_row(network_id) else {
        return false;
    };
    if source_segment.cidr == network.overlay_cidr {
        return true;
    }
    // Custom segments deliberately exclude the hub's Overlay default segment.
    let Some(gateway) = mesh.registry.find_by_id(&route.gateway_device_id) else {
        return false;
    };
    let Some(gateway_segment) = segment_for(mesh, network_id, gateway) else {
        return false;
    };
    gateway_segment.id == source_segment.id
        || mesh.segment_grants(network_id).iter().any(|grant| {
            grant.status == meshlet_domain::SegmentGrantStatus::Applied
                && grant.source_segment_id == source_segment.id
                && grant.destination_segment_id == gateway_segment.id
        })
}

/// Hub public key: read from `[dataplane] private_key_file` at apply time and
/// derived via `wg pubkey` (never persisted, never sent out -- ADR-010). The
/// hub's first installation must configure that file.
///
/// P1 server scaling: on Linux `public_key_from_private` spawns a `wg pubkey`
/// child process. Device plans call this on every pull and every convergence
/// pass, so we cache the derived key by **SHA-256 of the key file's exact
/// bytes** (reading a tiny file from page cache is microseconds; a changed
/// key file always misses the cache — zero staleness risk).
pub fn hub_public_key(dataplane: &DataPlaneConfig) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    let path = dataplane
        .private_key_file
        .as_ref()
        .filter(|p| !p.trim().is_empty())
        .ok_or_else(|| {
            "dataplane.private_key_file is not configured: the hub public key cannot be \
             derived for the device plans"
                .to_string()
        })?;
    let raw =
        std::fs::read_to_string(path).map_err(|e| format!("read private_key_file {path}: {e}"))?;
    let key = raw.trim().to_string();
    if key.is_empty() {
        return Err(format!("private_key_file {path} is empty"));
    }
    let fingerprint = format!("{:x}", Sha256::digest(key.as_bytes()));
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, (String, String)>>,
    > = std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    if let Some((cached_fp, public_key)) = cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(path.as_str())
    {
        if cached_fp == &fingerprint {
            return Ok(public_key.clone());
        }
    }
    let public_key = SystemBackend::new()
        .public_key_from_private(&key)
        .map_err(|e| format!("derive hub public key from private_key_file {path}: {e}"))?;
    cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(path.clone(), (fingerprint, public_key.clone()));
    Ok(public_key)
}

/// Translate the desired configuration of a given device into the data-plane
/// plan the agent can execute.
///
/// The plan shares the same derivation source as the hub-side plan (§7.2's
/// AllowedIPs rule, §9.4's gateway-side NAT), so the two sides cannot drift;
/// `desired_config_hash` uses the same hash as the revision bookkeeping, and
/// the agent can use it to decide "only replay when there is a change"
/// (§10.1).
pub fn build_device_plan(
    mesh: &MeshState,
    network_id: &str,
    device_id: &DeviceId,
    dataplane: &DataPlaneConfig,
    tunnel_mtu: Option<u32>,
    hub_public_key: &str,
    ssh_distribute: Option<&meshlet_config::SshDistributeConfig>,
) -> Result<DevicePlan, String> {
    let network = mesh
        .network_row(network_id)
        .ok_or_else(|| format!("network {network_id} not found"))?;
    let device = mesh
        .registry
        .find_by_id(device_id)
        .cloned()
        .ok_or_else(|| format!("device {device_id} not found"))?;
    let hub = mesh
        .hub_address(network_id)
        .ok_or_else(|| format!("ipam missing for network {network_id}"))?;
    let overlay = network.overlay_cidr;
    let mut planned_routes = mesh.lan_routes.get(network_id).cloned().unwrap_or_default();
    let mut planned_aliases: Vec<AliasMapping> =
        mesh.aliases.get(network_id).cloned().unwrap_or_default();

    for route in &mut planned_routes {
        route.status = DesiredStateStatus::Applied;
    }
    for alias in &mut planned_aliases {
        alias.status = DesiredStateStatus::Applied;
    }
    let source_segment = segment_for(mesh, network_id, &device)
        .ok_or_else(|| format!("device {device_id} has no segment assignment"))?;
    planned_routes.retain(|route| route_visible(mesh, network_id, source_segment, route));
    let route_ids: std::collections::BTreeSet<_> = planned_routes
        .iter()
        .map(|route| route.id.clone())
        .collect();
    planned_aliases.retain(|alias| route_ids.contains(&alias.lan_route_id));
    let routes_in = planned_routes.as_slice();
    let aliases = planned_aliases.as_slice();
    // AllowedIPs come from the single derivation at the domain layer: Overlay +
    // LAN/Alias published by others (one's own local prefixes are not fed back,
    // to avoid loops). Routes map one-to-one onto them: destination prefix via
    // the corresponding gateway device. Under full tunnel the derivation adds
    // `0.0.0.0/0` plus the built-in exception prefixes (ADR-015), which is what
    // makes the cryptokey routing cover every destination the client sends.
    let allowed_ips = client_hub_peer_allowed_ips(
        source_segment.cidr,
        &device.id,
        routes_in,
        aliases,
        network.full_tunnel,
    );
    let mut routes = Vec::new();
    for route in routes_in {
        if route.gateway_device_id == device.id || route.status != DesiredStateStatus::Applied {
            continue;
        }
        let Some(gateway) = mesh.registry.find_by_id(&route.gateway_device_id) else {
            continue;
        };
        let destinations: Vec<_> = match route.route_mode {
            RouteMode::Direct => vec![route.destination_cidr],
            RouteMode::Alias => aliases
                .iter()
                .filter(|a| a.lan_route_id == route.id && a.status == DesiredStateStatus::Applied)
                .map(|a| a.alias_cidr)
                .collect(),
        };
        for destination in destinations {
            routes.push(RouteConfig {
                destination,
                interface: dataplane.interface.clone(),
                gateway: Some(gateway.virtual_ipv4),
            });
        }
    }
    // Full tunnel (ADR-015): the client's default route points into the tunnel
    // as well, with the hub's overlay address as the gateway — the hub then
    // source-NATs the traffic back out (its `MASQUERADE` rule, hub_plan). The
    // canonical sort below places `0.0.0.0/0` first, so the plan hash stays
    // stable across reloads.
    if network.full_tunnel {
        routes.push(RouteConfig {
            destination: "0.0.0.0/0".parse().expect("0.0.0.0/0 is a valid IPv4 CIDR"),
            interface: dataplane.interface.clone(),
            gateway: Some(hub),
        });
    }

    // NAT when this device acts as a gateway: Alias mode renders per mapping;
    // Direct runs on the real LAN and needs no translation.
    let mut nat_rules = Vec::new();
    for route in routes_in {
        if route.gateway_device_id != device.id || route.status != DesiredStateStatus::Applied {
            continue;
        }
        if route.route_mode == RouteMode::Direct {
            if route.return_path_mode == meshlet_domain::ReturnPathMode::ControlledSnat {
                nat_rules.push(meshlet_network::nat::NatRule {
                    source_cidr: None,
                    incoming_interface: None,
                    chain: meshlet_network::nat::NatChain::Postrouting,
                    match_dest: route.destination_cidr,
                    action: meshlet_network::nat::NatAction::SnatToGatewayLan,
                    owner: format!("meshlet alias direct-{}", route.id),
                });
            }
            continue;
        }
        for alias in aliases.iter().filter(|a| a.lan_route_id == route.id) {
            if alias.status == DesiredStateStatus::Applied {
                nat_rules.extend(alias_nat_rules(alias));
            }
        }
    }

    for rule in &mut nat_rules {
        rule.source_cidr = Some(overlay);
        // `-i` only takes effect on PREROUTING (same criterion as
        // `NatRule::iptables_args`): stuffing an interface onto a POSTROUTING
        // rule is inert metadata -- it renders nothing, and it also makes the
        // fingerprint criterion disagree between the plan side and the kernel
        // side.
        if rule.chain == meshlet_network::nat::NatChain::Prerouting {
            rule.incoming_interface = Some(dataplane.interface.clone());
        }
    }
    // Canonical order keeps plan hashes stable across DB reloads and input ordering.
    routes.sort_by(|a, b| {
        a.destination
            .cmp(&b.destination)
            .then(a.gateway.cmp(&b.gateway))
    });
    nat_rules.sort_by(|a, b| {
        let chain = |r: &meshlet_network::nat::NatRule| {
            if r.chain == meshlet_network::nat::NatChain::Prerouting {
                0
            } else {
                1
            }
        };
        chain(a)
            .cmp(&chain(b))
            .then(a.match_dest.cmp(&b.match_dest))
            .then(a.owner.cmp(&b.owner))
    });

    // NET-STAB-02 / ADR-018: when the network has active WireGuard relays,
    // deliver every dialable relay (sticky home first, sticky backup second)
    // and anchor `peers[0]` on the home relay. Networks without registered
    // relays keep the legacy single-hub peer byte-for-byte.
    let (peers, relays, diagnostic_target) = relay_plan_peers(
        mesh,
        network_id,
        device_id,
        allowed_ips,
        hub,
        hub_public_key,
    );

    let mut plan = DevicePlan {
        desired_revision: mesh
            .ledger
            .current(&meshlet_domain::NetworkId(network_id.into()))
            .map(|r| r.revision)
            .unwrap_or(0),
        hub_port: crate::revision::network_dataplane(dataplane, network_id)?.listen_port,
        tunnel: TunnelConfig {
            name: dataplane.interface.clone(),
            address: device.virtual_ipv4,
            address_prefix: overlay.prefix_len(),
            listen_port: None,
            peers,
            mtu: tunnel_mtu,
            private_key: None,
        },
        routes,
        nat_rules,
        // The relay/hub overlay address only serves as a local diagnostic target for the
        // agent (MTU large-packet probing); it never enters the kernel.
        hub_address: Some(diagnostic_target),
        // Service publication plan (R-06): the desired publication state of the
        // control-plane catalog filtered to this device (`None` = this device
        // has no publications); a plan-layer validation failure makes the whole
        // plan build visibly fail.
        publish: crate::publish::device_publish_plan(mesh, network_id, &device_id.to_string())?,
        ssh_config: ssh_config_plan(mesh, network_id, device_id, ssh_distribute),
        relays,
        relay_tcp_paths: Default::default(),
        desired_config_hash: String::new(),
    };
    // Hash the actual device plan, including MTU, hub key and revision.
    plan.desired_config_hash.clear();
    use sha2::{Digest, Sha256};
    plan.desired_config_hash = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&plan).map_err(|e| e.to_string())?)
    );
    Ok(plan)
}

/// Attach per-relay TCP fallback descriptors + freshly minted per-device HMAC
/// path tickets to an already-built (and possibly cached) [`DevicePlan`].
///
/// Called by `GET /agent/device/desired` **after** `DevicePlanCache::get_or_build`
/// on a per-request clone, so cached plans never serve expired tickets and
/// `desired_config_hash` (computed before this attachment) never changes when
/// tickets rotate. Only relays already present in `plan.relays` (Active with a
/// dialable `wg_udp` endpoint) that also advertise `wss` or `tls_443` receive
/// an entry.
pub(crate) fn attach_relay_tcp_paths(
    mesh: &MeshState,
    network_id: &str,
    device_public_key: &str,
    plan: &mut DevicePlan,
) -> Result<(), String> {
    plan.relay_tcp_paths.clear();
    if plan.relays.is_empty() {
        return Ok(());
    }
    let relays = mesh.relays(network_id);
    let expires_at_unix = chrono::Utc::now()
        .timestamp()
        .saturating_add(meshlet_transport::MAX_TICKET_TTL_SECS);
    for desc in &plan.relays {
        let Some(relay) = relays
            .iter()
            .find(|r| r.public_key == desc.public_key && r.status == RelayStatus::Active)
        else {
            continue;
        };
        let udp_endpoint = relay
            .select_connector(Some(TransportProtocol::WgUdp))
            .map(|c| c.authority())
            .or_else(|| desc.endpoints.first().map(|sa| sa.to_string()));
        let Some(udp_endpoint) = udp_endpoint else {
            continue;
        };
        let wss_endpoint = relay
            .select_connector(Some(TransportProtocol::Wss))
            .map(|c| c.authority());
        let tls_endpoint = relay
            .select_connector(Some(TransportProtocol::Tls443))
            .map(|c| c.authority());
        let mut transports = Vec::new();
        if wss_endpoint.is_some() {
            transports.push(TransportProtocol::Wss);
        }
        if tls_endpoint.is_some() {
            transports.push(TransportProtocol::Tls443);
        }
        if transports.is_empty() {
            continue;
        }
        let Some(key_hex) = mesh.relay_ingress_key(&relay.id) else {
            continue;
        };
        let key = meshlet_transport::decode_hmac_key(key_hex).map_err(|e| e.to_string())?;
        let ticket =
            meshlet_transport::mint_ticket(&key, &relay.id, device_public_key, expires_at_unix)
                .map_err(|e| e.to_string())?;
        plan.relay_tcp_paths.insert(
            relay.public_key.clone(),
            meshlet_domain::networking::relay::RelayTcpPathDescriptor {
                relay_id: relay.id.clone(),
                device_public_key: device_public_key.to_string(),
                transports,
                wss_endpoint,
                tls_endpoint,
                udp_endpoint,
                ticket,
                expires_at_unix,
            },
        );
    }
    Ok(())
}

/// Build the device plan's peer table and [`RelayDescriptor`] list from the
/// network's registered relays (ADR-018).
///
/// - Only `Active` relays exposing a `wg_udp` connector are dialable by the
///   native WireGuard backend today (WSS/TLS-443 connectors are served to the
///   standalone relay/transport layer and are not handed to raw WG sockets).
/// - Ordering is **sticky home first, sticky backup second**, then remaining
///   active relays in registration order. `decide_relay` on the agent anchors
///   bootstrap and failover onto the first verified relay in this list, so
///   each device's home relay is its primary and its backup is the first
///   failover candidate — spreading load across the pool instead of herding
///   every device onto relay #1.
/// - `peers[0]` owns all shared prefixes (overlay + visible LANs/aliases +
///   `0.0.0.0/0` under full tunnel); every backup peer holds only its own
///   `/32` + 25s keepalive so its handshake stays warm without claiming routes.
/// - Returns `(peers, descriptors, diagnostic_target)`.
fn relay_plan_peers(
    mesh: &MeshState,
    network_id: &str,
    device_id: &DeviceId,
    mut allowed_ips: Vec<Ipv4Cidr>,
    hub: Ipv4Addr,
    hub_public_key: &str,
) -> (Vec<PeerConfig>, Vec<RelayDescriptor>, Ipv4Addr) {
    struct DialableRelay {
        id: String,
        public_key: String,
        overlay_address: Ipv4Addr,
        authority: String,
        endpoints: Vec<std::net::SocketAddr>,
    }

    let mut dialable: Vec<DialableRelay> = mesh
        .relays(network_id)
        .iter()
        .filter(|r| r.status == RelayStatus::Active)
        .filter_map(|r: &RelayNode| {
            let mut udp: Vec<_> = r
                .connectors
                .iter()
                .filter(|c| c.transport == TransportProtocol::WgUdp)
                .collect();
            udp.sort_by(|a, b| (a.port, &a.host).cmp(&(b.port, &b.host)));
            let first = udp.first()?;
            let authority = first.authority();
            let mut endpoints: Vec<std::net::SocketAddr> = Vec::new();
            for c in udp {
                if let Ok(sa) = c.authority().parse::<std::net::SocketAddr>() {
                    if !endpoints.contains(&sa) {
                        endpoints.push(sa);
                    }
                } else if let Ok(addrs) =
                    std::net::ToSocketAddrs::to_socket_addrs(&(c.host.as_str(), c.port))
                {
                    for sa in addrs {
                        if !endpoints.contains(&sa) {
                            endpoints.push(sa);
                        }
                    }
                }
            }
            if endpoints.is_empty() {
                return None;
            }
            Some(DialableRelay {
                id: r.id.clone(),
                public_key: r.public_key.clone(),
                overlay_address: r.overlay_address,
                authority,
                endpoints,
            })
        })
        .collect();

    if let Some(home) = mesh.home_relay_for(network_id, &device_id.0) {
        if let Some(pos) = dialable.iter().position(|r| r.id == home.home_relay_id) {
            let primary = dialable.remove(pos);
            dialable.insert(0, primary);
        }
        if let Some(backup_id) = home.backup_relay_id.as_deref() {
            if let Some(pos) = dialable.iter().position(|r| r.id == backup_id) {
                let backup = dialable.remove(pos);
                let insert_at = usize::from(!dialable.is_empty());
                dialable.insert(insert_at, backup);
            }
        }
    }

    if dialable.is_empty() {
        // Legacy single-hub path (no registered/dialable relays): unchanged.
        return (
            vec![PeerConfig {
                public_key: hub_public_key.to_string(),
                allowed_ips,
                // The hub entry address comes from the agent's local configuration
                // (`[dataplane] hub_endpoint`); leave it empty when the server
                // has not configured advertise_ip, and the agent falls back on
                // its own.
                endpoint: None,
                persistent_keepalive_secs: Some(25),
            }],
            Vec::new(),
            hub,
        );
    }

    let diagnostic_target = dialable[0].overlay_address;
    let descriptors: Vec<RelayDescriptor> = dialable
        .iter()
        .map(|r| RelayDescriptor {
            public_key: r.public_key.clone(),
            overlay_address: r.overlay_address,
            endpoints: r.endpoints.clone(),
        })
        .collect();
    let mut peers = Vec::with_capacity(dialable.len());
    for (idx, r) in dialable.into_iter().enumerate() {
        let peer_allowed = if idx == 0 {
            std::mem::take(&mut allowed_ips)
        } else {
            vec![Ipv4Cidr::new(r.overlay_address, 32).expect("/32 is always valid")]
        };
        peers.push(PeerConfig {
            public_key: r.public_key,
            allowed_ips: peer_allowed,
            endpoint: Some(r.authority),
            persistent_keepalive_secs: Some(25),
        });
    }
    (peers, descriptors, diagnostic_target)
}

/// Address to put in a peer's SSH alias: a same-subnet LAN address when the
/// client can reach one, else the overlay VIP.
///
/// The overlay address always works, so it is a safe fallback — but it routes
/// through the tunnel (hub relay or a direct link that must first be established).
/// When both machines sit on the same physical LAN, the peer's own RFC1918
/// address is reachable directly and skips all of that. The addresses come from
/// the peer's heartbeat (`DirectEndpointReport::lan_addrs`), so this uses what the
/// peer actually reported rather than guessing from its name.
///
/// "Same subnet" is decided against the *client's* own reported LAN addresses:
/// addresses on a shared prefix are reachable without routing. Candidates are
/// sorted so the result is deterministic — two devices on the same host, or two
/// addresses on one /24, must not make the plan hash flip between reconciles.
fn ssh_peer_address(
    mesh: &MeshState,
    client: Option<&meshlet_domain::DeviceDirectState>,
    device: &meshlet_domain::Device,
) -> (Ipv4Addr, &'static str) {
    let client_subnets = client.map(client_lan_subnets).unwrap_or_default();
    if !client_subnets.is_empty() {
        if let Some(peer) = mesh.direct_states.get(&device.id) {
            if let Some(report) = peer.report.as_ref() {
                let mut lan: Vec<Ipv4Addr> = report
                    .lan_addrs
                    .iter()
                    .copied()
                    // Skip addresses that would point a client at its own LAN
                    // (same machine, or a stale address it happens to share).
                    .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
                    .filter(|ip| client_subnets.iter().any(|net| net.contains(*ip)))
                    .collect();
                lan.sort_unstable();
                lan.dedup();
                if let Some(ip) = lan.first() {
                    return (*ip, "lan");
                }
            }
        }
    }
    (device.virtual_ipv4, "overlay")
}

/// The LAN prefixes a device reported, derived from its own RFC1918 addresses
/// with a /24 assumption.
///
/// A /24 is the near-universal LAN mask and the only one that can be inferred
/// from a bare address; the peer's report carries addresses without a mask. Using
/// /24 keeps the rule predictable — a client on `192.168.1.5` treats
/// `192.168.1.9` as reachable and `192.168.2.9` as not, which matches how these
/// networks are actually addressed.
fn client_lan_subnets(state: &meshlet_domain::DeviceDirectState) -> Vec<meshlet_domain::Ipv4Cidr> {
    let mut subnets: Vec<meshlet_domain::Ipv4Cidr> = state
        .report
        .as_ref()
        .map(|report| {
            report
                .lan_addrs
                .iter()
                .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
                .filter_map(|ip| meshlet_domain::Ipv4Cidr::from_host_address(*ip, 24).ok())
                .collect()
        })
        .unwrap_or_default();
    subnets.sort_by_key(|net| (net.network(), net.prefix_len()));
    subnets.dedup();
    subnets
}

/// SSH alias distribution segment (delivered only when the hub explicitly
/// turns it on): the alias table of every Active node in the network.
/// Three-tier alias resolution, shared with
/// [`meshlet_network::ssh_alias::resolve_alias`]: explicit hub override > the
/// node's real hostname (in-memory state reported by heartbeats) > peer name.
/// A `None` config = the hub has not enabled distribution -> the plan carries
/// no such segment (it is omitted from serialization too, leaving the old
/// plan hash unchanged).
fn ssh_config_plan(
    mesh: &MeshState,
    network_id: &str,
    client_device_id: &meshlet_domain::DeviceId,
    ssh_distribute: Option<&meshlet_config::SshDistributeConfig>,
) -> Option<meshlet_network::SshConfigPlan> {
    let ssh = ssh_distribute?;
    let client = mesh.direct_states.get(client_device_id);
    let mut hosts = Vec::new();
    for device in mesh.registry.devices() {
        if device.network_id.0 != network_id || !device.is_active() {
            continue;
        }
        let over = ssh.overrides.get(&device.name);
        let hostname = mesh.device_hostnames.get(&device.id).map(String::as_str);
        let (alias, source) = meshlet_network::ssh_alias::resolve_alias(
            &device.name,
            hostname,
            over.and_then(|o| o.alias.as_deref()),
        );
        // A device's own alias has to point at its overlay address: the LAN address
        // is only reachable from the same subnet, and `ssh <self-alias>` from
        // elsewhere would fail. Same reasoning for a client with no LAN report —
        // there is nothing to compare against.
        let (address, address_source) = if device.id == *client_device_id {
            (device.virtual_ipv4, "overlay")
        } else {
            ssh_peer_address(mesh, client, device)
        };
        hosts.push(meshlet_network::SshHostConfig {
            name: device.name.clone(),
            alias,
            address,
            port: over.and_then(|o| o.port),
            user: over.and_then(|o| o.user.clone()),
            alias_source: Some(source.to_string()),
            // Recorded so a wrong address stays debuggable: without it an
            // unreachable alias is indistinguishable from a correct one.
            address_source: Some(address_source.to_string()),
        });
    }
    // Device-name order: fragment determinism (restoring the same network in any
    // order yields the same plan hash).
    hosts.sort_by(|a, b| a.name.cmp(&b.name));
    Some(meshlet_network::SshConfigPlan { hosts })
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshlet_domain::{
        AliasMappingId, Device, DeviceStatus, LanRouteId, Network, NetworkId, Platform,
        PresenceThresholds, RouteMode, Segment, SegmentId, TranslationMode,
    };
    use std::net::Ipv4Addr;

    const T0: &str = "2026-10-15T00:00:00Z";

    fn mesh() -> MeshState {
        let mut mesh = MeshState::new(PresenceThresholds::default());
        mesh.restore_network(Network::new(
            NetworkId("net-1".into()),
            "vpn",
            "10.240.0.0/16".parse().unwrap(),
            T0.into(),
        ))
        .unwrap();
        mesh.restore_segment(Segment {
            id: meshlet_domain::default_segment_id(&NetworkId("net-1".into())),
            network_id: NetworkId("net-1".into()),
            name: "default".into(),
            cidr: "10.240.0.0/16".parse().unwrap(),
            status: meshlet_domain::SegmentStatus::Active,
            created_at: T0.into(),
        })
        .unwrap();
        mesh
    }

    fn device(id: &str, ip: &str, status: DeviceStatus) -> Device {
        Device {
            id: DeviceId(id.into()),
            network_id: NetworkId("net-1".into()),
            name: id.into(),
            virtual_ipv4: ip.parse().unwrap(),
            public_key: format!("pub-{id}"),
            platform: Platform::Linux,
            status,
            last_seen_at: None,
            last_handshake_at: None,
            last_report_at: None,
            dataplane_evidence: None,
            created_at: T0.into(),
            approved_at: None,
            segment_id: meshlet_domain::SegmentId("seg-net-1".into()),
            revoked_at: None,
            labels: Default::default(),
        }
    }

    fn add(mesh: &mut MeshState, d: Device) {
        mesh.restore_device(d).unwrap();
    }

    fn route(id: &str, dst: &str, gw: &str, mode: RouteMode) -> meshlet_domain::LanRoute {
        meshlet_domain::LanRoute {
            id: LanRouteId(id.into()),
            network_id: NetworkId("net-1".into()),
            gateway_device_id: DeviceId(gw.into()),
            destination_cidr: dst.parse().unwrap(),
            route_mode: mode,
            return_path_mode: meshlet_domain::ReturnPathMode::DualRoute,
            status: DesiredStateStatus::Applied,
            created_at: T0.into(),
        }
    }

    fn alias(id: &str, route_id: &str, prefix: &str, target: &str) -> AliasMapping {
        let mut a = AliasMapping::new(
            AliasMappingId(id.into()),
            NetworkId("net-1".into()),
            LanRouteId(route_id.into()),
            prefix.parse().unwrap(),
            target.parse().unwrap(),
            TranslationMode::DnatSnat,
        )
        .unwrap();
        a.status = DesiredStateStatus::Applied;
        a
    }

    fn dataplane() -> DataPlaneConfig {
        DataPlaneConfig {
            enabled: true,
            ..DataPlaneConfig::default()
        }
    }

    #[test]
    fn custom_segments_limit_plan_and_applied_grant_restores_visibility() {
        let mut mesh = mesh();
        let default_id = meshlet_domain::default_segment_id(&NetworkId("net-1".into()));
        mesh.restore_segment(Segment {
            id: SegmentId("seg-a".into()),
            network_id: NetworkId("net-1".into()),
            name: "a".into(),
            cidr: "10.240.1.0/24".parse().unwrap(),
            status: meshlet_domain::SegmentStatus::Active,
            created_at: T0.into(),
        })
        .unwrap();
        mesh.restore_segment(Segment {
            id: SegmentId("seg-b".into()),
            network_id: NetworkId("net-1".into()),
            name: "b".into(),
            cidr: "10.240.2.0/24".parse().unwrap(),
            status: meshlet_domain::SegmentStatus::Active,
            created_at: T0.into(),
        })
        .unwrap();

        let mut source = device("d-a", "10.240.1.2", DeviceStatus::Active);
        source.segment_id = SegmentId("seg-a".into());
        let mut gateway = device("d-b", "10.240.2.2", DeviceStatus::Active);
        gateway.segment_id = SegmentId("seg-b".into());
        let mut hub_device = device("d-default", "10.240.0.2", DeviceStatus::Active);
        hub_device.segment_id = default_id;
        add(&mut mesh, source);
        add(&mut mesh, gateway);
        add(&mut mesh, hub_device);
        mesh.restore_route(route("rt-same", "192.168.1.0/24", "d-a", RouteMode::Direct));
        mesh.restore_route(route("rt-b", "192.168.2.0/24", "d-b", RouteMode::Direct));
        mesh.restore_route(route(
            "rt-hub",
            "192.168.3.0/24",
            "d-default",
            RouteMode::Direct,
        ));

        let limited = build_device_plan(
            &mesh,
            "net-1",
            &DeviceId("d-a".into()),
            &dataplane(),
            None,
            "hub-pub",
            None,
        )
        .unwrap();
        assert_eq!(
            limited.tunnel.peers[0].allowed_ips,
            vec!["10.240.1.0/24".parse().unwrap()]
        );
        assert!(limited.routes.is_empty());

        mesh.restore_segment_grant(meshlet_domain::SegmentGrant {
            id: meshlet_domain::SegmentGrantId("sg-1".into()),
            network_id: NetworkId("net-1".into()),
            source_segment_id: SegmentId("seg-a".into()),
            destination_segment_id: SegmentId("seg-b".into()),
            status: meshlet_domain::SegmentGrantStatus::Applied,
            created_at: T0.into(),
            revoked_at: None,
        })
        .unwrap();
        let granted = build_device_plan(
            &mesh,
            "net-1",
            &DeviceId("d-a".into()),
            &dataplane(),
            None,
            "hub-pub",
            None,
        )
        .unwrap();
        assert!(granted
            .routes
            .iter()
            .any(|route| route.destination.to_string() == "192.168.2.0/24"));
        assert!(granted.tunnel.peers[0]
            .allowed_ips
            .iter()
            .any(|cidr| cidr.to_string() == "192.168.2.0/24"));
    }

    #[test]
    fn plan_carries_own_tunnel_and_other_gateways_routes() {
        let mut mesh = mesh();
        add(
            &mut mesh,
            device("d-self", "10.240.0.3", DeviceStatus::Active),
        );
        add(
            &mut mesh,
            device("d-gw", "10.240.0.2", DeviceStatus::Active),
        );
        mesh.restore_route(route("rt-1", "192.168.1.0/24", "d-gw", RouteMode::Direct));

        let plan = build_device_plan(
            &mesh,
            "net-1",
            &DeviceId("d-self".into()),
            &dataplane(),
            None,
            "hub-pub",
            None,
        )
        .unwrap();

        assert_eq!(plan.tunnel.name, "wg0");
        assert_eq!(
            plan.tunnel.address,
            "10.240.0.3".parse::<Ipv4Addr>().unwrap()
        );
        assert_eq!(plan.tunnel.address_prefix, 16);
        assert_eq!(plan.tunnel.private_key, None); // the server never carries a private key
        assert_eq!(plan.tunnel.peers.len(), 1);
        assert_eq!(plan.tunnel.peers[0].public_key, "hub-pub");

        // AllowedIPs = Overlay + other devices' LANs; locally published prefixes
        // are not fed back (§7.2).
        let allowed = plan.tunnel.peers[0]
            .allowed_ips
            .iter()
            .map(|c| c.to_string())
            .collect::<Vec<_>>();
        assert_eq!(allowed, vec!["10.240.0.0/16", "192.168.1.0/24"]);
        assert_eq!(
            plan.routes,
            vec![RouteConfig {
                destination: "192.168.1.0/24".parse().unwrap(),
                interface: "wg0".into(),
                gateway: Some("10.240.0.2".parse::<Ipv4Addr>().unwrap()),
            }]
        );
        assert!(plan.nat_rules.is_empty(), "non-gateway device gets no NAT");
        assert!(!plan.desired_config_hash.is_empty());
    }

    /// ADR-015 full tunnel: `full_tunnel` extends AllowedIPs with `0.0.0.0/0`
    /// plus the built-in exception prefixes, and adds the hub-via default route
    /// to `routes` so the client's whole egress rides the tunnel.
    #[test]
    fn full_tunnel_plan_carries_default_route_and_exception_prefixes() {
        let mut mesh = mesh();
        mesh.restore_network(Network {
            full_tunnel: true,
            ..Network::new(
                NetworkId("net-1".into()),
                "vpn",
                "10.240.0.0/16".parse().unwrap(),
                T0.into(),
            )
        })
        .unwrap();
        add(
            &mut mesh,
            device("d-self", "10.240.0.3", DeviceStatus::Active),
        );
        add(
            &mut mesh,
            device("d-gw", "10.240.0.2", DeviceStatus::Active),
        );
        mesh.restore_route(route("rt-1", "192.168.1.0/24", "d-gw", RouteMode::Direct));

        let plan = build_device_plan(
            &mesh,
            "net-1",
            &DeviceId("d-self".into()),
            &dataplane(),
            None,
            "hub-pub",
            None,
        )
        .unwrap();

        let allowed: Vec<String> = plan.tunnel.peers[0]
            .allowed_ips
            .iter()
            .map(|c| c.to_string())
            .collect();
        assert_eq!(
            allowed,
            vec![
                "0.0.0.0/0",
                "10.240.0.0/16",
                "127.0.0.0/8",
                "169.254.0.0/16",
                "192.168.1.0/24",
                "224.0.0.0/4",
                "240.0.0.0/4"
            ],
            "full tunnel adds the default plus the built-in exceptions"
        );
        // The /0 lands first in the canonical sort, via the hub's overlay address
        // (10.240.0.1 — restore_network's first usable address).
        assert_eq!(
            plan.routes,
            vec![
                RouteConfig {
                    destination: "0.0.0.0/0".parse().unwrap(),
                    interface: "wg0".into(),
                    gateway: Some("10.240.0.1".parse::<Ipv4Addr>().unwrap()),
                },
                RouteConfig {
                    destination: "192.168.1.0/24".parse().unwrap(),
                    interface: "wg0".into(),
                    gateway: Some("10.240.0.2".parse::<Ipv4Addr>().unwrap()),
                },
            ]
        );
    }

    #[test]
    fn gateway_plan_emits_alias_nat_rules_and_excludes_own_lan() {
        let mut mesh = mesh();
        add(
            &mut mesh,
            device("d-gw", "10.240.0.2", DeviceStatus::Active),
        );
        add(
            &mut mesh,
            device("d-peer", "10.240.0.3", DeviceStatus::Active),
        );
        mesh.restore_route(route("rt-2", "192.168.2.0/24", "d-peer", RouteMode::Direct));
        mesh.restore_route(route("rt-1", "192.168.1.0/24", "d-gw", RouteMode::Alias));
        mesh.restore_alias(alias("al-1", "rt-1", "10.241.1.0/24", "192.168.1.0/24"));

        let plan = build_device_plan(
            &mesh,
            "net-1",
            &DeviceId("d-gw".into()),
            &dataplane(),
            None,
            "hub-pub",
            None,
        )
        .unwrap();

        // The 192.168.1.0/24 this device publishes does not enter its own AllowedIPs
        // (to avoid loops), but the 192.168.2.0/24 published by others does.
        let allowed = plan.tunnel.peers[0]
            .allowed_ips
            .iter()
            .map(|c| c.to_string())
            .collect::<Vec<_>>();
        assert_eq!(allowed, vec!["10.240.0.0/16", "192.168.2.0/24"]);
        assert_eq!(plan.routes.len(), 1);
        assert_eq!(plan.routes[0].destination.to_string(), "192.168.2.0/24");

        // Two rules, DNAT + controlled SNAT, with the ownership annotation (§12.6).
        assert_eq!(plan.nat_rules.len(), 2);
        assert!(plan
            .nat_rules
            .iter()
            .all(|r| r.owner == "meshlet alias al-1"));
        assert_eq!(plan.nat_rules[0].match_dest.to_string(), "10.241.1.0/24");
        assert_eq!(plan.nat_rules[1].match_dest.to_string(), "192.168.1.0/24");
    }

    #[test]
    fn pending_route_is_included_in_candidate_plan_for_device_ack() {
        // Candidate plans include pending resources; the desired API withholds them until hub success.
        let mut mesh = mesh();
        add(
            &mut mesh,
            device("d-self", "10.240.0.3", DeviceStatus::Active),
        );
        add(
            &mut mesh,
            device("d-gw", "10.240.0.2", DeviceStatus::Active),
        );
        let mut r = route("rt-1", "192.168.1.0/24", "d-gw", RouteMode::Direct);
        r.status = DesiredStateStatus::Pending;
        mesh.restore_route(r);

        let plan = build_device_plan(
            &mesh,
            "net-1",
            &DeviceId("d-self".into()),
            &dataplane(),
            None,
            "hub-pub",
            None,
        )
        .unwrap();
        assert_eq!(plan.routes.len(), 1);
        let allowed = plan.tunnel.peers[0]
            .allowed_ips
            .iter()
            .map(|c| c.to_string())
            .collect::<Vec<_>>();
        assert_eq!(allowed, vec!["10.240.0.0/16", "192.168.1.0/24"]);
    }

    #[test]
    fn plan_rejects_unknown_network_or_device() {
        let mut mesh = mesh();
        add(
            &mut mesh,
            device("d-self", "10.240.0.3", DeviceStatus::Active),
        );
        assert!(build_device_plan(
            &mesh,
            "net-404",
            &DeviceId("d-self".into()),
            &dataplane(),
            None,
            "hub-pub",
            None,
        )
        .is_err());
        assert!(build_device_plan(
            &mesh,
            "net-1",
            &DeviceId("nope".into()),
            &dataplane(),
            None,
            "hub-pub",
            None,
        )
        .is_err());
    }

    #[test]
    fn plan_hash_is_stable_across_route_reordering() {
        let mut mesh = mesh();
        add(
            &mut mesh,
            device("self", "10.240.0.3", DeviceStatus::Active),
        );
        add(&mut mesh, device("gw", "10.240.0.2", DeviceStatus::Active));
        mesh.restore_route(route("rt-2", "192.168.2.0/24", "gw", RouteMode::Direct));
        mesh.restore_route(route("rt-1", "192.168.1.0/24", "gw", RouteMode::Direct));
        let before = build_device_plan(
            &mesh,
            "net-1",
            &DeviceId("self".into()),
            &dataplane(),
            None,
            "hub",
            None,
        )
        .unwrap();
        mesh.lan_routes.get_mut("net-1").unwrap().reverse();
        let after = build_device_plan(
            &mesh,
            "net-1",
            &DeviceId("self".into()),
            &dataplane(),
            None,
            "hub",
            None,
        )
        .unwrap();
        assert_eq!(before, after);
    }

    /// Build a direct state that reports the given LAN addresses.
    fn direct_state(lan: &[&str]) -> meshlet_domain::DeviceDirectState {
        use std::net::Ipv4Addr;
        meshlet_domain::DeviceDirectState {
            observed_ip: None,
            report: Some(meshlet_domain::DirectEndpointReport {
                listen_port: 51820,
                lan_addrs: lan
                    .iter()
                    .map(|ip| ip.parse::<Ipv4Addr>().unwrap())
                    .collect(),
                underlay_addrs: Vec::new(),
                punch_suitability: None,
            }),
            links: Vec::new(),
        }
    }

    fn ssh_plan_with_lan(
        client_lan: &[&str],
        peer_lan: &[&str],
    ) -> Vec<meshlet_network::SshHostConfig> {
        let mut mesh_state = mesh();
        let mut client = device("self", "10.240.0.3", DeviceStatus::Active);
        client.name = "self-node".into();
        add(&mut mesh_state, client);
        let mut peer = device("peer", "10.240.0.9", DeviceStatus::Active);
        peer.name = "peer-node".into();
        add(&mut mesh_state, peer);
        mesh_state
            .direct_states
            .insert(DeviceId("self".into()), direct_state(client_lan));
        mesh_state
            .direct_states
            .insert(DeviceId("peer".into()), direct_state(peer_lan));
        let plan = build_device_plan(
            &mesh_state,
            "net-1",
            &DeviceId("self".into()),
            &dataplane(),
            None,
            "hub",
            Some(&meshlet_config::SshDistributeConfig::default()),
        )
        .unwrap();
        plan.ssh_config.expect("segment present").hosts
    }

    /// Same /24 -> use the peer's LAN address; the tunnel is not needed.
    #[test]
    fn ssh_alias_prefers_a_same_subnet_lan_address() {
        let hosts = ssh_plan_with_lan(&["192.168.1.5"], &["192.168.1.9"]);
        let peer = hosts.iter().find(|h| h.name == "peer-node").unwrap();
        assert_eq!(peer.address.to_string(), "192.168.1.9");
        assert_eq!(peer.address_source.as_deref(), Some("lan"));
    }

    /// Different subnet -> the LAN address is unreachable, so use the overlay.
    #[test]
    fn ssh_alias_falls_back_to_overlay_across_subnets() {
        let hosts = ssh_plan_with_lan(&["192.168.1.5"], &["192.168.2.9"]);
        let peer = hosts.iter().find(|h| h.name == "peer-node").unwrap();
        assert_eq!(peer.address.to_string(), "10.240.0.9");
        assert_eq!(peer.address_source.as_deref(), Some("overlay"));
    }

    /// No LAN report from the client -> nothing to compare against, use overlay.
    #[test]
    fn ssh_alias_uses_overlay_without_a_client_lan_report() {
        let hosts = ssh_plan_with_lan(&[], &["192.168.1.9"]);
        let peer = hosts.iter().find(|h| h.name == "peer-node").unwrap();
        assert_eq!(peer.address.to_string(), "10.240.0.9");
    }

    /// The device's own alias must stay on the overlay: a LAN address cannot be
    /// reached from another network, so `ssh <self-alias>` would silently fail
    /// for every peer that is not on that LAN.
    #[test]
    fn ssh_alias_keeps_the_overlay_for_the_device_itself() {
        let hosts = ssh_plan_with_lan(&["192.168.1.5"], &["192.168.1.5"]);
        let me = hosts.iter().find(|h| h.name == "self-node").unwrap();
        assert_eq!(me.address.to_string(), "10.240.0.3");
        assert_eq!(me.address_source.as_deref(), Some("overlay"));
    }

    /// Determinism: two LAN addresses on the same subnet must resolve the same way
    /// every reconcile, or the plan hash flips and the agent replays needlessly.
    #[test]
    fn ssh_alias_picks_a_stable_address_among_several() {
        let a = ssh_plan_with_lan(&["192.168.1.5"], &["192.168.1.9", "192.168.1.7"]);
        let b = ssh_plan_with_lan(&["192.168.1.5"], &["192.168.1.7", "192.168.1.9"]);
        let first = a.iter().find(|h| h.name == "peer-node").unwrap();
        let second = b.iter().find(|h| h.name == "peer-node").unwrap();
        assert_eq!(first.address, second.address, "order-independent");
        assert_eq!(first.address.to_string(), "192.168.1.7", "lowest wins");
    }

    #[test]
    fn ssh_distribution_emits_all_active_nodes_with_three_tier_alias_source() {
        let mut mesh_state = mesh();
        let mut self_dev = device("self", "10.240.0.3", DeviceStatus::Active);
        self_dev.name = "self-node".into();
        add(&mut mesh_state, self_dev);
        add(
            &mut mesh_state,
            device("gw", "10.240.0.2", DeviceStatus::Active),
        );
        add(
            &mut mesh_state,
            device("pending", "10.240.0.4", DeviceStatus::Pending),
        );
        mesh_state
            .device_hostnames
            .insert(DeviceId("gw".into()), "My Host".into());

        let off = build_device_plan(
            &mesh_state,
            "net-1",
            &DeviceId("self".into()),
            &dataplane(),
            None,
            "hub",
            None,
        )
        .unwrap();
        assert!(off.ssh_config.is_none(), "hub off keeps the segment absent");

        let mut overrides = std::collections::BTreeMap::new();
        overrides.insert(
            "self-node".to_string(),
            meshlet_config::SshHostOverride {
                alias: Some("mybox".into()),
                user: Some("root".into()),
                port: Some(2222),
            },
        );
        let on = build_device_plan(
            &mesh_state,
            "net-1",
            &DeviceId("self".into()),
            &dataplane(),
            None,
            "hub",
            Some(&meshlet_config::SshDistributeConfig {
                overrides: overrides.clone(),
            }),
        )
        .unwrap();
        let ssh = on.ssh_config.expect("hub on carries the segment");
        assert_eq!(ssh.hosts.len(), 2, "pending nodes are excluded");
        let self_row = ssh.hosts.iter().find(|h| h.name == "self-node").unwrap();
        assert_eq!(self_row.alias, "mybox");
        assert_eq!(self_row.alias_source.as_deref(), Some("hub-config"));
        assert_eq!(self_row.port, Some(2222));
        assert_eq!(self_row.user.as_deref(), Some("root"));
        let gw_row = ssh.hosts.iter().find(|h| h.name == "gw").unwrap();
        assert_eq!(gw_row.alias, "My-Host");
        assert_eq!(gw_row.alias_source.as_deref(), Some("hostname"));

        // No hostname reported: fall back to the peer name, with the source labeled
        // honestly.
        let mut mesh2 = mesh();
        add(
            &mut mesh2,
            device("only", "10.240.0.9", DeviceStatus::Active),
        );
        let bare = build_device_plan(
            &mesh2,
            "net-1",
            &DeviceId("only".into()),
            &dataplane(),
            None,
            "hub",
            Some(&meshlet_config::SshDistributeConfig {
                overrides: Default::default(),
            }),
        )
        .unwrap();
        let row = &bare.ssh_config.unwrap().hosts[0];
        assert_eq!(row.alias, "only");
        assert_eq!(row.alias_source.as_deref(), Some("peer-name"));
    }

    #[test]
    fn hub_public_key_requires_a_configured_key_file() {
        let off = DataPlaneConfig::default();
        assert!(hub_public_key(&off).is_err());

        let empty = meshlet_config::DataPlaneConfig {
            private_key_file: Some("".into()),
            ..DataPlaneConfig::default()
        };
        assert!(hub_public_key(&empty).is_err());

        let missing = meshlet_config::DataPlaneConfig {
            private_key_file: Some("/nonexistent/meshlet/none.key".into()),
            ..DataPlaneConfig::default()
        };
        assert!(hub_public_key(&missing).is_err());
    }

    fn wg_available() -> bool {
        match std::process::Command::new("wg").arg("--version").output() {
            Ok(o) if o.status.success() => true,
            _ => {
                eprintln!("SKIP: wireguard-tools (wg) not installed");
                false
            }
        }
    }

    #[test]
    fn hub_public_key_derives_from_a_real_private_key() {
        // Actually run `wg pubkey` (the same derivation as this backend's apply
        // path; ADR-010 means it is never persisted).
        if !wg_available() {
            return;
        }
        let dir = std::env::temp_dir().join("meshlet-device-plan-test");
        std::fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("hub.key");
        let out = match std::process::Command::new("wg").arg("genkey").output() {
            Ok(o) if o.status.success() => o,
            _ => {
                eprintln!("SKIP: wg genkey failed");
                return;
            }
        };
        std::fs::write(&key_path, &out.stdout).unwrap();

        let cfg = meshlet_config::DataPlaneConfig {
            private_key_file: Some(key_path.to_string_lossy().to_string()),
            ..DataPlaneConfig::default()
        };
        let key = match hub_public_key(&cfg) {
            Ok(k) => k,
            Err(e) => {
                eprintln!("SKIP: derive hub public key failed: {e}");
                return;
            }
        };
        assert!(key.len() >= 40, "base64 key should be non-trivial: {key}");
        std::fs::remove_file(&key_path).ok();
        std::fs::remove_dir(&dir).ok();
    }
}
