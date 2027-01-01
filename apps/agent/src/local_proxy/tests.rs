use super::*;
use meshlet_domain::DeviceId;
use meshlet_network::WgPeerDiagnostic;

fn plan() -> Plan {
    Plan {
        address: "10.240.0.7".parse().unwrap(),
        scope: "10.240.0.0/16".parse().unwrap(),
        relays: BTreeSet::from(["hub".into()]),
    }
}
fn peer() -> ServicePeer {
    ServicePeer {
        device_id: DeviceId("peer".into()),
        name: "office".into(),
        public_key: "peer-key".into(),
        virtual_ipv4: "10.240.0.3".parse().unwrap(),
        host_info: None,
    }
}
fn directory() -> ServiceDirectory {
    ServiceDirectory {
        device_id: DeviceId("host".into()),
        network_id: "network".into(),
        scope: plan().scope,
        address: plan().address,
        peers: vec![peer()],
    }
}
fn wg(key: &str, allowed: &str) -> WgPeerDiagnostic {
    WgPeerDiagnostic {
        public_key: key.into(),
        allowed_ips: allowed.into(),
        endpoint: String::new(),
        last_handshake: 0,
        tx_bytes: 0,
        rx_bytes: 0,
    }
}
#[test]
fn wireguard_uses_the_most_specific_cryptokey_owner() {
    let mut rows = vec![wg("hub", "0.0.0.0/0, 10.240.0.0/16")];
    let verify = |rows: &[WgPeerDiagnostic]| ingress::correct_owner(rows, &plan(), &peer());
    assert!(!verify(&[]));
    assert!(!verify(&[wg("hub", "0.0.0.0/0")]));
    assert!(verify(&rows));
    rows.push(wg("stale-key", "10.240.0.3/32"));
    assert!(!verify(&rows));
    rows[1] = wg("peer-key", "10.240.0.3/32");
    assert!(verify(&rows));
    rows[1] = wg("peer-key", "10.240.0.0/24");
    assert!(!verify(&rows));
}
#[test]
fn empty_duplicate_stale_and_wrong_plan_directories_cannot_authorize() {
    let cache = ProxyCache::default();
    cache.update_directory(0, Some(directory()));
    assert!(cache.status().peers.is_empty());
    cache.shared.lock().unwrap().plan = Some(plan());
    let mut dup = directory();
    dup.peers.push(peer());
    cache.update_directory(0, Some(dup));
    assert!(cache.status().peers.is_empty());
    cache.update_directory(0, Some(directory()));
    let lifetime = cache.shared.lock().unwrap().lifetime.clone();
    let mut updated = directory();
    updated.peers[0].name = "renamed".into();
    cache.update_directory(0, Some(updated.clone()));
    assert!(!lifetime.is_cancelled());
    updated.peers[0].public_key = "replacement".into();
    cache.update_directory(0, Some(updated));
    assert!(lifetime.is_cancelled());
    cache.shared.lock().unwrap().directory.as_mut().unwrap().0 = Instant::now() - DIRECTORY_TTL;
    assert!(cache.status().peers.is_empty());
    cache.set_plan(None);
    cache.shared.lock().unwrap().plan = Some(plan());
    cache.update_directory(0, Some(directory()));
    assert!(cache.status().peers.is_empty());
}
#[test]
fn proxy_dedup_and_relay_only_discovery() {
    let cache = ProxyCache::default();
    cache.shared.lock().unwrap().plan = Some(plan());
    let service = PublishedService {
        name: "OneAPI".into(),
        port: 13000,
        launch: "http".into(),
        ..Default::default()
    };
    let mut dir = directory();
    dir.peers[0].host_info = Some(HostInfo {
        services: vec![service.clone()],
        ..Default::default()
    });
    cache.update_directory(0, Some(dir));
    let mut peers = vec![];
    cache.merge_peers(&mut peers);
    assert_eq!(peers[0].mode, "hub_relay");
    assert_eq!(
        peers[0].host_info.as_ref().unwrap().services[0].name,
        "OneAPI"
    );
    let mut info = HostInfo {
        services: vec![PublishedService {
            port: 13000,
            ..Default::default()
        }],
        ..Default::default()
    };
    let mut snapshot = HostInfoSnapshot {
        os: String::new(),
        os_version: String::new(),
        services: vec![],
        reported_at_ms: None,
    };
    cache.shared.lock().unwrap().reserved.insert(13000);
    cache
        .shared
        .lock()
        .unwrap()
        .advertised
        .push(service.clone());
    cache.advertise(0, &mut info, &mut snapshot);
    assert_eq!(info.services, vec![service]);
    cache.update_directory(0, None);
    cache.merge_peers(&mut peers);
    assert!(peers[0].host_info.is_none());
    cache.advertise(0, &mut info, &mut snapshot);
    assert!(info.services.is_empty());
}

struct Loopback;
impl IngressPolicy for Loopback {
    fn trusted_control(&self) -> bool {
        true
    }
    fn tunnel(&self, address: Ipv4Addr) -> Option<Tunnel> {
        Some(Tunnel {
            address,
            name: "test".into(),
            index: 1,
        })
    }
    fn bind(
        &self,
        _: &Tunnel,
        port: u16,
        sources: &[Ipv4Addr],
    ) -> io::Result<(std::net::TcpListener, Option<Allowance>)> {
        assert!(!sources.is_empty());
        let socket = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
        socket.set_nonblocking(true)?;
        Ok((socket, None))
    }
    fn verify(&self, _: &Tunnel, _: &Plan, source: &ServicePeer) -> bool {
        source.virtual_ipv4.is_loopback()
    }
}

async fn wait_state(cache: &ProxyCache, expected: Option<&str>) {
    cache.changed.notify_one();
    tokio::time::timeout(Duration::from_secs(5), async {
        while cache.status().states.get("jump").map(String::as_str) != expected {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("proxy state did not converge");
}

/// Real sockets, registry reload and controller tasks. Only the WG/OS/Hub
/// boundary is a fake: tests must not touch routes or the machine firewall.
#[tokio::test]
async fn reload_revokes_live_stream_and_restores_after_restart() {
    use meshlet_publish::proxy::AccessMode;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    let cache = ProxyCache::default();
    let mut dir = directory();
    dir.address = "127.0.0.2".parse().unwrap();
    dir.scope = "127.0.0.0/8".parse().unwrap();
    dir.peers[0].virtual_ipv4 = Ipv4Addr::LOCALHOST;
    cache.shared.lock().unwrap().plan = Some(Plan {
        address: dir.address,
        scope: dir.scope,
        ..plan()
    });
    cache.update_directory(0, Some(dir.clone()));
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = occupied.local_addr().unwrap();
    let root = std::env::temp_dir().join(format!(
        "meshlet-proxy-runtime-{}-{}",
        std::process::id(),
        addr.port()
    ));
    std::fs::create_dir(&root).unwrap();
    let path = root.join("registry.toml");
    let mut registry = ProxyRegistry {
        owner: ProxyOwner::from(&dir),
        proxy_services: vec![ProxyConfig {
            id: "jump".into(),
            name: "jump".into(),
            listen_port: addr.port(),
            target: upstream.local_addr().unwrap().to_string(),
            kind: "tcp".into(),
            enabled: true,
            advertise: true,
            access_mode: AccessMode::AllMesh,
            allow_ips: vec![],
            bindings: BTreeMap::new(),
        }],
    };
    registry.save(&path).unwrap();
    let stop = CancellationToken::new();
    let manager = tokio::spawn(manage(
        cache.clone(),
        path.clone(),
        Arc::new(Loopback),
        stop.clone(),
    ));
    wait_state(&cache, Some("port_in_use")).await;
    assert!(cache.shared.lock().unwrap().advertised.is_empty());
    drop(occupied);
    wait_state(&cache, Some("listening")).await;
    assert_eq!(cache.shared.lock().unwrap().advertised.len(), 1);
    let mut client = TcpStream::connect(addr).await.unwrap();
    let (mut server, _) = tokio::time::timeout(Duration::from_secs(3), upstream.accept())
        .await
        .unwrap()
        .unwrap();
    client.write_all(b"before revoke").await.unwrap();
    let mut buf = [0; 13];
    tokio::time::timeout(Duration::from_secs(3), server.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"before revoke");
    registry.proxy_services[0].access_mode = AccessMode::Allowlist;
    registry.save(&path).unwrap();
    wait_state(&cache, Some("blocked")).await;
    assert!(cache.shared.lock().unwrap().advertised.is_empty());
    assert!(
        !matches!(tokio::time::timeout(Duration::from_secs(3),server.read(&mut buf)).await.unwrap(),Ok(n) if n>0)
    );
    registry.proxy_services[0]
        .allow_ips
        .push("127.0.0.1".into());
    registry.proxy_services[0]
        .bindings
        .insert(Ipv4Addr::LOCALHOST, "peer".into());
    registry.save(&path).unwrap();
    wait_state(&cache, Some("listening")).await;
    stop.cancel();
    manager.await.unwrap();
    wait_state(&cache, None).await;
    let stop = CancellationToken::new();
    let manager = tokio::spawn(manage(
        cache.clone(),
        path.clone(),
        Arc::new(Loopback),
        stop.clone(),
    ));
    wait_state(&cache, Some("listening")).await;
    registry.proxy_services[0].enabled = false;
    registry.save(&path).unwrap();
    wait_state(&cache, Some("disabled")).await;
    std::fs::remove_file(&path).unwrap();
    wait_state(&cache, None).await;
    stop.cancel();
    manager.await.unwrap();
    std::fs::remove_dir(&root).unwrap();
}
