//! Real loopback TLS 1.3 + UDP integration tests for ADR-018 §6.2:
//! `local kernel WG socket → UDP-over-TLS client pump → TLS-443 →
//! authenticated relay ingress → per-conn loopback UDP → remote kernel WG`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use meshlet_transport::{
    mint_ticket, run_tls_udp_ingress, run_udp_over_tls_client, PathAuth, PeerAuthorizer,
    TlsClientConfig, TlsIngressAuth, TlsServerConfig, TransportError, DEFAULT_WS_PATH,
};
use tokio::net::{TcpListener, UdpSocket};
use tokio_util::sync::CancellationToken;

const CERT_PEM: &str = include_str!("fixtures/localhost-cert.pem");
const KEY_PEM: &str = include_str!("fixtures/localhost-key.pem");
const HMAC_KEY: [u8; 32] = [42u8; 32];

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn server_tls() -> TlsServerConfig {
    TlsServerConfig {
        cert_chain_pem: CERT_PEM.to_string(),
        private_key_pem: KEY_PEM.to_string(),
    }
}

fn pinned_client() -> TlsClientConfig {
    TlsClientConfig {
        server_name: "localhost".into(),
        pinned_cert_pem: Some(CERT_PEM.to_string()),
    }
}

fn authorizer_for(allowed: &[&str]) -> PeerAuthorizer {
    let keys: Vec<String> = allowed.iter().map(|s| s.to_string()).collect();
    Arc::new(move |relay_id: &str, peer_key: &str| {
        relay_id == "relay-1" && keys.iter().any(|k| k == peer_key)
    })
}

fn auth_for(relay_id: &str, peer_key: &str, expires_at: i64) -> PathAuth {
    let ticket = mint_ticket(&HMAC_KEY, relay_id, peer_key, expires_at).unwrap();
    PathAuth {
        relay_id: relay_id.into(),
        peer_public_key: peer_key.into(),
        expires_at_unix: expires_at,
        ticket,
    }
}

async fn spawn_ingress(
    authorizer: PeerAuthorizer,
    wg_target: SocketAddr,
) -> (SocketAddr, CancellationToken) {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_test_writer()
        .try_init();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let child = cancel.child_token();
    tokio::spawn(async move {
        let _ = run_tls_udp_ingress(
            listener,
            server_tls(),
            TlsIngressAuth {
                hmac_key: Arc::new(HMAC_KEY),
                relay_id: "relay-1".into(),
                authorizer,
            },
            DEFAULT_WS_PATH.to_string(),
            wg_target,
            child,
        )
        .await;
    });
    (addr, cancel)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_roundtrip_over_authenticated_tls() {
    // Remote "kernel WireGuard" socket: echoes every datagram back to its source.
    let wg_remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let wg_target = wg_remote.local_addr().unwrap();
    let echo_cancel = CancellationToken::new();
    let ec = echo_cancel.child_token();
    tokio::spawn(async move {
        let mut buf = [0u8; 65536];
        loop {
            tokio::select! {
                _ = ec.cancelled() => break,
                Ok((n, src)) = wg_remote.recv_from(&mut buf) => {
                    let mut reply = b"WG-REPLY:".to_vec();
                    reply.extend_from_slice(&buf[..n]);
                    let _ = wg_remote.send_to(&reply, src).await;
                }
            }
        }
    });

    let (ingress_addr, ingress_cancel) =
        spawn_ingress(authorizer_for(&["peer-pub-a"]), wg_target).await;

    // Local "kernel WireGuard" socket sends to the client pump's loopback port.
    let kernel_wg = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pump_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pump_addr = pump_udp.local_addr().unwrap();
    let pump_cancel = CancellationToken::new();
    let pc = pump_cancel.child_token();
    let auth = auth_for("relay-1", "peer-pub-a", now_unix() + 600);
    let mut pump = tokio::spawn(async move {
        run_udp_over_tls_client(pump_udp, ingress_addr, pinned_client(), auth, pc).await
    });

    // 1400-byte WireGuard-like payload (typical full-MTU tunnel packet).
    let payload = vec![0x5Au8; 1400];
    kernel_wg.send_to(&payload, pump_addr).await.unwrap();

    let mut buf = [0u8; 65536];
    let (n, src) = tokio::select! {
        res = tokio::time::timeout(Duration::from_secs(5), kernel_wg.recv_from(&mut buf)) => {
            res.expect("roundtrip within 5s").unwrap()
        }
        early = &mut pump => panic!("client pump exited early: {early:?}"),
    };
    assert_eq!(src, pump_addr);
    assert_eq!(
        &buf[..n],
        &[b"WG-REPLY:".as_slice(), payload.as_slice()].concat()
    );

    // Cancel the pump first and observe its exit before tearing down the
    // ingress/echo sockets; otherwise a remote EOF can win the select! race
    // against the local cancellation branch under heavy load.
    pump_cancel.cancel();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), pump)
            .await
            .unwrap()
            .unwrap(),
        Err(TransportError::Cancelled)
    ));
    ingress_cancel.cancel();
    echo_cancel.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn untrusted_ca_and_invalid_auth_never_forward_udp() {
    let wg_remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let wg_target = wg_remote.local_addr().unwrap();
    let (ingress_addr, ingress_cancel) =
        spawn_ingress(authorizer_for(&["peer-pub-a"]), wg_target).await;

    // 1. No pinned cert: webpki roots MUST reject our self-signed test cert.
    let untrusted_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let untrusted = run_udp_over_tls_client(
        untrusted_udp,
        ingress_addr,
        TlsClientConfig {
            server_name: "localhost".into(),
            pinned_cert_pem: None,
        },
        auth_for("relay-1", "peer-pub-a", now_unix() + 600),
        CancellationToken::new(),
    )
    .await;
    assert!(
        matches!(untrusted, Err(TransportError::Tls(_))),
        "self-signed cert without pinning must fail TLS verification: {untrusted:?}"
    );

    // 2. Valid TLS pin, but wrong ticket (minted with another key).
    let bad_mac = PathAuth {
        relay_id: "relay-1".into(),
        peer_public_key: "peer-pub-a".into(),
        expires_at_unix: now_unix() + 600,
        ticket: mint_ticket(&[7u8; 32], "relay-1", "peer-pub-a", now_unix() + 600).unwrap(),
    };
    // 3. Expired ticket.
    let expired = auth_for("relay-1", "peer-pub-a", now_unix() - 5);
    // 4. Valid ticket for a peer NOT in the relay's authorized plan.
    let unauthorized = auth_for("relay-1", "peer-pub-b", now_unix() + 600);

    for (idx, auth) in [bad_mac, expired, unauthorized].into_iter().enumerate() {
        let pump_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pump_addr = pump_udp.local_addr().unwrap();
        let kernel = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cancel = CancellationToken::new();
        let pump = tokio::spawn(run_udp_over_tls_client(
            pump_udp,
            ingress_addr,
            pinned_client(),
            auth,
            cancel.child_token(),
        ));
        kernel
            .send_to(format!("probe-{idx}").as_bytes(), pump_addr)
            .await
            .unwrap();
        // Either the pump errors on TLS EOF/reset, or stays up waiting while
        // the server dropped the unauthenticated stream — either way zero
        // datagrams may ever reach wg_target.
        let mut buf = [0u8; 256];
        let got =
            tokio::time::timeout(Duration::from_millis(300), wg_remote.recv_from(&mut buf)).await;
        assert!(got.is_err(), "case {idx}: unauthorized datagram reached WG");
        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(1), pump).await;
    }

    ingress_cancel.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_peers_have_isolated_return_paths() {
    // Simulated kernel WG: records the distinct source port of each peer and
    // replies to that exact source port.
    let wg_remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let wg_target = wg_remote.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let ec = cancel.child_token();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            tokio::select! {
                _ = ec.cancelled() => break,
                Ok((n, src)) = wg_remote.recv_from(&mut buf) => {
                    let mut reply = format!("{}|", src.port()).into_bytes();
                    reply.extend_from_slice(&buf[..n]);
                    let _ = wg_remote.send_to(&reply, src).await;
                }
            }
        }
    });

    let (ingress_addr, ingress_cancel) =
        spawn_ingress(authorizer_for(&["peer-pub-a", "peer-pub-b"]), wg_target).await;

    let mut pumps = Vec::new();
    let mut kernels = Vec::new();
    let mut ports = Vec::new();
    for (peer, msg) in [
        ("peer-pub-a", b"from-A".as_slice()),
        ("peer-pub-b", b"from-B".as_slice()),
    ] {
        let kernel = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pump_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pump_addr = pump_udp.local_addr().unwrap();
        let pc = cancel.child_token();
        pumps.push(tokio::spawn(run_udp_over_tls_client(
            pump_udp,
            ingress_addr,
            pinned_client(),
            auth_for("relay-1", peer, now_unix() + 600),
            pc,
        )));
        kernel.send_to(msg, pump_addr).await.unwrap();
        kernels.push(kernel);
    }

    let mut seen_ports = Vec::new();
    for (kernel, msg) in kernels
        .iter()
        .zip([b"from-A".as_slice(), b"from-B".as_slice()])
    {
        let mut buf = [0u8; 256];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), kernel.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let text = std::str::from_utf8(&buf[..n]).unwrap();
        let (port, payload) = text.split_once('|').unwrap();
        assert_eq!(payload.as_bytes(), msg);
        seen_ports.push(port.parse::<u16>().unwrap());
    }
    assert_ne!(
        seen_ports[0], seen_ports[1],
        "each TLS peer gets its own loopback UDP source port on the relay"
    );
    ports.extend(seen_ports);
    assert_eq!(ports.len(), 2);

    cancel.cancel();
    ingress_cancel.cancel();
    for p in pumps {
        let _ = tokio::time::timeout(Duration::from_secs(1), p).await;
    }
}
