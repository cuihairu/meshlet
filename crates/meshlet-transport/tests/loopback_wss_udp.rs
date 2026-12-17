//! Real loopback WSS (RFC 6455 over TLS 1.3) + UDP integration tests (ADR-018 §6.2).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use meshlet_transport::{
    mint_ticket, run_udp_over_wss_client, run_wss_udp_ingress, PathAuth, PeerAuthorizer,
    TlsClientConfig, TlsIngressAuth, TlsServerConfig, TransportError, DEFAULT_WS_PATH,
};
use tokio::net::{TcpListener, UdpSocket};
use tokio_util::sync::CancellationToken;

const CERT_PEM: &str = include_str!("fixtures/localhost-cert.pem");
const KEY_PEM: &str = include_str!("fixtures/localhost-key.pem");
const HMAC_KEY: [u8; 32] = [77u8; 32];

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

fn auth_for(peer_key: &str) -> PathAuth {
    let expires = now_unix() + 600;
    PathAuth {
        relay_id: "relay-wss".into(),
        peer_public_key: peer_key.into(),
        expires_at_unix: expires,
        ticket: mint_ticket(&HMAC_KEY, "relay-wss", peer_key, expires).unwrap(),
    }
}

async fn spawn_wss_ingress(
    allowed: &'static [&'static str],
    wg_target: SocketAddr,
) -> (SocketAddr, CancellationToken) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let child = cancel.child_token();
    let authorizer: PeerAuthorizer =
        Arc::new(move |relay_id, peer_key| relay_id == "relay-wss" && allowed.contains(&peer_key));
    tokio::spawn(async move {
        let _ = run_wss_udp_ingress(
            listener,
            server_tls(),
            TlsIngressAuth {
                hmac_key: Arc::new(HMAC_KEY),
                relay_id: "relay-wss".into(),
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
async fn wss_udp_roundtrip() {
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
                    let mut reply = b"WSS-REPLY:".to_vec();
                    reply.extend_from_slice(&buf[..n]);
                    let _ = wg_remote.send_to(&reply, src).await;
                }
            }
        }
    });

    let (ingress_addr, ingress_cancel) = spawn_wss_ingress(&["peer-wss-a"], wg_target).await;
    let kernel_wg = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pump_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pump_addr = pump_udp.local_addr().unwrap();
    let pump_cancel = CancellationToken::new();
    let pc = pump_cancel.child_token();
    let mut pump = tokio::spawn(async move {
        run_udp_over_wss_client(
            pump_udp,
            ingress_addr,
            pinned_client(),
            DEFAULT_WS_PATH,
            auth_for("peer-wss-a"),
            pc,
        )
        .await
    });

    let payload = vec![0x3Cu8; 1400];
    kernel_wg.send_to(&payload, pump_addr).await.unwrap();
    let mut buf = [0u8; 65536];
    let (n, src) = tokio::select! {
        res = tokio::time::timeout(Duration::from_secs(5), kernel_wg.recv_from(&mut buf)) => {
            res.expect("WSS roundtrip within 5s").unwrap()
        }
        early = &mut pump => panic!("WSS pump exited early: {early:?}"),
    };
    assert_eq!(src, pump_addr);
    assert_eq!(
        &buf[..n],
        &[b"WSS-REPLY:".as_slice(), payload.as_slice()].concat()
    );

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
async fn wss_wrong_path_and_bad_ticket_never_forward_udp() {
    let wg_remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let wg_target = wg_remote.local_addr().unwrap();
    let (ingress_addr, ingress_cancel) = spawn_wss_ingress(&["peer-wss-a"], wg_target).await;

    // 1. Wrong WebSocket path: HTTP upgrade fails before PathAuth.
    let wrong_path_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let err = run_udp_over_wss_client(
        wrong_path_udp,
        ingress_addr,
        pinned_client(),
        "/not-meshlet",
        auth_for("peer-wss-a"),
        CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, TransportError::Io(_)), "{err}");

    // 2. Valid WSS upgrade but forged ticket: PathAuth rejected before any UDP.
    let bad_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut bad_auth = auth_for("peer-wss-a");
    bad_auth.ticket = mint_ticket(&[9u8; 32], "relay-wss", "peer-wss-a", now_unix() + 600).unwrap();
    let err = run_udp_over_wss_client(
        bad_udp,
        ingress_addr,
        pinned_client(),
        DEFAULT_WS_PATH,
        bad_auth,
        CancellationToken::new(),
    )
    .await
    .unwrap_err();
    // Server rejects PathAuth and closes the stream; the dialer observes a
    // closed stream (EOF / TLS unexpected EOF), never a successful session.
    assert!(
        matches!(err, TransportError::Io(_) | TransportError::Auth(_)),
        "{err}"
    );

    let mut buf = [0u8; 64];
    assert!(
        tokio::time::timeout(Duration::from_millis(200), wg_remote.recv_from(&mut buf))
            .await
            .is_err(),
        "no UDP may reach the kernel WG socket on failed WSS admission"
    );
    ingress_cancel.cancel();
}
