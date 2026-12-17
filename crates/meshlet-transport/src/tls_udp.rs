//! UDP-over-TLS-443 dialer pump and authenticated relay ingress (ADR-018 §6.2).
//!
//! Topology:
//! ```text
//! kernel WG (peer endpoint = 127.0.0.1:P)
//!     │  UDP (loopback only)
//!     ▼
//! run_udp_over_tls_client ── TLS 1.3 (TCP-443) ──► run_tls_udp_ingress
//!                                                      │  Auth frame: PathAuth (HMAC ticket)
//!                                                      ▼
//!                                              per-conn 127.0.0.1:Q UDP socket
//!                                                      │
//!                                                      ▼
//!                                              peer kernel WG (127.0.0.1:51820)
//! ```
//!
//! Security invariants:
//! - **TLS verification is never disabled**: clients use `webpki-roots` plus an
//!   optional operator-pinned PEM certificate (self-signed / private CA relay).
//! - **Loopback-only UDP**: the dialer pump drops any non-loopback UDP sender,
//!   and the ingress only accepts datagrams returning from `wg_target`.
//! - **Authenticated before forwarding**: the first TLS frame must be
//!   `PathAuth` within [`AUTH_TIMEOUT_SECS`]; HMAC ticket + relay id + plan
//!   membership (`PeerAuthorizer`) all pass before a single UDP byte moves.
//! - **Per-connection return socket**: every accepted TLS stream gets its own
//!   ephemeral `127.0.0.1` UDP socket toward the peer's kernel WG, so kernel
//!   WireGuard roaming binds each peer's endpoint to its own TLS stream and
//!   one peer's traffic can never be delivered to another peer's stream.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex;
use tokio_rustls::client::TlsStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;

use crate::error::TransportError;
use crate::frame::{encode_frame, FrameDecoder, FRAME_AUTH, FRAME_DATAGRAM, MAX_FRAME_PAYLOAD};
use crate::ticket::PathAuth;
use crate::ws::{client_handshake, server_handshake};

/// Maximum time for the dialer to present a valid `PathAuth` after TCP accept.
pub const AUTH_TIMEOUT_SECS: u64 = 5;
/// TCP/TLS connect timeout for the dialer pump.
pub const CONNECT_TIMEOUT_SECS: u64 = 5;

/// Authorizes `(relay_id, peer_public_key)` against the relay's live plan.
pub type PeerAuthorizer = Arc<dyn Fn(&str, &str) -> bool + Send + Sync>;

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Process-wide or explicit rustls crypto provider.
///
/// Under workspace feature unification both `ring` and `aws-lc-rs` can be
/// enabled at once; `ClientConfig::builder()` / `ServerConfig::builder()`
/// panic in that configuration unless a provider is chosen explicitly.
/// Honors an already-installed process default and otherwise selects
/// `aws-lc-rs` deterministically without mutating global state.
pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    match rustls::crypto::CryptoProvider::get_default() {
        Some(installed) => Arc::clone(installed),
        None => Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
    }
}

/// Decode a single PEM block (`-----BEGIN <label>-----` … `-----END <label>-----`).
fn decode_pem_block(pem: &str, expected_label: &str) -> Result<Vec<u8>, TransportError> {
    let begin = format!("-----BEGIN {expected_label}-----");
    let end = format!("-----END {expected_label}-----");
    let start = pem
        .find(&begin)
        .ok_or_else(|| TransportError::Tls(format!("missing PEM block {begin}")))?;
    let rest = &pem[start + begin.len()..];
    let stop = rest
        .find(&end)
        .ok_or_else(|| TransportError::Tls(format!("missing PEM terminator {end}")))?;
    let body: String = rest[..stop]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    data_encoding::BASE64
        .decode(body.as_bytes())
        .map_err(|e| TransportError::Tls(format!("invalid base64 in {expected_label}: {e}")))
}

fn parse_cert_chain(pem: &str) -> Result<Vec<CertificateDer<'static>>, TransportError> {
    let mut out = Vec::new();
    let mut rest = pem;
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    while let Some(start) = rest.find(BEGIN) {
        let after = &rest[start..];
        let block = decode_pem_block(after, "CERTIFICATE")?;
        out.push(CertificateDer::from(block));
        let end = after
            .find("-----END CERTIFICATE-----")
            .ok_or_else(|| TransportError::Tls("unterminated CERTIFICATE block".into()))?;
        rest = &after[end + "-----END CERTIFICATE-----".len()..];
    }
    if out.is_empty() {
        return Err(TransportError::Tls("no CERTIFICATE block in PEM".into()));
    }
    Ok(out)
}

fn parse_private_key(pem: &str) -> Result<PrivateKeyDer<'static>, TransportError> {
    if pem.contains("-----BEGIN PRIVATE KEY-----") {
        let der = decode_pem_block(pem, "PRIVATE KEY")?;
        return PrivateKeyDer::try_from(der)
            .map_err(|e| TransportError::Tls(format!("invalid PKCS#8 key: {e}")));
    }
    if pem.contains("-----BEGIN RSA PRIVATE KEY-----") {
        let der = decode_pem_block(pem, "RSA PRIVATE KEY")?;
        return Ok(PrivateKeyDer::Pkcs1(
            rustls::pki_types::PrivatePkcs1KeyDer::from(der),
        ));
    }
    if pem.contains("-----BEGIN EC PRIVATE KEY-----") {
        let der = decode_pem_block(pem, "EC PRIVATE KEY")?;
        return Ok(PrivateKeyDer::Sec1(
            rustls::pki_types::PrivateSec1KeyDer::from(der),
        ));
    }
    Err(TransportError::Tls(
        "no supported PRIVATE KEY block in PEM (PKCS#8 / PKCS#1 / SEC1)".into(),
    ))
}

/// Client-side TLS settings: SNI/verification name plus an optional pinned
/// PEM certificate (self-signed relay or private CA). Standard WebPKI roots
/// are always loaded; verification is never bypassed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsClientConfig {
    pub server_name: String,
    pub pinned_cert_pem: Option<String>,
}

impl TlsClientConfig {
    pub fn connector(&self) -> Result<TlsConnector, TransportError> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(pem) = &self.pinned_cert_pem {
            for cert in parse_cert_chain(pem)? {
                roots.add(cert).map_err(TransportError::tls)?;
            }
        }
        let config = rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(TransportError::tls)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(TlsConnector::from(Arc::new(config)))
    }
}

/// Server-side TLS settings (PEM certificate chain + PEM private key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsServerConfig {
    pub cert_chain_pem: String,
    pub private_key_pem: String,
}

impl TlsServerConfig {
    pub fn acceptor(&self) -> Result<TlsAcceptor, TransportError> {
        let certs = parse_cert_chain(&self.cert_chain_pem)?;
        let key = parse_private_key(&self.private_key_pem)?;
        let config = rustls::ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(TransportError::tls)?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(TransportError::tls)?;
        Ok(TlsAcceptor::from(Arc::new(config)))
    }
}

/// Read the next complete frame, **always draining already-buffered bytes in
/// `decoder` before awaiting more stream bytes**. This is load-bearing when a
/// peer pipelines `Auth` + the first `Datagram` (or back-to-back datagrams)
/// into a single TCP segment: the frame after the first is already sitting in
/// `decoder` and no further TCP read will arrive to wake the loop.
async fn read_next_frame<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    decoder: &mut FrameDecoder,
    buf: &mut [u8],
) -> Result<(u8, Vec<u8>), TransportError> {
    loop {
        if let Some(frame) = decoder.next_frame()? {
            return Ok(frame);
        }
        let n = reader.read(buf).await?;
        if n == 0 {
            return Err(TransportError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "TLS stream closed",
            )));
        }
        decoder.push(&buf[..n])?;
    }
}

/// Optional native-UDP recovery probe for a path currently riding TLS-443
/// (ADR-018 §6.2: `TLS-443 → UDP recovery confirmed → WG-UDP`).
///
/// WireGuard silently drops unauthenticated UDP packets, so a plain UDP ping
/// to a WG port can never prove reachability. Instead, while kernel WG runs
/// over TLS, the pump mirrors outbound **WireGuard Handshake Initiation**
/// packets (`type = 1`, 148 bytes — already generated by kernel WG for
/// keepalives/traffic) to the peer's native `wg_udp` socket, and feeds any
/// authentic **Handshake Response** (`type = 2`, 92 bytes) / Cookie / Data
/// packets arriving from that exact socket back into local kernel WG.
///
/// This proves end-to-end UDP reachability cryptographically (only the peer's
/// static private key can answer our Noise initiation) while keeping both
/// sides' Noise sessions consistent (kernel WG consumes the response itself).
#[derive(Clone)]
pub struct UdpRecoveryProbe {
    /// The peer relay's native `wg_udp` endpoint.
    pub remote_udp: SocketAddr,
    /// Local bind address for the probe socket (`0.0.0.0:0` in production,
    /// `127.0.0.1:0` in loopback tests).
    pub bind_addr: SocketAddr,
    /// Monotonic count of authentic Handshake Responses seen from `remote_udp`.
    pub responses: Arc<std::sync::atomic::AtomicU64>,
}

/// WireGuard Handshake Initiation (`type = 1`, reserved zero, 148 bytes).
pub fn is_wg_handshake_initiation(packet: &[u8]) -> bool {
    packet.len() == 148 && packet[0] == 1 && packet[1..4] == [0, 0, 0]
}

/// Run the dialing side of a UDP-over-TLS path until `cancel` or a transport
/// error (the caller supervises reconnects / `decide_transport_fallback`).
///
/// `local_udp` should be bound to `127.0.0.1:0` by the caller (so the kernel
/// WireGuard peer's `endpoint` can be set to `local_udp.local_addr()` before
/// spawning). Only packets from a loopback source address are accepted.
pub async fn run_udp_over_tls_client(
    local_udp: UdpSocket,
    remote: SocketAddr,
    tls: TlsClientConfig,
    auth: PathAuth,
    cancel: CancellationToken,
) -> Result<(), TransportError> {
    run_udp_over_tls_client_probed(local_udp, remote, tls, auth, None, cancel).await
}

async fn connect_tls(
    remote: SocketAddr,
    tls: &TlsClientConfig,
) -> Result<TlsStream<TcpStream>, TransportError> {
    let server_name = ServerName::try_from(tls.server_name.clone()).map_err(|e| {
        TransportError::Tls(format!("invalid server name {:?}: {e}", tls.server_name))
    })?;
    let connector = tls.connector()?;
    let tcp = tokio::time::timeout(
        Duration::from_secs(CONNECT_TIMEOUT_SECS),
        TcpStream::connect(remote),
    )
    .await
    .map_err(|_| TransportError::Tls("TCP connect timed out".into()))??;
    tcp.set_nodelay(true).ok();
    tokio::time::timeout(
        Duration::from_secs(CONNECT_TIMEOUT_SECS),
        connector.connect(server_name, tcp),
    )
    .await
    .map_err(|_| TransportError::Tls("TLS handshake timed out".into()))?
    .map_err(TransportError::tls)
}

/// [`run_udp_over_tls_client`] with an optional native-UDP recovery probe.
pub async fn run_udp_over_tls_client_probed(
    local_udp: UdpSocket,
    remote: SocketAddr,
    tls: TlsClientConfig,
    auth: PathAuth,
    probe: Option<UdpRecoveryProbe>,
    cancel: CancellationToken,
) -> Result<(), TransportError> {
    let stream = connect_tls(remote, &tls).await?;
    run_udp_pump_over_stream(local_udp, stream, auth, probe, cancel).await
}

/// Run the dialing side of a UDP-over-WSS path (RFC 6455 over TLS 1.3).
pub async fn run_udp_over_wss_client(
    local_udp: UdpSocket,
    remote: SocketAddr,
    tls: TlsClientConfig,
    ws_path: &str,
    auth: PathAuth,
    cancel: CancellationToken,
) -> Result<(), TransportError> {
    run_udp_over_wss_client_probed(local_udp, remote, tls, ws_path, auth, None, cancel).await
}

/// [`run_udp_over_wss_client`] with an optional native-UDP recovery probe.
pub async fn run_udp_over_wss_client_probed(
    local_udp: UdpSocket,
    remote: SocketAddr,
    tls: TlsClientConfig,
    ws_path: &str,
    auth: PathAuth,
    probe: Option<UdpRecoveryProbe>,
    cancel: CancellationToken,
) -> Result<(), TransportError> {
    let host_header = if tls.server_name.contains(':') {
        format!(
            "[{}]:{}",
            tls.server_name.trim_matches(['[', ']']),
            remote.port()
        )
    } else {
        format!("{}:{}", tls.server_name, remote.port())
    };
    let stream = connect_tls(remote, &tls).await?;
    let ws = client_handshake(stream, &host_header, ws_path).await?;
    run_udp_pump_over_stream(local_udp, ws, auth, probe, cancel).await
}

async fn run_udp_pump_over_stream<S>(
    local_udp: UdpSocket,
    stream: S,
    auth: PathAuth,
    probe: Option<UdpRecoveryProbe>,
    cancel: CancellationToken,
) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut tls_read, mut tls_write) = tokio::io::split(stream);
    let auth_body = serde_json::to_vec(&auth)
        .map_err(|e| TransportError::Auth(format!("encode PathAuth: {e}")))?;
    let auth_frame = encode_frame(FRAME_AUTH, &auth_body)?;
    tls_write.write_all(&auth_frame).await?;
    tls_write.flush().await?;

    let probe_socket = match &probe {
        Some(p) => Some(UdpSocket::bind(p.bind_addr).await?),
        None => None,
    };
    let mut decoder = FrameDecoder::new();
    let mut tls_buf = vec![0u8; 16 * 1024];
    let mut udp_buf = vec![0u8; MAX_FRAME_PAYLOAD];
    let mut probe_buf = vec![0u8; 2048];
    let mut kernel_addr: Option<SocketAddr> = None;

    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Err(TransportError::Cancelled),
            recv = local_udp.recv_from(&mut udp_buf) => {
                let (n, src) = recv?;
                if !src.ip().is_loopback() {
                    tracing::warn!(%src, "dropping non-loopback UDP packet on local TLS adapter");
                    continue;
                }
                // Pin the kernel WG source port on first packet; ignore any
                // other local sender afterwards (single-owner loopback port).
                match kernel_addr {
                    None => kernel_addr = Some(src),
                    Some(pinned) if pinned != src => continue,
                    Some(_) => {}
                }
                let frame = encode_frame(FRAME_DATAGRAM, &udp_buf[..n])?;
                tls_write.write_all(&frame).await?;
                tls_write.flush().await?;
                if is_wg_handshake_initiation(&udp_buf[..n]) {
                    if let (Some(p), Some(sock)) = (&probe, &probe_socket) {
                        sock.send_to(&udp_buf[..n], p.remote_udp).await?;
                    }
                }
            }
            recv = async {
                match &probe_socket {
                    Some(sock) => sock.recv_from(&mut probe_buf).await.map(Some),
                    None => std::future::pending::<std::io::Result<Option<(usize, SocketAddr)>>>().await,
                }
            } => {
                let Ok(Some((n, src))) = recv else { continue };
                let Some(p) = &probe else { continue };
                if src != p.remote_udp || n < 4 || probe_buf[1..4] != [0, 0, 0] {
                    continue;
                }
                match probe_buf[0] {
                    2 if n == 92 => {
                        p.responses.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if let Some(dst) = kernel_addr {
                            local_udp.send_to(&probe_buf[..n], dst).await?;
                        }
                    }
                    // Cookie reply / transport data: feed back to kernel WG so
                    // a peer that roamed onto the probe socket stays reachable.
                    3 | 4 => {
                        if let Some(dst) = kernel_addr {
                            local_udp.send_to(&probe_buf[..n], dst).await?;
                        }
                    }
                    _ => {}
                }
            }
            frame = read_next_frame(&mut tls_read, &mut decoder, &mut tls_buf) => {
                let (kind, payload) = frame?;
                match kind {
                    FRAME_DATAGRAM => {
                        if let Some(dst) = kernel_addr {
                            local_udp.send_to(&payload, dst).await?;
                        }
                    }
                    FRAME_AUTH => {
                        return Err(TransportError::Frame(
                            "unexpected Auth frame after session start".into(),
                        ));
                    }
                    _ => unreachable!("validate_kind gates frame kinds"),
                }
            }
        }
    }
}

/// Shared admission settings for a relay's TLS-443 UDP ingress.
#[derive(Clone)]
pub struct TlsIngressAuth {
    pub hmac_key: Arc<[u8; 32]>,
    pub relay_id: String,
    pub authorizer: PeerAuthorizer,
}

/// Run the relay-side authenticated TLS-443 / WSS UDP ingress until `cancel`.
///
/// Both carriers share one TLS listener: after the TLS handshake, a leading
/// `GET` byte selects the RFC 6455 WebSocket upgrade (`ws_path`); any other
/// first byte is the start of a raw TLS `PathAuth` frame. Every accepted
/// connection authenticates with [`PathAuth`] (HMAC ticket + `authorizer`),
/// then gets its own loopback UDP socket forwarding to/from `wg_target`.
pub async fn run_tls_udp_ingress(
    listener: TcpListener,
    tls: TlsServerConfig,
    auth: TlsIngressAuth,
    ws_path: String,
    wg_target: SocketAddr,
    cancel: CancellationToken,
) -> Result<(), TransportError> {
    let acceptor = tls.acceptor()?;
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            accepted = listener.accept() => {
                let (tcp, peer_addr) = accepted?;
                tcp.set_nodelay(true).ok();
                let acceptor = acceptor.clone();
                let auth = auth.clone();
                let ws_path = ws_path.clone();
                let conn_cancel = cancel.child_token();
                tokio::spawn(async move {
                    if let Err(error) = handle_ingress_conn(
                        tcp, peer_addr, acceptor, auth, &ws_path, wg_target, conn_cancel,
                    )
                    .await
                    {
                        if !matches!(error, TransportError::Cancelled) {
                            tracing::debug!(%peer_addr, %error, "TLS/WSS UDP ingress connection closed");
                        }
                    }
                });
            }
        }
    }
}

/// Re-injects an already-peeked first byte into a stream so carrier detection
/// never consumes payload bytes.
struct PrefixedStream<S> {
    first: Option<u8>,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(b) = self.first.take() {
            if buf.remaining() > 0 {
                buf.put_slice(&[b]);
                return Poll::Ready(Ok(()));
            }
            self.first = Some(b);
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Run the relay-side authenticated WSS (RFC 6455 over TLS) UDP ingress.
pub async fn run_wss_udp_ingress(
    listener: TcpListener,
    tls: TlsServerConfig,
    auth: TlsIngressAuth,
    ws_path: String,
    wg_target: SocketAddr,
    cancel: CancellationToken,
) -> Result<(), TransportError> {
    let acceptor = tls.acceptor()?;
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            accepted = listener.accept() => {
                let (tcp, peer_addr) = accepted?;
                tcp.set_nodelay(true).ok();
                let acceptor = acceptor.clone();
                let auth = auth.clone();
                let ws_path = ws_path.clone();
                let conn_cancel = cancel.child_token();
                tokio::spawn(async move {
                    if let Err(error) = handle_wss_ingress_conn(
                        tcp, peer_addr, acceptor, auth, &ws_path, wg_target, conn_cancel,
                    )
                    .await
                    {
                        if !matches!(error, TransportError::Cancelled) {
                            tracing::debug!(%peer_addr, %error, "WSS UDP ingress connection closed");
                        }
                    }
                });
            }
        }
    }
}

async fn handle_ingress_conn(
    tcp: TcpStream,
    peer_addr: SocketAddr,
    acceptor: TlsAcceptor,
    ingress: TlsIngressAuth,
    ws_path: &str,
    wg_target: SocketAddr,
    cancel: CancellationToken,
) -> Result<(), TransportError> {
    let mut stream =
        tokio::time::timeout(Duration::from_secs(AUTH_TIMEOUT_SECS), acceptor.accept(tcp))
            .await
            .map_err(|_| TransportError::Tls("TLS accept timed out".into()))?
            .map_err(TransportError::tls)?;
    let mut first = [0u8; 1];
    let n = tokio::time::timeout(
        Duration::from_secs(AUTH_TIMEOUT_SECS),
        stream.read(&mut first),
    )
    .await
    .map_err(|_| TransportError::Auth("carrier detection timed out".into()))??;
    if n == 0 {
        return Err(TransportError::Auth("EOF before first carrier byte".into()));
    }
    let prefixed = PrefixedStream {
        first: Some(first[0]),
        inner: stream,
    };
    if first[0] == b'G' {
        let ws = server_handshake(prefixed, ws_path).await?;
        run_authenticated_ingress_stream(ws, peer_addr, ingress, wg_target, cancel).await
    } else {
        run_authenticated_ingress_stream(prefixed, peer_addr, ingress, wg_target, cancel).await
    }
}

async fn handle_wss_ingress_conn(
    tcp: TcpStream,
    peer_addr: SocketAddr,
    acceptor: TlsAcceptor,
    ingress: TlsIngressAuth,
    ws_path: &str,
    wg_target: SocketAddr,
    cancel: CancellationToken,
) -> Result<(), TransportError> {
    let stream = tokio::time::timeout(Duration::from_secs(AUTH_TIMEOUT_SECS), acceptor.accept(tcp))
        .await
        .map_err(|_| TransportError::Tls("TLS accept timed out".into()))?
        .map_err(TransportError::tls)?;
    let ws = tokio::time::timeout(
        Duration::from_secs(AUTH_TIMEOUT_SECS),
        server_handshake(stream, ws_path),
    )
    .await
    .map_err(|_| TransportError::Auth("WebSocket upgrade timed out".into()))??;
    run_authenticated_ingress_stream(ws, peer_addr, ingress, wg_target, cancel).await
}

async fn run_authenticated_ingress_stream<S>(
    stream: S,
    peer_addr: SocketAddr,
    ingress: TlsIngressAuth,
    wg_target: SocketAddr,
    cancel: CancellationToken,
) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut tls_read, tls_write) = tokio::io::split(stream);
    let tls_write = Arc::new(Mutex::new(tls_write));

    // First frame must be PathAuth within the auth deadline. Any datagram
    // bytes pipelined behind it in the same TLS flight stay in `decoder`.
    let mut decoder = FrameDecoder::new();
    let mut tls_buf = vec![0u8; 16 * 1024];
    let auth = tokio::time::timeout(Duration::from_secs(AUTH_TIMEOUT_SECS), async {
        let (kind, payload) = read_next_frame(&mut tls_read, &mut decoder, &mut tls_buf).await?;
        if kind != FRAME_AUTH {
            return Err(TransportError::Auth("first frame must be PathAuth".into()));
        }
        let auth: PathAuth = serde_json::from_slice(&payload)
            .map_err(|e| TransportError::Auth(format!("decode PathAuth: {e}")))?;
        if auth.relay_id != ingress.relay_id {
            return Err(TransportError::Auth("relay_id mismatch".into()));
        }
        auth.verify(ingress.hmac_key.as_slice(), now_unix())?;
        if !(ingress.authorizer)(&ingress.relay_id, &auth.peer_public_key) {
            return Err(TransportError::Auth(
                "peer is not in this relay's authorized plan".into(),
            ));
        }
        Ok::<PathAuth, TransportError>(auth)
    })
    .await
    .map_err(|_| TransportError::Auth("PathAuth timed out".into()))??;

    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    tracing::debug!(
        %peer_addr,
        peer_key = %auth.peer_public_key,
        "authenticated UDP carrier path established"
    );

    let mut udp_buf = vec![0u8; MAX_FRAME_PAYLOAD];
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Err(TransportError::Cancelled),
            frame = read_next_frame(&mut tls_read, &mut decoder, &mut tls_buf) => {
                let (kind, payload) = frame?;
                if kind != FRAME_DATAGRAM {
                    return Err(TransportError::Frame("unexpected frame after Auth".into()));
                }
                udp.send_to(&payload, wg_target).await?;
            }
            recv = udp.recv_from(&mut udp_buf) => {
                let (n, src) = recv?;
                // Strict return-path isolation: only datagrams from the local
                // kernel WG socket go back over this peer's TLS stream.
                if src != wg_target {
                    continue;
                }
                let frame = encode_frame(FRAME_DATAGRAM, &udp_buf[..n])?;
                let mut w = tls_write.lock().await;
                w.write_all(&frame).await?;
                w.flush().await?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_decoder_handles_crlf_and_rejects_missing_blocks() {
        let pem =
            "junk\r\n-----BEGIN CERTIFICATE-----\r\naGVsbG8=\r\n-----END CERTIFICATE-----\r\n";
        let certs = parse_cert_chain(pem).unwrap();
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].as_ref(), b"hello");
        assert!(parse_cert_chain("no pem here").is_err());
        assert!(parse_private_key("no key here").is_err());
    }
}
