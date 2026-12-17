//! ADR-018 §6.2: carriers **under** WireGuard (`kernel WG → local UDP adapter
//! → TLS-443 → peer adapter → peer WG`).
//!
//! WireGuard remains the sole security/identity layer (ADR-001 reaffirmed):
//! keys, handshakes, AllowedIPs and overlay VIPs never change. This crate
//! provides the local carrier adapter that moves raw WireGuard UDP datagrams
//! over an authenticated TLS 1.3 stream when UDP is blocked:
//!
//! - [`frame`]: length-prefixed datagram framing over the TLS byte stream;
//! - [`ticket`]: short-lived, constant-time-verified HMAC path tickets so a
//!   relay's TCP-443 ingress never acts as an open UDP proxy;
//! - [`tls_udp`]: local loopback UDP ↔ TLS-443 dialer pump and relay-side
//!   authenticated TLS-443 ingress (`webpki-roots` or operator-pinned cert,
//!   never `accept_invalid_certs`).

pub mod error;
pub mod frame;
pub mod ticket;
pub mod tls_udp;
pub mod ws;

pub use error::TransportError;
pub use frame::{
    encode_frame, validate_kind, FrameDecoder, FRAME_AUTH, FRAME_DATAGRAM, MAX_FRAME_PAYLOAD,
};
pub use ticket::{decode_hmac_key, mint_ticket, verify_ticket, PathAuth, MAX_TICKET_TTL_SECS};
pub use tls_udp::{
    crypto_provider, is_wg_handshake_initiation, run_tls_udp_ingress, run_udp_over_tls_client,
    run_udp_over_tls_client_probed, run_udp_over_wss_client, run_udp_over_wss_client_probed,
    run_wss_udp_ingress, PeerAuthorizer, TlsClientConfig, TlsIngressAuth, TlsServerConfig,
    UdpRecoveryProbe,
};
pub use ws::{client_handshake, server_handshake, websocket_accept, WsStream, DEFAULT_WS_PATH};
