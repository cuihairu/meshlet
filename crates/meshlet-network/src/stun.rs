//! STUN binding client (RFC 5389 subset) — the executor half of NET-STAB-11's
//! STUN evidence ([todo.md](../../../todo.md) NET-STAB-11; the evidence model
//! itself lives in [meshlet_domain](meshlet_domain)::`p2p::nat`).
//!
//! One UDP exchange per server: send a binding request with a random
//! transaction id, collect responses until the deadline, and turn the first
//! attributable answer into the domain's [`StunProbeOutcome`] — a mapped
//! address, or a real failure ([`StunFailure`]). The wire layer implements the
//! subset the evidence model needs:
//! - binding request (0x0001) and success response (0x0101) framing,
//! - the magic cookie and transaction-id match,
//! - XOR-MAPPED-ADDRESS (0x0020) — the one attribute RFC 5389 servers must
//!   return; MAPPED-ADDRESS is deliberately not accepted (it exists for
//!   middleboxes that mangle the XOR form, and accepting it would widen the
//!   trust surface for no evidence gain).
//!
//! Failures stay honest (acceptance: STUN 不可用 / UDP 不通均返回真实状态，
//! 不伪造公网候选): a silent server is [`StunFailure::Timeout`], a transport
//! error is [`StunFailure::Unreachable`], and anything that answers but does
//! not parse as a binding response for our transaction is
//! [`StunFailure::NotStun`] (captive portal / middlebox). The verdict itself is
//! assembled by the domain ([`public_mapping`] →
//! [meshlet_domain](meshlet_domain)::`punch_suitability`) — this module never
//! invents candidates or decisions. Agent-side scheduling and config (which
//! servers, how often, feeding the decision log) are a separate wiring round.

use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use meshlet_domain::{PunchSuitability, StunFailure, StunProbeOutcome};
use rand_core::{OsRng, RngCore};

const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
/// X-Port is XORed with the most significant 16 bits of the cookie (RFC 5389 §15.2).
const PORT_XOR_KEY: u16 = 0x2112;
const XOR_MAPPED_ADDRESS: u16 = 0x0020;
const HEADER_LEN: usize = 20;
const TRANSACTION_LEN: usize = 12;
/// Receive budget: RFC 5389 requests stay under the path MTU; 548 bytes
/// covers any response we care to parse.
const RECV_BUDGET: usize = 548;

/// Why a datagram could not be turned into a mapped address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StunDecodeError {
    /// Fewer than the 20 header bytes.
    TooShort,
    /// The message type or magic cookie does not match a binding response
    /// (something answered — a captive portal, a middlebox — but not STUN).
    NotBindingResponse,
    /// A well-formed binding response for a different transaction (a late
    /// datagram of another exchange; the client keeps waiting for ours).
    TransactionMismatch,
    /// Attribute length or header message-length runs past the datagram.
    MalformedAttribute,
    /// Parsed cleanly but carried no XOR-MAPPED-ADDRESS.
    NoMappedAddress,
    /// XOR-MAPPED-ADDRESS with a non-IPv4 family (IPv6 support rides the
    /// row's IPv6 prerequisite — see the nat module).
    UnsupportedAddressFamily,
}

/// Build the 20-byte binding request for `txid`.
pub fn binding_request(txid: &[u8; TRANSACTION_LEN]) -> [u8; HEADER_LEN] {
    let mut msg = [0u8; HEADER_LEN];
    msg[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    // message length: no attributes in a bare binding request
    msg[4..8].copy_from_slice(&MAGIC_COOKIE);
    msg[8..20].copy_from_slice(txid);
    msg
}

/// Parse a binding success response and extract the XOR-MAPPED-ADDRESS.
pub fn parse_binding_response(
    msg: &[u8],
    txid: &[u8; TRANSACTION_LEN],
) -> Result<SocketAddrV4, StunDecodeError> {
    if msg.len() < HEADER_LEN {
        return Err(StunDecodeError::TooShort);
    }
    let kind = u16::from_be_bytes([msg[0], msg[1]]);
    if kind != BINDING_SUCCESS || msg[4..8] != MAGIC_COOKIE {
        return Err(StunDecodeError::NotBindingResponse);
    }
    if msg[8..20] != txid[..] {
        return Err(StunDecodeError::TransactionMismatch);
    }
    let claimed = HEADER_LEN + u16::from_be_bytes([msg[2], msg[3]]) as usize;
    if claimed > msg.len() {
        return Err(StunDecodeError::MalformedAttribute);
    }
    let mut attrs: &[u8] = &msg[HEADER_LEN..claimed];
    while attrs.len() >= 4 {
        let kind = u16::from_be_bytes([attrs[0], attrs[1]]);
        let len = u16::from_be_bytes([attrs[2], attrs[3]]) as usize;
        if 4 + len > attrs.len() {
            return Err(StunDecodeError::MalformedAttribute);
        }
        let value = &attrs[4..4 + len];
        if kind == XOR_MAPPED_ADDRESS {
            if len < 8 {
                return Err(StunDecodeError::MalformedAttribute);
            }
            if value[1] != 0x01 {
                return Err(StunDecodeError::UnsupportedAddressFamily);
            }
            let port = u16::from_be_bytes([value[2], value[3]]) ^ PORT_XOR_KEY;
            let ip = Ipv4Addr::new(
                value[4] ^ MAGIC_COOKIE[0],
                value[5] ^ MAGIC_COOKIE[1],
                value[6] ^ MAGIC_COOKIE[2],
                value[7] ^ MAGIC_COOKIE[3],
            );
            return Ok(SocketAddrV4::new(ip, port));
        }
        let padded = (len + 3) & !3;
        attrs = &attrs[4 + padded..];
    }
    Err(StunDecodeError::NoMappedAddress)
}

/// One STUN exchange against `server`: send a binding request, wait for our
/// response until `timeout`, and report the mapping or a real failure.
/// Single send (retransmit policy belongs to the caller); a datagram for a
/// different transaction is skipped, not fatal.
pub fn probe_one(server: SocketAddrV4, timeout: Duration) -> StunProbeOutcome {
    let failed = |failure: StunFailure| StunProbeOutcome::Failed { server, failure };
    let mut txid = [0u8; TRANSACTION_LEN];
    OsRng.fill_bytes(&mut txid);
    let request = binding_request(&txid);

    let socket = match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) {
        Ok(s) => s,
        Err(_) => return failed(StunFailure::Unreachable),
    };
    if socket.connect(server).is_err() || socket.send(&request).is_err() {
        return failed(StunFailure::Unreachable);
    }

    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; RECV_BUDGET];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return failed(StunFailure::Timeout);
        }
        if socket.set_read_timeout(Some(deadline - now)).is_err() {
            return failed(StunFailure::Unreachable);
        }
        let len = match socket.recv(&mut buf) {
            Ok(len) => len,
            // read timeout elapsed: the server never answered
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return failed(StunFailure::Timeout);
            }
            // ICMP surface (port unreachable / net down)
            Err(_) => return failed(StunFailure::Unreachable),
        };
        match parse_binding_response(&buf[..len], &txid) {
            Ok(mapped) => return StunProbeOutcome::Mapped { server, mapped },
            Err(StunDecodeError::TransactionMismatch) => continue,
            Err(_) => return failed(StunFailure::NotStun),
        }
    }
}

/// Probe every server in order (sequential by design: deterministic, no
/// concurrent socket fan-out — the agent can parallelize at its own layer).
pub fn probe_all(servers: &[SocketAddrV4], timeout: Duration) -> Vec<StunProbeOutcome> {
    servers.iter().map(|s| probe_one(*s, timeout)).collect()
}

/// Probe the servers and hand the outcomes to the domain's punch-suitability
/// verdict — the one-glue-step assembly the agent's decision log will read.
pub fn public_mapping(servers: &[SocketAddrV4], timeout: Duration) -> PunchSuitability {
    meshlet_domain::punch_suitability(&probe_all(servers, timeout))
}

#[cfg(test)]
mod tests {
    use super::{
        binding_request, parse_binding_response, probe_one, public_mapping, MAGIC_COOKIE,
        PORT_XOR_KEY, TRANSACTION_LEN,
    };
    use meshlet_domain::{PunchSuitability, StunFailure, StunProbeOutcome};
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
    use std::time::Duration;

    const TXID: [u8; TRANSACTION_LEN] = *b"0123456789ab";

    fn mapped(ip: &str, port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(ip.parse::<Ipv4Addr>().unwrap(), port)
    }

    /// XOR-MAPPED-ADDRESS attribute for `mapped` (RFC 5389 §15.2).
    fn xor_mapped_attr(mapped: SocketAddrV4) -> [u8; 12] {
        let mut a = [0u8; 12];
        a[0..2].copy_from_slice(&0x0020u16.to_be_bytes());
        a[2..4].copy_from_slice(&8u16.to_be_bytes());
        a[5] = 0x01; // IPv4 family
        a[6..8].copy_from_slice(&(mapped.port() ^ PORT_XOR_KEY).to_be_bytes());
        for (i, byte) in mapped.ip().octets().into_iter().enumerate() {
            a[8 + i] = byte ^ MAGIC_COOKIE[i];
        }
        a
    }

    fn success_response(txid: &[u8; TRANSACTION_LEN], mapped: SocketAddrV4) -> Vec<u8> {
        let mut m = Vec::with_capacity(32);
        m.extend_from_slice(&0x0101u16.to_be_bytes());
        m.extend_from_slice(&12u16.to_be_bytes());
        m.extend_from_slice(&MAGIC_COOKIE);
        m.extend_from_slice(txid);
        m.extend_from_slice(&xor_mapped_attr(mapped));
        m
    }

    // ------------------------------------------------------------- codec ----

    #[test]
    fn binding_request_frames_type_cookie_and_transaction() {
        let msg = binding_request(&TXID);
        assert_eq!(msg.len(), 20);
        assert_eq!(&msg[0..2], &0x0001u16.to_be_bytes());
        assert_eq!(&msg[2..4], &0u16.to_be_bytes());
        assert_eq!(&msg[4..8], &MAGIC_COOKIE);
        assert_eq!(&msg[8..20], &TXID);
    }

    #[test]
    fn response_yields_the_xor_decoded_address() {
        let addr = mapped("198.51.100.7", 40001);
        let got = parse_binding_response(&success_response(&TXID, addr), &TXID).unwrap();
        assert_eq!(got, addr);
    }

    #[test]
    fn foreign_transaction_is_rejected() {
        let other = *b"zzzzzzzzzzzz";
        let err = parse_binding_response(
            &success_response(&TXID, mapped("198.51.100.7", 40001)),
            &other,
        )
        .unwrap_err();
        assert_eq!(err, super::StunDecodeError::TransactionMismatch);
    }

    #[test]
    fn captive_portal_answer_is_not_a_binding_response() {
        let err = parse_binding_response(b"HTTP/1.1 302 Found\r\n", &TXID).unwrap_err();
        assert_eq!(err, super::StunDecodeError::NotBindingResponse);
    }

    #[test]
    fn short_datagram_is_too_short() {
        let err = parse_binding_response(&[0x01, 0x01, 0x00], &TXID).unwrap_err();
        assert_eq!(err, super::StunDecodeError::TooShort);
    }

    #[test]
    fn response_without_mapped_address_is_named() {
        let mut m = Vec::new();
        m.extend_from_slice(&0x0101u16.to_be_bytes());
        m.extend_from_slice(&0u16.to_be_bytes());
        m.extend_from_slice(&MAGIC_COOKIE);
        m.extend_from_slice(&TXID);
        assert_eq!(
            parse_binding_response(&m, &TXID).unwrap_err(),
            super::StunDecodeError::NoMappedAddress
        );
    }

    #[test]
    fn attribute_length_running_past_the_datagram_is_malformed() {
        let mut m = success_response(&TXID, mapped("198.51.100.7", 40001));
        // overwrite the XOR-MAPPED-ADDRESS length with a claim past the end
        let attr_len_at = 20 + 2;
        m[attr_len_at..attr_len_at + 2].copy_from_slice(&99u16.to_be_bytes());
        assert_eq!(
            parse_binding_response(&m, &TXID).unwrap_err(),
            super::StunDecodeError::MalformedAttribute
        );
    }

    #[test]
    fn header_message_length_running_past_the_datagram_is_malformed() {
        let mut m = success_response(&TXID, mapped("198.51.100.7", 40001));
        m[2..4].copy_from_slice(&999u16.to_be_bytes());
        assert_eq!(
            parse_binding_response(&m, &TXID).unwrap_err(),
            super::StunDecodeError::MalformedAttribute
        );
    }

    #[test]
    fn ipv6_family_is_named_unsupported() {
        let mut m = success_response(&TXID, mapped("198.51.100.7", 40001));
        m[25] = 0x02; // attribute value byte 1 = family
        assert_eq!(
            parse_binding_response(&m, &TXID).unwrap_err(),
            super::StunDecodeError::UnsupportedAddressFamily
        );
    }

    // ------------------------------------------------------------ client ----

    /// A loopback STUN-ish server: answers every datagram with `reply`'s bytes.
    fn spawn_mock(
        reply: impl Fn(&[u8], SocketAddr) -> Vec<Vec<u8>> + Send + 'static,
    ) -> SocketAddrV4 {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            while let Ok((len, from)) = socket.recv_from(&mut buf) {
                // UDP keeps message boundaries: every entry is its own datagram,
                // an empty list means the mock binds but stays silent.
                for bytes in reply(&buf[..len], from) {
                    if socket.send_to(&bytes, from).is_err() {
                        return;
                    }
                }
            }
        });
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, addr.port())
    }

    fn echo_binding(from: SocketAddr) -> SocketAddrV4 {
        match from {
            SocketAddr::V4(v4) => v4,
            SocketAddr::V6(_) => mapped("127.0.0.1", 1),
        }
    }

    #[test]
    fn answering_server_yields_the_client_mapping() {
        let server = spawn_mock(|req, from| {
            // only answer real binding requests; txid echoes back
            assert_eq!(req.len(), 20);
            vec![success_response(
                &req[8..20].try_into().unwrap(),
                echo_binding(from),
            )]
        });
        let outcome = probe_one(server, Duration::from_millis(500));
        match outcome {
            StunProbeOutcome::Mapped { server: s, mapped } => {
                assert_eq!(s, server);
                assert!(
                    mapped.ip().is_loopback(),
                    "mapping must point at the loopback server side"
                );
                assert!(mapped.port() != 0, "mapping must carry the client port");
            }
            other => panic!("expected a mapped outcome, got {other:?}"),
        }
    }

    #[test]
    fn silent_server_is_a_real_timeout() {
        let server = spawn_mock(|_req, _from| Vec::<Vec<u8>>::new());
        let outcome = probe_one(server, Duration::from_millis(150));
        assert_eq!(
            outcome,
            StunProbeOutcome::Failed {
                server,
                failure: StunFailure::Timeout
            }
        );
    }

    #[test]
    fn garbage_answer_is_not_stun() {
        let server = spawn_mock(|_req, _from| vec![b"HTTP/1.1 404 Not Found".to_vec()]);
        let outcome = probe_one(server, Duration::from_millis(500));
        assert_eq!(
            outcome,
            StunProbeOutcome::Failed {
                server,
                failure: StunFailure::NotStun
            }
        );
    }

    #[test]
    fn stale_transaction_keeps_waiting_for_ours() {
        let server = spawn_mock(|req, from| {
            // one datagram for a foreign transaction, then a second for ours
            let stale = success_response(b"qqqqqqqqqqqq", echo_binding(from));
            let ours = success_response(&req[8..20].try_into().unwrap(), echo_binding(from));
            vec![stale, ours]
        });
        let outcome = probe_one(server, Duration::from_millis(500));
        assert!(
            matches!(outcome, StunProbeOutcome::Mapped { .. }),
            "a foreign-transaction datagram must be skipped, not fatal: {outcome:?}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn closed_loopback_port_is_unreachable() {
        // hold and drop a port so nothing listens there; Linux surfaces the
        // ICMP port-unreachable as ECONNREFUSED on the connected socket.
        let holder = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = holder.local_addr().unwrap().port();
        drop(holder);
        let server = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        let outcome = probe_one(server, Duration::from_millis(500));
        assert_eq!(
            outcome,
            StunProbeOutcome::Failed {
                server,
                failure: StunFailure::Unreachable
            }
        );
    }

    // ------------------------------------------------------- assembly ----

    #[test]
    fn public_mapping_assembles_the_domain_verdict() {
        let server = spawn_mock(|_req, _from| Vec::<Vec<u8>>::new());
        let verdict = public_mapping(&[server], Duration::from_millis(100));
        assert_eq!(
            verdict,
            PunchSuitability::NoEvidence {
                failure: Some(StunFailure::Timeout)
            }
        );
    }
}
