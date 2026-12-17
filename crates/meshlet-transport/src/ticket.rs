//! Short-lived HMAC path tickets for TLS-443 / WSS UDP fallback (ADR-018 §6.2).
//!
//! Problem: once a relay exposes a TCP-443 TLS ingress for WireGuard UDP
//! fallback, that port must **not** become an unauthenticated UDP proxy into
//! the overlay. Yet the relay must not need to call the Controller on every
//! new tunnel connection (data-plane autonomy).
//!
//! Mechanism: the Controller and each relay share a per-relay 32-byte
//! `ingress_hmac_key` (delivered only to that relay's `RelayPlan` over
//! authenticated HTTPS). When the Controller hands a peer a `tls_443` path,
//! it mints a short-lived capability ticket bound to `(relay_id,
//! peer_public_key, expires_at_unix)`:
//!
//! ```text
//! ticket = "{expires_at_unix}.{hex(HMAC-SHA256(key, canonical))}"
//! canonical = "meshlet-transport-ticket-v1\n{relay_id}\n{peer_public_key}\n{expires_at_unix}"
//! ```
//!
//! Properties:
//! - **Constant-time verification** (`Mac::verify_slice`), never string `==`;
//! - **Bound to one peer + one relay**: a ticket minted for peer A cannot be
//!   replayed by peer B or against another relay;
//! - **Bounded lifetime**: expired tickets and tickets claiming an expiry
//!   further than [`MAX_TICKET_TTL_SECS`] in the future are both rejected;
//! - **No raw bearer secret on the wire**: only the HMAC tag crosses TLS.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::error::TransportError;

type HmacSha256 = Hmac<Sha256>;

/// Maximum accepted ticket lifetime into the future (1 hour).
pub const MAX_TICKET_TTL_SECS: i64 = 3600;
const DOMAIN: &str = "meshlet-transport-ticket-v1";

/// First TLS frame payload: authenticates the dialer for one overlay peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathAuth {
    pub relay_id: String,
    /// The WireGuard public key this TLS stream is authorized to carry.
    pub peer_public_key: String,
    pub expires_at_unix: i64,
    /// `"{expires_at_unix}.{hex_hmac}"` minted by [`mint_ticket`].
    pub ticket: String,
}

fn canonical(relay_id: &str, peer_public_key: &str, expires_at_unix: i64) -> Vec<u8> {
    format!("{DOMAIN}\n{relay_id}\n{peer_public_key}\n{expires_at_unix}").into_bytes()
}

/// Decode a 64-character lowercase-hex 32-byte ingress HMAC key.
pub fn decode_hmac_key(hex_key: &str) -> Result<[u8; 32], TransportError> {
    let trimmed = hex_key.trim();
    if trimmed.len() != 64 {
        return Err(TransportError::Auth(format!(
            "ingress HMAC key must be 64 hex chars, got {}",
            trimmed.len()
        )));
    }
    let bytes = data_encoding::HEXLOWER
        .decode(trimmed.as_bytes())
        .map_err(|e| TransportError::Auth(format!("invalid hex ingress HMAC key: {e}")))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Mint a path ticket for `(relay_id, peer_public_key)` valid until `expires_at_unix`.
pub fn mint_ticket(
    hmac_key: &[u8],
    relay_id: &str,
    peer_public_key: &str,
    expires_at_unix: i64,
) -> Result<String, TransportError> {
    if hmac_key.len() < 16 {
        return Err(TransportError::Auth(
            "ingress HMAC key must be at least 16 bytes".into(),
        ));
    }
    let mut mac = <HmacSha256 as Mac>::new_from_slice(hmac_key)
        .map_err(|_| TransportError::Auth("invalid HMAC key".into()))?;
    mac.update(&canonical(relay_id, peer_public_key, expires_at_unix));
    let tag = data_encoding::HEXLOWER.encode(&mac.finalize().into_bytes());
    Ok(format!("{expires_at_unix}.{tag}"))
}

/// Verify a path ticket in constant time, checking expiry and the maximum
/// accepted TTL window against `now_unix`.
pub fn verify_ticket(
    hmac_key: &[u8],
    relay_id: &str,
    peer_public_key: &str,
    ticket: &str,
    now_unix: i64,
) -> Result<(), TransportError> {
    let (exp_raw, tag_hex) = ticket
        .split_once('.')
        .ok_or(TransportError::TicketInvalid)?;
    let expires_at_unix: i64 = exp_raw.parse().map_err(|_| TransportError::TicketInvalid)?;
    if expires_at_unix < now_unix {
        return Err(TransportError::TicketExpired);
    }
    if expires_at_unix.saturating_sub(now_unix) > MAX_TICKET_TTL_SECS {
        return Err(TransportError::TicketInvalid);
    }
    let tag = data_encoding::HEXLOWER
        .decode(tag_hex.as_bytes())
        .map_err(|_| TransportError::TicketInvalid)?;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(hmac_key)
        .map_err(|_| TransportError::Auth("invalid HMAC key".into()))?;
    mac.update(&canonical(relay_id, peer_public_key, expires_at_unix));
    mac.verify_slice(&tag)
        .map_err(|_| TransportError::TicketInvalid)
}

impl PathAuth {
    /// Verify this `PathAuth` against the relay's shared HMAC key.
    pub fn verify(&self, hmac_key: &[u8], now_unix: i64) -> Result<(), TransportError> {
        if self.relay_id.is_empty() || self.peer_public_key.is_empty() {
            return Err(TransportError::Auth(
                "missing relay_id or peer_public_key".into(),
            ));
        }
        verify_ticket(
            hmac_key,
            &self.relay_id,
            &self.peer_public_key,
            &self.ticket,
            now_unix,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_roundtrip_and_tamper_rejection() {
        let key = [7u8; 32];
        let now = 1_800_000_000;
        let ticket = mint_ticket(&key, "relay-1", "peer-pub-a", now + 600).unwrap();
        assert!(verify_ticket(&key, "relay-1", "peer-pub-a", &ticket, now).is_ok());

        // Wrong relay, wrong peer, wrong key, tampered expiry, tampered tag.
        assert!(verify_ticket(&key, "relay-2", "peer-pub-a", &ticket, now).is_err());
        assert!(verify_ticket(&key, "relay-1", "peer-pub-b", &ticket, now).is_err());
        assert!(verify_ticket(&[8u8; 32], "relay-1", "peer-pub-a", &ticket, now).is_err());
        let (exp, tag) = ticket.split_once('.').unwrap();
        let forged = format!("{}.{}", exp.parse::<i64>().unwrap() + 1, tag);
        assert!(verify_ticket(&key, "relay-1", "peer-pub-a", &forged, now).is_err());
        let mut bad_tag = tag.to_string();
        bad_tag.replace_range(0..1, if &tag[0..1] == "0" { "1" } else { "0" });
        assert!(verify_ticket(&key, "relay-1", "peer-pub-a", &bad_tag, now).is_err());
    }

    #[test]
    fn expired_and_far_future_tickets_rejected() {
        let key = [9u8; 32];
        let now = 1_800_000_000;
        let expired = mint_ticket(&key, "relay-1", "peer-pub-a", now - 1).unwrap();
        assert!(matches!(
            verify_ticket(&key, "relay-1", "peer-pub-a", &expired, now),
            Err(TransportError::TicketExpired)
        ));
        let far =
            mint_ticket(&key, "relay-1", "peer-pub-a", now + MAX_TICKET_TTL_SECS + 1).unwrap();
        assert!(matches!(
            verify_ticket(&key, "relay-1", "peer-pub-a", &far, now),
            Err(TransportError::TicketInvalid)
        ));
        assert!(mint_ticket(&[1u8; 8], "relay-1", "peer-pub-a", now + 60).is_err());
    }

    #[test]
    fn decode_hmac_key_validates_hex_and_length() {
        let hex = "ab".repeat(32);
        assert_eq!(decode_hmac_key(&hex).unwrap(), [0xAB; 32]);
        assert!(decode_hmac_key("abcd").is_err());
        assert!(decode_hmac_key(&"zz".repeat(32)).is_err());
    }
}
