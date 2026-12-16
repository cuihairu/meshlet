//! Independent Ed25519 release signatures (P0: "升级独立发布签名").
//!
//! Why SHA-256 alone is not enough: the agent downloads both the artifact and
//! its expected SHA-256 over the same channel. A compromised hub / mirror /
//! MITM can swap the binary *and* the hash together. An offline Ed25519 release
//! key moves the trust anchor out of the control plane: the hub only serves
//! signatures it cannot forge.
//!
//! Two wire forms share one keypair:
//! - **Agent self-update**: a detached base64 signature over the canonical
//!   message [`release_signing_message`] (`domain || channel || version || url ||
//!   sha256`), carried in `ChannelRelease.signature` / `UpdateManifest.signature`.
//!   Binding channel + version + url + digest prevents cross-channel replay and
//!   URL swaps.
//! - **Installer assets**: a detached base64 signature over the exact
//!   `SHA256SUMS` file bytes (`SHA256SUMS.sig`), produced by
//!   [`sign_detached`] / checked by [`verify_detached`].
//!
//! **Anti-downgrade invariant** ([`enforce_release_signature`]): once a trusted
//! public key is configured (or `require_signature = true`), a missing signature
//! is a hard refusal — never a fallback to SHA-256-only, or an attacker could
//! simply delete the signature field to bypass verification.

use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};

use crate::channel::ReleaseChannel;

/// Compile-time official release public key (hex-encoded 32 bytes), if the
/// distribution has provisioned one. Empty = not provisioned in this build;
/// operators may pin their own key via `[upgrade] release_public_key`.
pub const EMBEDDED_RELEASE_PUBLIC_KEY_HEX: &str = "";

/// Domain separator + version tag for the canonical release message. Bumping
/// the version tag intentionally invalidates every old signature.
pub const RELEASE_SIGNATURE_DOMAIN: &str = "meshlet-release-v1";

/// Length of an Ed25519 public key / secret seed in bytes.
pub const KEY_BYTES: usize = 32;
/// Length of an Ed25519 detached signature in bytes.
pub const SIGNATURE_BYTES: usize = 64;

/// Signature verification / key-handling error (fail-closed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignError {
    /// Public key string is neither 64 hex chars nor base64 of 32 bytes, or is
    /// not a valid Ed25519 point.
    InvalidPublicKey(String),
    /// Secret key string is neither 64 hex chars nor base64 of 32 bytes.
    InvalidSecretKey(String),
    /// Signature string is not valid base64 of 64 bytes.
    MalformedSignature(String),
    /// Signature does not verify under the trusted public key.
    InvalidSignature,
    /// `require_signature = true` (or a key was expected) but no trusted public
    /// key is configured.
    MissingTrustedKey,
    /// Verification is required but the release carries no signature.
    MissingSignature,
}

impl std::fmt::Display for SignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignError::InvalidPublicKey(e) => write!(f, "invalid release public key: {e}"),
            SignError::InvalidSecretKey(e) => write!(f, "invalid release secret key: {e}"),
            SignError::MalformedSignature(e) => write!(f, "malformed release signature: {e}"),
            SignError::InvalidSignature => {
                write!(f, "release signature does not match the trusted public key")
            }
            SignError::MissingTrustedKey => write!(
                f,
                "release signature required but no trusted public key is configured"
            ),
            SignError::MissingSignature => write!(
                f,
                "unsigned release refused: signature required (refusing SHA-256-only downgrade)"
            ),
        }
    }
}

impl std::error::Error for SignError {}

/// A trusted Ed25519 release public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleasePublicKey(VerifyingKey);

impl ReleasePublicKey {
    /// Parse from 64 hex chars or standard base64 (32 bytes).
    pub fn parse(input: &str) -> Result<Self, SignError> {
        let raw = decode_key_bytes(input).map_err(SignError::InvalidPublicKey)?;
        let bytes: [u8; KEY_BYTES] = raw
            .try_into()
            .map_err(|_| SignError::InvalidPublicKey("expected 32 bytes".into()))?;
        let key = VerifyingKey::from_bytes(&bytes)
            .map_err(|e| SignError::InvalidPublicKey(e.to_string()))?;
        // Refuse small-order / weak public keys at the trust-anchor boundary
        // (an identity/weak key would let forged signatures pass).
        if key.is_weak() {
            return Err(SignError::InvalidPublicKey(
                "weak / small-order Ed25519 public key".into(),
            ));
        }
        Ok(Self(key))
    }

    /// Lowercase hex encoding (for `agent.toml` / docs).
    pub fn to_hex(&self) -> String {
        hex_encode(self.0.as_bytes())
    }

    /// Standard base64 encoding (for env / JSON).
    pub fn to_base64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.0.as_bytes())
    }

    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.0
    }
}

/// An Ed25519 release signing key (offline / CI secret only — never shipped
/// inside the agent, the hub config or any release artifact).
pub struct ReleaseSigningKey(SigningKey);

impl std::fmt::Debug for ReleaseSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Secret material never appears in logs or panic output.
        f.debug_struct("ReleaseSigningKey")
            .field("public_key", &self.public_key().to_hex())
            .finish()
    }
}

impl ReleaseSigningKey {
    /// Generate a fresh keypair from the OS CSPRNG.
    pub fn generate() -> Self {
        let mut seed = [0u8; KEY_BYTES];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut seed);
        Self(SigningKey::from_bytes(&seed))
    }

    /// Parse a 32-byte secret seed from 64 hex chars or standard base64.
    pub fn from_secret_str(input: &str) -> Result<Self, SignError> {
        let raw = decode_key_bytes(input).map_err(SignError::InvalidSecretKey)?;
        let bytes: [u8; KEY_BYTES] = raw
            .try_into()
            .map_err(|_| SignError::InvalidSecretKey("expected 32 bytes".into()))?;
        Ok(Self(SigningKey::from_bytes(&bytes)))
    }

    pub fn public_key(&self) -> ReleasePublicKey {
        ReleasePublicKey(self.0.verifying_key())
    }

    /// Lowercase hex encoding of the 32-byte secret seed (for CI secret storage).
    pub fn to_secret_hex(&self) -> String {
        hex_encode(&self.0.to_bytes())
    }

    /// Sign arbitrary bytes (e.g. a `SHA256SUMS` file) → base64 signature.
    pub fn sign_detached(&self, message: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.0.sign(message).to_bytes())
    }

    /// Sign one channel release entry → base64 signature.
    pub fn sign_release(
        &self,
        channel: ReleaseChannel,
        version: &str,
        url: &str,
        sha256_hex: &str,
    ) -> String {
        self.sign_detached(&release_signing_message(channel, version, url, sha256_hex))
    }
}

/// Validate that `signature_b64` is a well-formed base64 Ed25519 signature
/// (64 bytes), without checking it against a message (config-load validation).
pub fn validate_signature_encoding(signature_b64: &str) -> Result<(), SignError> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(signature_b64.trim())
        .map_err(|e| SignError::MalformedSignature(e.to_string()))?;
    if bytes.len() != SIGNATURE_BYTES {
        return Err(SignError::MalformedSignature("expected 64 bytes".into()));
    }
    Ok(())
}

/// Verify a detached base64 signature over arbitrary bytes.
pub fn verify_detached(
    public_key: &ReleasePublicKey,
    message: &[u8],
    signature_b64: &str,
) -> Result<(), SignError> {
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(signature_b64.trim())
        .map_err(|e| SignError::MalformedSignature(e.to_string()))?;
    let sig_array: [u8; SIGNATURE_BYTES] = sig_bytes
        .try_into()
        .map_err(|_| SignError::MalformedSignature("expected 64 bytes".into()))?;
    let signature = ed25519_dalek::Signature::from_bytes(&sig_array);
    // `verify_strict` additionally rejects small-order R / non-canonical
    // encodings (ZIP-215 malleability is unwanted for release authenticity).
    public_key
        .0
        .verify_strict(message, &signature)
        .map_err(|_| SignError::InvalidSignature)
}

/// Verify a channel release signature.
pub fn verify_release_signature(
    public_key: &ReleasePublicKey,
    channel: ReleaseChannel,
    version: &str,
    url: &str,
    sha256_hex: &str,
    signature_b64: &str,
) -> Result<(), SignError> {
    verify_detached(
        public_key,
        &release_signing_message(channel, version, url, sha256_hex),
        signature_b64,
    )
}

/// Canonical message signed for one channel release entry. SHA-256 hex is
/// normalized to lowercase so a server normalizing case never breaks a valid
/// signature.
pub fn release_signing_message(
    channel: ReleaseChannel,
    version: &str,
    url: &str,
    sha256_hex: &str,
) -> Vec<u8> {
    format!(
        "{RELEASE_SIGNATURE_DOMAIN}\n{}\n{}\n{}\n{}\n",
        channel.as_str(),
        version.trim(),
        url.trim(),
        sha256_hex.trim().to_ascii_lowercase()
    )
    .into_bytes()
}

/// How the release's authenticity was established for this update attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureAssurance {
    /// A detached Ed25519 signature verified under the trusted release key.
    Verified,
    /// Verification is active but no signature was present and policy allows
    /// the unprovisioned transition (`require_signature = None`, no key).
    Unprovisioned,
    /// Operator explicitly disabled signature checks (`require_signature = false`).
    Disabled,
}

impl SignatureAssurance {
    pub fn as_str(self) -> &'static str {
        match self {
            SignatureAssurance::Verified => "verified",
            SignatureAssurance::Unprovisioned => "unprovisioned",
            SignatureAssurance::Disabled => "disabled",
        }
    }
}

/// Enforce the release-signature policy before an update is staged:
///
/// - `require_signature = Some(true)` → trusted key + valid signature mandatory;
/// - a configured trusted key (`Some`) → **always enforced**, even when
///   `require_signature` is `None` (configuring a key never weakens security);
/// - `require_signature = Some(false)` → explicitly disabled by the operator;
/// - neither key nor flag set → [`SignatureAssurance::Unprovisioned`] (SHA-256
///   only, caller logs a warning; the moment a key is configured every node
///   enforces signatures with zero per-host config edits).
pub fn enforce_release_signature(
    trusted_key: Option<&ReleasePublicKey>,
    require_signature: Option<bool>,
    channel: ReleaseChannel,
    version: &str,
    url: &str,
    sha256_hex: &str,
    signature_b64: Option<&str>,
) -> Result<SignatureAssurance, SignError> {
    if require_signature == Some(false) {
        return Ok(SignatureAssurance::Disabled);
    }
    let key = match trusted_key {
        Some(key) => key,
        None if require_signature == Some(true) => return Err(SignError::MissingTrustedKey),
        None => return Ok(SignatureAssurance::Unprovisioned),
    };
    let signature = signature_b64
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(SignError::MissingSignature)?;
    verify_release_signature(key, channel, version, url, sha256_hex, signature)?;
    Ok(SignatureAssurance::Verified)
}

/// Decode a 32-byte key from hex (64 chars) or standard base64.
fn decode_key_bytes(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return (0..KEY_BYTES)
            .map(|i| u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16).map_err(|e| e.to_string()))
            .collect();
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .map_err(|e| format!("not hex or base64: {e}"))?;
    if bytes.len() != KEY_BYTES {
        return Err(format!("expected {KEY_BYTES} bytes, got {}", bytes.len()));
    }
    Ok(bytes)
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> (ReleaseSigningKey, String, String, String) {
        let key = ReleaseSigningKey::generate();
        let url = "https://github.com/cuihairu/meshlet/releases/download/nightly/agent.zip";
        let sha = "ab".repeat(32);
        (key, "1.2.3".into(), url.into(), sha)
    }

    #[test]
    fn key_and_signature_round_trip_in_hex_and_base64() {
        let (key, version, url, sha) = sample();
        let pk = key.public_key();
        let sig = key.sign_release(ReleaseChannel::Dev, &version, &url, &sha);
        assert_eq!(sig.len(), 88, "64-byte signature in base64");
        for parsed in [
            ReleasePublicKey::parse(&pk.to_hex()).unwrap(),
            ReleasePublicKey::parse(&pk.to_base64()).unwrap(),
        ] {
            verify_release_signature(
                &parsed,
                ReleaseChannel::Dev,
                &version,
                &url,
                &sha.to_uppercase(),
                &sig,
            )
            .unwrap();
        }
        let secret = key.to_secret_hex();
        let reloaded = ReleaseSigningKey::from_secret_str(&secret).unwrap();
        assert_eq!(reloaded.public_key(), pk);
        // Debug never leaks secret bytes.
        assert!(!format!("{key:?}").contains(&secret[..16]));
    }

    #[test]
    fn tampering_with_any_bound_field_fails_verification() {
        let (key, version, url, sha) = sample();
        let pk = key.public_key();
        let sig = key.sign_release(ReleaseChannel::Dev, &version, &url, &sha);
        // Wrong channel (cross-channel replay).
        assert_eq!(
            verify_release_signature(&pk, ReleaseChannel::Stable, &version, &url, &sha, &sig),
            Err(SignError::InvalidSignature)
        );
        // Swapped URL.
        assert_eq!(
            verify_release_signature(
                &pk,
                ReleaseChannel::Dev,
                &version,
                "https://evil.invalid/agent.zip",
                &sha,
                &sig
            ),
            Err(SignError::InvalidSignature)
        );
        // Swapped hash (the exact MITM double-swap SHA-256 alone cannot stop).
        assert_eq!(
            verify_release_signature(
                &pk,
                ReleaseChannel::Dev,
                &version,
                &url,
                &"cd".repeat(32),
                &sig
            ),
            Err(SignError::InvalidSignature)
        );
        // Wrong version.
        assert_eq!(
            verify_release_signature(&pk, ReleaseChannel::Dev, "9.9.9", &url, &sha, &sig),
            Err(SignError::InvalidSignature)
        );
        // Wrong key.
        let other = ReleaseSigningKey::generate().public_key();
        assert_eq!(
            verify_release_signature(&other, ReleaseChannel::Dev, &version, &url, &sha, &sig),
            Err(SignError::InvalidSignature)
        );
    }

    #[test]
    fn policy_never_downgrades_when_a_key_is_configured() {
        let (key, version, url, sha) = sample();
        let pk = key.public_key();
        let sig = key.sign_release(ReleaseChannel::Dev, &version, &url, &sha);

        // Valid signature + key (auto policy) → Verified.
        assert_eq!(
            enforce_release_signature(
                Some(&pk),
                None,
                ReleaseChannel::Dev,
                &version,
                &url,
                &sha,
                Some(&sig)
            ),
            Ok(SignatureAssurance::Verified)
        );
        // Attacker strips the signature while a key IS configured → refused,
        // even with require_signature = None (no silent SHA-256 fallback).
        assert_eq!(
            enforce_release_signature(
                Some(&pk),
                None,
                ReleaseChannel::Dev,
                &version,
                &url,
                &sha,
                None
            ),
            Err(SignError::MissingSignature)
        );
        // require_signature = true without a key → refused.
        assert_eq!(
            enforce_release_signature(
                None,
                Some(true),
                ReleaseChannel::Dev,
                &version,
                &url,
                &sha,
                Some(&sig)
            ),
            Err(SignError::MissingTrustedKey)
        );
        // Explicit opt-out is honored (operator choice).
        assert_eq!(
            enforce_release_signature(
                Some(&pk),
                Some(false),
                ReleaseChannel::Dev,
                &version,
                &url,
                &sha,
                None
            ),
            Ok(SignatureAssurance::Disabled)
        );
        // Unprovisioned default → honest Unprovisioned.
        assert_eq!(
            enforce_release_signature(None, None, ReleaseChannel::Dev, &version, &url, &sha, None),
            Ok(SignatureAssurance::Unprovisioned)
        );
    }

    #[test]
    fn checksums_detached_signature_detects_single_byte_edit() {
        let key = ReleaseSigningKey::generate();
        let pk = key.public_key();
        let sums = b"deadbeef  meshlet-linux-x86_64.tar.gz\n";
        let sig = key.sign_detached(sums);
        verify_detached(&pk, sums, &sig).unwrap();
        let mut tampered = sums.to_vec();
        tampered[0] = b'f';
        assert_eq!(
            verify_detached(&pk, &tampered, &sig),
            Err(SignError::InvalidSignature)
        );
        assert!(matches!(
            verify_detached(&pk, sums, "not-base64!!"),
            Err(SignError::MalformedSignature(_))
        ));
    }

    #[test]
    fn bad_keys_fail_closed() {
        assert!(ReleasePublicKey::parse("").is_err());
        assert!(ReleasePublicKey::parse(&"00".repeat(32)).is_err()); // weak small-order point
        let mut identity = [0u8; 32];
        identity[0] = 1; // Ed25519 identity point (order 1)
        assert!(ReleasePublicKey::parse(&hex_encode(&identity)).is_err());
        assert!(ReleasePublicKey::parse("abcd").is_err());
        assert!(ReleaseSigningKey::from_secret_str(&"zz".repeat(32)).is_err());
    }
}
