//! ADR-017: OIDC Authorization Code + PKCE client (server-side only).
//!
//! Security boundaries:
//! - Authorization Code + PKCE S256 only (no implicit, no password grant);
//! - the configured issuer is **pinned**: discovery must echo the exact issuer,
//!   and ID-token `iss` must match the pinned issuer, never the discovery doc;
//! - ID-token signatures are verified against JWKS (`ring`) with `kid` refresh
//!   on unknown keys; `none` and `HS256` are always rejected (alg confusion);
//! - provider tokens stay on the server — the browser only receives Meshlet's
//!   own HttpOnly session cookie (ADR-010).

use std::sync::OnceLock;
use std::time::Duration;

use base64::Engine as _;
use meshlet_domain::auth::external::{pkce_s256_challenge, validate_id_token_claims};
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_FIXED, RSA_PKCS1_2048_8192_SHA256};
use serde::Deserialize;

/// Short-lived in-flight PKCE flow state (`state` → flow), 10-minute TTL.
pub const OIDC_FLOW_TTL_SECS: i64 = 600;
pub const MAX_PENDING_FLOWS: usize = 256;

pub fn http_client() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::AgentBuilder::new()
            .try_proxy_from_env(false)
            .timeout_connect(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .build()
    })
}

#[derive(Debug, Clone, Deserialize)]
pub struct OidcMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

/// Fetch OIDC discovery and verify the document's `issuer` matches the pinned
/// issuer byte-for-byte (modulo a trailing slash).
pub fn fetch_metadata(pinned_issuer: &str) -> Result<OidcMetadata, String> {
    let pinned = pinned_issuer.trim().trim_end_matches('/');
    meshlet_domain::auth::external::validate_oidc_issuer(pinned)?;
    let url = format!("{pinned}/.well-known/openid-configuration");
    let body = http_client()
        .get(&url)
        .call()
        .map_err(|e| format!("oidc discovery fetch failed: {e}"))?
        .into_string()
        .map_err(|e| format!("oidc discovery read failed: {e}"))?;
    let meta: OidcMetadata =
        serde_json::from_str(&body).map_err(|e| format!("oidc discovery parse failed: {e}"))?;
    if meta.issuer.trim().trim_end_matches('/') != pinned {
        return Err(format!(
            "oidc discovery issuer {:?} does not match pinned issuer {pinned:?}",
            meta.issuer
        ));
    }
    for endpoint in [
        &meta.authorization_endpoint,
        &meta.token_endpoint,
        &meta.jwks_uri,
    ] {
        if !endpoint.starts_with("https://")
            && !endpoint.starts_with("http://127.0.0.1")
            && !endpoint.starts_with("http://localhost")
        {
            return Err(format!("oidc endpoint {endpoint:?} must use https"));
        }
    }
    Ok(meta)
}

#[derive(Debug, Clone, Deserialize)]
pub struct Jwks {
    pub keys: Vec<Jwk>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Jwk {
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(default)]
    pub kty: String,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
    #[serde(default)]
    pub crv: Option<String>,
    #[serde(default)]
    pub x: Option<String>,
    #[serde(default)]
    pub y: Option<String>,
}

pub fn fetch_jwks(jwks_uri: &str) -> Result<Jwks, String> {
    let body = http_client()
        .get(jwks_uri)
        .call()
        .map_err(|e| format!("jwks fetch failed: {e}"))?
        .into_string()
        .map_err(|e| format!("jwks read failed: {e}"))?;
    serde_json::from_str(&body).map_err(|e| format!("jwks parse failed: {e}"))
}

fn b64url(raw: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(raw.trim_end_matches('='))
        .map_err(|e| format!("invalid base64url in token/jwk: {e}"))
}

/// Build a `ring` verification key from a JWK for `alg` (`RS256` / `ES256`).
fn jwk_verification_key(
    jwk: &Jwk,
    alg: &str,
) -> Result<(&'static dyn ring::signature::VerificationAlgorithm, Vec<u8>), String> {
    if let Some(declared) = jwk.alg.as_deref() {
        if declared != alg {
            return Err(format!("jwk alg {declared} does not match token alg {alg}"));
        }
    }
    match alg {
        "RS256" => {
            if jwk.kty != "RSA" {
                return Err("jwk kty is not RSA".into());
            }
            let n = b64url(jwk.n.as_deref().ok_or("RSA jwk missing n")?)?;
            let e = b64url(jwk.e.as_deref().ok_or("RSA jwk missing e")?)?;
            if n.len() < 256 {
                return Err("RSA key is smaller than 2048 bits".into());
            }
            // PKCS#1 RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
            let mut der = Vec::with_capacity(n.len() + e.len() + 16);
            let mut seq_body = Vec::with_capacity(n.len() + e.len() + 12);
            seq_body.extend_from_slice(&der_integer(&n));
            seq_body.extend_from_slice(&der_integer(&e));
            der.push(0x30);
            push_der_len(&mut der, seq_body.len());
            der.extend_from_slice(&seq_body);
            Ok((&RSA_PKCS1_2048_8192_SHA256, der))
        }
        "ES256" => {
            if jwk.kty != "EC" || jwk.crv.as_deref() != Some("P-256") {
                return Err("ES256 requires an EC P-256 jwk".into());
            }
            let x = b64url(jwk.x.as_deref().ok_or("EC jwk missing x")?)?;
            let y = b64url(jwk.y.as_deref().ok_or("EC jwk missing y")?)?;
            if x.len() != 32 || y.len() != 32 {
                return Err("P-256 coordinates must be 32 bytes".into());
            }
            // ring's FIXED ECDSA verifier takes the uncompressed SEC1 point.
            let mut point = Vec::with_capacity(65);
            point.push(0x04);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            Ok((&ECDSA_P256_SHA256_FIXED, point))
        }
        other => Err(format!(
            "unsupported id_token alg {other:?} (only RS256/ES256)"
        )),
    }
}

fn der_integer(bytes: &[u8]) -> Vec<u8> {
    let first_nonzero = bytes
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(bytes.len() - 1);
    let mut v = bytes[first_nonzero..].to_vec();
    if v.first().is_some_and(|b| b & 0x80 != 0) {
        v.insert(0, 0);
    }
    let mut out = Vec::with_capacity(v.len() + 6);
    out.push(0x02);
    push_der_len(&mut out, v.len());
    out.extend_from_slice(&v);
    out
}

fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.extend_from_slice(&[0x81, len as u8]);
    } else {
        out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
    }
}

/// Verify a compact JWS ID token against `jwks` and return its claims.
/// Rejects `none`/`HS256`, unknown `kid`s, and malformed signatures.
pub fn verify_id_token_signature(jwt: &str, jwks: &Jwks) -> Result<serde_json::Value, String> {
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() != 3 {
        return Err("id_token is not a 3-part compact JWS".into());
    }
    let header_bytes = b64url(parts[0])?;
    let header: serde_json::Value =
        serde_json::from_slice(&header_bytes).map_err(|e| format!("id_token header parse: {e}"))?;
    let alg = header
        .get("alg")
        .and_then(|v| v.as_str())
        .ok_or("id_token header missing alg")?;
    if alg != "RS256" && alg != "ES256" {
        return Err(format!("id_token alg {alg:?} refused (only RS256/ES256)"));
    }
    let kid = header.get("kid").and_then(|v| v.as_str());
    let candidates: Vec<&Jwk> = jwks
        .keys
        .iter()
        .filter(|k| match kid {
            Some(kid) => k.kid.as_deref() == Some(kid),
            None => jwks.keys.len() == 1,
        })
        .collect();
    let msg = format!("{}.{}", parts[0], parts[1]);
    let sig = b64url(parts[2])?;
    let mut last_err = "no matching JWK for id_token kid".to_string();
    for jwk in candidates {
        match jwk_verification_key(jwk, alg) {
            Ok((verifier, key_bytes)) => {
                let pk = UnparsedPublicKey::new(verifier, key_bytes);
                if pk.verify(msg.as_bytes(), &sig).is_ok() {
                    let payload = b64url(parts[1])?;
                    return serde_json::from_slice(&payload)
                        .map_err(|e| format!("id_token payload parse: {e}"));
                }
                last_err = "id_token signature verification failed".into();
            }
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Verify signature (refreshing JWKS once on an unknown `kid` to support key
/// rotation) and validate the standard claims against the pinned issuer.
pub fn verify_and_validate_id_token(
    jwt: &str,
    metadata: &OidcMetadata,
    pinned_issuer: &str,
    client_id: &str,
    expected_nonce: &str,
    now_unix: i64,
    cached_jwks: Option<Jwks>,
) -> Result<serde_json::Value, String> {
    let mut jwks = match cached_jwks {
        Some(j) => j,
        None => fetch_jwks(&metadata.jwks_uri)?,
    };
    let claims = match verify_id_token_signature(jwt, &jwks) {
        Ok(c) => c,
        Err(first_err) => {
            // Key rotation: refetch once and retry if the kid changed.
            jwks = fetch_jwks(&metadata.jwks_uri)?;
            verify_id_token_signature(jwt, &jwks)
                .map_err(|_| format!("id_token verification failed: {first_err}"))?
        }
    };
    validate_id_token_claims(
        &claims,
        pinned_issuer,
        client_id,
        expected_nonce,
        now_unix,
        30,
    )
    .map_err(|e| e.to_string())?;
    Ok(claims)
}

/// In-flight PKCE authorization request.
#[derive(Debug, Clone)]
pub struct PendingOidcFlow {
    pub nonce: String,
    pub code_verifier: String,
    pub redirect_uri: String,
    pub created_at_unix: i64,
}

pub fn new_flow(redirect_uri: String, now_unix: i64) -> (String, PendingOidcFlow) {
    let state = meshlet_domain::generate_token();
    let nonce = meshlet_domain::generate_token();
    let code_verifier = format!(
        "{}{}",
        meshlet_domain::generate_token(),
        meshlet_domain::generate_token()
    );
    (
        state,
        PendingOidcFlow {
            nonce,
            code_verifier,
            redirect_uri,
            created_at_unix: now_unix,
        },
    )
}

pub fn authorization_url(
    metadata: &OidcMetadata,
    client_id: &str,
    flow: &PendingOidcFlow,
    state: &str,
) -> Result<String, String> {
    let mut url = url::Url::parse(&metadata.authorization_endpoint)
        .map_err(|e| format!("invalid authorization_endpoint: {e}"))?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", &flow.redirect_uri)
        .append_pair("scope", "openid profile email groups")
        .append_pair("state", state)
        .append_pair("nonce", &flow.nonce)
        .append_pair("code_challenge", &pkce_s256_challenge(&flow.code_verifier))
        .append_pair("code_challenge_method", "S256");
    Ok(url.to_string())
}

#[derive(Debug, Deserialize)]
pub struct TokenResponse {
    pub id_token: String,
}

/// Exchange an authorization code + PKCE verifier at the token endpoint.
pub fn exchange_code(
    metadata: &OidcMetadata,
    client_id: &str,
    client_secret: Option<&str>,
    code: &str,
    flow: &PendingOidcFlow,
) -> Result<TokenResponse, String> {
    let mut req = http_client()
        .post(&metadata.token_endpoint)
        .set("content-type", "application/x-www-form-urlencoded");
    if let Some(secret) = client_secret.filter(|s| !s.is_empty()) {
        use base64::Engine as _;
        let basic =
            base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}"));
        req = req.set("authorization", &format!("Basic {basic}"));
    }
    let params = [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", flow.redirect_uri.as_str()),
        ("client_id", client_id),
        ("code_verifier", flow.code_verifier.as_str()),
    ];
    let body = params
        .iter()
        .map(|(k, v)| {
            format!(
                "{k}={}",
                url::form_urlencoded::byte_serialize(v.as_bytes()).collect::<String>()
            )
        })
        .collect::<Vec<_>>()
        .join("&");
    let text = req
        .send(body.as_bytes())
        .map_err(|e| format!("oidc token exchange failed: {e}"))?
        .into_string()
        .map_err(|e| format!("oidc token response read failed: {e}"))?;
    serde_json::from_str(&text).map_err(|e| format!("oidc token response missing id_token: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};

    fn test_key_and_jwk(kid: &str) -> (EcdsaKeyPair, Jwk) {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng).unwrap();
        let point: [u8; 65] = kp.public_key().as_ref().try_into().unwrap();
        let enc = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        (
            kp,
            Jwk {
                kid: Some(kid.into()),
                kty: "EC".into(),
                alg: Some("ES256".into()),
                n: None,
                e: None,
                crv: Some("P-256".into()),
                x: Some(enc(&point[1..33])),
                y: Some(enc(&point[33..65])),
            },
        )
    }

    fn sign_jwt(kp: &EcdsaKeyPair, kid: &str, claims: &serde_json::Value) -> String {
        let enc = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        let header = enc(format!(r#"{{"alg":"ES256","kid":"{kid}","typ":"JWT"}}"#).as_bytes());
        let payload = enc(serde_json::to_string(claims).unwrap().as_bytes());
        let msg = format!("{header}.{payload}");
        let sig = kp.sign(&SystemRandom::new(), msg.as_bytes()).unwrap();
        format!("{msg}.{}", enc(sig.as_ref()))
    }

    #[test]
    fn es256_jwt_verifies_and_rejects_tampering_and_alg_confusion() {
        let (kp, jwk) = test_key_and_jwk("k1");
        let jwks = Jwks { keys: vec![jwk] };
        let claims = serde_json::json!({
            "iss": "http://127.0.0.1:9999",
            "aud": "meshlet",
            "exp": 1_900_000_000i64,
            "nonce": "n1",
            "sub": "sub-1",
        });
        let jwt = sign_jwt(&kp, "k1", &claims);
        assert_eq!(verify_id_token_signature(&jwt, &jwks).unwrap(), claims);

        // Tampered payload fails signature verification.
        let mut parts: Vec<&str> = jwt.split('.').collect();
        let mut tampered = claims.clone();
        tampered["sub"] = serde_json::json!("attacker");
        let evil_payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_string(&tampered).unwrap());
        parts[1] = &evil_payload;
        let evil = parts.join(".");
        assert!(verify_id_token_signature(&evil, &jwks).is_err());

        // `none` and `HS256` are always refused (alg confusion).
        for alg in ["none", "HS256"] {
            let h = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(format!(r#"{{"alg":"{alg}"}}"#));
            let fake = format!("{h}.{}.AA", parts[1]);
            assert!(verify_id_token_signature(&fake, &jwks).is_err());
        }

        // Unknown kid fails.
        let unknown = sign_jwt(&kp, "rotated-kid", &claims);
        assert!(verify_id_token_signature(&unknown, &jwks).is_err());
    }

    #[test]
    fn authorization_url_carries_pkce_state_and_nonce() {
        let meta = OidcMetadata {
            issuer: "https://idp.corp".into(),
            authorization_endpoint: "https://idp.corp/authorize".into(),
            token_endpoint: "https://idp.corp/token".into(),
            jwks_uri: "https://idp.corp/jwks".into(),
        };
        let (state, flow) = new_flow(
            "https://mesh.corp/api/v1/auth/oidc/idp/callback".into(),
            100,
        );
        let url = authorization_url(&meta, "meshlet", &flow, &state).unwrap();
        assert!(url.contains("response_type=code"));
        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains(&format!("state={state}")));
        assert!(url.contains(&format!("nonce={}", flow.nonce)));
        assert!(url.contains(&format!(
            "code_challenge={}",
            pkce_s256_challenge(&flow.code_verifier)
        )));
        assert!(!url.contains(&flow.code_verifier));
    }
}
