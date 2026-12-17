//! ADR-017: External identity providers (OIDC + LDAP) end-to-end tests.
//!
//! A real loopback HTTP mock IdP serves discovery, JWKS and the token endpoint
//! using a freshly generated P-256 key (`ring`), signing real ES256 ID tokens
//! and checking the PKCE S256 verifier.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use base64::Engine as _;
use http_body_util::BodyExt;
use meshlet_server::auth::AppState;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde_json::{json, Value};
use tower::ServiceExt;

struct MockIdp {
    url: String,
    kp: Arc<EcdsaKeyPair>,
    kid: String,
    /// Mutable claims template for the next token issue.
    claims: Arc<Mutex<Value>>,
    expected_challenge: Arc<Mutex<Option<String>>>,
}

impl MockIdp {
    fn spawn() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}");
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = Arc::new(
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng).unwrap(),
        );
        let kid = "mock-k1".to_string();
        let claims = Arc::new(Mutex::new(json!({})));
        let expected_challenge = Arc::new(Mutex::new(None));

        let (u, k, c, ch, kid_c) = (
            url.clone(),
            Arc::clone(&kp),
            Arc::clone(&claims),
            Arc::clone(&expected_challenge),
            kid.clone(),
        );
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let (u, k, c, ch, kid_c) = (
                    u.clone(),
                    Arc::clone(&k),
                    Arc::clone(&c),
                    Arc::clone(&ch),
                    kid_c.clone(),
                );
                std::thread::spawn(move || {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 2048];
                    let mut content_len = 0usize;
                    let mut chunked = false;
                    loop {
                        let n = stream.read(&mut chunk).unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..pos]).to_string();
                            for line in head.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    }
                                    if k.eq_ignore_ascii_case("transfer-encoding")
                                        && v.to_ascii_lowercase().contains("chunked")
                                    {
                                        chunked = true;
                                    }
                                }
                            }
                            if chunked {
                                if buf.windows(5).any(|w| w == b"0\r\n\r\n") {
                                    break;
                                }
                            } else if buf.len() >= pos + 4 + content_len {
                                break;
                            }
                        }
                    }
                    let raw_text = String::from_utf8_lossy(&buf).to_string();
                    let text = if let Some(pos) = raw_text.find("\r\n\r\n") {
                        let head = &raw_text[..pos];
                        if head
                            .to_ascii_lowercase()
                            .contains("transfer-encoding: chunked")
                        {
                            let mut decoded = String::new();
                            let mut rest = &raw_text[pos + 4..];
                            while let Some(line_end) = rest.find("\r\n") {
                                let size =
                                    usize::from_str_radix(rest[..line_end].trim(), 16).unwrap_or(0);
                                if size == 0 || rest.len() < line_end + 2 + size {
                                    break;
                                }
                                decoded.push_str(&rest[line_end + 2..line_end + 2 + size]);
                                rest = &rest[line_end + 2 + size + 2..];
                            }
                            format!("{head}\r\n\r\n{decoded}")
                        } else {
                            raw_text
                        }
                    } else {
                        raw_text
                    };
                    let path = text.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let body = if path.starts_with("/.well-known/openid-configuration") {
                        json!({
                            "issuer": u,
                            "authorization_endpoint": format!("{u}/authorize"),
                            "token_endpoint": format!("{u}/token"),
                            "jwks_uri": format!("{u}/jwks"),
                        })
                        .to_string()
                    } else if path.starts_with("/jwks") {
                        let point = k.public_key().as_ref();
                        let enc =
                            |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
                        json!({
                            "keys": [{
                                "kid": kid_c,
                                "kty": "EC",
                                "alg": "ES256",
                                "crv": "P-256",
                                "x": enc(&point[1..33]),
                                "y": enc(&point[33..65]),
                            }]
                        })
                        .to_string()
                    } else if path.starts_with("/token") {
                        let form = text.split("\r\n\r\n").nth(1).unwrap_or("");
                        let params: std::collections::HashMap<_, _> =
                            url::form_urlencoded::parse(form.as_bytes())
                                .into_owned()
                                .collect();
                        let verifier = params.get("code_verifier").cloned().unwrap_or_default();
                        let digest =
                            ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes());
                        let actual = base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .encode(digest.as_ref());
                        let expected = ch.lock().unwrap().clone().unwrap_or_default();
                        if params.get("code").map(String::as_str) != Some("good-code")
                            || actual != expected
                        {
                            let err = r#"{"error":"invalid_grant"}"#;
                            let resp = format!(
                                "HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{err}",
                                err.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            return;
                        }
                        let mut cl = c.lock().unwrap().clone();
                        let enc =
                            |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
                        let header =
                            enc(format!(r#"{{"alg":"ES256","kid":"{kid_c}","typ":"JWT"}}"#)
                                .as_bytes());
                        let payload = enc(serde_json::to_string(&cl).unwrap().as_bytes());
                        let signing = format!("{header}.{payload}");
                        let sig = k.sign(&SystemRandom::new(), signing.as_bytes()).unwrap();
                        let jwt = format!("{signing}.{}", enc(sig.as_ref()));
                        cl["signed_jwt"] = Value::Null;
                        let resp_body =
                            json!({"id_token": jwt, "token_type": "Bearer"}).to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        return;
                    } else {
                        "{}".to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                });
            }
        });
        Self {
            url,
            kp,
            kid,
            claims,
            expected_challenge,
        }
    }

    fn set_claims(&self, sub: &str, email: &str, groups: &[&str], nonce: &str) {
        let now = chrono::Utc::now().timestamp();
        *self.claims.lock().unwrap() = json!({
            "iss": self.url,
            "aud": "meshlet",
            "exp": now + 300,
            "nonce": nonce,
            "sub": sub,
            "email": email,
            "name": "External User",
            "groups": groups,
        });
    }

    /// Sign an arbitrary payload override (for negative tests).
    fn tampered_jwt(&self, claims: &Value) -> String {
        let enc = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        let header =
            enc(format!(r#"{{"alg":"ES256","kid":"{}","typ":"JWT"}}"#, self.kid).as_bytes());
        let payload = enc(serde_json::to_string(claims).unwrap().as_bytes());
        let signing = format!("{header}.{payload}");
        let sig = self
            .kp
            .sign(&SystemRandom::new(), signing.as_bytes())
            .unwrap();
        format!("{signing}.{}", enc(sig.as_ref()))
    }
}

struct Harness {
    app: Router,
    dir: std::path::PathBuf,
    owner_cookie: String,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Option<String>, Value) {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "mesh.test");
    if let Some(c) = cookie {
        b = b.header("cookie", c);
    }
    let req = if let Some(v) = body {
        b = b
            .header("content-type", "application/json")
            .header("x-requested-with", "XMLHttpRequest");
        b.body(Body::from(v.to_string())).unwrap()
    } else {
        b.header("x-requested-with", "XMLHttpRequest")
            .body(Body::empty())
            .unwrap()
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let cookie = resp
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or_default().to_string());
    let location = resp
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let mut json: Value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    if let Some(loc) = location {
        json = json!({"location": loc});
    }
    (status, cookie, json)
}

async fn boot(tag: &str) -> Harness {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "meshlet-ext-it-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let pool = meshlet_server::store::connect(&format!("sqlite:{}", dir.join("s.db").display()))
        .await
        .unwrap();
    let state = Arc::new(AppState::new(
        meshlet_server::service::SharedState::default(),
        meshlet_server::auth::AuthStore::new(pool.clone()),
        meshlet_server::agent::AgentTokenStore::new(pool.clone()),
        meshlet_server::api_token::ApiTokenStore::new(pool.clone()),
        false,
    ));
    let app = meshlet_server::router(state);
    let (st, cookie, _) = call(
        &app,
        "POST",
        "/api/v1/auth/bootstrap",
        None,
        Some(json!({"email": "rescue@test.local", "password": "rescue-password-123"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    Harness {
        app,
        dir,
        owner_cookie: cookie.unwrap(),
    }
}

async fn register_oidc_provider(h: &Harness, idp: &MockIdp, onboarding: &str) -> String {
    let (st, _, body) = call(
        &h.app,
        "POST",
        "/api/v1/auth/admin/providers",
        Some(&h.owner_cookie),
        Some(json!({
            "name": format!("mock-oidc-{onboarding}"),
            "kind": "oidc",
            "enabled": true,
            "onboarding": onboarding,
            "issuer": idp.url,
            "client_id": "meshlet",
            "client_secret": "oidc-super-secret"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    body["id"].as_str().unwrap().to_string()
}

async fn oidc_login_roundtrip(
    h: &Harness,
    idp: &MockIdp,
    provider_id: &str,
) -> (StatusCode, Option<String>, Value) {
    let (st, _, body) = call(
        &h.app,
        "GET",
        &format!("/api/v1/auth/oidc/{provider_id}/start"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FOUND, "{body}");
    let loc = url::Url::parse(body["location"].as_str().unwrap()).unwrap();
    let params: std::collections::HashMap<_, _> = loc.query_pairs().into_owned().collect();
    *idp.expected_challenge.lock().unwrap() = Some(params["code_challenge"].clone());
    let state = &params["state"];
    let nonce = &params["nonce"];
    let mut cl = idp.claims.lock().unwrap().clone();
    cl["nonce"] = json!(nonce);
    *idp.claims.lock().unwrap() = cl;
    call(
        &h.app,
        "GET",
        &format!("/api/v1/auth/oidc/{provider_id}/callback?code=good-code&state={state}"),
        None,
        None,
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oidc_full_flow_provisions_maps_groups_and_never_autobinds_by_email() {
    let h = boot("oidc-flow").await;
    let idp = MockIdp::spawn();
    let pid = register_oidc_provider(&h, &idp, "allowed").await;

    // Secrets are never echoed by the admin API.
    let (st, _, list) = call(
        &h.app,
        "GET",
        "/api/v1/auth/admin/providers",
        Some(&h.owner_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!list.to_string().contains("oidc-super-secret"));
    assert_eq!(list[0]["has_client_secret"], json!(true));

    // Health check passes against the mock IdP.
    let (st, _, health) = call(
        &h.app,
        "POST",
        &format!("/api/v1/auth/admin/providers/{pid}/test"),
        Some(&h.owner_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(health["healthy"], json!(true), "{health}");

    // Explicit group mapping: corp-admins → instance admin.
    let (st, _, _) = call(
        &h.app,
        "POST",
        &format!("/api/v1/auth/admin/providers/{pid}/mappings"),
        Some(&h.owner_cookie),
        Some(json!({"group_name": "corp-admins", "instance_role": "admin"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Provider is publicly listed (id/name/kind only).
    let (st, _, pubs) = call(&h.app, "GET", "/api/v1/auth/external/providers", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pubs[0]["id"], json!(pid));

    // Full OIDC login: sub=user-1, email=alice@corp, groups=["corp-admins"].
    idp.set_claims("user-1", "alice@corp.example", &["corp-admins"], "");
    let (st, cookie, body) = oidc_login_roundtrip(&h, &idp, &pid).await;
    assert_eq!(st, StatusCode::SEE_OTHER, "{body}");
    let alice_cookie = cookie.expect("OIDC callback sets Meshlet session cookie");
    let (st, _, me) = call(&h.app, "GET", "/api/v1/auth/me", Some(&alice_cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    let alice_id = me["user_id"].as_str().unwrap().to_string();

    // Group mapping granted Admin with provider provenance.
    let (st, _, accounts) = call(
        &h.app,
        "GET",
        "/api/v1/auth/accounts",
        Some(&h.owner_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let alice = accounts
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["user_id"] == json!(alice_id))
        .unwrap();
    assert_eq!(alice["instance_role"], json!("admin"));
    let (st, _, grants) = call(
        &h.app,
        "GET",
        &format!("/api/v1/auth/admin/accounts/{alice_id}/role-grants"),
        Some(&h.owner_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(grants
        .to_string()
        .contains(&format!("provider:{pid}:corp-admins")));

    // IdP-side email change keeps the SAME account (keyed by iss|sub, not email).
    idp.set_claims("user-1", "alice-new@corp.example", &["corp-admins"], "");
    let (st, cookie2, _) = oidc_login_roundtrip(&h, &idp, &pid).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let (_, _, me2) = call(
        &h.app,
        "GET",
        "/api/v1/auth/me",
        Some(&cookie2.unwrap()),
        None,
    )
    .await;
    assert_eq!(me2["user_id"], json!(alice_id));

    // A different sub presenting an existing local email NEVER auto-binds.
    idp.set_claims("attacker-sub", "rescue@test.local", &[], "");
    let (st, evil_cookie, _) = oidc_login_roundtrip(&h, &idp, &pid).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(evil_cookie.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oidc_replay_and_bad_claims_are_rejected() {
    let h = boot("oidc-negative").await;
    let idp = MockIdp::spawn();
    let pid = register_oidc_provider(&h, &idp, "allowed").await;

    // Replay: extract state from /start, complete once, then reuse the state.
    let (_, _, body) = call(
        &h.app,
        "GET",
        &format!("/api/v1/auth/oidc/{pid}/start"),
        None,
        None,
    )
    .await;
    let loc = url::Url::parse(body["location"].as_str().unwrap()).unwrap();
    let params: std::collections::HashMap<_, _> = loc.query_pairs().into_owned().collect();
    *idp.expected_challenge.lock().unwrap() = Some(params["code_challenge"].clone());
    let state = params["state"].clone();
    let nonce = params["nonce"].clone();
    idp.set_claims("u1", "u1@corp.example", &[], &nonce);
    let cb = format!("/api/v1/auth/oidc/{pid}/callback?code=good-code&state={state}");
    let (st, _, _) = call(&h.app, "GET", &cb, None, None).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let (st, cookie, _) = call(&h.app, "GET", &cb, None, None).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "state must be single-use");
    assert!(cookie.is_none());

    // Wrong issuer in the signed JWT → refused.
    idp.set_claims("u2", "u2@corp.example", &[], "");
    let now = chrono::Utc::now().timestamp();
    for bad in [
        json!({"iss": "https://evil.example", "aud": "meshlet", "exp": now + 300, "nonce": "n", "sub": "u2"}),
        json!({"iss": idp.url, "aud": "other-client", "exp": now + 300, "nonce": "n", "sub": "u2"}),
        json!({"iss": idp.url, "aud": "meshlet", "exp": now - 600, "nonce": "n", "sub": "u2"}),
        json!({"iss": idp.url, "aud": "meshlet", "exp": now + 300, "nonce": "wrong-nonce", "sub": "u2"}),
    ] {
        let jwt = idp.tampered_jwt(&bad);
        assert_eq!(jwt.split('.').count(), 3);
        // Drive a fresh PKCE flow whose token response carries the bad claims:
        let (_, _, start) = call(
            &h.app,
            "GET",
            &format!("/api/v1/auth/oidc/{pid}/start"),
            None,
            None,
        )
        .await;
        let loc = url::Url::parse(start["location"].as_str().unwrap()).unwrap();
        let q: std::collections::HashMap<_, _> = loc.query_pairs().into_owned().collect();
        *idp.expected_challenge.lock().unwrap() = Some(q["code_challenge"].clone());
        *idp.claims.lock().unwrap() = bad.clone();
        let (st, cookie, _) = call(
            &h.app,
            "GET",
            &format!(
                "/api/v1/auth/oidc/{pid}/callback?code=good-code&state={}",
                q["state"]
            ),
            None,
            None,
        )
        .await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "bad claims must be refused: {bad}"
        );
        assert!(cookie.is_none());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_onboarding_queues_and_admin_approves() {
    let h = boot("pending").await;
    let idp = MockIdp::spawn();
    let pid = register_oidc_provider(&h, &idp, "pending").await;

    idp.set_claims("pend-1", "pend@corp.example", &[], "");
    let (st, cookie, body) = oidc_login_roundtrip(&h, &idp, &pid).await;
    assert_eq!(st, StatusCode::ACCEPTED, "{body}");
    assert!(cookie.is_none());
    assert_eq!(body["status"], json!("pending_approval"));

    let (st, _, queue) = call(
        &h.app,
        "GET",
        "/api/v1/auth/admin/pending-external",
        Some(&h.owner_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(queue.as_array().unwrap().len(), 1);
    let ext_key = queue[0]["external_key"].as_str().unwrap();

    let (st, _, approved) = call(
        &h.app,
        "POST",
        "/api/v1/auth/admin/pending-external/approve",
        Some(&h.owner_cookie),
        Some(json!({"provider_id": pid, "external_key": ext_key})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{approved}");

    // After approval, login succeeds immediately.
    idp.set_claims("pend-1", "pend@corp.example", &[], "");
    let (st, cookie, _) = oidc_login_roundtrip(&h, &idp, &pid).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert!(cookie.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rescue_owner_survives_broken_providers_and_ldap_rules_hold() {
    let h = boot("rescue").await;

    // Broken OIDC + LDAP providers must never affect local Owner login.
    let (st, _, _) = call(
        &h.app,
        "POST",
        "/api/v1/auth/admin/providers",
        Some(&h.owner_cookie),
        Some(json!({
            "name": "dead-oidc",
            "kind": "oidc",
            "enabled": true,
            "onboarding": "allowed",
            "issuer": "http://127.0.0.1:1",
            "client_id": "meshlet"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Cleartext LDAP without StartTLS is refused at config time.
    let (st, _, _) = call(
        &h.app,
        "POST",
        "/api/v1/auth/admin/providers",
        Some(&h.owner_cookie),
        Some(json!({
            "name": "cleartext-ldap",
            "kind": "ldap",
            "ldap_url": "ldap://127.0.0.1:389",
            "ldap_starttls": false,
            "ldap_user_base": "ou=people,dc=corp",
            "ldap_user_filter": "(uid={username})",
            "ldap_id_attr": "entryUUID"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // LDAPS with StartTLS=true is also rejected (mutually exclusive).
    let (st, _, _) = call(
        &h.app,
        "POST",
        "/api/v1/auth/admin/providers",
        Some(&h.owner_cookie),
        Some(json!({
            "name": "bad-ldaps",
            "kind": "ldap",
            "ldap_url": "ldaps://127.0.0.1:636",
            "ldap_starttls": true,
            "ldap_user_base": "ou=people,dc=corp",
            "ldap_user_filter": "(uid={username})",
            "ldap_id_attr": "entryUUID"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _, ldap) = call(
        &h.app,
        "POST",
        "/api/v1/auth/admin/providers",
        Some(&h.owner_cookie),
        Some(json!({
            "name": "corp-ldap",
            "kind": "ldap",
            "onboarding": "allowed",
            "ldap_url": "ldaps://127.0.0.1:1",
            "ldap_starttls": false,
            "ldap_bind_dn": "cn=svc,dc=corp",
            "ldap_bind_password": "ldap-bind-secret",
            "ldap_user_base": "ou=people,dc=corp",
            "ldap_user_filter": "(uid={username})",
            "ldap_id_attr": "entryUUID"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{ldap}");
    let ldap_id = ldap["id"].as_str().unwrap();

    // Bind password never appears in admin list responses.
    let (_, _, list) = call(
        &h.app,
        "GET",
        "/api/v1/auth/admin/providers",
        Some(&h.owner_cookie),
        None,
    )
    .await;
    assert!(!list.to_string().contains("ldap-bind-secret"));

    // Health probe surfaces failure honestly instead of panicking or hanging.
    let (st, _, health) = call(
        &h.app,
        "POST",
        &format!("/api/v1/auth/admin/providers/{ldap_id}/test"),
        Some(&h.owner_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(health["healthy"], json!(false));

    // Empty password is refused without any network bind.
    let (st, _, _) = call(
        &h.app,
        "POST",
        &format!("/api/v1/auth/ldap/{ldap_id}/login"),
        None,
        Some(json!({"username": "alice", "password": ""})),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Rescue red line: local Owner login still succeeds.
    let (st, cookie, _) = call(
        &h.app,
        "POST",
        "/api/v1/auth/login",
        None,
        Some(json!({"email": "rescue@test.local", "password": "rescue-password-123"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(cookie.is_some());
    tokio::time::sleep(Duration::from_millis(10)).await;
}
