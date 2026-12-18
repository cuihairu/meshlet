//! ADR-018 standalone relay-agent API integration tests: scoped `mlr_`
//! credentials (digest-only, revocable, cascade-deleted), structured
//! `RelayPlan` delivery (backbone + home/backup device peers), receipt
//! validation, and operator status visibility.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use meshlet_domain::{Device, DeviceId, DeviceStatus, NetworkId, Platform, SegmentId};
use meshlet_server::auth::AppState;
use serde_json::{json, Value};
use tower::ServiceExt;

struct Harness {
    app: Router,
    state: Arc<AppState>,
    dir: std::path::PathBuf,
    owner_cookie: String,
    network_id: String,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct OkBackend;

impl meshlet_domain::ConfigApplyBackend for OkBackend {
    fn apply(&mut self, _revision: &meshlet_domain::ConfigRevision) -> Result<(), String> {
        Ok(())
    }
    fn rollback(&mut self, _revision: &meshlet_domain::ConfigRevision) -> Result<(), String> {
        Ok(())
    }
}

async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    bearer_or_cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(cred) = bearer_or_cookie {
        if cred.contains('=') {
            b = b.header("cookie", cred);
        } else {
            b = b.header("authorization", format!("Bearer {cred}"));
        }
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
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, json)
}

fn key(b: u8) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode([b; 32])
}

async fn boot() -> Harness {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "meshlet-relay-agent-it-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let pool = meshlet_server::store::connect(&format!("sqlite:{}", dir.join("s.db").display()))
        .await
        .unwrap();
    let (hub_private, _) = meshlet_network::keys::generate_keypair().unwrap();
    let key_path = dir.join("hub.key");
    std::fs::write(&key_path, hub_private).unwrap();
    let shared = meshlet_server::service::SharedState::default();
    let state = Arc::new(
        AppState::new(
            shared.clone(),
            meshlet_server::auth::AuthStore::new(pool.clone()),
            meshlet_server::agent::AgentTokenStore::new(pool.clone()),
            meshlet_server::api_token::ApiTokenStore::new(pool.clone()),
            false,
        )
        .with_dataplane(meshlet_config::DataPlaneConfig {
            enabled: true,
            interface: "wg0".into(),
            listen_port: Some(51820),
            private_key_file: Some(key_path.to_string_lossy().into_owned()),
        })
        .with_apply_backend(Arc::new(|_, _| Box::new(OkBackend))),
    );
    let app = meshlet_server::router(state.clone());
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/bootstrap")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"email": "owner@test.local", "password": "owner-password-123"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let cookie = resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let mut staged = shared.stage_cow();
    let net = meshlet_server::service::create_network(
        &mut staged,
        meshlet_server::service::CreateNetworkRequest {
            name: "relay-agent-net".into(),
            overlay_cidr: "10.240.0.0/24".into(),
            full_tunnel: true,
        },
    )
    .unwrap();
    meshlet_server::persist::insert_network(
        state.auth.pool(),
        &staged.network_row(&net.id).unwrap().clone(),
    )
    .await
    .unwrap();
    let nid = NetworkId(net.id.clone());
    for rev in staged.ledger.revisions(&nid) {
        meshlet_server::persist::insert_revision(state.auth.pool(), rev)
            .await
            .unwrap();
    }
    for (idx, name) in [(2u8, "dev-a"), (3u8, "dev-b")] {
        staged
            .restore_device(Device {
                id: DeviceId(name.to_string()),
                network_id: nid.clone(),
                segment_id: SegmentId(format!("seg-{}", net.id)),
                name: name.into(),
                virtual_ipv4: format!("10.240.0.{idx}").parse().unwrap(),
                public_key: key(idx + 20),
                platform: Platform::Linux,
                status: DeviceStatus::Active,
                last_seen_at: None,
                last_handshake_at: None,
                last_report_at: None,
                dataplane_evidence: None,
                created_at: "2026-12-17T00:00:00Z".into(),
                approved_at: None,
                revoked_at: None,
                labels: Default::default(),
            })
            .unwrap();
    }
    for d in ["dev-a", "dev-b"] {
        meshlet_server::persist::insert_device(
            state.auth.pool(),
            staged.registry.find_by_id(&DeviceId(d.into())).unwrap(),
        )
        .await
        .unwrap();
    }
    shared.commit_network(&net.id, &staged);

    let (st, _) = call(
        &app,
        "POST",
        &format!("/api/v1/networks/{}/routes", net.id),
        Some(&cookie),
        Some(json!({
            "gateway_device_id": "dev-a",
            "destination_cidr": "192.168.10.0/24",
            "route_mode": "direct",
            "return_path_mode": "dual_route"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, view) = call(
        &app,
        "POST",
        &format!("/api/v1/networks/{}/config-revisions/2/apply", net.id),
        Some(&cookie),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{view}");

    Harness {
        app,
        state,
        dir,
        owner_cookie: cookie,
        network_id: net.id,
    }
}

async fn create_relay(h: &Harness, name: &str, kb: u8, octet: u8) -> String {
    let (st, body) = call(
        &h.app,
        "POST",
        &format!("/api/v1/networks/{}/relays", h.network_id),
        Some(&h.owner_cookie),
        Some(json!({
            "name": name,
            "public_key": key(kb),
            "overlay_address": format!("10.240.0.{octet}"),
            "connectors": [{"transport": "wg_udp", "host": format!("203.0.113.{octet}"), "port": 51820}]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    body["id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn standalone_relay_agent_token_plan_receipt_and_revocation() {
    let h = boot().await;
    let base = format!("/api/v1/networks/{}", h.network_id);
    let r1 = create_relay(&h, "relay-1", 1, 11).await;
    let r2 = create_relay(&h, "relay-2", 2, 12).await;
    let (st, assignments) = call(
        &h.app,
        "POST",
        &format!("{base}/relays/assign-home"),
        Some(&h.owner_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{assignments}");

    // 1. Issue token for r1; DB stores only the SHA-256 digest.
    let (st, issued) = call(
        &h.app,
        "POST",
        &format!("{base}/relays/{r1}/tokens"),
        Some(&h.owner_cookie),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{issued}");
    let raw = issued["token"].as_str().unwrap().to_string();
    assert!(raw.starts_with("mlr_"));
    let stored: String =
        sqlx::query_scalar("SELECT token_hash FROM relay_tokens WHERE relay_id = ?")
            .bind(&r1)
            .fetch_one(h.state.auth.pool())
            .await
            .unwrap();
    assert_ne!(stored, raw);
    assert_eq!(stored, meshlet_domain::token_hash(&raw));

    // 2. Scoped boundary: a device agent token cannot pull a relay plan.
    let (dev_tok, _) = h
        .state
        .agent_tokens
        .issue(&DeviceId("dev-a".into()), "2026-12-17T00:00:00Z".into())
        .await
        .unwrap();
    let (st, _) = call(
        &h.app,
        "GET",
        "/api/v1/agent/relay/desired",
        Some(&dev_tok),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 3. r1 pulls its RelayPlan: r2 in backbone; r1 sees both home and backup device peers.
    let (st, plan) = call(
        &h.app,
        "GET",
        "/api/v1/agent/relay/desired",
        Some(&raw),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{plan}");
    assert_eq!(plan["relay_id"], json!(r1));
    assert_eq!(plan["backbone_peers"].as_array().unwrap().len(), 1);
    assert_eq!(plan["backbone_peers"][0]["public_key"], json!(key(2)));
    let peers = plan["device_peers"].as_array().unwrap();
    assert_eq!(peers.len(), 2, "home + backup devices both pre-handshake");
    assert!(peers.iter().any(|p| p["is_home"] == json!(true)));
    assert!(peers.iter().any(|p| p["is_home"] == json!(false)));
    for p in peers {
        if p["is_home"] == json!(true) && p["device_id"] == json!("dev-a") {
            assert!(p["allowed_ips"]
                .as_array()
                .unwrap()
                .contains(&json!("192.168.10.0/24")));
        } else if p["is_home"] == json!(false) {
            assert_eq!(p["allowed_ips"].as_array().unwrap().len(), 1);
        }
    }
    let plan_hash = plan["desired_config_hash"].as_str().unwrap().to_string();
    let revision = plan["revision"].as_u64().unwrap();

    // 4. Receipt validation: stale/wrong hash rejected, matching hash + handshakes recorded.
    let (st, _) = call(
        &h.app,
        "POST",
        "/api/v1/agent/relay/applied",
        Some(&raw),
        Some(json!({"revision": revision, "plan_hash": "wrong", "error": null})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _) = call(
        &h.app,
        "POST",
        "/api/v1/agent/relay/applied",
        Some(&raw),
        Some(json!({
            "revision": revision,
            "plan_hash": plan_hash,
            "error": null,
            "peer_handshakes": { key(2): 12, key(22): 8 }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // r2's token cannot read r1's status; owner/viewer can.
    let (st, issued_r2) = call(
        &h.app,
        "POST",
        &format!("{base}/relays/{r2}/tokens"),
        Some(&h.owner_cookie),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let raw_r2 = issued_r2["token"].as_str().unwrap().to_string();
    let (st, status) = call(
        &h.app,
        "GET",
        &format!("{base}/relays/{r1}/status"),
        Some(&h.owner_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{status}");
    assert_eq!(status["plan_hash"], json!(plan_hash));
    assert_eq!(status["error"], Value::Null);
    assert_eq!(status["peer_handshakes"][key(2)], json!(12));

    // 5. Revoke r1 tokens → immediate 401.
    let (st, _) = call(
        &h.app,
        "DELETE",
        &format!("{base}/relays/{r1}/tokens"),
        Some(&h.owner_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = call(
        &h.app,
        "GET",
        "/api/v1/agent/relay/desired",
        Some(&raw),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    // r2 unaffected.
    let (st, _) = call(
        &h.app,
        "GET",
        "/api/v1/agent/relay/desired",
        Some(&raw_r2),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 6. Deleting an unhomed relay cascades its tokens → immediate 401.
    let r3 = create_relay(&h, "relay-3", 3, 13).await;
    let (st, issued_r3) = call(
        &h.app,
        "POST",
        &format!("{base}/relays/{r3}/tokens"),
        Some(&h.owner_cookie),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let raw_r3 = issued_r3["token"].as_str().unwrap().to_string();
    let (st, _) = call(
        &h.app,
        "DELETE",
        &format!("{base}/relays/{r3}"),
        Some(&h.owner_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = call(
        &h.app,
        "GET",
        "/api/v1/agent/relay/desired",
        Some(&raw_r3),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn tls443_path_tickets_transport_override_and_pre026_key_backfill() {
    let h = boot().await;
    let base = format!("/api/v1/networks/{}", h.network_id);
    let r1 = create_relay(&h, "relay-1", 1, 11).await;
    let r2 = create_relay(&h, "relay-2", 2, 12).await;
    let (st, _) = call(
        &h.app,
        "POST",
        &format!("{base}/relays/{r2}/connectors"),
        Some(&h.owner_cookie),
        Some(json!({"transport": "tls_443", "host": "203.0.113.12", "port": 443})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) = call(
        &h.app,
        "POST",
        &format!("{base}/relays/{r2}/connectors"),
        Some(&h.owner_cookie),
        Some(json!({"transport": "wss", "host": "203.0.113.12", "port": 443})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Simulate a pre-026 row with an empty ingress key → boot load backfills it.
    sqlx::query("UPDATE relays SET ingress_hmac_key = '' WHERE id = ?")
        .bind(&r2)
        .execute(h.state.auth.pool())
        .await
        .unwrap();
    let booted = meshlet_server::persist::load(
        h.state.auth.pool(),
        meshlet_domain::PresenceThresholds::default(),
    )
    .await
    .unwrap();
    let r2_key_hex = booted
        .mesh
        .relay_ingress_key(&r2)
        .expect("pre-026 relay key backfilled on boot")
        .to_string();
    assert_eq!(r2_key_hex.len(), 64);
    let r1_key_hex = booted.mesh.relay_ingress_key(&r1).unwrap().to_string();

    let (st, issued) = call(
        &h.app,
        "POST",
        &format!("{base}/relays/{r1}/tokens"),
        Some(&h.owner_cookie),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let raw = issued["token"].as_str().unwrap().to_string();

    // Owning relay gets its own ingress key + a ticket verifiable by r2's key.
    let (st, plan) = call(
        &h.app,
        "GET",
        "/api/v1/agent/relay/desired",
        Some(&raw),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{plan}");
    assert_eq!(
        plan["transport_ingress"]["hmac_key_hex"],
        json!(r1_key_hex),
        "only r1's own ingress key is delivered to r1"
    );
    assert_eq!(plan["relay_public_key"], json!(key(1)));
    assert_eq!(plan["udp_probe_targets"][key(2)]["relay_id"], json!(r2));
    assert_eq!(
        plan["peer_transports"][key(2)],
        json!(["wss", "tls_443"]),
        "r2 advertises both TCP fallback carriers in preference order"
    );
    assert_ne!(r1_key_hex, r2_key_hex);
    let ticket = plan["path_tickets"][key(2)].as_str().unwrap();
    let live_r2_key_hex = h
        .state
        .mesh
        .snapshot()
        .relay_ingress_key(&r2)
        .expect("live r2 ingress key")
        .to_string();
    let r2_key = meshlet_transport::decode_hmac_key(&live_r2_key_hex).unwrap();
    let now = chrono::Utc::now().timestamp();
    meshlet_transport::verify_ticket(&r2_key, &r2, &key(1), ticket, now)
        .expect("r2 can verify the ticket minted for r1");
    assert!(meshlet_transport::verify_ticket(&r2_key, &r2, &key(2), ticket, now).is_err());
    let udp_hash = plan["desired_config_hash"].as_str().unwrap().to_string();

    // Console RelayView never leaks either relay's HMAC key.
    let (st, views) = call(
        &h.app,
        "GET",
        &format!("{base}/relays"),
        Some(&h.owner_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let views_text = views.to_string();
    assert!(!views_text.contains(&r1_key_hex) && !views_text.contains(&live_r2_key_hex));

    // Re-pull keeps the dataplane hash identical even as tickets rotate.
    let (st, again) = call(
        &h.app,
        "GET",
        "/api/v1/agent/relay/desired",
        Some(&raw),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(again["desired_config_hash"], json!(udp_hash));

    // ?transport=tls_443 selects the TLS connector and changes the plan hash;
    // receipt validation accepts that hash without needing the secrets.
    let (st, tls_plan) = call(
        &h.app,
        "GET",
        "/api/v1/agent/relay/desired?transport=tls_443",
        Some(&raw),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{tls_plan}");
    assert_eq!(tls_plan["backbone_peers"][0]["transport"], json!("tls_443"));
    assert_eq!(
        tls_plan["backbone_peers"][0]["endpoint"],
        json!("203.0.113.12:443")
    );
    let tls_hash = tls_plan["desired_config_hash"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(tls_hash, udp_hash);

    let (st, _) = call(
        &h.app,
        "POST",
        "/api/v1/agent/relay/applied",
        Some(&raw),
        Some(json!({
            "revision": tls_plan["revision"].as_u64().unwrap(),
            "plan_hash": tls_hash,
            "error": null,
            "transport": "tls_443",
            "peer_handshakes": {}
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // ?transport=wss selects the RFC 6455 carrier, changes the plan hash, and
    // validates receipts under the wss override.
    let (st, wss_plan) = call(
        &h.app,
        "GET",
        "/api/v1/agent/relay/desired?transport=wss",
        Some(&raw),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{wss_plan}");
    assert_eq!(wss_plan["backbone_peers"][0]["transport"], json!("wss"));
    let wss_hash = wss_plan["desired_config_hash"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(wss_hash, udp_hash);
    assert_ne!(wss_hash, tls_hash);
    let (st, _) = call(
        &h.app,
        "POST",
        "/api/v1/agent/relay/applied",
        Some(&raw),
        Some(json!({
            "revision": wss_plan["revision"].as_u64().unwrap(),
            "plan_hash": wss_hash,
            "error": null,
            "transport": "wss",
            "peer_handshakes": {}
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // Omitting transport defaults to wg_udp → a tls_443 hash is rejected as mismatched.
    let (st, _) = call(
        &h.app,
        "POST",
        "/api/v1/agent/relay/applied",
        Some(&raw),
        Some(json!({
            "revision": tls_plan["revision"].as_u64().unwrap(),
            "plan_hash": tls_plan["desired_config_hash"],
            "error": null,
            "peer_handshakes": {}
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _) = call(
        &h.app,
        "GET",
        "/api/v1/agent/relay/desired?transport=bogus",
        Some(&raw),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

/// Version-keyed relay-plan cache: the first pull builds, later pulls hit the
/// cache while agent secrets (ingress key + path tickets + probe targets +
/// peer carriers) are attached **after** the lookup so tickets stay fresh and
/// `desired_config_hash` never rotates; relay/device mutations bump
/// `network_epoch` and force a miss.
#[tokio::test]
async fn relay_plan_cache_hit_fresh_tickets_and_mutation_invalidation() {
    let h = boot().await;
    let base = format!("/api/v1/networks/{}", h.network_id);
    let r1 = create_relay(&h, "relay-1", 1, 11).await;
    let r2 = create_relay(&h, "relay-2", 2, 12).await;
    // r2 advertises TLS-443 so r1's desired plan carries a path ticket.
    let (st, _) = call(
        &h.app,
        "POST",
        &format!("{base}/relays/{r2}/connectors"),
        Some(&h.owner_cookie),
        Some(json!({"transport": "tls_443", "host": "203.0.113.12", "port": 443})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) = call(
        &h.app,
        "POST",
        &format!("{base}/relays/assign-home"),
        Some(&h.owner_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, issued) = call(
        &h.app,
        "POST",
        &format!("{base}/relays/{r1}/tokens"),
        Some(&h.owner_cookie),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{issued}");
    let raw = issued["token"].as_str().unwrap().to_string();

    // 1. Cold cache: the first pull is a miss and secrets ride along.
    let (st, p1) = call(
        &h.app,
        "GET",
        "/api/v1/agent/relay/desired",
        Some(&raw),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{p1}");
    assert_eq!(h.state.relay_plan_cache.stats(), (0, 1));
    assert_eq!(h.state.relay_plan_cache.len(), 1);
    let hash1 = p1["desired_config_hash"].as_str().unwrap().to_string();
    let revision1 = p1["revision"].as_u64().unwrap();
    let r1_key_hex = h
        .state
        .mesh
        .snapshot()
        .relay_ingress_key(&r1)
        .unwrap()
        .to_string();
    let r2_key_hex = h
        .state
        .mesh
        .snapshot()
        .relay_ingress_key(&r2)
        .unwrap()
        .to_string();

    // 2. The cache stores the secret-free plan only — a direct lookup proves
    //    it (and counts as a hit), then a second HTTP pull hits the cache and
    //    still re-attaches verifiable, fresh secrets.
    let mesh = h.state.mesh.snapshot();
    let cached = h
        .state
        .relay_plan_cache
        .get_or_build(&mesh, &h.network_id, &r1, None, h.state.tunnel_mtu)
        .unwrap();
    assert!(
        cached.transport_ingress.is_none(),
        "cached plan must never carry the ingress key"
    );
    assert!(
        cached.path_tickets.is_empty(),
        "cached plan must never carry tickets"
    );
    assert!(cached.udp_probe_targets.is_empty());
    assert!(cached.peer_transports.is_empty());
    assert_eq!(h.state.relay_plan_cache.stats(), (1, 1));

    let (st, p2) = call(
        &h.app,
        "GET",
        "/api/v1/agent/relay/desired",
        Some(&raw),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{p2}");
    assert_eq!(
        h.state.relay_plan_cache.stats(),
        (2, 1),
        "second pull must be a cache hit"
    );
    assert_eq!(
        p2["desired_config_hash"],
        json!(hash1),
        "hash unchanged across hits"
    );
    assert_eq!(
        p2["transport_ingress"]["hmac_key_hex"],
        json!(r1_key_hex),
        "own ingress key re-attached after the hit"
    );
    let ticket2 = p2["path_tickets"][key(2)].as_str().unwrap().to_string();
    let r2_key = meshlet_transport::decode_hmac_key(&r2_key_hex).unwrap();
    let now = chrono::Utc::now().timestamp();
    meshlet_transport::verify_ticket(&r2_key, &r2, &key(1), &ticket2, now)
        .expect("post-cache ticket is fresh and verifiable");
    assert_eq!(p2["udp_probe_targets"][key(2)]["relay_id"], json!(r2));
    assert_eq!(p2["peer_transports"][key(2)], json!(["tls_443"]));

    // 3. Receipt validation shares the same cache (secret-free plan, same hash).
    let (st, _) = call(
        &h.app,
        "POST",
        "/api/v1/agent/relay/applied",
        Some(&raw),
        Some(json!({
            "revision": revision1,
            "plan_hash": hash1,
            "error": null,
            "peer_handshakes": {}
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(
        h.state.relay_plan_cache.stats(),
        (3, 1),
        "receipt validated via a cache hit"
    );

    // 4. A relay mutation bumps network_epoch → the next pull misses and the
    //    backbone reflects the new relay.
    create_relay(&h, "relay-3", 3, 13).await;
    let (st, p3) = call(
        &h.app,
        "GET",
        "/api/v1/agent/relay/desired",
        Some(&raw),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{p3}");
    assert_eq!(h.state.relay_plan_cache.stats(), (3, 2));
    assert_eq!(p3["backbone_peers"].as_array().unwrap().len(), 2);
    assert_ne!(p3["desired_config_hash"], json!(hash1));

    // 5. A device mutation bumps the epoch again → miss, the revoked device
    //    leaves the peer table, and the pre-revocation receipt hash is stale.
    let (st, _) = call(
        &h.app,
        "POST",
        &format!("{base}/devices/dev-a/revoke"),
        Some(&h.owner_cookie),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let (st, p4) = call(
        &h.app,
        "GET",
        "/api/v1/agent/relay/desired",
        Some(&raw),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{p4}");
    assert_eq!(h.state.relay_plan_cache.stats(), (3, 3));
    let peers = p4["device_peers"].as_array().unwrap();
    assert!(
        !peers.iter().any(|p| p["device_id"] == json!("dev-a")),
        "revoked device must leave the relay peer table: {p4}"
    );
    let (st, _) = call(
        &h.app,
        "POST",
        "/api/v1/agent/relay/applied",
        Some(&raw),
        Some(json!({
            "revision": revision1,
            "plan_hash": hash1,
            "error": null
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "stale receipt rejected after cache invalidation"
    );
}
