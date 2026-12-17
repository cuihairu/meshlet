//! ADR-018: Relay / Connector CRUD, RBAC, sticky home assignment and
//! transport-sensitive backbone full-mesh plans.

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
    dir: std::path::PathBuf,
    owner_cookie: String,
    network_id: String,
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
) -> (StatusCode, Value) {
    let mut b = Request::builder().method(method).uri(uri);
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
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, json)
}

async fn boot(tag: &str) -> Harness {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "meshlet-relay-it-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let pool = meshlet_server::store::connect(&format!("sqlite:{}", dir.join("s.db").display()))
        .await
        .unwrap();
    let shared = meshlet_server::service::SharedState::default();
    let state = Arc::new(AppState::new(
        shared.clone(),
        meshlet_server::auth::AuthStore::new(pool.clone()),
        meshlet_server::agent::AgentTokenStore::new(pool.clone()),
        meshlet_server::api_token::ApiTokenStore::new(pool.clone()),
        false,
    ));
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
            name: "relay-net".into(),
            overlay_cidr: "10.240.0.0/24".into(),
            full_tunnel: false,
        },
    )
    .unwrap();
    meshlet_server::persist::insert_network(
        state.auth.pool(),
        &staged.network_row(&net.id).unwrap().clone(),
    )
    .await
    .unwrap();
    for (idx, name) in [(2u8, "gw-a"), (3u8, "gw-b")] {
        staged
            .restore_device(Device {
                id: DeviceId(format!("dev-{name}")),
                network_id: NetworkId(net.id.clone()),
                segment_id: SegmentId(format!("seg-{}", net.id)),
                name: name.into(),
                virtual_ipv4: format!("10.240.0.{idx}").parse().unwrap(),
                public_key: format!("pub-{name}"),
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
    meshlet_server::service::create_route(
        &mut staged,
        &net.id,
        meshlet_server::service::CreateRouteRequest {
            gateway_device_id: "dev-gw-b".into(),
            destination_cidr: "192.168.20.0/24".into(),
            route_mode: Some("direct".into()),
            return_path_mode: "dual_route".into(),
        },
    )
    .unwrap();
    for d in ["dev-gw-a", "dev-gw-b"] {
        meshlet_server::persist::insert_device(
            state.auth.pool(),
            staged.registry.find_by_id(&DeviceId(d.into())).unwrap(),
        )
        .await
        .unwrap();
    }
    shared.commit_network(&net.id, &staged);

    Harness {
        app,
        dir,
        owner_cookie: cookie,
        network_id: net.id,
    }
}

fn key(b: u8) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode([b; 32])
}

#[tokio::test]
async fn relay_crud_backbone_hash_and_rbac() {
    let h = boot("relays").await;
    let base = format!("/api/v1/networks/{}", h.network_id);

    let (st, r1) = call(
        &h.app,
        "POST",
        &format!("{base}/relays"),
        Some(&h.owner_cookie),
        Some(json!({
            "name": "relay-1",
            "public_key": key(1),
            "overlay_address": "10.240.0.11",
            "connectors": [
                {"transport": "wg_udp", "host": "203.0.113.11", "port": 51820},
                {"transport": "wss", "host": "203.0.113.11", "port": 443}
            ]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{r1}");
    let r1_id = r1["id"].as_str().unwrap();

    let (st, r2) = call(
        &h.app,
        "POST",
        &format!("{base}/relays"),
        Some(&h.owner_cookie),
        Some(json!({
            "name": "relay-2",
            "public_key": key(2),
            "overlay_address": "10.240.0.12",
            "connectors": [
                {"transport": "wg_udp", "host": "203.0.113.12", "port": 51820},
                {"transport": "wss", "host": "203.0.113.12", "port": 443}
            ]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{r2}");
    let r2_id = r2["id"].as_str().unwrap();

    // Duplicate public key → 409.
    let (st, _) = call(
        &h.app,
        "POST",
        &format!("{base}/relays"),
        Some(&h.owner_cookie),
        Some(json!({
            "name": "relay-dup",
            "public_key": key(1),
            "overlay_address": "10.240.0.13",
            "connectors": [{"transport": "wg_udp", "host": "203.0.113.13", "port": 51820}]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // RBAC: Viewer can read relays/backbone, cannot create relays.
    let (_, created) = call(
        &h.app,
        "POST",
        "/api/v1/auth/accounts",
        Some(&h.owner_cookie),
        Some(json!({"email": "viewer2@test.local", "instance_role": "member"})),
    )
    .await;
    let v2_id = created["account"]["user_id"].as_str().unwrap();
    let v2_temp = created["temporary_password"].as_str().unwrap();
    call(
        &h.app,
        "PUT",
        &format!("{base}/members"),
        Some(&h.owner_cookie),
        Some(json!({"user_id": v2_id, "role": "viewer"})),
    )
    .await;
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"email": "viewer2@test.local", "password": v2_temp}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let v2_cookie = resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    call(
        &h.app,
        "POST",
        "/api/v1/auth/password",
        Some(&v2_cookie),
        Some(json!({"current_password": v2_temp, "new_password": "viewer2-password-123"})),
    )
    .await;
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"email": "viewer2@test.local", "password": "viewer2-password-123"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let v2_cookie = resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let (st, _) = call(
        &h.app,
        "GET",
        &format!("{base}/relays"),
        Some(&v2_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = call(
        &h.app,
        "POST",
        &format!("{base}/relays"),
        Some(&v2_cookie),
        Some(json!({
            "name": "viewer-relay",
            "public_key": key(9),
            "overlay_address": "10.240.0.19",
            "connectors": [{"transport": "wg_udp", "host": "203.0.113.19", "port": 51820}]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Sticky home assignment first: LAN routes of gateway devices ride their home relay.
    let (st, assignments) = call(
        &h.app,
        "POST",
        &format!("{base}/relays/assign-home"),
        Some(&h.owner_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{assignments}");
    assert_eq!(assignments.as_array().unwrap().len(), 2);
    let gwb_home = assignments
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["device_id"] == json!("dev-gw-b"))
        .unwrap()["home_relay_id"]
        .as_str()
        .unwrap();
    let observer = if gwb_home == r1_id { &r2_id } else { &r1_id };

    // Backbone plan on the other relay: UDP preferred, includes gwb_home /32 + its LAN route.
    let (st, udp_plan) = call(
        &h.app,
        "GET",
        &format!("{base}/relays/{observer}/backbone"),
        Some(&v2_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{udp_plan}");
    assert_eq!(udp_plan["peers"].as_array().unwrap().len(), 1);
    let peer_last_octet = if gwb_home == r1_id { 11 } else { 12 };
    assert_eq!(udp_plan["peers"][0]["transport"], json!("wg_udp"));
    assert_eq!(
        udp_plan["peers"][0]["endpoint"],
        json!(format!("203.0.113.{peer_last_octet}:51820"))
    );
    assert!(udp_plan["peers"][0]["allowed_ips"]
        .as_array()
        .unwrap()
        .contains(&json!("192.168.20.0/24")));

    // WSS override changes carrier + endpoint + desired_config_hash.
    let (st, wss_plan) = call(
        &h.app,
        "GET",
        &format!("{base}/relays/{observer}/backbone?transport=wss"),
        Some(&h.owner_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(wss_plan["peers"][0]["transport"], json!("wss"));
    assert_eq!(
        wss_plan["peers"][0]["endpoint"],
        json!(format!("203.0.113.{peer_last_octet}:443"))
    );
    assert_ne!(
        udp_plan["desired_config_hash"], wss_plan["desired_config_hash"],
        "ADR-018/009: transport fallback is a distinct recorded revision hash"
    );

    // Add tls_443 connector; duplicate → 409.
    let (st, _) = call(
        &h.app,
        "POST",
        &format!("{base}/relays/{r2_id}/connectors"),
        Some(&h.owner_cookie),
        Some(json!({"transport": "tls_443", "host": "203.0.113.12", "port": 443})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) = call(
        &h.app,
        "POST",
        &format!("{base}/relays/{r2_id}/connectors"),
        Some(&h.owner_cookie),
        Some(json!({"transport": "tls_443", "host": "203.0.113.12", "port": 443})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Sticky home assignment is stable across rounds; delete blocked while homed.
    let (st, again) = call(
        &h.app,
        "POST",
        &format!("{base}/relays/assign-home"),
        Some(&h.owner_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(assignments, again, "sticky home assignment is stable");
    let (st, _) = call(
        &h.app,
        "DELETE",
        &format!("{base}/relays/{r1_id}"),
        Some(&h.owner_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
}
