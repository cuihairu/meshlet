//! Integration tests: reassigning a device's virtual IP ("换新 IP").
//!
//! The move = the device row's `virtual_ipv4` changes + the old address returns
//! to the IPAM pool + a desired-config revision (the address feeds the config
//! hash, ADR-009). The response is 202 carrying `RevisionRef`, mirroring revoke.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt; // oneshot

const OVERLAY: &str = "10.240.0.0/16";

#[derive(Clone)]
struct Ctx {
    app: Router,
    cookie: String,
}

async fn ctx() -> Ctx {
    let pool = meshlet_server::store::connect("sqlite::memory:")
        .await
        .unwrap();
    let state = std::sync::Arc::new(meshlet_server::auth::AppState::new(
        meshlet_server::service::SharedState::default(),
        meshlet_server::auth::AuthStore::new(pool.clone()),
        meshlet_server::agent::AgentTokenStore::new(pool.clone()),
        meshlet_server::api_token::ApiTokenStore::new(pool),
        false,
    ));
    let app = meshlet_server::router(state);
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/bootstrap")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"email": "admin@test.local", "password": "bootstrap-password-123"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED, "bootstrap must succeed");
    let cookie = res
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .expect("session cookie")
        .to_string();
    Ctx { app, cookie }
}

async fn call(
    c: &Ctx,
    method: &str,
    uri: &str,
    cookie: Option<&str>,
    csrf: bool,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(cookie) = cookie {
        builder = builder.header("cookie", cookie);
    }
    if csrf {
        builder = builder.header("x-requested-with", "XMLHttpRequest");
    }
    let body = body.map(|v| Body::from(v.to_string())).unwrap_or_default();
    let req = builder
        .header("content-type", "application/json")
        .body(body)
        .unwrap();
    let res = c.app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Object(Default::default()));
    (status, value)
}

async fn json_post(c: &Ctx, uri: &str, body: Value) -> (StatusCode, Value) {
    call(c, "POST", uri, Some(&c.cookie), true, Some(body)).await
}

async fn json_get(c: &Ctx, uri: &str) -> (StatusCode, Value) {
    call(c, "GET", uri, Some(&c.cookie), false, None).await
}

/// Create a network + invite + join `count` devices; returns
/// (network_id, device_ids).
async fn net_with_devices(c: &Ctx, name: &str, count: usize) -> (String, Vec<String>) {
    let (st, network) = json_post(
        c,
        "/api/v1/networks",
        json!({"name": name, "overlay_cidr": OVERLAY}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let network_id = network["id"].as_str().unwrap().to_string();
    let mut device_ids = Vec::new();
    for i in 0..count {
        let (st, invite) = json_post(
            c,
            &format!("/api/v1/networks/{network_id}/invites"),
            json!({}),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let (st, device) = json_post(
            c,
            "/api/v1/enroll",
            json!({
                "invite_token": invite["token"].as_str().unwrap(),
                "device_name": format!("dev-{name}-{i}"),
                "public_key": format!("pub-key-{name}-{i}"),
                "platform": "linux",
            }),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        device_ids.push(device["device_id"].as_str().unwrap().to_string());
    }
    (network_id, device_ids)
}

fn vip_uri(network_id: &str, device_id: &str) -> String {
    format!("/api/v1/networks/{network_id}/devices/{device_id}/virtual-ip")
}

async fn device_entry(c: &Ctx, network_id: &str, device_id: &str) -> Value {
    let (_, devices) = json_get(c, &format!("/api/v1/networks/{network_id}/devices")).await;
    devices
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == device_id)
        .expect("device in the list")
        .clone()
}

#[tokio::test]
async fn reassign_moves_the_vip_and_records_a_revision() {
    let c = ctx().await;
    let (network_id, device_ids) = net_with_devices(&c, "home", 1).await;
    let device_id = &device_ids[0];
    let previous = device_entry(&c, &network_id, device_id).await["virtual_ipv4"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, body) = json_post(
        &c,
        &vip_uri(&network_id, device_id),
        json!({"virtual_ipv4": "10.240.0.99"}),
    )
    .await;
    // 202: accepted; config takes effect pending apply (ADR-009).
    assert_eq!(st, StatusCode::ACCEPTED);
    assert_eq!(body["revision"]["revision_id"], 3, "net=1 enroll=2 move=3");
    assert_eq!(body["revision"]["apply_status"], "pending");
    assert_eq!(body["device"]["virtual_ipv4"], "10.240.0.99");

    // The list reflects the new address.
    let entry = device_entry(&c, &network_id, device_id).await;
    assert_eq!(entry["virtual_ipv4"], "10.240.0.99");

    // The move produced a revision with a new desired-config hash (§10.4).
    let (_, revisions) = json_get(
        &c,
        &format!("/api/v1/networks/{network_id}/config-revisions"),
    )
    .await;
    let revisions = revisions.as_array().unwrap();
    assert_eq!(revisions.len(), 3);
    let hash = |r: &Value| r["desired_config_hash"].as_str().unwrap().to_string();
    assert_ne!(
        hash(&revisions[1]),
        hash(&revisions[2]),
        "the address moved"
    );
    assert_eq!(revisions[2]["revision"], 3);
    assert!(previous != "10.240.0.99", "the fixture actually moved");
}

#[tokio::test]
async fn the_freed_address_can_be_assigned_to_another_device() {
    // The IPAM half of the move: releasing the old address must make it
    // reusable, otherwise a long-lived network leaks its pool.
    let c = ctx().await;
    let (network_id, device_ids) = net_with_devices(&c, "home", 2).await;
    let (a, b) = (&device_ids[0], &device_ids[1]);
    let a_previous = device_entry(&c, &network_id, a).await["virtual_ipv4"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, _) = json_post(
        &c,
        &vip_uri(&network_id, a),
        json!({"virtual_ipv4": "10.240.0.99"}),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);

    // B takes A's old address — only possible if the release happened.
    let (st, body) = json_post(
        &c,
        &vip_uri(&network_id, b),
        json!({"virtual_ipv4": a_previous}),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::ACCEPTED,
        "freed address must be reusable: {body}"
    );
    assert_eq!(
        device_entry(&c, &network_id, b).await["virtual_ipv4"],
        a_previous.as_str()
    );
}

#[tokio::test]
async fn reassign_to_an_occupied_address_is_a_conflict() {
    let c = ctx().await;
    let (network_id, device_ids) = net_with_devices(&c, "home", 2).await;
    let (a, b) = (&device_ids[0], &device_ids[1]);
    let b_vip = device_entry(&c, &network_id, b).await["virtual_ipv4"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, body) = json_post(&c, &vip_uri(&network_id, a), json!({"virtual_ipv4": b_vip})).await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(body["error"]["code"], "conflict");

    // Neither device moved.
    assert_ne!(
        device_entry(&c, &network_id, a).await["virtual_ipv4"],
        b_vip.as_str()
    );
    assert_eq!(
        device_entry(&c, &network_id, b).await["virtual_ipv4"],
        b_vip.as_str()
    );
}

#[tokio::test]
async fn reassign_to_the_current_address_is_a_conflict() {
    let c = ctx().await;
    let (network_id, device_ids) = net_with_devices(&c, "home", 1).await;
    let device_id = &device_ids[0];
    let current = device_entry(&c, &network_id, device_id).await["virtual_ipv4"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, body) = json_post(
        &c,
        &vip_uri(&network_id, device_id),
        json!({"virtual_ipv4": current}),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(body["error"]["code"], "conflict");
}

#[tokio::test]
async fn reassign_to_the_hub_or_outside_the_pool_is_400() {
    let c = ctx().await;
    let (network_id, device_ids) = net_with_devices(&c, "home", 1).await;
    let device_id = &device_ids[0];

    // Hub = first usable address of the overlay (ADR-004).
    let (st, body) = json_post(
        &c,
        &vip_uri(&network_id, device_id),
        json!({"virtual_ipv4": "10.240.0.1"}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "validation_failed");

    // Outside the overlay entirely.
    let (st, body) = json_post(
        &c,
        &vip_uri(&network_id, device_id),
        json!({"virtual_ipv4": "10.241.0.7"}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "validation_failed");

    // Network address of the overlay (not a usable host address).
    let (st, body) = json_post(
        &c,
        &vip_uri(&network_id, device_id),
        json!({"virtual_ipv4": "10.240.0.0"}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "validation_failed");
}

#[tokio::test]
async fn reassign_of_unknown_device_or_network_is_404() {
    let c = ctx().await;
    let (network_id, device_ids) = net_with_devices(&c, "home", 1).await;

    let (st, body) = json_post(
        &c,
        &vip_uri(&network_id, "dev-999"),
        json!({"virtual_ipv4": "10.240.0.99"}),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "not_found");

    let (st, body) = json_post(
        &c,
        &vip_uri("nope", &device_ids[0]),
        json!({"virtual_ipv4": "10.240.0.99"}),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "not_found");
}

#[tokio::test]
async fn reassign_requires_write_credentials_and_csrf() {
    let c = ctx().await;
    let (network_id, device_ids) = net_with_devices(&c, "home", 1).await;
    let uri = vip_uri(&network_id, &device_ids[0]);
    let body = json!({"virtual_ipv4": "10.240.0.99"});

    // No credential → 401.
    let (st, _) = call(&c, "POST", &uri, None, true, Some(body.clone())).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    // Cookie session without the CSRF header → 403.
    let (st, _) = call(&c, "POST", &uri, Some(&c.cookie), false, Some(body)).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn reassign_is_recorded_in_the_audit_log() {
    let c = ctx().await;
    let (network_id, device_ids) = net_with_devices(&c, "home", 1).await;
    let device_id = &device_ids[0];

    let (st, _) = json_post(
        &c,
        &vip_uri(&network_id, device_id),
        json!({"virtual_ipv4": "10.240.0.99"}),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);

    let (_, audit) = json_get(&c, "/api/v1/audit").await;
    let hit = audit["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["action"] == "device.virtual_ip_set")
        .expect("audit event recorded");
    assert_eq!(hit["target_id"], device_id.as_str());
    // `detail` is a JSON document stored in a TEXT column.
    let detail: Value = serde_json::from_str(hit["detail"].as_str().unwrap()).unwrap();
    assert_eq!(detail["virtual_ipv4"], "10.240.0.99");
    assert_eq!(detail["network_id"], network_id.as_str());
}
