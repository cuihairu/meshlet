//! Integration tests: the per-network full-tunnel switch (ADR-015).
//!
//! The switch feeds the desired-config hash, so flipping it records a revision
//! (202 + `RevisionRef`, mirroring the VIP reassignment) and the DB mirror must
//! read back the same value after a reload (`commit_network_full_tunnel` is
//! the only writer of the column).

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt; // oneshot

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

async fn json_put(c: &Ctx, uri: &str, body: Value) -> (StatusCode, Value) {
    call(c, "PUT", uri, Some(&c.cookie), true, Some(body)).await
}

async fn json_get(c: &Ctx, uri: &str) -> (StatusCode, Value) {
    call(c, "GET", uri, Some(&c.cookie), false, None).await
}

fn tunnel_uri(network_id: &str) -> String {
    format!("/api/v1/networks/{network_id}/full-tunnel")
}

async fn create_network(c: &Ctx, name: &str, full_tunnel: bool) -> String {
    let (st, body) = json_post(
        c,
        "/api/v1/networks",
        json!({"name": name, "overlay_cidr": "10.240.0.0/16", "full_tunnel": full_tunnel}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    body["id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn network_defaults_to_full_tunnel_off_and_reads_back() {
    // ADR-015 default: every network starts overlay/LAN-routes-only, and the
    // switch is part of the projected view.
    let c = ctx().await;
    let (st, body) = json_post(
        &c,
        "/api/v1/networks",
        json!({"name": "home", "overlay_cidr": "10.240.0.0/16"}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(body["full_tunnel"], false, "omitted = off");
    let network_id = body["id"].as_str().unwrap().to_string();

    let (_, list) = json_get(&c, "/api/v1/networks").await;
    let entry = list
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == network_id)
        .expect("network listed");
    assert_eq!(entry["full_tunnel"], false);
}

#[tokio::test]
async fn create_network_can_start_with_full_tunnel_on() {
    let c = ctx().await;
    let network_id = create_network(&c, "vpn", true).await;
    let (_, list) = json_get(&c, "/api/v1/networks").await;
    let entry = list
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == network_id)
        .expect("network listed");
    assert_eq!(entry["full_tunnel"], true);
}

#[tokio::test]
async fn flipping_the_switch_is_202_with_a_revision_and_a_new_hash() {
    // The switch feeds the desired-config hash, so the flip records a revision
    // (ADR-009): 202 + RevisionRef, `pending` until the agents converge.
    let c = ctx().await;
    let network_id = create_network(&c, "home", false).await;
    let (_, before) = json_get(
        &c,
        &format!("/api/v1/networks/{network_id}/config-revisions"),
    )
    .await;
    let before = before.as_array().unwrap().clone();
    let before_len = before.len();

    let (st, body) = json_put(&c, &tunnel_uri(&network_id), json!({"full_tunnel": true})).await;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert_eq!(body["network"]["full_tunnel"], true);
    assert_eq!(body["revision"]["apply_status"], "pending");
    assert!(
        body["revision"]["revision_id"].as_u64().unwrap() > 0,
        "the flip records a revision"
    );

    // The list reflects the switch.
    let (_, list) = json_get(&c, "/api/v1/networks").await;
    let entry = list
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == network_id)
        .expect("network listed");
    assert_eq!(entry["full_tunnel"], true);

    // The revision's desired-config hash differs from the pre-flip one
    // (ADR-009: a real desired-config change must hash differently).
    let (_, after) = json_get(
        &c,
        &format!("/api/v1/networks/{network_id}/config-revisions"),
    )
    .await;
    let after = after.as_array().unwrap();
    assert_eq!(after.len(), before_len + 1, "exactly one revision added");
    let hash = |r: &Value| r["desired_config_hash"].as_str().unwrap().to_string();
    assert_ne!(
        hash(&before[before_len - 1]),
        hash(&after[after.len() - 1]),
        "full-tunnel on/off must change the hash"
    );

    // Flipping back is accepted too and restores the value.
    let (st, body) = json_put(&c, &tunnel_uri(&network_id), json!({"full_tunnel": false})).await;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert_eq!(body["network"]["full_tunnel"], false);
}

#[tokio::test]
async fn setting_the_same_value_conflicts_without_a_revision() {
    // A no-op flip is a 409, not a silent revision: the hash did not change.
    let c = ctx().await;
    let network_id = create_network(&c, "home", false).await;
    let (_, before) = json_get(
        &c,
        &format!("/api/v1/networks/{network_id}/config-revisions"),
    )
    .await;
    let before_len = before.as_array().unwrap().len();

    let (st, body) = json_put(&c, &tunnel_uri(&network_id), json!({"full_tunnel": false})).await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(body["error"]["code"], "conflict");

    let (_, after) = json_get(
        &c,
        &format!("/api/v1/networks/{network_id}/config-revisions"),
    )
    .await;
    assert_eq!(
        after.as_array().unwrap().len(),
        before_len,
        "a rejected flip records no revision"
    );
}

#[tokio::test]
async fn unknown_network_and_bad_body_are_rejected() {
    let c = ctx().await;
    let (st, body) = json_put(&c, &tunnel_uri("net-404"), json!({"full_tunnel": true})).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "not_found");

    let network_id = create_network(&c, "home", false).await;
    // Missing field: the body does not deserialize (axum's Json rejection = 422,
    // which is not the unified error envelope — only the status is asserted).
    let (st, _) = json_put(&c, &tunnel_uri(&network_id), json!({})).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    // Unknown field: `deny_unknown_fields`.
    let (st, _) = json_put(
        &c,
        &tunnel_uri(&network_id),
        json!({"full_tunnel": true, "extra": 1}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn flip_is_recorded_in_the_audit_log() {
    let c = ctx().await;
    let network_id = create_network(&c, "home", false).await;
    let (st, _) = json_put(&c, &tunnel_uri(&network_id), json!({"full_tunnel": true})).await;
    assert_eq!(st, StatusCode::ACCEPTED);

    let (_, audit) = json_get(&c, "/api/v1/audit").await;
    let hit = audit["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["action"] == "network.full_tunnel_set")
        .expect("audit event recorded");
    assert_eq!(hit["target_type"], "network");
    assert_eq!(hit["target_id"], network_id);
    let detail: Value = serde_json::from_str(hit["detail"].as_str().unwrap()).unwrap();
    assert_eq!(detail["full_tunnel"], true);
}
