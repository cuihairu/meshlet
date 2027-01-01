//! Integration tests: node build versions and the hub's own version.
//!
//! Path: the device heartbeat carries `agent_version` → the hub keeps it in
//! memory → every other node of the network receives it in its own heartbeat
//! response, together with the hub's build version. Key assertions:
//! - a node that reports a version is visible to the other nodes of the same network;
//! - a node that reports none (an older agent) is listed with `null`, never a fabricated value;
//! - self is not listed, and the list is stable across heartbeats;
//! - a heartbeat without `agent_version` (a pre-version agent) is still accepted.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use meshlet_domain::PresenceThresholds;
use std::sync::Arc;
use tower::ServiceExt; // oneshot

struct OkBackend;

impl meshlet_domain::ConfigApplyBackend for OkBackend {
    fn apply(&mut self, _revision: &meshlet_domain::ConfigRevision) -> Result<(), String> {
        Ok(())
    }
    fn rollback(&mut self, _revision: &meshlet_domain::ConfigRevision) -> Result<(), String> {
        Ok(())
    }
}

async fn app() -> Router {
    let pool = meshlet_server::store::connect("sqlite::memory:")
        .await
        .unwrap();
    let mesh = meshlet_server::service::SharedState::new(meshlet_server::service::MeshState::new(
        PresenceThresholds::default(),
    ));
    let state = Arc::new(
        meshlet_server::auth::AppState::new(
            mesh,
            meshlet_server::auth::AuthStore::new(pool.clone()),
            meshlet_server::agent::AgentTokenStore::new(pool.clone()),
            meshlet_server::api_token::ApiTokenStore::new(pool),
            false,
        )
        .with_dataplane(meshlet_config::DataPlaneConfig::default())
        .with_apply_backend(Arc::new(|_, _| Box::new(OkBackend))),
    );
    meshlet_server::router(state)
}

async fn body(res: axum::response::Response) -> serde_json::Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

/// bootstrap admin → create network. Returns `(app, admin cookie, network id)`.
async fn network() -> (Router, String, String) {
    let app = app().await;
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/bootstrap")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "email": "admin@test.local",
                        "password": "bootstrap-password-123",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let cookie = res
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .expect("session cookie")
        .to_string();
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/networks")
                .header("content-type", "application/json")
                .header("cookie", &cookie)
                .header("x-requested-with", "XMLHttpRequest")
                .body(Body::from(
                    serde_json::json!({ "name": "home", "overlay_cidr": "10.240.0.0/16" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let network_id = body(res).await["id"].as_str().unwrap().to_string();
    (app, cookie, network_id)
}

/// Invite + enroll one device. Returns its agent token.
async fn enroll(app: &Router, cookie: &str, network_id: &str, name: &str) -> String {
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/networks/{network_id}/invites"))
                .header("content-type", "application/json")
                .header("cookie", cookie)
                .header("x-requested-with", "XMLHttpRequest")
                .body(Body::from(serde_json::json!({ "max_uses": 5 }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let invite = body(res).await;
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/enroll")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "invite_token": invite["token"],
                        "device_name": name,
                        "public_key": format!("pub-{name}-0000000000000000"),
                        "platform": "linux",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    body(res).await["agent_token"].as_str().unwrap().to_string()
}

/// `POST /api/v1/agent/heartbeat`. `agent_version = None` omits the field
/// entirely, exactly like a pre-version agent binary.
async fn heartbeat(
    app: &Router,
    token: &str,
    agent_version: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let mut payload = serde_json::json!({
        "last_handshake_at": null,
        "dataplane": null,
    });
    if let Some(version) = agent_version {
        payload["agent_version"] = serde_json::json!(version);
    }
    send_heartbeat(app, token, payload).await
}

async fn send_heartbeat(
    app: &Router,
    token: &str,
    payload: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let mut req = Request::builder()
        .method("POST")
        .uri("/api/v1/agent/heartbeat")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(payload.to_string()))
        .unwrap();
    req.extensions_mut().insert(axum::extract::ConnectInfo(
        "203.0.113.9:40000".parse::<std::net::SocketAddr>().unwrap(),
    ));
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    (status, body(res).await)
}

#[tokio::test]
async fn service_directory_works_without_p2p_and_filters_the_recipient() {
    let (app, cookie, net) = network().await;
    let host = enroll(&app, &cookie, &net, "jump").await;
    let office = enroll(&app, &cookie, &net, "office").await;
    let denied = enroll(&app, &cookie, &net, "denied").await;
    let (_, me) = heartbeat(&app, &office, None).await;
    let ip = me["service_directory"]["address"].as_str().unwrap();
    let id = me["service_directory"]["device_id"].as_str().unwrap();
    let ad = serde_json::json!({"host_info":{"os":"Windows", "services":[
        {"name":"OneAPI","port":13000,"launch":"http","allow_ips":[ip],"bindings":{(ip):id}},
        {"name":"shared","port":13001},
        {"name":"wrong owner","port":13002,"allow_ips":[ip],"bindings":{(ip):"previous"}}
    ]}});
    assert_eq!(send_heartbeat(&app, &host, ad).await.0, StatusCode::OK);
    let visible = |body: serde_json::Value| {
        let peer = body["service_directory"]["peers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == "jump")
            .unwrap();
        peer["host_info"]["services"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    };
    let good = visible(heartbeat(&app, &office, None).await.1);
    assert_eq!(good.len(), 2);
    assert_eq!(good[0]["name"], "OneAPI");
    assert_eq!(good[0]["allow_ips"], serde_json::json!([]));
    assert!(good[0].get("bindings").is_none());
    let restricted = visible(heartbeat(&app, &denied, None).await.1);
    assert_eq!(restricted.len(), 1);
    assert_eq!(restricted[0]["name"], "shared");
    let lookup = |token: &str| {
        app.clone().oneshot(
            Request::builder()
                .uri(format!("/api/v1/agent/device/service-peers/{ip}"))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
    };
    assert_eq!(
        lookup("unknown").await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        lookup(&office).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    let result = lookup(&host).await.unwrap();
    assert_eq!(result.status(), StatusCode::OK);
    assert_eq!(body(result).await["device_id"], id);
    heartbeat(&app, &host, None).await;
    assert!(visible(heartbeat(&app, &office, None).await.1).is_empty());
}

const NEWER: &str = "0.1.0+2222222.20261204";
const OLDER: &str = "0.1.0+1111111.20261203";

#[tokio::test]
async fn heartbeat_returns_the_hub_version_and_every_other_nodes_version() {
    let (app, cookie, network_id) = network().await;
    let alpha = enroll(&app, &cookie, &network_id, "alpha").await;
    let beta = enroll(&app, &cookie, &network_id, "beta").await;
    let (st, _) = heartbeat(&app, &beta, Some(NEWER)).await;
    assert_eq!(st, StatusCode::OK);

    let (st, body) = heartbeat(&app, &alpha, Some(OLDER)).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["server_version"], meshlet_domain::build_version());
    let peers = body["peers"].as_array().expect("peers array");
    assert_eq!(peers.len(), 1, "self is never listed: {body}");
    assert_eq!(peers[0]["name"], "beta");
    assert_eq!(peers[0]["agent_version"], NEWER);

    // Seen from the other side, the same rule holds.
    let (_, body) = heartbeat(&app, &beta, Some(NEWER)).await;
    let peers = body["peers"].as_array().unwrap();
    assert_eq!(peers[0]["name"], "alpha");
    assert_eq!(peers[0]["agent_version"], OLDER);
}

#[tokio::test]
async fn a_node_that_reports_no_version_is_listed_as_null() {
    let (app, cookie, network_id) = network().await;
    let alpha = enroll(&app, &cookie, &network_id, "alpha").await;
    let beta = enroll(&app, &cookie, &network_id, "beta").await;
    // A pre-version agent: the field is absent, and the heartbeat is accepted.
    let (st, _) = heartbeat(&app, &beta, None).await;
    assert_eq!(
        st,
        StatusCode::OK,
        "an old agent must still be able to report"
    );

    let (_, body) = heartbeat(&app, &alpha, Some(NEWER)).await;
    let peers = body["peers"].as_array().unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0]["name"], "beta");
    assert_eq!(peers[0]["agent_version"], serde_json::Value::Null);
}

#[tokio::test]
async fn a_blank_version_is_not_recorded() {
    let (app, cookie, network_id) = network().await;
    let alpha = enroll(&app, &cookie, &network_id, "alpha").await;
    let beta = enroll(&app, &cookie, &network_id, "beta").await;
    let (st, _) = heartbeat(&app, &beta, Some("   ")).await;
    assert_eq!(st, StatusCode::OK);

    let (_, body) = heartbeat(&app, &alpha, Some(NEWER)).await;
    assert_eq!(body["peers"][0]["agent_version"], serde_json::Value::Null);
}

#[tokio::test]
async fn the_hub_version_is_the_identified_build_version() {
    let (app, cookie, network_id) = network().await;
    let alpha = enroll(&app, &cookie, &network_id, "alpha").await;
    let (_, body) = heartbeat(&app, &alpha, None).await;
    let version = body["server_version"].as_str().unwrap();
    // A bare package version means the build script found no git metadata.
    assert!(version.starts_with(env!("CARGO_PKG_VERSION")), "{version}");
}

#[tokio::test]
async fn system_status_reports_the_same_version_as_the_heartbeat() {
    let app = app().await;
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/system/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let status = body(res).await;
    assert_eq!(status["status"], "ok");
    assert_eq!(status["version"], meshlet_domain::build_version());
}
