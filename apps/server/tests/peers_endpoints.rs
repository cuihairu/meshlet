//! Integration tests: P2P direct-connect candidate endpoint delivery (§12 task book ①).
//!
//! End-to-end path: the device heartbeat carries `direct` (listen port + LAN address, self-enumerated by the
//! agent) → the server records the observed source address (the connection socket) + the report →
//! `GET /api/v1/networks/{id}/peers/endpoints` (Bearer credential) returns the directly-reachable peer list. Key assertions:
//! - missing/faked credential → 401 (agent API authentication boundary, §13.5);
//! - results deterministically sorted by device_id, self excluded;
//! - same-LAN observation (private source address) fabricates no public candidate (hole-punching misdirection guard, domain-layer rule);
//! - public observation source address → an extra public candidate is added;
//! - devices that never reported `direct` are absent from the list (not directly reachable, avoiding dead payload).

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use meshlet_domain::PresenceThresholds;
use std::sync::Arc;
use tower::ServiceExt; // oneshot

const OVERLAY: &str = "10.240.0.0/16";

#[derive(Clone)]
struct Ctx {
    app: Router,
    cookie: String,
    network_id: String,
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

/// Build the router (dataplane off by default: this endpoint does not depend on the dataplane switch).
async fn app() -> Router {
    app_with_reader(meshlet_server::agent::unconfigured_peer_endpoints_reader()).await
}

/// Same as [app], but with an injected real-WG-endpoint reader (P1 打洞引擎弱 ①):
/// tests exercise the kernel read-back merge without needing a live WireGuard
/// interface. The default (unconfigured) reader yields an empty map, exactly
/// like a control-plane-only deployment.
async fn app_with_reader(reader: meshlet_server::agent::PeerEndpointsReader) -> Router {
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
        .with_apply_backend(Arc::new(|_, _| Box::new(OkBackend)))
        .with_peer_endpoints_reader(reader),
    );
    meshlet_server::router(state)
}

async fn res_body(res: axum::response::Response) -> serde_json::Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

async fn admin(
    app: &Router,
    cookie: &str,
    path: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(path)
                .header("content-type", "application/json")
                .header("cookie", cookie)
                .header("x-requested-with", "XMLHttpRequest")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    (res.status(), res_body(res).await)
}

/// Admin GET (`GET /api/v1/networks/{id}/devices` and other read-only endpoints).
async fn admin_get(app: &Router, cookie: &str, path: &str) -> serde_json::Value {
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(path)
                .header("cookie", cookie)
                .header("x-requested-with", "XMLHttpRequest")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    res_body(res).await
}

/// bootstrap → create network → create invite → first device joins. Returns the ctx and the first device's agent_token.
async fn bootstrap(name: &str, public_key: &str) -> (Ctx, String) {
    bootstrap_in(&app().await, name, public_key).await
}

/// [bootstrap] against an already-built router (used by the injected-reader tests).
async fn bootstrap_in(app: &Router, name: &str, public_key: &str) -> (Ctx, String) {
    let app = app.clone();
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

    let (st, net) = admin(
        &app,
        &cookie,
        "/api/v1/networks",
        serde_json::json!({ "name": "home", "overlay_cidr": OVERLAY }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{net}");
    let network_id = net["id"].as_str().unwrap().to_string();
    let ctx = Ctx {
        app,
        cookie,
        network_id,
    };
    let (_, token) = enroll(&ctx, name, public_key).await;
    (ctx, token)
}

/// Enroll one more device with a fresh invite (returns device_id and agent_token).
async fn enroll(ctx: &Ctx, name: &str, public_key: &str) -> (String, String) {
    let (st, invite) = admin(
        &ctx.app,
        &ctx.cookie,
        &format!("/api/v1/networks/{}/invites", ctx.network_id),
        serde_json::json!({ "max_uses": 5 }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{invite}");
    let invite_token = invite["token"].as_str().unwrap().to_string();
    let res = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/enroll")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "invite_token": invite_token,
                        "device_name": name,
                        "public_key": public_key,
                        "platform": "linux",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let enroll = res_body(res).await;
    (
        enroll["device_id"].as_str().unwrap().to_string(),
        enroll["agent_token"].as_str().unwrap().to_string(),
    )
}

/// `POST /api/v1/agent/heartbeat` carrying the direct candidates (`lan` + `listen_port`), with the source
/// address `src` simulating the connection address the hub observed.
async fn heartbeat(
    app: &Router,
    token: &str,
    lan: &[&str],
    listen_port: u16,
    src: &str,
) -> StatusCode {
    heartbeat_with_headers(
        app,
        token,
        lan,
        listen_port,
        src,
        None,
        None,
        serde_json::json!([]),
    )
    .await
}

/// [heartbeat] + TODO-116 reverse-proxy header injection (`X-Forwarded-For`/`X-Real-IP`) and link status.
#[allow(clippy::too_many_arguments)]
async fn heartbeat_with_headers(
    app: &Router,
    token: &str,
    lan: &[&str],
    listen_port: u16,
    src: &str,
    xff: Option<&str>,
    x_real_ip: Option<&str>,
    direct_links: serde_json::Value,
) -> StatusCode {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/api/v1/agent/heartbeat")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json");
    if let Some(v) = xff {
        builder = builder.header("x-forwarded-for", v);
    }
    if let Some(v) = x_real_ip {
        builder = builder.header("x-real-ip", v);
    }
    let mut req = builder
        .body(Body::from(
            serde_json::json!({
                "last_handshake_at": null,
                "dataplane": null,
                "direct": { "listen_port": listen_port, "lan_addrs": lan },
                "direct_links": direct_links,
            })
            .to_string(),
        ))
        .unwrap();
    req.extensions_mut().insert(axum::extract::ConnectInfo(
        src.parse::<std::net::SocketAddr>().unwrap(),
    ));
    app.clone().oneshot(req).await.unwrap().status()
}

/// Same as [heartbeat], plus §12.3 link-status reporting (`direct_links`).
async fn heartbeat_with_links(
    app: &Router,
    token: &str,
    lan: &[&str],
    listen_port: u16,
    src: &str,
    direct_links: serde_json::Value,
) -> StatusCode {
    let mut req = Request::builder()
        .method("POST")
        .uri("/api/v1/agent/heartbeat")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "last_handshake_at": null,
                "dataplane": null,
                "direct": { "listen_port": listen_port, "lan_addrs": lan },
                "direct_links": direct_links,
            })
            .to_string(),
        ))
        .unwrap();
    req.extensions_mut().insert(axum::extract::ConnectInfo(
        src.parse::<std::net::SocketAddr>().unwrap(),
    ));
    app.clone().oneshot(req).await.unwrap().status()
}

/// `GET /api/v1/networks/{network_id}/peers/endpoints` (Bearer credential).
async fn peers(
    app: &Router,
    token: Option<&str>,
    network_id: &str,
) -> (StatusCode, serde_json::Value) {
    let mut builder =
        Request::builder().uri(format!("/api/v1/networks/{network_id}/peers/endpoints"));
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let res = app
        .clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap();
    (res.status(), res_body(res).await)
}

#[tokio::test]
async fn peers_endpoints_requires_a_valid_agent_token() {
    let (ctx, _) = bootstrap("edge-1", "pub-edge-aaaa-0001").await;
    for missing in [None, Some("00".repeat(32))] {
        let (st, body) = peers(&ctx.app, missing.as_deref(), &ctx.network_id).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["error"]["code"], "unauthorized");
    }
}

#[tokio::test]
async fn peers_endpoints_returns_ordered_peers_excluding_self() {
    let (ctx, a_token) = bootstrap("edge-a", "pub-edge-a").await;
    let (b_id, b_token) = enroll(&ctx, "peer-b", "pub-peer-b").await;
    let (c_id, c_token) = enroll(&ctx, "peer-c", "pub-peer-c").await;

    // Both B and C report direct candidates (same-LAN observation: private source address).
    assert_eq!(
        heartbeat(
            &ctx.app,
            &b_token,
            &["192.168.1.51"],
            51820,
            "192.168.1.11:40001"
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        heartbeat(
            &ctx.app,
            &c_token,
            &["192.168.1.52"],
            51820,
            "192.168.1.12:40002"
        )
        .await,
        StatusCode::OK
    );

    let (st, body) = peers(&ctx.app, Some(&a_token), &ctx.network_id).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let arr = body.as_array().unwrap();
    // Self is excluded; only B and C are returned.
    assert_eq!(arr.len(), 2, "{body}");
    let ids: Vec<&str> = arr
        .iter()
        .map(|p| p["device_id"].as_str().unwrap())
        .collect();
    let mut sorted = vec![b_id.as_str(), c_id.as_str()];
    sorted.sort();
    assert_eq!(ids, sorted, "deterministic ordering: {body}");
    // Every entry carries the peer's public key and virtual IP.
    for p in arr {
        assert!(p["public_key"].as_str().unwrap().len() >= 9, "{body}");
        assert!(
            p["virtual_ipv4"].as_str().unwrap().starts_with("10.240.0."),
            "{body}"
        );
        assert!(!p["endpoints"].as_array().unwrap().is_empty(), "{body}");
    }
}

#[tokio::test]
async fn same_lan_observation_never_fabricates_a_public_candidate() {
    let (ctx, a_token) = bootstrap("edge-same-lan", "pub-edge-same").await;
    let (b_id, b_token) = enroll(&ctx, "peer-same-lan", "pub-peer-same").await;
    // B is same-LAN: the hub's observed source address is private (192.168.1.11) — labeling it public would only mislead hole-punching.
    assert_eq!(
        heartbeat(
            &ctx.app,
            &b_token,
            &["192.168.1.51"],
            51820,
            "192.168.1.11:40001"
        )
        .await,
        StatusCode::OK
    );
    let (st, body) = peers(&ctx.app, Some(&a_token), &ctx.network_id).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let arr = body.as_array().unwrap();
    assert_eq!(arr.len(), 1, "{body}");
    assert_eq!(arr[0]["device_id"], b_id, "{body}");
    let eps = arr[0]["endpoints"].as_array().unwrap();
    // Only LAN candidates, no public.
    assert_eq!(eps.len(), 1, "{body}");
    assert_eq!(eps[0]["ip"], "192.168.1.51");
    assert_eq!(eps[0]["port"], 51820);
    assert_eq!(eps[0]["kind"], "lan");
}

#[tokio::test]
async fn public_observation_yields_public_candidate_after_lan() {
    let (ctx, a_token) = bootstrap("edge-pub", "pub-edge-pub").await;
    let (_, b_token) = enroll(&ctx, "peer-pub", "pub-peer-pub").await;
    // B public: the hub's observed source address is non-private → a public candidate is appended after the LAN candidates.
    assert_eq!(
        heartbeat(
            &ctx.app,
            &b_token,
            &["192.168.1.51"],
            51820,
            "203.0.113.7:40001"
        )
        .await,
        StatusCode::OK
    );
    let (st, body) = peers(&ctx.app, Some(&a_token), &ctx.network_id).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let eps = body[0]["endpoints"].as_array().unwrap();
    assert_eq!(eps.len(), 2, "{body}");
    assert_eq!(eps[0]["kind"], "lan");
    assert_eq!(eps[1]["kind"], "public");
    assert_eq!(eps[1]["ip"], "203.0.113.7");
    assert_eq!(eps[1]["port"], 51820);
}

#[tokio::test]
async fn device_list_exposes_observed_and_public_endpoints() {
    let (ctx, _a_token) = bootstrap("edge-endpoints", "pub-edge-endpoints").await;
    let (b_id, b_token) = enroll(&ctx, "peer-endpoints", "pub-peer-endpoints").await;
    // B public observation: both observed and public are `observed-ip:wg-listen-port` (P2P-⑤).
    assert_eq!(
        heartbeat(
            &ctx.app,
            &b_token,
            &["192.168.1.51"],
            51820,
            "203.0.113.7:40001"
        )
        .await,
        StatusCode::OK
    );
    let list = admin_get(
        &ctx.app,
        &ctx.cookie,
        &format!("/api/v1/networks/{}/devices", ctx.network_id),
    )
    .await;
    let b = list
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == b_id)
        .expect("peer in device list");
    assert_eq!(b["observed_endpoint"], "203.0.113.7:51820");
    assert_eq!(b["public_endpoint"], "203.0.113.7:51820");
}

#[tokio::test]
async fn device_list_keeps_observed_endpoint_but_omits_public_when_private() {
    let (ctx, _a_token) = bootstrap("edge-endpoints-priv", "pub-edge-endpoints-priv").await;
    let (b_id, b_token) = enroll(&ctx, "peer-endpoints-priv", "pub-peer-endpoints-priv").await;
    // B same-LAN: observed (the raw observation) is kept, public is absent (same rule as candidates: private stays unlabeled).
    assert_eq!(
        heartbeat(
            &ctx.app,
            &b_token,
            &["192.168.1.51"],
            51820,
            "192.168.1.11:40001"
        )
        .await,
        StatusCode::OK
    );
    let list = admin_get(
        &ctx.app,
        &ctx.cookie,
        &format!("/api/v1/networks/{}/devices", ctx.network_id),
    )
    .await;
    let b = list
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == b_id)
        .unwrap();
    assert_eq!(b["observed_endpoint"], "192.168.1.11:51820");
    assert_eq!(b["public_endpoint"], serde_json::Value::Null);
}

#[tokio::test]
async fn device_without_report_is_excluded() {
    let (ctx, a_token) = bootstrap("edge-noreport", "pub-edge-noreport").await;
    let (_, b_token) = enroll(&ctx, "peer-noreport", "pub-peer-noreport").await;
    // B is registered but never reported `direct` → not directly reachable, excluded from the list (avoiding dead payload).
    let _ = b_token;
    let (st, body) = peers(&ctx.app, Some(&a_token), &ctx.network_id).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(body.as_array().unwrap().is_empty(), "{body}");
}

#[tokio::test]
async fn peers_endpoints_rejects_wrong_network() {
    let (ctx, a_token) = bootstrap("edge-wrong", "pub-edge-wrong").await;
    let (st, body) = peers(&ctx.app, Some(&a_token), "net-000000").await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"]["code"], "not_found");
}

/// `GET /api/v1/agent/device/peers/endpoints`: the agent credential is the identity; no network ID needed.
async fn agent_peers(app: &Router, token: Option<&str>) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder().uri("/api/v1/agent/device/peers/endpoints");
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let res = app
        .clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap();
    (res.status(), res_body(res).await)
}

#[tokio::test]
async fn agent_scoped_endpoints_uses_the_tokens_device_without_a_network_path() {
    let (ctx, a_token) = bootstrap("edge-a", "pub-edge-a").await;
    let (_, b_token) = enroll(&ctx, "peer-b", "pub-peer-b").await;

    // No credential → 401 (agent API authentication boundary).
    let (st, body) = agent_peers(&ctx.app, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");

    // B reports direct candidates; A fetches with **its own** credential and sees B (A itself is excluded).
    assert_eq!(
        heartbeat(
            &ctx.app,
            &b_token,
            &["192.168.1.51"],
            51820,
            "192.168.1.11:40001"
        )
        .await,
        StatusCode::OK
    );
    let (st, body) = agent_peers(&ctx.app, Some(&a_token)).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let arr = body.as_array().unwrap();
    assert_eq!(arr.len(), 1, "{body}");
    assert_eq!(arr[0]["public_key"], "pub-peer-b", "{body}");
    assert_eq!(arr[0]["virtual_ipv4"], "10.240.0.3", "{body}");
    assert_eq!(arr[0]["endpoints"][0]["kind"], "lan", "{body}");
}

#[tokio::test]
async fn agent_scoped_endpoints_excludes_self_and_unreported() {
    let (ctx, a_token) = bootstrap("edge-a", "pub-edge-a").await;
    // Only A reports: when A fetches its candidates it excludes itself → an empty list (no other directly reachable device).
    assert_eq!(
        heartbeat(
            &ctx.app,
            &a_token,
            &["192.168.1.50"],
            51820,
            "192.168.1.10:40001"
        )
        .await,
        StatusCode::OK
    );
    let (st, body) = agent_peers(&ctx.app, Some(&a_token)).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(body.as_array().unwrap().is_empty(), "{body}");
}

#[tokio::test]
async fn heartbeat_link_statuses_surface_in_the_devices_view() {
    let (ctx, a_token) = bootstrap("edge-links", "pub-edge-links").await;
    let (b_id, _) = enroll(&ctx, "peer-links-b", "pub-peer-links-b").await;
    let (c_id, _) = enroll(&ctx, "peer-links-c", "pub-peer-links-c").await;

    // A's heartbeat carries candidates + §12.3 link status: direct connection to B is established
    // (handshake 12s ago, healthy), for C it is still in progress (pending, no reading yet).
    let links = serde_json::json!([
        {
            "public_key": "pub-peer-links-b",
            "virtual_ipv4": "10.240.0.3",
            "link_state": "direct",
            "last_handshake_age_secs": 12
        },
        {
            "public_key": "pub-peer-links-c",
            "virtual_ipv4": "10.240.0.4",
            "link_state": "direct_pending",
            "last_handshake_age_secs": null
        }
    ]);
    assert_eq!(
        heartbeat_with_links(
            &ctx.app,
            &a_token,
            &["192.168.1.50"],
            51820,
            "203.0.113.9:40000",
            links
        )
        .await,
        StatusCode::OK
    );

    // Console reads the device list: A's direct_links row is visible as-is (for the UI's P2P/relay display).
    let devices = admin_get(
        &ctx.app,
        &ctx.cookie,
        &format!("/api/v1/networks/{}/devices", ctx.network_id),
    )
    .await;
    let arr = devices.as_array().unwrap();
    assert_eq!(arr.len(), 3, "{devices}");
    let a_row = arr.iter().find(|d| d["name"] == "edge-links").unwrap();
    let links_view = a_row["direct_links"].as_array().unwrap();
    assert_eq!(links_view.len(), 2, "{devices}");
    assert_eq!(links_view[0]["public_key"], "pub-peer-links-b", "{devices}");
    assert_eq!(links_view[0]["link_state"], "direct", "{devices}");
    assert_eq!(links_view[0]["last_handshake_age_secs"], 12, "{devices}");
    assert_eq!(links_view[1]["public_key"], "pub-peer-links-c", "{devices}");
    assert_eq!(links_view[1]["link_state"], "direct_pending", "{devices}");

    // Devices that never reported link status: direct_links is an empty array (the UI defaults to rendering "relay").
    for id in [&b_id, &c_id] {
        let row = arr.iter().find(|d| d["id"] == id.as_str()).unwrap();
        assert_eq!(
            row["direct_links"].as_array().unwrap().len(),
            0,
            "{devices}"
        );
    }
}

// ---------------------------------------------------------------------------
// TODO-116: three-state parsing of trusted reverse-proxy headers (security rule: only trusted proxy sources' headers are honored).
// ---------------------------------------------------------------------------

/// Fetch B device's observed/public endpoint from the device row (admin-side device list).
async fn endpoint_of_device(
    app: &Router,
    cookie: &str,
    network_id: &str,
    device_id: &str,
) -> (Option<String>, Option<String>) {
    let list = admin_get(
        app,
        cookie,
        &format!("/api/v1/networks/{network_id}/devices"),
    )
    .await;
    let d = list
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == device_id)
        .expect("device in list");
    let observed = d["observed_endpoint"].as_str().map(|s| s.to_string());
    let public = d["public_endpoint"].as_str().map(|s| s.to_string());
    (observed, public)
}

#[tokio::test]
async fn trusted_proxy_forwarded_for_is_honored() {
    let (ctx, _a_token) = bootstrap("edge-trust-xff", "pub-edge-trust-xff").await;
    let (b_id, b_token) = enroll(&ctx, "peer-trust-xff", "pub-peer-trust-xff").await;
    // The request comes directly from a trusted reverse proxy (default trusted set = loopback 127.0.0.1/::1).
    // X-Forwarded-For = "client, proxy"; the rightmost entry is the trusted proxy (127.0.0.1) and is skipped,
    // the rightmost non-trusted address 203.0.113.7 = the real client → public candidate.
    assert_eq!(
        heartbeat_with_headers(
            &ctx.app,
            &b_token,
            &["192.168.1.51"],
            51820,
            "127.0.0.1:40001",
            Some("203.0.113.7, 127.0.0.1"),
            None,
            serde_json::json!([]),
        )
        .await,
        StatusCode::OK
    );
    let (observed, public) =
        endpoint_of_device(&ctx.app, &ctx.cookie, &ctx.network_id, &b_id).await;
    assert_eq!(observed.as_deref(), Some("203.0.113.7:51820"));
    assert_eq!(public.as_deref(), Some("203.0.113.7:51820"));
}

#[tokio::test]
async fn trusted_proxy_real_ip_fallback_when_no_forwarded_for() {
    let (ctx, _a_token) = bootstrap("edge-trust-xri", "pub-edge-trust-xri").await;
    let (b_id, b_token) = enroll(&ctx, "peer-trust-xri", "pub-peer-trust-xri").await;
    // Falls back to X-Real-IP when X-Forwarded-For is missing (trusted sources only).
    assert_eq!(
        heartbeat_with_headers(
            &ctx.app,
            &b_token,
            &["192.168.1.51"],
            51820,
            "127.0.0.1:40001",
            None,
            Some("203.0.113.8"),
            serde_json::json!([]),
        )
        .await,
        StatusCode::OK
    );
    let (observed, public) =
        endpoint_of_device(&ctx.app, &ctx.cookie, &ctx.network_id, &b_id).await;
    assert_eq!(observed.as_deref(), Some("203.0.113.8:51820"));
    assert_eq!(public.as_deref(), Some("203.0.113.8:51820"));
}

#[tokio::test]
async fn untrusted_source_ignores_forwarded_headers() {
    let (ctx, _a_token) = bootstrap("edge-untrusted", "pub-edge-untrusted").await;
    let (b_id, b_token) = enroll(&ctx, "peer-untrusted", "pub-peer-untrusted").await;
    // The request comes directly from an **untrusted** source (192.168.1.11 is not in the default trusted
    // loopback set): even with X-Forwarded-For faking a public address, the header must be fully ignored →
    // the observation falls back to the socket's private address, fabricating no public candidate.
    assert_eq!(
        heartbeat_with_headers(
            &ctx.app,
            &b_token,
            &["192.168.1.51"],
            51820,
            "192.168.1.11:40001",
            Some("203.0.113.99, 192.168.1.11"),
            Some("203.0.113.98"),
            serde_json::json!([]),
        )
        .await,
        StatusCode::OK
    );
    let (observed, public) =
        endpoint_of_device(&ctx.app, &ctx.cookie, &ctx.network_id, &b_id).await;
    assert_eq!(observed.as_deref(), Some("192.168.1.11:51820"));
    assert_eq!(public, None, "不可信来源必须忽略头部，不得伪造公网候选");
}

#[tokio::test]
async fn no_forwarded_header_falls_back_to_socket() {
    let (ctx, _a_token) = bootstrap("edge-no-headers", "pub-edge-no-headers").await;
    let (b_id, b_token) = enroll(&ctx, "peer-no-headers", "pub-peer-no-headers").await;
    // Trusted source but no reverse-proxy headers at all: falls back to the socket (127.0.0.1 loopback; not a public candidate).
    assert_eq!(
        heartbeat_with_headers(
            &ctx.app,
            &b_token,
            &["192.168.1.51"],
            51820,
            "127.0.0.1:40001",
            None,
            None,
            serde_json::json!([]),
        )
        .await,
        StatusCode::OK
    );
    let (observed, public) =
        endpoint_of_device(&ctx.app, &ctx.cookie, &ctx.network_id, &b_id).await;
    assert_eq!(observed.as_deref(), Some("127.0.0.1:51820"));
    assert_eq!(public, None, "回环观测不构成公网候选");
}

// ---------------------------------------------------------------------------
// P1 打洞引擎弱 ①: the hub's real WG endpoint read-back merged into the
// distributed candidates (injected reader, no live interface needed).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn injected_real_wg_endpoint_supersedes_the_heartbeat_public_guess() {
    // The reader reports B's *real* NAT mapping (different IP + true port);
    // the distribution must carry it instead of the HTTP-source guess.
    let reader: meshlet_server::agent::PeerEndpointsReader = Arc::new(|_net| {
        let mut map = std::collections::BTreeMap::new();
        map.insert(
            "pub-peer-b".to_string(),
            "198.51.100.7:40001"
                .parse::<std::net::SocketAddrV4>()
                .unwrap(),
        );
        Ok(map)
    });
    run_real_endpoint_merge(reader, |eps| {
        let pub_candidates: Vec<_> = eps.iter().filter(|c| c["kind"] == "public").collect();
        assert_eq!(pub_candidates.len(), 1, "{eps:?}");
        assert_eq!(pub_candidates[0]["ip"], "198.51.100.7", "{eps:?}");
        assert_eq!(pub_candidates[0]["port"], 40001, "{eps:?}");
        assert!(
            eps.iter().any(|c| c["ip"] == "192.168.1.51"),
            "LAN face survives: {eps:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn injected_reader_error_degrades_to_heartbeat_only_candidates() {
    // A failed kernel read (dataplane off / no privileges) must never fail
    // the distribution — it degrades to exactly the heartbeat-only list.
    let reader: meshlet_server::agent::PeerEndpointsReader =
        Arc::new(|_net| Err("wg0 is down".to_string()));
    run_real_endpoint_merge(reader, |eps| {
        let pub_candidates: Vec<_> = eps.iter().filter(|c| c["kind"] == "public").collect();
        assert_eq!(pub_candidates.len(), 1, "{eps:?}");
        assert_eq!(pub_candidates[0]["ip"], "203.0.113.7", "{eps:?}");
        assert_eq!(pub_candidates[0]["port"], 51820, "{eps:?}");
    })
    .await;
}

/// Shared fixture: bootstrap with the given reader, B heartbeats with a
/// public observation (203.0.113.7:51820 guessed) + LAN, then asserts on the
/// distributed endpoint list seen by A via `/agent/device/peers/endpoints`.
async fn run_real_endpoint_merge(
    reader: meshlet_server::agent::PeerEndpointsReader,
    check: impl FnOnce(&Vec<serde_json::Value>),
) {
    let app = app_with_reader(reader).await;
    let (ctx, a_token) = bootstrap_in(&app, "edge-merge", "pub-edge-merge").await;
    let (_, b_token) = enroll(&ctx, "peer-b", "pub-peer-b").await;
    assert_eq!(
        heartbeat(
            &ctx.app,
            &b_token,
            &["192.168.1.51"],
            51820,
            "203.0.113.7:40001"
        )
        .await,
        StatusCode::OK
    );
    let (st, body) = agent_peers(&ctx.app, Some(&a_token)).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let arr = body.as_array().unwrap();
    assert_eq!(arr.len(), 1, "{body}");
    let eps = arr[0]["endpoints"].as_array().unwrap();
    check(eps);
}
