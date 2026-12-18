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
    state: Arc<AppState>,
    dir: std::path::PathBuf,
    owner_cookie: String,
    network_id: String,
    hub_public_key: String,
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
    let (hub_private, hub_public) = meshlet_network::keys::generate_keypair().unwrap();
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
    let nid = NetworkId(net.id.clone());
    for rev in staged.ledger.revisions(&nid) {
        meshlet_server::persist::insert_revision(state.auth.pool(), rev)
            .await
            .unwrap();
    }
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
    for d in ["dev-gw-a", "dev-gw-b"] {
        meshlet_server::persist::insert_device(
            state.auth.pool(),
            staged.registry.find_by_id(&DeviceId(d.into())).unwrap(),
        )
        .await
        .unwrap();
    }
    shared.commit_network(&net.id, &staged);

    // Create the LAN route through the real handler so route + revision 2 persist.
    let (st, route_view) = call(
        &app,
        "POST",
        &format!("/api/v1/networks/{}/routes", net.id),
        Some(&cookie),
        Some(json!({
            "gateway_device_id": "dev-gw-b",
            "destination_cidr": "192.168.20.0/24",
            "route_mode": "direct",
            "return_path_mode": "dual_route"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{route_view}");

    // Mark the latest hub revision applied (stub backend) so `/agent/device/desired`
    // serves device plans (hub Applied + deployment confirmed preconditions).
    let (st, view) = call(
        &app,
        "POST",
        &format!("/api/v1/networks/{}/config-revisions/2/apply", net.id),
        Some(&cookie),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{view}");
    assert_eq!(view["apply_status"], "applied", "{view}");

    Harness {
        app,
        state,
        dir,
        owner_cookie: cookie,
        network_id: net.id,
        hub_public_key: hub_public,
    }
}

fn key(b: u8) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode([b; 32])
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

async fn desired_plan(app: &Router, token: &str) -> (StatusCode, Value) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/agent/device/desired")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn device_plan_multi_relay_delivery_cache_invalidation_and_reboot_restore() {
    let h = boot("relay-plan").await;
    let base = format!("/api/v1/networks/{}", h.network_id);
    let (token, _) = h
        .state
        .agent_tokens
        .issue(&DeviceId("dev-gw-a".into()), "2026-12-17T00:00:00Z".into())
        .await
        .unwrap();

    // 1. No relays registered: legacy single-hub peer, relays omitted, endpoint None.
    let (st, single) = desired_plan(&h.app, &token).await;
    assert_eq!(st, StatusCode::OK, "{single}");
    assert_eq!(single["tunnel"]["peers"].as_array().unwrap().len(), 1);
    assert_eq!(
        single["tunnel"]["peers"][0]["public_key"],
        json!(h.hub_public_key)
    );
    assert_eq!(single["tunnel"]["peers"][0]["endpoint"], Value::Null);
    assert!(single.get("relays").is_none());

    // 2. Overlay containment / hub / device-VIP conflicts are rejected.
    for (addr, expected) in [
        ("10.241.0.11", StatusCode::BAD_REQUEST),
        ("10.240.0.1", StatusCode::CONFLICT),
        ("10.240.0.2", StatusCode::CONFLICT),
    ] {
        let (st, body) = call(
            &h.app,
            "POST",
            &format!("{base}/relays"),
            Some(&h.owner_cookie),
            Some(json!({
                "name": format!("bad-{addr}"),
                "public_key": key(7),
                "overlay_address": addr,
                "connectors": [{"transport": "wg_udp", "host": "203.0.113.7", "port": 51820}]
            })),
        )
        .await;
        assert_eq!(st, expected, "{addr}: {body}");
    }

    // 3. Register two active relays; relay-2 has an extra connector added later.
    let (st, r1) = call(
        &h.app,
        "POST",
        &format!("{base}/relays"),
        Some(&h.owner_cookie),
        Some(json!({
            "name": "relay-1",
            "public_key": key(1),
            "overlay_address": "10.240.0.11",
            "connectors": [{"transport": "wg_udp", "host": "203.0.113.11", "port": 51820}]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{r1}");
    let r1_id = r1["id"].as_str().unwrap().to_string();

    let (st, r2) = call(
        &h.app,
        "POST",
        &format!("{base}/relays"),
        Some(&h.owner_cookie),
        Some(json!({
            "name": "relay-2",
            "public_key": key(2),
            "overlay_address": "10.240.0.12",
            "connectors": [{"transport": "wg_udp", "host": "203.0.113.12", "port": 51820}]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{r2}");
    let r2_id = r2["id"].as_str().unwrap().to_string();

    // Before assign-home: relay-1 is primary (full prefixes), relay-2 is /32-only backup.
    let (st, multi) = desired_plan(&h.app, &token).await;
    assert_eq!(st, StatusCode::OK, "{multi}");
    assert_ne!(multi["desired_config_hash"], single["desired_config_hash"]);
    assert_eq!(multi["relays"].as_array().unwrap().len(), 2);
    let peers = multi["tunnel"]["peers"].as_array().unwrap();
    assert_eq!(peers.len(), 2);
    assert_eq!(peers[0]["public_key"], json!(key(1)));
    assert_eq!(peers[0]["endpoint"], json!("203.0.113.11:51820"));
    assert_eq!(
        peers[0]["allowed_ips"],
        json!(["10.240.0.0/24", "192.168.20.0/24"])
    );
    assert_eq!(peers[1]["public_key"], json!(key(2)));
    assert_eq!(peers[1]["allowed_ips"], json!(["10.240.0.12/32"]));

    // Steady pull hits the plan cache (0 misses).
    let hits_before = h.state.plan_cache.stats().0;
    let misses_before = h.state.plan_cache.stats().1;
    let (_, again) = desired_plan(&h.app, &token).await;
    assert_eq!(again["desired_config_hash"], multi["desired_config_hash"]);
    assert_eq!(
        h.state.plan_cache.stats(),
        (hits_before + 1, misses_before),
        "steady pull hits cache"
    );
    assert!(multi.get("relay_tcp_paths").is_none());

    // 3b. Adding TCP fallback connectors to r2 attaches post-cache per-device
    // path tickets WITHOUT changing the WireGuard plan hash (even on a cache hit).
    for transport in ["wss", "tls_443"] {
        let (st, _) = call(
            &h.app,
            "POST",
            &format!("{base}/relays/{r2_id}/connectors"),
            Some(&h.owner_cookie),
            Some(json!({"transport": transport, "host": "203.0.113.12", "port": 443})),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
    }
    let (st, tcp_plan) = desired_plan(&h.app, &token).await;
    assert_eq!(st, StatusCode::OK, "{tcp_plan}");
    assert_eq!(
        tcp_plan["desired_config_hash"],
        multi["desired_config_hash"]
    );
    assert!(tcp_plan["relay_tcp_paths"].get(key(1)).is_none());
    let tcp_r2 = &tcp_plan["relay_tcp_paths"][key(2)];
    assert_eq!(tcp_r2["relay_id"], json!(r2_id));
    assert_eq!(tcp_r2["device_public_key"], json!("pub-gw-a"));
    assert_eq!(tcp_r2["transports"], json!(["wss", "tls_443"]));
    assert_eq!(tcp_r2["wss_endpoint"], json!("203.0.113.12:443"));
    assert_eq!(tcp_r2["tls_endpoint"], json!("203.0.113.12:443"));
    assert_eq!(tcp_r2["udp_endpoint"], json!("203.0.113.12:51820"));
    let r2_ingress = h
        .state
        .mesh
        .snapshot()
        .relay_ingress_key(&r2_id)
        .unwrap()
        .to_string();
    let r2_key = meshlet_transport::decode_hmac_key(&r2_ingress).unwrap();
    let now = chrono::Utc::now().timestamp();
    let ticket = tcp_r2["ticket"].as_str().unwrap();
    meshlet_transport::verify_ticket(&r2_key, &r2_id, "pub-gw-a", ticket, now)
        .expect("ticket verifies for this device on r2");
    assert!(meshlet_transport::verify_ticket(&r2_key, &r2_id, "pub-gw-b", ticket, now).is_err());

    let hits_tcp = h.state.plan_cache.stats().0;
    let misses_tcp = h.state.plan_cache.stats().1;
    let (_, tcp_again) = desired_plan(&h.app, &token).await;
    assert_eq!(
        tcp_again["desired_config_hash"],
        tcp_plan["desired_config_hash"]
    );
    assert_eq!(
        tcp_again["relay_tcp_paths"][key(2)]["ticket"],
        json!(ticket)
    );
    assert_eq!(
        h.state.plan_cache.stats(),
        (hits_tcp + 1, misses_tcp),
        "TCP path attachment still serves from the plan cache"
    );

    // 4. assign-home: dev-gw-a's plan puts its sticky home first and backup second.
    let (st, assignments) = call(
        &h.app,
        "POST",
        &format!("{base}/relays/assign-home"),
        Some(&h.owner_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{assignments}");
    let mine = assignments
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["device_id"] == json!("dev-gw-a"))
        .unwrap();
    let home_id = mine["home_relay_id"].as_str().unwrap();
    let backup_id = mine["backup_relay_id"].as_str().unwrap();
    let (home_key, home_ip, backup_key, backup_ip) = if home_id == r1_id {
        (key(1), "10.240.0.11", key(2), "10.240.0.12")
    } else {
        assert_eq!(home_id, r2_id);
        (key(2), "10.240.0.12", key(1), "10.240.0.11")
    };
    let (st, homed) = desired_plan(&h.app, &token).await;
    assert_eq!(st, StatusCode::OK, "{homed}");
    assert_eq!(homed["relays"][0]["public_key"], json!(home_key));
    assert_eq!(homed["relays"][1]["public_key"], json!(backup_key));
    assert_eq!(homed["tunnel"]["peers"][0]["public_key"], json!(home_key));
    assert_eq!(
        homed["tunnel"]["peers"][1]["allowed_ips"],
        json!([format!("{backup_ip}/32")])
    );
    assert_eq!(homed["hub_address"], json!(home_ip));

    // 5. Adding a wg_udp connector mutates MeshState + bumps epoch → cache miss + new endpoints.
    let misses_before = h.state.plan_cache.stats().1;
    let (st, _) = call(
        &h.app,
        "POST",
        &format!("{base}/relays/{backup_id}/connectors"),
        Some(&h.owner_cookie),
        Some(json!({"transport": "wg_udp", "host": "203.0.113.99", "port": 51829})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, with_extra) = desired_plan(&h.app, &token).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        h.state.plan_cache.stats().1,
        misses_before + 1,
        "connector addition invalidates this network's cached plans"
    );
    assert!(with_extra["relays"][1]["endpoints"]
        .as_array()
        .unwrap()
        .contains(&json!("203.0.113.99:51829")));

    // 6. Controller restart: load() rebuilds relays + home assignments from SQLite,
    // producing the exact same plan hash.
    let booted = meshlet_server::persist::load(
        h.state.auth.pool(),
        meshlet_domain::PresenceThresholds::default(),
    )
    .await
    .unwrap();
    assert_eq!(booted.mesh.relays(&h.network_id).len(), 2);
    assert!(booted
        .mesh
        .home_relay_for(&h.network_id, "dev-gw-a")
        .is_some());
    let rebuilt = meshlet_server::device_plan::build_device_plan(
        &booted.mesh,
        &h.network_id,
        &DeviceId("dev-gw-a".into()),
        &h.state.dataplane,
        None,
        &h.hub_public_key,
        None,
    )
    .unwrap();
    assert_eq!(
        rebuilt.desired_config_hash,
        with_extra["desired_config_hash"].as_str().unwrap()
    );
    assert_eq!(backup_id, mine["backup_relay_id"].as_str().unwrap());
}
