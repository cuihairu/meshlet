//! Integration tests: device dataplane plan delivery ([ADR-007](../../docs/decisions/adr-007-linux-network-backend.md)).
//!
//! End-to-end path: join (obtain the agent_token) → `GET /api/v1/agent/device/desired`
//! (Bearer credential) → receive back a **structured config object** (§16.4: typed
//! tunnel/routes/NAT + `desired_config_hash`, never shell commands). Key assertions:
//! - the plan contains no private key (ADR-010: `private_key` is always `null`, the agent injects it locally);
//! - a LAN the device itself publishes is not fed back into its own AllowedIPs (avoids loops, §7.2);
//! - the gateway device gets the Alias NAT rules (located via ownership comments, §12.6);
//! - server-side `[dataplane] enabled = false` → 503 (an empty plan is never returned as if it were "effective").

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use meshlet_domain::PresenceThresholds;
use std::path::Path;
use std::sync::Arc;
use tower::ServiceExt; // oneshot

const OVERLAY: &str = "10.240.0.0/16";

#[derive(Clone)]
struct Ctx {
    app: Router,
    cookie: String,
    network_id: String,
}

/// `wg` is available (needed to truly derive the hub public key); when missing, the affected cases
/// print `SKIP:` and return normally, keeping CI all green without wireguard-tools.
fn wg_available() -> bool {
    match std::process::Command::new("wg").arg("--version").output() {
        Ok(o) if o.status.success() => true,
        _ => {
            assert!(
                std::env::var_os("MESHLET_REQUIRE_DATAPLANE").is_none(),
                "required dataplane prerequisite failed"
            );
            eprintln!("SKIP: wireguard-tools (wg) not installed");
            false
        }
    }
}

/// Generate a hub private key file (ADR-010: local only, never persisted by the server).
fn write_hub_key(dir: &Path) -> Option<std::path::PathBuf> {
    let out = match std::process::Command::new("wg").arg("genkey").output() {
        Ok(o) if o.status.success() => o,
        _ => {
            assert!(
                std::env::var_os("MESHLET_REQUIRE_DATAPLANE").is_none(),
                "required dataplane prerequisite failed"
            );
            eprintln!("SKIP: wg genkey failed");
            return None;
        }
    };
    let path = dir.join("hub.key");
    std::fs::write(&path, &out.stdout).ok()?;
    Some(path)
}

/// An apply stub that always succeeds: this file only checks "plan derivation" and never touches the
/// kernel (actual dataplane application is covered by the [`meshlet_network`] netns integration tests).
struct OkBackend;

impl meshlet_domain::ConfigApplyBackend for OkBackend {
    fn apply(&mut self, _revision: &meshlet_domain::ConfigRevision) -> Result<(), String> {
        Ok(())
    }
    fn rollback(&mut self, _revision: &meshlet_domain::ConfigRevision) -> Result<(), String> {
        Ok(())
    }
}

/// Build the router: the `dataplane` argument simulates the server-side `[dataplane]` config.
async fn app(dataplane: meshlet_config::DataPlaneConfig) -> Router {
    let pool = meshlet_server::store::connect("sqlite::memory:")
        .await
        .unwrap();
    app_with_pool(dataplane, pool).await
}

async fn app_with_pool(
    dataplane: meshlet_config::DataPlaneConfig,
    pool: sqlx::SqlitePool,
) -> Router {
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
        .with_dataplane(dataplane)
        .with_apply_backend(Arc::new(|_, _| Box::new(OkBackend))),
    );
    meshlet_server::router(state)
}

async fn res_body(res: axum::response::Response) -> serde_json::Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

/// GET /agent/device/desired (Bearer credential; agent API, no CSRF).
async fn desired(app: &Router, agent_token: Option<&str>) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder().uri("/api/v1/agent/device/desired");
    if let Some(token) = agent_token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let res = app
        .clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap();
    (res.status(), res_body(res).await)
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

/// bootstrap → create network → create invite → device joins. Returns the ctx and agent_token.
async fn bootstrap_with_device(
    dataplane: meshlet_config::DataPlaneConfig,
    public_key: &str,
) -> (Ctx, String) {
    let app = app(dataplane).await;
    bootstrap_in_app(app, public_key).await
}

async fn bootstrap_in_app(app: Router, public_key: &str) -> (Ctx, String) {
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

    let (st, invite) = admin(
        &app,
        &cookie,
        &format!("/api/v1/networks/{network_id}/invites"),
        serde_json::json!({ "max_uses": 5 }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{invite}");
    let invite_token = invite["token"].as_str().unwrap().to_string();

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/enroll")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "invite_token": invite_token,
                        "device_name": "edge",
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
    let agent_token = enroll["agent_token"].as_str().unwrap().to_string();

    let ctx = Ctx {
        app,
        cookie,
        network_id,
    };
    apply_current(&ctx).await;
    (ctx, agent_token)
}

/// Enroll another device with the same invite (returns device_id and agent_token).
async fn enroll_extra(ctx: &Ctx, public_key: &str) -> (String, String) {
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
                        "device_name": "peer",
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

/// Create a LAN route (`route_mode`: `direct` / `alias`).
async fn create_route(ctx: &Ctx, gateway: &str, destination: &str, mode: &str) -> String {
    let (st, route) = admin(
        &ctx.app,
        &ctx.cookie,
        &format!("/api/v1/networks/{}/routes", ctx.network_id),
        serde_json::json!({
            "gateway_device_id": gateway,
            "destination_cidr": destination,
            "route_mode": mode,
            "return_path_mode": "dual_route",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{route}");
    route["id"].as_str().unwrap().to_string()
}

/// Create an Alias mapping (returns alias_id).
async fn create_alias(ctx: &Ctx, route_id: &str, alias_cidr: &str) -> String {
    let (st, alias) = admin(
        &ctx.app,
        &ctx.cookie,
        &format!("/api/v1/networks/{}/aliases", ctx.network_id),
        serde_json::json!({ "lan_route_id": route_id, "alias_cidr": alias_cidr }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{alias}");
    alias["id"].as_str().unwrap().to_string()
}

/// Apply the current latest revision (stub backend succeeds) → desired-item status settles to `applied` (§10.1).
async fn apply_current(ctx: &Ctx) -> serde_json::Value {
    let res = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1/networks/{}/config-revisions",
                    ctx.network_id
                ))
                .header("cookie", &ctx.cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let list = res_body(res).await;
    let latest = list
        .as_array()
        .unwrap()
        .last()
        .expect("one revision")
        .clone();
    let revision = latest["revision"].as_u64().unwrap();

    let (st, view) = admin(
        &ctx.app,
        &ctx.cookie,
        &format!(
            "/api/v1/networks/{}/config-revisions/{revision}/apply",
            ctx.network_id
        ),
        serde_json::json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{view}");
    assert_eq!(view["apply_status"], "applied", "{view}");
    view
}

#[tokio::test]
async fn desired_plan_returns_503_when_server_dataplane_disabled() {
    // No empty plan when the dataplane is off — the agent retries on this rather than treating "unconfigured" as "effective".
    let (ctx, token) = bootstrap_with_device(
        meshlet_config::DataPlaneConfig::default(),
        "pub-edge-aaaa-0001",
    )
    .await;
    let (st, body) = desired(&ctx.app, Some(&token)).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "dataplane_not_configured");
}

#[tokio::test]
async fn desired_plan_requires_a_valid_agent_token() {
    let (ctx, _) = bootstrap_with_device(
        meshlet_config::DataPlaneConfig::default(),
        "pub-edge-aaaa-0002",
    )
    .await;
    for missing in [None, Some("00".repeat(32))] {
        let (st, body) = desired(&ctx.app, missing.as_deref()).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["error"]["code"], "unauthorized");
    }
}

#[tokio::test]
async fn desired_plan_carries_a_structured_plan_without_private_key() {
    if !wg_available() {
        return;
    }
    let dir = std::env::temp_dir().join("meshlet-agent-plan-test");
    std::fs::create_dir_all(&dir).unwrap();
    let key_file = write_hub_key(&dir).unwrap();
    let dp = meshlet_config::DataPlaneConfig {
        private_key_file: Some(key_file.to_string_lossy().to_string()),
        ..dataplane_on()
    };
    let (ctx, token) = bootstrap_with_device(dp, "pub-edge-aaaa-0003").await;

    let (st, plan) = desired(&ctx.app, Some(&token)).await;
    assert_eq!(st, StatusCode::OK, "{plan}");

    // Tunnel: this device's virtual IP + a single hub peer, AllowedIPs exactly covering the overlay.
    assert_eq!(plan["tunnel"]["name"], "wg0");
    assert_eq!(plan["tunnel"]["address_prefix"], 16);
    assert!(
        plan["tunnel"]["address"]
            .as_str()
            .unwrap()
            .starts_with("10.240.0."),
        "overlay address: {plan}"
    );
    // ADR-010: the server never carries the private key — the agent injects it locally.
    assert!(plan["tunnel"]["private_key"].is_null(), "{plan}");
    assert_eq!(plan["tunnel"]["peers"].as_array().unwrap().len(), 1);
    let peer = &plan["tunnel"]["peers"][0];
    assert!(
        peer["public_key"].as_str().unwrap().len() >= 40,
        "hub public key derived on the fly: {plan}"
    );
    let allowed: Vec<_> = peer["allowed_ips"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(allowed, vec![OVERLAY]);

    assert!(plan["routes"].as_array().unwrap().is_empty());
    assert!(plan["nat_rules"].as_array().unwrap().is_empty());
    // Desired config hash: same source as revision bookkeeping (§10.1 replay only on change).
    let hash = plan["desired_config_hash"].as_str().unwrap();
    assert_eq!(hash.len(), 64, "sha256 hex: {plan}");

    // Re-fetching with the same credential = the same plan (plan derivation is deterministic).
    let (st2, plan2) = desired(&ctx.app, Some(&token)).await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(plan, plan2);

    std::fs::remove_file(&key_file).ok();
    std::fs::remove_dir(&dir).ok();
}

#[tokio::test]
async fn plan_grows_only_after_the_revision_is_applied() {
    if !wg_available() {
        return;
    }
    let dir = std::env::temp_dir().join("meshlet-agent-plan-routes");
    std::fs::create_dir_all(&dir).unwrap();
    let key_file = write_hub_key(&dir).unwrap();
    let dp = meshlet_config::DataPlaneConfig {
        private_key_file: Some(key_file.to_string_lossy().to_string()),
        ..dataplane_on()
    };
    let (ctx, token) = bootstrap_with_device(dp, "pub-edge-aaaa-0004").await;

    let (peer_id, _) = enroll_extra(&ctx, "pub-peer-bbbb-0004").await;
    create_route(&ctx, &peer_id, "192.168.20.0/24", "direct").await;

    // Desired items are only written to the ledger, not yet pushed to the kernel (§10.1) → excluded
    // from the plan: the agent never gets a remote segment to forward that isn't effective yet.
    let (st, pending_plan) = desired(&ctx.app, Some(&token)).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{pending_plan}");
    assert_eq!(pending_plan["error"]["code"], "dataplane_not_configured");

    apply_current(&ctx).await;

    let (st, plan) = desired(&ctx.app, Some(&token)).await;
    assert_eq!(st, StatusCode::OK, "{plan}");

    let allowed: Vec<_> = plan["tunnel"]["peers"][0]["allowed_ips"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(allowed, vec![OVERLAY, "192.168.20.0/24"]);

    let routes = plan["routes"].as_array().unwrap();
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0]["destination"], "192.168.20.0/24");
    assert_eq!(routes[0]["interface"], "wg0");
    assert!(
        routes[0]["gateway"]
            .as_str()
            .unwrap()
            .starts_with("10.240.0."),
        "via gateway device virtual ip: {plan}"
    );

    // Candidate hashes identify the complete plan; receipt state does not alter it.
    let (_, repeated) = desired(&ctx.app, Some(&token)).await;
    assert_eq!(plan["desired_config_hash"], repeated["desired_config_hash"]);

    std::fs::remove_file(&key_file).ok();
    std::fs::remove_dir(&dir).ok();
}

#[tokio::test]
async fn gateway_plan_carries_alias_nat_rules_and_hides_own_lan() {
    if !wg_available() {
        return;
    }
    let dir = std::env::temp_dir().join("meshlet-agent-plan-nat");
    std::fs::create_dir_all(&dir).unwrap();
    let key_file = write_hub_key(&dir).unwrap();
    let dp = meshlet_config::DataPlaneConfig {
        private_key_file: Some(key_file.to_string_lossy().to_string()),
        ..dataplane_on()
    };
    let (ctx, token) = bootstrap_with_device(dp, "pub-gw-cccc-0005").await;

    // This device is the gateway: alias-mode route + equal-length prefix mapping.
    let my_id = own_device_id(&ctx).await;
    let route_id = create_route(&ctx, &my_id, "192.168.30.0/24", "alias").await;
    let alias_id = create_alias(&ctx, &route_id, "10.241.30.0/24").await;
    apply_current(&ctx).await;

    let (st, plan) = desired(&ctx.app, Some(&token)).await;
    assert_eq!(st, StatusCode::OK, "{plan}");

    // The real LAN this device itself publishes stays out of its own AllowedIPs (avoids loops, §7.2);
    // the Alias prefix stays out too — it's what other devices send to, not what this device forwards.
    let allowed: Vec<_> = plan["tunnel"]["peers"][0]["allowed_ips"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(allowed, vec![OVERLAY], "{plan}");

    // DNAT (alias→target) + constrained SNAT (target→gateway LAN address), both carrying ownership comments.
    let nat = plan["nat_rules"].as_array().unwrap();
    assert_eq!(nat.len(), 2, "{plan}");
    assert_eq!(nat[0]["chain"], "prerouting");
    assert_eq!(nat[0]["match_dest"], "10.241.30.0/24");
    assert_eq!(nat[0]["action"]["net_map"]["to"], "192.168.30.0/24");
    assert_eq!(nat[1]["chain"], "postrouting");
    assert_eq!(nat[1]["match_dest"], "192.168.30.0/24");
    assert_eq!(nat[1]["action"], "snat_to_gateway_lan");
    let owner = format!("meshlet alias {alias_id}");
    assert!(
        nat.iter().all(|r| r["owner"] == owner),
        "ownership comment: {plan}"
    );

    // Deleting the mapping = cleaning up the whole unit (§12.6): the NAT leaves the plan with it.
    let res = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!(
                    "/api/v1/networks/{}/aliases/{alias_id}",
                    ctx.network_id
                ))
                .header("cookie", &ctx.cookie)
                .header("x-requested-with", "XMLHttpRequest")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    apply_current(&ctx).await;
    let (st, after) = desired(&ctx.app, Some(&token)).await;
    assert_eq!(st, StatusCode::OK, "{after}");
    assert!(
        after["nat_rules"].as_array().unwrap().is_empty(),
        "deleted alias must drop its nat rules: {after}"
    );

    std::fs::remove_file(&key_file).ok();
    std::fs::remove_dir(&dir).ok();
}

#[tokio::test]
async fn host_forward_plan_carries_full_host_nat_rules() {
    if !wg_available() {
        return;
    }
    let dir = std::env::temp_dir().join("meshlet-agent-plan-host-forward");
    std::fs::create_dir_all(&dir).unwrap();
    let key_file = write_hub_key(&dir).unwrap();
    let dp = meshlet_config::DataPlaneConfig {
        private_key_file: Some(key_file.to_string_lossy().to_string()),
        ..dataplane_on()
    };
    let (ctx, token) = bootstrap_with_device(dp, "pub-gw-host-0008").await;
    let gateway = own_device_id(&ctx).await;

    let (st, view) = admin(
        &ctx.app,
        &ctx.cookie,
        &format!("/api/v1/networks/{}/host-forwards", ctx.network_id),
        serde_json::json!({
            "gateway_device_id": gateway,
            "target_ipv4": "192.168.40.23",
            "alias_ipv4": "10.241.40.23",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{view}");
    let alias_id = view["id"].as_str().unwrap().to_string();
    apply_current(&ctx).await;

    let (st, plan) = desired(&ctx.app, Some(&token)).await;
    assert_eq!(st, StatusCode::OK, "{plan}");
    let nat = plan["nat_rules"].as_array().unwrap();
    assert_eq!(nat.len(), 2, "{plan}");
    assert_eq!(nat[0]["match_dest"], "10.241.40.23/32");
    assert_eq!(nat[0]["action"]["net_map"]["to"], "192.168.40.23/32");
    assert_eq!(nat[1]["match_dest"], "192.168.40.23/32");
    assert_eq!(nat[1]["action"], "snat_to_gateway_lan");
    assert!(nat
        .iter()
        .all(|rule| rule["owner"] == format!("meshlet alias {alias_id}")));

    let res = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!(
                    "/api/v1/networks/{}/host-forwards/{alias_id}",
                    ctx.network_id
                ))
                .header("cookie", &ctx.cookie)
                .header("x-requested-with", "XMLHttpRequest")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    apply_current(&ctx).await;
    let (st, after) = desired(&ctx.app, Some(&token)).await;
    assert_eq!(st, StatusCode::OK, "{after}");
    assert!(after["nat_rules"].as_array().unwrap().is_empty());

    std::fs::remove_file(&key_file).ok();
    std::fs::remove_dir(&dir).ok();
}

#[tokio::test]
async fn desired_plan_fails_visibly_when_hub_key_file_missing() {
    // Dataplane on but no private key file configured: a clear 500, not an empty plan.
    let (ctx, token) = bootstrap_with_device(dataplane_on(), "pub-edge-dddd-0006").await;
    let (st, body) = desired(&ctx.app, Some(&token)).await;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert!(body["error"]["message"]
        .as_str()
        .unwrap()
        .contains("private_key_file"));
}

#[tokio::test]
async fn revoked_device_cannot_fetch_a_plan() {
    // Revoke the device → its agent credential becomes invalid (§11.5) → 401.
    let (ctx, token) = bootstrap_with_device(
        meshlet_config::DataPlaneConfig::default(),
        "pub-edge-eeee-0007",
    )
    .await;
    let (st, list) = {
        let res = ctx
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/networks/{}/devices", ctx.network_id))
                    .header("cookie", &ctx.cookie)
                    .header("x-requested-with", "XMLHttpRequest")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        (res.status(), res_body(res).await)
    };
    assert_eq!(st, StatusCode::OK, "{list}");
    let my_id = list[0]["id"].as_str().unwrap().to_string();

    let res = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/networks/{}/devices/{}/revoke",
                    ctx.network_id, my_id
                ))
                .header("cookie", &ctx.cookie)
                .header("x-requested-with", "XMLHttpRequest")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::ACCEPTED);

    let (st, body) = desired(&ctx.app, Some(&token)).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
}

/// Default config with the dataplane enabled (for tests).
fn dataplane_on() -> meshlet_config::DataPlaneConfig {
    meshlet_config::DataPlaneConfig {
        enabled: true,
        ..meshlet_config::DataPlaneConfig::default()
    }
}

/// The first device in the ctx network's list (the one enrolled at bootstrap).
async fn own_device_id(ctx: &Ctx) -> String {
    let res = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/networks/{}/devices", ctx.network_id))
                .header("cookie", &ctx.cookie)
                .header("x-requested-with", "XMLHttpRequest")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let list = res_body(res).await;
    list[0]["id"].as_str().unwrap().to_string()
}

async fn receipt(
    ctx: &Ctx,
    token: &str,
    plan: &serde_json::Value,
    error: Option<&str>,
) -> StatusCode {
    let response = ctx.app.clone().oneshot(Request::builder().method("POST").uri("/api/v1/agent/device/applied")
        .header("authorization", format!("Bearer {token}")).header("content-type", "application/json")
        .body(Body::from(serde_json::json!({"desired_revision":plan["desired_revision"],"plan_hash":plan["desired_config_hash"],"error":error}).to_string())).unwrap()).await.unwrap();
    response.status()
}

#[tokio::test]
async fn resource_status_waits_for_exact_device_receipts_and_rejects_stale_acks() {
    if !wg_available() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("meshlet-receipts-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let key = write_hub_key(&dir).unwrap();
    let (ctx, token) = bootstrap_with_device(
        meshlet_config::DataPlaneConfig {
            private_key_file: Some(key.to_string_lossy().into_owned()),
            ..dataplane_on()
        },
        "receipt-gateway",
    )
    .await;
    let (_, peer_token) = enroll_extra(&ctx, "receipt-peer").await;
    let gateway = own_device_id(&ctx).await;
    create_route(&ctx, &gateway, "192.168.80.0/24", "direct").await;
    let applied = apply_current(&ctx).await;
    assert_eq!(applied["convergence"]["device_apply_status"], "pending");
    assert_eq!(
        applied["convergence"]["pending_device_ids"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let (_, plan) = desired(&ctx.app, Some(&token)).await;
    let (_, peer_plan) = desired(&ctx.app, Some(&peer_token)).await;
    let mut wrong = plan.clone();
    wrong["desired_config_hash"] = serde_json::json!("wrong");
    assert_eq!(
        receipt(&ctx, &token, &wrong, None).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        receipt(&ctx, &token, &plan, None).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        receipt(&ctx, &peer_token, &peer_plan, Some("kernel apply rejected")).await,
        StatusCode::NO_CONTENT
    );
    let response = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/networks/{}/routes", ctx.network_id))
                .header("cookie", &ctx.cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let routes = res_body(response).await;
    assert_eq!(routes[0]["status"], "pending");
    assert_eq!(
        receipt(&ctx, &peer_token, &peer_plan, None).await,
        StatusCode::NO_CONTENT
    );
    let response = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/networks/{}/routes", ctx.network_id))
                .header("cookie", &ctx.cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let routes = res_body(response).await;
    assert_eq!(routes[0]["status"], "applied");
    let (_, unchanged) = desired(&ctx.app, Some(&token)).await;
    assert_eq!(
        plan["desired_config_hash"],
        unchanged["desired_config_hash"]
    );
    create_route(&ctx, &gateway, "192.168.81.0/24", "direct").await;
    apply_current(&ctx).await;
    assert_eq!(
        receipt(&ctx, &token, &plan, None).await,
        StatusCode::BAD_REQUEST
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn failed_outcome_commit_withholds_plans_and_preserves_last_good_journal() {
    if !wg_available() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("meshlet-commit-failure-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let key = write_hub_key(&dir).unwrap();
    let pool = meshlet_server::store::connect("sqlite::memory:")
        .await
        .unwrap();
    let app = app_with_pool(
        meshlet_config::DataPlaneConfig {
            private_key_file: Some(key.to_string_lossy().into_owned()),
            ..dataplane_on()
        },
        pool.clone(),
    )
    .await;
    let (ctx, token) = bootstrap_in_app(app, "commit-gateway").await;
    let before: String =
        sqlx::query_scalar("SELECT plan_json FROM hub_deployments WHERE network_id=?")
            .bind(&ctx.network_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    sqlx::query("CREATE TRIGGER fail_journal BEFORE UPDATE ON hub_deployments BEGIN SELECT RAISE(FAIL, 'journal disk failure'); END").execute(&pool).await.unwrap();
    let (peer, _) = enroll_extra(&ctx, "commit-peer").await;
    create_route(&ctx, &peer, "192.168.85.0/24", "direct").await;
    let response = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1/networks/{}/config-revisions",
                    ctx.network_id
                ))
                .header("cookie", &ctx.cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let revisions = res_body(response).await;
    let revision = revisions.as_array().unwrap().last().unwrap()["revision"]
        .as_u64()
        .unwrap();
    let (status, _) = admin(
        &ctx.app,
        &ctx.cookie,
        &format!(
            "/api/v1/networks/{}/config-revisions/{revision}/apply",
            ctx.network_id
        ),
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        desired(&ctx.app, Some(&token)).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let after: String =
        sqlx::query_scalar("SELECT plan_json FROM hub_deployments WHERE network_id=?")
            .bind(&ctx.network_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        before, after,
        "a failed commit cannot replace the recovery journal"
    );
    let db_status: String = sqlx::query_scalar(
        "SELECT apply_status FROM config_revisions WHERE network_id=? AND revision=?",
    )
    .bind(&ctx.network_id)
    .bind(revision as i64)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        db_status, "applying",
        "durable intent survives an unknown commit outcome"
    );
    let response = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1/networks/{}/config-revisions/{revision}",
                    ctx.network_id
                ))
                .header("cookie", &ctx.cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let state = res_body(response).await;
    assert_eq!(
        state["apply_status"], "failed",
        "memory must not advertise provisional success"
    );
    assert!(state["error_summary"]
        .as_str()
        .unwrap()
        .contains("could not be persisted"));
    pool.close().await;
    std::fs::remove_dir_all(dir).unwrap();
}
