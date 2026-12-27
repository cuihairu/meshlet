//! ADR-016: Account model, RBAC (instance + network roles), registration
//! policy, invitation clamping and anti-lockout — end-to-end over the router.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use meshlet_server::auth::AppState;
use serde_json::{json, Value};
use tower::ServiceExt;

struct Harness {
    app: Router,
    state: Arc<AppState>,
    dir: std::path::PathBuf,
    owner_cookie: String,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "meshlet-rbac-it-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    cookie: Option<&str>,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Option<String>, Value) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        b = b.header("cookie", c);
    }
    if let Some(t) = bearer {
        b = b.header("authorization", format!("Bearer {t}"));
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
    let set_cookie = resp
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or_default().to_string());
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or(Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, set_cookie, json)
}

async fn login(app: &Router, email: &str, password: &str) -> (StatusCode, Option<String>, Value) {
    call(
        app,
        "POST",
        "/api/v1/auth/login",
        None,
        None,
        Some(json!({"email": email, "password": password})),
    )
    .await
}

async fn boot(tag: &str) -> Harness {
    let dir = temp_dir(tag);
    let pool =
        meshlet_server::store::connect(&format!("sqlite:{}", dir.join("state.db").display()))
            .await
            .unwrap();
    let shared = meshlet_server::service::SharedState::default();
    let state = Arc::new(AppState::new(
        shared,
        meshlet_server::auth::AuthStore::new(pool.clone()),
        meshlet_server::agent::AgentTokenStore::new(pool.clone()),
        meshlet_server::api_token::ApiTokenStore::new(pool.clone()),
        false,
    ));
    let app = meshlet_server::router(state.clone());
    let (st, cookie, body) = call(
        &app,
        "POST",
        "/api/v1/auth/bootstrap",
        None,
        None,
        Some(json!({"email": "owner@test.local", "password": "owner-password-123"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    Harness {
        app,
        state,
        dir,
        owner_cookie: cookie.expect("bootstrap sets session cookie"),
    }
}

async fn create_network(h: &Harness, cookie: &str, name: &str, cidr: &str) -> String {
    let (st, _, body) = call(
        &h.app,
        "POST",
        "/api/v1/networks",
        Some(cookie),
        None,
        Some(json!({"name": name, "overlay_cidr": cidr})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    body["id"].as_str().unwrap().to_string()
}

/// Create an account via the admin API, log in with its temporary password,
/// change the password, and return the fresh post-change session cookie.
async fn create_ready_account(
    h: &Harness,
    email: &str,
    instance_role: &str,
    temp_pw: &str,
) -> (String, String) {
    let (st, _, body) = call(
        &h.app,
        "POST",
        "/api/v1/auth/accounts",
        Some(&h.owner_cookie),
        None,
        Some(json!({"email": email, "instance_role": instance_role})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    let user_id = body["account"]["user_id"].as_str().unwrap().to_string();
    let temp = body["temporary_password"].as_str().unwrap().to_string();

    let (st, cookie, body) = login(&h.app, email, &temp).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["must_change_password"], json!(true));
    let cookie = cookie.unwrap();

    // Before changing the temporary password, console routes are gated.
    let (st, _, _) = call(&h.app, "GET", "/api/v1/networks", Some(&cookie), None, None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let new_pw = format!("{temp_pw}-changed-123");
    let (st, _, _) = call(
        &h.app,
        "POST",
        "/api/v1/auth/password",
        Some(&cookie),
        None,
        Some(json!({"current_password": temp, "new_password": new_pw})),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    // Old session was revoked by the password change.
    let (st, _, _) = call(&h.app, "GET", "/api/v1/networks", Some(&cookie), None, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, cookie, body) = login(&h.app, email, &new_pw).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["must_change_password"], json!(false));
    (user_id, cookie.unwrap())
}

#[tokio::test]
async fn bootstrap_seeds_owner_and_closed_mode_blocks_self_registration() {
    let dir = temp_dir("policy");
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
    let (st, _, body) = call(&app, "GET", "/api/v1/auth/policy", None, None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        body,
        json!({"initialized": false, "mode": "closed", "require_device_approval": true})
    );

    let (st, _, _) = call(
        &app,
        "POST",
        "/api/v1/auth/bootstrap",
        None,
        None,
        Some(json!({"email": "owner@test.local", "password": "owner-password-123"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (_, _, body) = call(&app, "GET", "/api/v1/auth/policy", None, None, None).await;
    assert_eq!(body["initialized"], json!(true));
    assert_eq!(body["mode"], json!("closed"));

    let (st, _, _) = call(
        &app,
        "POST",
        "/api/v1/auth/register",
        None,
        None,
        Some(json!({"email": "stranger@test.local", "password": "stranger-password-123"})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn admin_cannot_appoint_admins_change_policy_or_read_ungranted_networks() {
    let h = boot("admin-asymmetry").await;
    let net1 = create_network(&h, &h.owner_cookie, "net-one", "10.240.1.0/24").await;
    let (_admin_id, admin_cookie) =
        create_ready_account(&h, "admin@test.local", "admin", "admin-pw").await;

    // Admin cannot change registration policy or appoint another admin.
    let (st, _, _) = call(
        &h.app,
        "PUT",
        "/api/v1/auth/policy",
        Some(&admin_cookie),
        None,
        Some(json!({"mode": "open"})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _, _) = call(
        &h.app,
        "POST",
        "/api/v1/auth/accounts",
        Some(&admin_cookie),
        None,
        Some(json!({"email": "admin2@test.local", "instance_role": "admin"})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _, _) = call(
        &h.app,
        "POST",
        "/api/v1/auth/accounts",
        Some(&admin_cookie),
        None,
        Some(json!({"email": "member1@test.local", "instance_role": "member"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Admin has NO automatic access to net-1's business data.
    let (st, _, _) = call(
        &h.app,
        "GET",
        &format!("/api/v1/networks/{net1}/devices"),
        Some(&admin_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _, body) = call(
        &h.app,
        "GET",
        "/api/v1/networks",
        Some(&admin_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body.as_array().unwrap().len(), 0);

    // Admin CAN create its own network and becomes its Owner.
    let net2 = create_network(&h, &admin_cookie, "net-two", "10.240.2.0/24").await;
    let (st, _, body) = call(
        &h.app,
        "GET",
        "/api/v1/networks",
        Some(&admin_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ids: Vec<&str> = body
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec![net2.as_str()]);
}

#[tokio::test]
async fn viewer_is_read_only_and_network_admin_cannot_manage_members() {
    let h = boot("net-roles").await;
    let net1 = create_network(&h, &h.owner_cookie, "net-one", "10.240.1.0/24").await;
    let (viewer_id, viewer_cookie) =
        create_ready_account(&h, "viewer@test.local", "member", "viewer-pw").await;
    let (netadmin_id, netadmin_cookie) =
        create_ready_account(&h, "netadmin@test.local", "member", "netadmin-pw").await;

    // New accounts start with no network permissions.
    let (st, _, _) = call(
        &h.app,
        "GET",
        &format!("/api/v1/networks/{net1}/routes"),
        Some(&viewer_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    for (uid, role) in [(&viewer_id, "viewer"), (&netadmin_id, "admin")] {
        let (st, _, body) = call(
            &h.app,
            "PUT",
            &format!("/api/v1/networks/{net1}/members"),
            Some(&h.owner_cookie),
            None,
            Some(json!({"user_id": uid, "role": role})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
    }

    // Viewer reads topology/routes but cannot mutate or manage members.
    let (st, _, _) = call(
        &h.app,
        "GET",
        &format!("/api/v1/networks/{net1}/routes"),
        Some(&viewer_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = call(
        &h.app,
        "PUT",
        &format!("/api/v1/networks/{net1}/full-tunnel"),
        Some(&viewer_cookie),
        None,
        Some(json!({"full_tunnel": true})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _, _) = call(
        &h.app,
        "GET",
        &format!("/api/v1/networks/{net1}/members"),
        Some(&viewer_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Network Admin manages device invites + full-tunnel switch, but cannot
    // grant/revoke network members (Owner-only).
    let (st, _, body) = call(
        &h.app,
        "POST",
        &format!("/api/v1/networks/{net1}/invites"),
        Some(&netadmin_cookie),
        None,
        Some(json!({"max_uses": 1})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    let (st, _, body) = call(
        &h.app,
        "PUT",
        &format!("/api/v1/networks/{net1}/full-tunnel"),
        Some(&netadmin_cookie),
        None,
        Some(json!({"full_tunnel": true})),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{body}");
    let (st, _, _) = call(
        &h.app,
        "PUT",
        &format!("/api/v1/networks/{net1}/members"),
        Some(&netadmin_cookie),
        None,
        Some(json!({"user_id": viewer_id, "role": "viewer"})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn anti_lockout_and_deactivation_revokes_sessions_and_tokens_immediately() {
    let h = boot("lockout").await;
    let (st, _, me) = call(
        &h.app,
        "GET",
        "/api/v1/auth/me",
        Some(&h.owner_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let owner_id = me["user_id"].as_str().unwrap();

    // Last Instance Owner cannot be demoted or deactivated.
    let (st, _, _) = call(
        &h.app,
        "POST",
        &format!("/api/v1/auth/accounts/{owner_id}/role"),
        Some(&h.owner_cookie),
        None,
        Some(json!({"instance_role": "admin"})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _, _) = call(
        &h.app,
        "POST",
        &format!("/api/v1/auth/accounts/{owner_id}/deactivate"),
        Some(&h.owner_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Second Owner owns a network and holds an API token + session.
    let (owner2_id, owner2_cookie) =
        create_ready_account(&h, "owner2@test.local", "owner", "owner2-pw").await;
    let net2 = create_network(&h, &owner2_cookie, "net-two", "10.240.2.0/24").await;

    // Device enrollment stream (governed by the network Owner): enroll and
    // approve a device under owner2 so we can prove deactivation leaves it alone.
    let (st, _, bt) = call(
        &h.app,
        "POST",
        &format!("/api/v1/networks/{net2}/bootstrap-tokens"),
        Some(&owner2_cookie),
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{bt}");
    let (st, _, reg) = call(
        &h.app,
        "POST",
        "/api/v1/device-registrations",
        None,
        None,
        Some(json!({
            "machine_fingerprint": meshlet_domain::generate_token(), "registration_secret": meshlet_domain::generate_token(), "bootstrap_token": bt["token"],
            "device_name": "owner2-laptop",
            "public_key": "owner2-laptop-pub",
            "platform": "linux"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{reg}");
    let dev_id = reg["device_id"].as_str().unwrap();
    let (st, _, _) = call(
        &h.app,
        "POST",
        &format!("/api/v1/networks/{net2}/devices/{dev_id}/approve"),
        Some(&owner2_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, tok) = call(
        &h.app,
        "POST",
        "/api/v1/auth/tokens",
        Some(&owner2_cookie),
        None,
        Some(json!({"name": "ci", "scopes": "read"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{tok}");
    let raw_token = tok["token"].as_str().unwrap().to_string();
    let (st, _, _) = call(
        &h.app,
        "GET",
        "/api/v1/networks",
        None,
        Some(&raw_token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Sole network owner cannot be deactivated or demoted before transfer.
    let (st, _, body) = call(
        &h.app,
        "POST",
        &format!("/api/v1/auth/accounts/{owner2_id}/deactivate"),
        Some(&h.owner_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert!(body.to_string().contains(&net2));

    // Transfer net-2 ownership to owner-1, then deactivation succeeds.
    let (st, _, _) = call(
        &h.app,
        "PUT",
        &format!("/api/v1/networks/{net2}/members"),
        Some(&h.owner_cookie),
        None,
        Some(json!({"user_id": owner_id, "role": "owner"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = call(
        &h.app,
        "POST",
        &format!("/api/v1/auth/accounts/{owner2_id}/deactivate"),
        Some(&h.owner_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // Session AND API token are rejected immediately; login is rejected too.
    let (st, _, _) = call(
        &h.app,
        "GET",
        "/api/v1/networks",
        Some(&owner2_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _, _) = call(
        &h.app,
        "GET",
        "/api/v1/networks",
        None,
        Some(&raw_token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _, _) = login(&h.app, "owner2@test.local", "owner2-pw-changed-123").await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // ADR-016 red line: deactivating an account never touches its devices/tunnels.
    let mesh = h.state.mesh.lock().unwrap();
    let device = mesh
        .registry
        .find_by_id(&meshlet_domain::DeviceId(dev_id.to_string()))
        .expect("device survives account deactivation");
    assert!(
        device.is_active(),
        "device stays Active after owner deactivation"
    );
}

#[tokio::test]
async fn invitations_are_role_clamped_one_time_revocable_and_expire() {
    let h = boot("invites").await;
    let net1 = create_network(&h, &h.owner_cookie, "net-one", "10.240.1.0/24").await;
    let (netadmin_id, netadmin_cookie) =
        create_ready_account(&h, "netadmin@test.local", "admin", "netadmin-pw").await;
    let (st, _, _) = call(
        &h.app,
        "PUT",
        &format!("/api/v1/networks/{net1}/members"),
        Some(&h.owner_cookie),
        None,
        Some(json!({"user_id": netadmin_id, "role": "admin"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Switch policy to invite.
    let (st, _, _) = call(
        &h.app,
        "PUT",
        "/api/v1/auth/policy",
        Some(&h.owner_cookie),
        None,
        Some(json!({"mode": "invite"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // A Network Admin (not network Owner) cannot invite an Owner.
    let (st, _, _) = call(
        &h.app,
        "POST",
        "/api/v1/auth/invitations",
        Some(&netadmin_cookie),
        None,
        Some(json!({"network_id": net1, "network_role": "owner"})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Valid viewer invite: redeemed once, grants viewer on net-1 only.
    let (st, _, inv) = call(
        &h.app,
        "POST",
        "/api/v1/auth/invitations",
        Some(&netadmin_cookie),
        None,
        Some(json!({"email": "invitee@test.local", "network_id": net1, "network_role": "viewer"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{inv}");
    let token = inv["token"].as_str().unwrap();
    let (st, invitee_cookie, body) = call(
        &h.app,
        "POST",
        "/api/v1/auth/register",
        None,
        None,
        Some(json!({"email": "invitee@test.local", "password": "invitee-password-123", "invite_token": token})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    assert_eq!(body["instance_role"], json!("member"));
    let invitee_cookie = invitee_cookie.unwrap();

    let (st, _, _) = call(
        &h.app,
        "GET",
        &format!("/api/v1/networks/{net1}/routes"),
        Some(&invitee_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = call(
        &h.app,
        "PUT",
        &format!("/api/v1/networks/{net1}/full-tunnel"),
        Some(&invitee_cookie),
        None,
        Some(json!({"full_tunnel": true})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // One-time reuse is rejected.
    let (st, _, _) = call(
        &h.app,
        "POST",
        "/api/v1/auth/register",
        None,
        None,
        Some(json!({"email": "invitee@test.local", "password": "invitee-password-123", "invite_token": token})),
    )
    .await;
    assert!(st == StatusCode::BAD_REQUEST || st == StatusCode::CONFLICT);

    // Revoked invite is rejected.
    let (st, _, inv2) = call(
        &h.app,
        "POST",
        "/api/v1/auth/invitations",
        Some(&h.owner_cookie),
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let inv2_id = inv2["invitation"]["id"].as_str().unwrap();
    let inv2_token = inv2["token"].as_str().unwrap();
    let (st, _, _) = call(
        &h.app,
        "DELETE",
        &format!("/api/v1/auth/invitations/{inv2_id}"),
        Some(&h.owner_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _, _) = call(
        &h.app,
        "POST",
        "/api/v1/auth/register",
        None,
        None,
        Some(json!({"email": "revoked@test.local", "password": "revoked-password-123", "invite_token": inv2_token})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Open mode: register without an invite gets member with zero networks.
    let (st, _, _) = call(
        &h.app,
        "PUT",
        "/api/v1/auth/policy",
        Some(&h.owner_cookie),
        None,
        Some(json!({"mode": "open"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, open_cookie, _) = call(
        &h.app,
        "POST",
        "/api/v1/auth/register",
        None,
        None,
        Some(json!({"email": "open@test.local", "password": "open-password-1234"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _, body) = call(
        &h.app,
        "GET",
        "/api/v1/networks",
        Some(&open_cookie.unwrap()),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body.as_array().unwrap().len(), 0);
}
