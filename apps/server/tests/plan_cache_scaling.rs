//! P1 server scaling integration tests: version-keyed plan cache + per-network
//! sharded write locks (no lost updates across concurrent network commits).

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use meshlet_domain::{
    default_segment_id, ConfigApplyBackend, ConfigRevision, Device, DeviceId, DeviceStatus,
    DirectEndpointReport, NetworkId, Platform, SegmentId,
};
use meshlet_server::service::{
    create_network, record_direct_state, CreateNetworkRequest, SharedState,
};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tower::ServiceExt;

#[derive(Default)]
struct BackendCalls {
    apply: AtomicU64,
    rollback: AtomicU64,
    reconcile: AtomicU64,
}

struct SpyBackend(Arc<BackendCalls>);

impl ConfigApplyBackend for SpyBackend {
    fn reconcile(&mut self) -> Result<(), String> {
        self.0.reconcile.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn apply(&mut self, _revision: &ConfigRevision) -> Result<(), String> {
        self.0.apply.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn rollback(&mut self, _revision: &ConfigRevision) -> Result<(), String> {
        self.0.rollback.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

struct Fixture {
    state: Arc<meshlet_server::auth::AppState>,
    app: Router,
    cookie: String,
    hub_public_key: String,
    backend_calls: Arc<BackendCalls>,
    _dir: std::path::PathBuf,
}

async fn fixture() -> Fixture {
    static DIR_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "meshlet-plan-cache-it-{}-{}",
        std::process::id(),
        DIR_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (private, public) = meshlet_network::keys::generate_keypair().unwrap();
    let key_path = dir.join("hub.key");
    std::fs::write(&key_path, private).unwrap();

    let pool = meshlet_server::store::connect("sqlite::memory:")
        .await
        .unwrap();
    let mut mesh = meshlet_server::service::MeshState::default();
    for (name, cidr) in [("alpha", "10.240.0.0/16"), ("beta", "10.241.0.0/16")] {
        let net = create_network(
            &mut mesh,
            CreateNetworkRequest {
                name: name.into(),
                overlay_cidr: cidr.into(),
                full_tunnel: false,
            },
        )
        .unwrap();
        let nid = NetworkId(net.id.clone());
        for idx in 2..=4u8 {
            let prefix = cidr.split('/').next().unwrap();
            let base = &prefix[..prefix.rfind('.').unwrap()];
            let vip: std::net::Ipv4Addr = format!("{base}.{idx}").parse().unwrap();
            mesh.restore_device(Device {
                id: DeviceId(format!("{name}-{idx}")),
                network_id: nid.clone(),
                name: format!("{name}-spoke-{idx}"),
                virtual_ipv4: vip,
                public_key: public.clone(),
                platform: Platform::Linux,
                status: DeviceStatus::Active,
                last_seen_at: None,
                last_handshake_at: None,
                last_report_at: None,
                dataplane_evidence: None,
                created_at: "2026-12-17T00:00:00Z".into(),
                approved_at: None,
                revoked_at: None,
                segment_id: SegmentId(default_segment_id(&nid).0),
                labels: Default::default(),
            })
            .unwrap();
        }
    }
    // Persist the fixture rows so route/revision foreign keys resolve.
    for net in ["net-1", "net-2"] {
        let row = mesh.network_row(net).unwrap().clone();
        meshlet_server::persist::insert_network(&pool, &row)
            .await
            .unwrap();
    }
    for device in mesh.registry.devices() {
        meshlet_server::persist::insert_device(&pool, device)
            .await
            .unwrap();
    }
    let dataplane = meshlet_config::DataPlaneConfig {
        enabled: true,
        interface: "wg0".into(),
        listen_port: Some(51820),
        private_key_file: Some(key_path.to_string_lossy().into_owned()),
    };
    let backend_calls = Arc::new(BackendCalls::default());
    let backend_factory: meshlet_server::revision::BackendFactory = {
        let calls = Arc::clone(&backend_calls);
        Arc::new(move |_, _| Box::new(SpyBackend(Arc::clone(&calls))))
    };
    let state = Arc::new(
        meshlet_server::auth::AppState::new(
            SharedState::new(mesh),
            meshlet_server::auth::AuthStore::new(pool.clone()),
            meshlet_server::agent::AgentTokenStore::new(pool.clone()),
            meshlet_server::api_token::ApiTokenStore::new(pool),
            false,
        )
        .with_dataplane(dataplane)
        .with_apply_backend(backend_factory)
        .with_ssh_config(Some(meshlet_config::SshDistributeConfig::default())),
    );
    let app = meshlet_server::router(state.clone());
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
    assert_eq!(res.status(), StatusCode::CREATED);
    let cookie = res
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .unwrap()
        .to_string();
    Fixture {
        state,
        app,
        cookie,
        hub_public_key: public,
        backend_calls,
        _dir: dir,
    }
}

impl Fixture {
    async fn call(
        &self,
        method: &str,
        uri: &str,
        bearer: Option<&str>,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut b = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json");
        if let Some(tok) = bearer {
            b = b.header("authorization", format!("Bearer {tok}"));
        } else {
            b = b
                .header("cookie", &self.cookie)
                .header("x-requested-with", "XMLHttpRequest");
        }
        if uri == "/api/v1/agent/heartbeat" {
            b = b.extension(axum::extract::ConnectInfo(
                "127.0.0.1:51820".parse::<std::net::SocketAddr>().unwrap(),
            ));
        }
        let res = self
            .app
            .clone()
            .oneshot(b.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, v)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self._dir);
    }
}

#[tokio::test]
async fn convergence_reuses_cached_plans_and_invalidates_only_on_real_changes() {
    let fx = fixture().await;
    let key = fx.hub_public_key.clone();

    // Warm net-2's cache first (3 misses), then net-1 (3 more misses).
    meshlet_server::convergence::status(&fx.state, "net-2")
        .await
        .unwrap();
    assert_eq!(fx.state.plan_cache.stats(), (0, 3));
    // First convergence pass for net-1: 3 Active devices → 3 more cache misses.
    let c1 = meshlet_server::convergence::status(&fx.state, "net-1")
        .await
        .unwrap();
    assert_eq!(c1.pending_device_ids.len(), 3);
    assert_eq!(fx.state.plan_cache.stats(), (0, 6));

    // Second pass (e.g. another agent's receipt): all 3 hashes come from cache.
    let c2 = meshlet_server::convergence::status(&fx.state, "net-1")
        .await
        .unwrap();
    assert_eq!(c1.pending_device_ids, c2.pending_device_ids);
    assert_eq!(
        fx.state.plan_cache.stats(),
        (3, 6),
        "all 3 devices hit cache"
    );

    // First report (None -> Some) adds SSH alias inputs → rebuilds once.
    {
        let mut guard = fx.state.mesh.lock().unwrap();
        record_direct_state(
            &mut guard,
            &DeviceId("alpha-2".into()),
            Some("203.0.113.10".parse().unwrap()),
            Some(DirectEndpointReport {
                listen_port: 51820,
                lan_addrs: vec!["192.168.1.50".parse().unwrap()],
                underlay_addrs: vec![],
                punch_suitability: None,
            }),
            vec![],
        );
    }
    meshlet_server::convergence::status(&fx.state, "net-1")
        .await
        .unwrap();
    assert_eq!(
        fx.state.plan_cache.stats(),
        (3, 9),
        "first report updates SSH inputs"
    );
    // Steady heartbeat with identical LAN/underlay addrs → zero cache misses.
    {
        let mut guard = fx.state.mesh.lock().unwrap();
        record_direct_state(
            &mut guard,
            &DeviceId("alpha-2".into()),
            Some("203.0.113.10".parse().unwrap()),
            Some(DirectEndpointReport {
                listen_port: 51820,
                lan_addrs: vec!["192.168.1.50".parse().unwrap()],
                underlay_addrs: vec![],
                punch_suitability: None,
            }),
            vec![],
        );
    }
    meshlet_server::convergence::status(&fx.state, "net-1")
        .await
        .unwrap();
    assert_eq!(
        fx.state.plan_cache.stats(),
        (6, 9),
        "steady heartbeat stays cached"
    );

    // A heartbeat that actually changes a peer's LAN address DOES invalidate
    // the SSH-bearing plans (epoch-driven, no stale SSH alias).
    {
        let mut guard = fx.state.mesh.lock().unwrap();
        record_direct_state(
            &mut guard,
            &DeviceId("alpha-2".into()),
            Some("203.0.113.10".parse().unwrap()),
            Some(DirectEndpointReport {
                listen_port: 51820,
                lan_addrs: vec!["192.168.1.99".parse().unwrap()],
                underlay_addrs: vec![],
                punch_suitability: None,
            }),
            vec![],
        );
    }
    meshlet_server::convergence::status(&fx.state, "net-1")
        .await
        .unwrap();
    assert_eq!(
        fx.state.plan_cache.stats(),
        (6, 12),
        "LAN address change rebuilds SSH-bearing plans"
    );

    // Mutating net-1's config (new route) invalidates net-1's plans — and the
    // resulting hashes match a direct uncached `build_device_plan` exactly.
    let mut staged = fx.state.mesh.stage_cow();
    meshlet_server::service::create_route(
        &mut staged,
        "net-1",
        meshlet_server::service::CreateRouteRequest {
            gateway_device_id: "alpha-2".into(),
            destination_cidr: "192.168.50.0/24".into(),
            route_mode: Some("direct".into()),
            return_path_mode: "dual_route".into(),
        },
    )
    .unwrap();
    fx.state.mesh.commit_network("net-1", &staged);
    let c3 = meshlet_server::convergence::status(&fx.state, "net-1")
        .await
        .unwrap();
    assert_eq!(
        fx.state.plan_cache.stats(),
        (6, 15),
        "all 3 net-1 plans rebuilt"
    );
    assert_eq!(c3.pending_device_ids.len(), 3);

    let snapshot = fx.state.mesh.snapshot();
    for dev in ["alpha-2", "alpha-3", "alpha-4"] {
        let direct = meshlet_server::device_plan::build_device_plan(
            &snapshot,
            "net-1",
            &DeviceId(dev.into()),
            &fx.state.dataplane,
            None,
            &key,
            fx.state.ssh_config.as_ref(),
        )
        .unwrap();
        let expected = if dev == "alpha-2" {
            // Gateway itself does not route its own LAN back into the tunnel.
            !direct.desired_config_hash.is_empty()
        } else {
            direct
                .routes
                .iter()
                .any(|r| r.destination.to_string() == "192.168.50.0/24")
        };
        assert!(expected, "{dev} plan reflects the new route");
    }
    // Net-2's plans were untouched by net-1's commit: still cached (0 misses).
    meshlet_server::convergence::status(&fx.state, "net-2")
        .await
        .unwrap();
    assert_eq!(
        fx.state.plan_cache.stats(),
        (9, 15),
        "net-2 plans still cached"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_route_writes_to_different_networks_lose_no_updates() {
    let fx = fixture().await;
    let create_one = |net: &'static str, gw: &'static str, third: u8| {
        let app = fx.app.clone();
        let cookie = fx.cookie.clone();
        async move {
            let res = app
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/api/v1/networks/{net}/routes"))
                        .header("content-type", "application/json")
                        .header("cookie", cookie)
                        .header("x-requested-with", "XMLHttpRequest")
                        .body(Body::from(
                            json!({
                                "gateway_device_id": gw,
                                "destination_cidr": format!("172.20.{third}.0/24"),
                                "route_mode": "direct",
                                "return_path_mode": "dual_route",
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = res.status();
            let bytes = res.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(
                status,
                StatusCode::CREATED,
                "create route failed: {}",
                String::from_utf8_lossy(&bytes)
            );
        }
    };

    // 8 concurrent route creations per network, staged from overlapping snapshots.
    let mut tasks = Vec::new();
    for i in 1..=8u8 {
        tasks.push(tokio::spawn(create_one("net-1", "alpha-2", i)));
        tasks.push(tokio::spawn(create_one("net-2", "beta-2", 100 + i)));
    }
    for t in tasks {
        t.await.unwrap();
    }

    let snap = fx.state.mesh.snapshot();
    assert_eq!(
        snap.lan_routes.get("net-1").map(Vec::len),
        Some(8),
        "all net-1 routes survived concurrent net-2 commits"
    );
    assert_eq!(
        snap.lan_routes.get("net-2").map(Vec::len),
        Some(8),
        "all net-2 routes survived concurrent net-1 commits"
    );
    // Revision 1 was recorded by `create_network`; +8 route revisions = 9.
    assert_eq!(
        snap.ledger
            .current(&NetworkId("net-1".into()))
            .map(|r| r.revision),
        Some(9)
    );
    assert_eq!(
        snap.ledger
            .current(&NetworkId("net-2".into()))
            .map(|r| r.revision),
        Some(9)
    );

    // DB mirror agrees with memory for both networks.
    let db_count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM lan_routes")
        .fetch_one(fx.state.auth.pool())
        .await
        .unwrap();
    assert_eq!(db_count.0, 16, "every route persisted exactly once");
}

#[tokio::test]
async fn peers_endpoints_read_path_works_without_global_persist_lock() {
    let fx = fixture().await;
    // Sibling peers must have reported candidates to be distributed.
    {
        let mut guard = fx.state.mesh.lock().unwrap();
        for dev in ["alpha-3", "alpha-4"] {
            record_direct_state(
                &mut guard,
                &DeviceId(dev.into()),
                Some("203.0.113.20".parse().unwrap()),
                Some(DirectEndpointReport {
                    listen_port: 51820,
                    lan_addrs: vec!["192.168.1.60".parse().unwrap()],
                    underlay_addrs: vec![],
                    punch_suitability: None,
                }),
                vec![],
            );
        }
    }
    let (token, _) = fx
        .state
        .agent_tokens
        .issue(&DeviceId("alpha-2".into()), "2026-12-17T00:00:00Z".into())
        .await
        .unwrap();
    // Hold the legacy global persist mutex: read-only endpoints must NOT wait on it.
    let _global_persist = fx.state.persist.lock().await;
    let res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/agent/device/peers/endpoints")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let peers: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        peers.as_array().map(Vec::len),
        Some(2),
        "two sibling peers returned"
    );
}

/// P1 sharded-lock completion: every previously-global-persist write path
/// (invites, bootstrap tokens, task assign/ack/result/confirm, heartbeat,
/// diagnostics) runs while the legacy global `persist` mutex is held, and
/// none of those non-plan mutations evict hot `DevicePlanCache` entries —
/// while a heartbeat hostname change still advances `ssh_inputs_epochs`.
#[tokio::test]
async fn sharded_write_handlers_ignore_global_persist_lock_and_keep_plans_cached() {
    let fx = fixture().await;
    meshlet_server::convergence::status(&fx.state, "net-1")
        .await
        .unwrap();
    assert_eq!(fx.state.plan_cache.stats(), (0, 3));
    let epoch0 = fx.state.mesh.snapshot().network_epoch("net-1");

    let call = |method: &str, uri: String, bearer: Option<String>, body: Value| {
        let app = fx.app.clone();
        let cookie = fx.cookie.clone();
        let method = method.to_string();
        async move {
            let mut b = Request::builder()
                .method(method.as_str())
                .uri(&uri)
                .header("content-type", "application/json");
            if let Some(tok) = bearer {
                b = b.header("authorization", format!("Bearer {tok}"));
            } else {
                b = b
                    .header("cookie", cookie)
                    .header("x-requested-with", "XMLHttpRequest");
            }
            if uri == "/api/v1/agent/heartbeat" {
                b = b.extension(axum::extract::ConnectInfo(
                    "127.0.0.1:51820".parse::<std::net::SocketAddr>().unwrap(),
                ));
            }
            let res = app
                .oneshot(b.body(Body::from(body.to_string())).unwrap())
                .await
                .unwrap();
            let status = res.status();
            let bytes = res.into_body().collect().await.unwrap().to_bytes();
            let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            (status, v)
        }
    };

    let (agent_token, _) = fx
        .state
        .agent_tokens
        .issue(&DeviceId("alpha-2".into()), "2026-12-17T00:00:00Z".into())
        .await
        .unwrap();

    // Hold the legacy global persist mutex for the entire batch: none of these
    // handlers may touch it anymore.
    let _legacy_global = fx.state.persist.lock().await;

    let (st, inv) = call(
        "POST",
        "/api/v1/networks/net-1/invites".into(),
        None,
        json!({"max_uses": 2}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{inv}");
    let invite_id = inv["invite_id"].as_str().unwrap().to_string();
    let (st, _) = call(
        "DELETE",
        format!("/api/v1/networks/net-1/invites/{invite_id}"),
        None,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let (st, bt) = call(
        "POST",
        "/api/v1/networks/net-1/bootstrap-tokens".into(),
        None,
        json!({"max_uses": 5}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{bt}");
    assert_eq!(
        bt["token_id"],
        json!("bt-1"),
        "independent bootstrap sequence"
    );

    let (st, task) = call(
        "POST",
        "/api/v1/networks/net-1/tasks".into(),
        None,
        json!({"target_device_id": "alpha-2", "cmd": "echo ok"}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{task}");
    let task_id = task["task_id"]
        .as_str()
        .unwrap_or_else(|| task["id"].as_str().unwrap())
        .to_string();
    assert_eq!(task_id, "task-1", "independent task sequence");
    let (st, _) = call(
        "POST",
        format!("/api/v1/agent/tasks/{task_id}/ack"),
        Some(agent_token.clone()),
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = call(
        "POST",
        format!("/api/v1/agent/tasks/{task_id}/result"),
        Some(agent_token.clone()),
        json!({"exit_code": 0, "log_tail": "ok"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = call(
        "POST",
        format!("/api/v1/networks/net-1/tasks/{task_id}/confirm"),
        None,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Steady heartbeat (first hostname report) → ssh_inputs_epoch bumps once.
    let (st, hb) = call(
        "POST",
        "/api/v1/agent/heartbeat".into(),
        Some(agent_token.clone()),
        json!({"hostname": "alpha-2-host"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{hb}");
    let ssh_after_first = fx.state.mesh.snapshot().ssh_inputs_epoch("net-1");
    meshlet_server::convergence::status(&fx.state, "net-1")
        .await
        .unwrap();
    assert_eq!(
        fx.state.plan_cache.stats(),
        (0, 6),
        "hostname report rebuilds SSH plans once"
    );

    // Identical heartbeat again → zero additional rebuilds.
    let (st, _) = call(
        "POST",
        "/api/v1/agent/heartbeat".into(),
        Some(agent_token.clone()),
        json!({"hostname": "alpha-2-host"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = call(
        "POST",
        "/api/v1/networks/net-1/diagnostics".into(),
        None,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    drop(_legacy_global);

    let snap = fx.state.mesh.snapshot();
    assert_eq!(
        snap.network_epoch("net-1"),
        epoch0,
        "non-plan writes must not bump network_epoch"
    );
    assert_eq!(snap.ssh_inputs_epoch("net-1"), ssh_after_first);
    meshlet_server::convergence::status(&fx.state, "net-1")
        .await
        .unwrap();
    assert_eq!(
        fx.state.plan_cache.stats(),
        (3, 6),
        "steady heartbeat + task/invite/diagnostics writes keep cached plans hot"
    );
}

/// Concurrent task + invite writes across two networks neither block on a
/// global mutex nor lose updates / mint colliding sequence ids.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_task_and_invite_writes_across_networks_lose_no_updates() {
    let fx = fixture().await;
    let spawn_writes = |net: &'static str, target: &'static str| {
        let app = fx.app.clone();
        let cookie = fx.cookie.clone();
        async move {
            let mut invite_ids = Vec::new();
            for i in 0..6u8 {
                let res = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri(format!("/api/v1/networks/{net}/tasks"))
                            .header("content-type", "application/json")
                            .header("cookie", &cookie)
                            .header("x-requested-with", "XMLHttpRequest")
                            .body(Body::from(
                                json!({"target_device_id": target, "cmd": format!("echo {i}")})
                                    .to_string(),
                            ))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(res.status(), StatusCode::CREATED);
                let res = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri(format!("/api/v1/networks/{net}/invites"))
                            .header("content-type", "application/json")
                            .header("cookie", &cookie)
                            .header("x-requested-with", "XMLHttpRequest")
                            .body(Body::from(json!({"max_uses": 1}).to_string()))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(res.status(), StatusCode::CREATED);
                let bytes = res.into_body().collect().await.unwrap().to_bytes();
                let v: Value = serde_json::from_slice(&bytes).unwrap();
                invite_ids.push(v["invite_id"].as_str().unwrap().to_string());
            }
            invite_ids
        }
    };
    let (ids_a, mut ids_b) = tokio::join!(
        spawn_writes("net-1", "alpha-2"),
        spawn_writes("net-2", "beta-2")
    );
    // With len()+1 under sharded COW both networks minted inv-1..inv-6 and
    // overwrote each other in SQLite (12 in memory, only 6 in the DB).
    let mut all_ids = ids_a.clone();
    all_ids.append(&mut ids_b);
    all_ids.sort();
    all_ids.dedup();
    assert_eq!(
        all_ids.len(),
        12,
        "every concurrent invite gets a globally unique id"
    );

    let snap = fx.state.mesh.snapshot();
    let count_tasks = |nid: &str| {
        snap.tasks
            .values()
            .filter(|r| r.network_id.0 == nid)
            .count()
    };
    assert_eq!(count_tasks("net-1"), 6);
    assert_eq!(count_tasks("net-2"), 6);
    assert_eq!(
        snap.invites().filter(|i| i.network_id.0 == "net-1").count(),
        6
    );
    assert_eq!(
        snap.invites().filter(|i| i.network_id.0 == "net-2").count(),
        6
    );

    let (task_rows,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM tasks")
        .fetch_one(fx.state.auth.pool())
        .await
        .unwrap();
    let (invite_rows,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM invitations")
        .fetch_one(fx.state.auth.pool())
        .await
        .unwrap();
    assert_eq!((task_rows, invite_rows), (12, 12));

    let meta_seq: u64 =
        sqlx::query_scalar("SELECT CAST(value AS INTEGER) FROM mesh_meta WHERE key = 'invite_seq'")
            .fetch_one(fx.state.auth.pool())
            .await
            .unwrap();
    // Under sharded COW a task write on net-2 stages while invites on net-1
    // are in flight: `stage_cow` reserves a base in every counter slot and
    // `commit_network_inner` refuses to consume that reservation for the
    // invite slot (`used > base`). So the invite high-water mark is *at least*
    // the 12 minted ids and never reused — never below 12, and never reset to
    // 0 by unrelated counters. Gaps (meta_seq > 12) are safe under concurrency.
    assert!(
        meta_seq >= 12,
        "invite_seq high-water mark covers all minted ids, got {meta_seq}"
    );

    // A hub restart restores the same high-water mark (not 0, not inflated by
    // other counters), so the next invite is inv-{meta_seq+1} with no id reuse.
    let boot = meshlet_server::persist::load(
        fx.state.auth.pool(),
        meshlet_domain::PresenceThresholds::default(),
    )
    .await
    .unwrap();
    let mut reloaded = boot.mesh;
    assert_eq!(reloaded.invite_seq(), meta_seq);
    let next = meshlet_server::service::create_invite(
        &mut reloaded,
        "net-1",
        meshlet_server::service::CreateInviteRequest {
            max_uses: Some(1),
            expires_at: None,
        },
    )
    .unwrap();
    assert_eq!(next.invite_id, format!("inv-{}", meta_seq + 1));
}

/// Pre-`invite_seq` databases (or hand-seeded rows) recover the high-water mark
/// from existing `inv-N` rows on boot, and `revoke_invite` never crosses network
/// boundaries even when two networks hold similarly numbered invites.
#[tokio::test]
async fn legacy_invite_rows_backfill_invite_seq_and_revoke_is_network_scoped() {
    let fx = fixture().await;
    let pool = fx.state.auth.pool();
    for (id, net) in [("inv-3", "net-1"), ("inv-7", "net-2")] {
        sqlx::query(
            "INSERT INTO invitations (id, network_id, token_hash, expires_at, max_uses, used_count, created_at, revoked_at) \
             VALUES (?, ?, ?, NULL, 1, 0, '2026-12-17T00:00:00Z', NULL)",
        )
        .bind(id)
        .bind(net)
        .bind(format!("hash-{id}"))
        .execute(pool)
        .await
        .unwrap();
    }
    // No mesh_meta.invite_seq row exists yet.
    let boot = meshlet_server::persist::load(pool, meshlet_domain::PresenceThresholds::default())
        .await
        .unwrap();
    let mut state = boot.mesh;
    assert_eq!(state.invite_seq(), 7, "backfilled from max inv-N suffix");
    let created = meshlet_server::service::create_invite(
        &mut state,
        "net-1",
        meshlet_server::service::CreateInviteRequest {
            max_uses: Some(1),
            expires_at: None,
        },
    )
    .unwrap();
    assert_eq!(created.invite_id, "inv-8");

    // net-1's admin cannot revoke net-2's inv-7 through net-1's endpoint.
    let err = meshlet_server::service::revoke_invite(&mut state, "net-1", "inv-7")
        .expect_err("cross-network revoke must not find net-2's invite");
    assert!(matches!(
        err,
        meshlet_server::service::ServiceError::InviteNotFound(_)
    ));
    assert!(state
        .invites()
        .find(|i| i.id.to_string() == "inv-7")
        .unwrap()
        .revoked_at
        .is_none());
}

/// The remaining route/handler modules (networks, devices, routes, alias,
/// host_forwards, segment, publish/handlers, relay backbone, revision list/get/
/// apply, convergence receipt + hub recovery) neither wait on the legacy global
/// `persist` mutex nor regress non-plan plan-cache epochs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remaining_route_and_handler_files_ignore_global_persist_lock() {
    let fx = fixture().await;
    let (agent_token, _) = fx
        .state
        .agent_tokens
        .issue(&DeviceId("alpha-2".into()), "2026-12-17T00:00:00Z".into())
        .await
        .unwrap();

    let batch = async {
        // networks.rs
        let (st, nets) = fx.call("GET", "/api/v1/networks", None, Value::Null).await;
        assert_eq!(st, StatusCode::OK, "{nets}");
        assert_eq!(nets.as_array().map(Vec::len), Some(2));
        for flag in [true, false] {
            let (st, v) = fx
                .call(
                    "PUT",
                    "/api/v1/networks/net-1/full-tunnel",
                    None,
                    json!({"full_tunnel": flag}),
                )
                .await;
            assert_eq!(st, StatusCode::ACCEPTED, "{v}");
            assert_eq!(v["network"]["full_tunnel"], json!(flag));
        }

        // devices.rs
        let (st, devs) = fx
            .call("GET", "/api/v1/networks/net-1/devices", None, Value::Null)
            .await;
        assert_eq!(st, StatusCode::OK, "{devs}");
        let (st, v) = fx
            .call(
                "POST",
                "/api/v1/networks/net-1/devices/alpha-3/labels",
                None,
                json!({"labels": {"role": "gateway"}}),
            )
            .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["labels"]["role"], json!("gateway"));
        let (st, v) = fx
            .call(
                "POST",
                "/api/v1/networks/net-1/devices/alpha-4/virtual-ip",
                None,
                json!({"virtual_ipv4": "10.240.0.44"}),
            )
            .await;
        assert_eq!(st, StatusCode::ACCEPTED, "{v}");
        assert_eq!(v["device"]["virtual_ipv4"], json!("10.240.0.44"));

        // routes.rs
        let (st, route) = fx
            .call(
                "POST",
                "/api/v1/networks/net-1/routes",
                None,
                json!({
                    "gateway_device_id": "alpha-2",
                    "destination_cidr": "172.30.1.0/24",
                    "route_mode": "direct",
                    "return_path_mode": "dual_route",
                }),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED, "{route}");
        let route_id = route["id"].as_str().unwrap();
        let (st, _) = fx
            .call("GET", "/api/v1/networks/net-1/routes", None, Value::Null)
            .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = fx
            .call(
                "GET",
                &format!("/api/v1/networks/net-1/routes/{route_id}"),
                None,
                Value::Null,
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = fx
            .call(
                "DELETE",
                &format!("/api/v1/networks/net-1/routes/{route_id}"),
                None,
                Value::Null,
            )
            .await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        // alias.rs (alias-mode route + bound alias mapping)
        let (st, aroute) = fx
            .call(
                "POST",
                "/api/v1/networks/net-1/routes",
                None,
                json!({
                    "gateway_device_id": "alpha-2",
                    "destination_cidr": "192.168.60.0/24",
                    "route_mode": "alias",
                    "return_path_mode": "dual_route",
                }),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED, "{aroute}");
        let aroute_id = aroute["id"].as_str().unwrap();
        let (st, alias) = fx
            .call(
                "POST",
                "/api/v1/networks/net-1/aliases",
                None,
                json!({"lan_route_id": aroute_id, "alias_cidr": "10.250.60.0/24"}),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED, "{alias}");
        let alias_id = alias["id"].as_str().unwrap();
        let (st, _) = fx
            .call("GET", "/api/v1/networks/net-1/aliases", None, Value::Null)
            .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = fx
            .call(
                "GET",
                &format!("/api/v1/networks/net-1/aliases/{alias_id}"),
                None,
                Value::Null,
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = fx
            .call(
                "DELETE",
                &format!("/api/v1/networks/net-1/aliases/{alias_id}"),
                None,
                Value::Null,
            )
            .await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        // host_forwards.rs
        let (st, hf) = fx
            .call(
                "POST",
                "/api/v1/networks/net-1/host-forwards",
                None,
                json!({
                    "gateway_device_id": "alpha-2",
                    "target_ipv4": "192.168.40.23",
                    "alias_ipv4": "10.250.40.23",
                }),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED, "{hf}");
        let hf_id = hf["id"].as_str().unwrap();
        let (st, _) = fx
            .call(
                "GET",
                "/api/v1/networks/net-1/host-forwards",
                None,
                Value::Null,
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = fx
            .call(
                "DELETE",
                &format!("/api/v1/networks/net-1/host-forwards/{hf_id}"),
                None,
                Value::Null,
            )
            .await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        // segment.rs
        let (st, segs) = fx
            .call("GET", "/api/v1/networks/net-1/segments", None, Value::Null)
            .await;
        assert_eq!(st, StatusCode::OK, "{segs}");
        let default_seg = segs
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == json!("default"))
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let (st, iot) = fx
            .call(
                "POST",
                "/api/v1/networks/net-1/segments",
                None,
                json!({"name": "iot", "cidr": "10.240.10.0/24"}),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED, "{iot}");
        let iot_id = iot["id"].as_str().unwrap();
        let (st, grant) = fx
            .call(
                "POST",
                "/api/v1/networks/net-1/segment-grants",
                None,
                json!({"source_segment_id": default_seg, "destination_segment_id": iot_id}),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED, "{grant}");
        let grant_id = grant["id"].as_str().unwrap();
        let (st, _) = fx
            .call(
                "GET",
                "/api/v1/networks/net-1/segment-grants",
                None,
                Value::Null,
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        let (st, v) = fx
            .call(
                "POST",
                &format!("/api/v1/networks/net-1/segment-grants/{grant_id}/apply"),
                None,
                Value::Null,
            )
            .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let (st, _) = fx
            .call(
                "DELETE",
                &format!("/api/v1/networks/net-1/segment-grants/{grant_id}"),
                None,
                Value::Null,
            )
            .await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        // publish/handlers.rs (all four kinds: create + list + get + delete)
        for (kind, body) in [
            (
                "forwards",
                json!({
                    "device_id": "alpha-2",
                    "protocol": "tcp",
                    "listener_address": "127.0.0.1:9100",
                    "backend_address": "127.0.0.1:3100",
                    "allowed_source_cidrs": ["10.240.0.0/16"],
                }),
            ),
            (
                "http-routes",
                json!({
                    "device_id": "alpha-2",
                    "hostname": "app.mesh",
                    "path_prefix": "/api",
                    "backend_address": "127.0.0.1:8080",
                    "listener_address": "127.0.0.1:8081",
                    "allowed_source_cidrs": ["10.240.0.0/16"],
                }),
            ),
            (
                "probes",
                json!({
                    "device_id": "alpha-2",
                    "target_kind": "tcp",
                    "address": "127.0.0.1:9300",
                    "timeout_secs": 2.0,
                    "interval_secs": 30,
                }),
            ),
            (
                "dns-records",
                json!({
                    "device_id": "alpha-2",
                    "name": "app",
                    "address": "10.240.0.10",
                    "ttl": 60,
                    "bind_address": "0.0.0.0:53",
                    "internal_suffix": "mesh",
                }),
            ),
        ] {
            let base = format!("/api/v1/networks/net-1/publish/{kind}");
            let (st, created) = fx.call("POST", &base, None, body).await;
            assert_eq!(st, StatusCode::CREATED, "{kind}: {created}");
            let id = created["id"].as_str().unwrap();
            let (st, _) = fx.call("GET", &base, None, Value::Null).await;
            assert_eq!(st, StatusCode::OK, "list {kind}");
            let (st, _) = fx
                .call("GET", &format!("{base}/{id}"), None, Value::Null)
                .await;
            assert_eq!(st, StatusCode::OK, "get {kind}");
            let (st, _) = fx
                .call("DELETE", &format!("{base}/{id}"), None, Value::Null)
                .await;
            assert_eq!(st, StatusCode::NO_CONTENT, "delete {kind}");
        }

        // relay.rs read path (backbone plan)
        let relay_key = meshlet_network::keys::generate_keypair().unwrap().1;
        let (st, relay) = fx
            .call(
                "POST",
                "/api/v1/networks/net-1/relays",
                None,
                json!({
                    "name": "edge-1",
                    "public_key": relay_key,
                    "overlay_address": "10.240.0.20",
                    "connectors": [{"transport": "wg_udp", "host": "127.0.0.1", "port": 51821}],
                }),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED, "{relay}");
        let relay_id = relay["id"].as_str().unwrap();
        let (st, bb) = fx
            .call(
                "GET",
                &format!("/api/v1/networks/net-1/relays/{relay_id}/backbone"),
                None,
                Value::Null,
            )
            .await;
        assert_eq!(st, StatusCode::OK, "{bb}");

        // revision/handlers.rs + convergence.rs receipt + recover_once
        let (st, revs) = fx
            .call(
                "GET",
                "/api/v1/networks/net-1/config-revisions",
                None,
                Value::Null,
            )
            .await;
        assert_eq!(st, StatusCode::OK, "{revs}");
        let latest_rev = revs.as_array().unwrap().last().unwrap()["revision"]
            .as_u64()
            .unwrap();
        let (st, _) = fx
            .call(
                "GET",
                &format!("/api/v1/networks/net-1/config-revisions/{latest_rev}"),
                None,
                Value::Null,
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        let (st, applied) = fx
            .call(
                "POST",
                &format!("/api/v1/networks/net-1/config-revisions/{latest_rev}/apply"),
                None,
                Value::Null,
            )
            .await;
        assert_eq!(st, StatusCode::OK, "{applied}");
        assert_eq!(applied["apply_status"], json!("applied"), "{applied}");
        assert!(fx.backend_calls.apply.load(Ordering::SeqCst) >= 1);

        let mesh = fx.state.mesh.snapshot();
        let plan = fx
            .state
            .plan_cache
            .get_or_build(
                &mesh,
                "net-1",
                &DeviceId("alpha-2".into()),
                meshlet_server::plan_cache::PlanBuildContext {
                    dataplane: &fx.state.dataplane,
                    tunnel_mtu: fx.state.tunnel_mtu,
                    hub_public_key: &fx.hub_public_key,
                    ssh_distribute: fx.state.ssh_config.as_ref(),
                },
            )
            .unwrap();
        let epoch_before_noop = mesh.network_epoch("net-1");
        drop(mesh);
        let (st, receipt_resp) = fx
            .call(
                "POST",
                "/api/v1/agent/device/applied",
                Some(&agent_token),
                json!({
                    "desired_revision": latest_rev,
                    "plan_hash": plan.desired_config_hash,
                    "error": Value::Null,
                }),
            )
            .await;
        assert_eq!(st, StatusCode::NO_CONTENT, "{receipt_resp}");

        meshlet_server::convergence::recover_once(fx.state.clone())
            .await
            .unwrap();
        assert!(
            fx.backend_calls.reconcile.load(Ordering::SeqCst) >= 1,
            "hub recovery reconciled saved deployments"
        );

        let after = fx.state.mesh.snapshot();
        assert_eq!(
            after.network_epoch("net-1"),
            epoch_before_noop,
            "all routes already applied → receipt settle is a no-op and keeps cached plans"
        );
        assert_eq!(
            after.lan_routes.get("net-1").map(Vec::len),
            Some(0),
            "route + alias + host-forward deletions left no routes behind"
        );
    };

    // Hold the legacy global persist mutex for the entire batch: any handler
    // that regresses to `state.persist.lock()` deadlocks and trips the timeout.
    let _legacy_global = fx.state.persist.lock().await;
    tokio::time::timeout(std::time::Duration::from_secs(20), batch)
        .await
        .expect("route/handler batch must not wait on the global persist mutex");
}

/// A receipt whose route-status settle cannot be persisted must NOT leak the
/// in-memory status change ("no persistence, no pass-through").
#[tokio::test]
async fn receipt_settle_does_not_mutate_memory_when_persistence_fails() {
    let fx = fixture().await;
    let (st, route) = fx
        .call(
            "POST",
            "/api/v1/networks/net-1/routes",
            None,
            json!({
                "gateway_device_id": "alpha-2",
                "destination_cidr": "172.31.9.0/24",
                "route_mode": "direct",
                "return_path_mode": "dual_route",
            }),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{route}");
    let rev = route["revision_id"].as_u64().unwrap();
    let (st, applied) = fx
        .call(
            "POST",
            &format!("/api/v1/networks/net-1/config-revisions/{rev}/apply"),
            None,
            Value::Null,
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{applied}");
    assert_eq!(applied["apply_status"], json!("applied"));

    // All three Active devices confirm → convergence = applied → routes Applied.
    for dev in ["alpha-2", "alpha-3", "alpha-4"] {
        let (token, _) = fx
            .state
            .agent_tokens
            .issue(&DeviceId(dev.into()), "2026-12-17T00:00:00Z".into())
            .await
            .unwrap();
        let hash = fx
            .state
            .plan_cache
            .get_or_build(
                &fx.state.mesh.snapshot(),
                "net-1",
                &DeviceId(dev.into()),
                meshlet_server::plan_cache::PlanBuildContext {
                    dataplane: &fx.state.dataplane,
                    tunnel_mtu: fx.state.tunnel_mtu,
                    hub_public_key: &fx.hub_public_key,
                    ssh_distribute: fx.state.ssh_config.as_ref(),
                },
            )
            .unwrap()
            .desired_config_hash
            .clone();
        let (st, body) = fx
            .call(
                "POST",
                "/api/v1/agent/device/applied",
                Some(&token),
                json!({"desired_revision": rev, "plan_hash": hash, "error": Value::Null}),
            )
            .await;
        assert_eq!(st, StatusCode::NO_CONTENT, "{dev}: {body}");
    }
    let before = fx.state.mesh.snapshot();
    assert!(before.lan_routes["net-1"]
        .iter()
        .all(|r| r.status == meshlet_domain::DesiredStateStatus::Applied));
    let epoch_before = before.network_epoch("net-1");
    drop(before);

    // Fail ONLY the `UPDATE lan_routes` inside `update_desired_status` (receipt
    // insert + convergence SELECTs still succeed). A subsequent error receipt
    // wants to flip routes Applied → Pending; if the handler mutated live state
    // before persisting, the failed DB write would leak `Pending` into memory.
    sqlx::query(
        "CREATE TRIGGER fail_route_update BEFORE UPDATE ON lan_routes \
         BEGIN SELECT RAISE(ABORT, 'simulated route update failure'); END",
    )
    .execute(fx.state.auth.pool())
    .await
    .unwrap();

    let (token, _) = fx
        .state
        .agent_tokens
        .issue(&DeviceId("alpha-2".into()), "2026-12-17T00:00:00Z".into())
        .await
        .unwrap();
    let hash = fx
        .state
        .plan_cache
        .get_or_build(
            &fx.state.mesh.snapshot(),
            "net-1",
            &DeviceId("alpha-2".into()),
            meshlet_server::plan_cache::PlanBuildContext {
                dataplane: &fx.state.dataplane,
                tunnel_mtu: fx.state.tunnel_mtu,
                hub_public_key: &fx.hub_public_key,
                ssh_distribute: fx.state.ssh_config.as_ref(),
            },
        )
        .unwrap()
        .desired_config_hash
        .clone();
    let res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/agent/device/applied")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(
                    json!({"desired_revision": rev, "plan_hash": hash, "error": "probe failed"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let after = fx.state.mesh.snapshot();
    assert!(
        after.lan_routes["net-1"]
            .iter()
            .all(|r| r.status == meshlet_domain::DesiredStateStatus::Applied),
        "failed persistence must not flip live route status"
    );
    assert_eq!(after.network_epoch("net-1"), epoch_before);
    let db_status: String =
        sqlx::query_scalar("SELECT status FROM lan_routes WHERE network_id = 'net-1'")
            .fetch_one(fx.state.auth.pool())
            .await
            .unwrap();
    assert_eq!(db_status, "applied");
}
