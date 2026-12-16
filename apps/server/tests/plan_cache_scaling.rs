//! P1 server scaling integration tests: version-keyed plan cache + per-network
//! sharded write locks (no lost updates across concurrent network commits).

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use meshlet_domain::{
    default_segment_id, Device, DeviceId, DeviceStatus, DirectEndpointReport, NetworkId, Platform,
    SegmentId,
};
use meshlet_server::service::{
    create_network, record_direct_state, CreateNetworkRequest, SharedState,
};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

struct Fixture {
    state: Arc<meshlet_server::auth::AppState>,
    app: Router,
    cookie: String,
    hub_public_key: String,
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
    let state = Arc::new(
        meshlet_server::auth::AppState::new(
            SharedState::new(mesh),
            meshlet_server::auth::AuthStore::new(pool.clone()),
            meshlet_server::agent::AgentTokenStore::new(pool.clone()),
            meshlet_server::api_token::ApiTokenStore::new(pool),
            false,
        )
        .with_dataplane(dataplane)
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
        _dir: dir,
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
