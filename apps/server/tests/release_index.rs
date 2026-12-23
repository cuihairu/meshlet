//! Integration test: the `GET /api/v1/release-index` contract — the hub-hosted
//! channel index the agent's `meshlet update` / periodic check consumes through
//! `meshlet_updater::ReleaseIndex::parse`.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt; // oneshot

async fn bare_router_with(entries: Vec<meshlet_config::ReleaseEntry>) -> axum::Router {
    let pool = meshlet_server::store::connect("sqlite::memory:")
        .await
        .unwrap();
    let state = std::sync::Arc::new(
        meshlet_server::auth::AppState::new(
            meshlet_server::service::SharedState::default(),
            meshlet_server::auth::AuthStore::new(pool.clone()),
            meshlet_server::agent::AgentTokenStore::new(pool.clone()),
            meshlet_server::api_token::ApiTokenStore::new(pool),
            false,
        )
        .with_release_index(entries),
    );
    meshlet_server::router(state)
}

fn sample_entries() -> Vec<meshlet_config::ReleaseEntry> {
    vec![
        meshlet_config::ReleaseEntry {
            channel: "stable".into(),
            platform: None,
            arch: None,
            version: "0.2.0".into(),
            url: "https://dl.example.invalid/meshlet-agent-0.2.0.zip".into(),
            sha256: "ab".repeat(32),
            signature: None,
        },
        meshlet_config::ReleaseEntry {
            channel: "dev".into(),
            platform: Some("windows".into()),
            arch: Some("x86_64".into()),
            version: "0.3.0-rc.1".into(),
            url: "https://dl.example.invalid/meshlet-agent-0.3.0-rc.1.zip".into(),
            sha256: "cd".repeat(32),
            signature: None,
        },
    ]
}

#[tokio::test]
async fn release_index_endpoint_serves_client_parseable_document() {
    let app = bare_router_with(sample_entries()).await;
    let res = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/release-index")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8(bytes.to_vec()).unwrap();
    // The exact body must parse back through the client face — this is the wire
    // contract the agent's update check depends on.
    let index = meshlet_updater::ReleaseIndex::parse(&body).expect("client-parseable index");
    assert_eq!(index.releases.len(), 2);
    assert_eq!(
        index.releases[0].channel,
        meshlet_updater::ReleaseChannel::Stable
    );
    assert_eq!(index.releases[0].version, "0.2.0");
    // Platform metadata survives the config -> wire projection.
    assert_eq!(index.releases[0].platform, None);
    assert_eq!(
        index.releases[1].channel,
        meshlet_updater::ReleaseChannel::Dev
    );
    assert_eq!(index.releases[1].platform.as_deref(), Some("windows"));
    assert_eq!(index.releases[1].arch.as_deref(), Some("x86_64"));

    // And the served document drives a real same-channel update decision: a
    // stable 0.1.0 agent sees the stable 0.2.0 row (channel isolation: the dev
    // row is invisible to it).
    let decision =
        meshlet_updater::decide_update("0.1.0", meshlet_updater::ReleaseChannel::Stable, &index);
    match decision {
        meshlet_updater::UpdateDecision::Available { version, .. } => {
            assert_eq!(version.to_string(), "0.2.0")
        }
        other => panic!("expected Available, got {other:?}"),
    }
}

#[tokio::test]
async fn release_index_endpoint_defaults_to_empty_document() {
    let app = bare_router_with(Vec::new()).await;
    let res = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/release-index")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8(bytes.to_vec()).unwrap();
    let index = meshlet_updater::ReleaseIndex::parse(&body).expect("client-parseable index");
    assert!(index.releases.is_empty());
    // A same-channel check against an empty index is UpToDate, not an error.
    let decision =
        meshlet_updater::decide_update("0.1.0", meshlet_updater::ReleaseChannel::Stable, &index);
    assert!(matches!(
        decision,
        meshlet_updater::UpdateDecision::UpToDate
    ));
}
