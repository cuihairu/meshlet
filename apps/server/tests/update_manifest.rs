use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

/// Build a router whose hosted release index contains `entries`.
async fn router_with(entries: Vec<meshlet_config::ReleaseEntry>) -> Router {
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

fn entry(channel: &str, platform: Option<&str>, url: &str) -> meshlet_config::ReleaseEntry {
    meshlet_config::ReleaseEntry {
        channel: channel.into(),
        platform: platform.map(str::to_string),
        arch: Some("x86_64".into()),
        version: "0.9.9+aaaaaaa.20261223".into(),
        url: url.into(),
        sha256: "ab".repeat(32),
        signature: None,
    }
}

async fn get_manifest(app: Router) -> Value {
    let response = app
        .oneshot(
            Request::get("/api/v1/update-manifest")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn update_manifest_projects_a_single_hosted_release() {
    let app = router_with(vec![entry("dev", None, "https://dl.example.invalid/agent")]).await;
    let body = get_manifest(app).await;
    assert_eq!(body["version"], "0.9.9+aaaaaaa.20261223");
    assert_eq!(body["url"], "https://dl.example.invalid/agent");
    assert_eq!(body["sha256"], "ab".repeat(32));
}

#[tokio::test]
async fn update_manifest_is_inert_without_exactly_one_row() {
    // Zero rows: the descriptor is well-formed but offers nothing (empty URL,
    // package version). No placeholder download URL, no all-zero digest that
    // could ever match a payload.
    for entries in [
        Vec::new(),
        vec![
            entry("dev", Some("windows"), "https://dl.example.invalid/win"),
            entry("dev", Some("linux"), "https://dl.example.invalid/linux"),
        ],
    ] {
        let app = router_with(entries).await;
        let body = get_manifest(app).await;
        assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(body["url"], "");
        assert_eq!(body["sha256"].as_str().map(str::len), Some(64));
        assert!(
            body["sha256"]
                .as_str()
                .is_some_and(|sha| sha.chars().all(|c| c == '0')),
            "no-row descriptor must not carry a digest that could verify anything"
        );
    }
}
