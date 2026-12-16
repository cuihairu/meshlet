//! System status and update manifest endpoints: `/system/status`, `/update-manifest`,
//! `/release-index`.

use crate::{system_status, update_manifest, SystemStatus, UpdateManifest};
use axum::extract::State;
use axum::Json;

/// `GET /api/v1/openapi.json` — the specification generated from the annotated
/// handlers and types.
///
/// Served rather than only committed so a client can fetch the contract the
/// running build actually implements; the committed copy
/// (`docs/public/api/openapi.json`) is regenerated from this and compared in CI.
#[utoipa::path(
    get,
    path = "/api/v1/openapi.json",
    tag = "system",
    responses(
        (status = 200, description = "OpenAPI 3.1 specification (JSON)")
    )
)]
pub(crate) async fn openapi_handler() -> Json<serde_json::Value> {
    Json(
        serde_json::to_value(crate::openapi::document())
            .expect("the generated OpenAPI document is always serializable"),
    )
}

#[utoipa::path(
    get,
    path = "/api/v1/system/status",
    tag = "system",
    responses(
        (status = 200, description = "Control-plane build and health", body = SystemStatus)
    )
)]
pub(crate) async fn status_handler() -> Json<SystemStatus> {
    Json(system_status())
}

#[utoipa::path(
    get,
    path = "/api/v1/update-manifest",
    tag = "system",
    responses(
        (status = 200, description = "Public update descriptor", body = UpdateManifest)
    )
)]
pub(crate) async fn update_manifest_handler() -> Json<UpdateManifest> {
    Json(update_manifest(
        "https://releases.meshlet.dev/meshlet-agent",
        "0000000000000000000000000000000000000000000000000000000000000000",
    ))
}

/// `GET /api/v1/release-index` — serve the hub-hosted channel release index in the
/// exact `meshlet_updater::ReleaseIndex` document shape the client side parses
/// (`decide_update` consumes this; channel isolation happens at decision time, so
/// one document legitimately carries both channels). Built through
/// `ChannelRelease`/`ReleaseChannel` rather than a hand-rolled struct so the wire
/// contract cannot drift from the checker.
#[utoipa::path(
    get,
    path = "/api/v1/release-index",
    tag = "system",
    responses(
        (status = 200, description = "Channel release index served by the hub", body = meshlet_updater::ReleaseIndex)
    )
)]
pub(crate) async fn release_index_handler(
    State(state): State<crate::auth::SharedAppState>,
) -> Json<meshlet_updater::ReleaseIndex> {
    Json(release_index_document(&state.release_index))
}

/// Project config release rows into the wire document. Config validation already
/// rejects unknown channels/versions; a row that still fails to parse (only
/// reachable through direct state injection) is dropped, never mislabeled.
fn release_index_document(
    entries: &[meshlet_config::ReleaseEntry],
) -> meshlet_updater::ReleaseIndex {
    meshlet_updater::ReleaseIndex {
        releases: entries
            .iter()
            .filter_map(|entry| {
                Some(meshlet_updater::ChannelRelease {
                    channel: meshlet_updater::ReleaseChannel::parse(&entry.channel)?,
                    version: entry.version.clone(),
                    url: entry.url.clone(),
                    sha256: entry.sha256.clone(),
                    signature: entry.signature.clone(),
                })
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_index_document_matches_client_contract() {
        let entries = vec![
            meshlet_config::ReleaseEntry {
                channel: "stable".into(),
                version: "0.2.0".into(),
                url: "https://dl.example.invalid/a.zip".into(),
                sha256: "ab".repeat(32),
                signature: None,
            },
            meshlet_config::ReleaseEntry {
                channel: "dev".into(),
                version: "0.3.0-rc.1".into(),
                url: "https://dl.example.invalid/b.zip".into(),
                sha256: "cd".repeat(32),
                signature: None,
            },
            // Injection-only row (config rejects it): dropped, not mislabeled.
            meshlet_config::ReleaseEntry {
                channel: "beta".into(),
                version: "9.9.9".into(),
                url: "https://dl.example.invalid/c.zip".into(),
                sha256: "ee".repeat(32),
                signature: None,
            },
        ];
        let doc = release_index_document(&entries);
        assert_eq!(doc.releases.len(), 2);
        let json = serde_json::to_string(&doc).unwrap();
        // The exact body an agent fetches must parse back through the client face.
        let parsed = meshlet_updater::ReleaseIndex::parse(&json).expect("client-parseable");
        assert_eq!(parsed, doc);

        // And the served document actually drives a same-channel decision.
        let decision = meshlet_updater::decide_update(
            "0.1.0",
            meshlet_updater::ReleaseChannel::Stable,
            &parsed,
        );
        assert!(matches!(
            decision,
            meshlet_updater::UpdateDecision::Available { .. }
        ));
        let decision =
            meshlet_updater::decide_update("0.1.0", meshlet_updater::ReleaseChannel::Dev, &parsed);
        assert!(matches!(
            decision,
            meshlet_updater::UpdateDecision::Available { .. }
        ));
    }

    #[test]
    fn empty_release_index_serves_empty_document() {
        let doc = release_index_document(&[]);
        assert!(doc.releases.is_empty());
        let json = serde_json::to_string(&doc).unwrap();
        assert_eq!(json, r#"{"releases":[]}"#);
        assert!(meshlet_updater::ReleaseIndex::parse(&json).is_some());
    }
}
