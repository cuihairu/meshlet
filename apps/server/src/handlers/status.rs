//! System status and update manifest endpoints: `/system/status`, `/update-manifest`,
//! `/release-index`.

use crate::{system_status, SystemStatus, UpdateManifest};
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
pub(crate) async fn update_manifest_handler(
    State(state): State<crate::auth::SharedAppState>,
) -> Json<UpdateManifest> {
    Json(legacy_update_manifest(&state.release_index))
}

/// Project the hosted release index into the legacy single-manifest shape.
///
/// The legacy face carries exactly **one** artifact for every caller: it has no
/// channel tag and no platform tag, so a per-platform index (two or more rows)
/// cannot be projected onto it without lying to half the fleet (a Windows row
/// served to a Linux node would be staged as its agent binary). Therefore only
/// an unambiguous single-row configuration is projected; zero or multiple rows
/// yield the inert "no single release" descriptor — package version with an
/// empty URL, which every build-version node orders as `Current` (its own build
/// version sorts strictly above a bare package version), so no update is ever
/// offered from ambiguous data. Nodes that need the multi-row index must use
/// `[upgrade] index_url` (`GET /api/v1/release-index`), the channel- and
/// platform-aware face.
fn legacy_update_manifest(entries: &[meshlet_config::ReleaseEntry]) -> UpdateManifest {
    let row = (entries.len() == 1).then(|| &entries[0]);
    match row {
        Some(entry) => UpdateManifest {
            version: entry.version.clone(),
            url: entry.url.clone(),
            sha256: entry.sha256.clone(),
            signature: entry.signature.clone(),
        },
        None => UpdateManifest {
            version: env!("CARGO_PKG_VERSION").into(),
            url: String::new(),
            sha256: "0".repeat(64),
            signature: None,
        },
    }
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
                    platform: entry.platform.clone(),
                    arch: entry.arch.clone(),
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
        // The dev row must be visible to this host, or candidates() filters it
        // out and the channel decision below goes Current on foreign runners.
        let host_platform = if cfg!(windows) { "windows" } else { "linux" };
        let entries = vec![
            meshlet_config::ReleaseEntry {
                channel: "stable".into(),
                platform: None,
                arch: None,
                version: "0.2.0".into(),
                url: "https://dl.example.invalid/a.zip".into(),
                sha256: "ab".repeat(32),
                signature: None,
            },
            meshlet_config::ReleaseEntry {
                channel: "dev".into(),
                platform: Some(host_platform.into()),
                arch: Some("x86_64".into()),
                version: "0.3.0-rc.1".into(),
                url: "https://dl.example.invalid/b.zip".into(),
                sha256: "cd".repeat(32),
                signature: None,
            },
            // Injection-only row (config rejects it): dropped, not mislabeled.
            meshlet_config::ReleaseEntry {
                channel: "beta".into(),
                platform: None,
                arch: None,
                version: "9.9.9".into(),
                url: "https://dl.example.invalid/c.zip".into(),
                sha256: "ee".repeat(32),
                signature: None,
            },
        ];
        let doc = release_index_document(&entries);
        assert_eq!(doc.releases.len(), 2);
        // Platform metadata survives projection into the wire document.
        assert_eq!(doc.releases[0].platform, None);
        assert_eq!(doc.releases[1].platform.as_deref(), Some(host_platform));
        assert_eq!(doc.releases[1].arch.as_deref(), Some("x86_64"));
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

    fn entry(channel: &str, url: &str) -> meshlet_config::ReleaseEntry {
        meshlet_config::ReleaseEntry {
            channel: channel.into(),
            platform: None,
            arch: None,
            version: "0.9.9+aaaaaaa.20261223".into(),
            url: url.into(),
            sha256: "ab".repeat(32),
            signature: None,
        }
    }

    #[test]
    fn legacy_manifest_projects_a_single_unambiguous_row() {
        let manifest = legacy_update_manifest(&[entry("dev", "https://dl.example.invalid/a")]);
        assert_eq!(manifest.version, "0.9.9+aaaaaaa.20261223");
        assert_eq!(manifest.url, "https://dl.example.invalid/a");
        assert_eq!(manifest.sha256, "ab".repeat(32));
        assert_eq!(manifest.signature, None);
        // The projected row drives a real legacy plan on a build-version node.
        let plan = meshlet_domain::parse_build_version(&manifest.version).expect("parses");
        assert!(plan > meshlet_domain::parse_build_version("0.1.0+d6aada4.20261210").unwrap());
    }

    #[test]
    fn legacy_manifest_is_inert_without_exactly_one_row() {
        // Zero rows (default) and multiple rows (per-platform index) must never
        // offer an update through the channel-less legacy face: the descriptor
        // stays package-version + empty URL, which orders as `Current`.
        for entries in [
            Vec::new(),
            vec![
                entry("dev", "https://a.invalid"),
                entry("dev", "https://b.invalid"),
            ],
        ] {
            let manifest = legacy_update_manifest(&entries);
            assert_eq!(manifest.version, env!("CARGO_PKG_VERSION"));
            assert_eq!(manifest.url, "");
            assert_eq!(manifest.sha256, "0".repeat(64));
            assert_eq!(manifest.signature, None);
            // A build-version node (every identified build) never orders this
            // descriptor above itself: bare package version sorts strictly below
            // any `+commit.date` build of the same package.
            let current = meshlet_domain::parse_build_version("0.1.0+d6aada4.20261210").unwrap();
            let target = meshlet_domain::parse_build_version(&manifest.version).unwrap();
            assert!(
                target < current,
                "bare package version must sort below builds"
            );
        }
    }
}
