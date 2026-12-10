//! OpenAPI document assembly.
//!
//! One `#[derive(OpenApi)]` collects every annotated handler and schema into the
//! served specification. Adding an endpoint to the router without adding its path
//! here is caught by the coverage test in `tests/openapi.rs`, which walks the
//! router and asserts the document describes every route — the previous
//! hand-maintained spec had drifted to cover 38 of 54 shipped routes.

use utoipa::OpenApi;

/// The public API specification, served at `GET /api/v1/openapi.json` and used to
/// generate client types for other services.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Meshlet control-plane API",
        description = "Network control plane: networks, devices, routing, telemetry.",
        version = env!("CARGO_PKG_VERSION"),
    ),
    paths(
        crate::handlers::status::status_handler,
        crate::handlers::status::update_manifest_handler,
        crate::handlers::status::release_index_handler,
        crate::handlers::status::openapi_handler,
    ),
    components(schemas(
        crate::SystemStatus,
        crate::UpdateManifest,
        meshlet_updater::ReleaseIndex,
        meshlet_updater::ReleaseChannel,
        meshlet_updater::ChannelRelease,
    )),
    tags(
        (name = "system", description = "Health, update manifest and release index"),
    ),
)]
pub struct ApiDoc;

/// Serialize the specification. Kept separate from the handler so tests can
/// compare the exact bytes against the committed document.
pub fn document() -> utoipa::openapi::OpenApi {
    ApiDoc::openapi()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn document_covers_the_status_endpoints() {
        let doc = document();
        assert!(doc.paths.paths.contains_key("/api/v1/system/status"));
        assert!(doc.paths.paths.contains_key("/api/v1/update-manifest"));
        assert!(doc.paths.paths.contains_key("/api/v1/release-index"));
    }

    #[test]
    fn system_status_response_is_described() {
        let doc = serde_json::to_value(document()).expect("serializes");
        let ok = &doc["paths"]["/api/v1/system/status"]["get"]["responses"]["200"];
        assert!(
            ok["content"]["application/json"]["schema"]["$ref"]
                .as_str()
                .is_some_and(|r| r.ends_with("/SystemStatus")),
            "the 200 response must reference the SystemStatus schema: {ok}"
        );
    }

    /// The schemas must be generated from the Rust types, not hand-written.
    #[test]
    fn schemas_are_generated_from_the_rust_types() {
        let doc = serde_json::to_value(document()).expect("serializes");
        let schemas = &doc["components"]["schemas"];
        // Sorted: utoipa emits properties in its own order, and the contract is
        // which fields exist, not the order they are listed in.
        let fields = |name: &str| -> Vec<String> {
            schemas[name]["properties"]
                .as_object()
                .map(|map| {
                    let mut keys: Vec<String> = map.keys().cloned().collect();
                    keys.sort();
                    keys
                })
                .unwrap_or_default()
        };
        assert_eq!(fields("SystemStatus"), vec!["status", "version"]);
        assert_eq!(fields("UpdateManifest"), vec!["sha256", "url", "version"]);
        assert_eq!(fields("ReleaseIndex"), vec!["releases"]);
        assert_eq!(
            fields("ChannelRelease"),
            vec!["channel", "sha256", "url", "version"]
        );
    }
}
