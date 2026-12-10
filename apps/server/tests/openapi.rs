//! The served OpenAPI document must describe every route the router registers.
//!
//! The previous hand-maintained specification had drifted to 38 of 54 routes,
//! which is the failure mode this test prevents: an undocumented endpoint is
//! invisible to anyone generating a client from the spec, and nothing fails at
//! runtime to warn them.
//!
//! axum 0.8 does not expose its route table, so the expected set is read from the
//! router's own source — every `.route("<path>", ...)` call. That is deliberately a
//! source scan rather than a hand-maintained list: a list would need updating by
//! the same person who forgot to annotate the handler, and so would never fail.
//!
//! The comparison is a set difference, so a mismatch names the offending paths
//! instead of leaving the reader to diff two lists.
//!
//! Paths that are deliberately outside the client contract (the agent report
//! channel and the two machine-protocol endpoints) are listed in
//! [`OUTSIDE_THE_CONTRACT`] with the reason. The rest of the document is still
//! being annotated, so [`UNDOCUMENTED_BASELINE`] records which paths are missing
//! on purpose; the test fails both for a path missing from the document and not in
//! the baseline, and for a baseline entry that is now documented (the list must
//! shrink, never silently grow).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Routes that will not be described in the published document.
const OUTSIDE_THE_CONTRACT: &[(&str, &str)] = &[
    // Agent report channel: called only by the agent binary with its own
    // credentials and payloads; no external client generates from it.
    ("/api/v1/agent/device/applied", "agent report channel"),
    ("/api/v1/agent/device/desired", "agent report channel"),
    (
        "/api/v1/agent/device/peers/endpoints",
        "agent report channel",
    ),
    ("/api/v1/agent/heartbeat", "agent report channel"),
    ("/api/v1/agent/publish-health", "agent report channel"),
    ("/api/v1/agent/tasks/pending", "agent report channel"),
    ("/api/v1/agent/tasks/{id}/ack", "agent report channel"),
    ("/api/v1/agent/tasks/{id}/result", "agent report channel"),
    // Machine-protocol endpoints: device enrollment and the Prometheus scrape.
    (
        "/api/v1/enroll",
        "machine protocol, not for client generation",
    ),
    ("/api/v1/system/metrics", "Prometheus text format, not JSON"),
];

/// Paths still awaiting `#[utoipa::path]`. Remove an entry the moment its
/// handler is annotated — the test fails if a documented path stays here.
const UNDOCUMENTED_BASELINE: &[&str] = &[
    "/api/v1/audit",
    "/api/v1/auth/2fa/activate",
    "/api/v1/auth/2fa/disable",
    "/api/v1/auth/2fa/enroll",
    "/api/v1/auth/2fa/status",
    "/api/v1/auth/bootstrap",
    "/api/v1/auth/login",
    "/api/v1/auth/logout",
    "/api/v1/auth/me",
    "/api/v1/auth/tokens",
    "/api/v1/auth/tokens/{token_id}",
    "/api/v1/device-registrations",
    "/api/v1/networks",
    "/api/v1/networks/{network_id}/aliases",
    "/api/v1/networks/{network_id}/aliases/{alias_id}",
    "/api/v1/networks/{network_id}/bootstrap-tokens",
    "/api/v1/networks/{network_id}/bootstrap-tokens/{token_id}",
    "/api/v1/networks/{network_id}/config-revisions",
    "/api/v1/networks/{network_id}/config-revisions/{revision}",
    "/api/v1/networks/{network_id}/config-revisions/{revision}/apply",
    "/api/v1/networks/{network_id}/config-revisions/{revision}/rollback",
    "/api/v1/networks/{network_id}/devices",
    "/api/v1/networks/{network_id}/devices/{device_id}/approve",
    "/api/v1/networks/{network_id}/devices/{device_id}/deny",
    "/api/v1/networks/{network_id}/devices/{device_id}/labels",
    "/api/v1/networks/{network_id}/devices/{device_id}/revoke",
    "/api/v1/networks/{network_id}/diagnostics",
    "/api/v1/networks/{network_id}/host-forwards",
    "/api/v1/networks/{network_id}/host-forwards/{alias_id}",
    "/api/v1/networks/{network_id}/invites",
    "/api/v1/networks/{network_id}/invites/{invite_id}",
    "/api/v1/networks/{network_id}/netcheck",
    "/api/v1/networks/{network_id}/peers/endpoints",
    "/api/v1/networks/{network_id}/publish/dns-records",
    "/api/v1/networks/{network_id}/publish/dns-records/{record_id}",
    "/api/v1/networks/{network_id}/publish/forwards",
    "/api/v1/networks/{network_id}/publish/forwards/{forward_id}",
    "/api/v1/networks/{network_id}/publish/http-routes",
    "/api/v1/networks/{network_id}/publish/http-routes/{route_id}",
    "/api/v1/networks/{network_id}/publish/probes",
    "/api/v1/networks/{network_id}/publish/probes/{probe_id}",
    "/api/v1/networks/{network_id}/registrations",
    "/api/v1/networks/{network_id}/routes",
    "/api/v1/networks/{network_id}/routes/{route_id}",
    "/api/v1/networks/{network_id}/segment-grants",
    "/api/v1/networks/{network_id}/segment-grants/{grant_id}",
    "/api/v1/networks/{network_id}/segment-grants/{grant_id}/apply",
    "/api/v1/networks/{network_id}/segments",
    "/api/v1/networks/{network_id}/tasks",
    "/api/v1/networks/{network_id}/tasks/{task_id}/confirm",
    "/api/v1/networks/{network_id}/tasks/{task_id}/retry",
    "/api/v1/publish/routes/check",
    "/api/v1/system/backup",
];

/// Roots that may contain router definitions. Only `.route(` calls count, so other
/// string literals in these files are irrelevant.
fn source_files() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rs(&root, &mut files);
    files
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("read {dir:?}: {e}"));
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_rs(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// Every path literal passed to `.route("...")` anywhere under `src/`.
fn router_paths() -> BTreeSet<String> {
    let mut paths = BTreeSet::new();
    for file in source_files() {
        let text = std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("read {file:?}: {e}"));
        let mut rest = text.as_str();
        while let Some(at) = rest.find(".route(") {
            rest = &rest[at + ".route(".len()..];
            let trimmed = rest.trim_start();
            let Some(body) = trimmed.strip_prefix('"') else {
                continue;
            };
            let Some(end) = body.find('"') else { continue };
            let path = &body[..end];
            // Only API paths: a `.route` call for a static asset is not part of the
            // control-plane contract.
            if path.starts_with("/api/") {
                paths.insert(path.to_string());
            }
        }
    }
    paths
}

#[test]
fn every_router_path_is_documented() {
    let documented: BTreeSet<String> = meshlet_server::openapi::document()
        .paths
        .paths
        .keys()
        .cloned()
        .collect();
    let served = router_paths();
    assert!(
        !served.is_empty(),
        "found no router paths — the source scan is broken, not the document"
    );
    let outside: BTreeSet<String> = OUTSIDE_THE_CONTRACT
        .iter()
        .map(|(path, _)| path.to_string())
        .collect();
    let baseline: BTreeSet<String> = UNDOCUMENTED_BASELINE
        .iter()
        .map(|p| p.to_string())
        .collect();
    let expected: BTreeSet<String> = served
        .difference(&outside)
        .filter(|p| !baseline.contains(*p))
        .cloned()
        .collect();
    let missing: Vec<&String> = expected.difference(&documented).collect();
    assert!(
        missing.is_empty(),
        "\n{} of {} router paths are missing from the OpenAPI document:\n{}\n\
         Add `#[utoipa::path]` to each handler and list it in `openapi.rs`,\n\
         or (only if it is outside the client contract) add it to OUTSIDE_THE_CONTRACT.",
        missing.len(),
        served.len(),
        missing
            .iter()
            .map(|p| format!("  {p}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    let stale: Vec<&String> = baseline.intersection(&documented).collect();
    assert!(
        stale.is_empty(),
        "now documented — remove from UNDOCUMENTED_BASELINE:\n{}",
        stale
            .iter()
            .map(|p| format!("  {p}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    let gone: Vec<&String> = baseline.difference(&served).collect();
    assert!(
        gone.is_empty(),
        "in UNDOCUMENTED_BASELINE but no longer routed — remove:\n{}",
        gone.iter()
            .map(|p| format!("  {p}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    let unknown: Vec<&String> = outside.difference(&served).collect();
    assert!(
        unknown.is_empty(),
        "in OUTSIDE_THE_CONTRACT but not routed — remove:\n{}",
        unknown
            .iter()
            .map(|p| format!("  {p}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}
