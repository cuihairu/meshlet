//! The committed specification must match the one this build generates.
//!
//! The document is a deliverable: client generators read it, and a stale copy is
//! worse than none because it silently describes endpoints that changed. Regenerate
//! it with `cargo run -p meshlet-server --bin openapi-dump > docs/public/api/openapi.json`
//! (or set `MESHLET_WRITE_OPENAPI=1` and run this test).

use std::path::PathBuf;

fn committed_path() -> PathBuf {
    // `CARGO_MANIFEST_DIR` is `apps/server`; the document lives at the repo root.
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/public/api/openapi.json")
}

fn rendered() -> String {
    let doc = meshlet_server::openapi::document();
    canonical(&serde_json::to_value(doc).expect("document serializes"))
}

/// Render JSON with object keys sorted. `serde_json` orders maps by insertion
/// unless `preserve_order` is on, and utoipa's maps are `IndexMap`, so the order
/// can differ between builds; the contract is the content, not the order.
fn canonical(value: &serde_json::Value) -> String {
    fn sort_keys(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::Object(map) => {
                let sorted: std::collections::BTreeMap<String, serde_json::Value> =
                    std::mem::take(map).into_iter().collect();
                map.extend(sorted);
                map.values_mut().for_each(sort_keys);
            }
            serde_json::Value::Array(items) => items.iter_mut().for_each(sort_keys),
            _ => {}
        }
    }
    let mut value = value.clone();
    sort_keys(&mut value);
    let mut text = serde_json::to_string_pretty(&value).expect("document serializes");
    text.push('\n');
    text
}

#[test]
fn the_committed_specification_matches_the_generated_one() {
    let path = committed_path();
    let actual = rendered();

    if std::env::var_os("MESHLET_WRITE_OPENAPI").is_some() {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create the docs directory");
        }
        std::fs::write(&path, &actual).expect("write the specification");
        return;
    }

    let committed = std::fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!(
            "cannot read {}: {error}\n\
             Generate it with: MESHLET_WRITE_OPENAPI=1 cargo test -p meshlet-server --test openapi_spec",
            path.display()
        )
    });
    let committed_json: serde_json::Value =
        serde_json::from_str(&committed).expect("the committed document is valid JSON");
    assert_eq!(
        canonical(&committed_json),
        actual,
        "the committed OpenAPI document is out of date; regenerate it with \
         MESHLET_WRITE_OPENAPI=1 cargo test -p meshlet-server --test openapi_spec"
    );
}

/// A sanity floor: a document that lost its paths would still "match" an equally
/// broken committed copy, so the count is pinned to what the router serves.
#[test]
fn the_documentation_is_not_empty() {
    let doc = meshlet_server::openapi::document();
    assert!(
        doc.paths.paths.len() >= 60,
        "expected the whole API surface, found {} paths",
        doc.paths.paths.len()
    );
    let schemas = doc
        .components
        .as_ref()
        .map(|c| c.schemas.len())
        .unwrap_or(0);
    assert!(
        schemas >= 40,
        "expected the response types, found {schemas}"
    );
}
