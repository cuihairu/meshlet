//! Static checks on the tray's bundled HTML assets.
//!
//! These exist because of a real regression (dca63e9): `applyI18n` listed
//! `thVerNode`/`thVerVersion`/`thVerState` as element ids, but the version
//! table's headers are rendered from the dictionary at runtime, so no such
//! elements exist. The unguarded `getElementById(id).textContent = ...`
//! threw a TypeError, which aborted the whole script before the tab click
//! handlers were bound — every settings tab went dead with no visible error.
//!
//! A test is the right place for this: the failure mode is a *static* typo,
//! and the only symptom is a silently dead UI, so it must fail loudly in CI
//! rather than wait for someone to click a tab.
#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};

    /// Elements the scripts create themselves at run time (so they are
    /// legitimately absent from the markup).
    const DYNAMIC_IDS: &[&str] = &["copyToast"];

    fn asset_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
    }

    /// `id="..."` occurrences in the markup.
    fn markup_ids(html: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let mut rest = html;
        while let Some(pos) = rest.find("id=\"") {
            rest = &rest[pos + 4..];
            if let Some(end) = rest.find('"') {
                out.insert(rest[..end].to_string());
                rest = &rest[end..];
            } else {
                break;
            }
        }
        out
    }

    /// `getElementById('...')` / `getElementById("...")` targets in the scripts.
    /// String-concatenated lookups (`getElementById('zone-' + zone)`) are
    /// prefixes, not element ids — they are skipped.
    fn referenced_ids(html: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for marker in ["getElementById('", "getElementById(\""] {
            let quote = marker.as_bytes()[marker.len() - 1] as char;
            let mut rest = html;
            while let Some(pos) = rest.find(marker) {
                rest = &rest[pos + marker.len()..];
                let Some(end) = rest.find(quote) else { break };
                let literal = &rest[..end];
                let after = rest[end + 1..].trim_start();
                if !after.starts_with('+') {
                    out.insert(literal.to_string());
                }
                rest = &rest[end..];
            }
        }
        out
    }

    /// Every id the scripts look up must exist in the markup (or be a known
    /// run-time-created element). This is the check the regression would have
    /// tripped: a lookup of a non-existent element is a bug even after the
    /// lookup became null-safe, because the translation is then silently
    /// skipped and the label keeps its previous text.
    #[test]
    fn every_referenced_element_exists_in_the_markup() {
        for name in ["index.html", "popup.html"] {
            let html = std::fs::read_to_string(asset_dir().join(name))
                .unwrap_or_else(|e| panic!("read {name}: {e}"));
            let ids = markup_ids(&html);
            let refs = referenced_ids(&html);
            let missing: Vec<&String> = refs
                .iter()
                .filter(|id| !ids.contains(*id) && !DYNAMIC_IDS.contains(&id.as_str()))
                .collect();
            assert!(
                missing.is_empty(),
                "{name} looks up elements that do not exist: {missing:?} \
                 (a missing id aborts the script and kills the whole panel)"
            );
        }
    }

    /// The bundled copy must be the source file verbatim: Tauri serves
    /// `dist/` (`frontendDist`), so an unsynced copy ships the old bug even
    /// though the source was fixed.
    #[test]
    fn bundled_dist_matches_the_source_html() {
        for name in ["index.html", "popup.html", "exit-guard.html"] {
            let source = std::fs::read_to_string(asset_dir().join(name))
                .unwrap_or_else(|e| panic!("read {name}: {e}"));
            let bundled = std::fs::read_to_string(asset_dir().join("dist").join(name))
                .unwrap_or_else(|e| panic!("read dist/{name}: {e}"));
            assert_eq!(
                source, bundled,
                "dist/{name} is stale — copy {name} into dist/ before building (the \
                 tray embeds dist/, not the source file)"
            );
        }
    }

    /// Every window paints the `<html>` canvas: WebView2's default is opaque
    /// WHITE, so a page that only colours `<body>` shows a white rim wherever
    /// the body does not reach the window edge (and `exit-guard.html` did
    /// exactly that). Also pin `color-scheme: dark` + an explicit scrollbar
    /// style — WebView2 on Windows does not derive the scroller colours from
    /// the page, so an unstyled one renders as a light stripe.
    #[test]
    fn every_window_paints_its_root_and_scrollbars() {
        for name in ["index.html", "popup.html", "exit-guard.html"] {
            let html = std::fs::read_to_string(asset_dir().join(name))
                .unwrap_or_else(|e| panic!("read {name}: {e}"));
            let css: String = html
                .split("<style")
                .filter_map(|chunk| chunk.split_once('>').map(|(_, rest)| rest))
                .filter_map(|rest| rest.split("</style>").next())
                .collect();

            assert!(
                css.contains("html {") && css.contains("background:"),
                "{name}: <html> must carry an explicit background (the WebView2 \
                 default canvas is white and shows as a rim)"
            );
            assert!(
                css.contains("color-scheme: dark"),
                "{name}: missing `color-scheme: dark` (native scrollbars/form \
                 controls would stay light)"
            );
            assert!(
                css.contains("::-webkit-scrollbar"),
                "{name}: missing explicit scrollbar styling (WebView2 does not \
                 inherit it from color-scheme; an unstyled scroller is a light \
                 stripe down the edge)"
            );
        }
    }
}
