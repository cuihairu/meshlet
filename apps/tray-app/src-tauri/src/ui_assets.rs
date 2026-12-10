//! Static contract checks for the React tray pages.
#[cfg(test)]
mod tests {
    use std::path::Path;

    fn tray_dir() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
    }

    #[test]
    // Read the source entry, not dist/: dist/ is gitignored, so reading it would only pass
    // after a frontend build.
    fn settings_page_is_built_as_a_react_entry() {
        let html = std::fs::read_to_string(tray_dir().join("index.html"))
            .expect("read settings page entry");
        assert!(
            html.contains("id=\"root\""),
            "settings page must have a React root"
        );
        assert!(
            html.contains("type=\"module\""),
            "settings page must load its module bundle"
        );
        assert!(
            html.contains("src/settings/main.tsx"),
            "settings page must load the settings React entry"
        );
    }

    #[test]
    fn shared_react_theme_paints_root_and_scrollbars() {
        let css = std::fs::read_to_string(tray_dir().join("src/shared/theme.css"))
            .expect("read shared React theme");
        assert!(css.contains("html {") && css.contains("background:"));
        assert!(css.contains("color-scheme: dark"));
        assert!(css.contains("::-webkit-scrollbar"));
    }

    /// The popup is a fixed-size borderless WebView2 surface, so any area it
    /// does not paint is WebView2's own canvas — which is why an unpainted band
    /// and a white rim under the rounded corners kept coming back. The panel
    /// must therefore fill the viewport itself and carry its own background.
    #[test]
    fn popup_panel_fills_the_viewport_and_paints_itself() {
        let css = std::fs::read_to_string(tray_dir().join("src/popup/popup.css"))
            .expect("read popup stylesheet");
        let body = css
            .split('}')
            .find(|block| {
                let b = block.trim_start();
                b.starts_with("body") || b.contains("\nbody")
            })
            .expect("popup must style <body>");
        // Strip comments first: the rule's own explanatory comment mentions the
        // properties it is forbidding, which would defeat the negative checks.
        let body: String = {
            let mut out = String::new();
            let mut rest = body;
            while let Some(start) = rest.find("/*") {
                out.push_str(&rest[..start]);
                match rest[start..].find("*/") {
                    Some(end) => rest = &rest[start + end + 2..],
                    None => {
                        rest = "";
                        break;
                    }
                }
            }
            out.push_str(rest);
            out
        };
        // Fill the window: height + margin reset (the UA default margin is 8px,
        // which alone exposes an unpainted strip on all four sides).
        assert!(
            body.contains("height: 100vh") || body.contains("height:100vh"),
            "popup body must fill the viewport: {body}"
        );
        assert!(
            body.contains("margin: 0") || body.contains("margin:0"),
            "popup body must reset the UA margin: {body}"
        );
        // Paint itself rather than relying on inheritance from <html>.
        assert!(
            body.contains("background"),
            "popup body must paint its own background: {body}"
        );
        assert!(
            body.contains("box-sizing: border-box"),
            "popup body border must not inflate the box past the window: {body}"
        );
        // No border-radius on the panel: Windows does not round a
        // decorations(false) window, so a CSS radius only crops the painted
        // panel inside a square window and the corners expose WebView2's
        // canvas as a white rim. Settings and exit-guard never had a radius
        // and never showed the rim.
        assert!(
            !body.contains("border-radius"),
            "popup body must not round itself (the window is a plain rectangle, \
             so the corners would be left uncovered): {body}"
        );
        assert!(
            !body.contains("border:"),
            "popup body must not draw its own border; the window edge is handled \
             natively by the WM_NCCALCSIZE override: {body}"
        );
    }

    /// Every window must pin the WebView2 theme to Dark. A window that leaves it
    /// at the system default paints a light interim canvas on a light-theme
    /// machine (and flashes light on open) before the document's first paint
    /// commits; CSS cannot cover that surface because it is not part of the DOM.
    #[test]
    fn every_window_pins_the_dark_webview_theme() {
        let source = std::fs::read_to_string(tray_dir().join("src-tauri/src/windows.rs"))
            .expect("read windows.rs");
        // Only production builders count: the test module builds a throwaway
        // window too, and it never reaches a user's screen.
        let production = source
            .split("#[cfg(test)]")
            .next()
            .expect("windows.rs must have production code before its tests");
        // One builder per window: popup, settings, exit-guard.
        let builders = production.matches("WebviewWindowBuilder::new").count();
        let pinned = production.matches("tauri::Theme::Dark").count();
        assert!(builders >= 3, "expected at least 3 windows, got {builders}");
        assert_eq!(
            pinned, builders,
            "every WebviewWindowBuilder must call .theme(Some(tauri::Theme::Dark)); \
             {builders} builders but {pinned} pins"
        );
    }

    /// The popup must override the non-client calculation, not just ask for
    /// `decorations(false)`.
    ///
    /// Measured on the live window: `decorations(false)` was a no-op — the popup
    /// kept `WS_CAPTION`/`WS_BORDER`/`WS_DLGFRAME`/`WS_EX_WINDOWEDGE` and a
    /// 16x9 non-client area (`outer 336x489` vs `client 320x480`). Clearing those
    /// style bits changed nothing, because the non-client area is computed by
    /// `WM_NCCALCSIZE`. Overriding it dropped the pad to 0,0 and removed the
    /// light strip DWM painted around the dark panel.
    #[test]
    fn popup_overrides_the_non_client_calculation() {
        let source = std::fs::read_to_string(tray_dir().join("src-tauri/src/windows.rs"))
            .expect("read windows.rs");
        assert!(
            source.contains("WM_NCCALCSIZE"),
            "popup must override WM_NCCALCSIZE; decorations(false) alone leaves a \
             non-client strip that shows as a light rim"
        );
        assert!(
            source.contains("SetWindowSubclass"),
            "the override must be installed with SetWindowSubclass"
        );
        // Both popup paths (create + reveal) must install it.
        let installs = source.matches("make_borderless(&window)").count();
        assert!(
            installs >= 2,
            "both the create and reveal paths must call make_borderless; found {installs}"
        );
    }
}
