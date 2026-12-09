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
}
