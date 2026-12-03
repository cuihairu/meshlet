//! `meshlet join <code>` — one-command入网 configuration (2026-12-03 review,
//! recommendation #7). The entry credential is written to the local
//! `agent.toml` as the root-level `bootstrap_token`; on next start the agent
//! self-registers via `POST /api/v1/device-registrations` (Pending → approve).
//!
//! This is a *configuration convenience*, not a new wire protocol: the code is
//! the same bootstrap token the console issues and `install.ps1` accepts. No
//! server endpoint changes; the advanced/legacy paths (invite token via the
//! console, manual `agent.toml` edit) remain available.

use super::local_state::config_path;

/// Escape a value for a TOML basic string (double-quoted).
fn toml_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

/// Pure function: set the root-level `bootstrap_token` key in an agent.toml
/// text. Replaces an existing key (anywhere before the first table, or an
/// already-present root key) in place; otherwise inserts it just before the
/// first `[section]`, so it stays at TOML root level where `RawAgentConfig`
/// reads it. Idempotent: writing the same token twice yields identical text.
pub(crate) fn set_bootstrap_token_in_toml(text: &str, token: &str) -> String {
    let escaped = toml_escape(token);
    let line = format!("bootstrap_token = \"{escaped}\"");
    let target_key = "bootstrap_token";

    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let mut replaced = false;
    for existing in &mut lines {
        let trimmed = existing.trim_start();
        // Only touch an uncommented root-level key; a commented example stays.
        if trimmed.starts_with('#') {
            continue;
        }
        let is_key = trimmed
            .strip_prefix(target_key)
            .and_then(|rest| rest.trim_start().strip_prefix('='))
            .is_some();
        if is_key {
            *existing = line.clone();
            replaced = true;
            break;
        }
    }
    let finish = |lines: Vec<String>| {
        let mut out = lines.join("\n");
        while out.ends_with("\n\n") {
            out.pop();
        }
        out.push('\n'); // TOML files end with a newline
        out
    };
    if replaced {
        return finish(lines);
    }

    // Insert before the first table header so the key remains at root level.
    let insert_at = lines
        .iter()
        .position(|l| l.trim_start().starts_with('['))
        .unwrap_or(lines.len());
    lines.insert(insert_at, line);
    finish(lines)
}

/// `meshlet join <code>`: write the入网码 into agent.toml atomically.
pub(crate) fn cmd_join(code: Option<&str>) {
    let Some(code) = code else {
        eprintln!("usage: meshlet join <bootstrap-code>");
        eprintln!("  Write the入网码 to agent.toml so the agent self-registers on next start.");
        std::process::exit(1);
    };
    if code.trim().is_empty() {
        eprintln!("error: empty入网码");
        std::process::exit(1);
    }
    let path = config_path();
    let existing = std::fs::read_to_string(&path).unwrap_or_default();
    let updated = set_bootstrap_token_in_toml(&existing, code.trim());
    if let Some(parent) = path.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            eprintln!("error: cannot create config dir {}: {e}", parent.display());
            std::process::exit(1);
        }
    }
    // Atomic-ish write: temp + rename so a concurrent agent never reads a
    // half-written config.
    let tmp = path.with_extension("toml.join.tmp");
    if let Err(e) = std::fs::write(&tmp, &updated) {
        eprintln!("error: cannot write {}: {e}", tmp.display());
        std::process::exit(1);
    }
    if let Err(e) = std::fs::rename(&tmp, &path) {
        eprintln!("error: cannot rename temp config into place: {e}");
        std::process::exit(1);
    }
    println!("入网码已写入 {}", path.display());
    println!("下一步：重启 agent，它会自动注册；在控制台审批后设备即可入网。");
    println!("提示：设备私钥在本地生成、从不出端；入网码是引导凭证，请妥善保管。");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inserts_root_key_before_first_section() {
        let input = "server_url = \"http://x:8080\"\n\n[dataplane]\nenabled = true\n";
        let out = set_bootstrap_token_in_toml(input, "abc123");
        // The token stays at root (before [dataplane]), so RawAgentConfig reads it.
        let root = out.split("[dataplane]").next().unwrap();
        assert!(root.contains("bootstrap_token = \"abc123\""), "{out}");
        assert!(
            out.contains("bootstrap_token = \"abc123\"\n[dataplane]"),
            "{out}"
        );
    }

    #[test]
    fn replaces_existing_key_in_place_and_is_idempotent() {
        let input = "# comment\nbootstrap_token = \"old\"\nstate_dir = \"/x\"\n";
        let once = set_bootstrap_token_in_toml(input, "new");
        assert_eq!(
            once,
            "# comment\nbootstrap_token = \"new\"\nstate_dir = \"/x\"\n"
        );
        let twice = set_bootstrap_token_in_toml(&once, "new");
        assert_eq!(twice, once, "same token must be idempotent");
    }

    #[test]
    fn escapes_special_characters_in_token() {
        let out = set_bootstrap_token_in_toml("", "a\"b\\c\nd");
        assert!(out.contains(r#"bootstrap_token = "a\"b\\c\nd""#), "{out}");
    }

    #[test]
    fn appends_to_empty_config() {
        assert_eq!(
            set_bootstrap_token_in_toml("", "tok"),
            "bootstrap_token = \"tok\"\n"
        );
    }

    #[test]
    fn leaves_commented_example_untouched_but_inserts_real_key() {
        let input = "# bootstrap_token = \"example\"\n[dataplane]\n";
        let out = set_bootstrap_token_in_toml(input, "real");
        // Comment preserved as a comment; a separate real root key inserted.
        assert!(out.contains("# bootstrap_token = \"example\"\n"), "{out}");
        let root = out.split("[dataplane]").next().unwrap();
        assert!(root.contains("\nbootstrap_token = \"real\"\n"), "{out}");
    }
}
