//! `meshlet-agent --init-config <path> [options]` — the agent owns `agent.toml`.
//!
//! Installers pass launch parameters only; the agent renders, validates and
//! atomically writes its own configuration (0600 on Unix, no overwrite on
//! upgrade). No PowerShell/installer script hand-writes TOML.

use std::path::Path;

use meshlet_config::{render_agent_toml, render_relocated_toml, AgentInitOptions};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InitOutcome {
    Created,
    Preserved,
    Relocated,
}

/// Parse `--init-config <path> --server-url ...` into the config path and options.
/// `args` is the full process argument list (including `--init-config`).
pub fn parse_init_args(args: &[String]) -> Result<(String, AgentInitOptions), String> {
    let mut iter = args.iter();
    if iter.next().map(String::as_str) != Some("--init-config") {
        return Err("expected --init-config".into());
    }
    let Some(path) = iter.next() else {
        return Err("usage: meshlet-agent --init-config <path> --server-url <url> --state-dir <dir> [options]".into());
    };
    let mut opts = AgentInitOptions::default();
    let mut rest = iter.peekable();
    while let Some(flag) = rest.next() {
        match flag.as_str() {
            "--allow-insecure-http" => opts.allow_insecure_http = true,
            "--server-url" => opts.server_url = rest.next().cloned(),
            "--state-dir" => opts.state_dir = rest.next().cloned(),
            "--bootstrap-token" => opts.bootstrap_token = rest.next().cloned(),
            "--device-token" => opts.device_token = rest.next().cloned(),
            "--device-name" => opts.device_name = rest.next().cloned(),
            "--hub-endpoint" => opts.hub_endpoint = rest.next().cloned(),
            "--private-key-file" => opts.private_key_file = rest.next().cloned(),
            "--interface" => opts.interface = rest.next().cloned(),
            "--poll-interval-secs" => {
                let raw = rest
                    .next()
                    .ok_or_else(|| "missing value for --poll-interval-secs".to_string())?;
                opts.poll_interval_secs = Some(
                    raw.parse()
                        .map_err(|_| format!("invalid --poll-interval-secs: {raw}"))?,
                );
            }
            "--tunnel-backend" => opts.tunnel_backend = rest.next().cloned(),
            "--channel" => opts.channel = rest.next().cloned(),
            "--index-url" => opts.index_url = rest.next().cloned(),
            "--relocate-existing" => opts.relocate_existing = true,
            other => return Err(format!("unknown --init-config option: {other}")),
        }
    }
    Ok((path.clone(), opts))
}

fn write_secret(path: &Path, content: &str) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("open {}: {e}", path.display()))?;
        file.write_all(content.as_bytes())
            .map_err(|e| format!("write {}: {e}", path.display()))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, content).map_err(|e| format!("write {}: {e}", path.display()))
    }
}

/// Generate `agent.toml` once; preserve an existing config on upgrades.
///
/// With `--relocate-existing`, an existing config's `state_dir` and
/// `dataplane.private_key_file` are rewritten in place (atomically) while
/// credentials and all other fields survive; used when migrating a legacy
/// per-user install to the per-machine layout.
pub fn init_config(path: &str, opts: &AgentInitOptions) -> Result<InitOutcome, String> {
    let target = Path::new(path);
    let (text, outcome) = if target.exists() {
        if !opts.relocate_existing {
            return Ok(InitOutcome::Preserved);
        }
        let existing = std::fs::read_to_string(target)
            .map_err(|e| format!("read existing config {}: {e}", target.display()))?;
        let relocated = render_relocated_toml(
            &existing,
            opts.state_dir.as_deref(),
            opts.private_key_file.as_deref(),
        )
        .map_err(|e| format!("relocate agent config: {e}"))?;
        if relocated == existing {
            return Ok(InitOutcome::Preserved);
        }
        (relocated, InitOutcome::Relocated)
    } else {
        (
            render_agent_toml(opts).map_err(|e| format!("render agent config: {e}"))?,
            InitOutcome::Created,
        )
    };
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create config dir {}: {e}", parent.display()))?;
    }
    let tmp = target.with_extension("toml.init-tmp");
    write_secret(&tmp, &text)?;
    if let Err(e) = std::fs::rename(&tmp, target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("commit config {}: {e}", target.display()));
    }
    Ok(outcome)
}

/// Called by the elevated registration dialog. Never put a bootstrap code
/// in the process arguments, the tray's WebView, or the saved TOML.
pub fn register_from_stdin(path: &str) -> Result<String, String> {
    #[derive(serde::Deserialize)]
    struct Input {
        server_url: String,
        device_name: String,
        hub_endpoint: String,
        bootstrap_token: String,
    }
    let input: Input = serde_json::from_reader(std::io::stdin().lock())
        .map_err(|_| "Invalid registration input")?;
    if !input.server_url.starts_with("https://")
        || input.device_name.trim().is_empty()
        || input.bootstrap_token.trim().is_empty()
        || input.hub_endpoint.trim().is_empty()
    {
        return Err(
            "HTTPS server, device name, hub endpoint and bootstrap token are required".into(),
        );
    }
    let guard = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(Path::new(path).with_extension("registration.lock"))
        .map_err(|e| e.to_string())?;
    guard
        .try_lock()
        .map_err(|_| "Another registration is running")?;
    let source = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let original = meshlet_config::AgentConfig::from_toml(&source).map_err(|e| e.to_string())?;
    if original.device_token.is_some()
        || original.bootstrap_token.is_some()
        || crate::bootstrap::device_token_path(&original.state_dir)
            .try_exists()
            .map_err(|e| e.to_string())?
    {
        return Err("Device already configured".into());
    }
    let mut table = source
        .parse::<toml::Table>()
        .map_err(|_| "Invalid machine configuration")?;
    let server = input.server_url.trim_end_matches('/');
    table.insert("server_url".into(), server.into());
    table.insert("device_name".into(), input.device_name.into());
    let plane = table
        .get_mut("dataplane")
        .and_then(toml::Value::as_table_mut)
        .ok_or("Missing dataplane")?;
    plane.insert("hub_endpoint".into(), input.hub_endpoint.into());
    if let Some(upgrade) = table.get_mut("upgrade").and_then(toml::Value::as_table_mut) {
        upgrade.insert(
            "index_url".into(),
            format!("{server}/api/v1/release-index").into(),
        );
    }
    let text = toml::to_string_pretty(&table).map_err(|e| e.to_string())?;
    let mut config = meshlet_config::AgentConfig::from_toml(&text).map_err(|e| e.to_string())?;
    let key = config
        .dataplane
        .private_key_file
        .clone()
        .ok_or("Missing key path")?;
    let tmp = Path::new(path).with_extension("register-tmp");
    write_secret(&tmp, &text)?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    config.bootstrap_token = Some(input.bootstrap_token);
    if let Err(error) = crate::resolve_device_token(config) {
        // A typo or rejected code must not redirect the next service start.
        write_secret(&tmp, &source)?;
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
        return Err(error);
    }
    let private = std::fs::read_to_string(key).map_err(|e| e.to_string())?;
    meshlet_network::keys::public_from_private(private.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_init_flags_and_writes_once() {
        let dir = std::env::temp_dir().join(format!("meshlet-init-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agent.toml").to_string_lossy().into_owned();
        let argv = args(&[
            "--init-config",
            &path,
            "--server-url",
            "https://meshlet.example.com",
            "--state-dir",
            &dir.join("state").to_string_lossy(),
            "--bootstrap-token",
            "boot-code",
            "--device-name",
            "test-pc",
            "--channel",
            "dev",
            "--allow-insecure-http",
        ]);
        let (parsed_path, opts) = parse_init_args(&argv).unwrap();
        assert_eq!(parsed_path, path);
        assert!(opts.allow_insecure_http);
        assert_eq!(
            init_config(&parsed_path, &opts).unwrap(),
            InitOutcome::Created
        );
        assert_eq!(
            init_config(&parsed_path, &opts).unwrap(),
            InitOutcome::Preserved
        );
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            meshlet_config::AgentConfig::from_toml(&text)
                .unwrap()
                .bootstrap_token
                .as_deref(),
            Some("boot-code")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_unknown_flag() {
        let err = parse_init_args(&args(&["--init-config", "/tmp/a.toml", "--bogus"])).unwrap_err();
        assert!(err.contains("unknown --init-config option"));
    }

    #[test]
    fn relocates_existing_config_only_when_opted_in() {
        let dir = std::env::temp_dir().join(format!("meshlet-init-reloc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agent.toml").to_string_lossy().into_owned();
        let old_state = dir.join("old-state").to_string_lossy().into_owned();
        let new_state = dir.join("ProgramData-state").to_string_lossy().into_owned();
        let old_key = dir.join("old.key").to_string_lossy().into_owned();
        let new_key = dir.join("new.key").to_string_lossy().into_owned();
        let create = AgentInitOptions {
            server_url: Some("https://meshlet.example.com".into()),
            state_dir: Some(old_state),
            bootstrap_token: Some("boot-code".into()),
            private_key_file: Some(old_key),
            ..Default::default()
        };
        assert_eq!(init_config(&path, &create).unwrap(), InitOutcome::Created);
        let relocate = AgentInitOptions {
            state_dir: Some(new_state.clone()),
            private_key_file: Some(new_key.clone()),
            relocate_existing: true,
            ..Default::default()
        };
        assert_eq!(
            init_config(&path, &relocate).unwrap(),
            InitOutcome::Relocated
        );
        let cfg = meshlet_config::AgentConfig::from_toml(&std::fs::read_to_string(&path).unwrap())
            .unwrap();
        assert_eq!(cfg.state_dir, new_state);
        assert_eq!(
            cfg.dataplane.private_key_file.as_deref(),
            Some(new_key.as_str())
        );
        assert_eq!(cfg.bootstrap_token.as_deref(), Some("boot-code"));
        assert_eq!(
            init_config(&path, &relocate).unwrap(),
            InitOutcome::Preserved
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
