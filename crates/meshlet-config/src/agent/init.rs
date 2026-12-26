//! Code-driven generation of a fresh `agent.toml`.
//!
//! Installers pass only launch parameters (server URL, credentials, state dir,
//! hub endpoint); the TOML schema, defaults and validation live in this crate,
//! so no shell/PowerShell script ever hand-writes agent configuration text.

use toml::value::{Table, Value};

use super::AgentConfig;
use crate::ConfigError;

/// Parameters for generating an initial agent configuration.
///
/// Credentials (`bootstrap_token` / `device_token`) are accepted as parameters
/// so the installer never has to know the TOML layout. They are optional: an MSI
/// double-click install has no bootstrap token yet and still needs a valid
/// `agent.toml` on disk, so `--init-config` writes a bootstrap-ready skeleton
/// that the agent can consume once a token is supplied from the tray or CLI.
/// `device_token` takes precedence when the agent resolves it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentInitOptions {
    pub server_url: Option<String>,
    pub state_dir: Option<String>,
    pub bootstrap_token: Option<String>,
    pub device_token: Option<String>,
    pub device_name: Option<String>,
    pub hub_endpoint: Option<String>,
    pub private_key_file: Option<String>,
    pub interface: Option<String>,
    pub poll_interval_secs: Option<u64>,
    pub tunnel_backend: Option<String>,
    pub channel: Option<String>,
    /// Override the release index URL; defaults to `<server_url>/api/v1/release-index`.
    pub index_url: Option<String>,
    pub allow_insecure_http: bool,
    /// When an existing config is present, relocate its `state_dir` and
    /// `dataplane.private_key_file` to the per-machine layout instead of
    /// leaving it untouched. All other fields (including credentials) survive.
    pub relocate_existing: bool,
}

fn non_empty(value: &Option<String>) -> Option<&str> {
    value.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

fn insert_string(table: &mut Table, key: &str, value: &str) {
    table.insert(key.to_string(), Value::String(value.to_string()));
}

/// Render a fresh `agent.toml` and verify it loads through [`AgentConfig::from_toml`].
///
/// The self-check guarantees generated configs are always valid under the exact
/// parser the agent uses at startup — a script typo can never produce a config
/// that only fails later inside the service.
pub fn render_agent_toml(opts: &AgentInitOptions) -> Result<String, ConfigError> {
    let server_url = non_empty(&opts.server_url)
        .ok_or_else(|| ConfigError::MissingField("server_url".into()))?;
    let state_dir =
        non_empty(&opts.state_dir).ok_or_else(|| ConfigError::MissingField("state_dir".into()))?;

    let mut root = Table::new();
    insert_string(&mut root, "server_url", server_url);
    if opts.allow_insecure_http {
        root.insert("allow_insecure_http".into(), Value::Boolean(true));
    }
    insert_string(&mut root, "state_dir", state_dir);
    if let Some(token) = non_empty(&opts.device_token) {
        insert_string(&mut root, "device_token", token);
    }
    if let Some(token) = non_empty(&opts.bootstrap_token) {
        insert_string(&mut root, "bootstrap_token", token);
    }
    if let Some(name) = non_empty(&opts.device_name) {
        insert_string(&mut root, "device_name", name);
    }

    let mut dataplane = Table::new();
    dataplane.insert("enabled".into(), Value::Boolean(true));
    let interface = non_empty(&opts.interface).unwrap_or("wg-meshlet");
    insert_string(&mut dataplane, "interface", interface);
    let key_file = non_empty(&opts.private_key_file)
        .map(str::to_string)
        .unwrap_or_else(|| {
            let parent = std::path::Path::new(state_dir)
                .parent()
                .unwrap_or_else(|| std::path::Path::new(state_dir));
            parent.join("agent.key").to_string_lossy().into_owned()
        });
    insert_string(&mut dataplane, "private_key_file", &key_file);
    if let Some(endpoint) = non_empty(&opts.hub_endpoint) {
        insert_string(&mut dataplane, "hub_endpoint", endpoint);
    }
    dataplane.insert(
        "poll_interval_secs".into(),
        Value::Integer(opts.poll_interval_secs.unwrap_or(30) as i64),
    );
    if let Some(backend) = non_empty(&opts.tunnel_backend) {
        insert_string(&mut dataplane, "tunnel_backend", backend);
    }
    root.insert("dataplane".into(), Value::Table(dataplane));

    let mut upgrade = Table::new();
    upgrade.insert("enabled".into(), Value::Boolean(true));
    upgrade.insert("check_interval_secs".into(), Value::Integer(3600));
    let channel = non_empty(&opts.channel).unwrap_or("dev");
    insert_string(&mut upgrade, "channel", channel);
    let index_url = non_empty(&opts.index_url)
        .map(str::to_string)
        .unwrap_or_else(|| format!("{}/api/v1/release-index", server_url.trim_end_matches('/')));
    insert_string(&mut upgrade, "index_url", &index_url);
    root.insert("upgrade".into(), Value::Table(upgrade));

    let text = toml::to_string_pretty(&root).map_err(|e| ConfigError::Parse(e.to_string()))?;
    // Self-check against the real parser: generated config must be loadable.
    AgentConfig::from_toml(&text)?;
    Ok(text)
}

/// Relocate path fields of an existing `agent.toml` to a new install layout.
///
/// Used when migrating a legacy per-user install to the per-machine layout:
/// every other field (credentials, device name, hub endpoint, published
/// services, upgrade channel) is preserved verbatim, and the result is
/// self-checked through [`AgentConfig::from_toml`] before it is returned.
pub fn render_relocated_toml(
    existing: &str,
    state_dir: Option<&str>,
    private_key_file: Option<&str>,
) -> Result<String, ConfigError> {
    let mut root = existing
        .parse::<Table>()
        .map_err(|e| ConfigError::Parse(e.to_string()))?;
    if let Some(dir) = state_dir.map(str::trim).filter(|s| !s.is_empty()) {
        insert_string(&mut root, "state_dir", dir);
    }
    if let Some(key) = private_key_file.map(str::trim).filter(|s| !s.is_empty()) {
        let dataplane = root
            .entry("dataplane")
            .or_insert_with(|| Value::Table(Table::new()))
            .as_table_mut()
            .ok_or_else(|| ConfigError::Parse("dataplane must be a table".into()))?;
        insert_string(dataplane, "private_key_file", key);
    }
    let text = toml::to_string_pretty(&root).map_err(|e| ConfigError::Parse(e.to_string()))?;
    AgentConfig::from_toml(&text)?;
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_bootstrap_config_round_trip() {
        let text = render_agent_toml(&AgentInitOptions {
            server_url: Some("https://meshlet.example.com".into()),
            state_dir: Some(r"C:\Users\admin\AppData\Local\meshlet\state".into()),
            bootstrap_token: Some("boot-token".into()),
            device_name: Some("my-pc".into()),
            hub_endpoint: Some("203.0.113.10:51820".into()),
            private_key_file: Some(r"C:\Users\admin\AppData\Local\meshlet\agent.key".into()),
            channel: Some("dev".into()),
            ..Default::default()
        })
        .expect("render");
        let cfg = AgentConfig::from_toml(&text).expect("reload");
        assert_eq!(cfg.server_url, "https://meshlet.example.com");
        assert_eq!(cfg.bootstrap_token.as_deref(), Some("boot-token"));
        assert_eq!(cfg.device_name.as_deref(), Some("my-pc"));
        assert_eq!(
            cfg.dataplane.hub_endpoint.as_deref(),
            Some("203.0.113.10:51820")
        );
        assert_eq!(cfg.upgrade.channel.as_str(), "dev");
        assert_eq!(
            cfg.upgrade.index_url.as_deref(),
            Some("https://meshlet.example.com/api/v1/release-index")
        );
        assert!(text.contains("private_key_file"));
    }

    #[test]
    fn renders_device_token_config_with_insecure_http_opt_in() {
        let text = render_agent_toml(&AgentInitOptions {
            server_url: Some("http://106.14.216.177:8080".into()),
            state_dir: Some("/var/lib/meshlet-agent/state".into()),
            device_token: Some("device-token".into()),
            allow_insecure_http: true,
            tunnel_backend: Some("nt".into()),
            ..Default::default()
        })
        .expect("render");
        let cfg = AgentConfig::from_toml(&text).expect("reload");
        assert_eq!(cfg.device_token.as_deref(), Some("device-token"));
        assert!(text.contains("allow_insecure_http = true"));
        assert!(text.contains("tunnel_backend = \"nt\""));
    }

    #[test]
    fn renders_unbootstrapped_skeleton_and_rejects_cleartext_without_opt_in() {
        // MSI installs have no bootstrap token yet; the generated skeleton must
        // still be a valid agent.toml waiting for credentials.
        let text = render_agent_toml(&AgentInitOptions {
            server_url: Some("https://meshlet.cuihairu.site".into()),
            state_dir: Some(r"C:\ProgramData\meshlet\state".into()),
            private_key_file: Some(r"C:\ProgramData\meshlet\agent.key".into()),
            channel: Some("dev".into()),
            ..Default::default()
        })
        .expect("render skeleton");
        let cfg = AgentConfig::from_toml(&text).expect("reload skeleton");
        assert_eq!(cfg.server_url, "https://meshlet.cuihairu.site");
        assert_eq!(cfg.state_dir, r"C:\ProgramData\meshlet\state");
        assert_eq!(cfg.bootstrap_token, None);
        assert_eq!(cfg.device_token, None);
        assert!(text.contains("[dataplane]"));
        assert!(text.contains("[upgrade]"));

        let err = render_agent_toml(&AgentInitOptions {
            server_url: Some("http://106.14.216.177:8080".into()),
            state_dir: Some("/tmp/meshlet/state".into()),
            device_token: Some("t".into()),
            ..Default::default()
        })
        .unwrap_err();
        assert!(matches!(err, ConfigError::InsecureServerUrl(_)));
    }

    #[test]
    fn escapes_backslashes_and_quotes_in_credentials() {
        let text = render_agent_toml(&AgentInitOptions {
            server_url: Some("https://meshlet.example.com".into()),
            state_dir: Some("/tmp/meshlet/state".into()),
            bootstrap_token: Some(r#"a\b"c"#.into()),
            ..Default::default()
        })
        .expect("render");
        let cfg = AgentConfig::from_toml(&text).expect("reload");
        assert_eq!(cfg.bootstrap_token.as_deref(), Some(r#"a\b"c"#));
    }

    #[test]
    fn relocates_paths_while_preserving_credentials() {
        let original = render_agent_toml(&AgentInitOptions {
            server_url: Some("https://meshlet.example.com".into()),
            state_dir: Some(r"C:\Users\admin\AppData\Local\meshlet\state".into()),
            device_token: Some("keep-this-token".into()),
            device_name: Some("openclaw-win".into()),
            private_key_file: Some(r"C:\Users\admin\AppData\Local\meshlet\agent.key".into()),
            ..Default::default()
        })
        .expect("render");
        let moved = render_relocated_toml(
            &original,
            Some(r"C:\ProgramData\meshlet\state"),
            Some(r"C:\ProgramData\meshlet\agent.key"),
        )
        .expect("relocate");
        let cfg = AgentConfig::from_toml(&moved).expect("reload");
        assert_eq!(cfg.device_token.as_deref(), Some("keep-this-token"));
        assert_eq!(cfg.device_name.as_deref(), Some("openclaw-win"));
        assert_eq!(cfg.state_dir, r"C:\ProgramData\meshlet\state");
        assert_eq!(
            cfg.dataplane.private_key_file.as_deref(),
            Some(r"C:\ProgramData\meshlet\agent.key")
        );
    }
}
