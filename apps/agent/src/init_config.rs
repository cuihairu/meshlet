//! `meshlet-agent --init-config <path> [options]` — the agent owns `agent.toml`.
//!
//! Installers pass launch parameters only; the agent renders, validates and
//! atomically writes its own configuration (0600 on Unix, no overwrite on
//! upgrade). No PowerShell/installer script hand-writes TOML.

use std::path::Path;

use meshlet_config::{render_agent_toml, AgentInitOptions};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InitOutcome {
    Created,
    Preserved,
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
pub fn init_config(path: &str, opts: &AgentInitOptions) -> Result<InitOutcome, String> {
    let target = Path::new(path);
    if target.exists() {
        return Ok(InitOutcome::Preserved);
    }
    let text = render_agent_toml(opts).map_err(|e| format!("render agent config: {e}"))?;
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
    Ok(InitOutcome::Created)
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
        assert_eq!(init_config(&parsed_path, &opts).unwrap(), InitOutcome::Created);
        assert_eq!(init_config(&parsed_path, &opts).unwrap(), InitOutcome::Preserved);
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
}
