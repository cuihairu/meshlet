//! Local state/config paths and agent TOML read/write.

/// Local Meshlet state dir: `%LOCALAPPDATA%/meshlet/state` (matches the
/// `state_dir = %LOCALAPPDATA%\meshlet\state` written by `scripts/install.ps1`).
pub(crate) fn meshlet_state_dir() -> String {
    let local = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| "C:/Users/Public".into());
    state_dir_from_local(&local)
}

/// Local agent config path: `%LOCALAPPDATA%/meshlet/agent.toml` (the installer
/// `scripts/install.ps1` writes the config there; the frontend must read and write
/// the same path, or tray settings would diverge from the agent's actual config).
pub(crate) fn meshlet_config_path() -> String {
    let local = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| "C:/Users/Public".into());
    config_path_from_local(&local)
}

/// Pure path construction (testable): `<local>/meshlet/state`.
pub(crate) fn state_dir_from_local(local: &str) -> String {
    std::path::Path::new(local)
        .join("meshlet")
        .join("state")
        .to_string_lossy()
        .into_owned()
}

/// Pure path construction (testable): `<local>/meshlet/agent.toml`.
pub(crate) fn config_path_from_local(local: &str) -> String {
    std::path::Path::new(local)
        .join("meshlet")
        .join("agent.toml")
        .to_string_lossy()
        .into_owned()
}

/// Minimal TOML key=value parsing (flat; ignores section headers/comments):
/// same parsing rules as `get_config`; returns key → unquoted value.
pub(crate) fn parse_agent_toml(text: &str) -> std::collections::BTreeMap<String, String> {
    let mut map = std::collections::BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            map.insert(
                key.trim().to_string(),
                value.trim().trim_matches('"').to_string(),
            );
        }
    }
    map
}

/// Wrap a TOML string in quotes (escaping embedded double quotes).
pub(crate) fn quote(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\\\""))
}

/// Release channel reported by `agent.toml` `[upgrade] channel`.
///
/// Defaults to `stable` when the section/key is absent, which is what the
/// agent itself does ([`meshlet_config::UpgradeConfig`] defaults to Stable):
/// an unconfigured machine must not be labelled `dev` just because its build
/// string carries a commit hash.
pub(crate) const DEFAULT_CHANNEL: &str = "stable";

/// Pure: read `[upgrade] channel` out of an agent TOML document.
///
/// [`parse_agent_toml`] drops section headers, so a key named `channel`
/// anywhere in the file would be picked up even if it lived under some other
/// section. This walks the document keeping track of the current section and
/// only returns a value for `channel` inside `[upgrade]`. Unknown values are
/// returned verbatim so the UI can show what the file actually says instead of
/// silently pretending it is `stable` (the agent rejects them at load time).
pub(crate) fn parse_upgrade_channel(text: &str) -> Option<String> {
    let mut section = String::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(header) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            section = header.trim().to_string();
            continue;
        }
        if section != "upgrade" {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            if key.trim() == "channel" {
                let value = value.trim().trim_matches('"').trim();
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        }
    }
    None
}

/// Channel to display: the configured value, or [`DEFAULT_CHANNEL`].
pub(crate) fn channel_from_toml(text: &str) -> String {
    parse_upgrade_channel(text).unwrap_or_else(|| DEFAULT_CHANNEL.to_string())
}

/// WireGuard dataplane backend in effect (`agent.toml` `dataplane.tunnel_backend`).
///
/// `service` (the default) means the external `wireguard.exe` tunnel service
/// owns the adapter and meshlet only configures it; `nt` means meshlet embeds
/// WireGuardNT and drives the adapter in-process; `mac-boringtun` is the macOS
/// userspace backend. Mirrors [`meshlet_config::TunnelBackend`].
pub(crate) const DEFAULT_TUNNEL_BACKEND: &str = "service";

/// Pure: read `dataplane.tunnel_backend`, falling back to `service`.
///
/// Only `[dataplane]`'s own key counts — [`parse_agent_toml`] flattens all
/// sections together, so a same-named key under another section would be a
/// false positive. Unknown values are returned verbatim (the agent fails
/// closed on them at load time; the UI should show the raw value rather than
/// claim a backend that is not actually running).
pub(crate) fn parse_tunnel_backend(text: &str) -> Option<String> {
    let mut section = String::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(header) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            section = header.trim().to_string();
            continue;
        }
        if section != "dataplane" {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            if key.trim() == "tunnel_backend" {
                let value = value.trim().trim_matches('"').trim();
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        }
    }
    None
}

/// Backend to display: the configured value, or [`DEFAULT_TUNNEL_BACKEND`].
pub(crate) fn tunnel_backend_from_toml(text: &str) -> String {
    parse_tunnel_backend(text).unwrap_or_else(|| DEFAULT_TUNNEL_BACKEND.to_string())
}

/// Pure config rebuild (testable): replaces only the settings-page-managed keys
/// (server_url/device_name/hub_endpoint/interface/enabled) and **keeps** the
/// agent-managed ones (state_dir/bootstrap_token/private_key_file/poll_interval_secs
/// etc.) — otherwise saving settings would drop the keys install.ps1 wrote and break the agent config.
pub(crate) fn rebuild_config(
    existing: &str,
    server_url: &str,
    device_name: &str,
    hub_endpoint: &str,
) -> String {
    let config = parse_agent_toml(existing);
    let mut out = String::new();
    let push = |out: &mut String, key: &str, value: &str| {
        out.push_str(&format!("{key} = {value}\n"));
    };
    push(&mut out, "server_url", &quote(server_url));
    if let Some(value) = config.get("state_dir") {
        push(&mut out, "state_dir", &quote(value));
    }
    if let Some(value) = config.get("bootstrap_token") {
        push(&mut out, "bootstrap_token", &quote(value));
    }
    push(&mut out, "device_name", &quote(device_name));
    out.push('\n');
    out.push_str("[dataplane]\n");
    out.push_str("enabled = true\n");
    // The real tunnel name is wg-meshlet per install.ps1/README (backend default meshlet),
    // no longer hardcoded as "WireGuard".
    out.push_str("interface = \"wg-meshlet\"\n");
    if let Some(value) = config.get("private_key_file") {
        push(&mut out, "private_key_file", &quote(value));
    }
    push(&mut out, "hub_endpoint", &quote(hub_endpoint));
    if let Some(value) = config.get("poll_interval_secs") {
        out.push_str(&format!("poll_interval_secs = {value}\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_dir_matches_install_script_convention() {
        let got = state_dir_from_local(r"C:\Users\bob\AppData\Local");
        assert!(got.contains("meshlet"));
        assert!(got.contains("state"));
        assert!(got.starts_with(r"C:\Users\bob\AppData\Local"));
    }

    #[test]
    fn config_path_matches_install_script_convention() {
        let got = config_path_from_local(r"C:\Users\bob\AppData\Local");
        assert!(got.contains("meshlet"));
        assert!(got.contains("agent.toml"));
        assert!(got.starts_with(r"C:\Users\bob\AppData\Local"));
    }

    #[test]
    fn save_config_preserves_agent_managed_keys() {
        // The settings page may only change server_url/device_name/interface/hub_endpoint; the other keys must survive.
        let existing = "server_url = \"https://old.example.com\"\n\
                        state_dir = \"C:\\\\Users\\\\bob\\\\AppData\\\\Local\\\\meshlet\\\\state\"\n\
                        bootstrap_token = \"bt-123\"\n\
                        device_name = \"old-name\"\n\
                        \n\
                        [dataplane]\n\
                        enabled = true\n\
                        interface = \"meshlet\"\n\
                        private_key_file = \"C:\\\\keys\\\\priv.key\"\n\
                        hub_endpoint = \"1.2.3.4:51820\"\n\
                        poll_interval_secs = 30\n";
        let rebuilt = rebuild_config(
            existing,
            "https://new.example.com",
            "new-name",
            "5.6.7.8:51820",
        );
        assert!(rebuilt.contains("server_url = \"https://new.example.com\""));
        assert!(rebuilt.contains("device_name = \"new-name\""));
        assert!(rebuilt.contains("hub_endpoint = \"5.6.7.8:51820\""));
        assert!(rebuilt.contains("interface = \"wg-meshlet\""));
        assert!(rebuilt.contains("state_dir"));
        assert!(rebuilt.contains("bootstrap_token"));
        assert!(rebuilt.contains("private_key_file"));
        assert!(rebuilt.contains("poll_interval_secs = 30"));
        assert!(!rebuilt.contains("\"WireGuard\""));
    }

    #[test]
    fn save_config_handles_missing_optional_keys() {
        let rebuilt = rebuild_config("", "https://x", "dev", "9.9.9.9:1");
        assert!(rebuilt.contains("server_url = \"https://x\""));
        assert!(rebuilt.contains("interface = \"wg-meshlet\""));
        assert!(!rebuilt.contains("state_dir"));
    }

    #[test]
    fn channel_defaults_to_stable_when_unconfigured() {
        // A machine with no [upgrade] section must read as stable: the agent's
        // own default. A dev-looking build string is not evidence of a channel.
        assert_eq!(
            channel_from_toml("server_url = \"http://hub:8080\"\n"),
            "stable"
        );
        assert_eq!(channel_from_toml(""), "stable");
        assert_eq!(
            channel_from_toml("[upgrade]\nindex_url = \"https://x\"\n"),
            "stable"
        );
    }

    #[test]
    fn channel_reads_the_upgrade_section() {
        assert_eq!(channel_from_toml("[upgrade]\nchannel = \"dev\"\n"), "dev");
        assert_eq!(
            channel_from_toml("[upgrade]\nchannel=\"stable\"\n"),
            "stable"
        );
        // Comments and blank lines around the key are tolerated (TOML reality).
        assert_eq!(
            channel_from_toml("[upgrade]\n  # release channel\n  channel = \"dev\"  \n"),
            "dev"
        );
    }

    /// `parse_agent_toml` flattens every section, so a `channel` key elsewhere
    /// must not leak into the release channel: only `[upgrade]` counts.
    #[test]
    fn channel_ignores_the_same_key_in_another_section() {
        let toml = "[server]\nchannel = \"dev\"\n\n[upgrade]\nindex_url = \"https://x\"\n";
        assert_eq!(channel_from_toml(toml), "stable");
        let toml = "[server]\nchannel = \"dev\"\n\n[upgrade]\nchannel = \"stable\"\n";
        assert_eq!(channel_from_toml(toml), "stable");
    }

    /// An unknown value is surfaced verbatim: the agent fails closed on it, so
    /// the UI must not pretend it is `stable`.
    #[test]
    fn channel_surfaces_an_unknown_value_verbatim() {
        assert_eq!(
            channel_from_toml("[upgrade]\nchannel = \"nightly\"\n"),
            "nightly"
        );
    }

    #[test]
    fn tunnel_backend_defaults_to_service_when_unconfigured() {
        assert_eq!(tunnel_backend_from_toml(""), "service");
        assert_eq!(
            tunnel_backend_from_toml("[dataplane]\nenabled = true\ninterface = \"wg-meshlet\"\n"),
            "service"
        );
    }

    #[test]
    fn tunnel_backend_reads_the_dataplane_section() {
        assert_eq!(
            tunnel_backend_from_toml("[dataplane]\ntunnel_backend = \"nt\"\n"),
            "nt"
        );
        assert_eq!(
            tunnel_backend_from_toml("[dataplane]\ntunnel_backend=\"service\"\n"),
            "service"
        );
    }

    #[test]
    fn tunnel_backend_ignores_the_same_key_in_another_section() {
        let toml = "[other]\ntunnel_backend = \"nt\"\n\n[dataplane]\nenabled = true\n";
        assert_eq!(tunnel_backend_from_toml(toml), "service");
    }

    /// The deployed config for this machine: external tunnel service, no
    /// [upgrade] section. Pins what the panel is expected to show today.
    #[test]
    fn the_shipped_config_reads_as_service_and_stable() {
        let toml = "server_url = \"http://106.14.216.177:8080\"\n\
                    device_name = \"cuihaitao\"\n\
                    \n\
                    [dataplane]\n\
                    enabled = true\n\
                    interface = \"wg-meshlet\"\n\
                    poll_interval_secs = 30\n\
                    \n\
                    [dataplane.egress]\n\
                    active_backup = [\"WLAN 7\"]\n";
        assert_eq!(channel_from_toml(toml), "stable");
        assert_eq!(tunnel_backend_from_toml(toml), "service");
    }
}
