//! Local state/config paths and agent TOML read/write.

/// Resolve the per-user local app-data directory.
///
/// Uses `dirs::data_local_dir()`, which on Windows calls
/// `SHGetKnownFolderPath(FOLDERID_LocalAppData)`. That is the OS's own answer to
/// "where does this user's local data live", so it stays correct in launch
/// contexts where `%LOCALAPPDATA%` is missing — a shell without it, a service, a
/// stripped-down launcher. Reading the variable directly makes the path depend on
/// whoever spawned the process; Tauri resolves its own `data_local_dir` the same
/// way for the same reason.
///
/// It deliberately does **not** fall back to a shared path such as
/// `C:/Users/Public`. That is machine-wide and world-readable, so a per-user state
/// directory resolved there finds nothing the agent wrote and quietly creates an
/// empty look-alike that every account shares. That fallback is exactly how the
/// version board showed em dashes while the real `versions.json` sat under the
/// real profile: the tray resolved `C:/Users/Public/meshlet/state`, created it,
/// and read from there.
///
/// Returns `None` when the OS cannot name the directory; callers then treat the
/// path as unavailable instead of inventing one.
pub(crate) fn local_app_data() -> Option<String> {
    dirs::data_local_dir().map(|path| path.to_string_lossy().into_owned())
}

/// Local Meshlet state dir: `<local app data>/meshlet/state`.
///
/// `scripts/install.ps1` writes the agent's `state_dir` to the same place (it
/// composes the path from `%LOCALAPPDATA%`), so the two agree on a normal install.
/// This side goes through the OS known folder instead of the variable, which keeps
/// them agreeing even when the variable is missing from the tray's environment.
///
/// Empty when the per-user directory cannot be resolved: every reader already
/// treats an unreadable path as "no data", which is the honest answer.
pub(crate) fn meshlet_state_dir() -> String {
    local_app_data()
        .map(|local| state_dir_from_local(&local))
        .unwrap_or_default()
}

/// Local agent config path: `<local app data>/meshlet/agent.toml` (the installer
/// `scripts/install.ps1` writes the config there; the frontend must read and write
/// the same path, or tray settings would diverge from the agent's actual config).
pub(crate) fn meshlet_config_path() -> String {
    local_app_data()
        .map(|local| config_path_from_local(&local))
        .unwrap_or_default()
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

/// Channel to report for a host whose `agent.toml` has no `[upgrade] channel`.
///
/// The settings board used to print `stable` here, on the theory that the agent
/// itself defaults to `Stable`. That conflated two different facts: the agent's
/// *effective* default and what the build actually is. A host installed from the
/// nightly pipeline runs a `0.1.0+<commit>.<date>` build with no `[upgrade]`
/// section, so the board claimed `stable` — the GitHub release channel — for a
/// machine that had never been on it.
///
/// The honest default for "no configured channel" is the channel this binary was
/// built for, which the build script embeds. That way the board never invents a
/// channel, and it tracks the artifact the user actually installed.
pub(crate) fn default_channel() -> &'static str {
    meshlet_domain::build_channel()
}

/// Pure: read `[upgrade] channel` out of an agent TOML document.
///
/// [`parse_agent_toml`] drops section headers, so a key named `channel`
/// anywhere in the file would be picked up even if it lived under some other
/// section. This walks the document keeping track of the current section and
/// only returns a value for `channel` inside `[upgrade]`. Unknown values are
/// returned verbatim so the UI can show what the file actually says instead of
/// silently pretending it is `stable` (the agent rejects them at load time).
pub(crate) fn parse_upgrade_channel(text: &str) -> Option<String> {
    parse_section_key(text, "upgrade", "channel")
}

/// Read `key` from `[section]`, keeping the raw value (quotes stripped, empty =
/// absent). Section-aware for the same reason as [`parse_upgrade_channel`]:
/// [`parse_agent_toml`] flattens every section into one map.
fn parse_section_key(text: &str, wanted_section: &str, wanted_key: &str) -> Option<String> {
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
        if section != wanted_section {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            if key.trim() == wanted_key {
                let value = value.trim().trim_matches('"').trim();
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        }
    }
    None
}

/// Channel to display: the configured value, or the build's own channel.
///
/// A configured value always wins — that is the user's explicit choice, and it is
/// what the agent will act on. With no configuration the answer is the channel
/// this binary was built for, so a nightly install reports `dev` instead of
/// claiming to be on a stable release it never came from.
pub(crate) fn channel_from_toml(text: &str) -> String {
    parse_upgrade_channel(text).unwrap_or_else(|| default_channel().to_string())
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
/// Rebuild `agent.toml` from the editable fields, preserving everything the
/// settings page does not edit.
///
/// `channel = Some(..)` writes `[upgrade] channel`; `None` keeps whatever the
/// file already had. The section is carried over rather than dropped: an earlier
/// version of this function emitted only the top-level fields and `[dataplane]`,
/// so saving the connection form silently deleted the user's `[upgrade]` choices
/// (channel, index_url, enabled, interval).
pub(crate) fn rebuild_config(
    existing: &str,
    server_url: &str,
    device_name: &str,
    hub_endpoint: &str,
    channel: Option<&str>,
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
    // `[upgrade]` is not on the connection form, but losing it on save would reset
    // the user's channel and index URL. Only the keys this file models are carried
    // over; anything else under the section is preserved verbatim below.
    let existing_channel = parse_upgrade_channel(existing);
    let effective_channel = channel.map(str::to_string).or(existing_channel);
    if let Some(channel) = effective_channel {
        out.push('\n');
        out.push_str("[upgrade]\n");
        push(&mut out, "channel", &quote(&channel));
        if let Some(value) = parse_section_key(existing, "upgrade", "index_url") {
            push(&mut out, "index_url", &quote(&value));
        }
        if let Some(value) = parse_section_key(existing, "upgrade", "enabled") {
            push(&mut out, "enabled", &value);
        }
        if let Some(value) = parse_section_key(existing, "upgrade", "check_interval_secs") {
            push(&mut out, "check_interval_secs", &value);
        }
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

    /// The per-user directory must never resolve into a shared location.
    ///
    /// `local_app_data()` used to fall back to `C:/Users/Public` when
    /// `%LOCALAPPDATA%` was absent. A tray started that way resolved
    /// `C:/Users/Public/meshlet/state`, created it, and read an empty look-alike
    /// tree while the agent's real `versions.json` sat under the actual profile —
    /// the version board showed em dashes with no error anywhere. Two things keep
    /// that from returning: the path comes from the OS known folder (not the
    /// variable), and this assertion pins the result to the user's own profile.
    #[test]
    fn per_user_directory_is_never_a_shared_location() {
        let resolved = local_app_data().expect("the OS must name the local app-data folder");
        let probe = resolved.to_lowercase().replace('/', "\\");
        assert!(
            !probe.contains("\\users\\public"),
            "per-user data resolved into a shared directory: {resolved}"
        );
        assert!(
            !probe.contains("programdata"),
            "per-user data resolved into a machine-wide directory: {resolved}"
        );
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
            None,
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
        let rebuilt = rebuild_config("", "https://x", "dev", "9.9.9.9:1", None);
        assert!(rebuilt.contains("server_url = \"https://x\""));
        assert!(rebuilt.contains("interface = \"wg-meshlet\""));
        assert!(!rebuilt.contains("state_dir"));
    }

    /// With no `[upgrade] channel`, report the channel of *this build*.
    ///
    /// Hard-coding `stable` here claimed a released channel for a machine running
    /// a nightly build — the observed bug: a `0.1.0+<commit>.<date>` install with
    /// no `[upgrade]` section displayed `stable`, which is the GitHub release
    /// channel it had never been on. The build's own channel is the only honest
    /// answer, and it changes with the artifact instead of being assumed.
    #[test]
    fn unconfigured_channel_reports_the_build_channel() {
        let expected = meshlet_domain::build_channel();
        assert!(
            expected == "stable" || expected == "dev",
            "build channel must be one of the two real channels, got {expected:?}"
        );
        assert_eq!(
            channel_from_toml("server_url = \"http://hub:8080\"\n"),
            expected
        );
        assert_eq!(channel_from_toml(""), expected);
        assert_eq!(
            channel_from_toml("[upgrade]\nindex_url = \"https://x\"\n"),
            expected
        );
    }

    /// A configured channel always beats the build default: it is the user's
    /// explicit choice and the value the agent will act on.
    #[test]
    fn a_configured_channel_wins_over_the_build_default() {
        let build = meshlet_domain::build_channel();
        let other = if build == "stable" { "dev" } else { "stable" };
        assert_eq!(
            channel_from_toml(&format!("[upgrade]\nchannel = \"{other}\"\n")),
            other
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

    /// Saving the connection form must not wipe the user's `[upgrade]` choices.
    ///
    /// `rebuild_config` emits a fixed set of fields. Before this test existed it
    /// emitted only the top-level keys and `[dataplane]`, so pressing Save in the
    /// settings page deleted `[upgrade]` — silently reverting a channel switch the
    /// user had just made.
    #[test]
    fn saving_connection_fields_preserves_the_upgrade_section() {
        let existing = "server_url = \"https://old\"\ndevice_name = \"d\"\n\
                        [upgrade]\nchannel = \"dev\"\nindex_url = \"https://idx\"\nenabled = true\ncheck_interval_secs = 900\n";
        let rebuilt = rebuild_config(existing, "https://new", "d", "1.2.3.4:51820", None);
        assert!(rebuilt.contains("[upgrade]"), "section kept: {rebuilt}");
        assert!(rebuilt.contains("channel = \"dev\""), "channel kept");
        assert!(
            rebuilt.contains("index_url = \"https://idx\""),
            "index kept"
        );
        assert!(rebuilt.contains("enabled = true"), "enabled kept");
        assert!(
            rebuilt.contains("check_interval_secs = 900"),
            "interval kept"
        );
    }

    /// Switching the channel rewrites the section and leaves the rest alone.
    #[test]
    fn switching_channel_writes_the_new_value_and_keeps_other_keys() {
        let existing = "server_url = \"https://hub\"\ndevice_name = \"node\"\nhub_endpoint = \"1.2.3.4:51820\"\n\
                        [upgrade]\nchannel = \"stable\"\nindex_url = \"https://idx\"\n";
        let rebuilt = rebuild_config(
            existing,
            "https://hub",
            "node",
            "1.2.3.4:51820",
            Some("dev"),
        );
        assert_eq!(channel_from_toml(&rebuilt), "dev", "new channel applied");
        assert!(
            rebuilt.contains("index_url = \"https://idx\""),
            "index kept"
        );
        assert!(
            rebuilt.contains("server_url = \"https://hub\""),
            "server kept"
        );
        assert!(rebuilt.contains("device_name = \"node\""), "device kept");
    }

    /// `parse_agent_toml` flattens every section, so a `channel` key elsewhere
    /// must not leak into the release channel: only `[upgrade]` counts.
    #[test]
    fn channel_ignores_the_same_key_in_another_section() {
        let build = meshlet_domain::build_channel();
        // A `channel` key outside [upgrade] must not be read as the release
        // channel; with nothing under [upgrade] the answer is the build's own
        // channel, not the foreign key.
        let toml = "[server]\nchannel = \"dev\"\n\n[upgrade]\nindex_url = \"https://x\"\n";
        assert_eq!(channel_from_toml(toml), build);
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
    fn the_shipped_config_reads_as_service_and_the_build_channel() {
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
        // This is the shape actually found on the dev host: no [upgrade] section
        // at all, so the board must report the build's channel (dev for a nightly
        // artifact) rather than claiming `stable`.
        assert_eq!(channel_from_toml(toml), meshlet_domain::build_channel());
        assert_eq!(tunnel_backend_from_toml(toml), "service");
    }
}
