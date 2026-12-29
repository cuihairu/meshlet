//! Machine-wide state/config paths and agent TOML read/write.

/// Resolve the machine-wide ProgramData directory on Windows.
///
/// Meshlet installs per-machine: the SCM runs `MeshletAgent` as LocalSystem,
/// WireGuardNT creates a machine-wide adapter, and the node identity
/// (`agent.toml`, `agent.key`, `state\`) must be shared across Windows accounts.
/// `%LOCALAPPDATA%` would be both wrong (two accounts -> two identities) and
/// unsafe (a normal user could replace an executable/KEY executed by SYSTEM).
///
/// We read `%PROGRAMDATA%` rather than `dirs::data_dir()`, because on Windows
/// `dirs::data_dir()` is `%APPDATA%` (per-user Roaming), not ProgramData.
/// `C:\ProgramData` is the documented fallback when the variable is absent.
/// Non-Windows builds keep the local data dir so host-side tests still work.
pub(crate) fn machine_data_dir() -> Option<String> {
    #[cfg(windows)]
    {
        Some(
            std::env::var("PROGRAMDATA")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| r"C:\ProgramData".to_string()),
        )
    }
    #[cfg(not(windows))]
    {
        dirs::data_local_dir().map(|path| path.to_string_lossy().into_owned())
    }
}

/// Kept for callers that explicitly need the per-user local app-data directory.
#[allow(dead_code)]
pub(crate) fn local_app_data() -> Option<String> {
    dirs::data_local_dir().map(|path| path.to_string_lossy().into_owned())
}

/// Meshlet state dir on Windows: `C:\ProgramData\meshlet\state`.
///
/// `scripts/install.ps1` passes the same path as `state_dir` to
/// `meshlet-agent --init-config`, so the tray's local IPC socket and handoff
/// file resolve to the same endpoint the LocalSystem agent created.
/// Empty when the OS cannot name ProgramData (every reader treats an empty path
/// as "no data" instead of inventing a per-user look-alike).
pub(crate) fn meshlet_state_dir() -> String {
    machine_data_dir()
        .map(|data| state_dir_from_local(&data))
        .unwrap_or_default()
}

/// Machine-wide agent config path: `C:\ProgramData\meshlet\agent.toml`.
pub(crate) fn meshlet_config_path() -> String {
    machine_data_dir()
        .map(|data| config_path_from_local(&data))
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

/// Pure: read the `[ssh_config_sync]` switches as `(enabled, manage_include)`.
///
/// `None` = the section/key is absent, which is not the same as `false`: the
/// agent's default for both is `false`, but the panel must be able to tell
/// "never configured" from "explicitly turned off" when it decides whether to
/// write a section back. Both keys are read section-aware for the same reason
/// as [`parse_upgrade_channel`] — [`parse_agent_toml`] flattens every section.
pub(crate) fn ssh_config_sync_from_toml(text: &str) -> (Option<bool>, Option<bool>) {
    (
        parse_section_key(text, "ssh_config_sync", "enabled").map(|v| v == "true"),
        parse_section_key(text, "ssh_config_sync", "manage_include").map(|v| v == "true"),
    )
}

/// Section-aware scalar reader shared by the P1 settings readers: `None` when
/// the key is absent (or empty after stripping quotes), `Some(raw)` otherwise —
/// booleans keep verbatim (`"true"`/`"false"`, unknown strings surfaced by the
/// UI rather than coerced) and numbers are parsed strictly.
fn section_scalar(text: &str, section: &str, key: &str) -> Option<String> {
    parse_section_key(text, section, key)
}

/// Pure: read `[dataplane.direct_connect]` for the settings panel.
/// `None` = key absent (the agent's default applies: enabled on, port 51820,
/// LAN discovery off).
pub(crate) fn direct_connect_from_toml(text: &str) -> DirectConnectView {
    DirectConnectView {
        enabled: section_scalar(text, "dataplane.direct_connect", "enabled").map(|v| v == "true"),
        listen_port: section_scalar(text, "dataplane.direct_connect", "listen_port")
            .and_then(|v| v.parse().ok()),
        lan_discovery: section_scalar(text, "dataplane.direct_connect", "lan_discovery")
            .map(|v| v == "true"),
    }
}

/// `[dataplane.direct_connect]` keys the panel edits; `None` = absent (the
/// agent's default applies).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DirectConnectView {
    /// Absent = default `true`; `"false"` → `Some(false)`.
    pub enabled: Option<bool>,
    /// Absent = default `51820`.
    pub listen_port: Option<u16>,
    /// Absent = default `false`.
    pub lan_discovery: Option<bool>,
}

/// Pure: read `[dataplane.egress] active_backup` / `metered` as name lists.
/// Absent key → `None` (distinct from `Some(vec![])`, an explicit empty list).
pub(crate) fn egress_from_toml(text: &str) -> EgressView {
    EgressView {
        active_backup: section_list(text, "dataplane.egress", "active_backup"),
        metered: section_list(text, "dataplane.egress", "metered"),
    }
}

/// `[dataplane.egress]` name lists the panel edits; `None` = key absent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct EgressView {
    /// Priority-ordered interface names (may be empty = feature off).
    pub active_backup: Option<Vec<String>>,
    /// Metered subset of `active_backup`.
    pub metered: Option<Vec<String>>,
}

/// Section-aware array reader: parses the line's `value` as a TOML string array
/// (`["a", "b"]`). `None` when the key is absent or the value is not a string
/// array (a hand-edited file must degrade to "absent", never to a wrong list).
fn section_list(text: &str, section: &str, key: &str) -> Option<Vec<String>> {
    let raw = parse_section_key(text, section, key)?;
    parse_toml_string_array(&raw)
}

/// Pure: parse a TOML inline array of strings (`["a", "b"]`); `None` when it is
/// not one. Unknown entries (numbers, nested arrays) fail the whole parse rather
/// than being partially accepted — the agent would reject the file at load, so
/// the panel must show the key as unreadable instead of a half-truth.
fn parse_toml_string_array(raw: &str) -> Option<Vec<String>> {
    let inner = raw.trim().strip_prefix('[')?.strip_suffix(']')?;
    let mut out = Vec::new();
    for part in inner.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue; // `[]` and trailing-comma forms
        }
        let value = part.strip_prefix('"')?.strip_suffix('"')?;
        out.push(value.replace("\\\"", "\""));
    }
    Some(out)
}

/// Pure: read `[mcp]` for the settings panel. `None` = absent (agent default:
/// disabled, port 0 = random).
pub(crate) fn mcp_from_toml(text: &str) -> McpView {
    McpView {
        enabled: section_scalar(text, "mcp", "enabled").map(|v| v == "true"),
        port: section_scalar(text, "mcp", "port").and_then(|v| v.parse().ok()),
    }
}

/// `[mcp]` keys the panel edits; `None` = absent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct McpView {
    /// Absent = default `false`.
    pub enabled: Option<bool>,
    /// Absent = default `0` (random port).
    pub port: Option<u16>,
}

/// Pure: read `[upgrade] enabled` / `check_interval_secs` / `proxy` for the
/// panel. `None` = absent (agent defaults: off, 86400s, env-proxy fallback).
pub(crate) fn upgrade_from_toml(text: &str) -> UpgradeView {
    UpgradeView {
        enabled: section_scalar(text, "upgrade", "enabled").map(|v| v == "true"),
        check_interval_secs: section_scalar(text, "upgrade", "check_interval_secs")
            .and_then(|v| v.parse().ok()),
        proxy: section_scalar(text, "upgrade", "proxy"),
    }
}

/// `[upgrade]` scheduling keys the panel edits (channel lives in
/// [`channel_from_toml`]); `None` = absent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct UpgradeView {
    /// Absent = default `false`.
    pub enabled: Option<bool>,
    /// Absent = default `86400` (24h).
    pub check_interval_secs: Option<u64>,
    /// Absent = no configured proxy (the downloader falls back to
    /// `HTTP_PROXY`/`HTTPS_PROXY` env).
    pub proxy: Option<String>,
}

/// Pure: read `[tray]` for the settings panel. `None` = absent (agent default:
/// both off).
pub(crate) fn tray_from_toml(text: &str) -> TrayView {
    TrayView {
        notifications: section_scalar(text, "tray", "notifications").map(|v| v == "true"),
        status_notifier_item: section_scalar(text, "tray", "status_notifier_item")
            .map(|v| v == "true"),
    }
}

/// `[tray]` switches the panel edits; `None` = absent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct TrayView {
    /// Absent = default `false` (no local notification popups).
    pub notifications: Option<bool>,
    /// Absent = default `false`.
    pub status_notifier_item: Option<bool>,
}

/// Extra keys the settings page may write but that are not part of the
/// connection form. Every field is optional: `None` means "keep whatever the
/// file already has", so a caller that only changes one area can never clobber
/// another (the same rule [`rebuild_config`] applies to the agent-managed keys).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct RebuildExtras<'a> {
    /// `[upgrade] channel`; `None` keeps the existing value.
    pub channel: Option<&'a str>,
    /// `[dataplane] tunnel_backend`; `None` keeps the existing value (and
    /// emits nothing when the file never had one — the agent default `service`
    /// then applies, same as before this key was editable).
    pub tunnel_backend: Option<&'a str>,
    /// `[ssh_config_sync] enabled`; `None` keeps the existing value.
    pub ssh_enabled: Option<bool>,
    /// `[ssh_config_sync] manage_include`; `None` keeps the existing value.
    pub ssh_manage_include: Option<bool>,
    /// `[dataplane.direct_connect] enabled`; `None` keeps the existing value.
    pub direct_connect_enabled: Option<bool>,
    /// `[dataplane.direct_connect] listen_port`; `None` keeps the existing
    /// value. The agent rejects `0` at load, so the setter validates first.
    pub direct_connect_listen_port: Option<u16>,
    /// `[dataplane.direct_connect] lan_discovery`; `None` keeps the existing
    /// value.
    pub direct_connect_lan_discovery: Option<bool>,
    /// `[dataplane.egress] active_backup` (interface names); `None` keeps the
    /// existing value, `Some(vec![])` clears it (empty = feature off).
    pub egress_active_backup: Option<&'a [&'a str]>,
    /// `[dataplane.egress] metered`; same `None` = keep semantics. The agent
    /// rejects names not present in `active_backup`, so the setter validates.
    pub egress_metered: Option<&'a [&'a str]>,
    /// `[mcp] enabled`; `None` keeps the existing value.
    pub mcp_enabled: Option<bool>,
    /// `[mcp] port`; `None` keeps the existing value (`0` = random port, a
    /// legal agent value).
    pub mcp_port: Option<u16>,
    /// `[upgrade] enabled`; `None` keeps the existing value.
    pub upgrade_enabled: Option<bool>,
    /// `[upgrade] check_interval_secs`; `None` keeps the existing value. The
    /// agent rejects `< 1` at load, so the setter validates first.
    pub upgrade_check_interval_secs: Option<u64>,
    /// `[upgrade] proxy`; `None` keeps the existing value, `Some("")` removes
    /// the key (back to the env-proxy fallback), `Some(url)` sets it — the
    /// agent validates the URL at load, so the setter validates first.
    pub upgrade_proxy: Option<&'a str>,
    /// `[tray] notifications`; `None` keeps the existing value.
    pub tray_notifications: Option<bool>,
    /// `[tray] status_notifier_item`; `None` keeps the existing value.
    pub tray_status_notifier_item: Option<bool>,
}

/// The active (uncommented) `key` of a line, if it is a `key = value` line.
///
/// A free `fn` rather than a closure: elided input/output lifetimes unify
/// correctly only at `fn` items, and this returns a borrow of its argument.
/// Shared by [`rebuild_config`]'s top-level carry and [`rebuild_section`].
fn active_key(line: &str) -> Option<&str> {
    let line = line.split('#').next().unwrap_or("").trim();
    line.split_once('=').map(|(key, _)| key.trim())
}

/// Render interface names as a TOML inline string array (`["a", "b"]`).
fn toml_string_array<S: AsRef<str>>(names: &[S]) -> String {
    let items = names
        .iter()
        .map(|name| quote(name.as_ref()))
        .collect::<Vec<_>>();
    format!("[{}]", items.join(", "))
}

/// Rebuild one `[section]`: emit the header, write every managed key whose
/// effective value is `Some`, then carry the section's remaining lines verbatim
/// (comments and unmodelled keys survive; a key whose effective value is `None`
/// is also carried as-is — a malformed value we could not parse is never
/// silently dropped).
///
/// Returns `None` when the section is absent from the file *and* no override
/// carries a value — the "do not invent a section" rule: a panel that never
/// opened the SSH card must not conjure `[ssh_config_sync]` out of a Save.
/// `overrides` is `(key, effective_value)`; the caller resolves
/// `extras.or(existing)` so a `None` there means "absent on both sides".
fn rebuild_section(
    header: &str,
    section: Option<&[&str]>,
    overrides: &[(&str, Option<String>)],
) -> Option<Vec<String>> {
    if section.is_none() && !overrides.iter().any(|(_, value)| value.is_some()) {
        return None;
    }
    let mut lines = vec![format!("[{header}]")];
    for (key, value) in overrides {
        if let Some(value) = value {
            lines.push(format!("{key} = {value}"));
        }
    }
    if let Some(existing_lines) = section {
        for line in existing_lines {
            let written = active_key(line).is_some_and(|key| {
                overrides
                    .iter()
                    .any(|(managed, value)| *managed == key && value.is_some())
            });
            if written {
                continue; // already written from its effective value above
            }
            lines.push((*line).to_string());
        }
    }
    Some(lines)
}

/// Append a section produced by [`rebuild_section`] (leading blank line,
/// `[header]`, then its lines), or nothing when it returned `None`.
fn write_section(out: &mut String, lines: Option<Vec<String>>) {
    let Some(lines) = lines else { return };
    out.push('\n');
    for line in lines {
        out.push_str(&line);
        out.push('\n');
    }
}

/// Pure config rebuild (testable): rewrites only the keys the settings page
/// manages and carries everything else over **line by line**.
///
/// An earlier version rebuilt the file from a fixed template: it emitted a
/// known set of keys and re-created `[upgrade]` by hand, so any key or section
/// it did not model was silently deleted by pressing Save — `[upgrade]` was
/// the first casualty (channel/index_url), and `device_token`,
/// `[dataplane.*]` sub-tables and `[ssh_config_sync] target_homes` were still
/// exposed. The rule now: managed keys are emitted from the form/extras, and
/// every other line of the existing document survives verbatim.
///
/// `RebuildExtras` carries the non-connection switches: `channel` writes
/// `[upgrade] channel`; `tunnel_backend` writes `[dataplane] tunnel_backend`;
/// `ssh_enabled` / `ssh_manage_include` write the `[ssh_config_sync]` section;
/// the P1 keys write `[dataplane.direct_connect]`, `[dataplane.egress]`,
/// `[mcp]`, the `[upgrade]` schedule (`enabled` / `check_interval_secs`) and
/// `[tray]`. Each `None` keeps whatever the file already had — a caller that
/// only changes one area can never clobber another.
///
/// Section writing goes through [`rebuild_section`]: managed keys are emitted
/// first, the section's other lines are carried verbatim, and a section that
/// is absent with no override value is not invented.
pub(crate) fn rebuild_config(
    existing: &str,
    server_url: &str,
    device_name: &str,
    hub_endpoint: &str,
    extras: &RebuildExtras<'_>,
) -> String {
    let config = parse_agent_toml(existing);
    // Split the document into its leading key/value block plus one block per
    // `[section]` header, keeping every raw line. Lines are only *replaced*
    // when a managed key is involved; everything else is copied as-is.
    let mut blocks: Vec<(Option<String>, Vec<&str>)> = vec![(None, Vec::new())];
    for line in existing.lines() {
        // Header detection ignores a trailing comment (`[upgrade] # note`) the
        // same way `parse_section_key` does, but the *raw* line is what gets
        // carried — comments are never rewritten.
        let head = line.split('#').next().unwrap_or("").trim();
        if head.starts_with('[') && head.ends_with(']') {
            blocks.push((Some(head[1..head.len() - 1].trim().to_string()), Vec::new()));
        } else {
            blocks
                .last_mut()
                .expect("blocks starts non-empty")
                .1
                .push(line);
        }
    }
    let block_of = |header: &str| {
        blocks
            .iter()
            .position(|(name, _)| name.as_deref() == Some(header))
    };
    let lines_of = |header: &str| block_of(header).map(|index| blocks[index].1.as_slice());

    let mut out = String::new();
    let push = |out: &mut String, key: &str, value: &str| {
        out.push_str(&format!("{key} = {value}\n"));
    };

    // ---- top level: the four connection keys, then everything else ----
    push(&mut out, "server_url", &quote(server_url));
    if let Some(value) = config.get("state_dir") {
        push(&mut out, "state_dir", &quote(value));
    }
    if let Some(value) = config.get("bootstrap_token") {
        push(&mut out, "bootstrap_token", &quote(value));
    }
    push(&mut out, "device_name", &quote(device_name));
    for line in &blocks[0].1 {
        // Skip the keys emitted above (their current value is already written
        // from the form / the parsed document); carry the rest — `device_token`
        // and any future top-level key must survive a Save.
        if matches!(
            active_key(line),
            Some("server_url") | Some("device_name") | Some("state_dir") | Some("bootstrap_token")
        ) {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }

    // ---- [dataplane]: managed keys, then any key this file does not model ----
    out.push('\n');
    out.push_str("[dataplane]\n");
    out.push_str("enabled = true\n");
    // The real tunnel name is wg-meshlet per install.ps1/README (backend default meshlet),
    // no longer hardcoded as "WireGuard".
    out.push_str("interface = \"wg-meshlet\"\n");
    // `tunnel_backend`: the requested value wins, else keep what the file has,
    // else emit nothing so the agent's own default (`service`) stays in force.
    let backend = extras
        .tunnel_backend
        .map(str::to_string)
        .or_else(|| parse_tunnel_backend(existing));
    if let Some(backend) = backend {
        push(&mut out, "tunnel_backend", &quote(&backend));
    }
    if let Some(value) = config.get("private_key_file") {
        push(&mut out, "private_key_file", &quote(value));
    }
    push(&mut out, "hub_endpoint", &quote(hub_endpoint));
    if let Some(value) = config.get("poll_interval_secs") {
        out.push_str(&format!("poll_interval_secs = {value}\n"));
    }
    const DATAPLANE_MANAGED: [&str; 6] = [
        "enabled",
        "interface",
        "tunnel_backend",
        "private_key_file",
        "hub_endpoint",
        "poll_interval_secs",
    ];
    if let Some(index) = block_of("dataplane") {
        for line in &blocks[index].1 {
            if active_key(line).is_some_and(|key| DATAPLANE_MANAGED.contains(&key)) {
                continue;
            }
            out.push_str(line);
            out.push('\n');
        }
    }

    // ---- [upgrade]: channel + schedule + proxy managed, everything else carried ----
    let existing_channel = parse_upgrade_channel(existing);
    let effective_channel = extras.channel.map(str::to_string).or(existing_channel);
    let existing_upgrade = upgrade_from_toml(existing);
    // `None` = keep whatever the file has (rebuild_section carries the line);
    // `Some(url)` writes it; `Some("")` writes `proxy = ""`, which the agent
    // reads as "unset" (its loader trims blanks to `None`) — the clear path.
    let effective_proxy = extras
        .upgrade_proxy
        .map(|value| quote(value))
        .or_else(|| existing_upgrade.proxy.as_deref().map(quote));
    write_section(
        &mut out,
        rebuild_section(
            "upgrade",
            lines_of("upgrade"),
            &[
                ("channel", effective_channel.as_deref().map(quote)),
                (
                    "enabled",
                    extras
                        .upgrade_enabled
                        .or(existing_upgrade.enabled)
                        .map(|v| v.to_string()),
                ),
                (
                    "check_interval_secs",
                    extras
                        .upgrade_check_interval_secs
                        .or(existing_upgrade.check_interval_secs)
                        .map(|v| v.to_string()),
                ),
                ("proxy", effective_proxy),
            ],
        ),
    );

    // ---- [ssh_config_sync]: switches written when the panel changed them,
    // otherwise carried verbatim; `target_homes` and comments always survive ----
    let (existing_ssh_enabled, existing_ssh_manage) = ssh_config_sync_from_toml(existing);
    write_section(
        &mut out,
        rebuild_section(
            "ssh_config_sync",
            lines_of("ssh_config_sync"),
            &[
                (
                    "enabled",
                    extras
                        .ssh_enabled
                        .or(existing_ssh_enabled)
                        .map(|v| v.to_string()),
                ),
                (
                    "manage_include",
                    extras
                        .ssh_manage_include
                        .or(existing_ssh_manage)
                        .map(|v| v.to_string()),
                ),
            ],
        ),
    );

    // ---- [dataplane.direct_connect]: P1 panel keys, rest carried ----
    let existing_dc = direct_connect_from_toml(existing);
    write_section(
        &mut out,
        rebuild_section(
            "dataplane.direct_connect",
            lines_of("dataplane.direct_connect"),
            &[
                (
                    "enabled",
                    extras
                        .direct_connect_enabled
                        .or(existing_dc.enabled)
                        .map(|v| v.to_string()),
                ),
                (
                    "listen_port",
                    extras
                        .direct_connect_listen_port
                        .or(existing_dc.listen_port)
                        .map(|v| v.to_string()),
                ),
                (
                    "lan_discovery",
                    extras
                        .direct_connect_lan_discovery
                        .or(existing_dc.lan_discovery)
                        .map(|v| v.to_string()),
                ),
            ],
        ),
    );

    // ---- [dataplane.egress]: name lists, rest carried ----
    let existing_egress = egress_from_toml(existing);
    let active_effective: Option<String> = match extras.egress_active_backup {
        Some(names) => Some(toml_string_array(names)),
        None => existing_egress
            .active_backup
            .as_ref()
            .map(|names| toml_string_array(names)),
    };
    let metered_effective: Option<String> = match extras.egress_metered {
        Some(names) => Some(toml_string_array(names)),
        None => existing_egress
            .metered
            .as_ref()
            .map(|names| toml_string_array(names)),
    };
    write_section(
        &mut out,
        rebuild_section(
            "dataplane.egress",
            lines_of("dataplane.egress"),
            &[
                ("active_backup", active_effective),
                ("metered", metered_effective),
            ],
        ),
    );

    // ---- [mcp]: master switch + port ----
    let existing_mcp = mcp_from_toml(existing);
    write_section(
        &mut out,
        rebuild_section(
            "mcp",
            lines_of("mcp"),
            &[
                (
                    "enabled",
                    extras
                        .mcp_enabled
                        .or(existing_mcp.enabled)
                        .map(|v| v.to_string()),
                ),
                (
                    "port",
                    extras.mcp_port.or(existing_mcp.port).map(|v| v.to_string()),
                ),
            ],
        ),
    );

    // ---- [tray]: notifications / status_notifier_item ----
    let existing_tray = tray_from_toml(existing);
    write_section(
        &mut out,
        rebuild_section(
            "tray",
            lines_of("tray"),
            &[
                (
                    "notifications",
                    extras
                        .tray_notifications
                        .or(existing_tray.notifications)
                        .map(|v| v.to_string()),
                ),
                (
                    "status_notifier_item",
                    extras
                        .tray_status_notifier_item
                        .or(existing_tray.status_notifier_item)
                        .map(|v| v.to_string()),
                ),
            ],
        ),
    );

    // ---- every remaining section: verbatim ----
    for (header, lines) in &blocks {
        let Some(header) = header else { continue };
        if matches!(
            header.as_str(),
            "dataplane"
                | "upgrade"
                | "ssh_config_sync"
                | "dataplane.direct_connect"
                | "dataplane.egress"
                | "mcp"
                | "tray"
        ) {
            continue;
        }
        out.push('\n');
        out.push_str(&format!("[{header}]\n"));
        for line in lines {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// Replace only the `[services]` / `[[services.publish]]` section of agent.toml,
/// leaving every other section and comment untouched. The service list is
/// written as an array of tables so `[[services.publish]]` parses cleanly.
pub(crate) fn replace_services_section(
    text: &str,
    services: &[meshlet_api_types::ServicePublishView],
) -> String {
    let mut out = String::new();
    let mut skipping = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            skipping = trimmed == "[services]" || trimmed == "[[services.publish]]";
            if skipping {
                continue;
            }
        }
        if skipping {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if !services.is_empty() {
        out.push('\n');
        for service in services {
            out.push_str("[[services.publish]]\n");
            out.push_str(&format!("name = {}\n", quote(&service.name)));
            out.push_str(&format!("port = {}\n", service.port));
            out.push_str(&format!("protocol = {}\n", quote(&service.protocol)));
            out.push_str(&format!("launch = {}\n", quote(&service.launch)));
            out.push_str(&format!("enabled = {}\n", service.enabled));
            let ips: Vec<String> = service.allow_ips.iter().map(|ip| quote(ip)).collect();
            out.push_str(&format!("allow_ips = [{}]\n", ips.join(", ")));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_dir_matches_install_script_convention() {
        // Path::join uses the host separator, so normalise before comparing
        // against the Windows convention asserted by the install script.
        let got = state_dir_from_local(r"C:\ProgramData").replace('/', r"\");
        assert_eq!(got, r"C:\ProgramData\meshlet\state");
    }

    #[test]
    fn config_path_matches_install_script_convention() {
        let got = config_path_from_local(r"C:\ProgramData").replace('/', r"\");
        assert_eq!(got, r"C:\ProgramData\meshlet\agent.toml");
    }

    #[cfg(windows)]
    #[test]
    fn machine_paths_use_program_data_not_local_app_data() {
        let state = meshlet_state_dir();
        let config = meshlet_config_path();
        assert!(
            state.to_lowercase().contains(r"\programdata\meshlet\state"),
            "state dir must be machine-wide: {state}"
        );
        assert!(
            config
                .to_lowercase()
                .contains(r"\programdata\meshlet\agent.toml"),
            "config path must be machine-wide: {config}"
        );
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
            &RebuildExtras::default(),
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
        let rebuilt = rebuild_config(
            "",
            "https://x",
            "dev",
            "9.9.9.9:1",
            &RebuildExtras::default(),
        );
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
        let rebuilt = rebuild_config(
            existing,
            "https://new",
            "d",
            "1.2.3.4:51820",
            &RebuildExtras::default(),
        );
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
            &RebuildExtras {
                channel: Some("dev"),
                ..RebuildExtras::default()
            },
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

    // ---- tunnel_backend writes (settings panel) ----

    /// A connection-form save must not drop a backend the user already set.
    #[test]
    fn saving_connection_fields_keeps_an_existing_tunnel_backend() {
        let existing = "server_url = \"https://hub\"\n\
                        [dataplane]\n\
                        enabled = true\n\
                        interface = \"wg-meshlet\"\n\
                        tunnel_backend = \"nt\"\n";
        let rebuilt = rebuild_config(
            existing,
            "https://hub",
            "node",
            "1.2.3.4:51820",
            &RebuildExtras::default(),
        );
        assert_eq!(tunnel_backend_from_toml(&rebuilt), "nt");
    }

    /// A file with no backend key stays silent on rebuild: the agent's own
    /// default (`service`) must remain the effective value, so emitting an
    /// explicit line would be a behaviour change dressed as a no-op save.
    #[test]
    fn saving_connection_fields_does_not_invent_a_tunnel_backend() {
        let existing = "server_url = \"https://hub\"\n\
                        [dataplane]\n\
                        enabled = true\n\
                        interface = \"wg-meshlet\"\n";
        let rebuilt = rebuild_config(
            existing,
            "https://hub",
            "node",
            "1.2.3.4:51820",
            &RebuildExtras::default(),
        );
        assert!(
            !rebuilt.contains("tunnel_backend"),
            "no backend key invented: {rebuilt}"
        );
        assert_eq!(tunnel_backend_from_toml(&rebuilt), "service");
    }

    #[test]
    fn setting_the_tunnel_backend_writes_the_dataplane_key() {
        let existing = "server_url = \"https://hub\"\n\
                        [dataplane]\n\
                        enabled = true\n\
                        interface = \"wg-meshlet\"\n\
                        tunnel_backend = \"service\"\n";
        let rebuilt = rebuild_config(
            existing,
            "https://hub",
            "node",
            "1.2.3.4:51820",
            &RebuildExtras {
                tunnel_backend: Some("nt"),
                ..RebuildExtras::default()
            },
        );
        assert_eq!(tunnel_backend_from_toml(&rebuilt), "nt");
        // The rest of the connection form still round-trips.
        assert!(rebuilt.contains("server_url = \"https://hub\""));
        assert!(rebuilt.contains("interface = \"wg-meshlet\""));
    }

    // ---- [ssh_config_sync] writes (settings panel) ----

    /// Turning the SSH sync on writes the section; other switches in the file
    /// are untouched.
    #[test]
    fn ssh_enabled_is_written_into_the_config_sync_section() {
        let existing = "server_url = \"https://hub\"\n\
                        [ssh_config_sync]\n\
                        manage_include = true\n";
        let rebuilt = rebuild_config(
            existing,
            "https://hub",
            "node",
            "1.2.3.4:51820",
            &RebuildExtras {
                ssh_enabled: Some(true),
                ..RebuildExtras::default()
            },
        );
        assert_eq!(
            parse_section_key(&rebuilt, "ssh_config_sync", "enabled"),
            Some("true".into())
        );
        assert_eq!(
            parse_section_key(&rebuilt, "ssh_config_sync", "manage_include"),
            Some("true".into()),
            "untouched switch survives the save"
        );
    }

    /// Turning the SSH sync off writes `false` — the panel must be able to
    /// revert, not only enable.
    #[test]
    fn ssh_disabled_is_written_into_the_config_sync_section() {
        let existing = "server_url = \"https://hub\"\n\
                        [ssh_config_sync]\n\
                        enabled = true\n";
        let rebuilt = rebuild_config(
            existing,
            "https://hub",
            "node",
            "1.2.3.4:51820",
            &RebuildExtras {
                ssh_enabled: Some(false),
                ..RebuildExtras::default()
            },
        );
        assert_eq!(
            parse_section_key(&rebuilt, "ssh_config_sync", "enabled"),
            Some("false".into())
        );
    }

    /// The connection form save must never touch the SSH opt-in: a user who
    /// never opened the SSH card keeps exactly what the file had.
    #[test]
    fn saving_connection_fields_preserves_the_ssh_config_sync_section() {
        let existing = "server_url = \"https://old\"\n\
                        [ssh_config_sync]\n\
                        enabled = true\n\
                        manage_include = true\n";
        let rebuilt = rebuild_config(
            existing,
            "https://new",
            "node",
            "1.2.3.4:51820",
            &RebuildExtras::default(),
        );
        assert_eq!(
            parse_section_key(&rebuilt, "ssh_config_sync", "enabled"),
            Some("true".into())
        );
        assert_eq!(
            parse_section_key(&rebuilt, "ssh_config_sync", "manage_include"),
            Some("true".into())
        );
    }

    /// With no SSH section anywhere the panel writes nothing: the agent's own
    /// default (`enabled = false`) stays in force, so merely opening Settings
    /// and saving the connection form cannot switch SSH sync on.
    #[test]
    fn saving_connection_fields_does_not_invent_an_ssh_section() {
        let rebuilt = rebuild_config(
            "server_url = \"https://hub\"\n",
            "https://hub",
            "node",
            "1.2.3.4:51820",
            &RebuildExtras::default(),
        );
        assert!(
            !rebuilt.contains("[ssh_config_sync]"),
            "no SSH section invented: {rebuilt}"
        );
    }

    // ---- P1 readers: direct_connect / egress / mcp / upgrade schedule / tray ----

    /// Absent keys must read as `None` (the agent's default applies), not as
    /// `false`/`0`: the panel must be able to tell "never configured" from
    /// "explicitly set", exactly like the SSH switches.
    #[test]
    fn p1_readers_report_none_when_the_section_is_absent() {
        let text = "server_url = \"https://hub\"\n";
        assert_eq!(direct_connect_from_toml(text), DirectConnectView::default());
        assert_eq!(egress_from_toml(text), EgressView::default());
        assert_eq!(mcp_from_toml(text), McpView::default());
        assert_eq!(upgrade_from_toml(text), UpgradeView::default());
        assert_eq!(tray_from_toml(text), TrayView::default());
    }

    #[test]
    fn p1_readers_read_their_own_sections() {
        let text = "[dataplane.direct_connect]\n\
                    enabled = false\n\
                    listen_port = 20000\n\
                    lan_discovery = true\n\
                    \n\
                    [dataplane.egress]\n\
                    active_backup = [\"WLAN 7\", \"Ethernet\"]\n\
                    metered = [\"Ethernet\"]\n\
                    \n\
                    [mcp]\n\
                    enabled = true\n\
                    port = 8300\n\
                    \n\
                    [upgrade]\n\
                    enabled = true\n\
                    check_interval_secs = 900\n\
                    \n\
                    [tray]\n\
                    notifications = true\n";
        assert_eq!(
            direct_connect_from_toml(text),
            DirectConnectView {
                enabled: Some(false),
                listen_port: Some(20000),
                lan_discovery: Some(true),
            }
        );
        assert_eq!(
            egress_from_toml(text),
            EgressView {
                active_backup: Some(vec!["WLAN 7".into(), "Ethernet".into()]),
                metered: Some(vec!["Ethernet".into()]),
            }
        );
        assert_eq!(
            mcp_from_toml(text),
            McpView {
                enabled: Some(true),
                port: Some(8300),
            }
        );
        assert_eq!(
            upgrade_from_toml(text),
            UpgradeView {
                enabled: Some(true),
                check_interval_secs: Some(900),
                proxy: None,
            }
        );
        assert_eq!(
            tray_from_toml(text),
            TrayView {
                notifications: Some(true),
                status_notifier_item: None,
            }
        );
    }

    /// A same-named key in another section must not leak: `[mcp] port` is not
    /// `[upgrade] check_interval_secs`'s neighbour, and `enabled` lives in
    /// several sections at once.
    #[test]
    fn p1_readers_are_section_aware() {
        let text = "[upgrade]\nchannel = \"dev\"\nenabled = false\n\n\
                    [mcp]\nenabled = false\nport = 0\n";
        assert_eq!(upgrade_from_toml(text).enabled, Some(false));
        assert_eq!(mcp_from_toml(text).enabled, Some(false));
        // The panel's upgrade view does not see the mcp key and vice versa.
        assert_eq!(upgrade_from_toml(text).check_interval_secs, None);
        let text = "[tray]\nenabled = true\n\n[mcp]\nenabled = true\n";
        assert_eq!(tray_from_toml(text).notifications, None);
    }

    /// A hand-edited value that is not a string array reads as absent rather
    /// than as a wrong list — the agent would reject the file at load, so the
    /// panel must not invent a plausible-looking reading.
    #[test]
    fn egress_reads_none_for_a_malformed_array() {
        assert_eq!(
            egress_from_toml("[dataplane.egress]\nactive_backup = 42\n"),
            EgressView::default()
        );
        assert_eq!(
            egress_from_toml("[dataplane.egress]\nactive_backup = [1, 2]\n"),
            EgressView::default()
        );
        // An explicit empty array is a real reading (feature off), not absent.
        assert_eq!(
            egress_from_toml("[dataplane.egress]\nactive_backup = []\n"),
            EgressView {
                active_backup: Some(Vec::new()),
                metered: None,
            }
        );
    }

    // ---- P1 writes (settings panel) ----

    /// A connection-form save must not invent any of the new sections: a user
    /// who never opened the P1 cards keeps exactly what the file had (and, with
    /// a minimal file, nothing new appears).
    #[test]
    fn saving_connection_fields_does_not_invent_p1_sections() {
        let rebuilt = rebuild_config(
            "server_url = \"https://hub\"\n",
            "https://hub",
            "node",
            "1.2.3.4:51820",
            &RebuildExtras::default(),
        );
        for header in [
            "[dataplane.direct_connect]",
            "[dataplane.egress]",
            "[mcp]",
            "[tray]",
        ] {
            assert!(
                !rebuilt.contains(header),
                "no {header} section invented: {rebuilt}"
            );
        }
    }

    /// Saving one area must carry the other areas' existing values: pressing
    /// Save on the MCP card cannot drop a `[tray]` the file already had.
    #[test]
    fn p1_writes_carry_unrelated_existing_sections() {
        let existing = "server_url = \"https://hub\"\n\
                        [tray]\n\
                        notifications = true\n\
                        \n\
                        [mcp]\n\
                        enabled = false\n\
                        port = 8300\n";
        let rebuilt = rebuild_config(
            existing,
            "https://hub",
            "node",
            "1.2.3.4:51820",
            &RebuildExtras {
                mcp_enabled: Some(true),
                ..RebuildExtras::default()
            },
        );
        assert_eq!(
            parse_section_key(&rebuilt, "mcp", "enabled"),
            Some("true".into()),
            "override applied"
        );
        assert_eq!(
            parse_section_key(&rebuilt, "mcp", "port"),
            Some("8300".into()),
            "untouched key survives"
        );
        assert_eq!(
            parse_section_key(&rebuilt, "tray", "notifications"),
            Some("true".into()),
            "unrelated section survives"
        );
    }

    /// Writing the egress lists renders a proper inline array and clears work
    /// (`Some(&[])` = empty list = feature off).
    #[test]
    fn egress_writes_render_inline_arrays_and_clear() {
        let existing = "server_url = \"https://hub\"\n";
        let rebuilt = rebuild_config(
            existing,
            "https://hub",
            "node",
            "1.2.3.4:51820",
            &RebuildExtras {
                egress_active_backup: Some(&["WLAN 7", "Ethernet"]),
                egress_metered: Some(&["Ethernet"]),
                ..RebuildExtras::default()
            },
        );
        assert_eq!(
            egress_from_toml(&rebuilt).active_backup,
            Some(vec!["WLAN 7".into(), "Ethernet".into()])
        );
        assert_eq!(
            egress_from_toml(&rebuilt).metered,
            Some(vec!["Ethernet".into()])
        );

        let cleared = rebuild_config(
            &rebuilt,
            "https://hub",
            "node",
            "1.2.3.4:51820",
            &RebuildExtras {
                egress_active_backup: Some(&[]),
                egress_metered: Some(&[]),
                ..RebuildExtras::default()
            },
        );
        assert_eq!(
            egress_from_toml(&cleared).active_backup,
            Some(Vec::new()),
            "explicit empty list clears the feature"
        );
    }

    /// Direct-connect writes: the port must be echoed back, and the section's
    /// unmodelled keys (trusted_underlays, psk, stun) survive a save.
    #[test]
    fn direct_connect_writes_keep_unmodelled_keys() {
        let existing = "server_url = \"https://hub\"\n\
                        [dataplane.direct_connect]\n\
                        trusted_underlays = [\"10.147.19.0/24\"]\n\
                        lan_discovery_psk = \"secret\"\n";
        let rebuilt = rebuild_config(
            existing,
            "https://hub",
            "node",
            "1.2.3.4:51820",
            &RebuildExtras {
                direct_connect_enabled: Some(false),
                direct_connect_listen_port: Some(20000),
                direct_connect_lan_discovery: Some(true),
                ..RebuildExtras::default()
            },
        );
        let view = direct_connect_from_toml(&rebuilt);
        assert_eq!(view.enabled, Some(false));
        assert_eq!(view.listen_port, Some(20000));
        assert_eq!(view.lan_discovery, Some(true));
        assert!(
            rebuilt.contains("trusted_underlays = [\"10.147.19.0/24\"]"),
            "unmodelled key survives: {rebuilt}"
        );
        assert!(rebuilt.contains("lan_discovery_psk = \"secret\""));
    }

    /// The tray card writes both switches; an existing value it does not touch
    /// (because the caller passed `None`) keeps the file's own value.
    #[test]
    fn tray_writes_both_switches_and_keeps_untouched_ones() {
        let existing = "server_url = \"https://hub\"\n\
                        [tray]\n\
                        status_notifier_item = true\n";
        let rebuilt = rebuild_config(
            existing,
            "https://hub",
            "node",
            "1.2.3.4:51820",
            &RebuildExtras {
                tray_notifications: Some(true),
                ..RebuildExtras::default()
            },
        );
        assert_eq!(
            parse_section_key(&rebuilt, "tray", "notifications"),
            Some("true".into())
        );
        assert_eq!(
            parse_section_key(&rebuilt, "tray", "status_notifier_item"),
            Some("true".into()),
            "untouched switch keeps the file's value"
        );
    }

    /// The upgrade schedule rides in the same section as the channel: writing
    /// the schedule must not drop the channel, and vice versa.
    #[test]
    fn upgrade_schedule_and_channel_coexist() {
        let existing = "server_url = \"https://hub\"\n\
                        [upgrade]\n\
                        channel = \"dev\"\n\
                        index_url = \"https://idx\"\n";
        let rebuilt = rebuild_config(
            existing,
            "https://hub",
            "node",
            "1.2.3.4:51820",
            &RebuildExtras {
                upgrade_enabled: Some(true),
                upgrade_check_interval_secs: Some(900),
                ..RebuildExtras::default()
            },
        );
        assert_eq!(channel_from_toml(&rebuilt), "dev");
        assert_eq!(
            parse_section_key(&rebuilt, "upgrade", "enabled"),
            Some("true".into())
        );
        assert_eq!(
            parse_section_key(&rebuilt, "upgrade", "check_interval_secs"),
            Some("900".into())
        );
        assert!(rebuilt.contains("index_url = \"https://idx\""));
    }

    /// A connection-form save over an upgrade schedule must carry it: the
    /// schedule keys are modelled now, but only rewritten when a P1 override
    /// asks for it.
    #[test]
    fn saving_connection_fields_keeps_the_upgrade_schedule() {
        let existing = "server_url = \"https://hub\"\n\
                        [upgrade]\n\
                        enabled = true\n\
                        check_interval_secs = 900\n";
        let rebuilt = rebuild_config(
            existing,
            "https://new",
            "node",
            "1.2.3.4:51820",
            &RebuildExtras::default(),
        );
        assert_eq!(
            parse_section_key(&rebuilt, "upgrade", "enabled"),
            Some("true".into())
        );
        assert_eq!(
            parse_section_key(&rebuilt, "upgrade", "check_interval_secs"),
            Some("900".into())
        );
    }

    /// `[upgrade] proxy`: the panel can set it, clear it, and an untouched
    /// proxy survives a save of another area — and whatever lands in the file
    /// must parse with the agent's own loader (the exact rule `set_upgrade`
    /// enforces via `meshlet_config::validate_upgrade_proxy`).
    #[test]
    fn upgrade_proxy_round_trips_set_clear_and_preserve() {
        // Set: a fresh file gains the key.
        let rebuilt = rebuild_config(
            "server_url = \"https://hub\"\n",
            "https://hub",
            "node",
            "1.2.3.4:51820",
            &RebuildExtras {
                upgrade_proxy: Some("http://127.0.0.1:7897"),
                ..RebuildExtras::default()
            },
        );
        assert_eq!(
            parse_section_key(&rebuilt, "upgrade", "proxy"),
            Some("http://127.0.0.1:7897".into())
        );
        meshlet_config::AgentConfig::from_toml(&rebuilt).unwrap();

        // Preserve: a connection-form save (no proxy override) keeps the key.
        let existing = "server_url = \"https://hub\"\n\
                        [upgrade]\n\
                        proxy = \"http://127.0.0.1:7897\"\n";
        let rebuilt = rebuild_config(
            existing,
            "https://new",
            "node",
            "1.2.3.4:51820",
            &RebuildExtras::default(),
        );
        assert_eq!(
            parse_section_key(&rebuilt, "upgrade", "proxy"),
            Some("http://127.0.0.1:7897".into()),
            "an untouched proxy must survive a save of another area"
        );

        // Clear: `Some("")` writes `proxy = ""`, which the agent reads as unset.
        let rebuilt = rebuild_config(
            existing,
            "https://hub",
            "node",
            "1.2.3.4:51820",
            &RebuildExtras {
                upgrade_proxy: Some(""),
                ..RebuildExtras::default()
            },
        );
        assert_eq!(parse_section_key(&rebuilt, "upgrade", "proxy"), None);
        let parsed = meshlet_config::AgentConfig::from_toml(&rebuilt).unwrap();
        assert_eq!(parsed.upgrade.proxy, None);
    }

    #[test]
    fn replacing_services_section_preserves_other_sections() {
        let existing = "server_url = \"https://hub\"\n\n\
                        [upgrade]\nenabled = true\ncheck_interval_secs = 900\n\n\
                        [[services.publish]]\nname = \"SSH\"\nport = 22\n\
                        enabled = false\nallow_ips = []\n\n\
                        [tray]\nnotifications = false\n";
        let updated = replace_services_section(
            existing,
            &[meshlet_api_types::ServicePublishView {
                name: "SSH".into(),
                port: 22,
                protocol: "tcp".into(),
                launch: "ssh".into(),
                enabled: true,
                allow_ips: vec!["10.240.0.7".into(), "10.240.0.0/16".into()],
                listening: true,
                advertised: true,
            }],
        );
        assert!(updated.contains("server_url = \"https://hub\""));
        assert!(updated.contains("[upgrade]"));
        assert!(updated.contains("[tray]"));
        assert_eq!(updated.matches("[[services.publish]]").count(), 1);
        assert!(updated.contains("enabled = true"));
        assert!(updated.contains("allow_ips = [\"10.240.0.7\", \"10.240.0.0/16\"]"));
        // The round-trip must parse cleanly with the agent's own TOML parser.
        let parsed = meshlet_config::AgentConfig::from_toml(&updated).unwrap();
        assert_eq!(parsed.services.publish.len(), 1);
        assert!(parsed.services.publish[0].enabled);
        assert_eq!(parsed.services.publish[0].allow_ips.len(), 2);
    }

    #[test]
    fn replacing_services_section_with_empty_list_removes_all_entries() {
        let existing = "server_url = \"https://hub\"\n\
                        [[services.publish]]\nname = \"SSH\"\nport = 22\n";
        let updated = replace_services_section(existing, &[]);
        assert!(!updated.contains("[[services.publish]]"));
        assert!(updated.contains("server_url"));
    }
}
