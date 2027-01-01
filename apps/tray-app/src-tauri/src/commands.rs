//! Tauri IPC handlers, backed by the local agent socket.
//!
//! All read commands first ask the agent over local IPC. If the agent is not
//! running (or an older build has no socket), they fall back to the original
//! state files and report the source honestly so the UI never claims freshness
//! it cannot prove.

use crate::config_io::{meshlet_config_path, rebuild_config, RebuildExtras};
// Used only by the windows branch (open_log_dir's explorer call); compiled out on non-windows
// so the unused import cannot break -D warnings on the linux target.
#[cfg(windows)]
use crate::config_io::meshlet_state_dir;
use crate::state::goto_zone_js;
use meshlet_local_ipc::Request;
use serde_json::{json, Value};
use std::path::PathBuf;
use tauri::Manager;

fn state_dir() -> PathBuf {
    PathBuf::from(crate::config_io::meshlet_state_dir())
}

/// Byte count for a `REG_SZ` payload, including its terminating NUL.
/// `RegSetValueExW` writes exactly `cbData` bytes; omitting the NUL produces a
/// malformed string that Run-key consumers may ignore or truncate.
#[cfg(windows)]
fn reg_sz_byte_len(value: &str) -> usize {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    (OsStr::new(value).encode_wide().count() + 1) * std::mem::size_of::<u16>()
}

/// HKCU Run value for the tray exe. Quote paths with spaces (the installer does
/// the same) so an install under `C:\Program Files\...` actually launches.
#[cfg(windows)]
fn autostart_value(exe: &std::path::Path) -> String {
    let raw = exe.to_string_lossy();
    if raw.contains(' ') {
        format!("\"{raw}\"")
    } else {
        raw.into_owned()
    }
}

/// Ask the agent; `None` means IPC is unavailable and the caller should fall back.
fn ask_agent(request: Request) -> Option<Value> {
    meshlet_local_ipc::call(&state_dir(), request).ok()
}

/// Exposed to both windows so the header can label the data source truthfully.
#[tauri::command]
pub(crate) async fn get_data_source() -> &'static str {
    tauri::async_runtime::spawn_blocking(|| {
        if ask_agent(Request::Ping).is_some() {
            "socket"
        } else {
            "files"
        }
    })
    .await
    .unwrap_or("files")
}

#[tauri::command]
pub(crate) async fn get_status() -> Result<meshlet_api_types::StatusReport, String> {
    tauri::async_runtime::spawn_blocking(get_status_blocking)
        .await
        .map_err(|error| error.to_string())
}

/// Build the status report: the agent's document plus the tray's own verdicts.
///
/// `tier` and `source` are computed here so the UI never re-implements the
/// classification or has to guess the provenance.
pub(crate) fn get_status_blocking() -> meshlet_api_types::StatusReport {
    use meshlet_api_types::{StatusSource, StatusTier};
    use serde_json::Value;

    let (value, source, agent_running) = match ask_agent(Request::Status) {
        Some(value) => (value, StatusSource::Socket, true),
        None => (
            stale_status_document(crate::state::get_status()),
            StatusSource::Files,
            false,
        ),
    };
    let state = value
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let tooltip = value
        .get("tooltip")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    // Structured rows come only from a live agent; a stale disk cache falls
    // back to the single offline tooltip so old details are never shown live.
    let details: Vec<meshlet_api_types::StatusDetailView> = if agent_running {
        serde_json::from_value(value.get("details").cloned().unwrap_or_default())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    meshlet_api_types::StatusReport {
        tier: StatusTier::from_state(&state),
        state,
        tooltip,
        details,
        source,
        agent_running,
    }
}

/// When the agent service is down (or too old to expose local IPC), a stale
/// `status.json` must never be shown as "Meshlet online": force an offline
/// verdict and say plainly that the cached text is not live.
fn stale_status_document(cached: Value) -> Value {
    let cached_tooltip = cached
        .get("tooltip")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let tooltip = if cached_tooltip.is_empty() {
        "Meshlet agent 服务未运行（agent service is not running）".to_string()
    } else {
        format!("Meshlet agent 服务未运行（上次缓存：{cached_tooltip}）")
    };
    serde_json::json!({"state": "Meshlet offline", "tooltip": tooltip})
}

/// Ask Windows SCM to start the `MeshletAgent` service on demand.
///
/// Best-effort: the tray runs unelevated in the user session, so it may lack
/// `SERVICE_START` on a LocalSystem service. Return the exact OS error instead
/// of pretending success — the UI shows it next to the "start agent" button.
#[tauri::command]
pub(crate) async fn start_agent_service() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(start_agent_service_blocking)
        .await
        .map_err(|error| error.to_string())?
}

#[cfg(windows)]
fn start_agent_service_blocking() -> Result<String, String> {
    use windows_sys::Win32::Foundation::{
        GetLastError, ERROR_ACCESS_DENIED, ERROR_SERVICE_ALREADY_RUNNING,
    };
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, StartServiceW, SC_MANAGER_CONNECT,
        SERVICE_START,
    };
    unsafe {
        let mgr = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if mgr.is_null() {
            return Err(format!(
                "无法打开服务控制管理器（Windows 错误 {}）",
                GetLastError()
            ));
        }
        let name: Vec<u16> = "MeshletAgent".encode_utf16().chain(Some(0)).collect();
        let svc = OpenServiceW(mgr, name.as_ptr(), SERVICE_START);
        let open_err = if svc.is_null() { GetLastError() } else { 0 };
        CloseServiceHandle(mgr);
        if svc.is_null() {
            return if open_err == ERROR_ACCESS_DENIED {
                Err("没有权限启动 MeshletAgent 服务；请让管理员运行 sc start MeshletAgent，或为该账号授予服务启动权限".into())
            } else {
                Err(format!(
                    "找不到 MeshletAgent 服务（Windows 错误 {open_err}）"
                ))
            };
        }
        let started = StartServiceW(svc, 0, std::ptr::null());
        let start_err = if started == 0 { GetLastError() } else { 0 };
        CloseServiceHandle(svc);
        if started != 0 {
            return Ok("已向 MeshletAgent 服务发出启动请求".into());
        }
        if start_err == ERROR_SERVICE_ALREADY_RUNNING {
            return Ok("MeshletAgent 服务已在运行".into());
        }
        if start_err == ERROR_ACCESS_DENIED {
            return Err(
                "权限不足，无法启动 MeshletAgent 服务；请由管理员执行 sc start MeshletAgent".into(),
            );
        }
        Err(format!(
            "启动 MeshletAgent 服务失败（Windows 错误 {start_err}）"
        ))
    }
}

#[cfg(not(windows))]
fn start_agent_service_blocking() -> Result<String, String> {
    Err("启动 Windows 服务仅在 Windows 上可用".into())
}

#[tauri::command]
pub(crate) async fn get_config() -> meshlet_api_types::ConfigView {
    tauri::async_runtime::spawn_blocking(|| {
        // File first: the new switches (`tunnel_backend`, `ssh_config_sync`)
        // only ever live in `agent.toml` — the agent's IPC document is a
        // top-level-keys projection and never carries them.
        let mut config = read_config_from_file();
        // While the agent is up its document is authoritative for the three
        // connection fields (it re-reads agent.toml on reload), so overlay them.
        if let Some(value) = ask_agent(Request::Config) {
            let from_agent = config_from_value(value);
            config.server_url = from_agent.server_url;
            config.device_name = from_agent.device_name;
            config.hub_endpoint = from_agent.hub_endpoint;
        }
        config
    })
    .await
    .unwrap_or_default()
}

/// Project the agent's config document onto the three connection fields the UI
/// edits (the agent's projection carries nothing else — see `read_config_top`).
fn config_from_value(value: Value) -> meshlet_api_types::ConfigView {
    let field = |key: &str| {
        value
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    meshlet_api_types::ConfigView {
        server_url: field("server_url"),
        device_name: field("device_name"),
        hub_endpoint: field("hub_endpoint"),
        ..meshlet_api_types::ConfigView::default()
    }
}

fn read_config_from_file() -> meshlet_api_types::ConfigView {
    let text = std::fs::read_to_string(meshlet_config_path()).unwrap_or_default();
    let (ssh_enabled, ssh_manage_include) = crate::config_io::ssh_config_sync_from_toml(&text);
    let dc = crate::config_io::direct_connect_from_toml(&text);
    let egress = crate::config_io::egress_from_toml(&text);
    let mcp = crate::config_io::mcp_from_toml(&text);
    let upgrade = crate::config_io::upgrade_from_toml(&text);
    let tray = crate::config_io::tray_from_toml(&text);
    let mut config = meshlet_api_types::ConfigView {
        tunnel_backend: crate::config_io::parse_tunnel_backend(&text).unwrap_or_default(),
        ssh_config_sync_enabled: ssh_enabled,
        ssh_config_sync_manage_include: ssh_manage_include,
        direct_connect_enabled: dc.enabled,
        direct_connect_listen_port: dc.listen_port,
        direct_connect_lan_discovery: dc.lan_discovery,
        egress_active_backup: egress.active_backup,
        egress_metered: egress.metered,
        mcp_enabled: mcp.enabled,
        mcp_port: mcp.port,
        upgrade_enabled: upgrade.enabled,
        upgrade_check_interval_secs: upgrade.check_interval_secs,
        upgrade_proxy: upgrade.proxy,
        tray_notifications: tray.notifications,
        tray_status_notifier_item: tray.status_notifier_item,
        ..meshlet_api_types::ConfigView::default()
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches('"').to_string();
        match key.trim() {
            "server_url" => config.server_url = value,
            "device_name" => config.device_name = value,
            "hub_endpoint" => config.hub_endpoint = value,
            _ => {}
        }
    }
    config
}

#[tauri::command]
pub(crate) fn save_config(
    server_url: String,
    device_name: String,
    hub_endpoint: String,
) -> Result<(), String> {
    let config_path = meshlet_config_path();
    let existing = std::fs::read_to_string(&config_path).unwrap_or_default();
    let content = rebuild_config(
        &existing,
        &server_url,
        &device_name,
        &hub_endpoint,
        // Connection form only: every other switch keeps the file's own value.
        &RebuildExtras::default(),
    );
    std::fs::write(config_path, content).map_err(|error| error.to_string())
}

/// OS this tray binary runs on (`windows` / `linux` / `macos`), so the settings
/// UI can hide controls that only apply to another platform.
#[tauri::command]
pub(crate) fn get_host_platform() -> &'static str {
    std::env::consts::OS
}

/// Channel this build belongs to, used as the default when the file says nothing.
#[tauri::command]
pub(crate) fn get_default_channel() -> String {
    crate::config_io::default_channel().to_string()
}

/// Release channels understood by this build, as declared by the updater core.
///
/// The settings UI renders a `<select>` from this list rather than assuming a
/// two-state toggle: adding a channel to `ReleaseChannel::ALL` automatically
/// extends the dropdown. A channel present in `agent.toml` but unknown to this
/// binary is appended verbatim so the UI never hides what is actually configured.
#[tauri::command]
pub(crate) fn get_release_channels() -> Vec<String> {
    use meshlet_updater::ReleaseChannel;
    let mut list: Vec<String> = ReleaseChannel::ALL
        .iter()
        .map(|c| c.as_str().to_string())
        .collect();
    let configured = crate::config_io::channel_from_toml(
        &std::fs::read_to_string(meshlet_config_path()).unwrap_or_default(),
    );
    if !list.contains(&configured) && !configured.is_empty() {
        list.push(configured);
    }
    list
}

/// Build metadata baked into this binary at compile time.
///
/// Deliberately not read from `versions.json`: that file is written by the agent
/// after a successful heartbeat, so a stopped agent or a failed heartbeat leaves it
/// stale, and the panel would then report a version this machine is not running.
/// The binary's own values cannot be stale.
#[derive(serde::Serialize)]
pub(crate) struct BuildInfo {
    pub version: String,
    pub channel: String,
    /// `YYYY-MM-DD HH:MM:SS UTC`, empty when not recorded.
    pub compiled_at: String,
    /// The `rustc --version` line, empty when not recorded.
    pub compiler: String,
}

#[tauri::command]
pub(crate) fn get_build_info() -> BuildInfo {
    BuildInfo {
        version: meshlet_domain::build_version().to_string(),
        channel: crate::config_io::default_channel().to_string(),
        compiled_at: meshlet_domain::build_time().unwrap_or_default(),
        compiler: meshlet_domain::build_compiler().to_string(),
    }
}

/// Switch the update channel by writing `agent.toml` `[upgrade] channel`.
///
/// The agent reads this at start-up and on reload, so the change takes effect on
/// its next upgrade check rather than immediately. Validating here keeps an
/// invalid value out of the file: the agent rejects anything that is not
/// `stable`/`dev` at load time, and a rejected config would leave the machine
/// running on its previous settings with only a log line to show for it.
#[tauri::command]
pub(crate) fn set_channel(channel: String) -> Result<(), String> {
    if meshlet_updater::ReleaseChannel::parse(&channel).is_none() {
        return Err(format!(
            "unknown release channel {channel:?}; supported channels: {}",
            meshlet_updater::ReleaseChannel::ALL
                .iter()
                .map(|c| c.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let config_path = meshlet_config_path();
    let existing = std::fs::read_to_string(&config_path).unwrap_or_default();
    if existing.is_empty() {
        return Err("agent.toml not found; start the agent once before switching channels".into());
    }
    // Preserve the connection fields as they stand: this call only changes the
    // channel, and re-deriving the others from the form would let a stale form
    // overwrite them.
    let server_url = crate::config_io::parse_agent_toml(&existing)
        .get("server_url")
        .cloned()
        .unwrap_or_default();
    let device_name = crate::config_io::parse_agent_toml(&existing)
        .get("device_name")
        .cloned()
        .unwrap_or_default();
    let hub_endpoint = crate::config_io::parse_agent_toml(&existing)
        .get("hub_endpoint")
        .cloned()
        .unwrap_or_default();
    let content = rebuild_config(
        &existing,
        &server_url,
        &device_name,
        &hub_endpoint,
        &RebuildExtras {
            channel: Some(&channel),
            ..RebuildExtras::default()
        },
    );
    std::fs::write(config_path, content).map_err(|error| error.to_string())
}

/// Persist the WireGuard dataplane backend to `agent.toml`
/// `[dataplane] tunnel_backend`.
///
/// The agent reads the whole config at start-up (a live backend swap would
/// mean tearing down the running tunnel), so the change takes effect on the
/// next agent restart — the same contract as [`save_config`]. The value is
/// validated against the three backends the agent accepts (`service` / `nt` /
/// `mac-boringtun`): a typo would otherwise be written to the file and rejected
/// at load, leaving the machine on its previous settings with only a log line
/// to show for it.
#[tauri::command]
pub(crate) fn set_tunnel_backend(backend: String) -> Result<(), String> {
    if !matches!(backend.as_str(), "service" | "nt" | "mac-boringtun") {
        return Err(format!(
            "backend must be one of \"service\", \"nt\", \"mac-boringtun\", got {backend:?}"
        ));
    }
    let config_path = meshlet_config_path();
    let existing = std::fs::read_to_string(&config_path).unwrap_or_default();
    if existing.is_empty() {
        return Err("agent.toml not found; start the agent once before switching backends".into());
    }
    // Preserve the connection fields as they stand: this call only changes the
    // backend, and re-deriving the others from the form would let a stale form
    // overwrite them (same reasoning as `set_channel`).
    let parsed = crate::config_io::parse_agent_toml(&existing);
    let server_url = parsed.get("server_url").cloned().unwrap_or_default();
    let device_name = parsed.get("device_name").cloned().unwrap_or_default();
    let hub_endpoint = parsed.get("hub_endpoint").cloned().unwrap_or_default();
    let content = rebuild_config(
        &existing,
        &server_url,
        &device_name,
        &hub_endpoint,
        &RebuildExtras {
            tunnel_backend: Some(&backend),
            ..RebuildExtras::default()
        },
    );
    std::fs::write(config_path, content).map_err(|error| error.to_string())
}

/// Persist the SSH alias sync switches to `agent.toml`
/// `[ssh_config_sync]`.
///
/// This is the user's explicit opt-in to writing `~/.ssh` (fragment + optional
/// `Include` line). The agent applies the fragment on its next plan sync, so a
/// saved switch takes effect without a restart — but a switch turned *on*
/// writes nothing until that next sync round, which the panel already states.
#[tauri::command]
pub(crate) fn set_ssh_config_sync(enabled: bool, manage_include: bool) -> Result<(), String> {
    let config_path = meshlet_config_path();
    let existing = std::fs::read_to_string(&config_path).unwrap_or_default();
    if existing.is_empty() {
        return Err("agent.toml not found; start the agent once before changing SSH sync".into());
    }
    // Preserve the connection fields as they stand: this call only changes the
    // SSH switches (same reasoning as `set_channel`).
    let parsed = crate::config_io::parse_agent_toml(&existing);
    let server_url = parsed.get("server_url").cloned().unwrap_or_default();
    let device_name = parsed.get("device_name").cloned().unwrap_or_default();
    let hub_endpoint = parsed.get("hub_endpoint").cloned().unwrap_or_default();
    let content = rebuild_config(
        &existing,
        &server_url,
        &device_name,
        &hub_endpoint,
        &RebuildExtras {
            ssh_enabled: Some(enabled),
            ssh_manage_include: Some(manage_include),
            ..RebuildExtras::default()
        },
    );
    std::fs::write(config_path, content).map_err(|error| error.to_string())
}

/// Read the current `agent.toml` or fail — the shared prelude of every `set_*`
/// advanced-settings command. An empty/missing file is refused (same contract as
/// [`set_channel`]): writing switches into a file the agent has never had would
/// invent a config out of nothing.
fn existing_config_for_set() -> Result<String, String> {
    let existing = std::fs::read_to_string(meshlet_config_path()).unwrap_or_default();
    if existing.is_empty() {
        return Err("agent.toml not found; start the agent once before changing settings".into());
    }
    Ok(existing)
}

/// The three connection fields as they stand in the file, for
/// [`rebuild_config`]: every `set_*` command preserves them so a stale form can
/// never overwrite them (same reasoning as [`set_channel`]).
fn connection_fields_of(existing: &str) -> (String, String, String) {
    let parsed = crate::config_io::parse_agent_toml(existing);
    let field = |key: &str| parsed.get(key).cloned().unwrap_or_default();
    (
        field("server_url"),
        field("device_name"),
        field("hub_endpoint"),
    )
}

/// Persist the direct-connect switches to `agent.toml`
/// `[dataplane.direct_connect]`.
///
/// `listen_port` is validated `1..=65535` here: the agent rejects `0` at load
/// time and would keep running the previous config with only a log line — the
/// same reason [`set_tunnel_backend`] validates before writing. Takes effect on
/// the next agent restart (the agent reads the config once at start-up).
#[tauri::command]
pub(crate) fn set_direct_connect(
    enabled: bool,
    listen_port: u16,
    lan_discovery: bool,
) -> Result<(), String> {
    if listen_port == 0 {
        return Err("listen_port must be 1..=65535".into());
    }
    let existing = existing_config_for_set()?;
    let (server_url, device_name, hub_endpoint) = connection_fields_of(&existing);
    let content = rebuild_config(
        &existing,
        &server_url,
        &device_name,
        &hub_endpoint,
        &RebuildExtras {
            direct_connect_enabled: Some(enabled),
            direct_connect_listen_port: Some(listen_port),
            direct_connect_lan_discovery: Some(lan_discovery),
            ..RebuildExtras::default()
        },
    );
    std::fs::write(meshlet_config_path(), content).map_err(|error| error.to_string())
}

/// Persist the multi-egress lists to `agent.toml` `[dataplane.egress]`.
///
/// Validation mirrors the agent's own load-time rules so a bad value never
/// reaches the file: no empty names, no duplicates, and every `metered` name
/// must appear in `active_backup`. This only edits configuration — the runtime
/// default-route re-weighting is the egress feature itself, which stays off
/// until the lists are non-empty.
#[tauri::command]
pub(crate) fn set_egress(active_backup: Vec<String>, metered: Vec<String>) -> Result<(), String> {
    let normalized = |names: &[String]| -> Result<Vec<String>, String> {
        let mut out: Vec<String> = Vec::new();
        for name in names {
            let name = name.trim().to_string();
            if name.is_empty() {
                return Err("egress interface names must not be empty".into());
            }
            if out.contains(&name) {
                return Err(format!("egress interface name {name:?} given twice"));
            }
            out.push(name);
        }
        Ok(out)
    };
    let active = normalized(&active_backup)?;
    let metered = normalized(&metered)?;
    for name in &metered {
        if !active.contains(name) {
            return Err(format!(
                "metered interface {name:?} must also appear in active_backup"
            ));
        }
    }
    let existing = existing_config_for_set()?;
    let (server_url, device_name, hub_endpoint) = connection_fields_of(&existing);
    let active_refs: Vec<&str> = active.iter().map(String::as_str).collect();
    let metered_refs: Vec<&str> = metered.iter().map(String::as_str).collect();
    let content = rebuild_config(
        &existing,
        &server_url,
        &device_name,
        &hub_endpoint,
        &RebuildExtras {
            egress_active_backup: Some(&active_refs),
            egress_metered: Some(&metered_refs),
            ..RebuildExtras::default()
        },
    );
    std::fs::write(meshlet_config_path(), content).map_err(|error| error.to_string())
}

/// Live MCP listener status, derived from the agent's handoff file `{state_dir}/mcp.json`
/// plus an actual loopback TCP probe. Config alone only says what was requested;
/// the handoff file is written only after `TcpListener::bind` succeeded, and the
/// probe catches a stale file left behind by a crashed agent.
#[derive(serde::Serialize)]
pub(crate) struct McpStatusView {
    pub running: bool,
    /// MCP is loopback-only by design (`127.0.0.1`).
    pub listen_ip: String,
    /// Real bound port from `mcp.json`, `None` when no handoff exists.
    pub port: Option<u16>,
    pub url: Option<String>,
    pub pid: Option<u32>,
    pub configured_enabled: bool,
    pub configured_port: u16,
    /// Human-readable reason when `running == false`: `disabled`, `not_restarted`,
    /// `no_handoff` or `port_not_listening`.
    pub reason: &'static str,
}

fn loopback_listening(port: u16) -> bool {
    use std::net::{TcpStream, ToSocketAddrs};
    let Ok(mut addrs) = ("127.0.0.1", port).to_socket_addrs() else {
        return false;
    };
    let Some(addr) = addrs.next() else {
        return false;
    };
    TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(300)).is_ok()
}

#[tauri::command]
pub(crate) fn get_mcp_status() -> McpStatusView {
    let config = crate::config_io::parse_agent_toml(
        &std::fs::read_to_string(meshlet_config_path()).unwrap_or_default(),
    );
    let configured_enabled = config.get("mcp_enabled").is_some_and(|v| v == "true");
    let configured_port = config
        .get("mcp_port")
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(0);

    let state_dir = crate::config_io::meshlet_state_dir();
    let handoff: Option<(String, u16, u32)> = if state_dir.is_empty() {
        None
    } else {
        std::fs::read_to_string(std::path::Path::new(&state_dir).join("mcp.json"))
            .ok()
            .and_then(|text| {
                let value: serde_json::Value = serde_json::from_str(&text).ok()?;
                Some((
                    value.get("url")?.as_str()?.to_string(),
                    value.get("port")?.as_u64()? as u16,
                    value.get("pid")?.as_u64()? as u32,
                ))
            })
    };

    let (url, port, pid) = match handoff {
        Some((url, port, pid)) => (Some(url), Some(port), Some(pid)),
        None => (None, None, None),
    };
    let running = port.is_some_and(loopback_listening);
    let reason = if running {
        "ok"
    } else if !configured_enabled {
        "disabled"
    } else if port.is_none() {
        "not_restarted"
    } else {
        "port_not_listening"
    };
    McpStatusView {
        running,
        listen_ip: if running {
            "127.0.0.1".into()
        } else {
            "—".into()
        },
        port,
        url,
        pid,
        configured_enabled,
        configured_port,
        reason,
    }
}

/// Persist the local MCP service switches to `agent.toml` `[mcp]`.
///
/// `port` is written as given (the agent treats `0` as "random port", and
/// reports the real one in `{state_dir}/mcp.json`). The listener opens at agent
/// start-up, so the switch takes effect on the next restart.
#[tauri::command]
pub(crate) fn set_mcp(enabled: bool, port: u16) -> Result<(), String> {
    let existing = existing_config_for_set()?;
    let (server_url, device_name, hub_endpoint) = connection_fields_of(&existing);
    let content = rebuild_config(
        &existing,
        &server_url,
        &device_name,
        &hub_endpoint,
        &RebuildExtras {
            mcp_enabled: Some(enabled),
            mcp_port: Some(port),
            ..RebuildExtras::default()
        },
    );
    std::fs::write(meshlet_config_path(), content).map_err(|error| error.to_string())
}

/// Persist the upgrade schedule to `agent.toml` `[upgrade]` (`enabled` +
/// `check_interval_secs` + `proxy`; `channel` keeps its own [`set_channel`]
/// path).
///
/// `check_interval_secs` must be ≥ 1 — the agent rejects smaller values at
/// load, so validating here keeps a rejected config out of the file. The same
/// rule applies to `proxy`: it is validated with the agent's own
/// [`meshlet_config::validate_upgrade_proxy`], and an empty string clears the
/// key (the agent then falls back to `HTTP_PROXY`/`HTTPS_PROXY` env).
#[tauri::command]
pub(crate) fn set_upgrade(
    enabled: bool,
    check_interval_secs: u64,
    proxy: Option<String>,
) -> Result<(), String> {
    if check_interval_secs < 1 {
        return Err("check_interval_secs must be at least 1".into());
    }
    if let Some(proxy_url) = proxy.as_deref() {
        let trimmed = proxy_url.trim();
        if !trimmed.is_empty() {
            meshlet_config::validate_upgrade_proxy(trimmed).map_err(|error| error.to_string())?;
        }
    }
    let existing = existing_config_for_set()?;
    let (server_url, device_name, hub_endpoint) = connection_fields_of(&existing);
    let content = rebuild_config(
        &existing,
        &server_url,
        &device_name,
        &hub_endpoint,
        &RebuildExtras {
            upgrade_enabled: Some(enabled),
            upgrade_check_interval_secs: Some(check_interval_secs),
            upgrade_proxy: proxy.as_deref(),
            ..RebuildExtras::default()
        },
    );
    std::fs::write(meshlet_config_path(), content).map_err(|error| error.to_string())
}

/// Persist the desktop-integration switches to `agent.toml` `[tray]`
/// (`notifications` / `status_notifier_item`).
///
/// Both are explicit opt-ins the agent honours at start-up (no local popups by
/// default), so the change applies on the next agent restart — the same
/// contract as the other `set_*` commands.
#[tauri::command]
pub(crate) fn set_tray(notifications: bool, status_notifier_item: bool) -> Result<(), String> {
    let existing = existing_config_for_set()?;
    let (server_url, device_name, hub_endpoint) = connection_fields_of(&existing);
    let content = rebuild_config(
        &existing,
        &server_url,
        &device_name,
        &hub_endpoint,
        &RebuildExtras {
            tray_notifications: Some(notifications),
            tray_status_notifier_item: Some(status_notifier_item),
            ..RebuildExtras::default()
        },
    );
    std::fs::write(meshlet_config_path(), content).map_err(|error| error.to_string())
}

/// The agent's `{state_dir}/ssh-sync.json` projected for the settings panel.
///
/// `None` = no sync round has ever been recorded (the agent never ran with the
/// switch on, or predates the status file). Every field degrades to a neutral
/// value instead of failing the command: a newer agent adding a field, or
/// renaming one, must never blank the card or error the command — the panel
/// shows what it got and nothing more.
#[tauri::command]
pub(crate) fn get_ssh_sync_status() -> Option<meshlet_api_types::SshSyncStatusView> {
    let text = std::fs::read_to_string(state_dir().join("ssh-sync.json")).ok()?;
    let value: Value = serde_json::from_str(&text).ok()?;
    let text_of = |key: &str| {
        value
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    Some(meshlet_api_types::SshSyncStatusView {
        enabled: value
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        manage_include: value
            .get("manage_include")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        include_state: text_of("include_state"),
        fragment_path: text_of("fragment_path"),
        host_count: value
            .get("hosts")
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0),
        last_error: value
            .get("last_error")
            .and_then(Value::as_str)
            .map(str::to_string),
    })
}

/// Peer rows plus provenance and collection time (shape owned by
/// `meshlet_api_types::PeersReport`, which the TypeScript mirror matches).
pub(crate) use meshlet_api_types::PeersReport as PeerSnapshot;

/// Blocking peer snapshot shared by the tray menu summary and the async command.
pub(crate) fn get_peers_blocking() -> Result<PeerSnapshot, String> {
    use meshlet_api_types::StatusSource;

    let agent = meshlet_local_ipc::call(&state_dir(), Request::Peers)
        .map_err(|error| error.to_string())
        .and_then(|value| {
            serde_json::from_value::<Vec<meshlet_api_types::PeerRow>>(value)
                .map_err(|error| error.to_string())
        });
    let (peers, source) = match agent {
        Ok(peers) => (peers, StatusSource::Socket),
        Err(agent_error) => {
            let peers = crate::state::get_peers()
                .map_err(|fallback_error| format!("{agent_error}; {fallback_error}"))?;
            (peers, StatusSource::Wireguard)
        }
    };
    let collected_at_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    Ok(PeerSnapshot {
        peers,
        source,
        collected_at_secs,
    })
}

#[tauri::command]
pub(crate) async fn get_peers() -> Result<PeerSnapshot, String> {
    tauri::async_runtime::spawn_blocking(get_peers_blocking)
        .await
        .map_err(|error| error.to_string())?
}

/// Direct-peer table from the agent's reconciliation loop.
#[tauri::command]
pub(crate) async fn get_direct_peers() -> Vec<meshlet_api_types::DirectPeerView> {
    tauri::async_runtime::spawn_blocking(|| {
        ask_agent(Request::DirectPeers)
            .and_then(|value| serde_json::from_value(value).ok())
            .unwrap_or_else(read_direct_peers_from_file)
    })
    .await
    .unwrap_or_default()
}

fn read_direct_peers_from_file() -> Vec<meshlet_api_types::DirectPeerView> {
    let path = state_dir().join("direct-peers.json");
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(_) => return Vec::new(),
    };
    // File fallback is useful for diagnostics, but cannot vouch for a service
    // grant (offline, expired, or written under a previous network).
    let mut rows: Vec<meshlet_api_types::DirectPeerView> =
        serde_json::from_str(&text).unwrap_or_default();
    for row in &mut rows {
        row.host_info = None;
    }
    rows
}

/// Build versions of the hub and of every node, with the "outdated" flags
/// already decided by the agent (`{state_dir}/versions.json`).
///
/// Always an object: with no information yet (an agent too old to answer, or
/// before the first heartbeat) it is empty, and the board says so instead of
/// showing a version that was never reported.
#[tauri::command]
pub(crate) async fn get_versions() -> Option<meshlet_api_types::VersionsSnapshot> {
    tauri::async_runtime::spawn_blocking(|| {
        ask_agent(Request::Versions)
            .and_then(|value| serde_json::from_value(value).ok())
            .or_else(read_versions_from_file)
    })
    .await
    .unwrap_or_else(|_| read_versions_from_file())
}

fn read_versions_from_file() -> Option<meshlet_api_types::VersionsSnapshot> {
    read_versions_from(std::path::Path::new(&state_dir()))
}

/// Release channel this install belongs to (`agent.toml` `[upgrade] channel`).
///
/// Read from the file rather than over IPC: no current [`Request`] carries it,
/// and the settings window must keep showing the channel even while the agent
/// is stopped (the same reason `get_config` falls back to the file).
#[tauri::command]
pub(crate) fn get_channel() -> String {
    let text = std::fs::read_to_string(meshlet_config_path()).unwrap_or_default();
    crate::config_io::channel_from_toml(&text)
}

/// WireGuard dataplane backend in effect (`agent.toml` `dataplane.tunnel_backend`).
///
/// Same file-first rationale as [`get_channel`]: the value is authoritative on
/// disk, and the panel must stay truthful while the agent is down.
#[tauri::command]
pub(crate) fn get_tunnel_backend() -> String {
    let text = std::fs::read_to_string(meshlet_config_path()).unwrap_or_default();
    crate::config_io::tunnel_backend_from_toml(&text)
}

/// The snapshot file, or `None` when it is missing or unreadable.
///
/// `None` (rather than an empty object) is what lets the UI distinguish "no
/// version information yet" from "a snapshot that happens to be empty".
///
/// An empty `state_dir` returns `None` rather than joining: `Path::new("")`
/// joined with a file name yields a *relative* path, so an unresolved directory
/// would silently read `./versions.json` from the process working directory and
/// report whatever happened to be there.
fn read_versions_from(state_dir: &std::path::Path) -> Option<meshlet_api_types::VersionsSnapshot> {
    if state_dir.as_os_str().is_empty() {
        return None;
    }
    std::fs::read_to_string(state_dir.join("versions.json"))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
}

/// Local OS identity and published services (in-memory agent snapshot).
#[tauri::command]
pub(crate) async fn get_host_info() -> Result<meshlet_api_types::HostInfoSnapshotView, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let value = meshlet_local_ipc::call(&state_dir(), Request::HostInfo)
            .map_err(|error| format!("host info unavailable: {error}"))?;
        serde_json::from_value(value).map_err(|error| format!("decode host info: {error}"))
    })
    .await
    .unwrap_or_else(|error| Err(format!("host info task failed: {error}")))
}

/// Re-read `[[services.publish]]` from agent.toml and refresh the local snapshot.
#[tauri::command]
pub(crate) async fn refresh_host_info() -> Result<meshlet_api_types::HostInfoSnapshotView, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let value = meshlet_local_ipc::call(&state_dir(), Request::RefreshHostInfo)
            .map_err(|error| format!("host info unavailable: {error}"))?;
        serde_json::from_value(value).map_err(|error| format!("decode host info: {error}"))
    })
    .await
    .unwrap_or_else(|error| Err(format!("host info task failed: {error}")))
}

/// Save the local `[[services.publish]]` registry and refresh the agent snapshot.
#[tauri::command]
pub(crate) async fn save_published_services(
    services: Vec<meshlet_api_types::ServicePublishView>,
) -> Result<meshlet_api_types::HostInfoSnapshotView, String> {
    for s in &services {
        if s.name.trim().is_empty() || s.name.len() > 64 {
            return Err("service name must be 1..=64 characters".into());
        }
        if s.port == 0 {
            return Err(format!("service {}: port must be 1..=65535", s.name));
        }
        if s.protocol != "tcp" {
            return Err(format!("service {}: only tcp is supported", s.name));
        }
        if !matches!(s.launch.as_str(), "" | "ssh" | "rdp" | "http" | "copy") {
            return Err(format!(
                "service {}: unsupported launch {}",
                s.name, s.launch
            ));
        }
        for ip in &s.allow_ips {
            let allowed = ip.split_once('/').map(|(base, prefix)| {
                base.parse::<std::net::Ipv4Addr>().is_ok()
                    && prefix.parse::<u32>().is_ok_and(|p| p <= 32)
            }) == Some(true)
                || ip.parse::<std::net::Ipv4Addr>().is_ok();
            if !allowed {
                return Err(format!(
                    "service {}: allow_ips entry {ip:?} must be an IPv4 address or CIDR",
                    s.name
                ));
            }
        }
    }
    tauri::async_runtime::spawn_blocking(move || {
        let path = meshlet_config_path();
        let existing = std::fs::read_to_string(&path).unwrap_or_default();
        if existing.is_empty() {
            return Err(
                "agent.toml not found; start the agent once before publishing services".into(),
            );
        }
        let content = crate::config_io::replace_services_section(&existing, &services);
        std::fs::write(&path, content).map_err(|error| error.to_string())?;
        let value = meshlet_local_ipc::call(&state_dir(), Request::RefreshHostInfo)
            .map_err(|error| format!("config saved, but agent refresh failed: {error}"))?;
        serde_json::from_value(value).map_err(|error| format!("decode host info: {error}"))
    })
    .await
    .unwrap_or_else(|error| Err(format!("save services task failed: {error}")))
}

/// Sanitise a device name into the Hub-distributed SSH host alias (`m-<name>`).
fn ssh_alias_for(name: &str) -> Option<String> {
    let cleaned = name
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect::<String>();
    (!cleaned.is_empty()).then(|| format!("m-{cleaned}"))
}

use meshlet_publish::proxy::{
    AccessMode, ProxyConfig, ProxyRegistry, ProxyStatus, ProxyView, PROXY_FILE,
};

fn proxy_path() -> Result<PathBuf, String> {
    let path = PathBuf::from(meshlet_config_path());
    if !path.is_absolute() {
        return Err("no machine config directory".into());
    }
    Ok(path.with_file_name(PROXY_FILE))
}

fn proxy_status() -> Result<ProxyStatus, String> {
    let value = meshlet_local_ipc::call(&state_dir(), Request::ProxyStatus)
        .map_err(|e| format!("Proxy status unavailable; check the Agent version: {e}"))?;
    serde_json::from_value(value).map_err(|e| format!("decode proxy status: {e}"))
}

#[tauri::command]
pub(crate) async fn get_proxy_services() -> Result<ProxyView, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let services = ProxyRegistry::read(&proxy_path()?)
            .map_err(|e| e.to_string())?
            .map(|r| r.proxy_services)
            .unwrap_or_default();
        Ok(ProxyView {
            services,
            status: proxy_status()?,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// The Agent never accepts a target or an ACL over its user-accessible IPC.
/// Writing the protected sibling of agent.toml requires the same local rights.
#[tauri::command]
pub(crate) async fn save_proxy_services(services: Vec<ProxyConfig>) -> Result<ProxyView, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let path = proxy_path()?;
        let previous = ProxyRegistry::read(&path).map_err(|e| e.to_string())?;
        let mut status = proxy_status()?;
        let owner = previous
            .as_ref()
            .filter(|r| !r.proxy_services.is_empty())
            .map(|r| r.owner.clone())
            .or_else(|| status.owner.clone())
            .ok_or("Waiting for a service directory from the Hub")?;
        let registry = ProxyRegistry {
            owner,
            proxy_services: services,
        };
        registry.validate().map_err(|e| e.to_string())?;
        for s in &registry.proxy_services {
            let old = previous
                .as_ref()
                .and_then(|r| r.proxy_services.iter().find(|o| o.id == s.id));
            if !s.enabled || old == Some(s) {
                continue;
            }
            if status.owner.as_ref() != Some(&registry.owner) {
                return Err(
                    "Different network or device; remove old proxies before enabling new ones"
                        .to_string(),
                );
            }
            s.build(status.address, status.scope)
                .map_err(|e| e.to_string())?;
            if s.access_mode == AccessMode::Allowlist {
                for (ip, id) in &s.bindings {
                    let current = status.peers.iter().find(|p| p.virtual_ipv4 == *ip);
                    if current
                        .map(|p| &p.device_id)
                        .or_else(|| old.and_then(|o| o.bindings.get(ip)))
                        != Some(id)
                    {
                        return Err(format!(
                            "Reselect the owner of {ip} before enabling this whitelist"
                        ));
                    }
                }
            }
        }
        registry.save(&path).map_err(|e| e.to_string())?;
        // A previous listener state is not proof the new settings were applied.
        status.states.retain(|id, _| {
            registry.proxy_services.iter().any(|s| {
                &s.id == id
                    && previous
                        .as_ref()
                        .is_some_and(|r| r.proxy_services.contains(s))
            })
        });
        Ok(ProxyView {
            services: registry.proxy_services,
            status,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Launch the client tool for an allowed peer service. `overlay_ip` is strictly
/// validated as IPv4 and no shell string from the peer is ever executed.
#[tauri::command]
pub(crate) async fn launch_service(
    overlay_ip: String,
    name: String,
    launch: String,
    port: u16,
) -> Result<(), String> {
    let ip = overlay_ip
        .trim()
        .parse::<std::net::Ipv4Addr>()
        .map_err(|_| format!("invalid overlay IP {overlay_ip:?}"))?;
    if port == 0 {
        return Err("invalid service port".into());
    }
    tauri::async_runtime::spawn_blocking(move || match launch.as_str() {
        "ssh" => {
            let target = ssh_alias_for(&name).unwrap_or_else(|| ip.to_string());
            #[cfg(windows)]
            {
                let wt = std::process::Command::new("wt.exe")
                    .args(["new-tab", "--title", &format!("SSH {name}"), "ssh", &target])
                    .spawn();
                if wt.is_ok() {
                    return Ok(());
                }
                std::process::Command::new("cmd.exe")
                    .args(["/c", "start", "", "ssh", &target])
                    .spawn()
                    .map(|_| ())
                    .map_err(|e| format!("open terminal: {e}"))
            }
            #[cfg(not(windows))]
            {
                let _ = target;
                Err("SSH terminal launch is supported on Windows only".into())
            }
        }
        "rdp" => {
            #[cfg(windows)]
            {
                std::process::Command::new("mstsc.exe")
                    .arg(format!("/v:{ip}"))
                    .spawn()
                    .map(|_| ())
                    .map_err(|e| format!("open Remote Desktop: {e}"))
            }
            #[cfg(not(windows))]
            {
                let _ = ip;
                Err("RDP launch is supported on Windows only".into())
            }
        }
        "http" => {
            let url = format!("http://{ip}:{port}");
            #[cfg(windows)]
            {
                std::process::Command::new("cmd.exe")
                    .args(["/c", "start", "", &url])
                    .spawn()
                    .map(|_| ())
                    .map_err(|e| format!("open browser: {e}"))
            }
            #[cfg(target_os = "macos")]
            {
                std::process::Command::new("open")
                    .arg(&url)
                    .spawn()
                    .map(|_| ())
                    .map_err(|e| format!("open browser: {e}"))
            }
            #[cfg(target_os = "linux")]
            {
                std::process::Command::new("xdg-open")
                    .arg(&url)
                    .spawn()
                    .map(|_| ())
                    .map_err(|e| format!("open browser: {e}"))
            }
            #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
            {
                let _ = url;
                Err("opening a browser is unsupported on this platform".into())
            }
        }
        other => Err(format!("unsupported launch action {other:?}")),
    })
    .await
    .unwrap_or_else(|error| Err(format!("launch task failed: {error}")))
}

#[cfg(test)]
mod versions_tests {
    use super::*;

    fn temp_state(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "meshlet-tray-versions-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_missing_snapshot_file_is_none() {
        let dir = temp_state("missing");
        assert!(read_versions_from(&dir).is_none());
    }

    #[test]
    fn a_corrupt_snapshot_file_is_none_not_a_panic() {
        let dir = temp_state("corrupt");
        std::fs::write(dir.join("versions.json"), "{not json").unwrap();
        assert!(read_versions_from(&dir).is_none());
    }

    /// An unresolved state directory must not fall through to a relative path.
    ///
    /// `Path::new("").join("versions.json")` is `versions.json`, which resolves
    /// against the process working directory. When the per-user directory cannot
    /// be resolved the path is empty, and reading `./versions.json` would report a
    /// file that has nothing to do with this agent.
    #[test]
    fn an_empty_state_dir_does_not_read_a_relative_path() {
        // Leave a decoy in the working directory: a naive join would pick it up.
        let decoy = std::path::Path::new("versions.json");
        let had_decoy = decoy.exists();
        if !had_decoy {
            let _ = std::fs::write(
                decoy,
                r#"{"updated_at":"t","self_name":"decoy","self_version":"9.9.9",
                    "server_version":"9.9.9","latest_version":"9.9.9",
                    "server_outdated":false,"self_outdated":false,"peers":[]}"#,
            );
        }
        let result = read_versions_from(std::path::Path::new(""));
        if !had_decoy {
            let _ = std::fs::remove_file(decoy);
        }
        assert!(
            result.is_none(),
            "an empty state dir must not read ./versions.json"
        );
    }

    #[test]
    fn the_snapshot_is_returned_as_written_by_the_agent() {
        let dir = temp_state("present");
        std::fs::write(
            dir.join("versions.json"),
            r#"{"updated_at":"t1","self_name":"alpha","self_version":"0.1.0+aaaaaaa.20261204",
                "server_version":"0.1.0+bbbbbbb.20261205","latest_version":"0.1.0+bbbbbbb.20261205",
                "server_outdated":false,"self_outdated":true,"peers":[]}"#,
        )
        .unwrap();
        let snapshot = read_versions_from(&dir).expect("snapshot decodes");
        assert_eq!(snapshot.self_name, "alpha");
        assert!(snapshot.self_outdated);
        assert_eq!(snapshot.latest_version, "0.1.0+bbbbbbb.20261205");
        assert!(snapshot.peers.is_empty());
    }
}

#[tauri::command]
pub(crate) fn get_commands() -> Vec<meshlet_api_types::CommandEntry> {
    meshlet_commands::COMMANDS
        .iter()
        .map(|spec| meshlet_api_types::CommandEntry {
            name: spec.name.to_string(),
            group: spec.group.to_string(),
            summary: spec.summary.to_string(),
            args: spec.args.iter().map(|arg| arg.to_string()).collect(),
        })
        .collect()
}

#[tauri::command]
pub(crate) async fn get_diag() -> Result<meshlet_network::NetworkDiagnostics, String> {
    tauri::async_runtime::spawn_blocking(|| {
        if let Some(value) = ask_agent(Request::Diagnostics) {
            if let Ok(diagnostics) = serde_json::from_value(value) {
                return Ok(diagnostics);
            }
        }
        meshlet_network::SystemBackend::new()
            .diagnostics_sync()
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}

/// Built-in host doctor report from the agent's in-memory runtime, plus this
/// tray process's own asset/protocol self-check. No doctor snapshot is written
/// to disk — the socket is the single authoritative surface.
#[tauri::command]
pub(crate) async fn get_doctor_report() -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(get_doctor_report_blocking)
        .await
        .map_err(|error| error.to_string())?
}

pub(crate) fn get_doctor_report_blocking() -> Result<Value, String> {
    let mut report = ask_agent(Request::DoctorCheck)
        .ok_or_else(|| "本地 agent 不可用，无法获取健康检查报告".to_string())?;
    let protocol_broken = cfg!(all(windows, not(feature = "custom-protocol")));
    let ui_diag = json!({
        "code": "UI_ASSET_OR_PROTOCOL_MISMATCH",
        "severity": if protocol_broken { "critical" } else { "ok" },
        "title": if protocol_broken {
            "tray 未启用 custom-protocol（生产页面会落回 localhost 开发地址）"
        } else {
            "tray 内嵌资源与协议正常"
        },
        "evidence": {
            "custom_protocol": cfg!(feature = "custom-protocol"),
            "platform": std::env::consts::OS
        },
        "repair": if protocol_broken {
            Some(json!({
                "kind": "none",
                "auto_repairable": false,
                "description": "重新安装启用 custom-protocol 的正式版 meshlet-tray.exe"
            }))
        } else {
            None
        }
    });
    if let Some(diagnostics) = report["diagnostics"].as_array_mut() {
        diagnostics.push(ui_diag);
        if protocol_broken {
            report["healthy"] = Value::Bool(false);
        }
    }
    Ok(report)
}

/// Bounded idempotent repair request; the agent's doctor circuit breaker
/// decides whether to accept or defer it.
#[tauri::command]
pub(crate) async fn doctor_repair(code: String) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        meshlet_local_ipc::call(&state_dir(), Request::DoctorRepair { code })
            .map_err(|error| format!("修复请求失败: {error}"))
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
pub(crate) fn get_autostart() -> Result<bool, String> {
    get_autostart_impl()
}

#[tauri::command]
pub(crate) fn set_autostart(enabled: bool) -> Result<(), String> {
    set_autostart_impl(enabled)
}

/// Registry autostart value managed here and by `scripts/install.ps1` (HKCU Run).
#[cfg(windows)]
const AUTOSTART_VALUE: &str = "meshlet";

/// Write/delete the HKCU Run value in-process via advapi32. The previous
/// `reg.exe` child-process approach failed under a restricted token (`os error
/// 5`) even though writing HKCU Run needs no elevation; calling the API
/// directly removes that dependency and keeps the settings toggle working.
#[cfg(windows)]
fn get_autostart_registry() -> Result<bool, String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE,
        REG_SZ,
    };

    fn wide(value: &str) -> Vec<u16> {
        OsStr::new(value).encode_wide().chain(Some(0)).collect()
    }

    let subkey = r"Software\Microsoft\Windows\CurrentVersion\Run";
    unsafe {
        let mut key: HKEY = std::ptr::null_mut();
        let status = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            wide(subkey).as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut key,
        );
        if status != ERROR_SUCCESS {
            return Err(format!("open HKCU Run key: os error {status}"));
        }

        let mut value_type = 0;
        let mut size = 0u32;
        let status = RegQueryValueExW(
            key,
            wide(AUTOSTART_VALUE).as_ptr(),
            std::ptr::null(),
            &mut value_type,
            std::ptr::null_mut(),
            &mut size,
        );
        let _ = RegCloseKey(key);
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        if status != ERROR_SUCCESS {
            return Err(format!("query autostart value: os error {status}"));
        }
        Ok(value_type == REG_SZ && size > 0)
    }
}

#[cfg(windows)]
fn set_autostart_registry(enabled: bool) -> Result<(), String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_SET_VALUE, REG_SZ,
    };

    fn wide(value: &str) -> Vec<u16> {
        OsStr::new(value).encode_wide().chain(Some(0)).collect()
    }

    let subkey = r"Software\Microsoft\Windows\CurrentVersion\Run";
    unsafe {
        let mut key: HKEY = std::ptr::null_mut();
        let status = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            wide(subkey).as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut key,
        );
        if status != ERROR_SUCCESS {
            return Err(format!("open HKCU Run key: os error {status}"));
        }

        let result = if enabled {
            let executable = std::env::current_exe().map_err(|e| e.to_string())?;
            let data = autostart_value(&executable);
            // REG_SZ payload must include the terminating NUL. `wide()` already
            // appends it, so pass the full UTF-16 byte length as cbData; dropping
            // the NUL writes a malformed non-terminated string that Run-key
            // consumers may ignore or truncate.
            let wide_data = wide(&data);
            let bytes = std::slice::from_raw_parts(
                wide_data.as_ptr() as *const u8,
                wide_data.len() * std::mem::size_of::<u16>(),
            );
            let status = RegSetValueExW(
                key,
                wide(AUTOSTART_VALUE).as_ptr(),
                0,
                REG_SZ,
                bytes.as_ptr(),
                reg_sz_byte_len(&data) as u32,
            );
            if status == ERROR_SUCCESS {
                Ok(())
            } else {
                Err(format!("write autostart value: os error {status}"))
            }
        } else {
            let status = RegDeleteValueW(key, wide(AUTOSTART_VALUE).as_ptr());
            // Idempotent: a missing value is success, same as the old reg.exe path.
            if status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND {
                Ok(())
            } else {
                Err(format!("delete autostart value: os error {status}"))
            }
        };

        let _ = RegCloseKey(key);
        result
    }
}

fn get_autostart_impl() -> Result<bool, String> {
    #[cfg(windows)]
    {
        get_autostart_registry()
    }
    #[cfg(not(windows))]
    {
        Err("autostart is only supported on Windows".into())
    }
}

fn set_autostart_impl(enabled: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        set_autostart_registry(enabled)
    }
    #[cfg(not(windows))]
    {
        let _ = enabled;
        Err("autostart is only supported on Windows".into())
    }
}

#[tauri::command]
pub(crate) fn open_log_dir() -> Result<(), String> {
    #[cfg(windows)]
    {
        // The log dir points straight at `<state_dir>/logs` (where the agent rolls daily logs, fc8c3af);
        // create it if missing so explorer doesn't open onto the state root's raw data files.
        let log_dir = std::path::Path::new(&meshlet_state_dir()).join("logs");
        std::fs::create_dir_all(&log_dir)
            .map_err(|error| format!("create log dir {}: {error}", log_dir.display()))?;
        std::process::Command::new("explorer")
            .arg(&log_dir)
            .spawn()
            .map_err(|error| error.to_string())?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Err("opening a log directory is only supported on Windows".into())
    }
}

#[tauri::command]
pub(crate) fn dismiss_window<R: tauri::Runtime>(
    window: tauri::WebviewWindow<R>,
) -> Result<(), String> {
    match window.label() {
        // Hide, but fall back to destroying the window when the hide is
        // refused — otherwise a failed hide leaves a panel the user can never
        // get rid of (same trap as CloseRequested; see destroy_instead_of_hide).
        "settings" | "popup" => {
            crate::windows::destroy_instead_of_hide(&window);
            Ok(())
        }
        "exit-guard" => window.close().map_err(|error| error.to_string()),
        label => Err(format!("cannot dismiss window {label}")),
    }
}

#[tauri::command]
pub(crate) fn take_pending_goto() -> Option<String> {
    crate::state::take_pending_goto()
}

#[tauri::command]
pub(crate) fn open_settings_at(app: tauri::AppHandle, zone: String) -> Result<(), String> {
    if goto_zone_js(&zone).is_none() {
        return Err(format!("unknown zone: {zone}"));
    }
    crate::windows::open_settings_at_zone(&app, &zone);
    if let Some(window) = app.get_webview_window("popup") {
        let _ = window.hide();
    }
    Ok(())
}

/// React entry point reports this right after mount() and on each 5s poll;
/// absence of the heartbeat means the WebView2 renderer is blank/wedged and
/// the next Settings open must destroy and rebuild the window.
#[tauri::command]
pub(crate) fn settings_page_ready() {
    crate::windows::mark_settings_page_ready();
}

/// Uncaught page/render error: log it and invalidate the ready heartbeat so
/// the user gets a fresh window on the next open instead of a permanent blank.
#[tauri::command]
pub(crate) fn settings_page_failed(message: String) {
    crate::windows::mark_settings_page_failed(&message);
}

#[tauri::command]
pub(crate) fn set_tray_lang(app: tauri::AppHandle, lang: String) -> Result<(), String> {
    if lang != "zh" && lang != "en" {
        return Err(format!("unsupported lang: {lang}"));
    }
    crate::i18n::write_tray_lang(&lang)?;
    let summary = crate::tray::build_summary_item(&app).map_err(|error| error.to_string())?;
    let menu = crate::tray::build_tray_menu(&app, &summary).map_err(|error| error.to_string())?;
    if let Some(tray) = app.tray_by_id("meshlet-tray") {
        tray.set_menu(Some(menu))
            .map_err(|error| error.to_string())?;
    }
    if let Some(slot) = app.try_state::<std::sync::Mutex<tauri::menu::MenuItem<tauri::Wry>>>() {
        *slot.lock().unwrap() = summary;
    }
    Ok(())
}

// ── Quit password (tray-side standalone file, not in agent.toml) ───────────────────────

#[tauri::command]
pub(crate) fn exit_guard_status() -> bool {
    crate::exit_guard::guard_is_set()
}

/// When a password is already set, `current` must match before it can change; pass None on first-time setup.
#[tauri::command]
pub(crate) fn set_exit_guard(current: Option<String>, new: String) -> Result<(), String> {
    crate::exit_guard::set_guard(current.as_deref(), &new)
}

#[tauri::command]
pub(crate) fn clear_exit_guard(current: Option<String>) -> Result<(), String> {
    crate::exit_guard::clear_guard(current.as_deref())
}

/// Verification entry for the exit mini window: a match exits the whole app (`app.exit` goes through
/// the normal quit events); a mismatch returns Err for the page to show a retry.
#[tauri::command]
pub(crate) fn verify_exit_guard(app: tauri::AppHandle, password: String) -> Result<(), String> {
    if crate::exit_guard::verify_quit(&password) {
        app.exit(0);
        Ok(())
    } else {
        Err("wrong password".into())
    }
}

#[cfg(test)]
mod dismiss_tests {
    use super::dismiss_window;

    #[test]
    fn dismiss_command_accepts_panels_and_exit_dialog() {
        let app = tauri::test::mock_builder()
            .invoke_handler(tauri::generate_handler![dismiss_window])
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .unwrap();
        for label in ["popup", "settings", "exit-guard", "other"] {
            let window = tauri::WebviewWindowBuilder::new(&app, label, Default::default())
                .build()
                .unwrap();
            let result = tauri::test::get_ipc_response(
                &window,
                tauri::webview::InvokeRequest {
                    cmd: "dismiss_window".into(),
                    callback: tauri::ipc::CallbackFn(0),
                    error: tauri::ipc::CallbackFn(1),
                    url: if cfg!(windows) {
                        "http://tauri.localhost"
                    } else {
                        "tauri://localhost"
                    }
                    .parse()
                    .unwrap(),
                    body: tauri::ipc::InvokeBody::default(),
                    headers: Default::default(),
                    invoke_key: tauri::test::INVOKE_KEY.to_owned(),
                },
            );
            assert_eq!(result.is_ok(), label != "other", "{label}: {result:?}");
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::{autostart_value, reg_sz_byte_len, stale_status_document};
    use meshlet_api_types::StatusTier;
    use serde_json::{json, Value};
    use std::path::Path;

    #[test]
    fn reg_sz_length_includes_terminating_nul() {
        // UTF-16 code units: "" -> NUL (2 bytes); "ab" -> a,b,NUL (6 bytes).
        assert_eq!(reg_sz_byte_len(""), 2);
        assert_eq!(reg_sz_byte_len("ab"), 6);
        assert_eq!(reg_sz_byte_len("路径"), 6);
    }

    #[test]
    fn autostart_quotes_paths_with_spaces() {
        assert_eq!(
            autostart_value(Path::new(r"C:\Program Files\Meshlet\meshlet-tray.exe")),
            r#""C:\Program Files\Meshlet\meshlet-tray.exe""#
        );
        assert_eq!(
            autostart_value(Path::new(r"C:\meshlet\meshlet-tray.exe")),
            r"C:\meshlet\meshlet-tray.exe"
        );
    }

    #[test]
    fn stale_status_never_claims_online_when_agent_is_down() {
        let cached = json!({"state": "Meshlet online", "tooltip": "Meshlet「node」：在线"});
        let doc = stale_status_document(cached);
        assert_eq!(doc["state"], "Meshlet offline");
        assert_eq!(
            StatusTier::from_state(doc["state"].as_str().unwrap()),
            StatusTier::Offline
        );
        assert!(doc["tooltip"].as_str().unwrap().contains("服务未运行"));
        assert!(doc["tooltip"].as_str().unwrap().contains("上次缓存"));
        let empty = stale_status_document(Value::Null);
        assert_eq!(empty["state"], "Meshlet offline");
        assert!(empty["tooltip"].as_str().unwrap().contains("服务未运行"));
    }
}
