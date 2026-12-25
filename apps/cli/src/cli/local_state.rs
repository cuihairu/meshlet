//! Local paths (`state_dir` / `config_path`) and the display commands that
//! render agent state. Per directive 2026-12-11 the display commands are pure
//! IPC clients: `info` / `status` / `peers` / `networks` / `config` read the
//! agent's answers over the local socket and never fall back to local files
//! or local probes (the agent is the single owner of dataplane observation).
//!
//! What stays file-based here is deliberately not a "reading fallback":
//! - `read_config()` — Hub credentials (`server_url` / `api_token`) for
//!   `task *`; secrets never cross the IPC boundary (`Request::Config` strips
//!   them), so the CLI reads them itself for the commands that need them;
//! - `join` / `update` / `__apply-update` writers, which own `agent.toml`.

use crate::cli::agent_ipc;
use crate::cli::render::print_peer_rows;
use meshlet_api_types::PeerRow;
use meshlet_local_ipc::Request;
use meshlet_network::dial::DirectPeerView;
use meshlet_network::NetworkDiagnostics;

pub(crate) fn cmd_info() {
    // Device name + server: the agent's own (secret-stripped) config — the
    // same document the tray shows, so two faces cannot disagree.
    let cfg = agent_ipc::value_or_exit(Request::Config, 1);
    let device_name = cfg
        .get("device_name")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let server_url = cfg
        .get("server_url")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");

    // This machine's overlay IP from the agent's diagnostics snapshot (the
    // managed interface's IPv4), never from a local PowerShell probe.
    let network: NetworkDiagnostics = agent_ipc::typed_or_exit(Request::Diagnostics, 1);
    let wg_ip = network
        .interfaces
        .iter()
        .find(|interface| crate::cli::agent_diag::is_managed_interface(&interface.name))
        .map(|interface| interface.ipv4.clone())
        .filter(|ip| !ip.is_empty())
        .unwrap_or_else(|| "not connected".to_string());

    // Tray status through the agent (it owns `status.json`).
    let status = agent_ipc::value_or_exit(Request::Status, 1);
    let state = status
        .get("state")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");

    println!("device:    {device_name}");
    println!("server:    {server_url}");
    println!("ip:        {wg_ip}");
    println!("status:    {state}");
}

/// Chinese label for a structured status row emitted by the agent.
fn status_detail_label(key: &str) -> String {
    match key {
        "device" => "设备".into(),
        "state" => "状态".into(),
        "control" => "控制通道".into(),
        "data_plane" => "数据面".into(),
        "route" => "流量路径".into(),
        _ => key.to_string(),
    }
}

/// Human-readable text for a structured status row value.
fn status_detail_text(key: &str, value: &str) -> String {
    match (key, value) {
        ("state", "online") => "在线".into(),
        ("state", "tunnel_only") => "仅隧道（控制通道失效）".into(),
        ("state", "tunnel_drift") => "隧道异常".into(),
        ("state", "offline") => "已断开".into(),
        ("control", "ok") => "正常".into(),
        ("control", "down") => "异常".into(),
        ("data_plane", "consistent") => "与服务端期望一致".into(),
        ("data_plane", "handshake_fresh") => "本机握手新鲜（上报过期）".into(),
        ("data_plane", "drift") => "与服务端期望不一致（重放中）".into(),
        ("data_plane", "stale") => "握手过期".into(),
        ("data_plane", "no_evidence") => "无新鲜隧道证据".into(),
        ("route", "relay") => "经 VPS 中继".into(),
        _ => value.to_string(),
    }
}

pub(crate) fn cmd_status() {
    // The agent answers `ping` only when its IPC listener is alive, so a
    // successful reply *is* the liveness check — no local `tasklist` probe.
    let agent_alive = agent_ipc::value_or_exit(Request::Ping, 1).is_object();

    let status = agent_ipc::value_or_exit(Request::Status, 1);
    let state = status
        .get("state")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let tooltip = status.get("tooltip").and_then(|v| v.as_str()).unwrap_or("");
    let details = status
        .get("details")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    println!(
        "agent:     {}",
        if agent_alive { "running" } else { "stopped" }
    );
    println!("state:     {state}");
    if !details.is_empty() {
        for row in details {
            let Some(key) = row.get("key").and_then(|v| v.as_str()) else {
                continue;
            };
            let value = row.get("value").and_then(|v| v.as_str()).unwrap_or("");
            println!(
                "{:<10}{}",
                format!("{}:", status_detail_label(key)),
                status_detail_text(key, value)
            );
        }
    } else if !tooltip.is_empty() {
        println!("detail:    {tooltip}");
    }

    // Tunnel state from the agent's snapshot (managed interface present and
    // Up), never from a local `sc query` probe.
    let network: NetworkDiagnostics = agent_ipc::typed_or_exit(Request::Diagnostics, 1);
    let tunnel = network.interfaces.iter().any(|interface| {
        crate::cli::agent_diag::is_managed_interface(&interface.name)
            && interface_is_up(&interface.state)
    });
    println!("tunnel:    {}", if tunnel { "up" } else { "down" });
}

/// `meshlet peers` (R-DIAG-2): the local direct peer table — overlay IP /
/// connection mode / direct endpoint / measured RTT / last handshake /
/// traffic. Both lists come from the agent (`Peers` = raw wg readings,
/// `DirectPeers` = reconciliation candidates with RTT/overlay/mode).
pub(crate) fn cmd_peers() {
    let rows: Vec<PeerRow> = agent_ipc::typed_or_exit(Request::Peers, 1);
    let direct: Vec<DirectPeerView> = agent_ipc::typed_or_exit(Request::DirectPeers, 1);
    print_peer_rows(&rows, &direct);
}

/// `meshlet networks`: the route table from the agent's snapshot, rendered as
/// destination/next-hop/interface rows (parsed from the raw `route print`
/// text the agent captured, so no local `route`/`Get-NetRoute` spawn happens
/// in the CLI).
pub(crate) fn cmd_networks() {
    let network: NetworkDiagnostics = agent_ipc::typed_or_exit(Request::Diagnostics, 1);
    let text = network.route_table.join("\n");
    let routes = meshlet_network::diag::parse_route_print(&text);
    if routes.is_empty() {
        println!("no routes (route table not collected or empty)");
        return;
    }
    println!(
        "{:<24} {:<20} {:<16} {:>8}",
        "DESTINATION", "VIA", "INTERFACE", "METRIC"
    );
    for route in routes {
        println!(
            "{:<24} {:<20} {:<16} {:>8}",
            route.destination,
            route.via.as_deref().unwrap_or("on-link"),
            route.dev.as_deref().unwrap_or("—"),
            route.metric.as_deref().unwrap_or("—"),
        );
    }
}

pub(crate) fn cmd_config() {
    // The agent's secret-stripped config (never the raw file: `device_token`
    // must not be echoed to a terminal).
    let cfg = agent_ipc::value_or_exit(Request::Config, 1);
    println!("# local agent config (secret fields removed, via IPC)");
    if cfg.as_object().map(|map| map.is_empty()).unwrap_or(true) {
        println!("(config not found)");
        return;
    }
    let mut keys: Vec<&String> = cfg.as_object().unwrap().keys().collect();
    keys.sort();
    for key in keys {
        println!("{key} = {}", cfg[key]);
    }
}

pub(crate) fn state_dir() -> std::path::PathBuf {
    // Same convention as the installer/agent/tray: status lives in `%LOCALAPPDATA%\meshlet\state`
    // (install.ps1's state_dir; the tray's `meshlet_state_dir` is the same source). The old
    // ProgramData/config.toml cannot see real agent state, so it is retired.
    state_dir_from_local(&local_appdata().to_string_lossy())
}

pub(crate) fn config_path() -> std::path::PathBuf {
    // Same convention as the installer/agent/tray: agent config is `%LOCALAPPDATA%\meshlet\agent.toml`
    // (install.ps1 writes that path; the tray's `config_path_from_local` is the same source).
    config_path_from_local(&local_appdata().to_string_lossy())
}

/// The per-user local app-data directory, as the OS reports it.
///
/// `dirs::data_local_dir()` calls `SHGetKnownFolderPath(FOLDERID_LocalAppData)` on
/// Windows, so the answer does not depend on whether `%LOCALAPPDATA%` happens to be
/// present in the calling process's environment.
///
/// When the OS cannot name it, the returned path is empty and the callers below
/// find no files — that is the honest outcome. Earlier this fell back to
/// `C:/Users/Public/AppData/Local`, a shared, world-readable directory: the CLI
/// then read an empty look-alike tree instead of the agent's real state, which is
/// indistinguishable from "the agent has written nothing".
fn local_appdata() -> std::path::PathBuf {
    dirs::data_local_dir().unwrap_or_default()
}

/// Pure path construction (testable): `<local>/meshlet/state` — the same
/// convention as the tray's `state_dir_from_local`.
fn state_dir_from_local(local: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(local)
        .join("meshlet")
        .join("state")
}

/// Pure path construction (testable): `<local>/meshlet/agent.toml` — the same
/// convention as the tray's `config_path_from_local`.
fn config_path_from_local(local: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(local)
        .join("meshlet")
        .join("agent.toml")
}

pub(crate) fn read_config() -> serde_json::Value {
    let path = config_path();
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let mut map = serde_json::Map::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            let key = key.trim().to_string();
            let value = value.trim().trim_matches('"').to_string();
            map.insert(key, serde_json::Value::String(value));
        }
    }
    serde_json::Value::Object(map)
}

/// The agent's interface inventory uses `oper_state_str`, which maps
/// `IfOperStatusUp` to `"connected"` on Windows. Accept both that and the
/// colloquial `"up"` so `status` does not report `tunnel: down` for a live
/// connected WireGuardNT adapter.
fn interface_is_up(state: &str) -> bool {
    state.eq_ignore_ascii_case("up") || state.eq_ignore_ascii_case("connected")
}

#[cfg(test)]
mod tests {
    #[test]
    fn managed_interface_up_accepts_windows_connected_state() {
        assert!(super::interface_is_up("connected"));
        assert!(super::interface_is_up("CONNECTED"));
        assert!(super::interface_is_up("up"));
        assert!(!super::interface_is_up("disconnected"));
        assert!(!super::interface_is_up(""));
    }

    #[test]
    fn state_dir_uses_localappdata_meshlet() {
        let local = r"C:\Users\bob\AppData\Local";
        let state = super::state_dir_from_local(local);
        assert_eq!(
            state,
            std::path::Path::new(local).join("meshlet").join("state")
        );
        let config = super::config_path_from_local(local);
        assert_eq!(
            config,
            std::path::Path::new(local)
                .join("meshlet")
                .join("agent.toml")
        );
    }
}
