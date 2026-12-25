//! Agent state tiering, deep-link navigation, and WireGuard peer reading.

use crate::config_io::meshlet_state_dir;

// ── State tiering (pure functions, testable) ────────────────────────────────────────────
/// Four-tier state classification, re-exported from the shared transport types.
///
/// The classification lives in `meshlet_api_types::StatusTier` because it is part
/// of the wire contract (`get_status().tier`) and the TypeScript mirror declares
/// the same four values. Keeping one implementation means the tray icon and the
/// settings panel can never disagree about what "online" means.
pub(crate) use meshlet_api_types::StatusTier as Tier;

pub(crate) fn state_tier(state: &str) -> Tier {
    Tier::from_state(state)
}

/// State → tray icon file name. The 16px variants were hand-tuned pixel by pixel (inner hole not
/// clogged by antialiasing residue, see `icons/gen_icons.py`) and render 1:1 at the Windows tray's
/// native 16px @100% DPI; the 32px files are the fallback (high DPI or missing 16px files).
pub(crate) fn icon_for_state(state: &str) -> (&'static str, &'static str) {
    match state_tier(state) {
        Tier::Online => ("icon-online-16.png", "icon-online.png"),
        Tier::Degraded => ("icon-degraded-16.png", "icon-degraded.png"),
        Tier::Error => ("icon-error-16.png", "icon-error.png"),
        Tier::Offline => ("icon-offline-16.png", "icon-offline.png"),
    }
}

// ── Settings window navigation (deep links, pure testable functions) ───────────────────────────────
/// Whitelist of navigation targets accepted by `__gotoZone`: 4 tabs + the diagnostics anchor + the connection tab's Peers.
const GOTO_ZONES: &[&str] = &[
    "conn", "direct", "diag", "cmd", "gen", "svc", "routes", "ifaces", "wg", "peers",
];

/// Navigation JS (testable): whitelist-validated; `zone` comes from menu/popup callers and is
/// never concatenated from unvalidated strings (guards against JS injection).
pub(crate) fn goto_zone_js(zone: &str) -> Option<String> {
    if !GOTO_ZONES.contains(&zone) {
        return None;
    }
    let quoted = serde_json::to_string(zone).unwrap_or_else(|_| "\"\"".into());
    Some(format!("window.__gotoZone && window.__gotoZone({quoted})"))
}

/// While a freshly built settings window is still loading, the eval'd navigation JS may land
/// before `__gotoZone` is defined: park the zone here and have the settings script fetch it via
/// `take_pending_goto` at init — the dual channel (eval + startup pickup) lets both old and new windows navigate.
static PENDING_GOTO: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

pub(crate) fn set_pending_goto(zone: &str) {
    *PENDING_GOTO.lock().unwrap() = Some(zone.to_string());
}

pub(crate) fn clear_pending_goto() {
    *PENDING_GOTO.lock().unwrap() = None;
}

pub(crate) fn take_pending_goto() -> Option<String> {
    PENDING_GOTO.lock().unwrap().take()
}

/// Managed-tunnel interface names the local peer fallback may open — the
/// install conventions: the service model's tunnel name (`wg-meshlet`, also
/// the adapter's `DEVPKEY_WireGuard_Name`) and the nt model's interface
/// base (`meshlet`, from which the adapter handle derives). The old
/// `show all dump` row filter (`is_tunnel_interface`) is gone with the
/// `wg.exe` spawn: the backend opens one adapter by name instead.
const TUNNEL_INTERFACE_CANDIDATES: &[&str] = &["wg-meshlet", "meshlet"];

pub(crate) fn get_status() -> serde_json::Value {
    // Matches the installer state-dir convention (scripts/install.ps1): status
    // is written to `%LOCALAPPDATA%/meshlet/state/tray/status.json`. Never
    // hardcode the user dir in the frontend — a baked-in username would break
    // when the user changes.
    let path = std::path::Path::new(&meshlet_state_dir())
        .join("tray")
        .join("status.json");
    std::fs::read_to_string(&path)
        .ok()
        .and_then(|content| serde_json::from_str(&content).ok())
        .unwrap_or(serde_json::json!({"state": "unknown", "tooltip": "Meshlet"}))
}

/// Local (agent-IPC-unavailable) peer fallback: read the tunnel through the
/// platform backend's WireGuardNT driver path
/// ([`meshlet_network::SystemBackend::wg_peer_diagnostics_sync`]) instead of
/// spawning `wg.exe show all dump`.
///
/// Tried once per install-name candidate (service model `wg-meshlet`, nt
/// model `meshlet`); the first adapter that opens wins. A missing adapter /
/// missing wireguard.dll / non-elevated token all surface as an error —
/// the same "not obtained" contract as before (the primary path is the
/// agent IPC read; this only runs when the agent is unreachable).
pub(crate) fn get_peers() -> Result<Vec<meshlet_api_types::PeerRow>, String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut last_error = String::new();
    for name in TUNNEL_INTERFACE_CANDIDATES {
        let backend = meshlet_network::SystemBackend::new().with_interface(*name);
        match backend.wg_peer_diagnostics_sync() {
            Ok(wg) => {
                return Ok(wg
                    .into_iter()
                    .map(|peer| {
                        let short_key: String = peer.public_key.chars().take(16).collect();
                        let handshake = peer.last_handshake;
                        meshlet_api_types::PeerRow {
                            public_key: format!("{short_key}…"),
                            endpoint: peer.endpoint,
                            allowed_ips: peer.allowed_ips,
                            last_handshake: handshake,
                            rx_bytes: peer.rx_bytes,
                            tx_bytes: peer.tx_bytes,
                            connected: handshake > 0 && now.saturating_sub(handshake) < 180,
                        }
                    })
                    .collect());
            }
            Err(error) => last_error = format!("{name}: {error}"),
        }
    }
    Err(format!("read WireGuard peers: {last_error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_interface_candidates_cover_both_install_models() {
        // The fallback opens one adapter per candidate: the service model's
        // tunnel name (also the adapter's DEVPKEY_WireGuard_Name) and the nt
        // model's interface base. Neither may drift from the install
        // conventions the agent uses (windows/wireguard.rs nt_session).
        assert!(TUNNEL_INTERFACE_CANDIDATES.contains(&"wg-meshlet"));
        assert!(TUNNEL_INTERFACE_CANDIDATES.contains(&"meshlet"));
        assert!(!TUNNEL_INTERFACE_CANDIDATES.contains(&"WireGuard"));
    }

    #[test]
    fn state_tier_maps_real_producer_strings() {
        assert_eq!(state_tier("Meshlet online"), Tier::Online);
        assert_eq!(state_tier("Meshlet tunnel only"), Tier::Degraded);
        assert_eq!(state_tier("Meshlet tunnel drift"), Tier::Degraded);
        assert_eq!(state_tier("Meshlet offline"), Tier::Offline);
        assert_eq!(state_tier("meshlet ONLINE"), Tier::Online);
        assert_eq!(state_tier("MESHLET TUNNEL ONLY"), Tier::Degraded);
        assert_ne!(state_tier("Meshlet offline"), Tier::Online);
        assert_ne!(state_tier("Meshlet tunnel only"), Tier::Online);
        assert_ne!(state_tier("Meshlet tunnel drift"), Tier::Online);
    }

    #[test]
    fn state_tier_maps_agent_states() {
        assert_eq!(state_tier("online"), Tier::Online);
        assert_eq!(state_tier("tunnel_only"), Tier::Degraded);
        assert_eq!(state_tier("tunnel_drift"), Tier::Degraded);
        assert_eq!(state_tier("degraded"), Tier::Degraded);
        assert_eq!(state_tier("error"), Tier::Error);
        assert_eq!(state_tier("failed"), Tier::Error);
        assert_eq!(state_tier("disconnected"), Tier::Offline);
        assert_eq!(state_tier("down"), Tier::Offline);
        assert_eq!(state_tier("unknown"), Tier::Offline);
        assert_eq!(state_tier(""), Tier::Offline);
        assert_eq!(state_tier("setup"), Tier::Offline);
        assert_eq!(state_tier("lookok"), Tier::Offline);
    }

    #[test]
    fn icon_for_state_prefers_16px_variant() {
        assert_eq!(
            icon_for_state("Meshlet online"),
            ("icon-online-16.png", "icon-online.png")
        );
        assert_eq!(
            icon_for_state("Meshlet tunnel only"),
            ("icon-degraded-16.png", "icon-degraded.png")
        );
        assert_eq!(
            icon_for_state("Meshlet tunnel drift"),
            ("icon-degraded-16.png", "icon-degraded.png")
        );
        assert_eq!(
            icon_for_state("failed"),
            ("icon-error-16.png", "icon-error.png")
        );
        assert_eq!(
            icon_for_state("Meshlet offline"),
            ("icon-offline-16.png", "icon-offline.png")
        );
    }

    #[test]
    fn goto_zone_js_quotes_whitelisted_zones() {
        let js = goto_zone_js("routes").unwrap();
        assert_eq!(js, "window.__gotoZone && window.__gotoZone(\"routes\")");
        assert!(goto_zone_js("peers").is_some());
        assert!(goto_zone_js("conn").is_some());
        assert!(goto_zone_js("svc").is_some());
    }

    #[test]
    fn goto_zone_js_rejects_non_whitelisted_zones() {
        assert!(goto_zone_js("").is_none());
        assert!(goto_zone_js("diag'); alert(1); ('").is_none());
        assert!(goto_zone_js("__proto__").is_none());
    }
}
