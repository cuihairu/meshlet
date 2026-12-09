use meshlet_network::SystemBackend;

/// Candidate table rendering (pure function, testable): name/overlay/mode/RTT/endpoint.
pub(crate) fn format_dial_targets(views: &[meshlet_network::dial::DirectPeerView]) -> String {
    let mut output = format!(
        "{:<24} {:<16} {:<14} {:>8}  {}\n",
        "NAME", "OVERLAY_IP", "MODE", "RTT_MS", "ENDPOINT"
    );
    for view in views {
        let rtt = view
            .rtt_ms
            .map(|value| value.to_string())
            .unwrap_or_else(|| "—".into());
        let endpoint = if view.endpoint.is_empty() {
            "—".into()
        } else {
            view.endpoint.clone()
        };
        output.push_str(&format!(
            "{:<24} {:<16} {:<14} {:>8}  {}\n",
            view.name, view.virtual_ipv4, view.mode, rtt, endpoint
        ));
    }
    output
}

/// Print the wg section: when the reading is empty, honestly distinguish "no direct peers" from "reading requires elevation".
pub(crate) fn print_wg_peers(peers: &[meshlet_network::WgPeerDiagnostic], interface: &str) {
    if peers.is_empty() {
        if wg_readable(interface) {
            println!("(no direct peers)");
        } else {
            println!("(wg reading unavailable — requires root/administrator)");
        }
        return;
    }
    for peer in peers {
        println!(
            "endpoint={} allowed_ips={} last_handshake={} rx={} tx={}",
            if peer.endpoint.is_empty() {
                "—"
            } else {
                &peer.endpoint
            },
            if peer.allowed_ips.is_empty() {
                "—"
            } else {
                &peer.allowed_ips
            },
            if peer.last_handshake > 0 {
                peer.last_handshake.to_string()
            } else {
                "never".into()
            },
            format_bytes(peer.rx_bytes),
            format_bytes(peer.tx_bytes),
        );
    }
}

/// Whether the WireGuard peer reading is accessible for this interface.
///
/// On Unix, `wg show <if> dump` needs root/CAP_NET_ADMIN, so probe it directly. On Windows
/// there is no `wg` binary on PATH (the tool is `wireguard.exe` in Program Files, and peers
/// are read from the tunnel service / WireGuardNT adapter instead) — probing `wg` there
/// always failed and made an empty peer list print the misleading "requires root/administrator"
/// even with a healthy running tunnel (observed 2026-12-09 on `meshlet peers`). Windows
/// therefore probes the managed tunnel service, which is the real read prerequisite.
fn wg_readable(interface: &str) -> bool {
    #[cfg(windows)]
    {
        let service = wg_tunnel_service_name(interface);
        return std::process::Command::new("sc")
            .args(["query", &service])
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false);
    }
    #[cfg(not(windows))]
    {
        return std::process::Command::new("wg")
            .args(["show", interface, "dump"])
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false);
    }
}

/// Managed tunnel service name for an interface (`WireGuardTunnel$<name>`) — the same
/// official naming the backend uses. Pure so the Windows readability probe cannot drift
/// from the tunnel convention.
#[cfg(windows)]
fn wg_tunnel_service_name(interface: &str) -> String {
    format!("WireGuardTunnel${interface}")
}

/// Print the direct peer table (shared by `meshlet peers` and `agent diag --peers`).
pub(crate) fn print_peers_table(backend: &SystemBackend, interface: &str) {
    let network = match backend.diagnostics_sync() {
        Ok(network) => network,
        Err(error) => {
            eprintln!("peers: diagnostics unavailable: {error}");
            return;
        }
    };
    if network.wg.is_empty() {
        if wg_readable(interface) {
            println!("(no direct peers; hub relay covers all)");
        } else {
            println!("(wg reading unavailable — requires root/administrator)");
        }
        return;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    println!(
        "{:<18} {:<14} {:<12} {:<20} {:>6} {:>9} {:>8} {:>8}",
        "PUBLIC_KEY", "OVERLAY_IP", "MODE", "ENDPOINT", "RTT_MS", "HANDSHAKE", "RX", "TX"
    );
    for peer in &network.wg {
        let (mode, overlay, is_direct) = peer_mode(&peer.allowed_ips, peer.last_handshake, now);
        let address = overlay.parse::<std::net::Ipv4Addr>().ok();
        let rtt = match (is_direct, address) {
            (true, Some(ip)) => backend
                .ping_rtt_ms(ip)
                .map(|value| value.to_string())
                .unwrap_or_else(|| "—".into()),
            _ => "—".into(),
        };
        let handshake = if peer.last_handshake > 0 {
            format!("{}s ago", now.saturating_sub(peer.last_handshake))
        } else {
            "never".into()
        };
        println!(
            "{:<18} {:<14} {:<12} {:<20} {:>6} {:>9} {:>8} {:>8}",
            &peer.public_key[..peer.public_key.len().min(18)],
            overlay,
            mode,
            if peer.endpoint.is_empty() {
                "—"
            } else {
                &peer.endpoint
            },
            rtt,
            handshake,
            format_bytes(peer.rx_bytes),
            format_bytes(peer.tx_bytes),
        );
    }
}

/// Row verdict for the direct peer table (pure function, testable): the first CIDR of
/// allowed_ips being /32 = direct peer (the agent's `wg set` writes only the peer /32);
/// a whole block (e.g. /16) = hub relay peer. Direct peers then split by handshake freshness into p2p_direct / direct_pending.
pub(crate) fn peer_mode(
    allowed_ips: &str,
    last_handshake: u64,
    now: u64,
) -> (String, String, bool) {
    let cidr = allowed_ips
        .split(',')
        .next()
        .unwrap_or("")
        .trim()
        .split_once('/');
    let prefix = cidr.and_then(|(_, prefix)| prefix.parse::<u8>().ok());
    let address = cidr.map(|(address, _)| address.trim().to_string());
    let is_direct = prefix == Some(32);
    let mode = if !is_direct {
        "hub_relay".to_string()
    } else if last_handshake > 0 && now.saturating_sub(last_handshake) < 180 {
        "p2p_direct".to_string()
    } else {
        "direct_pending".to_string()
    };
    let overlay = if is_direct {
        address.unwrap_or_default()
    } else {
        "—".to_string()
    };
    (mode, overlay, is_direct)
}

pub(crate) fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes}B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1}K", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1}M", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2}G", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

#[cfg(test)]
mod tests {
    use super::{format_bytes, peer_mode};
    #[cfg(windows)]
    use super::wg_tunnel_service_name;

    #[test]
    fn usage_works() {
        let _ = format_bytes(0);
    }

    /// Windows readability probe must use the official tunnel service naming, otherwise
    /// an empty peer list on a healthy `wg-meshlet` tunnel is mislabeled "requires admin".
    #[cfg(windows)]
    #[test]
    fn wg_tunnel_service_name_uses_official_prefix() {
        assert_eq!(
            wg_tunnel_service_name("wg-meshlet"),
            "WireGuardTunnel$wg-meshlet"
        );
        assert_eq!(wg_tunnel_service_name("meshlet"), "WireGuardTunnel$meshlet");
    }

    /// R-DIAG-2: allowed_ips decides direct (/32) vs hub (whole block); the handshake decides P2P/pending.
    #[test]
    fn peer_mode_distinguishes_direct_from_hub() {
        let now = 1_000_000u64;
        // Hub relay: a whole /16 block — relay no matter how fresh the handshake; overlay not shown.
        let (mode, overlay, is_direct) = peer_mode("10.240.0.0/16", now - 5, now);
        assert_eq!(mode, "hub_relay");
        assert_eq!(overlay, "—");
        assert!(!is_direct);

        // Direct peer /32 + fresh handshake -> p2p_direct, overlay takes the address.
        let (mode, overlay, is_direct) = peer_mode("10.240.0.3/32", now - 5, now);
        assert_eq!(mode, "p2p_direct");
        assert_eq!(overlay, "10.240.0.3");
        assert!(is_direct);

        // Direct peer /32 + stale or never handshake -> pending.
        let (mode, _, _) = peer_mode("10.240.0.3/32", now - 5000, now);
        assert_eq!(mode, "direct_pending");
        let (mode, _, _) = peer_mode("10.240.0.3/32", 0, now);
        assert_eq!(mode, "direct_pending");

        // Multiple allowed-ips: take the first; empty or prefix-less is treated as non-direct (no false alarm).
        let (mode, _, is_direct) = peer_mode("10.240.0.3/32,192.168.1.0/24", now - 5, now);
        assert_eq!(mode, "p2p_direct");
        assert!(is_direct);
        let (mode, _, is_direct) = peer_mode("", 0, now);
        assert_eq!(mode, "hub_relay");
        assert!(!is_direct);
    }
}
