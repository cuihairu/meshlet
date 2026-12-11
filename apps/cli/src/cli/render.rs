//! Pure rendering for CLI tables. Everything here formats data that already
//! arrived over IPC — no `SystemBackend`, no `sc`/`wg`/`ping` probes (the CLI
//! is a pure IPC client; an empty reading is printed as exactly that, never
//! re-probed locally to decide what it "means").

use meshlet_api_types::PeerRow;
use meshlet_network::dial::DirectPeerView;
use meshlet_network::WgPeerDiagnostic;

/// Candidate table rendering (pure function, testable): name/overlay/mode/RTT/endpoint.
pub(crate) fn format_dial_targets(views: &[DirectPeerView]) -> String {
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

/// Print the wg section of a diagnostics snapshot (the raw `wg show dump`
/// readings the agent collected). An empty list is reported honestly as "no
/// direct peers" — the agent already had the privilege to read (it runs as
/// the service account), so there is no "requires administrator" fallback to
/// probe for from the CLI side.
pub(crate) fn print_wg_peers(peers: &[WgPeerDiagnostic]) {
    if peers.is_empty() {
        println!("(no direct peers)");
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

/// `meshlet peers` / `agent diag --peers`: the direct peer table from the
/// agent's `Request::Peers` reply, enriched with the overlay address, the
/// measured RTT and the connection mode from `Request::DirectPeers`.
///
/// The two lists are joined on the public key: `Peers` (raw wg readings,
/// keys already truncated by the agent) vs `DirectPeers` (the reconciliation
/// candidates carrying `virtual_ipv4` / `rtt_ms` / `mode` / `endpoint`).
/// Peers present in wg but absent from the candidate list are printed with
/// what the wg reading alone proves; peers with no wg row (hub-relayed) are
/// not listed — they have no local tunnel state.
pub(crate) fn print_peer_rows(rows: &[PeerRow], direct: &[DirectPeerView]) {
    if rows.is_empty() {
        println!("(no direct peers; hub relay covers all)");
        return;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    let by_key: std::collections::BTreeMap<&str, &DirectPeerView> = direct
        .iter()
        .map(|view| (view.public_key.as_str(), view))
        .collect();
    println!(
        "{:<18} {:<14} {:<12} {:<20} {:>6} {:>9} {:>8} {:>8}",
        "PUBLIC_KEY", "OVERLAY_IP", "MODE", "ENDPOINT", "RTT_MS", "HANDSHAKE", "RX", "TX"
    );
    for row in rows {
        // The agent already truncated its copy (16 chars + …); match it
        // against the full candidate key by prefix so the join survives the
        // display truncation.
        let candidate = by_key
            .iter()
            .find(|(full, _)| {
                row.public_key
                    .trim_end_matches('…')
                    .eq_ignore_ascii_case(&full[..full.len().min(16)])
            })
            .map(|(_, view)| *view);
        let (mode, overlay) = match candidate {
            Some(view) => (view.mode.clone(), view.virtual_ipv4.to_string()),
            None => {
                // No candidate match: fall back to the wg-only verdict so the
                // row still says what the reading proves.
                let (mode, overlay, _) = peer_mode(
                    &row.allowed_ips,
                    row.last_handshake,
                    now,
                );
                (mode, overlay)
            }
        };
        let rtt = candidate
            .and_then(|view| view.rtt_ms)
            .map(|value| value.to_string())
            .unwrap_or_else(|| "—".into());
        let handshake = if row.last_handshake > 0 {
            format!("{}s ago", now.saturating_sub(row.last_handshake))
        } else {
            "never".into()
        };
        println!(
            "{:<18} {:<14} {:<12} {:<20} {:>6} {:>9} {:>8} {:>8}",
            row.public_key,
            overlay,
            mode,
            if row.endpoint.is_empty() {
                "—"
            } else {
                &row.endpoint
            },
            rtt,
            handshake,
            format_bytes(row.rx_bytes),
            format_bytes(row.tx_bytes),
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

    #[test]
    fn usage_works() {
        let _ = format_bytes(0);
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
