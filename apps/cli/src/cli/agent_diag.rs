//! `meshlet agent diag [--peers]` / `meshlet agent doctor` — rendered purely
//! from the local agent's IPC replies (directive 2026-12-11: the CLI never
//! collects readings itself).
//!
//! - `diag` → `Request::Diagnostics`: the agent's snapshot (routes /
//!   interfaces / wg peers / link imaging), the same document the heartbeat
//!   reports, so the console, the tray and this command can never disagree;
//! - `doctor` → `Request::Doctor`: the five coexistence verdicts, collected
//!   where the dataplane lives (the agent runs with the WireGuardNT runtime
//!   attached; a CLI-side backend has `nt = None` and would read nothing).
//!
//! Exit codes: `diag` 1 when the snapshot cannot be fetched; `doctor` 1 when
//! any check FAILs (a gate for monitoring/scripts) or the report cannot be
//! fetched. Data-starved items are `SKIP`, never `PASS` — missing data is not
//! a pass (§7.5).

use meshlet_api_types::PeerRow;
use meshlet_local_ipc::Request;
use meshlet_network::dial::DirectPeerView;
use meshlet_network::doctor::{CheckStatus, DoctorReport};
use meshlet_network::NetworkDiagnostics;

use crate::cli::agent_ipc;
use crate::cli::render::{print_peer_rows, print_wg_peers};

/// `meshlet agent diag [--peers]` (R-DIAG / R-DIAG-2): a local network
/// diagnostics snapshot. Collection failure is reported as-is (the diagnostics
/// surface never invents defaults); `--peers` appends the direct peer table.
pub(crate) fn cmd_agent_diag(show_peers: bool) {
    let network: NetworkDiagnostics = agent_ipc::typed_or_exit(Request::Diagnostics, 1);

    println!(
        "== routes ({}) ==",
        network.collected_at.as_deref().unwrap_or("?")
    );
    if network.route_table.is_empty() {
        println!("(not collected)");
    } else {
        for line in &network.route_table {
            println!("{line}");
        }
    }

    println!("\n== interfaces ==");
    if network.interfaces.is_empty() {
        println!("(not collected)");
    } else {
        println!(
            "{:<16} {:<6} {:>5}  {:<18} HARDWARE",
            "NAME", "STATE", "MTU", "IPV4"
        );
        for interface_info in &network.interfaces {
            let ipv4 = match (&interface_info.ipv4, interface_info.prefix) {
                (ip, Some(prefix)) if !ip.is_empty() => format!("{ip}/{prefix}"),
                // An address without a known prefix length is still an address:
                // printing "—" here claimed "no IPv4" and hid a real one.
                (ip, None) if !ip.is_empty() => ip.clone(),
                _ => "—".to_string(),
            };
            println!(
                "{:<16} {:<6} {:>5}  {:<18} {}",
                interface_info.name,
                interface_info.state,
                interface_info
                    .mtu
                    .map(|mtu| mtu.to_string())
                    .unwrap_or_else(|| "?".into()),
                ipv4,
                // The alias alone (`WLAN` / `WLAN 7`) never says which radio is
                // PCIe and which is USB; the driver description does.
                interface_info.description.as_deref().unwrap_or("—")
            );
        }
    }

    // The managed tunnel name comes from the agent's own inventory (the same
    // interface the dataplane manages), never from a local `sc query` probe.
    match managed_interface(&network) {
        Some(name) => println!("\n== wg peers ({name}) =="),
        None => println!("\n== wg peers =="),
    }
    print_wg_peers(&network.wg);

    if let Some(link) = &network.link {
        let verdict = meshlet_network::assess_link(link);
        println!("\n== link assessment ==");
        let badge = if verdict.stable { "STABLE" } else { "UNSTABLE" };
        println!("{badge}  score {}/100", verdict.score);
        for reason in &verdict.reasons {
            println!("  - {reason}");
        }

        println!("\n== default routes ({}) ==", link.default_routes.len());
        if link.default_routes.is_empty() {
            println!("(not collected)");
        } else {
            for route in &link.default_routes {
                println!(
                    "via {:<18} dev {:<24} metric {}",
                    route.via, route.interface, route.metric
                );
            }
        }

        println!("\n== wifi links ({}) ==", link.wifi.len());
        if link.wifi.is_empty() {
            println!("(not collected)");
        } else {
            for wifi in &link.wifi {
                let rssi = wifi
                    .rssi_dbm
                    .map(|v| format!("{v} dBm"))
                    .unwrap_or_else(|| "?".into());
                println!(
                    "{:<18} ssid={:<16} band={:<8} ch={:<4} rssi={:<9} rx={:?} tx={:?}",
                    wifi.interface,
                    wifi.ssid,
                    wifi.band,
                    wifi.channel
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "?".into()),
                    rssi,
                    wifi.rx_mbps,
                    wifi.tx_mbps
                );
            }
        }

        println!("\n== interface error counters ==");
        if link.interface_errors.is_empty() {
            println!("(not collected)");
        } else {
            for counters in &link.interface_errors {
                let total = counters.recv_discards
                    + counters.send_discards
                    + counters.recv_errors
                    + counters.send_errors;
                if total > 0 {
                    println!(
                        "{:<24} recv_err={} send_err={} recv_drop={} send_drop={}",
                        counters.name,
                        counters.recv_errors,
                        counters.send_errors,
                        counters.recv_discards,
                        counters.send_discards
                    );
                }
            }
        }

        println!("\n== active tunnels ({}) ==", link.tunnels.len());
        if link.tunnels.is_empty() {
            println!("(none)");
        } else {
            for tunnel in &link.tunnels {
                println!("  {tunnel}");
            }
        }
    }

    if show_peers {
        println!("\n== direct peers ==");
        let rows: Vec<PeerRow> = agent_ipc::typed_or_exit(Request::Peers, 1);
        let direct: Vec<DirectPeerView> = agent_ipc::typed_or_exit(Request::DirectPeers, 1);
        print_peer_rows(&rows, &direct);
    }
}

/// `meshlet agent doctor` (AGENT-DOC-1): coexistence health check for foreign
/// overlays, executed by the agent (it owns the dataplane readings; the CLI
/// renders only).
pub(crate) fn cmd_agent_doctor() {
    let report: DoctorReport = agent_ipc::typed_or_exit(Request::Doctor, 1);
    println!("== meshlet agent doctor ({}) ==", report.collected_at);
    for check in &report.checks {
        let badge = match check.status {
            CheckStatus::Pass => "PASS",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
            CheckStatus::NotAssessed => "SKIP",
        };
        println!("{badge}  {:<24} {}", check.id, check.title);
        println!("      {}", check.evidence);
    }
    let [pass, warn, fail, skip] = report.counts();
    println!();
    println!("{pass} pass, {warn} warn, {fail} fail, {skip} not assessed");
    if report.has_failure() {
        std::process::exit(1);
    }
}

/// The managed tunnel interface from the agent's inventory: the name the
/// dataplane config points at (`wg-meshlet` / `meshlet` conventions per
/// install.ps1/README, plus any `wg-*` alias a config may have chosen).
pub(crate) fn is_managed_interface(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("meshlet") || lower.starts_with("wg")
}

fn managed_interface(network: &NetworkDiagnostics) -> Option<String> {
    network
        .interfaces
        .iter()
        .find(|interface| is_managed_interface(&interface.name))
        .map(|interface| interface.name.clone())
}

#[cfg(test)]
mod tests {
    use super::is_managed_interface;

    /// The managed-tunnel match follows the install conventions (wg-meshlet /
    /// meshlet / any wg-* alias) and must not claim physical NICs.
    #[test]
    fn managed_interface_follows_install_conventions() {
        assert!(is_managed_interface("wg-meshlet"));
        assert!(is_managed_interface("meshlet"));
        assert!(is_managed_interface("wg0"));
        assert!(is_managed_interface("WG-Meshlet"));
        assert!(!is_managed_interface("WLAN 7"));
        assert!(!is_managed_interface("Ethernet"));
        assert!(!is_managed_interface("ZeroTier One"));
    }
}
