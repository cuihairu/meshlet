use super::backend::WindowsNetworkBackend;
use super::parsing::{parse_ping_rtt_ms_windows, parse_wg_dump_diag_line_windows};
use crate::windows_console::NoWindowCommand;
use crate::{NetworkDiagnostics, NetworkError, WgPeerDiagnostic};
use meshlet_netdriver::{
    classify_media, detect_tunnels, parse_wifi_interfaces, InterfaceMedia, LinkDiagnostics,
};
use std::net::Ipv4Addr;

/// Run a PowerShell expression and parse its compact JSON output. Failure or
/// invalid JSON yields `None` (missing evidence, never fabricated).
pub(super) fn powershell_json(expr: &str) -> Option<serde_json::Value> {
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", expr])
        .no_window()
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = crate::windows_console::decode_output(&out.stdout);
    serde_json::from_str(text.trim()).ok()
}

impl WindowsNetworkBackend {
    /// R-DIAG network diagnostics information surface collection (Windows,
    /// ordered by the user 2026-11-01): three kinds of snapshots.
    ///
    /// - route table: `route print` (raw full IPv4 table);
    /// - interface list: `Get-NetIPConfiguration` (Name / IPv4 / Prefix / IP-layer
    ///   MTU from `Get-NetIPInterface.NlMtu` / InterfaceOperationalStatus);
    /// - wg-mlt readings: parsed from `wg.exe show <if> dump` (same source as
    ///   [parse_wg_dump_peers] but keeping the endpoint / handshake / transfer
    ///   columns, [WgPeerDiagnostic]).
    ///
    /// Collection is read-only; a failing item is reported as empty/missing
    /// (the diagnostic surface faithfully shows "not fetched").
    pub fn diagnostics_sync(&self) -> Result<NetworkDiagnostics, NetworkError> {
        // No PowerShell and no CIM in this path any more. The inventory comes
        // from `netdev` (one in-process native call per platform) and the
        // default routes are parsed out of the `route print` text this function
        // already captures. What is left — `route print` (~0.25s, a plain Win32
        // console tool) and the wg/NT peer read — runs concurrently, so the
        // total tracks the slowest source instead of their sum. Three PowerShell
        // cold starts (~2.9s each on this machine) used to dominate this call
        // and made `get_diag` take 5-11s.
        let (route_table, interfaces, wg) = std::thread::scope(|scope| {
            let route = scope.spawn(|| {
                std::process::Command::new("route")
                    .args(["print"])
                    .no_window()
                    .output()
                    .map(|out| {
                        // Console tools emit redirected output as OEM/ANSI code
                        // page bytes (GBK/936 on zh-CN); a raw from_utf8_lossy
                        // would turn Chinese interface names / gateway
                        // descriptions into U+FFFD garbage (pinned down on the
                        // imac real machine).
                        crate::windows_console::decode_output(&out.stdout)
                            .lines()
                            .map(str::to_string)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            });
            let ifaces = scope.spawn(crate::iface::collect_interfaces);
            let peers = scope.spawn(|| {
                if self.nt.is_some() || self.tunnel_service_exists(&self.interface) {
                    self.wg_peer_diagnostics_sync().unwrap_or_default()
                } else {
                    Vec::new()
                }
            });
            (
                route.join().unwrap_or_default(),
                ifaces.join().unwrap_or_default(),
                peers.join().unwrap_or_default(),
            )
        });

        let link = self.collect_link_diagnostics(&interfaces, &route_table);

        Ok(NetworkDiagnostics {
            collected_at: Some(now_iso_utc()),
            route_table,
            interfaces,
            wg,
            link: Some(link),
            netcheck: None,
        })
    }

    /// Collect the link-imaging snapshot (default routes / media / Wi-Fi / error
    /// counters / tunnels). Every command is read-only; an individual failure
    /// yields an empty section rather than aborting the whole diagnostics call
    /// (§7.5 — missing evidence stays visible, never fabricated).
    fn collect_link_diagnostics(
        &self,
        interfaces: &[crate::InterfaceDiagnostic],
        route_table: &[String],
    ) -> LinkDiagnostics {
        // Default routes: one entry per 0.0.0.0/0 route. Multiple rows are the
        // drift signal (task #84). Parsed from the `route print` text already in
        // hand, so this no longer starts a PowerShell/`Get-NetRoute` round trip
        // (~2.8s). `route print` reports the interface *address*, so it is
        // mapped back to the alias the egress layer compares against.
        let alias_by_ip: std::collections::BTreeMap<String, String> = interfaces
            .iter()
            .filter(|i| !i.ipv4.is_empty())
            .map(|i| (i.ipv4.clone(), i.name.clone()))
            .collect();
        let default_routes =
            super::parsing::parse_route_print_default_routes(&route_table.join("\n"), &alias_by_ip);

        // Media classification: reuse the interface inventory already collected
        // (no second query). Wi-Fi interfaces get the MediaType::Wifi kind here;
        // detailed RSSI readings come from the wlan query below.
        let media: Vec<InterfaceMedia> = interfaces
            .iter()
            .map(|i| InterfaceMedia {
                name: i.name.clone(),
                media: classify_media(&i.name),
            })
            .collect();

        // Wi-Fi readings: zh-CN and en-US both handled by the pure parser.
        let wifi_text = std::process::Command::new("netsh")
            .args(["wlan", "show", "interfaces"])
            .no_window()
            .output()
            .map(|out| crate::windows_console::decode_output(&out.stdout))
            .unwrap_or_default();
        let wifi = parse_wifi_interfaces(&wifi_text);

        // Error/discard counters are no longer collected. Their only sources
        // were PowerShell `Get-NetAdapterStatistics` and CIM, and pulling either
        // into a diagnostic read pushed the whole call back into multi-second
        // territory. The field stays in `LinkDiagnostics` so the wire contract
        // is unchanged and older snapshots still decode; it is simply empty,
        // which the CLI already renders as "(no counters)".
        let interface_errors = Vec::new();

        // Tunnel/overlay interfaces: classify the already-collected inventory
        // by name (WireGuard / ZeroTier / Tailscale / Hyper-V / WSL).
        let names: Vec<String> = interfaces.iter().map(|i| i.name.clone()).collect();
        let tunnels = detect_tunnels(&names);

        LinkDiagnostics {
            media,
            default_routes,
            wifi,
            interface_errors,
            tunnels,
        }
    }

    /// Read endpoint, handshake and transfer data from the active tunnel backend.
    pub fn wg_peer_diagnostics_sync(&self) -> Result<Vec<WgPeerDiagnostic>, NetworkError> {
        if let Some(nt) = &self.nt {
            use crate::windows_wireguard_nt::{nt_adapter_handle, nt_adapter_name};
            let adapter_name = nt_adapter_name(&nt_adapter_handle(&self.interface))?;
            return nt.peer_diagnostics(&adapter_name);
        }
        let exe = self
            .find_wg_exe()
            .ok_or_else(|| NetworkError::Io("wg.exe not found".into()))?;
        let out = std::process::Command::new(exe)
            .args(["show", &self.interface, "dump"])
            .no_window()
            .output()
            .map_err(|error| NetworkError::Io(format!("read WireGuard peers: {error}")))?;
        if !out.status.success() {
            return Err(NetworkError::Io(format!(
                "read WireGuard peers: {}",
                out.status
            )));
        }
        let text = crate::windows_console::decode_output(&out.stdout);
        let mut lines = text.lines();
        if lines.next().is_none() {
            return Err(NetworkError::Io(
                "WireGuard dump missing interface header".into(),
            ));
        }
        lines
            .map(|line| {
                parse_wg_dump_diag_line_windows(line)
                    .ok_or_else(|| NetworkError::Io("invalid WireGuard peer row".into()))
            })
            .collect()
    }

    /// Measure the direct path RTT (milliseconds) with `ping -n 1`. Windows
    /// prints `Reply from 10.0.0.2: bytes=32 time=12ms TTL=64` (Chinese output
    /// uses the localized `time=` label; both the `time` form and the localized
    /// label are matched); failure → `None`.
    pub fn ping_rtt_ms(&self, target: Ipv4Addr) -> Option<u128> {
        let out = std::process::Command::new("ping")
            .args(["-n", "1", "-w", "2000", &target.to_string()])
            .no_window()
            .output()
            .ok()?;
        parse_ping_rtt_ms_windows(&crate::windows_console::decode_output(&out.stdout))
    }
}

/// ISO-8601 UTC timestamp for the snapshot's `collected_at`.
///
/// The stored value is a contract, not a display string: the Hub orders
/// history with `julianday(collected_at)` and re-formats it with
/// `strftime('%Y-%m-%dT%H:%M:%fZ', ...)`, both of which only understand
/// ISO-8601. The previous implementation shelled out to PowerShell and fell
/// back to a bare epoch-seconds string — a format SQLite parses as a Julian
/// day number around year 4.9 million, silently breaking the ordering
/// expression and the strftime reformat. Chrono cannot fail, so there is no
/// fallback to get wrong, and this removes one PowerShell round trip (~2.9s
/// cold start) from every diagnostics collection.
///
/// Seconds precision matches the previous well-formed output byte for byte,
/// so existing rows and parsers see the same shape.
fn now_iso_utc() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

#[cfg(test)]
mod collected_at_tests {
    use super::now_iso_utc;

    /// `collected_at` is a contract: the Hub orders history with
    /// `julianday(collected_at)` and re-formats it with `strftime('%Y-%m-%dT%H:%M:%fZ')`.
    /// Both only understand ISO-8601; the old PowerShell fallback produced a bare
    /// epoch-seconds string that SQLite reads as a Julian day number around year
    /// 4.9 million. This pins the format at the only production site.
    #[test]
    fn collected_at_is_iso8601_utc() {
        let text = now_iso_utc();
        let parsed = chrono::DateTime::parse_from_rfc3339(&text)
            .unwrap_or_else(|error| panic!("not RFC-3339: {text:?}: {error}"));
        assert_eq!(
            parsed.offset().local_minus_utc(),
            0,
            "must be UTC with a Z suffix: {text:?}"
        );
        // Seconds precision, matching the shape the Hub's strftime round-trip emits.
        assert!(
            text.ends_with('Z') && text.len() == 20,
            "expected yyyy-MM-ddTHH:mm:ssZ: {text:?}"
        );
    }
}
