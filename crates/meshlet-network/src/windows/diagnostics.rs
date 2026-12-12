use super::backend::WindowsNetworkBackend;
use crate::windows_console::NoWindowCommand;
use crate::{NetworkDiagnostics, NetworkError, WgPeerDiagnostic};
use meshlet_netdriver::{
    classify_media, detect_tunnels, parse_wifi_interfaces, InterfaceMedia, LinkDiagnostics,
};
use std::net::Ipv4Addr;

impl WindowsNetworkBackend {
    /// R-DIAG network diagnostics information surface collection (Windows,
    /// ordered by the user 2026-11-01): three kinds of snapshots.
    ///
    /// - route table: `GetIpForwardTable2` rendered as `route print`-shaped
    ///   lines (batch 4: was a `route print` child process + code-page
    ///   decoding; the lines keep the contract `agent diag` prints and
    ///   `diag::parse_route_print` parses);
    /// - interface list: `Get-NetIPConfiguration` (Name / IPv4 / Prefix / IP-layer
    ///   MTU from `Get-NetIPInterface.NlMtu` / InterfaceOperationalStatus);
    /// - wg-mlt readings: endpoint / handshake / transfer per peer from the
    ///   wireguard-nt driver `get_config` ([WgPeerDiagnostic]; both tunnel
    ///   models — see [Self::wg_peer_diagnostics_sync], no `wg.exe`).
    ///
    /// Collection is read-only; a failing item is reported as empty/missing
    /// (the diagnostic surface faithfully shows "not fetched").
    pub fn diagnostics_sync(&self) -> Result<NetworkDiagnostics, NetworkError> {
        // No PowerShell and no CIM in this path any more. The inventory comes
        // from `netdev` (one in-process native call per platform) and the
        // route table is read straight from `GetIpForwardTable2` (batch 4:
        // was a `route print` child process — ~0.25s plus an OEM code-page
        // decode; the rendering keeps the raw-lines contract). Both run
        // concurrently with the wg/NT peer read, so the total tracks the
        // slowest source instead of the sum. Three PowerShell cold starts
        // (~2.9s each on this machine) used to dominate this call and made
        // `get_diag` take 5-11s.
        let (route_table, interfaces, wg) = std::thread::scope(|scope| {
            let route = scope
                .spawn(|| crate::windows_routes::exec::route_print_lines().unwrap_or_default());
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

        let link = self.collect_link_diagnostics(&interfaces);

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
    ) -> LinkDiagnostics {
        // Default routes: one entry per 0.0.0.0/0 route. Multiple rows are the
        // drift signal (task #84). Read straight from `GetIpForwardTable2`
        // (batch 4: was `Get-NetRoute` PowerShell JSON, then the `route print`
        // text) — the interface is carried as the alias directly, so no
        // address → alias back-mapping is needed any more.
        let default_routes = crate::windows_routes::exec::ipv4_default_routes()
            .unwrap_or_default()
            .into_iter()
            .map(|(via, interface, metric)| meshlet_netdriver::DefaultRoute {
                via,
                interface,
                metric,
            })
            .collect();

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
    ///
    /// Both models read through wireguard-nt (the service model's adapter is a
    /// WireGuardNT adapter too — `Adapter::open` matches it by the tunnel
    /// name, see `WindowsNetworkBackend::nt_session`); no `wg.exe` anywhere
    /// on this path. A failed read surfaces as an error (the diagnostic
    /// surface faithfully shows "not fetched", never fabricated rows).
    pub fn wg_peer_diagnostics_sync(&self) -> Result<Vec<WgPeerDiagnostic>, NetworkError> {
        if let Some(nt) = &self.nt {
            use crate::windows_wireguard_nt::{nt_adapter_handle, nt_adapter_name};
            let adapter_name = nt_adapter_name(&nt_adapter_handle(&self.interface))?;
            return nt.peer_diagnostics(&adapter_name);
        }
        let adapter = self.nt_session()?;
        let config = adapter
            .try_get_config()
            .map_err(|error| NetworkError::Io(format!("read WireGuard peers: {error}")))?;
        Ok(config
            .peers
            .iter()
            .map(crate::windows_wireguard_nt::peer_diagnostic)
            .collect())
    }

    /// Measure the direct path RTT (milliseconds) with one in-process ICMP
    /// echo (batch 4; was `ping -n 1 -w 2000`, whose localized reply text
    /// had to be parsed). No reply → `None`.
    pub fn ping_rtt_ms(&self, target: Ipv4Addr) -> Option<u128> {
        crate::windows_icmp::echo(target, 2000)?
            .rtt()
            .map(u128::from)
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
