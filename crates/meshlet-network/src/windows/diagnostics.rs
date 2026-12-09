use super::backend::WindowsNetworkBackend;
use super::parsing::{
    parse_ping_rtt_ms_windows, parse_wg_dump_diag_line_windows, parse_windows_interfaces_json,
};
use crate::windows_console::NoWindowCommand;
use crate::{NetworkDiagnostics, NetworkError, WgPeerDiagnostic};
use meshlet_netdriver::{
    classify_media, detect_tunnels, parse_wifi_interfaces, InterfaceErrorCounters, InterfaceMedia,
    LinkDiagnostics,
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

fn json_str(value: &serde_json::Value, key: &str) -> String {
    value
        .get(key)
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

fn json_u64(value: &serde_json::Value, key: &str) -> u64 {
    value
        .get(key)
        .and_then(|v| v.as_u64())
        .or_else(|| {
            value
                .get(key)
                .and_then(|v| v.as_str())
                .and_then(|s| s.parse().ok())
        })
        .unwrap_or(0)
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
        // Console tools emit redirected output as OEM/ANSI code page bytes
        // (GBK/936 on zh-CN); it must go through windows_console::decode_output —
        // a raw from_utf8_lossy would turn Chinese interface names / gateway
        // descriptions into U+FFFD garbage (pinned down on the imac real machine).
        let route_table = std::process::Command::new("route")
            .args(["print"])
            .no_window()
            .output()
            .map(|out| {
                crate::windows_console::decode_output(&out.stdout)
                    .lines()
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        // NDIS adapter `MtuSize` is not the IP-layer MTU. WireGuardNT/Wintun
        // advertise 2147483552 (0x7FFFFFE0, i.e. "unspecified") there while the
        // stack actually carries 1420; showing the NDIS value in the diagnostic
        // table looks like a 2 GiB jumbo tunnel. `Get-NetIPInterface.NlMtu` is
        // the value the dataplane uses (same as `netsh interface ipv4 show
        // subinterfaces`), so read that instead. Verified on wg-meshlet:
        // MtuSize=2147483552, NlMtu=1420.
        // Query by `InterfaceIndex`, not `-InterfaceAlias $name`: aliases such as
        // `ZeroTier One [db64858fedb29f06]` are treated as wildcard patterns and
        // match nothing, leaving that trusted underlay's MTU blank.
        let interfaces = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "Get-NetIPConfiguration | Where-Object { $_.IPv4Address } | ForEach-Object {                  $addr = $_.IPv4Address | Select-Object -First 1;                  $name = $_.InterfaceAlias;                  $idx = $_.InterfaceIndex;                  $state = $_.NetAdapter.Status;                  $mtu = (Get-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).NlMtu;                  $prefix = if ($addr) { $addr.PrefixLength } else { '' };                  [PSCustomObject]@{ Name=$name; IP=$addr.IPAddress; Prefix=$prefix; State=$state; Mtu=$mtu } } |                  ConvertTo-Json -Compress",
            ])
            .no_window()
            .output()
            .map(|out| crate::windows_console::decode_output(&out.stdout))
            .unwrap_or_default();
        let interfaces = parse_windows_interfaces_json(&interfaces);

        let wg = if self.nt.is_some() || self.tunnel_service_exists(&self.interface) {
            self.wg_peer_diagnostics_sync().unwrap_or_default()
        } else {
            Vec::new()
        };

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
        // Default routes: effective metric (RouteMetric + InterfaceMetric), one
        // entry per 0.0.0.0/0 route. Multiple rows are the drift signal (task #84).
        // One shared reading source with the egress active-backup layer.
        let default_routes = super::egress::read_default_routes_sync();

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

        // Interface error/discard counters (NDIS level, read-only).
        let interface_errors = powershell_json("Get-NetAdapterStatistics -ErrorAction SilentlyContinue | ForEach-Object { [PSCustomObject]@{ name=$_.Name; recv_discards=$_.ReceivedDiscardedPackets; send_discards=$_.SentDiscardedPackets; recv_errors=$_.ReceivedPacketErrors; send_errors=$_.OutboundPacketErrors } } | ConvertTo-Json -Compress")
            .map(|v| {
                let items: Vec<serde_json::Value> = v.as_array()
                    .cloned()
                    .unwrap_or_else(|| vec![v.clone()]);
                items.into_iter().map(|item| InterfaceErrorCounters {
                    name: json_str(&item, "name"),
                    recv_discards: json_u64(&item, "recv_discards"),
                    send_discards: json_u64(&item, "send_discards"),
                    recv_errors: json_u64(&item, "recv_errors"),
                    send_errors: json_u64(&item, "send_errors"),
                }).collect()
            })
            .unwrap_or_default();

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

/// ISO-8601 string for the current UTC time (Windows; no chrono dependency).
/// Read via `powershell`, falling back to epoch seconds on failure.
fn now_iso_utc() -> String {
    let out = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "[DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')",
        ])
        .no_window()
        .output();
    if let Ok(out) = out {
        if out.status.success() {
            let text = crate::windows_console::decode_output(&out.stdout);
            let text = text.trim();
            if !text.is_empty() {
                return text.to_string();
            }
        }
    }
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}")
}
