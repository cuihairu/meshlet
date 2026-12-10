//! Diagnostics carrier types (R-DIAG, split out from lib.rs): the Serde types
//! behind structured diagnostic snapshots; the crate root re-exports them to
//! keep the `meshlet_network::{NetworkDiagnostics, ...}` path intact.

/// Network diagnostics information surface (R-DIAG, 2026-11-01 user directive):
/// **structured** carriers for three kinds of snapshot — the agent's local route
/// table, the interface inventory, and wg-mlt readings. The agent collects them
/// (per-platform [crate::NetworkBackend] implementations; on Linux the existing
/// `ip route` / `wg show dump` parsers are reused, not rewritten) and reports
/// them to the server with the heartbeat; the console diagnostics page and the
/// CLI `meshlet agent diag` render from them.
///
/// Discipline shared with [crate::NetworkSnapshot]: real state that cannot be read
/// is reported as `None` / an empty array (missing evidence stays visible);
/// never guess a default value.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct NetworkDiagnostics {
    /// Collection time (agent-local ISO-8601); `None` = collection incomplete.
    pub collected_at: Option<String>,
    /// Full route tables (raw Linux `ip route show table all` / Windows `route print`).
    /// Kept verbatim so it can be diffed line by line against the real routing table;
    /// empty = not obtained.
    pub route_table: Vec<String>,
    /// Interface inventory (name + IPv4 address/prefix + state + MTU).
    pub interfaces: Vec<InterfaceDiagnostic>,
    /// wg-mlt interface readings (`wg show dump` parsed; one entry per peer).
    pub wg: Vec<WgPeerDiagnostic>,
    /// Link imaging (default routes / media types / Wi-Fi / error counters / tunnels).
    /// `None` = not collected (older agents & snapshots). The field is additive:
    /// `#[serde(default)]` keeps old JSON decoding unchanged (§7.5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<crate::link::LinkDiagnostics>,
    /// NET-DIAG-2 netcheck verdict (named findings + overall). `None` = not
    /// classified (older agents & snapshots). Additive `#[serde(default)]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netcheck: Option<crate::netcheck::NetCheckVerdict>,
}

/// One interface diagnostic entry (R-DIAG "interface inventory: includes address/state/MTU").
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct InterfaceDiagnostic {
    pub name: String,
    /// IPv4 address (dotted notation); empty string when there is no IPv4 address.
    pub ipv4: String,
    /// Prefix length (0–32); `None` when not obtained.
    pub prefix: Option<u8>,
    /// `up` / `down` / `unknown` (on Linux from the `ip link` UP flag; on
    /// Windows the verbatim `NetAdapter.Status`, e.g. `Up` / `Down` — UI must
    /// match case-insensitively).
    pub state: String,
    /// IP-layer MTU (bytes); on Windows from `Get-NetIPInterface.NlMtu`, not
    /// the NDIS `Get-NetAdapter.MtuSize` sentinel. `None` = not obtained.
    pub mtu: Option<u32>,
    /// Which command/field produced `mtu` (e.g. `Get-NetIPInterface.NlMtu`,
    /// `ip link`). Carries provenance so a wrong-source reading (the 2026-12-03
    /// `2147483552` NDIS sentinel incident) is self-identifying in the report.
    /// `#[serde(default)]` keeps old snapshots decoding. `None` = unknown/legacy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu_source: Option<String>,
    /// Hardware description from the OS driver, when it exposes one.
    ///
    /// Windows: `Intel(R) Wi-Fi 7 BE200 320MHz`, `USB 802.11AX Wireless
    /// Adapter`, `Hyper-V Virtual Ethernet Adapter`. This is the only field
    /// that tells two radios apart — the alias reports `WLAN` / `WLAN 7`, which
    /// says nothing about which is PCIe and which is USB. Linux/macOS usually
    /// leave it `None`.
    ///
    /// `#[serde(default)]` keeps older snapshots decoding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// One wg-mlt interface reading (R-DIAG "wg show: peer/handshake/traffic").
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WgPeerDiagnostic {
    pub public_key: String,
    /// Peer endpoint (`ip:port`); empty = not configured.
    pub endpoint: String,
    /// Peer AllowedIPs (comma-separated CIDR string).
    pub allowed_ips: String,
    /// Most recent handshake time (Unix seconds); 0 = no handshake ever.
    pub last_handshake: u64,
    /// Cumulative received bytes (`transfer-rx`).
    pub rx_bytes: u64,
    /// Cumulative sent bytes (`transfer-tx`).
    pub tx_bytes: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An old diagnostic snapshot (no `mtu_source` key) must still decode —
    /// the field is additive and rolling upgrades keep old evidence readable.
    #[test]
    fn legacy_interface_diagnostic_decodes_without_mtu_source() {
        let legacy = r#"{
            "name":"wg-meshlet","ipv4":"10.240.0.4","prefix":16,
            "state":"Up","mtu":1420
        }"#;
        let iface: InterfaceDiagnostic = serde_json::from_str(legacy).unwrap();
        assert_eq!(iface.mtu, Some(1420));
        assert_eq!(iface.mtu_source, None);

        // New snapshots carry the provenance and round-trip.
        let mut fresh = iface;
        fresh.mtu_source = Some("Get-NetIPInterface.NlMtu".into());
        let json = serde_json::to_string(&fresh).unwrap();
        assert!(json.contains("mtu_source"));
        assert_eq!(
            serde_json::from_str::<InterfaceDiagnostic>(&json).unwrap(),
            fresh
        );
    }
}
