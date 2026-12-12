//! The Wi-Fi readings of the link-imaging snapshot (Windows): one
//! `WlanQueryInterface` per interface for its current connection (batch 4:
//! was spawn `netsh wlan show interfaces` and parse its localized text with
//! [meshlet_netdriver::parse_wifi_interfaces] — that parser stays in the
//! driver crate for fixtures and other consumers).

/// Microsoft's linear interpolation from the documented signal-quality
/// anchors (wlanapi.h: `wlanSignalQuality` 0 = -100 dBm, 100 = -50 dBm,
/// linear in between). Pure so the unit test pins it on any host.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn quality_to_rssi(quality: u32) -> i32 {
    let quality = i32::from(u16::try_from(quality.min(100)).unwrap_or(0));
    -100 + quality * 50 / 100
}

/// The Wi-Fi readings: one row per interface the WLAN API reports as
/// connected. A handle or enumeration failure yields an empty list — a
/// diagnostics reading never fabricates evidence (§7.5).
#[cfg(windows)]
pub fn wifi_links() -> Vec<meshlet_netdriver::WifiLink> {
    exec::wifi_links()
}

#[cfg(windows)]
mod exec {
    //! cfg(windows) execution layer: wlanapi handle management and the
    //! `WLAN_CONNECTION_ATTRIBUTES` decode. Semantic decisions (RSSI
    //! interpolation, missing-field policy) stay above; the host CI
    //! compile-verifies this module via windows-gnu cross check.

    use super::quality_to_rssi;
    use crate::windows_routes::exec::{alias_of_guid, from_utf16_z};
    use meshlet_netdriver::WifiLink;

    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
    use windows_sys::Win32::NetworkManagement::WiFi::{
        wlan_interface_state_connected, wlan_intf_opcode_current_connection, WlanCloseHandle,
        WlanEnumInterfaces, WlanFreeMemory, WlanOpenHandle, WlanQueryInterface,
        WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO, WLAN_INTERFACE_INFO_LIST,
        WLAN_OPCODE_VALUE_TYPE,
    };

    /// One WLAN API round trip per interface: enumerate, then query the
    /// current connection. A failed step yields no rows from it (an empty
    /// list, never invented readings).
    pub fn wifi_links() -> Vec<WifiLink> {
        let mut links = Vec::new();
        let mut negotiated: u32 = 0;
        let mut handle: HANDLE = std::ptr::null_mut();
        if unsafe { WlanOpenHandle(2, std::ptr::null(), &mut negotiated, &mut handle) }
            != ERROR_SUCCESS
        {
            return links;
        }
        let mut list: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
        if unsafe { WlanEnumInterfaces(handle, std::ptr::null(), &mut list) } == ERROR_SUCCESS
            && !list.is_null()
        {
            for i in 0..unsafe { (*list).dwNumberOfItems } {
                // SAFETY: `list` is a valid WlanEnumInterfaces allocation
                // for dwNumberOfItems entries; i < dwNumberOfItems. The
                // bindings declare InterfaceInfo as a one-element array
                // (the real struct carries a flexible array member), so the
                // row is reached by pointer arithmetic, never by indexing —
                // indexing panics on the second interface (real-machine
                // evidence: two adapters, index 1 out of bounds).
                let info = unsafe {
                    &*(*list)
                        .InterfaceInfo
                        .as_ptr()
                        .add(i as usize)
                        .cast::<WLAN_INTERFACE_INFO>()
                };
                let description = from_utf16_z(&info.strInterfaceDescription);
                if info.isState != wlan_interface_state_connected {
                    // The netsh text used to print disconnected interfaces
                    // with empty fields; the connection attributes are not
                    // readable then, so no row is evidence either way.
                    continue;
                }
                if let Some(link) = current_connection(handle, &info.InterfaceGuid, &description) {
                    links.push(link);
                }
            }
            unsafe { WlanFreeMemory(list.cast::<c_void>()) };
        }
        unsafe { WlanCloseHandle(handle, std::ptr::null()) };
        links
    }

    /// `WlanQueryInterface(current_connection)` decoded into one reading.
    fn current_connection(
        handle: HANDLE,
        guid: &windows_sys::core::GUID,
        description: &str,
    ) -> Option<WifiLink> {
        let mut size: u32 = 0;
        let mut data: *mut c_void = std::ptr::null_mut();
        let mut value_type: WLAN_OPCODE_VALUE_TYPE = 0;
        let code = unsafe {
            WlanQueryInterface(
                handle,
                guid,
                wlan_intf_opcode_current_connection,
                std::ptr::null(),
                &mut size,
                &mut data,
                &mut value_type,
            )
        };
        if code != ERROR_SUCCESS || data.is_null() {
            return None;
        }
        let attributes = unsafe { &*(data.cast::<WLAN_CONNECTION_ATTRIBUTES>()) };
        let association = &attributes.wlanAssociationAttributes;
        let ssid_length = (association.dot11Ssid.uSSIDLength as usize).min(32);
        let ssid =
            String::from_utf8_lossy(&association.dot11Ssid.ucSSID[..ssid_length]).into_owned();
        let quality = association.wlanSignalQuality;
        // The negotiated rates arrive in kbit/s (netsh's "Receive rate
        // (Mbps)" is this value / 1000); 0 = no reading, not a 0 Mbps link.
        let rate = |raw: u32| (raw > 0).then_some(u64::from(raw) / 1000);
        let link = WifiLink {
            // The WLAN API identifies interfaces by GUID; the alias (what
            // the rest of the snapshot and the egress layer compare
            // against) comes from GetIfTable2, matched on the same GUID.
            interface: alias_of_guid(guid).unwrap_or_else(|| description.to_string()),
            ssid,
            // Band and channel: no direct source in the current-connection
            // reading (netsh derived them from radio/BSS data this query
            // does not carry) — stay empty rather than guessed.
            band: String::new(),
            channel: None,
            rssi_dbm: Some(quality_to_rssi(quality)),
            signal_percent: u8::try_from(quality.min(100)).ok(),
            rx_mbps: rate(association.ulRxRate),
            tx_mbps: rate(association.ulTxRate),
        };
        unsafe { WlanFreeMemory(data) };
        Some(link)
    }
}

#[cfg(test)]
mod tests {
    use super::quality_to_rssi;

    /// The documented interpolation anchors and the rounding in between.
    #[test]
    fn signal_quality_maps_to_rssi_by_documented_anchors() {
        assert_eq!(quality_to_rssi(0), -100);
        assert_eq!(quality_to_rssi(100), -50);
        assert_eq!(quality_to_rssi(50), -75);
        // 86% -> -57 dBm, the value the real-machine reading showed.
        assert_eq!(quality_to_rssi(86), -57);
        // Out-of-range input clamps instead of inventing a stronger signal.
        assert_eq!(quality_to_rssi(150), -50);
    }
}
