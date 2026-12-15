//! Link imaging and assessment (2026-12-06): structured readings for the four
//! path-instability signals observed on the cuihaitao host — multiple default
//! routes, wireless medium quality, per-interface error counters and active
//! tunnel count — plus a pure [assess_link] that turns them into a verdict.
//!
//! Discipline shared with [crate::types::NetworkDiagnostics]: real readings that
//! cannot be obtained stay `None` / empty, never guessed. [assess_link] is pure
//! and platform-independent so the scoring rules are unit-testable on a Linux
//! CI box; only the Windows collection layer shells out to `netsh` / PowerShell.

/// Physical/virtual medium of one interface. `Unknown` is the honest value when
/// the platform did not report the media type (no fabricated "ethernet").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum MediaType {
    Wifi,
    Ethernet,
    Virtual,
    #[default]
    Unknown,
}

/// One IPv4 default route (`0.0.0.0/0`). More than one of these means the host
/// may flip its egress path — the drift mechanism behind task #84.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DefaultRoute {
    pub via: String,
    /// Interface alias (`WLAN 7`, `ZeroTier One [...]`, …); empty = not obtained.
    pub interface: String,
    /// Effective metric (route + interface metric); 0 = unknown.
    pub metric: u32,
}

/// One wireless link reading (only present for interfaces reported as Wi-Fi).
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WifiLink {
    pub interface: String,
    pub ssid: String,
    /// `2.4 GHz` / `5 GHz` / `6 GHz`; empty = not reported.
    pub band: String,
    pub channel: Option<u32>,
    /// Received signal strength in dBm (e.g. -54); `None` = not reported.
    pub rssi_dbm: Option<i32>,
    /// Signal percentage (e.g. 86); `None` = not reported.
    pub signal_percent: Option<u8>,
    pub rx_mbps: Option<u64>,
    pub tx_mbps: Option<u64>,
}

/// NDIS-level error/discard counters for one interface (read-only).
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct InterfaceErrorCounters {
    pub name: String,
    pub recv_discards: u64,
    pub send_discards: u64,
    pub recv_errors: u64,
    pub send_errors: u64,
}

/// The whole link-imaging snapshot, attached to [crate::NetworkDiagnostics] as
/// an optional field so older snapshots still decode.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LinkDiagnostics {
    pub media: Vec<InterfaceMedia>,
    pub default_routes: Vec<DefaultRoute>,
    pub wifi: Vec<WifiLink>,
    pub interface_errors: Vec<InterfaceErrorCounters>,
    /// Active tunnel/overlay interface names (WireGuard, ZeroTier, Tailscale, …).
    pub tunnels: Vec<String>,
}

/// Media classification of one interface (name + kind).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct InterfaceMedia {
    pub name: String,
    pub media: MediaType,
}

/// Pure stability verdict derived from [LinkDiagnostics].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LinkAssessment {
    /// 0–100; 100 = every observable signal healthy.
    pub score: u8,
    /// `true` when no drift-prone signal is present (score >= 70).
    pub stable: bool,
    /// Human-readable explanations for every penalty applied.
    pub reasons: Vec<String>,
}

/// Score a link snapshot. Rules are deliberately simple and additive so each
/// penalty is explainable in `reasons` (no hidden weighting):
///
/// - each extra default route beyond the first: -15 (max -40);
/// - >= 3 active tunnels: -15;
/// - Wi-Fi RSSI < -60: -8, < -70: -20 (the stronger penalty wins per link);
/// - any interface with non-zero error counters: -10.
///
/// `stable` = score >= 70. An empty snapshot scores 100 but is NOT marked
/// stable — absence of evidence is not evidence of health (§7.5).
pub fn assess_link(link: &LinkDiagnostics) -> LinkAssessment {
    if link.media.is_empty()
        && link.default_routes.is_empty()
        && link.wifi.is_empty()
        && link.interface_errors.is_empty()
        && link.tunnels.is_empty()
    {
        return LinkAssessment {
            score: 100,
            stable: false,
            reasons: vec!["no link evidence collected".into()],
        };
    }

    let mut score = 100u8;
    let mut reasons = Vec::new();

    if link.default_routes.len() > 1 {
        let extra = link.default_routes.len() - 1;
        let penalty = (extra * 15).min(40) as u8;
        score = score.saturating_sub(penalty);
        reasons.push(format!(
            "{} default routes present (-{penalty}): egress path may flip",
            link.default_routes.len()
        ));
    }

    if link.tunnels.len() >= 3 {
        score = score.saturating_sub(15);
        reasons.push(format!(
            "{} active tunnels/overlays (-15): competing paths",
            link.tunnels.len()
        ));
    }

    for wifi in &link.wifi {
        if let Some(rssi) = wifi.rssi_dbm {
            if rssi < -70 {
                score = score.saturating_sub(20);
                reasons.push(format!(
                    "{} RSSI {rssi} dBm (-20): weak wireless signal",
                    wifi.interface
                ));
            } else if rssi < -60 {
                score = score.saturating_sub(8);
                reasons.push(format!(
                    "{} RSSI {rssi} dBm (-8): marginal wireless signal",
                    wifi.interface
                ));
            }
        }
    }

    for counters in &link.interface_errors {
        let total = counters.recv_discards
            + counters.send_discards
            + counters.recv_errors
            + counters.send_errors;
        if total > 0 {
            score = score.saturating_sub(10);
            reasons.push(format!(
                "{} has {total} error/discard packets (-10)",
                counters.name
            ));
        }
    }

    LinkAssessment {
        score,
        stable: score >= 70,
        reasons,
    }
}

/// Split `netsh wlan show interfaces` output (zh-CN or en-US) into wireless
/// readings. Each interface is a block beginning with `名称`/`Name`; keys are
/// matched on both languages and both colon forms (`:` / `：`). Unreadable
/// fields stay `None` — no guessed values.
pub fn parse_wifi_interfaces(text: &str) -> Vec<WifiLink> {
    let mut out: Vec<WifiLink> = Vec::new();
    for line in text.lines() {
        let Some((key, value)) = split_kv(line) else {
            continue;
        };
        if key == "名称" || key.eq_ignore_ascii_case("Name") {
            out.push(WifiLink {
                interface: value.to_string(),
                ..Default::default()
            });
            continue;
        }
        let Some(link) = out.last_mut() else {
            continue;
        };
        // Exact match only: `AP BSSID` also contains "SSID" and must not
        // overwrite the real network name (found on the cuihaitao real machine).
        if key.eq_ignore_ascii_case("SSID") {
            link.ssid = value.to_string();
        } else if key.contains("波段") || key.eq_ignore_ascii_case("Band") {
            link.band = value.to_string();
        } else if key.contains("通道") || key.eq_ignore_ascii_case("Channel") {
            link.channel = value.parse().ok();
        } else if key.contains("信号") || key.eq_ignore_ascii_case("Signal") {
            link.signal_percent = value.trim_end_matches('%').parse().ok();
        } else if key.eq_ignore_ascii_case("Rssi") {
            link.rssi_dbm = value.parse().ok();
        } else if key.contains("接收速率") || key.to_ascii_lowercase().contains("receive rate")
        {
            link.rx_mbps = value.parse().ok();
        } else if key.contains("传输速率") || key.to_ascii_lowercase().contains("transmit rate")
        {
            link.tx_mbps = value.parse().ok();
        }
    }
    out
}

fn split_kv(line: &str) -> Option<(&str, &str)> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    if let Some(pos) = line.find(':') {
        return Some((line[..pos].trim(), line[pos + 1..].trim()));
    }
    if let Some(pos) = line.find('：') {
        return Some((line[..pos].trim(), line[pos + '：'.len_utf8()..].trim()));
    }
    None
}

/// Interface-name tokens that identify a **userspace proxy TUN** — an adapter
/// that takes over the host's egress (Clash TUN mode, sing-box, mihomo, …).
/// These compete with `EgressManager`'s metric re-weighting for the default
/// route and with full-tunnel takeover (ADR-015), so they get their own named
/// warning in the netcheck pipeline instead of silently falling into
/// `MediaType::Unknown` (the real-world miss: Clash Verge's `Meta Tunnel`
/// adapter carried `0.0.0.0/0` while classified `Unknown`).
const PROXY_TUN_TOKENS: [&str; 10] = [
    "meta tunnel", // Clash Verge / mihomo TUN adapter (2026-12-14 field miss)
    "mihomo",
    "clash",
    "sing-box",
    "singbox",
    "verge",
    "tun2socks",
    "hev-socks5",
    "privoxy",
    "surge",
];

/// Whether an interface name looks like a userspace proxy-TUN adapter.
/// Pure and case-insensitive; shared by the media classifier and netcheck.
pub fn is_proxy_tun(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    PROXY_TUN_TOKENS.iter().any(|token| lower.contains(token))
}

/// Classify interface names into media kinds. Overlay/tunnel names are matched
/// by well-known tokens; Wi-Fi by common Windows/machine aliases; the rest are
/// `Ethernet` only when the name explicitly says so, otherwise `Unknown`.
pub fn classify_media(name: &str) -> MediaType {
    let lower = name.to_ascii_lowercase();
    if [
        "zerotier",
        "tailscale",
        "wireguard",
        "wg-",
        "vethernet",
        "hyper-v",
        "wsl",
    ]
    .iter()
    .any(|token| lower.contains(token))
    {
        MediaType::Virtual
    } else if is_proxy_tun(name) {
        // Proxy TUNs are virtual overlays too — but identifiable, so the
        // diagnostics layer can name them and netcheck can warn on them.
        MediaType::Virtual
    } else if ["wlan", "wi-fi", "wifi", "wireless"]
        .iter()
        .any(|t| lower.contains(t))
    {
        MediaType::Wifi
    } else if ["ethernet", "eth", "enp", "ens"]
        .iter()
        .any(|t| lower.contains(t))
    {
        MediaType::Ethernet
    } else {
        MediaType::Unknown
    }
}

/// Parse `default via … dev … metric …` lines out of a Linux `ip route show
/// table all` dump. Pure so the multi-default-route detection is testable.
pub fn parse_default_routes_from_ip_route(lines: &[String]) -> Vec<DefaultRoute> {
    lines
        .iter()
        .filter_map(|line| {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            if tokens.first().copied()? != "default" {
                return None;
            }
            let mut via = String::new();
            let mut interface = String::new();
            let mut metric = 0u32;
            let mut it = tokens.iter().skip(1).peekable();
            while let Some(key) = it.next() {
                match *key {
                    "via" => {
                        if let Some(v) = it.next() {
                            via = (*v).to_string();
                        }
                    }
                    "dev" => {
                        if let Some(v) = it.next() {
                            interface = (*v).to_string();
                        }
                    }
                    "metric" => {
                        if let Some(v) = it.next() {
                            metric = v.parse().unwrap_or(0);
                        }
                    }
                    _ => {}
                }
            }
            Some(DefaultRoute {
                via,
                interface,
                metric,
            })
        })
        .collect()
}

/// Tunnel/overlay names among a set of interface names (used when the platform
/// cannot enumerate services directly).
pub fn detect_tunnels(names: &[String]) -> Vec<String> {
    names
        .iter()
        .filter(|name| classify_media(name) == MediaType::Virtual)
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_single_route_is_stable() {
        let link = LinkDiagnostics {
            media: vec![InterfaceMedia {
                name: "WLAN 7".into(),
                media: MediaType::Wifi,
            }],
            default_routes: vec![DefaultRoute {
                via: "192.168.88.1".into(),
                interface: "WLAN 7".into(),
                metric: 35,
            }],
            wifi: vec![WifiLink {
                rssi_dbm: Some(-54),
                ..Default::default()
            }],
            interface_errors: vec![InterfaceErrorCounters {
                name: "WLAN 7".into(),
                ..Default::default()
            }],
            tunnels: vec![],
        };
        let verdict = assess_link(&link);
        assert_eq!(verdict.score, 100);
        assert!(verdict.stable);
        assert!(verdict.reasons.is_empty());
    }

    #[test]
    fn cuihaitao_snapshot_is_flagged_unstable() {
        let link = LinkDiagnostics {
            default_routes: vec![
                DefaultRoute {
                    via: "192.168.88.1".into(),
                    interface: "WLAN 7".into(),
                    metric: 35,
                },
                DefaultRoute {
                    via: "25.255.255.254".into(),
                    interface: "ZeroTier".into(),
                    metric: 10034,
                },
            ],
            tunnels: vec![
                "Tailscale".into(),
                "wg-meshlet".into(),
                "ZeroTier One".into(),
                "vEthernet (Default Switch)".into(),
            ],
            interface_errors: vec![InterfaceErrorCounters {
                name: "wg-meshlet".into(),
                send_errors: 42,
                ..Default::default()
            }],
            ..Default::default()
        };
        let verdict = assess_link(&link);
        // -15 (extra default route) -15 (>=3 tunnels) -10 (interface errors)
        assert_eq!(verdict.score, 60);
        assert!(!verdict.stable);
        assert_eq!(verdict.reasons.len(), 3);
    }

    #[test]
    fn empty_snapshot_is_not_stable() {
        let verdict = assess_link(&LinkDiagnostics::default());
        assert_eq!(verdict.score, 100);
        assert!(!verdict.stable, "absence of evidence is not health");
    }

    #[test]
    fn weak_wifi_penalty_uses_stronger_rule() {
        let link = LinkDiagnostics {
            wifi: vec![WifiLink {
                rssi_dbm: Some(-75),
                ..Default::default()
            }],
            ..Default::default()
        };
        let verdict = assess_link(&link);
        assert_eq!(verdict.score, 80);
        assert!(verdict.reasons[0].contains("-20"));
    }

    #[test]
    fn parse_zh_netsh_output() {
        let text = "系统上有 1 个接口:\n\n    \n    名称                   : WLAN 7\n    说明                   : Intel(R) Wi-Fi 7 BE200 320MHz #7\n    SSID                   : haihuang1\n    波段                   : 5 GHz\n    通道                  : 149\n    接收速率(Mbps)         : 413\n    传输速率 (Mbps)        : 574\n    信号                   : 86%\n    Rssi                   : -54\n";
        let links = parse_wifi_interfaces(text);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].interface, "WLAN 7");
        assert_eq!(links[0].ssid, "haihuang1");
        assert_eq!(links[0].band, "5 GHz");
        assert_eq!(links[0].channel, Some(149));
        assert_eq!(links[0].rssi_dbm, Some(-54));
        assert_eq!(links[0].signal_percent, Some(86));
        assert_eq!(links[0].rx_mbps, Some(413));
        assert_eq!(links[0].tx_mbps, Some(574));
    }

    #[test]
    fn bssid_line_does_not_overwrite_ssid() {
        let text = "    \n    \n    名称                   : WLAN 7\n    SSID                   : haihuang1\n    AP BSSID               : 9c:bf:cd:e2:10:00\n    波段                   : 5 GHz\n    信号                   : 86%\n    Rssi                   : -54\n";
        let links = parse_wifi_interfaces(text);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].ssid, "haihuang1", "AP BSSID must not clobber SSID");
    }

    #[test]
    fn parse_en_netsh_output() {
        let text = "    Name                   : Wi-Fi\n    SSID                   : home\n    Band                   : 2.4 GHz\n    Channel                : 6\n    Receive rate (Mbps)    : 150\n    Transmit rate (Mbps)   : 150\n    Signal                 : 72%\n    Rssi                   : -63\n";
        let links = parse_wifi_interfaces(text);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].interface, "Wi-Fi");
        assert_eq!(links[0].rssi_dbm, Some(-63));
        assert_eq!(links[0].rx_mbps, Some(150));
    }

    #[test]
    fn parse_default_routes_from_ip_route_lines() {
        let lines: Vec<String> = [
            "default via 192.168.1.1 dev eth0 proto dhcp metric 100",
            "default via 10.147.19.97 dev zt0 metric 10034",
            "10.240.0.0/16 dev wg0 scope link",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let routes = parse_default_routes_from_ip_route(&lines);
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].via, "192.168.1.1");
        assert_eq!(routes[0].interface, "eth0");
        assert_eq!(routes[0].metric, 100);
        assert_eq!(routes[1].metric, 10034);
    }

    #[test]
    fn classify_and_detect_tunnels() {
        assert_eq!(classify_media("WLAN 7"), MediaType::Wifi);
        assert_eq!(classify_media("wg-meshlet"), MediaType::Virtual);
        assert_eq!(classify_media("ZeroTier One [db64858]"), MediaType::Virtual);
        assert_eq!(classify_media("Tailscale"), MediaType::Virtual);
        assert_eq!(classify_media("vEthernet (WSL)"), MediaType::Virtual);
        assert_eq!(classify_media("Ethernet 2"), MediaType::Ethernet);
        let names: Vec<String> = ["WLAN 7", "wg-meshlet", "Tailscale"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(detect_tunnels(&names), vec!["wg-meshlet", "Tailscale"]);
    }

    /// Proxy-TUN adapters must classify as Virtual (so they land in the
    /// `tunnels` list) and be identifiable via `is_proxy_tun`. The real-world
    /// miss: Clash Verge's `Meta Tunnel` used to fall into `Unknown` and stay
    /// invisible to both the egress planner and netcheck.
    #[test]
    fn proxy_tun_adapters_are_virtual_and_named() {
        for name in [
            "Meta Tunnel",
            "mihomo",
            "Clash",
            "sing-box TUN",
            "singbox",
            "Clash Verge",
        ] {
            assert_eq!(classify_media(name), MediaType::Virtual, "{name}");
            assert!(super::is_proxy_tun(name), "{name}");
        }
        // Ordinary overlays and physical NICs are not proxy TUNs.
        for name in [
            "ZeroTier One [db64858]",
            "wg-meshlet",
            "WLAN 7",
            "Ethernet 2",
        ] {
            assert!(!super::is_proxy_tun(name), "{name}");
        }
    }
}
