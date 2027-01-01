//! Local host identity and published service registry.
//!
//! The agent reports `HostInfo` in every heartbeat so the hub registers it in
//! memory and distributes it with `PeerEndpoints` to other nodes. Those nodes
//! show the peer's OS/version and service icons (only when their own IP is
//! allowed). `HostInfoCache` is the in-memory authoritative source for the
//! local "published services" view (no JSON snapshot on disk).
//!
//! A service is advertised only when BOTH its explicit opt-in switch in
//! `[[services.publish]]` is on AND its loopback port is actually listening.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use meshlet_config::{ServicePublishConfig, ServicesConfig};
use meshlet_domain::{HostInfo, PublishedService};
use serde::{Deserialize, Serialize};

/// Standard SSH port (for launch inference).
pub const SSH_PORT: u16 = 22;
/// Standard Remote Desktop port (for launch inference).
pub const RDP_PORT: u16 = 3389;
/// Bounded connect timeout for a loopback service probe.
const PROBE_TIMEOUT: Duration = Duration::from_millis(150);

/// Well-known service fingerprints used to auto-discover local services.
/// The tray never asks the user to type SSH/RDP (or common web) ports.
const KNOWN_PORTS: &[(u16, &str, &str)] = &[
    (22, "SSH", "ssh"),
    (3389, "RDP", "rdp"),
    (80, "HTTP", "http"),
    (443, "HTTPS", "http"),
    (3000, "Web 3000", "http"),
    (5000, "Web 5000", "http"),
    (8000, "Web 8000", "http"),
    (8080, "HTTP 8080", "http"),
    (8443, "HTTPS 8443", "http"),
    (8888, "Web 8888", "http"),
];

/// A locally listening TCP service detected by the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredService {
    pub name: String,
    pub port: u16,
    pub protocol: String,
    pub launch: String,
}

/// Identify a well-known TCP port; unknown ports become generic TCP copy entries.
pub fn fingerprint_port(port: u16) -> (&'static str, &'static str) {
    KNOWN_PORTS
        .iter()
        .find(|(p, ..)| *p == port)
        .map(|(_, name, launch)| (*name, *launch))
        .unwrap_or(("TCP", "copy"))
}

/// Local view of one registered service (includes disabled / non-listening ones
/// so the tray's "published services" page can manage them).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceView {
    pub name: String,
    pub port: u16,
    pub protocol: String,
    pub launch: String,
    pub enabled: bool,
    pub allow_ips: Vec<String>,
    /// Whether the local port is currently accepting TCP connections.
    pub listening: bool,
    /// Whether this service is actually registered with the hub right now.
    pub advertised: bool,
}

/// Local host + published services snapshot served over `local-agent.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostInfoSnapshot {
    pub os: String,
    pub os_version: String,
    pub services: Vec<ServiceView>,
    /// Unix milliseconds of the last successful heartbeat carrying this info.
    pub reported_at_ms: Option<u64>,
}

/// Shared in-memory host info (written on each heartbeat / config change).
#[derive(Clone, Default)]
pub struct HostInfoCache {
    pub(crate) proxies: crate::local_proxy::ProxyCache,
    inner: Arc<Mutex<Option<HostInfoSnapshot>>>,
}

impl HostInfoCache {
    pub fn set(&self, snapshot: HostInfoSnapshot) {
        if let Ok(mut guard) = self.inner.lock() {
            *guard = Some(snapshot);
        }
    }

    pub fn mark_reported(&self, at_ms: u64) {
        if let Ok(mut guard) = self.inner.lock() {
            if let Some(snapshot) = guard.as_mut() {
                snapshot.reported_at_ms = Some(at_ms);
            }
        }
    }

    pub fn snapshot(&self) -> Option<HostInfoSnapshot> {
        let mut view = self.inner.lock().ok().and_then(|guard| guard.clone())?;
        self.proxies.exclude_reserved(&mut view);
        Some(view)
    }
}

/// Load `[[services.publish]]` from the agent's `agent.toml` (next to
/// `state_dir`). Falls back to the default SSH/RDP-off registry on a missing
/// or unreadable file so a bad config never breaks heartbeats.
pub fn load_services_config(state_dir: &std::path::Path) -> ServicesConfig {
    let parent = state_dir
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    for name in ["agent.toml", "config.toml"] {
        if let Ok(text) = std::fs::read_to_string(parent.join(name)) {
            if let Ok(config) = meshlet_config::AgentConfig::from_toml(&text) {
                return config.services;
            }
        }
    }
    ServicesConfig::default()
}

/// Probe a loopback TCP port. An open port means the service is actually
/// listening on this host, which is the ground truth for "exposed to peers".
pub fn port_open(port: u16) -> bool {
    let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    TcpStream::connect_timeout(&addr.into(), PROBE_TIMEOUT).is_ok()
}

/// Infer the client launch action when `launch` is left empty.
pub fn infer_launch(name: &str, port: u16) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.contains("ssh") || port == SSH_PORT {
        "ssh"
    } else if lower.contains("rdp") || lower.contains("remote desktop") || port == RDP_PORT {
        "rdp"
    } else if lower.contains("http")
        || lower.contains("web")
        || matches!(port, 80 | 443 | 8080 | 8443)
    {
        "http"
    } else {
        "copy"
    }
}

/// Auto-discover locally listening TCP services.
///
/// Well-known ports (SSH 22, RDP 3389, common web ports) are probed on
/// loopback; in addition, wildcard / mesh-overlay listeners are enumerated via
/// the OS's listening-socket table so custom services show up without manual
/// port entry. The tray only needs to flip the publish switch per discovered
/// service and optionally narrow `allow_ips`.
pub fn discover_services() -> Vec<DiscoveredService> {
    let mut ports = BTreeSet::new();
    for &(port, ..) in KNOWN_PORTS {
        if port_open(port) {
            ports.insert(port);
        }
    }
    for port in listening_tcp_ports() {
        ports.insert(port);
    }
    ports
        .into_iter()
        .take(64)
        .map(|port| {
            let (name, launch) = fingerprint_port(port);
            let name = if name == "TCP" {
                format!("TCP {port}")
            } else {
                name.to_string()
            };
            DiscoveredService {
                name,
                port,
                protocol: "tcp".into(),
                launch: launch.to_string(),
            }
        })
        .collect()
}

/// Enumerate TCP ports bound to wildcard (`0.0.0.0` / `::`) or the mesh overlay
/// (`10.240.*`), i.e. ports other mesh nodes could actually reach.
fn listening_tcp_ports() -> Vec<u16> {
    let output = if cfg!(target_os = "windows") {
        std::process::Command::new("netstat")
            .args(["-ano", "-p", "TCP"])
            .output()
    } else {
        std::process::Command::new("netstat")
            .args(["-lnt"])
            .output()
    };
    let Ok(output) = output else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&output.stdout);
    parse_listening_tcp_ports(&text)
}

/// Parse the local-address column of Windows `netstat -ano -p TCP` and Unix
/// `netstat -lnt` / `ss -lnt` output.
#[cfg(any(test, windows, unix))]
fn parse_listening_tcp_ports(text: &str) -> Vec<u16> {
    let mut ports = BTreeSet::new();
    for line in text.lines() {
        let upper = line.to_ascii_uppercase();
        if !upper.contains("LISTEN") {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        for token in &tokens {
            let Some((host, port_str)) = token.rsplit_once(':') else {
                continue;
            };
            let Ok(port) = port_str.parse::<u16>() else {
                continue;
            };
            if port == 0 {
                continue;
            }
            let host = host.trim_start_matches('[').trim_end_matches(']');
            let reachable =
                host == "0.0.0.0" || host == "::" || host == "*" || host.starts_with("10.240.");
            if reachable {
                ports.insert(port);
                break;
            }
        }
    }
    ports.into_iter().collect()
}

/// Build both the heartbeat advertisement (`HostInfo`) and the full local
/// management view (`HostInfoSnapshot`) from auto-discovery + config switches.
pub fn collect(config: &ServicesConfig) -> (HostInfo, HostInfoSnapshot) {
    let (os, os_version) = os_identity();
    let discovered = discover_services();
    let mut advertised = Vec::new();
    let mut views = Vec::new();
    let mut seen_ports = BTreeSet::new();

    for item in &discovered {
        let configured = config
            .publish
            .iter()
            .find(|c| c.port == item.port || c.name.eq_ignore_ascii_case(&item.name));
        let enabled = configured.map(|c| c.enabled).unwrap_or(false);
        let allow_ips = configured.map(|c| c.allow_ips.clone()).unwrap_or_default();
        let launch = configured
            .filter(|c| !c.launch.is_empty())
            .map(|c| c.launch.clone())
            .unwrap_or_else(|| item.launch.clone());
        let name = configured
            .map(|c| c.name.clone())
            .unwrap_or_else(|| item.name.clone());
        let is_advertised = enabled;
        if is_advertised {
            advertised.push(PublishedService {
                name: name.clone(),
                port: item.port,
                protocol: item.protocol.clone(),
                launch: launch.clone(),
                allow_ips: allow_ips.clone(),
                bindings: Default::default(),
            });
        }
        views.push(ServiceView {
            name,
            port: item.port,
            protocol: item.protocol.clone(),
            launch,
            enabled,
            allow_ips,
            listening: true,
            advertised: is_advertised,
        });
        seen_ports.insert(item.port);
    }

    // Preserve explicitly configured entries whose port is not currently
    // discovered (e.g. loopback-only bindings) so their switch isn't lost.
    for item in &config.publish {
        if seen_ports.contains(&item.port) {
            continue;
        }
        let listening = port_open(item.port);
        let launch = if item.launch.is_empty() {
            infer_launch(&item.name, item.port).to_string()
        } else {
            item.launch.clone()
        };
        let is_advertised = item.enabled && listening;
        if is_advertised {
            advertised.push(PublishedService {
                name: item.name.clone(),
                port: item.port,
                protocol: item.protocol.clone(),
                launch: launch.clone(),
                allow_ips: item.allow_ips.clone(),
                bindings: Default::default(),
            });
        }
        views.push(ServiceView {
            name: item.name.clone(),
            port: item.port,
            protocol: item.protocol.clone(),
            launch,
            enabled: item.enabled,
            allow_ips: item.allow_ips.clone(),
            listening,
            advertised: is_advertised,
        });
    }
    let info = HostInfo {
        os: os.clone(),
        os_version: os_version.clone(),
        services: advertised,
    };
    let snapshot = HostInfoSnapshot {
        os,
        os_version,
        services: views,
        reported_at_ms: None,
    };
    (info, snapshot)
}

/// Convert local management view entries back to TOML config entries.
pub fn config_from_views(views: &[ServiceView]) -> ServicesConfig {
    ServicesConfig {
        publish: views
            .iter()
            .map(|v| ServicePublishConfig {
                name: v.name.clone(),
                port: v.port,
                protocol: v.protocol.clone(),
                launch: v.launch.clone(),
                enabled: v.enabled,
                allow_ips: v.allow_ips.clone(),
            })
            .collect(),
    }
}

/// Check whether `client_ip` is allowed by a service's `allow_ips` list.
/// Empty list = any mesh peer; entries may be an exact IPv4 address or CIDR.
pub fn ip_allowed(allow_ips: &[String], client_ip: &str) -> bool {
    if allow_ips.is_empty() {
        return true;
    }
    let Ok(ip) = client_ip.trim().parse::<Ipv4Addr>() else {
        return false;
    };
    let ip_bits = u32::from(ip);
    allow_ips.iter().any(|entry| {
        let entry = entry.trim();
        match entry.split_once('/') {
            Some((base, prefix)) => {
                let Ok(base) = base.parse::<Ipv4Addr>() else {
                    return false;
                };
                let Ok(prefix) = prefix.parse::<u32>() else {
                    return false;
                };
                if prefix > 32 {
                    return false;
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                (ip_bits & mask) == (u32::from(base) & mask)
            }
            None => entry.parse::<Ipv4Addr>().map(|b| b == ip).unwrap_or(false),
        }
    })
}

fn os_identity() -> (String, String) {
    // Each branch is a tail expression: explicit `return` would trip
    // clippy::needless_return under -D warnings.
    #[cfg(target_os = "windows")]
    {
        windows_os_identity()
    }
    #[cfg(target_os = "macos")]
    {
        let name = run_trimmed("sw_vers", &["-productName"]).unwrap_or_else(|| "macOS".into());
        let version = run_trimmed("sw_vers", &["-productVersion"]).unwrap_or_default();
        (name, version)
    }
    #[cfg(target_os = "linux")]
    {
        linux_os_identity()
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        (std::env::consts::OS.to_string(), String::new())
    }
}

#[cfg(target_os = "windows")]
fn windows_os_identity() -> (String, String) {
    let output = std::process::Command::new("reg.exe")
        .args([
            "query",
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        ])
        .output();
    let Ok(output) = output else {
        return ("Windows".into(), String::new());
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let product = parse_reg_value(&text, "ProductName").unwrap_or_else(|| "Windows".into());
    let display = parse_reg_value(&text, "DisplayVersion");
    let build = parse_reg_value(&text, "CurrentBuildNumber")
        .or_else(|| parse_reg_value(&text, "CurrentBuild"));
    let version = match (display, build) {
        (Some(d), Some(b)) => format!("{d} ({b})"),
        (Some(d), None) => d,
        (None, Some(b)) => b,
        (None, None) => String::new(),
    };
    (product, version)
}

/// Parse one `name REG_SZ value` line from `reg.exe query`.
#[cfg(any(test, target_os = "windows"))]
fn parse_reg_value(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        let Some((left, rest)) = line.split_once("REG_") else {
            continue;
        };
        if left.trim().eq_ignore_ascii_case(key) {
            let value = rest.split_once(' ').map(|(_, v)| v).unwrap_or("");
            let value = value.trim();
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn linux_os_identity() -> (String, String) {
    let Ok(text) = std::fs::read_to_string("/etc/os-release") else {
        return ("Linux".into(), String::new());
    };
    let pretty = parse_os_release(&text, "PRETTY_NAME").unwrap_or_else(|| "Linux".into());
    let version = parse_os_release(&text, "VERSION_ID")
        .or_else(|| parse_os_release(&text, "VERSION"))
        .unwrap_or_default();
    (pretty, version)
}

/// Parse `KEY=value` with optional single/double quotes from os-release.
#[cfg(any(test, target_os = "linux"))]
fn parse_os_release(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if k.trim() != key {
            continue;
        }
        let v = v.trim().trim_matches(|c| c == '"' || c == '\'');
        if !v.is_empty() {
            return Some(v.to_string());
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn run_trimmed(program: &str, args: &[&str]) -> Option<String> {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .ok()?;
    let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (!value.is_empty()).then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_reg_value_reads_product_and_build() {
        let text = "\r\n    ProductName    REG_SZ    Windows 11 Pro\r\n    DisplayVersion    REG_SZ    24H2\r\n    CurrentBuildNumber    REG_SZ    22631\r\n";
        assert_eq!(
            parse_reg_value(text, "ProductName").as_deref(),
            Some("Windows 11 Pro")
        );
        assert_eq!(
            parse_reg_value(text, "DisplayVersion").as_deref(),
            Some("24H2")
        );
        assert_eq!(
            parse_reg_value(text, "CurrentBuildNumber").as_deref(),
            Some("22631")
        );
        assert_eq!(parse_reg_value(text, "Missing"), None);
    }

    #[test]
    fn parse_os_release_handles_quotes() {
        let text = "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nVERSION_ID=\"24.04\"\n";
        assert_eq!(
            parse_os_release(text, "PRETTY_NAME").as_deref(),
            Some("Ubuntu 24.04.1 LTS")
        );
        assert_eq!(
            parse_os_release(text, "VERSION_ID").as_deref(),
            Some("24.04")
        );
        assert_eq!(parse_os_release(text, "NO_SUCH"), None);
    }

    #[test]
    fn infer_launch_recognises_known_services() {
        assert_eq!(infer_launch("SSH", 22), "ssh");
        assert_eq!(infer_launch("Remote Desktop", 3389), "rdp");
        assert_eq!(infer_launch("Gitea", 3000), "copy");
        assert_eq!(infer_launch("Web", 8080), "http");
    }

    #[test]
    fn allow_ips_supports_exact_ip_and_cidr() {
        let rules = vec!["10.240.0.7".to_string(), "192.168.88.0/24".to_string()];
        assert!(ip_allowed(&rules, "10.240.0.7"));
        assert!(ip_allowed(&rules, "192.168.88.42"));
        assert!(!ip_allowed(&rules, "10.240.0.8"));
        assert!(!ip_allowed(&rules, "192.168.89.1"));
        assert!(ip_allowed(&[], "10.240.0.8"));
        assert!(!ip_allowed(&rules, "not-an-ip"));
    }

    #[test]
    fn collect_advertises_only_enabled_listening_services() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let config = ServicesConfig {
            publish: vec![
                ServicePublishConfig {
                    name: "Web".into(),
                    port,
                    protocol: "tcp".into(),
                    launch: String::new(),
                    enabled: true,
                    allow_ips: vec!["10.240.0.0/16".into()],
                },
                ServicePublishConfig {
                    name: "Disabled".into(),
                    port,
                    protocol: "tcp".into(),
                    launch: "copy".into(),
                    enabled: false,
                    allow_ips: Vec::new(),
                },
            ],
        };
        let (info, snapshot) = collect(&config);
        let web = info.services.iter().find(|s| s.name == "Web").unwrap();
        assert_eq!(web.port, port);
        assert_eq!(web.allow_ips, vec!["10.240.0.0/16"]);
        let disabled = snapshot
            .services
            .iter()
            .find(|s| s.name == "Disabled")
            .unwrap();
        assert!(!disabled.advertised);
        drop(listener);
    }

    #[test]
    fn port_open_detects_a_listening_socket() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(port_open(port));
        drop(listener);
    }

    #[test]
    fn parse_listening_tcp_ports_reads_windows_and_unix_netstat() {
        let windows = "\
  TCP    0.0.0.0:22             0.0.0.0:0              LISTENING       4
  TCP    10.240.0.8:3389        0.0.0.0:0              LISTENING       4
  TCP    127.0.0.1:5354         0.0.0.0:0              LISTENING       1234
  TCP    [::]:8080              [::]:0                 LISTENING       8
  TCP    10.240.0.8:51820       106.14.216.177:51820   ESTABLISHED     8
";
        assert_eq!(parse_listening_tcp_ports(windows), vec![22, 3389, 8080]);
        let unix = "\
Proto Recv-Q Send-Q Local Address           Foreign Address         State
tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN
tcp        0      0 127.0.0.1:631           0.0.0.0:*               LISTEN
tcp6       0      0 :::3000                 :::*                    LISTEN
";
        assert_eq!(parse_listening_tcp_ports(unix), vec![22, 3000]);
    }

    #[test]
    fn fingerprint_port_maps_ssh_rdp_and_web() {
        assert_eq!(fingerprint_port(22), ("SSH", "ssh"));
        assert_eq!(fingerprint_port(3389), ("RDP", "rdp"));
        assert_eq!(fingerprint_port(8080), ("HTTP 8080", "http"));
        assert_eq!(fingerprint_port(40000), ("TCP", "copy"));
    }
}
