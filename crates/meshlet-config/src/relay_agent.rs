//! Standalone relay-agent config ([`RelayAgentConfig`], ADR-018).
//!
//! The relay-agent is a separate process from the Controller: it pulls its
//! own [`meshlet_domain::networking::relay::RelayPlan`] with a scoped `mlr_`
//! Bearer credential and owns the relay host's WireGuard data plane. The same
//! P0 cleartext-HTTP guard as [`crate::AgentConfig`] applies: non-loopback
//! `http://` is refused unless `allow_insecure_http = true` is set explicitly.

use serde::Deserialize;

use crate::agent::is_cleartext_non_loopback;
use crate::{ConfigError, TunnelBackend};

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawRelayTransportConfig {
    enabled: Option<bool>,
    listen: Option<String>,
    tls_cert_file: Option<String>,
    tls_key_file: Option<String>,
    server_name: Option<String>,
    pinned_cert_file: Option<String>,
    ws_path: Option<String>,
}

/// ADR-018 §6.2 TLS-443 carrier settings (`[transport]` on `meshlet-relay-agent`).
///
/// Off by default (`enabled = false`): existing relays keep native `wg_udp`
/// only. When enabled, `tls_cert_file` + `tls_key_file` terminate inbound
/// TLS-443 UDP fallback streams; `pinned_cert_file` (optional PEM) lets the
/// dialer pin a self-signed / private-CA peer relay certificate in addition
/// to `webpki-roots` (certificate verification is never disabled).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayTransportConfig {
    pub enabled: bool,
    pub listen: String,
    pub tls_cert_file: Option<String>,
    pub tls_key_file: Option<String>,
    pub server_name: Option<String>,
    pub pinned_cert_file: Option<String>,
    /// RFC 6455 upgrade path when a peer selects `wss` (default `/meshlet-transport`).
    pub ws_path: String,
}

impl Default for RelayTransportConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: "0.0.0.0:443".into(),
            tls_cert_file: None,
            tls_key_file: None,
            server_name: None,
            pinned_cert_file: None,
            ws_path: "/meshlet-transport".into(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawRelayAgentConfig {
    server_url: Option<String>,
    relay_token: Option<String>,
    allow_insecure_http: Option<bool>,
    state_dir: Option<String>,
    interface: Option<String>,
    private_key_file: Option<String>,
    poll_interval_secs: Option<u64>,
    tunnel_backend: Option<String>,
    transport: Option<RawRelayTransportConfig>,
}

/// Validated standalone relay-agent configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct RelayAgentConfig {
    pub server_url: String,
    /// Scoped relay Bearer token (`mlr_...`). Never logged.
    pub relay_token: String,
    pub allow_insecure_http: bool,
    pub state_dir: String,
    pub interface: String,
    pub private_key_file: Option<String>,
    pub poll_interval_secs: u64,
    pub tunnel_backend: TunnelBackend,
    pub transport: RelayTransportConfig,
}

impl Default for RelayAgentConfig {
    fn default() -> Self {
        Self {
            server_url: "http://127.0.0.1:8080".into(),
            relay_token: String::new(),
            allow_insecure_http: false,
            state_dir: if cfg!(windows) {
                r"C:\ProgramData\meshlet-relay".into()
            } else {
                "/var/lib/meshlet-relay".into()
            },
            interface: "wg0".into(),
            private_key_file: None,
            poll_interval_secs: 15,
            tunnel_backend: TunnelBackend::Service,
            transport: RelayTransportConfig::default(),
        }
    }
}

impl RelayAgentConfig {
    pub fn from_toml(input: &str) -> Result<Self, ConfigError> {
        let raw: RawRelayAgentConfig =
            toml::from_str(input).map_err(|e| ConfigError::Parse(e.to_string()))?;
        let default = Self::default();
        let server_url = raw.server_url.unwrap_or(default.server_url);
        if !(server_url.starts_with("http://") || server_url.starts_with("https://")) {
            return Err(ConfigError::InvalidServerUrl(server_url));
        }
        let allow_insecure_http = raw.allow_insecure_http.unwrap_or(false);
        if !allow_insecure_http && is_cleartext_non_loopback(&server_url) {
            return Err(ConfigError::InsecureServerUrl(server_url));
        }
        let relay_token = raw
            .relay_token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .ok_or_else(|| ConfigError::MissingField("relay_token".into()))?;
        if !relay_token.starts_with("mlr_") {
            return Err(ConfigError::InvalidDataPlane(
                "relay_token must be an mlr_ relay credential".into(),
            ));
        }
        let interface = raw.interface.unwrap_or(default.interface);
        if interface.trim().is_empty() || interface.len() > 15 {
            return Err(ConfigError::InvalidDataPlane(format!(
                "invalid interface name {interface:?}"
            )));
        }
        let tunnel_backend = match raw
            .tunnel_backend
            .as_deref()
            .map(str::trim)
            .unwrap_or("service")
        {
            "service" => TunnelBackend::Service,
            "nt" => TunnelBackend::Nt,
            "mac-boringtun" => TunnelBackend::MacBoringtun,
            other => {
                return Err(ConfigError::InvalidDataPlane(format!(
                    "unknown tunnel_backend {other:?}"
                )))
            }
        };
        let private_key_file = raw
            .private_key_file
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty());
        let transport = validate_transport(raw.transport.unwrap_or_default())?;
        Ok(Self {
            server_url: server_url.trim_end_matches('/').to_string(),
            relay_token,
            allow_insecure_http,
            state_dir: raw.state_dir.unwrap_or(default.state_dir),
            interface,
            private_key_file,
            poll_interval_secs: raw.poll_interval_secs.unwrap_or(15).max(1),
            tunnel_backend,
            transport,
        })
    }

    pub fn load_from_file(path: &std::path::Path) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| ConfigError::Parse(format!("read {}: {e}", path.display())))?;
        Self::from_toml(&raw)
    }
}

fn validate_transport(raw: RawRelayTransportConfig) -> Result<RelayTransportConfig, ConfigError> {
    let listen = raw
        .listen
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "0.0.0.0:443".into());
    if listen.parse::<std::net::SocketAddr>().is_err() {
        return Err(ConfigError::InvalidDataPlane(format!(
            "transport.listen {listen:?} must be ip:port"
        )));
    }
    let tls_cert_file = raw
        .tls_cert_file
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let tls_key_file = raw
        .tls_key_file
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let pinned_cert_file = raw
        .pinned_cert_file
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let enabled = raw.enabled.unwrap_or(false);
    if enabled && (tls_cert_file.is_none() || tls_key_file.is_none()) {
        return Err(ConfigError::InvalidDataPlane(
            "transport.enabled requires transport.tls_cert_file and transport.tls_key_file".into(),
        ));
    }
    Ok(RelayTransportConfig {
        enabled,
        listen,
        tls_cert_file,
        tls_key_file,
        server_name: raw
            .server_name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        pinned_cert_file,
        ws_path: validate_ws_path(
            raw.ws_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("/meshlet-transport"),
        )?,
    })
}

fn validate_ws_path(raw: &str) -> Result<String, ConfigError> {
    let path = if raw.starts_with('/') {
        raw.to_string()
    } else {
        format!("/{raw}")
    };
    if path.len() > 256 || path.chars().any(|c| c.is_control() || c == ' ') {
        return Err(ConfigError::InvalidDataPlane(format!(
            "transport.ws_path {raw:?} must be a valid HTTP path (<= 256 chars, no whitespace/control chars)"
        )));
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_agent_config_enforces_cleartext_guard_and_scoped_token() {
        let err = RelayAgentConfig::from_toml(
            "server_url = \"http://203.0.113.10:8080\"\nrelay_token = \"mlr_abc\"",
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::InsecureServerUrl(_)));

        // Loopback cleartext stays allowed for local/dev deployments.
        let ok = RelayAgentConfig::from_toml(
            "server_url = \"http://127.0.0.1:8080/\"\nrelay_token = \"mlr_abc\"",
        )
        .unwrap();
        assert_eq!(ok.server_url, "http://127.0.0.1:8080");
        assert_eq!(ok.poll_interval_secs, 15);

        // Device tokens are not relay credentials.
        assert!(RelayAgentConfig::from_toml(
            "server_url = \"https://cp.example.com\"\nrelay_token = \"abcdef\""
        )
        .is_err());
        assert!(RelayAgentConfig::from_toml("server_url = \"https://cp.example.com\"").is_err());

        let https = RelayAgentConfig::from_toml(
            "server_url = \"https://cp.example.com\"\nrelay_token = \"mlr_xyz\"\npoll_interval_secs = 0",
        )
        .unwrap();
        assert_eq!(https.poll_interval_secs, 1, "poll interval floored at 1s");
        assert!(!https.transport.enabled);
    }

    #[test]
    fn transport_section_validates_listen_and_cert_pair() {
        let ok = RelayAgentConfig::from_toml(
            "server_url = \"https://cp.example.com\"\nrelay_token = \"mlr_x\"\n\
             [transport]\nenabled = true\nlisten = \"127.0.0.1:8443\"\n\
             tls_cert_file = \"/etc/meshlet/tls.crt\"\ntls_key_file = \"/etc/meshlet/tls.key\"\n\
             pinned_cert_file = \"/etc/meshlet/peer.crt\"",
        )
        .unwrap();
        assert!(ok.transport.enabled);
        assert_eq!(ok.transport.listen, "127.0.0.1:8443");
        assert_eq!(
            ok.transport.pinned_cert_file.as_deref(),
            Some("/etc/meshlet/peer.crt")
        );
        assert_eq!(ok.transport.ws_path, "/meshlet-transport");
        assert!(
            RelayAgentConfig::from_toml(
                "server_url = \"https://cp.example.com\"\nrelay_token = \"mlr_x\"\n\
             [transport]\nws_path = \"/custom/ws\"\n"
            )
            .unwrap()
            .transport
            .ws_path
                == "/custom/ws"
        );
        assert!(RelayAgentConfig::from_toml(
            "server_url = \"https://cp.example.com\"\nrelay_token = \"mlr_x\"\n\
             [transport]\nws_path = \"/bad path\"\n"
        )
        .is_err());

        // Mismatched cert/key pair or bad listen address fails closed.
        assert!(RelayAgentConfig::from_toml(
            "server_url = \"https://cp.example.com\"\nrelay_token = \"mlr_x\"\n\
             [transport]\nenabled = true\ntls_cert_file = \"/etc/meshlet/tls.crt\""
        )
        .is_err());
        assert!(RelayAgentConfig::from_toml(
            "server_url = \"https://cp.example.com\"\nrelay_token = \"mlr_x\"\n\
             [transport]\nlisten = \"not-an-addr\""
        )
        .is_err());
        assert!(RelayAgentConfig::from_toml(
            "server_url = \"https://cp.example.com\"\nrelay_token = \"mlr_x\"\n\
             [transport]\nenabled = true"
        )
        .is_err());
    }
}
