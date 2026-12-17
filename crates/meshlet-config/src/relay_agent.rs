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
        Ok(Self {
            server_url: server_url.trim_end_matches('/').to_string(),
            relay_token,
            allow_insecure_http,
            state_dir: raw.state_dir.unwrap_or(default.state_dir),
            interface,
            private_key_file,
            poll_interval_secs: raw.poll_interval_secs.unwrap_or(15).max(1),
            tunnel_backend,
        })
    }

    pub fn load_from_file(path: &std::path::Path) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| ConfigError::Parse(format!("read {}: {e}", path.display())))?;
        Self::from_toml(&raw)
    }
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
    }
}
