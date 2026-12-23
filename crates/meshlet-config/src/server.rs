//! Hub-side config ([`ServerConfig`]): the raw TOML schema (`Raw*`, crate-private),
//! the public structs and defaults, [`ServerConfig::from_toml`] validation; backup /
//! dataplane / SSH alias distribution.

use crate::trusted_proxy::TrustedProxyConfig;
use crate::{ConfigError, DEFAULT_OVERLAY_CIDR, MAX_TUNNEL_MTU, MIN_TUNNEL_MTU};
use meshlet_domain::Ipv4Cidr;
use serde::Deserialize;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct RawServerConfig {
    bind: Option<String>,
    database_path: Option<String>,
    overlay_cidr: Option<String>,
    cookie_secure: Option<bool>,
    console_dir: Option<String>,
    presence_agent_window_secs: Option<u64>,
    presence_handshake_window_secs: Option<u64>,
    backup: Option<RawBackupConfig>,
    tunnel_mtu: Option<u32>,
    dataplane: Option<RawDataPlaneConfig>,
    trusted_proxies: Option<Vec<String>>,
    ssh_config: Option<RawSshDistributeConfig>,
    release_index: Option<Vec<RawReleaseEntry>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct RawReleaseEntry {
    channel: String,
    /// Optional target OS (`"windows"` / `"linux"`); absent = no platform
    /// preference (compatible with pre-platform indexes).
    #[serde(default)]
    platform: Option<String>,
    /// Optional CPU architecture (`"x86_64"` / `"aarch64"`); absent = none.
    #[serde(default)]
    arch: Option<String>,
    version: String,
    url: String,
    sha256: String,
    #[serde(default)]
    signature: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawSshDistributeConfig {
    /// Overrides alias/user/port per device name (peer name); nodes without an override use the default derivation.
    overrides: Option<std::collections::BTreeMap<String, RawSshHostOverride>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawSshHostOverride {
    alias: Option<String>,
    user: Option<String>,
    port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct RawBackupConfig {
    dir: Option<String>,
    auto: Option<bool>,
    interval_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct RawDataPlaneConfig {
    enabled: Option<bool>,
    interface: Option<String>,
    listen_port: Option<u16>,
    private_key_file: Option<String>,
}

/// Backup config (archive §17.4): local paths only, **no** automatic backups by default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupConfig {
    /// Backup directory. `None` = backup not configured (`POST /system/backup` returns 503).
    pub dir: Option<String>,
    /// Scheduled auto-backup switch — must be explicitly set to true to turn on (defaults to false; §17.4
    /// "backup ≠ sync": no outbound traffic/cloud upload/telemetry of any kind).
    pub auto: bool,
    /// Auto-backup interval (seconds, default 86400).
    pub interval_secs: u64,
}

impl Default for BackupConfig {
    fn default() -> Self {
        Self {
            dir: None,
            auto: false,
            interval_secs: 86400,
        }
    }
}

/// Dataplane config (ADR-007): the WireGuard/route wiring the server process applies on its own host.
/// With `enabled = false` (default) revision apply keeps "deterministic failure visibility" (§10.3);
/// with `enabled = true` apply runs for real through the Linux network backend (needs NET_ADMIN).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataPlaneConfig {
    /// Takes over the kernel only when explicitly enabled (off by default — an upgrade never silently rewrites the network stack).
    pub enabled: bool,
    /// Managed WireGuard interface name (default `wg0`). The backend refuses to touch any other interface.
    pub interface: String,
    /// Tunnel listen port; `None` = leave the interface's existing port alone (idempotent re-apply).
    pub listen_port: Option<u16>,
    /// Path to the hub private key file (single-line base64). The server **never persists** the private key (ADR-010);
    /// it is read at apply time; `None` = keep the interface's existing key. Required on first install, otherwise handshakes cannot succeed.
    pub private_key_file: Option<String>,
}

impl Default for DataPlaneConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interface: "wg0".to_string(),
            listen_port: None,
            private_key_file: None,
        }
    }
}

/// Server configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    pub bind: String,
    pub database_path: String,
    pub overlay_cidr: Ipv4Cidr,
    /// The `Secure` attribute of the session cookie. Must be true in production (an HTTPS proxy terminates TLS).
    pub cookie_secure: bool,
    /// Static file directory of the web console (`console/dist`). When absent the console is not served.
    pub console_dir: Option<String>,
    /// Presence liveness: freshness window for agent reports (seconds, default 300).
    pub presence_agent_window_secs: u64,
    /// Presence liveness: freshness window for handshakes (seconds, default 120).
    pub presence_handshake_window_secs: u64,
    /// Backup (archive §17.4): everything off by default.
    pub backup: BackupConfig,
    /// Planned tunnel MTU (archive §7.5, "MTU is configurable"): `None` = not explicitly set, so the agent
    /// builds the interface at the WireGuard default of 1420. Diagnostics (§12.7) use it to explain large-packet/fragmentation issues.
    pub tunnel_mtu: Option<u32>,
    /// Dataplane (ADR-007): local WireGuard/route wiring, off by default.
    pub dataplane: DataPlaneConfig,
    /// Trusted reverse-proxy sources (TODO-116): only when a request comes **directly from** these addresses/networks are
    /// `X-Forwarded-For`/`X-Real-IP` honored (loopback 127.0.0.1/::1 only by default; CIDRs/addresses configurable).
    pub trusted_proxies: TrustedProxyConfig,
    /// SSH alias distribution (`[ssh_config]`): `None` = the hub has distribution disabled (the plan omits the
    /// `ssh_config` section and agents fall back to their local defaults). **The section being present means explicitly enabled** —
    /// distributing into node `~/.ssh/meshlet.conf` is a sensitive surface, guarded together with the agent-side
    /// write-to-disk switch (off by default).
    pub ssh_config: Option<SshDistributeConfig>,
    /// Release-index hosting (`[[release_index]]`): each entry is one downloadable artifact
    /// (channel + semver + url + sha256) served at `GET /api/v1/release-index` in the
    /// `meshlet_updater::ReleaseIndex` document shape. Empty by default (the endpoint then
    /// serves an empty release list).
    pub release_index: Vec<ReleaseEntry>,
}

/// One hosted release artifact (`[[release_index]]`). Mirrors the
/// `meshlet_updater::ChannelRelease` document contract — the server serializes a list of
/// these into the `{"releases": [...]}` index the agent's `decide_update` consumes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseEntry {
    /// Release channel (`stable` / `dev`).
    pub channel: String,
    /// Target OS of the payload (`windows` / `linux`); `None` = any platform.
    pub platform: Option<String>,
    /// CPU architecture of the payload (`x86_64` / `aarch64`); `None` = any.
    pub arch: Option<String>,
    /// Artifact version (must parse as semver).
    pub version: String,
    /// Artifact download URL (non-empty).
    pub url: String,
    /// SHA-256 of the artifact, lowercase hex (64 chars).
    pub sha256: String,
    /// P0 detached Ed25519 release signature (base64 of 64 bytes) over
    /// `meshlet_updater::release_signing_message`. `None` = unsigned.
    pub signature: Option<String>,
}

/// Hub-side SSH alias distribution config (`[ssh_config]`). `overrides` rewrites alias/user/port
/// per device name; nodes without an override use the default "hostname > peer name" derivation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshDistributeConfig {
    pub overrides: std::collections::BTreeMap<String, SshHostOverride>,
}

/// Per-node override (`[ssh_config.overrides.<device-name>]`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshHostOverride {
    /// Explicit Host alias (highest priority, overriding hostname/peer name derivation).
    pub alias: Option<String>,
    /// SSH login user.
    pub user: Option<String>,
    /// SSH port.
    pub port: Option<u16>,
}

/// Architecture review 2026-12-15 §7.1: a non-loopback cleartext control-plane
/// listener with `cookie_secure = false` exposes session cookies and bearer
/// credentials on the wire. Loopback development and HTTPS-terminated reverse
/// proxies (`cookie_secure = true`) do not warn; wildcard/hostname binds warn
/// conservatively unless they resolve syntactically to loopback / `localhost`.
pub fn cleartext_control_plane_warning(bind: &str, cookie_secure: bool) -> Option<String> {
    if cookie_secure {
        return None;
    }
    let bind = bind.trim();
    let is_loopback = match bind.parse::<std::net::SocketAddr>() {
        Ok(addr) => addr.ip().is_loopback(),
        Err(_) => bind
            .rsplit_once(':')
            .map(|(host, _)| {
                host.trim_matches(['[', ']'])
                    .eq_ignore_ascii_case("localhost")
            })
            .unwrap_or(false),
    };
    if is_loopback {
        return None;
    }
    Some(format!(
        "cleartext HTTP control plane on non-loopback {bind} with cookie_secure=false: session cookies and bearer tokens are exposed on the wire; terminate TLS at a reverse proxy and set cookie_secure = true"
    ))
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:8080".into(),
            database_path: "meshlet.db".into(),
            overlay_cidr: DEFAULT_OVERLAY_CIDR.parse().expect("valid default cidr"),
            cookie_secure: false,
            console_dir: None,
            presence_agent_window_secs: 300,
            presence_handshake_window_secs: 120,
            backup: BackupConfig::default(),
            tunnel_mtu: None,
            dataplane: DataPlaneConfig::default(),
            trusted_proxies: TrustedProxyConfig::default(),
            ssh_config: None,
            release_index: Vec::new(),
        }
    }
}

impl ServerConfig {
    pub fn from_toml(input: &str) -> Result<Self, ConfigError> {
        let raw: RawServerConfig =
            toml::from_str(input).map_err(|e| ConfigError::Parse(e.to_string()))?;
        let default = Self::default();
        let overlay_cidr = match raw.overlay_cidr {
            Some(s) => s
                .parse()
                .map_err(|_| ConfigError::InvalidOverlayCidr(s.clone()))?,
            None => default.overlay_cidr,
        };
        let backup = match raw.backup {
            Some(raw_backup) => BackupConfig {
                dir: raw_backup.dir.or(default.backup.dir),
                auto: raw_backup.auto.unwrap_or(default.backup.auto),
                interval_secs: raw_backup
                    .interval_secs
                    .unwrap_or(default.backup.interval_secs)
                    .max(1),
            },
            None => default.backup,
        };
        let tunnel_mtu = match raw.tunnel_mtu {
            Some(mtu) if !(MIN_TUNNEL_MTU..=MAX_TUNNEL_MTU).contains(&mtu) => {
                return Err(ConfigError::InvalidTunnelMtu(mtu));
            }
            other => other,
        };
        let trusted_proxies = match raw.trusted_proxies {
            Some(entries) => TrustedProxyConfig::from_strings(entries)
                .map_err(|e| ConfigError::InvalidDataPlane(e.to_string()))?,
            None => TrustedProxyConfig::default(),
        };
        let ssh_config = raw
            .ssh_config
            .map(|raw_ssh| {
                let overrides: std::collections::BTreeMap<String, SshHostOverride> = raw_ssh
                    .overrides
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(name, o)| {
                        (
                            name,
                            SshHostOverride {
                                alias: o
                                    .alias
                                    .map(|a| a.trim().to_string())
                                    .filter(|a| !a.is_empty()),
                                user: o
                                    .user
                                    .map(|u| u.trim().to_string())
                                    .filter(|u| !u.is_empty()),
                                port: o.port,
                            },
                        )
                    })
                    .collect();
                for (name, o) in &overrides {
                    if o.port == Some(0) {
                        return Err(ConfigError::InvalidDataPlane(format!(
                            "ssh_config.overrides.{name}.port must be 1..=65535"
                        )));
                    }
                }
                Ok(SshDistributeConfig { overrides })
            })
            .transpose()?;
        let dataplane = match raw.dataplane {
            Some(raw_dp) => {
                let interface = raw_dp
                    .interface
                    .map(|s| s.trim().to_string())
                    .unwrap_or(default.dataplane.interface);
                if interface.is_empty() {
                    return Err(ConfigError::InvalidDataPlane(
                        "interface must not be empty".into(),
                    ));
                }
                if raw_dp.listen_port == Some(0) {
                    return Err(ConfigError::InvalidDataPlane(
                        "listen_port must be 1..=65535".into(),
                    ));
                }
                DataPlaneConfig {
                    enabled: raw_dp.enabled.unwrap_or(false),
                    interface,
                    listen_port: raw_dp.listen_port,
                    private_key_file: raw_dp.private_key_file,
                }
            }
            None => DataPlaneConfig::default(),
        };
        let release_index = raw
            .release_index
            .unwrap_or_default()
            .into_iter()
            .map(validate_release_entry)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            bind: raw.bind.unwrap_or(default.bind),
            database_path: raw.database_path.unwrap_or(default.database_path),
            overlay_cidr,
            cookie_secure: raw.cookie_secure.unwrap_or(default.cookie_secure),
            console_dir: raw.console_dir.or(default.console_dir),
            presence_agent_window_secs: raw
                .presence_agent_window_secs
                .unwrap_or(default.presence_agent_window_secs),
            presence_handshake_window_secs: raw
                .presence_handshake_window_secs
                .unwrap_or(default.presence_handshake_window_secs),
            backup,
            tunnel_mtu,
            dataplane,
            trusted_proxies,
            ssh_config,
            release_index,
        })
    }
}

/// Validate one `[[release_index]]` row: channel must be `stable`/`dev`, platform
/// (when present) `windows`/`linux`, arch (when present) `x86_64`/`aarch64`,
/// version must be semver, sha256 must be 64 hex chars, url non-empty. Keeping
/// the validated strings means the handler can serialize straight into the
/// `meshlet_updater::ReleaseIndex` document.
fn validate_release_entry(raw: RawReleaseEntry) -> Result<ReleaseEntry, ConfigError> {
    let channel = raw.channel.trim();
    if meshlet_updater::ReleaseChannel::parse(channel).is_none() {
        return Err(ConfigError::InvalidUpgrade(format!(
            "release_index.channel must be \"stable\" or \"dev\", got {channel:?}"
        )));
    }
    let platform = raw
        .platform
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty());
    if let Some(platform) = platform.as_deref() {
        if !matches!(platform, "windows" | "linux") {
            return Err(ConfigError::InvalidUpgrade(format!(
                "release_index.platform must be \"windows\" or \"linux\", got {platform:?}"
            )));
        }
    }
    let arch = raw
        .arch
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty());
    if let Some(arch) = arch.as_deref() {
        if !matches!(arch, "x86_64" | "aarch64") {
            return Err(ConfigError::InvalidUpgrade(format!(
                "release_index.arch must be \"x86_64\" or \"aarch64\", got {arch:?}"
            )));
        }
    }
    let version = raw.version.trim();
    if version.parse::<semver::Version>().is_err() {
        return Err(ConfigError::InvalidUpgrade(format!(
            "release_index.version must be a semver version, got {version:?}"
        )));
    }
    let url = raw.url.trim();
    if url.is_empty() {
        return Err(ConfigError::InvalidUpgrade(
            "release_index.url must not be empty".into(),
        ));
    }
    let sha256 = raw.sha256.trim().to_lowercase();
    if sha256.len() != 64 || !sha256.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ConfigError::InvalidUpgrade(format!(
            "release_index.sha256 must be 64 hex chars, got {:?}",
            raw.sha256.trim()
        )));
    }
    let signature = raw
        .signature
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(sig) = signature.as_deref() {
        meshlet_updater::validate_signature_encoding(sig)
            .map_err(|e| ConfigError::InvalidUpgrade(format!("release_index.signature: {e}")))?;
    }
    Ok(ReleaseEntry {
        channel: channel.to_string(),
        platform,
        arch,
        version: version.to_string(),
        url: url.to_string(),
        sha256,
        signature,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_defaults_use_documented_overlay() {
        let c = ServerConfig::default();
        assert_eq!(c.overlay_cidr.to_string(), "10.240.0.0/16");
        assert_eq!(c.bind, "127.0.0.1:8080");
    }

    #[test]
    fn server_config_parses_overrides() {
        let c = ServerConfig::from_toml(
            r#"
bind = "0.0.0.0:9443"
database_path = "/var/lib/meshlet/control.db"
overlay_cidr = "172.30.0.0/16"
"#,
        )
        .unwrap();
        assert_eq!(c.bind, "0.0.0.0:9443");
        assert_eq!(c.database_path, "/var/lib/meshlet/control.db");
        assert_eq!(c.overlay_cidr.to_string(), "172.30.0.0/16"); // configurable, not a protocol constant
    }

    #[test]
    fn cookie_secure_defaults_false_and_parses() {
        // Local development defaults to http (127.0.0.1); production behind an HTTPS proxy sets it to true (§11.4).
        assert!(!ServerConfig::default().cookie_secure);
        let c = ServerConfig::from_toml("cookie_secure = true").unwrap();
        assert!(c.cookie_secure);
    }

    #[test]
    fn non_loopback_cleartext_bind_warns_and_loopback_or_https_do_not() {
        for bind in [
            "127.0.0.1:8080",
            "[::1]:8080",
            "localhost:8080",
            "LOCALHOST:8080",
        ] {
            assert_eq!(cleartext_control_plane_warning(bind, false), None, "{bind}");
        }
        for bind in [
            "0.0.0.0:8080",
            "192.168.1.10:8080",
            "[::]:8080",
            "203.0.113.5:80",
        ] {
            let warning = cleartext_control_plane_warning(bind, false)
                .unwrap_or_else(|| panic!("expected warning for {bind}"));
            assert!(warning.contains("cookie_secure = true"), "{warning}");
            assert_eq!(cleartext_control_plane_warning(bind, true), None, "{bind}");
        }
    }

    #[test]
    fn console_dir_defaults_none_and_parses() {
        assert!(ServerConfig::default().console_dir.is_none());
        let c = ServerConfig::from_toml("console_dir = \"console/dist\"").unwrap();
        assert_eq!(c.console_dir.as_deref(), Some("console/dist"));
    }

    #[test]
    fn presence_windows_default_and_parse() {
        let d = ServerConfig::default();
        assert_eq!(d.presence_agent_window_secs, 300);
        assert_eq!(d.presence_handshake_window_secs, 120);
        let c = ServerConfig::from_toml(
            "presence_agent_window_secs = 60\npresence_handshake_window_secs = 30",
        )
        .unwrap();
        assert_eq!(c.presence_agent_window_secs, 60);
        assert_eq!(c.presence_handshake_window_secs, 30);
    }

    #[test]
    fn server_config_rejects_bad_cidr() {
        let err = ServerConfig::from_toml("overlay_cidr = \"10.240.0.1/16\"").unwrap_err();
        assert!(matches!(err, ConfigError::InvalidOverlayCidr(_)));
        let err = ServerConfig::from_toml("overlay_cidr = \"not-a-cidr\"").unwrap_err();
        assert!(matches!(err, ConfigError::InvalidOverlayCidr(_)));
    }

    #[test]
    fn tunnel_mtu_defaults_none_and_parses_with_bounds() {
        // §7.5 "MTU is configurable": unset by default (diagnostics explain it as the WireGuard default of 1420).
        assert_eq!(ServerConfig::default().tunnel_mtu, None);
        let c = ServerConfig::from_toml("tunnel_mtu = 1380").unwrap();
        assert_eq!(c.tunnel_mtu, Some(1380));
        // Bounds: 1280 (IPv6 minimum MTU) and 65535 are legal; below/above that is obviously unreasonable and rejected.
        assert_eq!(
            ServerConfig::from_toml("tunnel_mtu = 1280")
                .unwrap()
                .tunnel_mtu,
            Some(1280)
        );
        assert_eq!(
            ServerConfig::from_toml("tunnel_mtu = 65535")
                .unwrap()
                .tunnel_mtu,
            Some(65535)
        );
        for bad in [1279, 65536] {
            let err = ServerConfig::from_toml(&format!("tunnel_mtu = {bad}")).unwrap_err();
            assert!(matches!(err, ConfigError::InvalidTunnelMtu(_)), "{bad}");
        }
    }

    #[test]
    fn dataplane_defaults_off_and_parses_explicit_section() {
        // No kernel takeover by default: an upgrade never silently rewrites the network stack (§10.3, wiring failures stay deterministic and visible before they happen).
        assert!(!ServerConfig::default().dataplane.enabled);
        assert_eq!(ServerConfig::default().dataplane.interface, "wg0");

        let c = ServerConfig::from_toml(
            r#"
[dataplane]
enabled = true
interface = "mesh0"
listen_port = 51820
private_key_file = "/etc/meshlet/hub.key"
"#,
        )
        .unwrap();
        assert!(c.dataplane.enabled);
        assert_eq!(c.dataplane.interface, "mesh0");
        assert_eq!(c.dataplane.listen_port, Some(51820));
        assert_eq!(
            c.dataplane.private_key_file.as_deref(),
            Some("/etc/meshlet/hub.key")
        );

        // Only `enabled` turned on: everything else defaults (interface wg0, existing key/port untouched).
        let c = ServerConfig::from_toml("[dataplane]\nenabled = true").unwrap();
        assert!(c.dataplane.enabled);
        assert_eq!(c.dataplane.interface, "wg0");
        assert_eq!(c.dataplane.listen_port, None);
    }

    #[test]
    fn dataplane_rejects_empty_interface_and_zero_port() {
        let err = ServerConfig::from_toml(
            r#"
[dataplane]
enabled = true
interface = "  "
"#,
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::InvalidDataPlane(_)));

        let err = ServerConfig::from_toml("[dataplane]\nlisten_port = 0").unwrap_err();
        assert!(matches!(err, ConfigError::InvalidDataPlane(_)));
    }

    #[test]
    fn trusted_proxies_default_loopback_and_parse() {
        // TODO-116: loopback only by default (nginx same-host proxy); headers from untrusted sources are not honored.
        let d = ServerConfig::default().trusted_proxies;
        assert!(d.is_trusted("127.0.0.1".parse().unwrap()));
        assert!(d.is_trusted("::1".parse().unwrap()));
        assert!(!d.is_trusted("203.0.113.9".parse().unwrap()));

        let c = ServerConfig::from_toml("trusted_proxies = [\"10.0.0.0/8\", \"203.0.113.10\"]")
            .unwrap();
        assert!(c.trusted_proxies.is_trusted("10.1.2.3".parse().unwrap()));
        assert!(c
            .trusted_proxies
            .is_trusted("203.0.113.10".parse().unwrap()));
        assert!(!c.trusted_proxies.is_trusted("192.168.1.1".parse().unwrap()));

        // An empty list = trust no proxy (no header is ever honored).
        let c = ServerConfig::from_toml("trusted_proxies = []").unwrap();
        assert!(!c.trusted_proxies.is_trusted("127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn trusted_proxies_rejects_invalid_entry() {
        let err = ServerConfig::from_toml("trusted_proxies = [\"not-an-ip\"]").unwrap_err();
        assert!(matches!(err, ConfigError::InvalidDataPlane(_)));
    }

    #[test]
    fn server_config_rejects_bad_toml() {
        assert!(matches!(
            ServerConfig::from_toml("bind = "),
            Err(ConfigError::Parse(_))
        ));
    }

    #[test]
    fn backup_defaults_completely_off() {
        // §17.4 "backup ≠ sync": no directory, no auto run, no outbound traffic by default.
        let d = ServerConfig::default().backup;
        assert_eq!(d, BackupConfig::default());
        assert!(d.dir.is_none());
        assert!(!d.auto);
        assert_eq!(d.interval_secs, 86400);
        // A config file without a [backup] section is also fully off.
        assert_eq!(
            ServerConfig::from_toml("bind = \"0.0.0.0:8080\"")
                .unwrap()
                .backup,
            BackupConfig::default()
        );
    }

    #[test]
    fn backup_section_parses_with_explicit_auto_flag() {
        let c = ServerConfig::from_toml(
            r#"
[backup]
dir = "/var/lib/meshlet/backups"
auto = true
interval_secs = 3600
"#,
        )
        .unwrap();
        assert_eq!(c.backup.dir.as_deref(), Some("/var/lib/meshlet/backups"));
        assert!(c.backup.auto);
        assert_eq!(c.backup.interval_secs, 3600);

        // A directory without auto: manual backup still works, the schedule stays off (explicit config switch).
        let c = ServerConfig::from_toml("[backup]\ndir = \"/tmp/b\"\n").unwrap();
        assert_eq!(c.backup.dir.as_deref(), Some("/tmp/b"));
        assert!(!c.backup.auto);
        assert_eq!(c.backup.interval_secs, 86400);
    }

    #[test]
    fn server_ssh_config_section_parses_overrides_and_rejects_zero_port() {
        let off = ServerConfig::default();
        assert!(off.ssh_config.is_none());
        assert!(ServerConfig::from_toml("").unwrap().ssh_config.is_none());

        let on = ServerConfig::from_toml(
            r#"
[ssh_config.overrides.windows-desktop]
alias = "wd"
user = "root"
port = 2222
"#,
        )
        .unwrap()
        .ssh_config
        .expect("section presence enables distribution");
        let o = on.overrides.get("windows-desktop").expect("override row");
        assert_eq!(o.alias.as_deref(), Some("wd"));
        assert_eq!(o.user.as_deref(), Some("root"));
        assert_eq!(o.port, Some(2222));

        // An empty section also = enabled (every node uses the default derivation).
        let empty = ServerConfig::from_toml("[ssh_config]").unwrap().ssh_config;
        assert!(empty.is_some());
        assert!(empty.unwrap().overrides.is_empty());

        let err = ServerConfig::from_toml("[ssh_config.overrides.x]\nport = 0").unwrap_err();
        assert!(matches!(err, ConfigError::InvalidDataPlane(_)));

        let err = ServerConfig::from_toml("[ssh_config]\nbogus = 1").unwrap_err();
        assert!(matches!(err, ConfigError::Parse(_)));
    }

    #[test]
    fn release_index_defaults_empty_and_parses_rows() {
        assert!(ServerConfig::default().release_index.is_empty());
        assert!(ServerConfig::from_toml("")
            .unwrap()
            .release_index
            .is_empty());

        let c = ServerConfig::from_toml(
            r#"
[[release_index]]
channel = "stable"
version = "0.2.0"
url = "https://dl.example.invalid/meshlet-agent-0.2.0.zip"
sha256 = "ABCD0123abcd4567ABCD0123abcd4567ABCD0123abcd4567ABCD0123abcd4567"

[[release_index]]
channel = "dev"
version = "0.3.0-rc.1"
url = "https://dl.example.invalid/meshlet-agent-0.3.0-rc.1.zip"
sha256 = "0011223344556677889900aabbccddeeff0011223344556677889900aabbccdd"
"#,
        )
        .unwrap();
        assert_eq!(c.release_index.len(), 2);
        assert_eq!(c.release_index[0].channel, "stable");
        assert_eq!(c.release_index[0].version, "0.2.0");
        // Uppercase hex is normalized to lowercase so the served document always
        // matches the checker's strict 64-hex expectation.
        assert!(c.release_index[0]
            .sha256
            .chars()
            .all(|c| c.is_ascii_hexdigit()));
        assert_eq!(
            c.release_index[0].sha256,
            "abcd0123abcd4567abcd0123abcd4567abcd0123abcd4567abcd0123abcd4567"
        );
        assert_eq!(c.release_index[1].channel, "dev");
        assert_eq!(c.release_index[1].version, "0.3.0-rc.1");
        assert_eq!(c.release_index[0].signature, None);
    }

    #[test]
    fn release_index_signature_is_validated_and_preserved() {
        let key = meshlet_updater::ReleaseSigningKey::generate();
        let sha = "ab".repeat(32);
        let sig = key.sign_release(
            meshlet_updater::ReleaseChannel::Stable,
            "0.2.0",
            "https://dl.example.invalid/a.zip",
            &sha,
        );
        let toml = format!(
            "[[release_index]]\nchannel = \"stable\"\nversion = \"0.2.0\"\nurl = \"https://dl.example.invalid/a.zip\"\nsha256 = \"{sha}\"\nsignature = \"{sig}\"\n"
        );
        let c = ServerConfig::from_toml(&toml).unwrap();
        assert_eq!(c.release_index[0].signature.as_deref(), Some(sig.as_str()));
        meshlet_updater::verify_release_signature(
            &key.public_key(),
            meshlet_updater::ReleaseChannel::Stable,
            "0.2.0",
            "https://dl.example.invalid/a.zip",
            &sha,
            c.release_index[0].signature.as_deref().unwrap(),
        )
        .unwrap();

        // Malformed signature (valid base64 but wrong length) fails closed.
        let bad = toml.replace(&sig, "c2hvcnQ=");
        assert!(matches!(
            ServerConfig::from_toml(&bad).unwrap_err(),
            ConfigError::InvalidUpgrade(_)
        ));
    }

    #[test]
    fn release_index_platform_and_arch_are_optional_and_validated() {
        // Absent platform/arch = no preference (pre-platform configs keep working).
        let sha = "ab".repeat(32);
        let c = ServerConfig::from_toml(&format!(
            "[[release_index]]\nchannel = \"dev\"\nversion = \"0.3.0\"\nurl = \"https://dl.example.invalid/a\"\nsha256 = \"{sha}\"\n"
        ))
        .unwrap();
        assert_eq!(c.release_index[0].platform, None);
        assert_eq!(c.release_index[0].arch, None);

        // Present values are lowercased and preserved.
        let c = ServerConfig::from_toml(&format!(
            "[[release_index]]\nchannel = \"dev\"\nplatform = \"Windows\"\narch = \"X86_64\"\nversion = \"0.3.0\"\nurl = \"https://dl.example.invalid/a\"\nsha256 = \"{sha}\"\n"
        ))
        .unwrap();
        assert_eq!(c.release_index[0].platform.as_deref(), Some("windows"));
        assert_eq!(c.release_index[0].arch.as_deref(), Some("x86_64"));

        // Unknown platform/arch values fail closed like the other row fields.
        let err = ServerConfig::from_toml(&format!(
            "[[release_index]]\nchannel = \"dev\"\nplatform = \"macos\"\nversion = \"0.3.0\"\nurl = \"https://dl.example.invalid/a\"\nsha256 = \"{sha}\"\n"
        ))
        .unwrap_err();
        assert!(matches!(err, ConfigError::InvalidUpgrade(_)));
        assert!(err.to_string().contains("platform"));

        let err = ServerConfig::from_toml(&format!(
            "[[release_index]]\nchannel = \"dev\"\narch = \"riscv\"\nversion = \"0.3.0\"\nurl = \"https://dl.example.invalid/a\"\nsha256 = \"{sha}\"\n"
        ))
        .unwrap_err();
        assert!(matches!(err, ConfigError::InvalidUpgrade(_)));
        assert!(err.to_string().contains("arch"));
    }

    #[test]
    fn release_index_rejects_bad_channel_version_url_and_sha() {
        let base = |channel: &str, version: &str, url: &str, sha: &str| {
            format!(
                "[[release_index]]\nchannel = \"{channel}\"\nversion = \"{version}\"\nurl = \"{url}\"\nsha256 = \"{sha}\"\n"
            )
        };
        let sha = "a".repeat(64);
        let err = ServerConfig::from_toml(&base("beta", "0.2.0", "https://x.invalid/a", &sha))
            .unwrap_err();
        assert!(matches!(err, ConfigError::InvalidUpgrade(_)));
        assert!(err.to_string().contains("channel"));

        let err = ServerConfig::from_toml(&base(
            "stable",
            "not-a-version",
            "https://x.invalid/a",
            &sha,
        ))
        .unwrap_err();
        assert!(matches!(err, ConfigError::InvalidUpgrade(_)));
        assert!(err.to_string().contains("version"));

        let err = ServerConfig::from_toml(&base("stable", "0.2.0", "  ", &sha)).unwrap_err();
        assert!(matches!(err, ConfigError::InvalidUpgrade(_)));
        assert!(err.to_string().contains("url"));

        let short = "a".repeat(63);
        let err = ServerConfig::from_toml(&base("stable", "0.2.0", "https://x.invalid/a", &short))
            .unwrap_err();
        assert!(matches!(err, ConfigError::InvalidUpgrade(_)));
        assert!(err.to_string().contains("sha256"));

        let err = ServerConfig::from_toml(&base(
            "stable",
            "0.2.0",
            "https://x.invalid/a",
            &"g".repeat(64),
        ))
        .unwrap_err();
        assert!(matches!(err, ConfigError::InvalidUpgrade(_)));
    }
}
