//! Parsing and default-value tests for `AgentConfig` (the server-side ones are
//! inlined in server.rs).

use super::*;

#[test]
fn agent_config_validates_url_scheme() {
    let c = AgentConfig::from_toml("server_url = \"https://vps.example.com\"").unwrap();
    assert_eq!(c.server_url, "https://vps.example.com");

    let err = AgentConfig::from_toml("server_url = \"ftp://vps.example.com\"").unwrap_err();
    assert!(matches!(err, ConfigError::InvalidServerUrl(_)));

    // Defaults are usable.
    let d = AgentConfig::from_toml("").unwrap();
    assert_eq!(d, AgentConfig::default());
}

#[test]
fn cleartext_http_to_non_loopback_is_refused_without_opt_in() {
    // P0: bearer token / plans / heartbeats must not go out in the clear.
    let err = AgentConfig::from_toml("server_url = \"http://106.14.216.177:8080\"").unwrap_err();
    assert!(matches!(err, ConfigError::InsecureServerUrl(_)), "{err:?}");

    let err = AgentConfig::from_toml("server_url = \"http://vps.example.com\"").unwrap_err();
    assert!(matches!(err, ConfigError::InsecureServerUrl(_)), "{err:?}");

    // Explicit operator acknowledgement loads.
    let c = AgentConfig::from_toml(
        "server_url = \"http://106.14.216.177:8080\"\nallow_insecure_http = true",
    )
    .unwrap();
    assert_eq!(c.server_url, "http://106.14.216.177:8080");

    // https is unaffected by the flag either way.
    let c = AgentConfig::from_toml("server_url = \"https://vps.example.com\"").unwrap();
    assert_eq!(c.server_url, "https://vps.example.com");
}

#[test]
fn cleartext_loopback_stays_allowed() {
    // Local dev / test rigs keep working without the opt-in.
    for url in [
        "http://127.0.0.1",
        "http://127.0.0.1:8080",
        "http://localhost:8080",
        "http://[::1]:8080",
    ] {
        let c = AgentConfig::from_toml(&format!("server_url = \"{url}\""))
            .unwrap_or_else(|e| panic!("{url} should load: {e}"));
        assert_eq!(c.server_url, url);
    }

    // ...but a private-LAN literal is still non-loopback (10.x is not exempt).
    let err = AgentConfig::from_toml("server_url = \"http://192.168.1.10:8080\"").unwrap_err();
    assert!(matches!(err, ConfigError::InsecureServerUrl(_)), "{err:?}");
}

#[test]
fn agent_tray_integrations_default_off_and_parse_independently() {
    assert!(!AgentConfig::default().tray.notifications);
    assert!(!AgentConfig::default().tray.status_notifier_item);
    assert_eq!(
        AgentConfig::from_toml("").unwrap().tray,
        TrayConfig::default()
    );

    let config = AgentConfig::from_toml("[tray]\nnotifications = true\n").unwrap();
    assert!(config.tray.notifications);
    assert!(!config.tray.status_notifier_item);

    let config = AgentConfig::from_toml("[tray]\nstatus_notifier_item = true\n").unwrap();
    assert!(!config.tray.notifications);
    assert!(config.tray.status_notifier_item);
}

#[test]
fn agent_dataplane_defaults_off_and_parses_explicit_section() {
    // All off by default: the agent does not touch the kernel (§10.3 wiring is
    // a deterministically visible failure before it exists).
    let d = AgentConfig::default();
    assert!(!d.dataplane.enabled);
    assert_eq!(d.dataplane.interface, "wg0");
    assert_eq!(d.dataplane.private_key_file, None);
    assert_eq!(d.dataplane.hub_endpoint, None);
    assert_eq!(d.dataplane.poll_interval_secs, 30);

    let c = AgentConfig::from_toml(
        r#"
server_url = "https://vps.example.com"
device_token = "tok-abc"

[dataplane]
enabled = true
interface = "mesh0"
private_key_file = "/etc/meshlet/device.key"
hub_endpoint = "vps.example.com:51820"
poll_interval_secs = 10
"#,
    )
    .unwrap();
    assert_eq!(c.device_token.as_deref(), Some("tok-abc"));
    assert!(c.dataplane.enabled);
    assert_eq!(c.dataplane.interface, "mesh0");
    assert_eq!(
        c.dataplane.private_key_file.as_deref(),
        Some("/etc/meshlet/device.key")
    );
    assert_eq!(
        c.dataplane.hub_endpoint.as_deref(),
        Some("vps.example.com:51820")
    );
    assert_eq!(c.dataplane.poll_interval_secs, 10);

    let c = AgentConfig::from_toml("[upgrade]\nenabled = true\ncheck_interval_secs = 300").unwrap();
    assert!(c.upgrade.enabled);
    assert_eq!(c.upgrade.check_interval_secs, 300);

    let d = AgentConfig::from_toml("").unwrap();
    assert!(!d.upgrade.enabled);
    assert_eq!(d.upgrade.check_interval_secs, 86_400);
    assert_eq!(d.upgrade.channel, meshlet_updater::ReleaseChannel::Stable);
    assert_eq!(d.upgrade.index_url, None);

    // Only `enabled` set: the rest keep their defaults.
    let c = AgentConfig::from_toml("[dataplane]\nenabled = true").unwrap();
    assert!(c.dataplane.enabled);
    assert_eq!(c.dataplane.interface, "wg0");
    assert_eq!(c.dataplane.poll_interval_secs, 30);
}

#[test]
fn dataplane_hub_endpoints_splits_comma_and_dedups() {
    // Absent / empty -> empty table (the "no fallback" semantics are kept).
    assert_eq!(
        AgentConfig::default().dataplane.hub_endpoints(),
        Vec::<String>::new()
    );
    let d = AgentConfig::from_toml("[dataplane]\nenabled = true").unwrap();
    assert_eq!(d.dataplane.hub_endpoints(), Vec::<String>::new());

    // Single endpoint (the legacy spelling): one-element table, so the
    // failover decision degenerates to always picking that entry.
    let d = AgentConfig::from_toml(
        "[dataplane]\nenabled = true\nhub_endpoint = \"vps.example.com:51820\"",
    )
    .unwrap();
    assert_eq!(
        d.dataplane.hub_endpoints(),
        vec!["vps.example.com:51820".to_string()]
    );

    // Multiple endpoints (failover batch): comma separated, each item trimmed,
    // empty segments dropped, deduplicated, order preserved.
    let d = AgentConfig::from_toml(
        "[dataplane]\nenabled = true\nhub_endpoint = \" a:51820 , b:51821 , a:51820 , , c:51822 \"",
    )
    .unwrap();
    assert_eq!(
        d.dataplane.hub_endpoints(),
        vec![
            "a:51820".to_string(),
            "b:51821".to_string(),
            "c:51822".to_string()
        ]
    );

    // The raw field stays a verbatim single string (contract compatibility;
    // readers do not change because of multiple endpoints).
    let d =
        AgentConfig::from_toml("[dataplane]\nenabled = true\nhub_endpoint = \"a:51820,b:51821\"")
            .unwrap();
    assert_eq!(d.dataplane.hub_endpoint.as_deref(), Some("a:51820,b:51821"));
}

#[test]
fn agent_dataplane_tunnel_backend_defaults_service_and_parses() {
    // The default is `service` (unchanged behaviour); this picks the Windows
    // dataplane backend.
    assert_eq!(
        AgentConfig::default().dataplane.tunnel_backend,
        TunnelBackend::Service
    );
    assert_eq!(
        AgentConfig::from_toml("").unwrap().dataplane.tunnel_backend,
        TunnelBackend::Service
    );

    let c = AgentConfig::from_toml("[dataplane]\ntunnel_backend = \"nt\"").unwrap();
    assert_eq!(c.dataplane.tunnel_backend, TunnelBackend::Nt);

    let c = AgentConfig::from_toml("[dataplane]\ntunnel_backend = \"service\"").unwrap();
    assert_eq!(c.dataplane.tunnel_backend, TunnelBackend::Service);

    // An unknown value fails closed (never silently fall back to `service` on
    // a typo).
    let err = AgentConfig::from_toml("[dataplane]\ntunnel_backend = \"wireguard\"").unwrap_err();
    assert!(matches!(err, ConfigError::InvalidDataPlane(_)));
}

#[test]
fn agent_dataplane_tunnel_backend_mac_boringtun_round_trips() {
    // ③-C pin: "mac-boringtun" parses to MacBoringtun, and as_str -> parse are
    // inverse operations (round-trip); walk all three variants.
    let c = AgentConfig::from_toml("[dataplane]\ntunnel_backend = \"mac-boringtun\"").unwrap();
    assert_eq!(c.dataplane.tunnel_backend, TunnelBackend::MacBoringtun);

    for (variant, text) in [
        (TunnelBackend::Service, "service"),
        (TunnelBackend::Nt, "nt"),
        (TunnelBackend::MacBoringtun, "mac-boringtun"),
    ] {
        assert_eq!(variant.as_str(), text);
        let parsed = AgentConfig::from_toml(&format!("[dataplane]\ntunnel_backend = \"{text}\""))
            .unwrap()
            .dataplane
            .tunnel_backend;
        assert_eq!(parsed, variant, "round-trip {text}");
    }

    // Near-miss spelling fails closed (`mac_boringtun` with an underscore is
    // not a legal string).
    let err =
        AgentConfig::from_toml("[dataplane]\ntunnel_backend = \"mac_boringtun\"").unwrap_err();
    assert!(matches!(err, ConfigError::InvalidDataPlane(_)));
}

#[test]
fn agent_dataplane_rejects_empty_interface_and_zero_poll() {
    let err = AgentConfig::from_toml(
        r#"
[dataplane]
enabled = true
interface = "  "
"#,
    )
    .unwrap_err();
    assert!(matches!(err, ConfigError::InvalidDataPlane(_)));

    let err = AgentConfig::from_toml("[dataplane]\npoll_interval_secs = 0").unwrap_err();
    assert!(matches!(err, ConfigError::InvalidDataPlane(_)));

    let err = AgentConfig::from_toml("[upgrade]\ncheck_interval_secs = 0").unwrap_err();
    assert!(matches!(err, ConfigError::InvalidUpgrade(_)));
}

#[test]
fn upgrade_channel_parses_and_rejects_unknown_values() {
    // Explicit dev opt-in; stable stays the default (mesh nodes are infrastructure).
    let c = AgentConfig::from_toml("[upgrade]\nchannel = \"dev\"").unwrap();
    assert_eq!(c.upgrade.channel, meshlet_updater::ReleaseChannel::Dev);
    let c = AgentConfig::from_toml("[upgrade]\nchannel = \"stable\"").unwrap();
    assert_eq!(c.upgrade.channel, meshlet_updater::ReleaseChannel::Stable);

    let err = AgentConfig::from_toml("[upgrade]\nchannel = \"beta\"").unwrap_err();
    assert!(matches!(err, ConfigError::InvalidUpgrade(_)));
    let err = AgentConfig::from_toml("[upgrade]\nchannel = \"\"").unwrap_err();
    assert!(matches!(err, ConfigError::InvalidUpgrade(_)));
}

#[test]
fn upgrade_index_url_parses_and_blank_becomes_none() {
    let c = AgentConfig::from_toml(
        "[upgrade]\nindex_url = \"https://releases.example.invalid/meshlet/index.json\"",
    )
    .unwrap();
    assert_eq!(
        c.upgrade.index_url.as_deref(),
        Some("https://releases.example.invalid/meshlet/index.json")
    );
    // Blank / whitespace-only is treated as unset (legacy hub manifest face).
    let c = AgentConfig::from_toml("[upgrade]\nindex_url = \"   \"").unwrap();
    assert_eq!(c.upgrade.index_url, None);
    assert_eq!(AgentConfig::from_toml("").unwrap().upgrade.index_url, None);
}

#[test]
fn upgrade_proxy_parses_and_validates_scheme_and_host() {
    // The motivating case: a service account has no user-scope HTTPS_PROXY, so
    // the operator pins the update proxy in agent.toml.
    let c = AgentConfig::from_toml("[upgrade]\nproxy = \"http://127.0.0.1:7897\"").unwrap();
    assert_eq!(c.upgrade.proxy.as_deref(), Some("http://127.0.0.1:7897"));

    // Blank / absent = unset (env fallback in the downloader).
    let c = AgentConfig::from_toml("[upgrade]\nproxy = \"  \"").unwrap();
    assert_eq!(c.upgrade.proxy, None);
    assert_eq!(AgentConfig::from_toml("").unwrap().upgrade.proxy, None);

    // Only the scheme ureq 2.x (default features) can act on is accepted.
    let err = AgentConfig::from_toml("[upgrade]\nproxy = \"socks5://127.0.0.1:1080\"").unwrap_err();
    assert!(matches!(err, ConfigError::InvalidUpgrade(_)), "{err:?}");
    let err = AgentConfig::from_toml("[upgrade]\nproxy = \"ftp://proxy.example\"").unwrap_err();
    assert!(matches!(err, ConfigError::InvalidUpgrade(_)), "{err:?}");
    // A proxy URL must carry a host (ureq would otherwise fail at download time).
    let err = AgentConfig::from_toml("[upgrade]\nproxy = \"http://\"").unwrap_err();
    assert!(matches!(err, ConfigError::InvalidUpgrade(_)), "{err:?}");
}

#[test]
fn coexistence_config_parses_validates_and_defaults_to_yield() {
    use meshlet_domain::ProxyTunMode;
    // Omitted section: yield, no bypasses, inactive unless a proxy TUN is seen.
    let def = AgentConfig::from_toml("").unwrap();
    assert_eq!(
        def.dataplane.coexistence.proxy_tun_mode,
        ProxyTunMode::Yield
    );
    assert!(def.dataplane.coexistence.is_active());
    assert!(!def.dataplane.coexistence.has_custom_overrides());

    let cfg = AgentConfig::from_toml(
        r#"
[dataplane.coexistence]
proxy_tun_mode = "pin"
pin_interface = "Ethernet"
bypass_prefixes = ["10.10.0.0/16", "10.10.0.0/16"]
proxy_upstream_endpoints = ["198.51.100.10:443"]
"#,
    )
    .unwrap();
    let coex = &cfg.dataplane.coexistence;
    assert_eq!(coex.proxy_tun_mode, ProxyTunMode::Pin);
    assert_eq!(coex.pin_interface.as_deref(), Some("Ethernet"));
    assert_eq!(coex.bypass_prefixes.len(), 1, "duplicates deduplicated");
    assert_eq!(coex.proxy_upstream_endpoints, vec!["198.51.100.10:443"]);

    // Pin without pin_interface is refused at load time.
    assert!(AgentConfig::from_toml("[dataplane.coexistence]\nproxy_tun_mode = \"pin\"\n").is_err());
    // 0.0.0.0/0 cannot be a bypass prefix.
    assert!(
        AgentConfig::from_toml("[dataplane.coexistence]\nbypass_prefixes = [\"0.0.0.0/0\"]\n")
            .is_err()
    );
    // Malformed CIDR / unknown mode refused.
    assert!(AgentConfig::from_toml(
        "[dataplane.coexistence]\nbypass_prefixes = [\"not-a-cidr\"]\n"
    )
    .is_err());
    assert!(
        AgentConfig::from_toml("[dataplane.coexistence]\nproxy_tun_mode = \"hijack\"\n").is_err()
    );
}

#[test]
fn upgrade_release_public_key_and_signature_policy_validate() {
    // Default: auto policy, no configured key (embedded key empty in dev builds).
    let d = AgentConfig::from_toml("").unwrap().upgrade;
    assert_eq!(d.require_signature, None);
    assert_eq!(d.release_public_key, None);
    assert!(d.trusted_public_key().unwrap().is_none());

    // Valid key + require_signature = true resolves the trusted key.
    let key = meshlet_updater::ReleaseSigningKey::generate().public_key();
    let toml = format!(
        "[upgrade]\nenabled = true\nrelease_public_key = \"{}\"\nrequire_signature = true\n",
        key.to_hex()
    );
    let c = AgentConfig::from_toml(&toml).unwrap().upgrade;
    assert_eq!(c.require_signature, Some(true));
    assert_eq!(c.trusted_public_key().unwrap(), Some(key));

    // Invalid / non-point key fails closed at config load.
    for bad in ["abcd", &"00".repeat(32)] {
        let bad_toml = format!("[upgrade]\nrelease_public_key = \"{bad}\"\n");
        let err = AgentConfig::from_toml(&bad_toml).unwrap_err();
        assert!(
            matches!(err, crate::ConfigError::InvalidUpgrade(_)),
            "{err}"
        );
    }
}

#[test]
fn agent_direct_connect_defaults_on_and_parses_section() {
    // §12 P2P: a direct connection is the core goal; after batch ④ firewall
    // integration landed and the walk-through passed on two real machines, the
    // default flipped on. It is turned off only by an explicit
    // [dataplane.direct_connect] enabled = false.
    // The listen port defaults to 51820.
    let d = AgentConfig::default().dataplane.direct_connect;
    assert!(d.enabled);
    assert_eq!(d.listen_port, 51820);
    assert!(d.trusted_underlays.is_empty());
    assert!(!d.lan_discovery);
    assert_eq!(d.lan_discovery_port, 51821);
    // Without a [dataplane] section it is likewise on by default.
    assert!(
        AgentConfig::from_toml("")
            .unwrap()
            .dataplane
            .direct_connect
            .enabled
    );

    let c = AgentConfig::from_toml(
        r#"
[dataplane.direct_connect]
enabled = false
listen_port = 20000
"#,
    )
    .unwrap();
    assert!(!c.dataplane.direct_connect.enabled);
    assert_eq!(c.dataplane.direct_connect.listen_port, 20000);
}

#[test]
fn agent_direct_connect_parses_trusted_underlays_and_lan_discovery() {
    let c = AgentConfig::from_toml(
        r#"
[dataplane.direct_connect]
trusted_underlays = ["10.147.19.0/24", "100.64.0.0/10"]
lan_discovery = true
lan_discovery_port = 51829
"#,
    )
    .unwrap();
    let d = c.dataplane.direct_connect;
    assert_eq!(d.trusted_underlays.len(), 2);
    assert_eq!(d.trusted_underlays[0].to_string(), "10.147.19.0/24");
    assert!(d.lan_discovery);
    assert_eq!(d.lan_discovery_port, 51829);
}

#[test]
fn agent_direct_connect_parses_stun_servers() {
    // NET-STAB-11: literal ipv4:port entries ride through the config layer
    // untouched (validation happens at agent assembly, where a warn names any
    // non-literal entry it drops).
    let c = AgentConfig::from_toml(
        r#"
[dataplane.direct_connect]
stun_servers = ["203.0.113.1:3478", "198.51.100.9:3478"]
"#,
    )
    .unwrap();
    let d = c.dataplane.direct_connect;
    assert_eq!(
        d.stun_servers,
        vec![
            "203.0.113.1:3478".to_string(),
            "198.51.100.9:3478".to_string()
        ]
    );
    // default: empty (the agent never probes, slo.json carries no nat section)
    assert!(AgentConfig::default()
        .dataplane
        .direct_connect
        .stun_servers
        .is_empty());
}

#[test]
fn agent_direct_connect_rejects_invalid_underlay_cidr() {
    let err =
        AgentConfig::from_toml("[dataplane.direct_connect]\ntrusted_underlays = [\"not-a-cidr\"]")
            .unwrap_err();
    assert!(matches!(err, ConfigError::InvalidDataPlane(_)));
}

#[test]
fn agent_dataplane_parses_egress_active_backup() {
    // NET-STAB-09: the priority order rides through untouched (the first name
    // is the primary egress); unknown interface names are not a parse error —
    // they surface at runtime when the kernel reading has no such outlet.
    let c = AgentConfig::from_toml(
        r#"
[dataplane.egress]
active_backup = ["wan", "lte"]
"#,
    )
    .unwrap();
    assert_eq!(
        c.dataplane.egress.active_backup,
        vec!["wan".to_string(), "lte".to_string()]
    );
    // default: empty = feature off, the kernel's default routes untouched.
    assert!(AgentConfig::default()
        .dataplane
        .egress
        .active_backup
        .is_empty());
}

#[test]
fn agent_dataplane_rejects_duplicate_egress_names() {
    let err = AgentConfig::from_toml("[dataplane.egress]\nactive_backup = [\"wan\", \"wan\"]")
        .unwrap_err();
    assert!(matches!(err, ConfigError::InvalidDataPlane(_)));
}

#[test]
fn agent_dataplane_parses_egress_metered_subset() {
    // NET-STAB-09: the metered subset must name active_backup outlets; the
    // billing class rides through to the egress decision layer.
    let c = AgentConfig::from_toml(
        r#"
[dataplane.egress]
active_backup = ["wan", "lte"]
metered = ["lte"]
"#,
    )
    .unwrap();
    assert_eq!(c.dataplane.egress.metered, vec!["lte".to_string()]);
    // default: empty = no cost constraint (legacy selection semantics).
    assert!(AgentConfig::default().dataplane.egress.metered.is_empty());
}

#[test]
fn agent_dataplane_rejects_metered_names_outside_active_backup() {
    // A metered name that selects no outlet would silently un-constrain the
    // cost rule — a typo must fail loudly, not disable the billing class.
    let err = AgentConfig::from_toml(
        "[dataplane.egress]\nactive_backup = [\"wan\"]\nmetered = [\"ltt\"]",
    )
    .unwrap_err();
    assert!(matches!(err, ConfigError::InvalidDataPlane(_)));

    let err = AgentConfig::from_toml("[dataplane.egress]\nmetered = [\"wan\"]").unwrap_err();
    assert!(matches!(err, ConfigError::InvalidDataPlane(_)));

    let err = AgentConfig::from_toml(
        "[dataplane.egress]\nactive_backup = [\"wan\", \"lte\"]\nmetered = [\"lte\", \"lte\"]",
    )
    .unwrap_err();
    assert!(matches!(err, ConfigError::InvalidDataPlane(_)));
}

#[test]
fn agent_direct_connect_rejects_zero_port_and_unknown_key() {
    let err = AgentConfig::from_toml("[dataplane.direct_connect]\nlisten_port = 0").unwrap_err();
    assert!(matches!(err, ConfigError::InvalidDataPlane(_)));

    let err = AgentConfig::from_toml("[dataplane.direct_connect]\nbogus = 1").unwrap_err();
    assert!(matches!(err, ConfigError::Parse(_)));
}

#[test]
fn ssh_config_sync_defaults_off_and_requires_explicit_opt_in() {
    // Safety rule: writing the user's ~/.ssh is a sensitive surface, so it is
    // off everywhere by default -- nothing is written unless explicitly enabled.
    let d = AgentConfig::default().ssh_config_sync;
    assert!(!d.enabled);
    assert!(!d.manage_include);

    let none = AgentConfig::from_toml("").unwrap().ssh_config_sync;
    assert_eq!(none, SshConfigSyncConfig::OFF);

    let on = AgentConfig::from_toml(
        r#"
[ssh_config_sync]
enabled = true
manage_include = true
"#,
    )
    .unwrap()
    .ssh_config_sync;
    assert!(on.enabled);
    assert!(on.manage_include);

    // `manage_include` can be enabled on its own (it then only takes care of
    // the Include lines).
    let partial = AgentConfig::from_toml("[ssh_config_sync]\nenabled = true")
        .unwrap()
        .ssh_config_sync;
    assert!(partial.enabled);
    assert!(!partial.manage_include);

    let err = AgentConfig::from_toml("[ssh_config_sync]\nbogus = 1").unwrap_err();
    assert!(matches!(err, ConfigError::Parse(_)));
}

#[test]
fn ssh_config_sync_target_homes_parses_and_defaults_to_empty() {
    // Default / empty array = the legacy single-home semantics (only the home of
    // the account running the agent is written).
    let none = AgentConfig::from_toml("").unwrap().ssh_config_sync;
    assert!(none.target_homes.is_empty());
    let empty = AgentConfig::from_toml("[ssh_config_sync]\ntarget_homes = []")
        .unwrap()
        .ssh_config_sync;
    assert!(empty.target_homes.is_empty());

    let homes = AgentConfig::from_toml(
        r#"
[ssh_config_sync]
enabled = true
target_homes = ["/home/cui", "  ", "/root"]
"#,
    )
    .unwrap()
    .ssh_config_sync;
    assert_eq!(
        homes.target_homes,
        vec![
            std::path::PathBuf::from("/home/cui"),
            std::path::PathBuf::from("/root")
        ]
    );
}

#[test]
fn mcp_defaults_off_and_requires_explicit_opt_in() {
    // Safety rule: the listening surface is off by default -- nothing listens
    // unless explicitly enabled (2026-11-08).
    let d = AgentConfig::default().mcp;
    assert!(!d.enabled);
    assert_eq!(d.port, 0);

    let none = AgentConfig::from_toml("").unwrap().mcp;
    assert_eq!(none, McpConfig::default());

    let on = AgentConfig::from_toml("[mcp]\nenabled = true\nport = 8765\n")
        .unwrap()
        .mcp;
    assert!(on.enabled);
    assert_eq!(on.port, 8765);

    // Only `enabled` set: the port defaults to 0 (random, handed over via
    // mcp.json).
    let rand = AgentConfig::from_toml("[mcp]\nenabled = true").unwrap().mcp;
    assert!(rand.enabled);
    assert_eq!(rand.port, 0);

    let err = AgentConfig::from_toml("[mcp]\nbogus = 1").unwrap_err();
    assert!(matches!(err, ConfigError::Parse(_)));
}

#[test]
fn agent_probe_defaults_on_5s_and_parses_section() {
    // SEL-001: on by default -- direct_connect is on by default (98c75fe) and
    // the probe is its safety net (SEL-003's degrade-and-return-to-hub only
    // consumes a probe window; probe off = a degraded direct path pinned to a
    // black hole for good, the 2026-11-13 imac<->work5 incident on real
    // hardware). Interval 5s (task spec), window 20.
    let d = AgentConfig::default().dataplane.probe;
    assert!(d.enabled);
    assert_eq!(d.interval_secs, 5);
    assert_eq!(d.window, 20);
    // SEL-002 hysteresis defaults: 3 consecutive samples, 30% margin.
    assert_eq!(d.switch_required, 3);
    assert_eq!(d.switch_margin, 0.30);
    // SEL-003 recovery gate default: switch back only after 3 healthy rounds.
    assert_eq!(d.recovery_required, 3);
    // SEL-003 latency-degradation threshold default: a window RTT median of
    // >=800ms counts as degraded (blind band below the 1000ms probe timeout;
    // on real hardware 2026-11-13 a 1715ms probe_ok pinned the direct path).
    assert_eq!(d.degrade_rtt_ms, 800);
    // SEL-003 packet-loss spike threshold default: 20% (narrowed on 2026-11-17
    // from 50% -- a 49%-loss path passed as "healthy" under the old threshold;
    // measured ping showed a degraded path flipping between three states).
    assert_eq!(d.loss_spike, 0.20);
    // Scheme 1 defaults: switch cooldown interval×required×2 = 30s (within the
    // 60s cap), young-window exemption floor 4.
    assert_eq!(d.switch_cooldown_secs, 30);
    assert_eq!(d.degrade_min_samples, 4);
    // Without a [dataplane] section the defaults apply too.
    let d = AgentConfig::from_toml("").unwrap().dataplane.probe;
    assert!(d.enabled);
    assert_eq!(d.interval_secs, 5);
    assert_eq!(d.switch_required, 3);
    assert_eq!(d.switch_margin, 0.30);
    assert_eq!(d.recovery_required, 3);
    assert_eq!(d.degrade_rtt_ms, 800);
    assert_eq!(d.loss_spike, 0.20);
    assert_eq!(d.switch_cooldown_secs, 30);
    assert_eq!(d.degrade_min_samples, 4);

    let c = AgentConfig::from_toml(
        r#"
[dataplane.probe]
enabled = true
interval_secs = 2
window = 8
switch_required = 5
switch_margin_percent = 40
recovery_required = 4
degrade_rtt_ms = 500
loss_spike_percent = 30
"#,
    )
    .unwrap();
    assert!(c.dataplane.probe.enabled);
    assert_eq!(c.dataplane.probe.interval_secs, 2);
    assert_eq!(c.dataplane.probe.window, 8);
    assert_eq!(c.dataplane.probe.switch_required, 5);
    assert_eq!(c.dataplane.probe.switch_margin, 0.40);
    assert_eq!(c.dataplane.probe.recovery_required, 4);
    assert_eq!(c.dataplane.probe.degrade_rtt_ms, 500);
    assert_eq!(c.dataplane.probe.loss_spike, 0.30);
    // Cooldown default = interval×required×2 = 2×5×2 = 20 (not clamped, still
    // under the 60 cap).
    assert_eq!(c.dataplane.probe.switch_cooldown_secs, 20);
    assert_eq!(c.dataplane.probe.degrade_min_samples, 4);

    // An explicit cooldown / young-window exemption parses as usual; the
    // cooldown default is clamped to 60 when it exceeds the cap.
    let c = AgentConfig::from_toml(
        r#"
[dataplane.probe]
interval_secs = 60
switch_required = 10
switch_cooldown_secs = 45
degrade_min_samples = 6
"#,
    )
    .unwrap();
    assert_eq!(c.dataplane.probe.switch_cooldown_secs, 45);
    assert_eq!(c.dataplane.probe.degrade_min_samples, 6);
    let c = AgentConfig::from_toml(
        r#"
[dataplane.probe]
interval_secs = 60
switch_required = 10
"#,
    )
    .unwrap();
    assert_eq!(c.dataplane.probe.switch_cooldown_secs, 60, "clamped to cap");
}

#[test]
fn agent_probe_rejects_zero_interval_and_window() {
    let err = AgentConfig::from_toml("[dataplane.probe]\ninterval_secs = 0").unwrap_err();
    assert!(matches!(err, ConfigError::InvalidDataPlane(_)));

    let err = AgentConfig::from_toml("[dataplane.probe]\nwindow = 0").unwrap_err();
    assert!(matches!(err, ConfigError::InvalidDataPlane(_)));

    let err = AgentConfig::from_toml("[dataplane.probe]\nswitch_required = 0").unwrap_err();
    assert!(matches!(err, ConfigError::InvalidDataPlane(_)));

    let err = AgentConfig::from_toml("[dataplane.probe]\nswitch_margin_percent = 101").unwrap_err();
    assert!(matches!(err, ConfigError::InvalidDataPlane(_)));

    let err = AgentConfig::from_toml("[dataplane.probe]\nrecovery_required = 0").unwrap_err();
    assert!(matches!(err, ConfigError::InvalidDataPlane(_)));

    let err = AgentConfig::from_toml("[dataplane.probe]\ndegrade_rtt_ms = 0").unwrap_err();
    assert!(matches!(err, ConfigError::InvalidDataPlane(_)));

    let err = AgentConfig::from_toml("[dataplane.probe]\nloss_spike_percent = 101").unwrap_err();
    assert!(matches!(err, ConfigError::InvalidDataPlane(_)));

    // Scheme 1: cooldown cap is 60s (a longer one delays real failover); the
    // young-window exemption is >=1 and <= window.
    let err = AgentConfig::from_toml("[dataplane.probe]\nswitch_cooldown_secs = 61").unwrap_err();
    assert!(matches!(err, ConfigError::InvalidDataPlane(_)));

    let err = AgentConfig::from_toml("[dataplane.probe]\ndegrade_min_samples = 0").unwrap_err();
    assert!(matches!(err, ConfigError::InvalidDataPlane(_)));

    let err = AgentConfig::from_toml("[dataplane.probe]\nwindow = 8\ndegrade_min_samples = 9")
        .unwrap_err();
    assert!(matches!(err, ConfigError::InvalidDataPlane(_)));

    let err = AgentConfig::from_toml("[dataplane.probe]\nbogus = 1").unwrap_err();
    assert!(matches!(err, ConfigError::Parse(_)));
}

#[test]
fn agent_backoff_defaults_and_parses_explicit_section() {
    // FLIP-002 defaults: 30s base / 15min cap / cleared after 3 consecutive
    // healthy rounds (per the task spec; confirmations matches the SEL-003
    // RecoveryGate value).
    let d = AgentConfig::from_toml("[dataplane]\nenabled = true").unwrap();
    assert_eq!(d.dataplane.backoff.backoff_base_ms, 30_000);
    assert_eq!(d.dataplane.backoff.backoff_cap_ms, 900_000);
    assert_eq!(d.dataplane.backoff.recovery_confirmations, 3);

    let c = AgentConfig::from_toml(
        r#"
[dataplane]
[dataplane.backoff]
backoff_base_ms = 60_000
backoff_cap_ms = 600_000
recovery_confirmations = 5
"#,
    )
    .unwrap();
    assert_eq!(c.dataplane.backoff.backoff_base_ms, 60_000);
    assert_eq!(c.dataplane.backoff.backoff_cap_ms, 600_000);
    assert_eq!(c.dataplane.backoff.recovery_confirmations, 5);

    // Giving just one value: the rest keep their defaults.
    let c = AgentConfig::from_toml("[dataplane]\n[dataplane.backoff]\nbackoff_base_ms = 45_000")
        .unwrap();
    assert_eq!(c.dataplane.backoff.backoff_base_ms, 45_000);
    assert_eq!(c.dataplane.backoff.backoff_cap_ms, 900_000);
    assert_eq!(c.dataplane.backoff.recovery_confirmations, 3);
}

#[test]
fn agent_backoff_rejects_zero_base_and_cap_below_base() {
    let err = AgentConfig::from_toml("[dataplane]\n[dataplane.backoff]\nbackoff_base_ms = 0")
        .unwrap_err();
    assert!(matches!(err, ConfigError::InvalidDataPlane(_)));

    let err = AgentConfig::from_toml(
        "[dataplane]\n[dataplane.backoff]\nbackoff_base_ms = 600_000\nbackoff_cap_ms = 30_000",
    )
    .unwrap_err();
    assert!(matches!(err, ConfigError::InvalidDataPlane(_)));

    let err =
        AgentConfig::from_toml("[dataplane]\n[dataplane.backoff]\nrecovery_confirmations = 0")
            .unwrap_err();
    assert!(matches!(err, ConfigError::InvalidDataPlane(_)));
}

#[test]
fn dataplane_transport_defaults_off_and_validates_ws_path() {
    let default_cfg = AgentConfig::from_toml("server_url = \"https://cp.example.com\"").unwrap();
    assert!(!default_cfg.dataplane.transport.enabled);
    assert_eq!(
        default_cfg.dataplane.transport.ws_path,
        "/meshlet-transport"
    );

    let cfg = AgentConfig::from_toml(
        "server_url = \"https://cp.example.com\"\n\
         [dataplane.transport]\nenabled = true\nserver_name = \"relay.example.com\"\n\
         pinned_cert_file = \"/etc/meshlet/relay.crt\"\nws_path = \"custom/ws\"",
    )
    .unwrap();
    assert!(cfg.dataplane.transport.enabled);
    assert_eq!(
        cfg.dataplane.transport.server_name.as_deref(),
        Some("relay.example.com")
    );
    assert_eq!(cfg.dataplane.transport.ws_path, "/custom/ws");

    assert!(AgentConfig::from_toml(
        "[dataplane.transport]\nenabled = true\nws_path = \"/bad path\""
    )
    .is_err());
}

#[test]
fn services_default_to_disabled_ssh_and_rdp() {
    let cfg = AgentConfig::from_toml("").unwrap();
    assert_eq!(cfg.services.publish.len(), 2);
    assert_eq!(cfg.services.publish[0].name, "SSH");
    assert_eq!(cfg.services.publish[0].port, 22);
    assert_eq!(cfg.services.publish[0].launch, "ssh");
    assert!(!cfg.services.publish[0].enabled);
    assert_eq!(cfg.services.publish[1].name, "RDP");
    assert_eq!(cfg.services.publish[1].port, 3389);
    assert_eq!(cfg.services.publish[1].launch, "rdp");
    assert!(!cfg.services.publish[1].enabled);
}

#[test]
fn services_publish_array_parses_allow_ips_and_launch() {
    let cfg = AgentConfig::from_toml(
        "server_url = \"https://cp.example.com\"\n\
         [[services.publish]]\n\
         name = \"SSH\"\nport = 22\nprotocol = \"tcp\"\nlaunch = \"ssh\"\n\
         enabled = true\nallow_ips = [\"10.240.0.7\", \"10.240.0.0/16\"]\n\
         [[services.publish]]\n\
         name = \"Gitea\"\nport = 3000\nlaunch = \"http\"\nenabled = false\n",
    )
    .unwrap();
    assert_eq!(cfg.services.publish.len(), 2);
    assert_eq!(cfg.services.publish[0].name, "SSH");
    assert!(cfg.services.publish[0].enabled);
    assert_eq!(
        cfg.services.publish[0].allow_ips,
        vec!["10.240.0.7", "10.240.0.0/16"]
    );
    assert_eq!(cfg.services.publish[1].protocol, "tcp");
    assert_eq!(cfg.services.publish[1].launch, "http");
    assert!(cfg.services.publish[1].allow_ips.is_empty());
}

#[test]
fn services_reject_invalid_entries() {
    let invalid = [
        "[[services.publish]]\nname = \"\"\nport = 22",
        "[[services.publish]]\nname = \"SSH\"\nport = 0",
        "[[services.publish]]\nname = \"SSH\"\nport = 22\nprotocol = \"udp\"",
        "[[services.publish]]\nname = \"SSH\"\nport = 22\nlaunch = \"exec\"",
    ];
    for toml in invalid {
        let err = AgentConfig::from_toml(toml).unwrap_err();
        assert!(
            matches!(err, ConfigError::InvalidServices(_)),
            "{toml}: {err}"
        );
    }
}
