//! Proxy-TUN coexistence policy (Clash / mihomo / sing-box × full-tunnel &
//! egress active-backup; ADR-015 deferred split-tunnel bypass list).
//!
//! Pure types and validation — no IO, no kernel reads:
//! - **Yield** (`yield`, default): meshlet never fights a userspace proxy TUN.
//!   Proxy-TUN adapters are excluded from egress active-backup candidates and
//!   are **never** re-weighted/parked by the route executor, and physical pins
//!   always ride a real physical uplink rather than the proxy adapter.
//! - **Pin** (`pin`): the operator pins meshlet's physical egress (and full-
//!   tunnel pins) to one named physical NIC (`pin_interface`), regardless of a
//!   proxy's auto-route default takeover; proxy-TUN adapters stay untouched.
//! - **Off** (`off`): legacy behaviour — every default route is a candidate
//!   and unnamed routes are parked at 1000+.
//!
//! Host-local split-tunnel facts (`bypass_prefixes`, `proxy_upstream_endpoints`)
//! live in the agent's `[dataplane.coexistence]` config (the same footing as
//! `hub_endpoint` and `/etc/resolv.conf`, never pushed by the server).

use serde::{Deserialize, Serialize};

use crate::cidr::Ipv4Cidr;

/// Clash / mihomo / sing-box `fake-ip` default pool (RFC 2544 benchmarking
/// block `198.18.0.0/15`). Packets to fake IPs **must** enter the proxy TUN —
/// pinning any of this block onto the physical egress black-holes every
/// fake-ip connection, so it is always excluded from physical pins/bypasses.
pub const PROXY_FAKE_IP_PREFIX: &str = "198.18.0.0/15";

/// Coexistence stance toward userspace proxy-TUN adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyTunMode {
    /// Yield to the proxy: exclude & protect proxy-TUN adapters (default).
    #[default]
    Yield,
    /// Pin meshlet's physical egress to `pin_interface`; protect proxy TUNs.
    Pin,
    /// Legacy behaviour: no proxy-TUN special handling.
    Off,
}

impl ProxyTunMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ProxyTunMode::Yield => "yield",
            ProxyTunMode::Pin => "pin",
            ProxyTunMode::Off => "off",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "yield" => Some(ProxyTunMode::Yield),
            "pin" => Some(ProxyTunMode::Pin),
            "off" => Some(ProxyTunMode::Off),
            _ => None,
        }
    }
}

/// Agent-local coexistence policy (`[dataplane.coexistence]`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CoexistencePolicy {
    pub proxy_tun_mode: ProxyTunMode,
    /// Required in `Pin` mode: the physical NIC meshlet's egress and pins use.
    pub pin_interface: Option<String>,
    /// Extra split-tunnel prefixes routed via the physical egress when
    /// `full_tunnel` is on (e.g. a corporate intranet reachable via the LAN
    /// router). Never includes the meshlet overlay, local connected subnets,
    /// or the proxy fake-ip pool (filtered at plan time).
    pub bypass_prefixes: Vec<Ipv4Cidr>,
    /// Upstream proxy server endpoints (`ipv4:port` or bare IPv4) used by the
    /// local proxy client; pinned as `/32` via the physical egress under
    /// `full_tunnel` so the proxy's own outbound leg is never captured by
    /// meshlet's `/0` (which would form a routing loop / kill the proxy).
    pub proxy_upstream_endpoints: Vec<String>,
    /// Runtime-observed interface names the route executor must never
    /// re-weight or park (populated by the agent from the live proxy-TUN
    /// scan; empty in `Off` mode).
    pub protected_interfaces: Vec<String>,
}

impl CoexistencePolicy {
    pub fn fake_ip_prefix() -> Ipv4Cidr {
        PROXY_FAKE_IP_PREFIX.parse().expect("static valid CIDR")
    }

    /// Whether the route executor must leave `interface`'s metric untouched.
    pub fn is_protected(&self, interface: &str) -> bool {
        self.proxy_tun_mode != ProxyTunMode::Off
            && self
                .protected_interfaces
                .iter()
                .any(|p| p.eq_ignore_ascii_case(interface))
    }

    /// Validate static config invariants at load time.
    pub fn validate(&self) -> Result<(), String> {
        if self.proxy_tun_mode == ProxyTunMode::Pin {
            let pin = self
                .pin_interface
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    "dataplane.coexistence.proxy_tun_mode = \"pin\" requires pin_interface"
                        .to_string()
                })?;
            if pin.chars().any(char::is_whitespace) {
                return Err(format!(
                    "dataplane.coexistence.pin_interface {pin:?} must not contain whitespace"
                ));
            }
            if self.is_protected(pin) {
                return Err(format!(
                    "dataplane.coexistence.pin_interface {pin:?} is a protected proxy-TUN interface"
                ));
            }
        }
        for prefix in &self.bypass_prefixes {
            if prefix.prefix_len() == 0 {
                return Err(
                    "dataplane.coexistence.bypass_prefixes must not contain 0.0.0.0/0 (that is the full-tunnel default itself)"
                        .to_string(),
                );
            }
        }
        Ok(())
    }

    /// Whether proxy-TUN protection is enabled (`yield` or `pin`; the default
    /// `yield` protects detected proxy TUNs while leaving proxy-free hosts
    /// byte-identical).
    pub fn is_active(&self) -> bool {
        self.proxy_tun_mode != ProxyTunMode::Off
    }

    /// Whether the operator configured any explicit override (pin interface,
    /// extra bypass prefixes or proxy upstream endpoints) beyond the defaults.
    pub fn has_custom_overrides(&self) -> bool {
        self.pin_interface.is_some()
            || !self.bypass_prefixes.is_empty()
            || !self.proxy_upstream_endpoints.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_roundtrip_and_default_is_yield() {
        assert_eq!(ProxyTunMode::default(), ProxyTunMode::Yield);
        for m in [ProxyTunMode::Yield, ProxyTunMode::Pin, ProxyTunMode::Off] {
            assert_eq!(ProxyTunMode::parse(m.as_str()), Some(m));
        }
        assert_eq!(ProxyTunMode::parse("bogus"), None);
        assert!(CoexistencePolicy::default().is_active());
        assert!(!CoexistencePolicy::default().has_custom_overrides());
    }

    #[test]
    fn pin_mode_requires_a_non_protected_physical_interface() {
        let mut p = CoexistencePolicy {
            proxy_tun_mode: ProxyTunMode::Pin,
            ..Default::default()
        };
        assert!(p.validate().is_err());
        p.pin_interface = Some("Meta Tunnel".into());
        p.protected_interfaces = vec!["meta tunnel".into()];
        assert!(p.validate().is_err(), "case-insensitive protected check");
        p.pin_interface = Some("eth0".into());
        assert!(p.validate().is_ok());
    }

    #[test]
    fn default_route_cannot_be_a_bypass_prefix() {
        let p = CoexistencePolicy {
            bypass_prefixes: vec!["0.0.0.0/0".parse().unwrap()],
            ..Default::default()
        };
        assert!(p.validate().is_err());
        let ok = CoexistencePolicy {
            bypass_prefixes: vec!["10.10.0.0/16".parse().unwrap()],
            ..Default::default()
        };
        assert!(ok.validate().is_ok());
        assert!(ok.is_active());
    }

    #[test]
    fn fake_ip_prefix_is_the_clash_benchmark_block() {
        let fake = CoexistencePolicy::fake_ip_prefix();
        assert!(fake.contains("198.18.0.1".parse().unwrap()));
        assert!(fake.contains("198.19.255.254".parse().unwrap()));
        assert!(!fake.contains("198.20.0.1".parse().unwrap()));
    }
}
