//! NET-DIAG-2 connectivity probes: gateway / public / DNS, the three legs
//! that locate a fault **layer** (local link → upstream egress → resolver).
//!
//! Collection is separated from verdicts ([meshlet_netdriver::netcheck]):
//! this module only fills [ProbeOutcomes]; every leg that cannot run stays
//! `None` — a missing ping binary is "not probed", never "probed and fine"
//! (§7.5).
//!
//! The gateway target comes from the first **physical** default route
//! ([meshlet_netdriver::physical_default_route], the #86 discipline): virtual
//! overlays ride a physical uplink and must never be probed as the uplink.
//!
//! Probes are sequential and cheap (≤1.5 s per ping, worst case ~3 s total);
//! this is the CLI `meshlet agent netcheck` path — the agent heartbeat runs
//! the verdict without probing to stay fast.

use std::net::ToSocketAddrs;

use meshlet_netdriver::{physical_default_route, NetworkDiagnostics, ProbeOutcomes};

/// Public probe target: an anycast public resolver address (always up, not
/// DNS-dependent — it tests raw egress).
pub const PUBLIC_PROBE_TARGET: &str = "223.5.5.5";

/// DNS probe target: resolved through the **system** resolver, so it tests
/// the machine's DNS configuration end to end.
pub const DNS_PROBE_TARGET: &str = "www.baidu.com";

/// Per-ping timeout (milliseconds). One ICMP round to a LAN gateway or an
/// anycast resolver should answer well within this even on a marginal link.
pub const PING_TIMEOUT_MS: u32 = 1500;

/// Probe all three legs against the diagnostics snapshot. Read-only IO
/// (two `ping` invocations + one system-resolver lookup).
pub fn probe_connectivity(diag: &NetworkDiagnostics) -> ProbeOutcomes {
    let gateway = diag
        .link
        .as_ref()
        .and_then(physical_default_route)
        .map(|route| route.via.clone());
    let gateway_ok = gateway.as_deref().and_then(ping_host);
    let public_ok = ping_host(PUBLIC_PROBE_TARGET);
    let dns_ok = system_resolves(DNS_PROBE_TARGET);
    ProbeOutcomes {
        gateway,
        gateway_ok,
        // The target is known even when the probe itself failed to run — the
        // outcome carries what was *attempted*; the verdict carries what is
        // *proven*.
        public_target: Some(PUBLIC_PROBE_TARGET.to_string()),
        public_ok,
        dns_target: Some(DNS_PROBE_TARGET.to_string()),
        dns_ok,
    }
}

/// One ICMP echo, `Some(true)` = a reply arrived within the timeout,
/// `Some(false)` = timed out / unreachable, `None` = the probe could not run
/// (no ping binary / spawn failure / no IPv4 stack).
#[cfg(target_os = "windows")]
pub fn ping_host(target: &str) -> Option<bool> {
    // Windows runs the echo in process (batch 4): resolve the target the way
    // ping.exe would (an IP literal parses directly, a name goes through the
    // system resolver), then one `IcmpSendEcho` with the platform timeout.
    let addr: std::net::IpAddr = match target.parse() {
        Ok(addr) => addr,
        Err(_) => (target, 0u16).to_socket_addrs().ok()?.next()?.ip(),
    };
    let std::net::IpAddr::V4(target) = addr else {
        return None;
    };
    Some(crate::windows_icmp::echo(target, PING_TIMEOUT_MS)?.is_reply())
}

#[cfg(not(target_os = "windows"))]
pub fn ping_host(target: &str) -> Option<bool> {
    let mut command = ping_command(target)?;
    crate::windows_console::NoWindowCommand::no_window(&mut command);
    let output = command.output().ok()?;
    Some(output.status.success())
}

/// The platform ping invocation. Linux: `ping -c 1 -W <s> <target>`.
/// macOS: `ping -c 1 -W <ms> <target>` (its `-W` is milliseconds, unlike
/// Linux). Windows uses the in-process echo above; unknown platforms return
/// `None` (not probed, honestly).
#[cfg(not(target_os = "windows"))]
fn ping_command(target: &str) -> Option<std::process::Command> {
    #[cfg(target_os = "linux")]
    {
        let mut command = std::process::Command::new("ping");
        command.args(["-c", "1", "-W", "1"]).arg(target);
        Some(command)
    }
    #[cfg(target_os = "macos")]
    {
        let mut command = std::process::Command::new("ping");
        command
            .args(["-c", "1", "-W", &PING_TIMEOUT_MS.to_string()])
            .arg(target);
        Some(command)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = target;
        None
    }
}

/// Resolve a hostname through the **system** resolver (the machine's real DNS
/// configuration, not a hardcoded server): `Some(true)` = resolved,
/// `Some(false)` = resolution failed, `None` = never (this leg always runs).
fn system_resolves(host: &str) -> Option<bool> {
    // Port 443 is irrelevant to the resolver; any port forces an A lookup.
    Some((host, 443u16).to_socket_addrs().is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The probe targets follow the CN convention (anycast resolver +
    /// a domain resolved through the system resolver, not hardcoded IPs).
    #[test]
    fn targets_are_stable_contract_fields() {
        assert_eq!(PUBLIC_PROBE_TARGET, "223.5.5.5");
        assert_eq!(DNS_PROBE_TARGET, "www.baidu.com");
    }

    /// A snapshot without a physical default route leaves the gateway leg
    /// `None` (not probed) while the other two still run.
    #[test]
    fn gateway_leg_skipped_without_physical_route() {
        let diag = NetworkDiagnostics::default();
        let outcomes = probe_connectivity(&diag);
        assert_eq!(outcomes.gateway, None);
        assert_eq!(outcomes.gateway_ok, None);
        // Public/DNS targets are always recorded as attempted.
        assert_eq!(outcomes.public_target.as_deref(), Some(PUBLIC_PROBE_TARGET));
        assert_eq!(outcomes.dns_target.as_deref(), Some(DNS_PROBE_TARGET));
        // Whatever the machine's real state, the legs produced *a* verdict —
        // they must never be silently left None.
        assert!(outcomes.public_ok.is_some(), "public ping must run");
        assert!(outcomes.dns_ok.is_some(), "DNS lookup must run");
    }

    /// The DNS leg resolves through the system resolver: on a working
    /// machine it answers `Some(true)`; the point of the test is that the
    /// leg always yields a verdict, never None.
    #[test]
    fn dns_leg_always_yields_a_verdict() {
        assert!(system_resolves(DNS_PROBE_TARGET).is_some());
    }
}
