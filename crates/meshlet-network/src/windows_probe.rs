//! SEL-001 Windows probe transport (P0, wired 2026-11-13): the measured ICMP
//! echo RTT (milliseconds).
//!
//! Previously [`crate::probe::default_transport`] returned `None` on every
//! non-Linux system (recorded as packet loss), and all three primary machines
//! are Windows — SEL-001 probing / SEL-002 switching were completely blind on
//! the primary platform.
//!
//! The sampling window is aligned with Linux's
//! [`crate::linux::run_ping_rtt`]: a single echo with a 1s wait; probing is a
//! frequent lightweight operation, and a diagnostic-grade long wait would slow
//! the probe thread.
//!
//! Since batch 4 the echo itself is an in-process `IcmpSendEcho`
//! ([crate::windows_icmp]) — no `ping.exe` child process, and no localized
//! reply text to decode or parse (a zh-CN machine prints `来自 … 的回复`, an
//! en-US one `Reply from …`; both parsers left with the text they parsed).
//! The contract is unchanged: only a reply RTT counts as a successful probe;
//! timeout / unreachable / an API failure are all `None` —
//! [`crate::probe::probe_round`] records a packet loss and never pretends a
//! probe succeeded.
//!
//! Real-machine acceptance (a walkthrough of the RTT readings on a real
//! Windows) awaits seat R-05.

#[cfg(target_os = "windows")]
use std::net::Ipv4Addr;

/// SEL-001 probe transport (the Windows execution layer): one ICMP echo
/// measures the RTT (milliseconds). The sampling window is aligned with
/// Linux's [`crate::linux::run_ping_rtt`] (`ping -c 1 -W 1`): a single echo,
/// 1s wait.
///
/// `None` when the ICMP API cannot be opened (no IPv4 stack) or no reply
/// arrived — recorded as packet loss, never pretending a probe succeeded.
#[cfg(target_os = "windows")]
pub fn run_ping_rtt(target: Ipv4Addr) -> Option<u128> {
    crate::windows_icmp::echo(target, 1000)?
        .rtt()
        .map(u128::from)
}
