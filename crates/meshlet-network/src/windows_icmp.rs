//! In-process ICMP echo for the Windows probe paths (batch 4).
//!
//! `IcmpSendEcho` / `IcmpSendEcho2Ex` from `iphlpapi.dll` replace the
//! `ping.exe` child process: no console window, no localized output to decode
//! (a zh-CN machine prints `来自 … 的回复` and an en-US one `Reply from …` —
//! the RTT used to be parsed out of either), and the reading comes back as a
//! number instead of text.
//!
//! Outcomes preserve the old ping.exe contract:
//!
//! - a stored reply with `IP_SUCCESS` → [`Echo::Reply`] with the round-trip
//!   time in milliseconds;
//! - timeout / unreachable / (Don't-Fragment set) packet too big →
//!   [`Echo::NoReply`]; ping.exe's exit code varies by version, so the old
//!   code only ever counted a *parsed reply*, never an exit code, and this
//!   keeps that rule;
//! - `IcmpCreateFile` failure (no IPv4 stack) → `None`: the probe could not
//!   run at all, which callers record as "not probed" rather than a loss.
//!
//! The source-pinned variant (`ping -S <interface-ip> <gateway>`, the egress
//! outlet probe) uses `IcmpSendEcho2Ex`, whose `sourceaddress` pins the probe
//! to one interface — an outlet is then judged on its own path, not on
//! whatever the kernel currently prefers.

use std::net::Ipv4Addr;

/// Outcome of a single echo attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Echo {
    /// A reply arrived within the timeout: round-trip time in milliseconds.
    Reply(u32),
    /// No reply: timeout, unreachable, or — with the Don't-Fragment bit set —
    /// a packet too big for the path.
    NoReply,
}

impl Echo {
    /// The round-trip time when a reply arrived.
    pub fn rtt(self) -> Option<u32> {
        match self {
            Echo::Reply(milliseconds) => Some(milliseconds),
            Echo::NoReply => None,
        }
    }

    /// Whether a reply arrived — the old ping.exe "exit 0" rule.
    pub fn is_reply(self) -> bool {
        matches!(self, Echo::Reply(_))
    }
}

/// Default data size of a plain echo: ping.exe's default (32 bytes).
const DEFAULT_PAYLOAD: usize = 32;
/// Windows' default IP TTL (`DefaultTTL` registry default, 128) — what
/// ping.exe puts on the wire without `-i`; the DF probe passes it explicitly
/// because a non-null option struct must carry a TTL.
const DEFAULT_TTL: u8 = 128;

/// One plain echo (`ping -n 1 -w <timeout> <target>`).
///
/// `None` only when the ICMP API cannot be opened; otherwise the outcome
/// distinguishes a reply from a loss.
pub fn echo(target: Ipv4Addr, timeout_ms: u32) -> Option<Echo> {
    echo_inner(None, target, DEFAULT_PAYLOAD, false, timeout_ms)
}

/// One source-pinned echo (`ping -S <source> <target>`): the request leaves
/// through `source`'s interface, so the reading is that path's, not the
/// kernel's current preference.
pub fn echo_from(source: Ipv4Addr, target: Ipv4Addr, timeout_ms: u32) -> Option<Echo> {
    echo_inner(Some(source), target, DEFAULT_PAYLOAD, false, timeout_ms)
}

/// One sized echo. With `dont_fragment` this is the path-MTU probe
/// (`ping -f -l <payload>`): a reply means the payload fits the path, anything
/// else means it does not. Without it, `payload` bytes of zero data are sent.
pub fn echo_sized(
    target: Ipv4Addr,
    payload: usize,
    dont_fragment: bool,
    timeout_ms: u32,
) -> Option<Echo> {
    echo_inner(None, target, payload, dont_fragment, timeout_ms)
}

fn echo_inner(
    source: Option<Ipv4Addr>,
    target: Ipv4Addr,
    payload: usize,
    dont_fragment: bool,
    timeout_ms: u32,
) -> Option<Echo> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, IcmpSendEcho2Ex, ICMP_ECHO_REPLY,
        IP_OPTION_INFORMATION,
    };

    // A payload larger than a u16 cannot be an echo request; refuse instead of
    // truncating (the caller sees "could not run", never a wrong probe).
    let payload_u16 = u16::try_from(payload).ok()?;
    let handle = unsafe { IcmpCreateFile() };
    if handle == INVALID_HANDLE_VALUE {
        return None;
    }

    // `IPAddr` is the inet_addr representation: the octets in memory order.
    let target_raw = u32::from_ne_bytes(target.octets());
    let data = vec![0u8; payload];
    // Only a DF probe needs an option struct; a plain echo passes NULL and
    // takes the stack's defaults (identical to ping.exe without `-i`). With
    // OptionsSize 0 the API never dereferences OptionsData, so a plain echo
    // and a DF probe differ only in the Flags byte.
    let options = dont_fragment.then_some(IP_OPTION_INFORMATION {
        Ttl: DEFAULT_TTL,
        Tos: 0,
        Flags: 2, // IP_FLAG_DF: the packet must not be fragmented.
        OptionsSize: 0,
        OptionsData: std::ptr::null_mut(),
    });
    let options_ptr = options.as_ref().map_or(std::ptr::null(), |o| o);
    // The buffer must hold one reply plus the payload plus 8 bytes for an
    // ICMP error message carried in the reply (the documented minimum).
    let mut reply = vec![0u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + payload + 8];

    let count = unsafe {
        match source {
            None => IcmpSendEcho(
                handle,
                target_raw,
                data.as_ptr().cast(),
                payload_u16,
                options_ptr,
                reply.as_mut_ptr().cast(),
                reply.len() as u32,
                timeout_ms,
            ),
            Some(source) => IcmpSendEcho2Ex(
                handle,
                std::ptr::null_mut(),
                None,
                std::ptr::null(),
                u32::from_ne_bytes(source.octets()),
                target_raw,
                data.as_ptr().cast(),
                payload_u16,
                options_ptr,
                reply.as_mut_ptr().cast(),
                reply.len() as u32,
                timeout_ms,
            ),
        }
    };
    unsafe { IcmpCloseHandle(handle) };

    if count == 0 {
        // Timeout (ERROR_TIMEOUT) lands here; so does a rare API error. Both
        // mean "no reply" — a probe that produced no reading records a loss,
        // never a fabricated success.
        return Some(Echo::NoReply);
    }
    let stored = unsafe { &*(reply.as_ptr() as *const ICMP_ECHO_REPLY) };
    Some(if stored.Status == 0 {
        Echo::Reply(stored.RoundTripTime)
    } else {
        // Dest-unreachable / TTL-expired / packet-too-big: a reply was stored
        // but it is not an answer.
        Echo::NoReply
    })
}
