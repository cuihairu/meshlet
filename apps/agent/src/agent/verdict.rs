//! Peer-dial verdict helpers.

use meshlet_domain::PeerLinkState;

/// `peer dial` verdict (pure function, testable): the target peer's current state
/// -> (ok, mode, message). `None` = the peer is out of scope (outside this cycle's
/// candidate set) - present as failure, never pretend success.
///
/// `ok` means **a direct link is established** (data-plane verified), not merely that
/// dialing was initiated: `DirectPending` returns `ok=false` while keeping the
/// `direct_pending` mode so callers can still distinguish "dial initiated, awaiting
/// handshake" from "no direct path" (the 2026-12-30 coding-vm incident showed that
/// counting `DirectPending` as success reported `direct link established` on a dead
/// UDP path).
pub(super) fn dial_verdict(
    status: Option<&crate::direct::DirectPeer>,
) -> (bool, &'static str, &'static str) {
    match status {
        Some(peer) => match peer.state {
            PeerLinkState::Direct => (true, "p2p_direct", "direct link established"),
            PeerLinkState::DirectPending { .. } => (
                false,
                "direct_pending",
                "dial initiated, awaiting handshake — not yet established",
            ),
            PeerLinkState::Relay => (false, "hub_relay", "no direct path; keeping hub relay"),
        },
        None => (false, "hub_relay", "node is not a direct candidate"),
    }
}
