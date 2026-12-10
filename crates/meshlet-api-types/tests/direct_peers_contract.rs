//! Contract test against a real `direct-peers.json` captured from a live host.
//!
//! The tray deserializes this file (or the agent's answer for the same request)
//! into `DirectPeerView`. If the shape ever drifts, this fails here instead of
//! the tray silently rendering an empty peer table.

use meshlet_api_types::DirectPeerView;

const REAL_FILE: &str = "[{\"name\":\"work-runner\",\"device_id\":\"dev-reg-12\",\"virtual_ipv4\":\"10.240.0.10\",\"public_key\":\"Q1+yfKbrRhdTt6n/TUZGlxqobv0rvAU/ne8wap50xkU=\",\"mode\":\"hub_relay\",\"rtt_ms\":null,\"rtt_source\":null,\"endpoint\":\"\",\"last_handshake_at\":null},{\"name\":\"imac\",\"device_id\":\"dev-reg-7\",\"virtual_ipv4\":\"10.240.0.7\",\"public_key\":\"QmAFaSKbFqm3qGql/DH+mJOWSfN1n6VyNhXwaRrXdlg=\",\"mode\":\"hub_relay\",\"rtt_ms\":null,\"rtt_source\":null,\"endpoint\":\"\",\"last_handshake_at\":null}]";

#[test]
fn decodes_a_real_direct_peers_file() {
    let peers: Vec<DirectPeerView> =
        serde_json::from_str(REAL_FILE).expect("real file must decode");
    assert!(!peers.is_empty(), "the captured file has peers");
    for peer in &peers {
        assert!(!peer.name.is_empty(), "name is always present");
        assert!(!peer.public_key.is_empty(), "public_key is always present");
    }
    // `hub_relay` with no endpoint/handshake is a normal relayed peer.
    assert!(
        peers.iter().any(|p| p.mode == "hub_relay"),
        "the captured file has a relayed peer"
    );
}
