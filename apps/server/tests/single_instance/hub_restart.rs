//! Hub restart tests that rebuild managed WireGuard and firewall state by identity.
#![cfg(target_os = "linux")]
use super::boot::*;
use super::single_instance_support::*;
use serde_json::json;

/// Scenario 1: after a hub restart, managed state must be rebuilt by **identity**, not merely by count.
#[tokio::test(flavor = "multi_thread")]
async fn hub_reboot_rebuilds_managed_kernel_state_by_identity() {
    let Some(sandbox) = setup() else {
        return;
    };
    let boot = boot_network(&sandbox, "reboot-hub.key").await;
    // Create hub-side routes + gateway-side NAT so "managed state" has concrete things to compare field by field.
    admin(
        &boot.app,
        &boot.cookie,
        &format!("/api/v1/networks/{}/routes", boot.network),
        json!({"gateway_device_id":boot.device_ids[0],"destination_cidr":"192.168.60.0/24","route_mode":"direct","return_path_mode":"controlled_snat"}),
    )
    .await;
    assert_eq!(
        apply(&boot.app, &boot.cookie, &boot.network).await["apply_status"],
        "applied"
    );
    converge_device(&sandbox, &boot, 0).await;
    converge_device(&sandbox, &boot, 1).await;
    assert!(reconnects(&sandbox.names[2], "192.168.60.5"));
    let hub_key = wg_own_public_key(&sandbox, 0);
    let peers = wg_identity_lines(&sandbox, 0);
    let routes = sorted_lines(&sandbox, 0, &["ip", "-4", "route", "show", "dev", "wg0"]);
    let nat = meshlet_nat_lines(&sandbox, 1);
    assert!(!peers.is_empty(), "hub must have peers");
    assert!(!routes.is_empty(), "hub must have managed routes");
    assert!(!nat.is_empty(), "the gateway must carry meshlet NAT");

    // Restart: everything in the kernel is gone, but the database survives.
    net(&sandbox.names[0], &["ip", "link", "del", "wg0"]);
    assert!(
        !ns(&sandbox.names[0], &["wg", "show", "wg0"])
            .status
            .success(),
        "the kernel interface must be gone before recovery"
    );
    let loaded = meshlet_server::persist::load(&boot.pool, Default::default())
        .await
        .unwrap();
    boot.shared.lock().unwrap().replace_all(loaded.mesh);
    meshlet_server::convergence::recover_once(boot.state.clone())
        .await
        .unwrap();

    assert_eq!(
        wg_own_public_key(&sandbox, 0),
        hub_key,
        "a reboot must not rotate the hub key"
    );
    assert_eq!(
        wg_identity_lines(&sandbox, 0),
        peers,
        "peer identities must be rebuilt by identity, not by count"
    );
    assert_eq!(
        sorted_lines(&sandbox, 0, &["ip", "-4", "route", "show", "dev", "wg0"]),
        routes,
        "hub routes must be rebuilt from the persisted plan"
    );
    assert_eq!(
        meshlet_nat_lines(&sandbox, 1),
        nat,
        "the gateway NAT must be untouched by the hub reboot"
    );
    // The rebuilt wg0 has no session keys: devices keep sending keepalives on the old session (still valid within
    // REJECT_AFTER_TIME), the hub cannot decrypt them, so it never learns the peer endpoint; silent packet loss is
    // WireGuard's standard behavior, and at most 180 seconds later the device session expires and it re-handshakes.
    // On the device side, re-applying the desired plan through its own convergence steps (`wg set peer` resets the
    // session) recovers immediately — we use that here to verify the recovered data plane.
    for index in 0..2 {
        converge_device(&sandbox, &boot, index).await;
    }
    assert!(reconnects(&sandbox.names[1], "10.240.0.3"));
    assert!(reconnects(&sandbox.names[2], "192.168.60.5"));
}

/// Scenario 8: hub public-key rotation. The rotation happens in the key file; after a hub restart the tunnel must be
/// rebuilt with the new key, device plans/kernels converge along, and the old public key must not linger.
#[tokio::test(flavor = "multi_thread")]
async fn hub_key_rotation_converges_devices_after_restart() {
    let Some(sandbox) = setup() else {
        return;
    };
    let boot = boot_network(&sandbox, "rotate-hub.key").await;
    let key_file = sandbox.dir.join("rotate-hub.key");
    let before = wg_own_public_key(&sandbox, 0);
    let peers_before = wg_identity_lines(&sandbox, 0);

    let (new_private, _) = meshlet_network::keys::generate_keypair().unwrap();
    std::fs::write(&key_file, new_private).unwrap();
    net(&sandbox.names[0], &["ip", "link", "del", "wg0"]);
    let loaded = meshlet_server::persist::load(&boot.pool, Default::default())
        .await
        .unwrap();
    boot.shared.lock().unwrap().replace_all(loaded.mesh);
    meshlet_server::convergence::recover_once(boot.state.clone())
        .await
        .unwrap();

    let after = wg_own_public_key(&sandbox, 0);
    assert_ne!(
        before, after,
        "the hub must come back up on the rotated key"
    );
    assert_eq!(
        wg_identity_lines(&sandbox, 0),
        peers_before,
        "rotation must only change the hub's own key"
    );

    for index in 0..2 {
        let plan = converge_device(&sandbox, &boot, index).await;
        assert!(
            plan.tunnel.peers.iter().any(|p| p.public_key == after),
            "device {index} plan must carry the rotated key"
        );
        let peers = wg_identity_lines(&sandbox, index + 1);
        assert!(
            peers.iter().any(|line| line.contains(&after)),
            "device {index} kernel must hold the rotated key: {peers:?}"
        );
        assert!(
            !peers.iter().any(|line| line.contains(&before)),
            "the old key must be gone from device {index}: {peers:?}"
        );
    }
    assert!(reconnects(&sandbox.names[1], "10.240.0.3"));
}
