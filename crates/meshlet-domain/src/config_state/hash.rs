//! Desired-config hash (ADR-009 `desired_config_hash`): SHA-256 over a deterministic
//! serialization of the desired config, the sole criterion for whether it changed.

use crate::cidr::Ipv4Cidr;
use crate::entities::{AliasMapping, Device, DeviceStatus, LanRoute};
use crate::segments::SegmentGrant;
use sha2::{Digest, Sha256};
use std::net::Ipv4Addr;

/// Desired-config hash (ADR-009 `desired_config_hash`): SHA-256 over a deterministic
/// serialization of the overlay CIDR, hub address, all **Active** devices, all LAN routes
/// and all Alias mappings, order-insensitive (devices by virtual IP, routes by destination
/// CIDR, Aliases by prefix); `Pending`/`Revoked` devices are excluded, and deleting a route
/// or Alias removes it from the hash. The label evolves with the input set (v2 = routes,
/// v3 = Aliases, v4 = Applied Segment Grants, v5 = the per-network full-tunnel switch,
/// ADR-015), so cross-version hashes never compare equal.
pub fn desired_config_hash(
    overlay_cidr: &Ipv4Cidr,
    hub: Ipv4Addr,
    devices: &[Device],
    routes: &[LanRoute],
    aliases: &[AliasMapping],
    segment_grants: &[SegmentGrant],
    full_tunnel: bool,
) -> String {
    let mut lines = vec![
        "meshlet-desired-v5".to_string(),
        format!("overlay={overlay_cidr}"),
        format!("hub={hub}"),
        // ADR-015: the switch changes every hub peer's Allowed-IPS (0.0.0.0/0)
        // and the hub egress NAT — a real desired-config change, so it enters
        // the hash and records a revision either way.
        format!("full-tunnel={full_tunnel}"),
    ];
    let mut active: Vec<&Device> = devices
        .iter()
        .filter(|d| d.status == DeviceStatus::Active)
        .collect();
    active.sort_by_key(|d| d.virtual_ipv4);
    for d in active {
        lines.push(format!(
            "device name={} vip={} pubkey={}",
            d.name, d.virtual_ipv4, d.public_key
        ));
    }
    let mut sorted_routes: Vec<&LanRoute> = routes.iter().collect();
    sorted_routes.sort_by(|a, b| (&a.destination_cidr, &a.id).cmp(&(&b.destination_cidr, &b.id)));
    for r in sorted_routes {
        lines.push(format!(
            "route dst={} gw={} mode={} return={}",
            r.destination_cidr,
            r.gateway_device_id,
            r.route_mode.as_str(),
            r.return_path_mode.as_str()
        ));
    }
    let mut sorted_aliases: Vec<&AliasMapping> = aliases.iter().collect();
    sorted_aliases.sort_by(|a, b| (&a.alias_cidr, &a.id).cmp(&(&b.alias_cidr, &b.id)));
    for a in sorted_aliases {
        lines.push(format!(
            "alias prefix={} target={} route={} mode={}",
            a.alias_cidr,
            a.target_cidr,
            a.lan_route_id,
            a.translation_mode.as_str()
        ));
    }
    let mut sorted_grants: Vec<&SegmentGrant> = segment_grants
        .iter()
        .filter(|g| g.status == crate::segments::SegmentGrantStatus::Applied)
        .collect();
    sorted_grants.sort_by(|a, b| {
        (&a.source_segment_id, &a.destination_segment_id, &a.id).cmp(&(
            &b.source_segment_id,
            &b.destination_segment_id,
            &b.id,
        ))
    });
    for g in sorted_grants {
        lines.push(format!(
            "segment-grant src={} dst={}",
            g.source_segment_id, g.destination_segment_id
        ));
    }
    let mut hasher = Sha256::new();
    hasher.update(lines.join("\n").as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::desired_config_hash;
    use crate::cidr::Ipv4Cidr;
    use crate::config_state::test_support::{net, T0, T1};
    use crate::entities::{
        AliasMapping, AliasMappingId, DesiredStateStatus, Device, DeviceId, DeviceStatus, LanRoute,
        LanRouteId, NetworkId, ReturnPathMode, RouteMode, TranslationMode,
    };
    use crate::segments::SegmentGrant;
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;

    fn device(name: &str, ip: &str, status: DeviceStatus) -> Device {
        Device {
            id: crate::entities::DeviceId(name.into()),
            network_id: net("net-1"),
            name: name.into(),
            virtual_ipv4: ip.parse().unwrap(),
            public_key: format!("pub-{name}"),
            platform: crate::entities::Platform::Linux,
            status,
            last_seen_at: None,
            last_handshake_at: None,
            last_report_at: None,
            dataplane_evidence: None,
            created_at: T0.into(),
            approved_at: None,
            segment_id: crate::SegmentId("seg-net-1".into()),
            revoked_at: None,
            labels: BTreeMap::new(),
        }
    }

    fn grant(status: crate::segments::SegmentGrantStatus) -> SegmentGrant {
        SegmentGrant {
            id: crate::SegmentGrantId("sg-1".into()),
            network_id: net("net-1"),
            source_segment_id: crate::SegmentId("seg-src".into()),
            destination_segment_id: crate::SegmentId("seg-dst".into()),
            status,
            created_at: T0.into(),
            revoked_at: None,
        }
    }

    #[test]
    fn desired_config_hash_includes_only_applied_segment_grants() {
        let overlay: Ipv4Cidr = "10.240.0.0/16".parse().unwrap();
        let hub: Ipv4Addr = "10.240.0.1".parse().unwrap();
        let base = desired_config_hash(&overlay, hub, &[], &[], &[], &[], false);

        let pending = grant(crate::segments::SegmentGrantStatus::Pending);
        let revoked = grant(crate::segments::SegmentGrantStatus::Revoked);
        assert_eq!(
            desired_config_hash(&overlay, hub, &[], &[], &[], &[pending], false),
            base
        );
        assert_eq!(
            desired_config_hash(&overlay, hub, &[], &[], &[], &[revoked], false),
            base
        );

        let mut applied = grant(crate::segments::SegmentGrantStatus::Applied);
        let with_applied = desired_config_hash(
            &overlay,
            hub,
            &[],
            &[],
            &[],
            std::slice::from_ref(&applied),
            false,
        );
        assert_ne!(with_applied, base);

        let mut other = grant(crate::segments::SegmentGrantStatus::Applied);
        other.id = crate::SegmentGrantId("sg-2".into());
        assert_eq!(
            desired_config_hash(
                &overlay,
                hub,
                &[],
                &[],
                &[],
                &[applied.clone(), other.clone()],
                false
            ),
            desired_config_hash(
                &overlay,
                hub,
                &[],
                &[],
                &[],
                &[other, applied.clone()],
                false
            )
        );

        applied.status = crate::segments::SegmentGrantStatus::Revoked;
        applied.revoked_at = Some(T1.into());
        assert_eq!(
            desired_config_hash(&overlay, hub, &[], &[], &[], &[applied], false),
            base
        );
    }

    #[test]
    fn desired_config_hash_is_deterministic_and_device_order_insensitive() {
        let overlay: Ipv4Cidr = "10.240.0.0/16".parse().unwrap();
        let hub: Ipv4Addr = "10.240.0.1".parse().unwrap();
        let d1 = device("alpha", "10.240.0.2", DeviceStatus::Active);
        let d2 = device("beta", "10.240.0.3", DeviceStatus::Active);
        let h1 = desired_config_hash(
            &overlay,
            hub,
            &[d1.clone(), d2.clone()],
            &[],
            &[],
            &[],
            false,
        );
        let h2 = desired_config_hash(&overlay, hub, &[d2, d1], &[], &[], &[], false);
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64); // SHA-256 hex
    }

    #[test]
    fn desired_config_hash_tracks_active_config_only() {
        let overlay: Ipv4Cidr = "10.240.0.0/16".parse().unwrap();
        let hub: Ipv4Addr = "10.240.0.1".parse().unwrap();
        let alpha = device("alpha", "10.240.0.2", DeviceStatus::Active);
        let base = desired_config_hash(
            &overlay,
            hub,
            std::slice::from_ref(&alpha),
            &[],
            &[],
            &[],
            false,
        );

        // New device added → hash changes.
        let beta = device("beta", "10.240.0.3", DeviceStatus::Active);
        assert_ne!(
            desired_config_hash(&overlay, hub, &[alpha.clone(), beta], &[], &[], &[], false),
            base
        );

        // Rename → hash changes (the desired config includes device names).
        let mut renamed = alpha.clone();
        renamed.name = "alpha-2".into();
        assert_ne!(
            desired_config_hash(&overlay, hub, &[renamed], &[], &[], &[], false),
            base
        );

        // Revoked → same as having no devices (not part of the config).
        let mut revoked = alpha.clone();
        revoked.status = DeviceStatus::Revoked;
        assert_eq!(
            desired_config_hash(&overlay, hub, &[revoked], &[], &[], &[], false),
            desired_config_hash(&overlay, hub, &[], &[], &[], &[], false)
        );

        // overlay or hub changes → hash changes.
        let other_overlay: Ipv4Cidr = "172.30.0.0/16".parse().unwrap();
        assert_ne!(
            desired_config_hash(
                &other_overlay,
                hub,
                std::slice::from_ref(&alpha),
                &[],
                &[],
                &[],
                false
            ),
            base
        );
        let other_hub: Ipv4Addr = "10.240.0.254".parse().unwrap();
        assert_ne!(
            desired_config_hash(&overlay, other_hub, &[alpha], &[], &[], &[], false),
            base
        );
    }

    fn route(dst: &str, gw: &str, mode: RouteMode) -> LanRoute {
        LanRoute {
            id: LanRouteId(format!("rt-{dst}-{gw}-{mode:?}")),
            network_id: NetworkId("net-1".into()),
            gateway_device_id: DeviceId(gw.into()),
            destination_cidr: dst.parse().unwrap(),
            route_mode: mode,
            return_path_mode: ReturnPathMode::DualRoute,
            status: DesiredStateStatus::Pending,
            created_at: T0.into(),
        }
    }

    fn alias(id: &str, alias_cidr: &str, target_cidr: &str, route_id: &str) -> AliasMapping {
        AliasMapping::new(
            AliasMappingId(id.into()),
            net("net-1"),
            LanRouteId(route_id.into()),
            alias_cidr.parse().unwrap(),
            target_cidr.parse().unwrap(),
            TranslationMode::DnatSnat,
        )
        .unwrap()
    }

    #[test]
    fn desired_config_hash_includes_routes_order_insensitively() {
        let overlay: Ipv4Cidr = "10.240.0.0/16".parse().unwrap();
        let hub: Ipv4Addr = "10.240.0.1".parse().unwrap();
        let a = route("192.168.1.0/24", "dev-1", RouteMode::Direct);
        let b = route("192.168.2.0/24", "dev-2", RouteMode::Alias);

        // Routes are part of the desired config.
        assert_ne!(
            desired_config_hash(
                &overlay,
                hub,
                &[],
                std::slice::from_ref(&a),
                &[],
                &[],
                false
            ),
            desired_config_hash(&overlay, hub, &[], &[], &[], &[], false)
        );
        // Order-insensitive.
        assert_eq!(
            desired_config_hash(&overlay, hub, &[], &[a.clone(), b.clone()], &[], &[], false),
            desired_config_hash(&overlay, hub, &[], &[b.clone(), a.clone()], &[], &[], false),
        );
        // Return-path mode / route mode participates in the hash.
        let mut snat = route("192.168.1.0/24", "dev-1", RouteMode::Direct);
        snat.return_path_mode = ReturnPathMode::ControlledSnat;
        assert_ne!(
            desired_config_hash(
                &overlay,
                hub,
                &[],
                std::slice::from_ref(&snat),
                &[],
                &[],
                false
            ),
            desired_config_hash(
                &overlay,
                hub,
                &[],
                std::slice::from_ref(&a),
                &[],
                &[],
                false
            )
        );
        // Route deleted (absent from the inputs) → hash differs from having the route.
        let with_route = desired_config_hash(&overlay, hub, &[], &[a], &[], &[], false);
        assert_ne!(
            with_route,
            desired_config_hash(&overlay, hub, &[], &[], &[], &[], false)
        );
    }

    #[test]
    fn desired_config_hash_includes_aliases_order_insensitively() {
        let overlay: Ipv4Cidr = "10.240.0.0/16".parse().unwrap();
        let hub: Ipv4Addr = "10.240.0.1".parse().unwrap();
        let a1 = alias("al-1", "10.241.1.0/24", "192.168.1.0/24", "rt-1");
        let a2 = alias("al-2", "10.241.2.0/24", "192.168.2.0/24", "rt-2");

        // Aliases are part of the desired config.
        let base = desired_config_hash(&overlay, hub, &[], &[], &[], &[], false);
        assert_ne!(
            desired_config_hash(
                &overlay,
                hub,
                &[],
                &[],
                std::slice::from_ref(&a1),
                &[],
                false
            ),
            base
        );
        // Order-insensitive.
        assert_eq!(
            desired_config_hash(
                &overlay,
                hub,
                &[],
                &[],
                &[a1.clone(), a2.clone()],
                &[],
                false
            ),
            desired_config_hash(
                &overlay,
                hub,
                &[],
                &[],
                &[a2.clone(), a1.clone()],
                &[],
                false
            )
        );
        // Prefix or bound route changes → hash changes.
        let other = alias("al-1", "10.241.9.0/24", "192.168.9.0/24", "rt-1");
        assert_ne!(
            desired_config_hash(
                &overlay,
                hub,
                &[],
                &[],
                std::slice::from_ref(&other),
                &[],
                false
            ),
            desired_config_hash(
                &overlay,
                hub,
                &[],
                &[],
                std::slice::from_ref(&a1),
                &[],
                false
            )
        );
        // Alias deleted → hash returns to base.
        assert_eq!(
            desired_config_hash(&overlay, hub, &[], &[], &[], &[], false),
            base
        );
    }

    #[test]
    fn desired_config_hash_includes_full_tunnel_switch() {
        // ADR-015: flipping the per-network full-tunnel switch is a desired-
        // config change (Allowed-IPS widen to 0.0.0.0/0 + hub egress NAT), so
        // it must produce a different hash and therefore a revision.
        let overlay: Ipv4Cidr = "10.240.0.0/16".parse().unwrap();
        let hub: Ipv4Addr = "10.240.0.1".parse().unwrap();
        let off = desired_config_hash(&overlay, hub, &[], &[], &[], &[], false);
        let on = desired_config_hash(&overlay, hub, &[], &[], &[], &[], true);
        assert_ne!(off, on);
        // Deterministic in both directions.
        assert_eq!(
            on,
            desired_config_hash(&overlay, hub, &[], &[], &[], &[], true)
        );
    }
}
