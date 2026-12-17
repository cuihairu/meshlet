# Architecture Decision Records

These records capture durable choices and the conditions that could justify revisiting them. An accepted decision is a design contract; implementation and production acceptance remain tracked separately.

| ADR | Decision |
| --- | --- |
| [ADR-001](/decisions/adr-001-wireguard-transport) | WireGuard transport |
| [ADR-002](/decisions/adr-002-vps-hub-relay) | VPS hub relay |
| [ADR-003](/decisions/adr-003-sqlite-control-plane) | SQLite control plane |
| [ADR-004](/decisions/adr-004-overlay-ipam) | Overlay IPAM |
| [ADR-005](/decisions/adr-005-lan-return-path) | LAN return paths |
| [ADR-006](/decisions/adr-006-alias-prefix-nat) | Alias prefix NAT |
| [ADR-007](/decisions/adr-007-linux-network-backend) | Linux networking backend |
| [ADR-008](/decisions/adr-008-windows-network-backend) | Windows networking backend |
| [ADR-009](/decisions/adr-009-config-revision-rollback) | Configuration revisions and rollback |
| [ADR-010](/decisions/adr-010-console-auth-enrollment) | Console authentication and enrollment |
| [ADR-011](/decisions/adr-011-device-self-registration) | Device self-registration and approval |
| [ADR-012](/decisions/adr-012-network-segment-trust) | Network segment trust groups |
| [ADR-013](/decisions/adr-013-cockpit-agent-host-info) | Cockpit agent as local host-info source |
| [ADR-014](/decisions/adr-014-coexistence-personal-positioning) | Coexistence with ZeroTier-class meshes, personal-network positioning |
| [ADR-015](/decisions/adr-015-full-tunnel) | Full tunnel (all traffic via the hub) |
| [ADR-016](/decisions/adr-016-account-rbac-registration) | Account model, RBAC, and registration policy |
| [ADR-017](/decisions/adr-017-external-identity) | External identity providers (OIDC / LDAP) |
| [ADR-018](/decisions/adr-018-controller-relay-transport) | Controller / Relay / Connector / Transport domain boundaries |
| [Blocked-item decisions](/decisions/2026-10-30-decisions) | 2026-10-30 blocked-item decisions, Chinese source |
| [ADR-008 wiring gate](/decisions/2026-11-09-adr-008-windows-v1-gate) | #52 Windows `SystemBackend` wiring gate: tunnel-only v1 scope, blocked on the R-05 real-machine items |
| [ADR-008 wireguard-nt PoC verdict](/decisions/2026-11-21-adr-008-wireguard-nt-poc-verdict) | WireGuard-nt embedded binding: service-model defects confirmed on real machines, dual-adapter PoC 8/8 PASS, backend wiring batch next |
