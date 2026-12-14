# ADR-015: Full Tunnel (All Traffic via the Hub)

Status: Accepted 2026-12-13 (user decision: minimal scope)

## Context

Two orthogonal knobs exist for "how traffic leaves a host", and they were previously
conflated in discussion:

- **Egress selection (B)** — which physical outlet the *hub* prefers for its own
  internet path (multi-outlet active/backup, `EgressManager`). Already implemented
  (NET-STAB-09), awaiting on-device acceptance (#109).
- **Tunnel scope (A)** — whether *device* traffic is limited to overlay/LAN prefixes
  or the whole internet goes through the hub (Allowed-IPS `0.0.0.0/0`).

A and B are orthogonal and can both be on: A decides what enters the tunnel, B
decides which outlet the hub itself egresses from.

Before this ADR, A did not exist at all: hub-peer Allowed-IPS only ever carried the
overlay CIDR plus LAN/alias routes.

## Decision

Minimal scope (explicitly deferred items in parentheses):

- **Per-network switch** `networks.full_tunnel` (0/1, default 0; migration 021).
  Every pre-existing row keeps the overlay/LAN-only behavior. The switch feeds the
  desired-config hash (label evolves to `meshlet-desired-v5`), so flipping it records
  a revision (ADR-009) and agents converge through the normal plan/replay path.
- **Allowed-IPS expansion**: with the switch on, every Active device's hub peer
  carries `0.0.0.0/0` in addition to the overlay/LAN prefixes.
- **Built-in exception prefixes** (derived at plan time, never stored): the hub
  endpoint /32, link-local (169.254.0.0/16), multicast (224.0.0.0/4), reserved
  (240.0.0.0/4), loopback (127.0.0.0/8). They stay outside the tunnel so the
  control channel and local services cannot be black-holed by the /0 route.
- **DNS**: no DNS config is pushed. System resolution follows the default route;
  with the switch on, queries egress through the hub **except** for the system's
  resolvers themselves: the agent pins them as /32 physical routes next to the
  endpoint pin (see below), refreshed every reconcile round from
  `/etc/resolv.conf` / `GetNetworkParams`, so a DHCP change picks up on the next
  read rather than needing a push. A *pushed* resolver set (server-chosen
  DNS config) remains out of scope.
- **Hub egress SNAT**: with the switch on, the hub source-NATs overlay-sourced
  traffic leaving toward the internet (MASQUERADE, ownership-commented), because
  internet hosts have no return route to 10.240.0.0/16. Without it the feature
  cannot pass end-to-end acceptance. Verifying the VPS return path is an acceptance
  item, not a code item.

Deferred (second phase): operator-configurable bypass prefix list and a
settings-page card for the switch.

## Consequences

- The switch is per-network, not global: two networks on one hub can differ.
- Enabling the switch changes every device's desired config at once (one revision),
  so convergence is fleet-wide and observable through the existing revision ledger.
- H3's foreign-route pre-check must special-case `0.0.0.0/0` (a planned default
  necessarily overlaps every existing foreign route — that is the point), while the
  physical endpoint pin keeps the underlay path authoritative for the hub address.
- **Implemented (A3)**: the agent-side pin (hub endpoint + system resolvers as
  `/32` rows tagged `PHYSICAL_PIN_ROUTE_PROTO` = 32, riding the physical egress)
  runs every reconcile round *before* any kernel write — a pin installed after
  the takeover would have no physical egress left to ride on, which is why this
  used to be called "a hard prerequisite for flipping the switch". Plan cleanup
  enumerates `proto 198` on the managed interface only, so the takeover leaves
  the pins untouched. Failure to pin is a **hard gate** when the switch is on
  (the agent refuses the transition rather than black-holing the handshake) and
  a warning-only hygiene sweep when it is off (cleanup must never block
  switch-off). Candidates already covered by a more specific route (overlay /
  local subnet / exception prefixes) are skipped — a pin there would at best be
  redundant, at worst black-hole the address.

## Revisit

If a deployment needs split-tunnel exceptions beyond the built-in set (corporate
DNS, internal RFC1918 islands reachable via another route), promote the deferred
bypass list to in-scope. If hub-side SNAT proves insufficient on some VPS images
(no return route), revisit the hub egress model together with ADR-014
(coexistence) rather than patching per-host.
