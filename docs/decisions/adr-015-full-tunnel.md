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

If hub-side SNAT proves insufficient on some VPS images (no return route),
revisit the hub egress model together with ADR-014 (coexistence) rather than
patching per-host.

### Implemented (2026-12-17): split-tunnel bypass list & proxy-TUN coexistence

The deferred bypass list is promoted to in-scope as host-local agent config
(`[dataplane.coexistence]`, never pushed by the hub — same footing as
`hub_endpoint` and `/etc/resolv.conf`):

```toml
[dataplane.coexistence]
# yield (default) = never probe/re-weight/park proxy-TUN adapters (Clash Meta
#                   Tunnel / mihomo / sing-box); pin = pin meshlet's physical
#                   egress to pin_interface; off = legacy behaviour.
proxy_tun_mode = "yield"
# pin_interface = "eth0"           # required when proxy_tun_mode = "pin"
# Extra prefixes routed via the physical egress under full_tunnel (e.g. a
# corporate intranet reachable through the LAN router). 0.0.0.0/0, the meshlet
# overlay, local connected subnets, built-in exceptions and Clash's fake-ip
# pool (198.18.0.0/15) are always excluded.
bypass_prefixes = ["10.10.0.0/16"]
# Local proxy client's upstream servers: pinned as /32 via the physical egress
# under full_tunnel so the proxy's own outbound leg is never captured by /0.
proxy_upstream_endpoints = ["203.0.113.50:443"]
```

Invariants (unit-tested):
- Physical-pin egress discovery (Linux & Windows) skips proxy-TUN adapters even
  when their default route has a lower metric than the physical NIC.
- In `yield` / `pin` mode, the Linux route executor (`plan_active_backup`) no
  longer parks unnamed proxy-TUN routes at metric 1000+, and the agent's
  `EgressManager` never probes them or passes them to `apply_order`.
- SLO `egress.coexistence` reports the mode, detected proxy TUNs, protected
  interfaces and configured bypass/upstream counts.

Real-machine acceptance matrix (requires a host running the proxy client;
tracked in `todo-active.md`):

| Proxy client | full_tunnel | mode | Expected evidence |
| --- | --- | --- | --- |
| Clash Verge (Meta Tunnel, Windows) | off | yield | `slo.json` `egress.coexistence.detected_proxy_tuns` lists Meta Tunnel; Meta interface metric unchanged by meshlet |
| Clash Verge (Meta Tunnel, Windows) | on | yield | hub endpoint + DNS + `proxy_upstream_endpoints` pinned via the physical NIC (`Protocol=32`), never Meta Tunnel; fake-ip sites still open; meshlet overlay reachable |
| mihomo / Clash (Linux TUN) | on | yield | `ip route show default` keeps mihomo's metric untouched; `ip route show proto 32` rides the physical NIC |
| sing-box (Linux/Windows TUN) | on | pin | meshlet egress + pins stay on `pin_interface` across proxy auto-route restarts; no route flapping |
| Any proxy + corporate bypass | on | yield | `bypass_prefixes` reachable via the physical router while default internet egresses via the hub |
