# NET-STAB-05 endpoint refresh agent wiring — 2026-12-05

Scope: the executor face of todo NET-STAB-05 left open by the domain slice
(commit c9c771f) — the agent heartbeat now feeds the endpoint refresh ledger
and the LAN beacon advertises the ledger's live view instead of the address
set frozen at startup.

## Wiring shape

- **Scan feed** (`apps/agent/src/agent/heartbeat.rs`
  `feed_endpoint_ledger`): the heartbeat's `direct_report` LAN scan is
  classified before it enters the ledger — a successful scan is
  `RefreshInput::Observation` (RFC1918-filtered, candidates keyed with the
  advertised listen port; adds/re-stamps only, an address absent from one
  scan is never removed by that fact), a failed scan is
  `RefreshInput::DiscoveryFailed` (ledger untouched, nothing re-stamped).
  This closes the old hole where `lan_addresses_sync().unwrap_or_default()`
  turned a transient enumeration error into a legitimate-looking empty
  observation.
- **Beacon consumes the live view** (`lan_discovery.rs`
  `set_addresses`): every heartbeat replaces the beacon's advertised set
  with the ledger's `live(now)` (Lan-kind entries; sorted + deduped +
  capped at the wire max). An empty live view quiets the beacon — the
  broadcast tick sends nothing rather than selling addresses past their
  TTL (receiver-side decode already rejects empty-address beacons, so the
  two sides agree on the wire contract).
- **Startup seed** (`agent/mod.rs`): the startup scan that seeds the
  beacon also seeds the ledger, so the first rounds keep serving those
  addresses even when the next scan fails.
- **Port dynamics**: candidates carry the effective listen port
  (resolved probe-bind port, else config). A port change makes the
  new-port entry dialable on the next heartbeat while the old-port entry
  lingers only until its own TTL — no restart of anything.
- The direct report itself still carries the truth of the current scan;
  the TTL-extended ledger view serves only the beacon.

## Gates

- `cargo test -p meshlet-agent --lib`: **244 passed / 0 failed**
  (baseline 237 + 7 new pins).
- New pins: scan feeds ledger and new addresses go live immediately /
  failed scan keeps serving and never re-stamps (TTL boundary) / absent
  address survives by TTL not by absence / listen-port change swaps
  candidates within one TTL / non-private addresses never enter the
  ledger / `set_addresses` sorts, dedups, replaces / empty live set
  quiets the broadcast (and a PSK still signs non-empty beacons).
- `cargo clippy -p meshlet-agent --all-targets -- -D warnings`: clean.
- `cargo fmt -p meshlet-agent -- --check`: clean.
- `cargo check -p meshlet-agent --target x86_64-pc-windows-gnu`: clean.
- `cargo test -p meshlet-agent` + `cargo test --workspace`: recorded in
  the todo note commit (this file's gates section is updated there if a
  load flake needs attribution).

## Residual (honest statement)

Real-machine DHCP/Wi-Fi roaming acceptance (address change observed on
the wire: beacon flips to the new address without an agent restart) stays
open — it needs a physical machine with a roammable interface and is not
exercisable in netns. The row stays unchecked for that clause.
