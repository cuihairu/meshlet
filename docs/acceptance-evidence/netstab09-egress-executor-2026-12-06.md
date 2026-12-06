# NET-STAB-09 egress executor route layer — 2026-12-06

Commit `7c0fda2` (`feat(NET-STAB-09): add egress active-backup route
primitive`). The kernel half of the active-backup design: read every IPv4
default route as an egress outlet, and re-weight them so the wanted uplink
order becomes the active path — the primitive the agent's
`EgressTable::decide_switch` (domain slice 6cde994) will call next.

## What landed

- **Parser** (`crates/meshlet-netdriver/src/linux/parser.rs`):
  `parse_default_routes` reads *every* default line out of
  `ip -4 route show default` (multi-uplink hosts list one per route), through
  the `via` / interface-scoped (`scope link`) / missing-metric (=0) /
  dev-less-skip shapes. Kernel order preserved; the reader sorts.
- **Executor** (new `crates/meshlet-netdriver/src/linux/egress.rs`, own
  `impl LinuxNetworkBackend` block — operations.rs stays at its size):
  - `egress_outlets_sync()` — outlets sorted by metric (the kernel's pick
    order), empty list valid.
  - `apply_active_backup_sync(order)` — order entry *i* gets metric
    `100*(i+1)`; outlets the order does not name park at 1000+ so a stale
    low metric can never beat the wanted order. Only *deltas* issue
    commands (idempotent re-apply is a no-op). Read-back gate: success is
    claimed only when the kernel's metrics agree — mismatch or vanished
    route is a named error.
- **Red lines held**: only default routes observed at read time are touched,
  each keeping its exact nexthop (re-weight, never re-point); a default is
  never invented for an interface that has none (named rejection — the H3
  foreign-takeover class); rejections leave the kernel byte-identical
  (proven in the netns rows).

## The measured `ip route change` hazard (scratch netns, 2026-12-06)

The obvious primitive is a trap. `ip route change` matches by
**(prefix, metric)**:

- With up1@100 / up2@200, `change default via <gwB> dev up2 metric 100`
  returned rc=0 and **rewrote up1's nexthop** — both defaults then pointed at
  up2, up1's path silently hijacked.
- With an unoccupied metric it fails ENOENT — `change` can never move a
  metric at all.

So the executor uses **two-phase del→add**: delete each moving route by its
full identity (prefix + nexthop + old metric — cannot match a sibling), then
re-add the same nexthop at the new metric. All deletions precede all
additions, so no target metric is ever still occupied (`ip route add` is
exclusive on (prefix, metric)); a crash between phases loses at most one of
several defaults — the active-backup redundancy itself keeps the host routed.

## Tests

- 2 unit tests (netdriver lib): parser shapes (via / scoped / metric
  default / dev-less skip), planner (order slots 100/200, unnamed parked at
  1000, empty / duplicate / unknown-uplink / metric-collision rejections,
  already-current order = zero deltas).
- Netns acceptance `crates/meshlet-network/tests/netstab09_egress_matrix.rs`
  (prefix `mlte`, two veth gateway pairs, transit target on host loopback —
  ping exercises the default route end to end without `ip_forward`), driven
  through the real backend bound to the netns (`with_netns` + `with_sudo`).
  Seven rows, one topology, twice-run green: outlets read sorted;
  unknown-uplink and empty-order rejections with byte-identical snapshots;
  idempotent no-op apply; **endpoint /32 pin survives the default swap**
  (longest-prefix isolation — the todo row's 「endpoint 路由隔离」);
  flip `[up2, up1]` moves FIB + ping transit to up2 with up1's nexthop
  intact; partial order parks up1 at 1000; failback restores up1.

## Gates

- `cargo fmt --all`: clean.
- `cargo clippy -p meshlet-netdriver -p meshlet-network --all-targets
  -- -D warnings`: clean.
- `cargo check --workspace --all-targets --target x86_64-pc-windows-gnu`:
  clean (netdriver/linux is cfg(linux); the test is `#![cfg(target_os =
  "linux")]`).
- Full workspace `--no-fail-fast`: **1395 passed / 0 failed** (1392 + 2
  netdriver unit + 1 netns matrix), failure reverse-grep empty.

## Residual (honest statement)

The route layer is ready but **nothing consumes it yet**: the agent probe
feed + `decide_switch` wiring (`SwitchDecision` → this primitive) and the
WireGuard two-phase verification depth named in the todo row are the next
slice; cellular billing / priority configurability and the live-fire rows
(停主出口业务恢复 / 回切无默认路由丢失) need the real-machine window. No
WireGuard tunnel is involved in this slice — the matrix proves route-layer
behavior only, and the transit proof is the FIB decision plus a ping, not a
mesh dataplane run.
