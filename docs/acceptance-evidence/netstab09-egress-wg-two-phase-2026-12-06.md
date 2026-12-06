# NET-STAB-09 egress two-phase WireGuard verification — 2026-12-06

The verification depth the todo row names ("出口切换仍需满足 … WireGuard
两阶段验证"): phase one (the FIB moved) was proven by the round-15 matrix;
this slice builds phase two — judging an applied switch from the tunnel's
handshake activity — and proves the signal end to end in netns.

## What landed

- **Domain** (`crates/meshlet-domain/src/networking/egress.rs`):
  `WG_SESSION_STALE_SECS = 180` (the kernel discards session keys after 3
  minutes without a rekey), `SwitchVerification { Pending, Verified,
  Broken }`, and the pure judge `verify_switch(switch_age,
  freshest_handshake_age)`:
  1. a handshake *strictly newer* than the switch verifies — monotone,
     since both ages grow at the same rate (later staleness is the
     tunnel's own lifecycle, not the switch's fault);
  2. a handshake at/beyond the 180s window — or no handshake ever once
     the window passed — breaks;
  3. anything else stays pending (a pre-switch session riding inside its
     freshness window proves nothing either way).
  Documented caveat: on a tunnel without persistent keepalive and idle
  traffic, `broken` can fire without the path being truly broken — the
  verdict is observation, not alarm.
- **Manager** (`apps/agent/src/egress.rs`): `EgressKernel` gains
  `freshest_handshake_age()` (the Linux binding folds the existing
  `handshake_ages_sync()` to its minimum — `None` = no peer has ever
  handshaken). A successful apply arms `verify_switch_at`; a failed apply
  disarms (nothing was applied). Each round the armed switch is judged
  and the evidence carries `verification` (`pending`/`verified`/
  `broken`) + `freshest_handshake_age_secs`. **Evidence only — the
  verdict never feeds back into switching** (zero new switch sources;
  route decisions stay with the domain's table, per the conservative
  gate shape used across NET-STAB-03/04/06).
- **Bootstrap verifies too** — the first activation is a switch like any
  other; the tunnel's first handshake through the chosen outlet is the
  same phase-two signal.
- SLO snapshot: the two new evidence fields ride the existing `egress`
  section unchanged (host-level observation, never a decision input).

## Tests

- Domain: 13 → 14 egress tests (+1 truth-table: post-switch-right-away
  pending, pre-switch session pending, strict same-second boundary,
  verified-and-monotone, stale-breaks, never-handshaken pending→broken
  at exactly 180).
- Agent lib: 282 → 286 (+4: verified-once-handshake-advances,
  stale-breaks + never-handshaken window, pending-while-fresh-session-
  rides, failed-apply-disarms + read-error-surfaces-keeping-annotation).
- **Netns acceptance** (`netstab09_egress_matrix.rs`): the matrix gains
  an eighth row — a real WG pair (host link `mlte<pid>w` ⇄ netns `wg0`,
  pid-derived ports, keys delivered via bash process substitution per
  the KB #19 discipline, peers in separate `wg set` calls): tunnel ping
  + fresh handshake on the up1 egress → flip `[up2, up1]` through the
  real executor → force a rekey (peer remove+re-add; a live session
  would ride pre-flip keys for up to 3 minutes) → the new handshake
  completes **through up2** (end-to-end: the WG UDP flow followed the
  new default) and `latest-handshakes` advances. Run 5× green
  (3 × before the ping-headroom hardening, 2 × after).

## Measured gotchas recorded as KB #29

- `wg set` never installs routes (that is wg-quick's job): without the
  allowed-ips /32 on both ends the tunnel ping reaches the host's own
  address over the veth and "passes" with zero tunnel packets — only
  the handshake timestamp proves the flow entered WG.
- `all()` over an empty handshake map passes vacuously; the fresh-age
  assertions are non-empty **and** fresh.
- `ip route add … dev <iface>` fails with "Device for nexthop is not up"
  before `ip link set <iface> up`.
- A cold pair's first handshake initiation can need a retransmission
  (~2.7s measured) — tunnel pings run `-c 2 -W 5`.

## Gates

- `cargo fmt --all`: clean.
- `cargo clippy -p meshlet-netdriver -p meshlet-config -p
  meshlet-agent --all-targets -- -D warnings` and `-p meshlet-network`:
  clean.
- `cargo check --workspace --all-targets --target
  x86_64-pc-windows-gnu`: clean.
- Full workspace `--no-fail-fast`: **1411 passed / 0 failed**
  (1406 + 1 domain + 4 agent; the netns row lives inside the same
  matrix test), failure reverse-grep empty.

## Residual (honest statement)

The verdict is observation-only: nothing *consumes* `broken` yet (a
future slice could let a broken verdict gate a demote or re-switch —
that is a new switch source and needs its own round). The netns row
proves route-layer + handshake-layer behavior; live-fire rows (蜂窝
计费/优先级可配置、停主出口业务恢复/回切无默认路由丢失) still need the
real-machine window.
