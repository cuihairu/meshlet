# NET-STAB-09 Windows active-backup — 2026-12-07

Commit `e90b50d` (`feat(egress): Windows active-backup kernel via
interface-metric re-weighting`) + `e0dbd93` (`fix(egress): only physical NICs
are failover outlets, never overlays`) + `fd4b41a` (`style(deps): apply
rustfmt to egress and diagnostics`) + `8a1f88c` (`fix(NET-STAB-09): drive
egress from tick, not the direct round`).

## What landed (Windows kernel)

`crates/meshlet-network/src/windows/egress.rs` — the Windows counterpart of the
Linux netdriver route primitive (`netstab09-egress-executor-2026-12-06`). The
`meshlet-network` crate exposes `egress_outlets_sync()` /
`apply_active_backup_sync(order)` / `probe_outlet_sync(gw, iface)` /
`handshake_ages_sync()`; `apps/agent/src/egress.rs` binds a
`WindowsEgressKernel` over them and the agent arming is platform-neutral
(`#[cfg(any(target_os = "linux", target_os = "windows"))]`).

### Why interface metrics, not route metrics

Windows ranks IPv4 routes by **effective** metric = `RouteMetric +
InterfaceMetric`. The route-level metric is set once by the address family and
can never be re-weighted per-route below a high interface metric on a VPN
tunnel or a virtual adapter (`9999`). The only lever that dominates them all
is the **interface** metric, so the Windows kernel re-weights interfaces:

- ordered outlet `i` → interface metric `100 * (i + 1)` (`EGRESS_METRIC_STEP`);
- an unordered, non-virtual outlet → `1000 + 10·k` (`EGRESS_UNORDERED_METRIC_BASE`
  / `_STEP`) — parked below the ordered ladder, original relative order kept;
- **virtual overlays (ZeroTier / Tailscale / Hyper-V / vEthernet / WireGuard /
  TAP) are never re-weighted** — they ride on a physical uplink, so when the
  uplink dies the overlay dies with it; an order naming one is a named
  `NetworkError::Io`, and an unnamed overlay's metric is left untouched
  (`e0dbd93`).
- **delta-only + idempotent**: an interface already at its target issues no
  `netsh` command; the ladder is applied as `netsh interface ipv4 set interface
  interface=<name> metric=<N> store=active`.

The `netsh` argument form is `interface=<name>` as a single argv token (the
field-tested `windows_routes` discipline — quoting belongs to the process
builder, not the shell).

### Read-back gate

`apply_active_backup_sync` re-reads `Get-NetRoute 0.0.0.0/0` after the writes
and calls `verify_ordering(after, order)`: every **present** ordered outlet
must sit strictly below the next one. A vanished route (the kernel revoking
the path during the re-weight) is intentionally not a gate failure by itself —
the next round's read finds no default route for that name and the plan layer
refuses to invent one. The gate is the ordering, not presence.

### Physical-media classification

`read_adapter_media_sync()` runs `Get-NetAdapter … PhysicalMediaType` and
`media_from_physical` maps `Native802.11`/`802.11` → Wi-Fi, `802.3` →
Ethernet, empty/`Unspecified` → the name-based `classify_media` fallback (which
catches the well-known overlay names), anything else → `Virtual`.

### Probe + evidence

`probe_outlet_sync(gateway, interface)` pins the probe to the interface's own
IPv4 (`ping -S <iface-ip> <gw>`), so a dead primary cannot mask a live backup.
An interface with no IPv4 → no pinned probe → the manager records the outlet
as `probeless` (never fakes evidence — same discipline as the Linux side).
`interface_ipv4_sync` single-quote-escapes the alias and matches it by exact
equality (`6957084`); the manager feeds the readings into the same
`EgressTable`/`verify_switch` two-phase verification as Linux; the SLO
`egress` section is host-level and identical on both platforms.

## Agent wiring fix (`8a1f88c`)

The Windows (and Linux) egress round was called **inside**
`reconcile_direct`, which early-returns when `direct_connect.enabled` is false
(and again on peer-endpoint / no-scope failures). `EgressManager` is built
from its own config subtree (`dataplane.egress.active_backup`), independent of
P2P overlay dialing — so with `direct_connect.enabled = false` the whole
multi-uplink failover silently never fired (latent bug: `direct_connect`
defaults to `true`, so default-path nodes were unaffected). The round is now
driven from `Agent::tick` next to the other direct-independent maintenance
work; the manager still gates its own 30 s cadence. Regression test
`egress_round_is_driven_from_tick_not_the_direct_reconcile` pins the
call-site: `reconcile_direct` must not own `run_egress_round`, `tick` must
call it exactly once.

## Tests

- **15 unit tests** in `windows/egress.rs` (`plan_*` / `verify_*` /
  `parse_*` / `media_*` / `outlets_*`): ladder ordering, idempotence, virtual
  rejection + untouched unnamed overlay, unordered parking, empty/dup/absent
  rejections, unknown-metric rejection, the ordering gate (strictly-ascending,
  tie fails, vanished-not-fatal), JSON parsing, NDIS media mapping, IPv4
  first-address selection, metric sort. These are `#[cfg(target_os =
  "windows")]`.
- **1 new agent lib test** (`egress_round_is_driven_from_tick_not_the_direct_reconcile`).
- Agent lib **310** (309 + 1), network lib **184**.

**Honest limitation:** the 15 Windows tests are `cfg(windows)`-gated and
therefore **compile** under `cargo test -p meshlet-network --lib --target
x86_64-pc-windows-gnu --no-run` (clean) but **do not execute on this Linux
host** — `#[cfg(target_os = "windows")]` code is not compiled on Linux at all.
Windows CI (`windows-latest`) is where they run.

## Gates

- `cargo fmt --all -- --check`: clean.
- `cargo clippy -p meshlet-agent --all-targets -- -D warnings`: clean.
- `cargo clippy -p meshlet-network -p meshlet-agent --all-targets --target
  x86_64-pc-windows-gnu -- -D warnings`: clean (only the pre-existing
  `tracing-appender` unused-workspace-dependency warning + the expected
  non-Windows icon notice).
- `cargo test -p meshlet-agent --lib`: **310 passed**.
- `cargo test -p meshlet-network --lib`: **184 passed**.
- `cargo test -p meshlet-network --lib --target x86_64-pc-windows-gnu
  --no-run`: compiles (Windows test binary built).
- `git diff --check`: clean.

## Review findings 1–3 — fixed

`verify_ordering` and `plan_interface_metrics` are pure functions over parsed
readings, so the three logic-side findings were fixed here rather than held
for hardware. All three are named errors (the kernel is never left in a
partly-applied, silently-claimed state).

1. **Metric plan vs. route-metric offset** — `verify_ordering` now also
   checks the ordered ladder against every present **physical** outlet the
   planner parked below it, not just against itself. A neighbour whose route
   metric is large enough to compose to an effective metric below an ordered
   uplink fails the gate with "did not put the configured order first".
   Virtual overlays are explicitly exempt (the planner never re-weights them,
   so gating them would be a false failure).
2. **Read-back accepts a missing ordered route as success** — a missing
   ordered outlet is now a named gate failure. The plan layer already refuses
   to re-arm an absent uplink on the next round ("no kernel default route"),
   so the gate no longer blesses a switch to an outlet the kernel does not
   route through. An ordered outlet with an unreadable effective metric
   (`0`) is likewise a failure — the gate cannot verify where the kernel put
   it, and "cannot verify" is never a win. The old test that encoded
   "vanished is not a gate failure" is flipped.
3. **`MediaType::Unknown` passes the physical gate** — `plan_interface_metrics`
   now arms only positive `Wifi`/`Ethernet` evidence. `Unknown` means
   `Get-NetAdapter` reported neither 802.11 nor 802.3 *and* the name
   classifier matched nothing (localized NIC names such as `以太网`), so it is
   rejected before any kernel change and its metric is left untouched, the same
   way an unnamed overlay's is.

New tests: `verify_ordering_beats_unordered_effective_metrics`,
`plan_rejects_unknown_media_in_order`,
`plan_leaves_unknown_media_metrics_untouched` (15 → 18).

## Probe-source alias fix (`6957084`)

Finding 4 below is fixed — without any outlet-structure change:

4. **`interface_ipv4_sync` wildcard alias**: `Get-NetIPAddress -InterfaceAlias
   '<alias>'` treats bracketed aliases as wildcard patterns (already noted for
   the diagnostics collector, which queries by `InterfaceIndex` instead). Use
   `InterfaceIndex` or escape wildcards for the probe source lookup. Fixing it
   means threading an interface index through `WindowsEgressOutlet`, which
   touches the read/plan/verify surface — left for the real-machine window
   rather than re-shaped without a Windows host to observe it on.

The "thread an index through the outlet" assumption was never the only shape.
`interface_ipv4_sync` now enumerates every IPv4 address and picks the first
row whose `InterfaceAlias` **equals** the interface name
(`Where-Object { $_.InterfaceAlias -eq '<alias>' }`). `-eq` is plain string
equality, so `ZeroTier One [db64858f…]` matches literally instead of being
read as a wildcard character class; the read signature, `WindowsEgressOutlet`,
and the plan/verify surface are untouched. Single-quote escaping is kept for
aliases containing a quote. An alias with no wildcard metacharacters resolved
identically before and after, so only the bracketed-alias case changes
behaviour — and it changes from "matches nothing → probeless" to actually
probing. The new test `interface_ipv4_script_matches_alias_exactly_not_as_wildcard`
pins the script shape (equality comparison, no `-InterfaceAlias`, quote
escaping). Gates: `cargo clippy -p meshlet-network --all-targets --target
x86_64-pc-windows-gnu -- -D warnings` clean, host clippy clean,
`cargo fmt -p meshlet-network -- --check` clean; under Wine the `egress`
filter is **19 passed; 0 failed** and the crate-wide run **226 passed;
0 failed** (18 → 19, 225 → 226).

## Residual

The stop-primary / fail-back live-fire acceptance remains, awaiting a
real-machine window.

## Test execution (honest)

The 18 `egress` unit tests are `#[cfg(target_os = "windows")]`. They
**compile** under
`cargo test -p meshlet-network --lib --target x86_64-pc-windows-gnu --no-run`
and, on this host, **execute under Wine**:

```
wine64 <meshlet_network-<hash>.exe egress --test-threads=1
  → 18 passed; 0 failed   (crate-wide: 225 passed; 0 failed)
```

That covers the pure-logic plan/gate/parse path (`plan_*`, `verify_*`,
`parse_*`, `media_*`, `outlets_*`) — no test here spawns `netsh`, `ping` or
`powershell`, so Wine execution is a faithful run of exactly this code.
Nothing that shells out is asserted; that remains the real-machine window.
