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
`interface_ipv4_sync` single-quote-escapes the alias. The manager feeds the
readings into the same `EgressTable`/`verify_switch` two-phase verification as
Linux; the SLO `egress` section is host-level and identical on both platforms.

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

## Residual (honest)

The four review findings on the Windows kernel that are **not** addressed in
this slice (all `cfg(windows)` executor-side, all needing a real Windows
multi-uplink machine to validate, which is the same real-machine window the
rest of NET-STAB-09 is waiting on):

1. **Metric plan vs. route-metric offset**: the planner assigns *interface*
   metrics, but effective metric = route metric + interface metric. An
   unconfigured outlet carrying a non-zero route metric can stay preferred
   even though `verify_ordering` sees the ordered pair ascending. Fix =
   verify against **effective** metrics across *all* outlets (including the
   unordered park), not just the ordered pair.
2. **Read-back accepts a missing ordered route as success**: if the primary
   loses its default route mid-apply and a backup remains, the one-element
   `present` list passes and `apply_active_backup_sync` returns `Ok` while the
   agent records a switch to an outlet that has no route. The unit test
   currently encodes this as intentional (`verify_ordering_gate`'s "vanished
   is not a gate failure" case). Revisit: distinguish "kernel revoked the path
   during a re-weight" (benign) from "the ordered outlet we just switched to is
   gone" (failure).
3. **`MediaType::Unknown` passes the physical gate**: `plan_interface_metrics`
   rejects only `Virtual`, so an adapter whose physical medium is unreadable
   (`Unknown`, e.g. `Get-NetAdapter` fell back to name classification for a
   non-physical name) can still be armed and re-weighted. Tighten to reject
   `Unknown` too, or require positive `Wifi`/`Ethernet` evidence.
4. **`interface_ipv4_sync` wildcard alias**: `Get-NetIPAddress -InterfaceAlias
   '<alias>'` treats bracketed aliases as wildcard patterns (already noted for
   the diagnostics collector, which queries by `InterfaceIndex` instead). Use
   `InterfaceIndex` or escape wildcards for the probe source lookup.

None of these are exercised by the local gates (Windows-only paths, not run
on this host) and none are claimed fixed here; they are recorded so the
real-machine window picks them up.
