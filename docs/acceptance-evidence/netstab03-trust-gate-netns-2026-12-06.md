# NET-STAB-03 last-good gate netns acceptance — 2026-12-06

Commit 11560e6 (`test(NET-STAB-03): pin the last-good gate under netns 401
loopback`). Harness:
`apps/agent/tests/agent_reconcile/netstab03_trust_gate.rs` — the residual
left by the 2026-12-05 trust-boundary wiring: the `fail_transition` gate
itself, driven end to end by a real 401-answering control plane and a real
kernel apply failure, in one netns node.

## What the harness proves

One netns node (shared `Topology::setup`, suffix `3t`), a loopback
control-plane mock whose plan-fetch endpoint (`GET
/api/v1/agent/device/desired`) hot-swaps between a 401 answer and a 200 +
good-plan JSON (everything else is `{}`/`[]`-acknowledged, connection
semantics like the existing endpoints mock). The apply-failure input is a
plan carrying a route that overlaps the netns' foreign underlay connected
route — the H3 preflight rejects it **before any kernel write**, which
makes the failure deterministic.

| Step | Control plane | Reconcile / tick result | Kernel evidence |
|---|---|---|---|
| good apply | — | `Ok` | readback matches the good plan |
| rejected apply, no void | healthy | `Err("… H3: route 10.98.0.0/24 …; restored last good plan")` | readback still matches the good plan |
| 401 loopback | answers 401 | `tick` → `Err("server returned 401: …")` | — |
| gate closed (voided) | — | `Err("…; last good restore withheld: authorization voided")` | readback still matches the good plan (zero drift) |
| healthy contact | 200 + good plan | `tick` → `Ok` (void lifted) | — |
| gate reopened | — | `Err("…; restored last good plan")` again | readback matches the good plan |

The withheld message is the only observable of `auth_voided` — nothing
else produces that string — so the message plus the kernel readback pin
the gate without exposing agent internals. The good plan is a bare wg0
(address only, no peers/routes/nat) so the ledger's last-good is trivial
to restore and read back.

## Gates

- `cargo test -p meshlet-agent --test agent_reconcile netstab03` — run
  twice back-to-back: **1 passed / 0 failed** each (3.55 s and 3.75 s).
- `cargo test -p meshlet-agent --lib`: **258 passed / 0 failed**
  (unchanged — no lib code moved this round).
- Full workspace: **1345 passed / 0 failed / 84 suites** (round-7 baseline
  1344 + this suite's 1 pin); failure-only reverse grep
  (`FAILED|error\[|^error|panicked` minus `0 failed`) is empty.
- `cargo fmt --all --check`: clean. `cargo clippy -p meshlet-agent
  --all-targets -- -D warnings`: clean.
  `cargo check --workspace --all-targets --target x86_64-pc-windows-gnu`:
  clean.
- Missing prerequisites (passwordless sudo / wg / kernel module) print
  `SKIP:`; `MESHLET_REQUIRE_DATAPLANE=1` turns the skip into a hard
  failure.

## Residual (honest statement)

- The real-machine rows remain open and unchanged: server stopped → the
  data plane keeps running on last-good; server back → revision
  convergence; token revoked → distinct handling. The netns pin proves the
  gate logic and its tick-side classification against a real HTTP 401 and
  a real kernel rejection, not production server behavior.
- `publish_slo` runs in the run loop, not inside `tick()`, so the autonomy
  ledger view is not observable via `slo.json` when driving `tick()`
  directly — the pin observes the gate through its decision string instead.
  No production surface changed.
