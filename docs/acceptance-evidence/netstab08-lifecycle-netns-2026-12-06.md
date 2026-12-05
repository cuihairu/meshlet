# NET-STAB-08 lifecycle/corruption netns acceptance — 2026-12-06

Commit 2e59261 (`test(NET-STAB-08): pin crash restart and corrupt state
under netns`). The locally-testable rows of NET-STAB-08 (崩溃重启 / 损坏
状态) driven end to end in one netns node per row, with a static loopback
control plane. The unit pins already cover the decision layer
(`corrupt_state_file_reads_as_empty_ledger`) and the task ledger
(`ledger_corrupt_file_starts_empty_without_panic`); this pin drives the
executor chain above them.

Harness: `apps/agent/tests/agent_reconcile/netstab08_lifecycle.rs`. A fresh
`Agent` on the same `state_dir` IS a restart — the constructor reloads
every ledger from disk, exactly what a new process does. The plan is a
bare wg0 (address only, no peers/routes/nat), trivial to read back and to
sweep.

## Rows

| Row | Fault | Restart evidence |
|---|---|---|
| `netstab08_restart_converges_without_replay` | crash restart, ledgers intact | `applied.json` **byte-identical** across the restart tick (every save rewrites `applied_at`, so byte equality proves zero saves = zero applies); kernel readback unchanged |
| `netstab08_corrupt_state_replays_clean` | `applied.json` garbled + leftover `applied.json.tmp` (killed between write and rename) | ledger rewritten valid with `last_good_plan` re-persisted; **no private key material** in the file (external observation of the apply-path strip); the atomic swap consumed the `.tmp`; netns link set identical (no takeover, no new interface) |
| `netstab08_corrupt_ledgers_sweep_foreign_peer` | BOTH `applied.json` and `direct.json` garbled + a foreign peer (own keypair) injected into the kernel | replay sweeps the peer as drift (`wg show wg0 peers` empty — the corrupt direct ledger must not resurrect a keep set); readback matches; ledger valid again, no key material |

## Gates

- `cargo test -p meshlet-agent --test agent_reconcile netstab08` — run
  twice back-to-back: **3 passed / 0 failed** each (3.29 s and 3.03 s).
- `cargo test -p meshlet-agent --lib`: **263 passed / 0 failed**.
- Full workspace: **1353 passed / 0 failed** (round-9 baseline 1350 + 3);
  failure-only reverse grep (`FAILED|error\[|^error|panicked` minus
  `0 failed`) is empty.
- `cargo fmt --all --check`: clean. `cargo clippy -p meshlet-agent
  --all-targets -- -D warnings`: clean.
  `cargo check --workspace --all-targets --target x86_64-pc-windows-gnu`:
  clean.
- Missing prerequisites print `SKIP:`; `MESHLET_REQUIRE_DATAPLANE=1`
  turns the skip into a hard failure.

## Residual (honest statement)

Still real-machine, unchanged by this batch: Windows SCM auto-start and
crash recovery under the service model; power-loss/reboot drills; a failed
upgrade keeping the old data plane live (the updater crate carries its own
unit tests; the end-to-end agent round needs a real machine); and
wireguard.exe ↔ wireguard-nt backend-switch cleanup (ports/routes/residual
services). The netns pin proves the local-state half of the row's
acceptance line: corrupt or lost state never produces a garbage apply,
never takes over an interface, and never persists key material.
