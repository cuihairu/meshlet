# NET-STAB-09 egress active-backup domain slice — 2026-12-05

Scope: the domain-layer slice of todo NET-STAB-09 [P2] — outlet-level health
tracking and primary/backup (static + dynamic) selection for the
broadband + cellular / dedicated-line scenario. Landed as
`crates/meshlet-domain/src/egress.rs` (commit 6cde994). **Not wired into the
agent** (`apps/agent` + `meshlet-network` are owned by the concurrent
NET-STAB-01 session); route isolation and the WireGuard two-phase validation
named by the todo stay at that executor face. Real-machine acceptance (fail
the primary, traffic recovers over the backup, hysteresis failback) remains
open until wiring.

## Model rules (the todo's clauses)

- **主备及动态主备**: plan = priority list (first = primary, rest = backups in
  order). Active holds until the primary hard-fails (static), and returns to it
  only after recovery holds stable (dynamic): `FAILBACK_STABLE_SECS = 60`
  hysteresis window + `MIN_SWITCH_INTERVAL_SECS = 30` anti-flap gate, both
  bypassed when the active outlet is hard Down (staying on a dead outlet is the
  worse failure mode).
- **出口级路径和健康状态**: `EgressOutlet` probe state machine — first failure
  = Suspect, `DOWN_THRESHOLD_FAILS = 3` consecutive = Down, one success from
  Down = Suspect (a real reply is evidence the link answers), `UP_THRESHOLD_SUCCESSES = 2`
  consecutive = Healthy. Counters reset each other, so an alternating probe
  stream never crosses a threshold. Stale evidence (`PROBE_STALE_SECS = 90` of
  probe silence) ages Healthy → Suspect only — a dead prober never fails over
  the mesh by itself, and never lifts a Down outlet.
- **不做完整聚合 (red line pinned in types)**: the decision returns at most one
  switch target per tick and the table exposes exactly one active id; nothing
  computes combined bandwidth. Selection iterates the plan only — an outlet
  outside the plan keeps its evidence in the table but can never be activated.

## Test mapping (11 unit tests)

degrade/recover thresholds with hysteresis; alternating probes never cross a
threshold; stale evidence ages Healthy→Suspect only (never lifts Down, never
touches never-probed outlets); bootstrap activates the primary; primary hard
Down fails over immediately; Suspect primary does not fail over; no usable
outlet holds instead of switching to nothing; failback waits out the stability
window; primary flap resets the window; anti-flap gate defers failback right
after a switch; lower-priority backup never displaces the active; silent plan
row counts as fresh-Healthy while out-of-plan ids are never selected; no
aggregation surface exists (two healthy backups ≠ merge).

## Gates

- `cargo test -p meshlet-domain`: 256 green (245 baseline + 11 new)
- `cargo clippy -p meshlet-domain --all-targets -- -D warnings` green
- `cargo check -p meshlet-domain --target x86_64-pc-windows-gnu` green
- `cargo fmt --all --check` green

## Open (wiring + real machine)

Agent probe feed into `EgressTable::record_probe` + `decide_switch` per tick;
route isolation and WG two-phase validation at the executor; configurable
cellular billing / priorities; live failover acceptance — 待窗口.
