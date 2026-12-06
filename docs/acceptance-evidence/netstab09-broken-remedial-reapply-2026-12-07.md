# NET-STAB-09 broken two-phase verdict consumption (remedial re-apply) — 2026-12-07

The row's declared slice after the metered work: `broken 判定消费待未来片`
(a new switch source needs its dedicated round). This round lands it **without**
creating a switch source.

## What landed

- **Remedial re-apply** (`apps/agent/src/egress.rs`): a `broken` verdict from the
  two-phase check (the tunnel never re-keyed within `WG_SESSION_STALE_SECS`
  after the flip) re-pins **the order the decision layer already decided** —
  re-running the executor's del+add re-initiates the WireGuard handshake the
  same switch already asked for. It never selects a different outlet: the
  domain table keeps sole ownership of route selection, and `applied_switches`
  keeps its decision-layer meaning.
- **Cadence gate** (`EGRESS_REAPPLY_REPAIR_SECS = 30`, matching the decision
  layer's anti-flap interval): a tunnel that keeps failing to re-key gets one
  re-apply per window — bounded repair, not a re-apply storm. The gate advances
  **only on success**; a failed re-apply leaves `last_repair_at = None` so the
  next round retries (with the error surfaced by name), and never counts toward
  `broken_reapplies`.
- **Observation**: `EgressEvidence.broken_reapplies` (a dedicated counter — a
  repair is not a switch), rides the SLO snapshot (`#[serde(default)]` so an
  older snapshot still decodes); `verification` keeps its `pending`/`verified`/
  `broken` meaning, `pending` never triggers a repair.
- **Conservative form**: the verdict's `broken` state was always a *failure
  signal* (the route flip landed but the tunnel did not follow), not a *ranking*
  signal; the re-apply changes nothing about which outlet is active — it only
  asks the kernel to be where the decision layer already put it.

## Tests (+3 manager, 15 → 18)

- `broken_verification_reapplies_the_decided_order_without_a_switch`: the
  re-apply re-pins exactly the decided order (`[up1, up2]`), `applied_switches`
  stays 1, the decision layer's active never changes.
- `broken_repair_stops_when_verified_and_is_cadence_gated`: quiet on `verified`;
  inside the 30s repair window → no re-apply; one repair per window, no storm.
- `failed_remedial_reapply_surfaces_and_retries`: the error is surfaced by name
  (`remedial re-apply failed`), the failed repair is not counted, and the next
  round retries (the gate does not advance on failure).

## Gates

- `cargo fmt --all -- --check`: clean.
- `cargo clippy -p meshlet-domain -p meshlet-network -p meshlet-config -p
  meshlet-operations -p meshlet-agent --all-targets -- -D warnings`: clean
  (one pre-existing workspace-manifest `unused workspace dependency` warning,
  unrelated).
- `cargo check --workspace --all-targets --target x86_64-pc-windows-gnu`:
  clean.
- Full workspace `--no-fail-fast` on the pushed (rebased) tree:
  **1485 passed / 0 failed**, failure reverse-grep empty, exit 0. (This
  slice's own contribution is the +3 manager tests, 15 → 18; the base grew
  past the earlier 1439 because the rebase pulled in other concurrent
  sessions' commits that landed on main while this slice was in flight.)

## Honest residual

- A `broken` verdict on an idle tunnel without keepalive is not proof of
  failure (the round-17 doc already says: consumers treat it as observation,
  not alarm). The re-apply is the *mild* consumption — it re-pins the route
  and lets the kernel re-initiate; it does not tear the tunnel down, does not
  switch outlets, and does not feed the verdict back into ranking. If the
  re-apply repeatedly fails to produce a handshake, that is exactly what the
  `broken_reapplies` counter + `last_error` are for to be observed on a
  real-machine window.
- Live-fire (a flip followed by a tunnel that fails to re-key, on real
  cellular hardware) waits for the real-machine window like the rest of the
  row.
- `broken` on a *successful* re-apply: the next round re-judges; once the
  handshake re-keys, `verified` and the repair loop goes quiet.
