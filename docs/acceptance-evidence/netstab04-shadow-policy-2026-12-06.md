# NET-STAB-04 shadow switching-policy wiring — 2026-12-06

Commit 91597db (`feat(NET-STAB-04): shadow relay switch decisions in the
agent`). The residual left by the 2026-12-05 relay-quality measurement face:
the domain `PathSwitchPolicy` now has a per-peer home in the agent and runs
one **shadow round per managed peer per direct reconcile round** — decisions
are logged to the decision journal and nothing else.

## What landed

- `apps/agent/src/path_policy.rs` — `ShadowPathPolicies` (one
  `PathSwitchPolicy` per managed peer, `retain` mirrors
  `RelayQualityWindows`) plus the evidence-assembly functions
  (`direct_evaluation` / `relay_evaluation` / `quality_window`).
- `apps/agent/src/agent/direct.rs` — `record_shadow_policy_rounds`, called
  after `enrich_direct_peers` so the relay windows carry this round's
  measured outcomes; each peer's decision is appended to
  `agent-decisions.jsonl` as a `DecisionEvent` with `action: "shadow"` and
  `from_mode == to_mode` (so no `mode_flip` and no switch event can ever be
  produced — zero new switch sources).

## Resync-on-external-flip

The home is fed the manager's actual link state every round (`Direct` for
verified links; `Relay` for relay **and** `direct_pending` — a pending peer
carries no AllowedIPs until verified, its traffic still rides the hub
route). A policy whose current path disagrees with reality (executor
promote/demote, a hand-run `wg set`, a ledger restart) is rebuilt from the
actual state and the log line says so
(`policy resynced to <kind> after an external flip; …`). The shadow layer
always follows reality and never contradicts it.

## Evidence honesty (what each path carries)

| Path | While riding it | Other path |
|---|---|---|
| direct | active SEL-001 face window + real handshake + overlay counters; `direct_pending` carries its issued endpoint's window (the peer entry exists and that face is probed) + its real handshake | — |
| relay | the overlay-VIP ping window (`relay_quality`), which in relay state IS the relay measurement | no live relay measurement while riding direct — a stale direct-era window is not a reading; the evaluation stays quiet |

Consequence: while riding relay, the direct path has no peer entry to read
(`Never` / `NotProbed` / `NoCounters`) → the health model answers
`Unknown`, and `Unknown` never switches. The shadow log names that evidence
gap every round instead of pretending a switchable comparison exists. The
interesting rehearsal is the promotion direction: a `direct_pending` peer
with a real fresh handshake and a real probe window CAN arbitrate `Up`, so
the shadow decision legitimately shows what the policy *would* do
(confirm holds, then `switch:direct` after `CONFIRM_ROUNDS`) — observable
in the log while the executor's own recovery gate keeps deciding reality.

## Pins

`cargo test -p meshlet-agent --lib path_policy` — 5:

- `confirmation_builds_and_an_external_flip_resets_it` — streak builds
  (`confirmed 1/3`, `2/3`), an executor demote resyncs and resets it, and
  after the rebuild the improved direct path reaches `SwitchTo(Direct)` in
  the decision (logged, not acted).
- `matching_state_never_resyncs` — a sub-threshold candidate holds every
  round with no resync.
- `retain_drops_unmanaged_peers`.
- `direct_evaluation_maps_missing_handshakes_by_link_state` —
  `direct`+missing → `Unreadable`; `direct_pending`/`relay`+missing →
  `Never`; present → `Observed`.
- `relay_evaluation_requires_an_actual_ride` — riding + window → real
  probe evidence and quality; not riding → quiet + `QualityWindow::none()`
  even when a stale window exists.

## Gates

- `cargo test -p meshlet-agent --lib`: **263 passed / 0 failed**
  (round-6 baseline 258 + 5).
- Full workspace: **1350 passed / 0 failed** (baseline 1345 + 5);
  failure-only reverse grep (`FAILED|error\[|^error|panicked` minus
  `0 failed`) is empty.
- `cargo fmt --all --check`: clean. `cargo clippy -p meshlet-agent
  --all-targets -- -D warnings`: clean.
  `cargo check --workspace --all-targets --target x86_64-pc-windows-gnu`:
  clean.

## Residual (honest statement)

- The shadow layer performs **no switching**. Promoting a shadow decision
  into an acted-on switch is deliberately out of scope until the
  real-machine budget observation (direct 20 ms / relay 10 ms switch-loop
  budgets) has run — the todo row stays open for that window.
- Relay-side voluntary switching stays unreachable under the current
  evidence model by design: while riding direct there is no relay
  measurement, and while riding relay the direct path lacks handshake
  evidence until promotion. The shadow log makes those gaps visible rather
  than papering over them.
- The `shadow` action doubles the per-peer decision-log volume (one extra
  JSON line per peer per 30 s round); the existing 8 MiB rotating cap on
  `agent-decisions.jsonl` bounds it.
