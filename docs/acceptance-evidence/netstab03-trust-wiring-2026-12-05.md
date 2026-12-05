# NET-STAB-03 control-plane trust boundary wiring — 2026-12-05

Scope: the executor face of todo NET-STAB-03 left open by the domain slice
(commit c4970ce) — the agent tick now classifies every plan-fetch outcome
through the domain local-trust boundary, records the autonomy ledger, and
withholds the last-good restore while authorization is explicitly voided.

## Wiring shape

- **Classification at the HTTP boundary** (`apps/agent/src/server.rs`):
  `PlanFetchError::Status(code, body)` / `Transport(detail)` — the status
  code survives where it is available; the rendered `message()` text is
  byte-identical to the pre-split §12.2 strings. A contract parse failure
  classifies as `Transport` (a body we cannot trust is no verdict).
  `fetch_plan` keeps its `Err(String)` shape as a thin wrapper.
- **Tick mapping** (`agent/mod.rs` `plan_fetch_effect` →
  `decide_local_trust`): success = `ReachableHealthy` (lifts an explicit
  void, closes the offline window); transport / 404 / 408 / 429 / 5xx =
  `KeepLocalState` (no verdict — the last-good plan and authorization stay
  trusted, the data plane keeps running: structurally, the round simply
  returns without reconciling); 401/403/410 = `Revoked`.
- **Explicit revocation** (`note_control_plane_contact`): recorded in the
  in-memory `AutonomyLedger` (offline windows, transient failures,
  voided count, longest offline, last recovery), warn-logged distinctly,
  and `auth_voided` is set. The void survives transient control-plane
  outages and is lifted only by a healthy contact.
- **Restore gate** (`agent/reconcile.rs` `fail_transition`): while
  `auth_voided`, the last-good restore is withheld — the domain red line
  "the agent must not restart from local state alone" applied to the one
  code path that does exactly that. A healthy contact re-authorizes and
  the gate opens again.
- **SLO snapshot**: `ControlPlaneHealth.autonomy` (the `AutonomySummary`
  view) rides in `slo.json`; the MCP `slo` tool reads it.
- **Credential expiry**: the bearer device token carries no local expiry
  today, so `credential_expires_at` is `None` (never treated as expired).
  The expiry half of the boundary gains an input only when the token
  schema carries an expiry — noted as out of scope, not silently assumed.

## Gates

- `cargo test -p meshlet-agent --lib`: **247 passed / 0 failed**
  (244 after the NET-STAB-05 wiring + 3 new pins).
- New pins: `plan_fetch_effects_follow_the_local_trust_boundary`
  (Transport/404/408/429/503 keep; 401/403/410 revoke),
  `plan_fetch_failures_classify_into_status_and_transport` (the HTTP
  boundary keeps the code and the §12.2 text),
  `snapshot_carries_the_autonomy_ledger` (summary round-trips into
  `ControlPlaneHealth`).
- fmt / clippy `--all-targets -D warnings` / windows-gnu cross check:
  clean (numbers in the todo note commit).
- Full agent + workspace suites: recorded in the todo note commit.

## Residual (honest statement)

- The `fail_transition` gate itself is not directly unit-pinned: reaching
  it requires a 401-answering control plane plus an apply-failure chain in
  the netns harness. The classification feeding it is pinned (above); the
  gate is three lines reading one flag set by that pinned classification.
- Real-machine acceptance (server stopped → data plane continues on
  last-good; server back → revision convergence; token revoked → distinct
  behavior) stays open and needs a stoppable deployment — the row stays
  unchecked for that clause.
