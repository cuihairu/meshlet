# NET-STAB-11 agent wiring — 2026-12-06

Commit `ec06b20` (`feat(NET-STAB-11): wire nat evidence through config, manager and slo`).
Step 3 of the STUN evidence line: the executor's probe round now runs on a
cadence from configuration, and the verdict reaches an observability surface —
following the same precedent as the relay-quality slice (measurement → SLO
snapshot, never a decision input).

## What landed

- **Config schema** (`crates/meshlet-config/src/agent.rs`):
  `dataplane.direct_connect.stun_servers: Vec<String>` — literal `ipv4:port`
  entries through the usual Raw-serde → field-by-field mapping layers.
  Hostnames are deliberately not resolved in this slice (no resolver
  infrastructure added); non-literal entries are dropped with a `warn` at
  agent assembly. Empty = the evidence round never runs and the SLO snapshot
  carries no `nat` section. Advisory only by contract.
- **Probe scheduling** (`apps/agent/src/direct.rs`): `DirectManager` gains
  `stun_servers` / `nat_verdict` / `last_nat_probe`, a `with_stun_servers`
  builder, and `record_nat_evidence()` — at most one round per
  `NAT_PROBE_INTERVAL` (60s; mappings move on network events, not per tick),
  each server bounded by `NAT_PROBE_TIMEOUT` (500ms, one send — a 2-server
  round is ≈1s worst case). Outcomes go straight to
  `meshlet_domain::punch_suitability` and the verdict is cached. The
  reconcile cycle calls it once per round, right after the shadow-policy
  rounds — it takes no candidate, policy or relay input, so structurally it
  cannot touch switching, candidates or peer state (zero new switch sources).
- **SLO surface** (`apps/agent/src/slo.rs`): `NatEvidence { servers, verdict,
  behavior, mapped, failure, reason }` — a flattened `PunchSuitability`
  (verdict kinds `suitable / undetermined / costly / no_evidence`; the
  mapping-behavior and failure labels reuse the domain's `as_str()`
  snake_case). `SloSnapshot.nat: Option<NatEvidence>` (`None` = not
  configured / first round not run yet); fed by `publish_slo` from the
  manager's cached verdict + server count.
- **Domain labels** (`crates/meshlet-domain/src/presence/p2p/nat.rs`):
  `StunFailure::as_str()` and `NatMappingBehavior::as_str()` snake_case
  labels for snapshot/log surfaces.

## Why SLO, not the decision log (recorded decision)

The decision log is a per-peer schema (`DecisionEvent` requires a
`public_key`); STUN evidence is host-level — there is no honest peer key to
fill. The relay-quality round (da57c0f) already set the precedent: a
measurement surface lands in the SLO snapshot; a decision-log entry appears
only when an executor starts consuming the evidence (then it would write a
per-peer punch-probe event carrying `PunchSuitability::reason()`).

## Tests — all loopback, zero external network

- domain: label test (`labels_are_snake_case_for_snapshot_surfaces`), 13 nat
  tests total.
- config: `agent_direct_connect_parses_stun_servers` (two entries parse;
  default empty), 43 config tests total.
- agent manager: two fixed-mapping mock servers → `Suitable` cached; a
  mock that answers once then goes silent → the cadence gate keeps the
  cached verdict on the immediate second call (no re-probe); silent mock →
  `NoEvidence { Some(Timeout) }`; no servers → no-op, verdict stays `None`.
  Note the loopback constraint that shaped these: `probe_one` binds a fresh
  ephemeral socket per probe, so honest echo mocks necessarily observe
  different client ports per server (that classifies `AddressDependent`) —
  the `Suitable` path needs mocks that answer with a fixed mapping.
- agent slo: verdict-flattening tests (suitable carries behavior + mapped
  string; costly/symmetric; no_evidence names the real failure; `None`
  verdict → no section).

## Gates

- `cargo fmt --all`: clean.
- `cargo clippy -p meshlet-agent -p meshlet-config -p meshlet-domain
  --all-targets -- -D warnings`: clean.
- `cargo check --workspace --all-targets --target x86_64-pc-windows-gnu`: clean.
- Full workspace: **1390 passed / 0 failed** (post-round-12 baseline 1380 + 10 new:
  1 domain label test, 1 config parse test, 4 manager, 4 slo; agent lib 271,
  config 43, domain nat 13 in isolated runs). `cargo test --workspace` exit 0
  (cargo test exits non-zero on any failure).

## Residual (honest statement)

Still open on this row: an executor that actually consumes the verdict
(punch-budget allocation / probe backoff keyed off `Costly`), the
decision-log face of that consumption, and the IPv6 direct-candidate half,
gated by the row's own prerequisite (address model / API / routes / firewall
fully IPv6-capable). No real-network probe has been exercised — every test
runs against loopback mocks by design.
