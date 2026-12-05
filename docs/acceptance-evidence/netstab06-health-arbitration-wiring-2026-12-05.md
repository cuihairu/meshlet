# NET-STAB-06 multi-signal health arbitration wiring — 2026-12-05

Scope: the executor face of todo NET-STAB-06 left open by the domain slice
(commit 4924a9c) — the agent's direct-link decision now arbitrates through
the domain multi-signal verdict (`arbitrate_path_health`) at the one point
that declares an established path dead, and the SLO snapshot carries the
per-path verdict.

## Wiring shape

- **Traffic evidence sampling** (`apps/agent/src/direct.rs`
  `DirectManager::record_peer_status`): consecutive wg-dump byte counters
  become a per-peer `TrafficEvidence` — advancing (strongest liveness),
  frozen (silence, not failure), `NoCounters` (first sample, no delta).
- **Probe evidence** (`apps/agent/src/probe.rs` `probe_evidence`): the
  active path's SEL-001 window as a raw `ProbeEvidence::Window{loss_rate,
  samples}` — same active-path scope as the SEL-003 degraded map; missing /
  empty window stays `NotProbed` (no evidence, never a fabricated failure).
- **Demote guard** (`direct.rs` `plan_updates_logged_with_trust`): an
  **established** direct link judged dead by handshake age alone goes
  through the full arbitration before falling back. Advancing overlay
  traffic withholds the demote (rule 1: a path carrying real application
  data is demonstrably not dead); everything else keeps the legacy
  handshake-only demote. Deliberately conservative so no deployment
  regresses:
  - SEL-001-off deployments keep their true-death fallback — an unknown
    verdict never *confirms* a death, but it does not overturn the
    classifier either (demote proceeds, reason carries the verdict).
  - The SEL-003 degradation fallback stays byte-blind by design (a
    lossy-but-flowing path is degraded, not alive — that gate is pinned by
    the 2026-11-13 SEL-002 acceptance and the fliploop fixes).
  - `DirectPending` attempt-budget demotes are untouched (an attempt
    timeout is not a "down" declaration).
- **Context inputs**: control-plane online (autonomy ledger view, the
  NET-STAB-03 wiring) and underlay-changed (net watcher's last wake,
  recent = within DIRECT_HEALTH_WINDOW_SECS) ride in as diagnostic context
  only — appended to unknown/down reasons, never flipping a verdict.
  The evidence travels as one `PathHealthContext` (probe windows + context;
  traffic merged from the manager inside `apply_plan`); legacy wrappers
  (`plan_updates_logged`, `plan_updates`) pass an inert context that is a
  provable no-op.
- **SLO verdicts** (`apps/agent/src/slo.rs`): `PathQuality.verdict` /
  `verdict_reason` — the up/unknown/down verdict with its evidence string
  rides in `slo.json` per peer (relay links carry none); the MCP `slo`
  tool reads it. Same arbitration, same sources the state machine sees.
- `last_net_wake` moved from a run-loop local to an `Agent` field so the
  underlay context and the SLO view share one source.

## Gates

- `cargo test -p meshlet-agent --lib`: **252 passed / 0 failed**
  (247 after the NET-STAB-03 wiring + 5 new pins).
- New pins: `traffic_evidence_tracks_sample_deltas`,
  `advancing_traffic_withholds_the_handshake_stale_demote`,
  `silent_path_demote_proceeds_with_arbitration_evidence`,
  `probe_evidence_extracts_windows_and_leaves_gaps_honest`,
  `snapshot_arbitrates_path_verdicts`.
- Full agent suite: **270 ok across 10 suites / 0 failed**; workspace:
  **1337 ok across 84 suites / 0 failed**.
- `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
  -D warnings`, `cargo check --workspace --all-targets --target
  x86_64-pc-windows-gnu`: all clean.

## Residual (honest statement)

- The guard is unit-pinned (advancing withholds; silent demote carries
  arbitration evidence; probe-off keeps the legacy demote), but the
  fault-injection acceptance (real netns: ICMP blackhole with live traffic,
  handshake freeze under load) and the real-machine window stay open —
  the row remains unchecked for those clauses.
- The demote guard today only *withholds*; it does not add verdict-driven
  switches. NET-STAB-04's quality model consumes verdicts at the candidate
  selection face in its own round.
