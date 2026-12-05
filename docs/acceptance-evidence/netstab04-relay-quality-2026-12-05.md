# NET-STAB-04 relay-path quality measurement — 2026-12-05

Scope: the first wiring slice of the agent face left open by the domain
quality primitives (commit 9e40217). This round adds **measurement**, not
decisions: the relay path becomes observable with the same window/score
footing as the direct path. The `PathSwitchPolicy` wiring (per-peer policy
home, shadow-mode decision logging) is a separate round and no switch source
changed here.

## Why relay had no quality reading

A relayed peer has no per-spoke WireGuard peer entry on the spoke: the
demote removes it and the hub's whole-range route carries the traffic, so
handshake ages and byte counters cannot describe the relay path. The
background overlay-VIP ping, however, rides the **active** path — in Relay
state that reading IS the relay path's quality. The gap: the RTT candidate
set came from `direct_candidates()` (non-Relay only), so relay-state peers
were probed by nothing at all.

## Wiring shape

- **`apps/agent/src/relay_quality.rs`** (new):
  `RelayQualityWindows` — a per-peer sliding window of *measured* relay-path
  outcomes, reusing `meshlet_network::probe::ProbeWindow` (capacity =
  `dataplane.probe.window`). `record_probe` folds a background `RttProbe`:
  `probe_ok` → RTT sample, `probe_failed` → a real loss, `unprobed` (probe
  in flight) → **records nothing** — an unmeasured round is never folded in
  as a fabricated loss.
- **Candidate coverage** (`apps/agent/src/direct.rs`): new
  `DirectManager::managed_vips()` returns every managed peer's VIP
  regardless of link state; `enrich_direct_peers` now feeds it to the RTT
  runtime (was `direct_candidates()`), so relay-state peers keep their
  overlay ping. Direct-state faces are unchanged: the loop's relay branch
  records the window reading and skips the direct-only enrichment (no wg
  peer entry exists to read endpoint/handshake/counters from — exactly what
  those record_* calls would no-op on).
- **Recording gate** (`enrich_direct_peers`): only while the peer's link
  state is `Relay`, only measured outcomes (the `record_probe` rule above).
  While direct, the overlay ping measures the direct path and the SEL-001
  window already covers it — nothing is double-recorded.
- **Reaping**: `reconcile_direct` retains windows for live peers only
  (alongside the recovery/backoff reaps); the direct-off branch drops all.
- **SLO snapshot** (`apps/agent/src/slo.rs`): `PathQuality` gains
  - `relay_rtt_ms` / `relay_loss_pct` / `relay_jitter_ms` — the relay
    window's median/loss/jitter, **relay-mode rows only** (the window only
    accumulates while the peer rides relay, so a relay-mode row's window is
    fresh by construction; a stale direct-era window is not a live
    measurement and is not shown);
  - `effective_ms` — the unified quality score (`score_path`:
    `rtt * (1 + loss * 4) + jitter`, lower is better) over the path the row
    actually rides: the active-path SEL-001 window for
    direct/direct_pending rows, the relay window for relay rows. `None` =
    no comparable reading (empty window / no successful probe), never a
    fabricated zero.
  `SloInput` gains `relay_windows` (keyed by public key); `publish_slo`
  feeds `self.relay_quality.windows()` — same sources the measurement runs
  on. The MCP `slo` tool serves it with the rest of the snapshot.

## Gates

- `cargo test -p meshlet-agent --lib`: **258 passed / 0 failed**
  (252 after the NET-STAB-06 wiring + 6 new pins).
- New pins: `measured_outcomes_fill_the_window`,
  `unprobed_rounds_record_nothing`,
  `window_capacity_bounds_the_history`, `retain_drops_unmanaged_peers`,
  `managed_vips_cover_relay_peers_direct_candidates_do_not`,
  `snapshot_scores_the_measured_path`.
- Full agent suite: **1343-wide run green** — full agent suite green (11 suites),
  see the workspace line below; workspace: **1343 passed / 0 failed / 84 suites** (1337 baseline + 6 pins)..
- `cargo fmt --all --check`: clean. `cargo clippy --workspace
  --all-targets -D warnings`: clean..
  `cargo check --workspace --all-targets --target x86_64-pc-windows-gnu`:
  clean..

## Residual (honest statement)

- This is measurement only: no decision consumes the relay window yet. The
  `PathSwitchPolicy` comparison (direct vs relay score ratio, confirmation,
  cooldown) needs a per-peer policy home with resync-on-external-flip
  semantics and a shadow-mode window before acting — next dedicated round.
- Relay "Up-eligibility" under the health evidence model is still
  `Unknown` (no handshake, no counters for the relayed peer). If the policy
  round needs relay as a switch *target*, relay evidence must first be
  extractable (e.g. from the hub peer dump) — noted there.
- The row's acceptance scenario (real probe paths direct 20ms / relay 10ms
  and the switch-loop budget observation on real machines) stays open with
  the policy wiring.
