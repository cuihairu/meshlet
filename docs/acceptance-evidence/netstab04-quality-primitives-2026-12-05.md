# NET-STAB-04 direct/relay quality primitives — 2026-12-05

Scope: the domain-layer slice of todo NET-STAB-04 (P1, priority batch B) —
unified direct/relay quality evaluation and the switching policy, landed as an
isolated, fully unit-tested module `crates/meshlet-domain/src/quality.rs`
(commit 9e40217). **Not yet wired into the agent** — `apps/agent` faces are
owned by the concurrent NET-STAB-01 session; end-to-end and real-machine
acceptance (direct 20ms/relay 10ms through the live probe path, switch-loop
observation on real links) remain open until wiring.

## Model composition (the todo's "在安全和路由约束之后" ordering)

1. Safety/routing constraints stay upstream: direct promotion still requires
   the verified handshake plus empty AllowedIPs contract of
   `p2p::on_probe` / `p2p::direct_peer_allowed_ips`; the policy never
   overrides a trust/routing decision.
2. Liveness gates via `health::arbitrate_path_health` (NET-STAB-06): a path
   must arbitrate `Up` before the policy may switch to it; `Unknown` is never
   a switch target (缺证据永不切换); handshake and real-traffic progress enter
   the model through this gate.
3. Quality (this module): among liveness-eligible paths the probe window is
   scored `effective_ms = rtt * (1 + loss * 4) + jitter * 1.0`; both path
   kinds (direct/relay) go through the identical pipeline — relay is a
   first-class path kind, not an implicit fallback.

## Policy gates

- **Degraded-candidate gate**: `loss_rate >= SWITCH_TARGET_MAX_LOSS_RATE`
  (0.2, mirroring the executor's 20% loss-spike threshold) disqualifies a
  candidate regardless of its RTT samples — a half-broken path is never
  promoted onto.
- **Improvement ratio, asymmetric by cost**: leaving direct for relay needs
  `MIN_IMPROVEMENT_RATIO = 1.3` (relay bills hub bandwidth, so near-parity
  keeps the cheaper direct path); returning to direct needs only
  `IMPROVEMENT_TO_DIRECT_RATIO = 1.0` (strictly better).
- **Continuous confirmation**: `CONFIRM_ROUNDS = 3` consecutive winning
  rounds — one low-RTT sample never switches (不做单次最低 RTT 切换).
- **Cooldown**: `SWITCH_COOLDOWN_SECS = 30` after any executed action
  (mirrors the executor's `switch_cooldown_secs`).
- **Safety bypasses the cooldown**: current path arbitrating `Down` (prior
  success + converging failure evidence, per NET-STAB-06) with the other path
  `Up` falls back immediately — 失败时 relay 保底; a dead path must not hold
  traffic hostage.
- **Rollback**: within the 30s grace after a voluntary switch, the previous
  path coming back live while the new path dies rolls **back** once per
  switch episode (`RollbackTo`); outside the grace it is a plain fallback;
  after the one rollback the label is spent (no ping-pong loop).
- **No-reading discipline**: a path with an empty window, no successful probe,
  or non-finite values has no score (`score_path` returns `None`) and can
  neither win nor be compared against — same semantics as the executor's
  "current path has no window → no switch" rule (c4e5038 lesson).

## Unit test mapping (18 new tests, lib 229 total)

| todo acceptance clause | tests |
| --- | --- |
| direct 20ms/relay 10ms and the reverse | `materially_better_relay_wins_after_confirmation`, `better_direct_takes_the_session_back_from_relay` |
| 劣化 relay 不因单次低 RTT 被选中 | `degraded_relay_is_never_a_switch_target` (1ms sample, 90% loss), `never_handshook_direct_cannot_be_promoted` |
| 持续抖动不引发切换环 | `alternating_quality_does_not_flip_flop`, `cooldown_bounds_voluntary_switch_rate`, `jitter_weighs_equally_with_rtt_at_equal_median` |
| direct 晋升仍经握手验证 / relay 保底 | `dead_current_falls_back_to_live_relay`, `handshake_only_path_is_fallback_not_voluntary_target`, `current_without_window_holds` |
| 回滚 | `rollback_within_grace_is_once_per_episode`, `fallback_outside_grace_is_not_rollback` |
| scoring semantics | `effective_score_combines_loss_and_jitter`, `empty_or_unreadable_windows_have_no_score`, `path_kind_strings_and_default_start`, `decision_and_action_strings` |

## Gates

- `cargo fmt --all --check` — clean
- `cargo clippy -p meshlet-domain --all-targets -- -D warnings` — clean
- `cargo check -p meshlet-domain --target x86_64-pc-windows-gnu` — clean
- `cargo test -p meshlet-domain` — 229 lib + 6 doc tests, 0 failed
  (baseline 211 + 6; 18 new)
- No new dependencies; the pre-existing `unused workspace dependency
  tracing-appender` manifest warning is unrelated to this batch.

## Remaining (kept unchecked in todo)

- Agent wiring (executor feeds `PathEvaluation` per probe round; decision
  actions map onto the direct/relay apply faces) — blocked on the NET-STAB-01
  session's file faces.
- Real-machine acceptance: constructed direct/relay quality scenarios and
  switch-loop budget observation on real links, after wiring.
