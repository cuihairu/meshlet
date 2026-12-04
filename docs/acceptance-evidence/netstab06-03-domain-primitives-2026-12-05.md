# NET-STAB-06 / NET-STAB-03 domain primitives — 2026-12-05

Scope: pure domain-layer primitives for multi-signal path health arbitration
(NET-STAB-06, P0) and the control-plane offline trust boundary (NET-STAB-03,
P1), landed as isolated, fully unit-tested modules in `meshlet-domain`.
**Not yet wired into the agent** — `apps/agent` faces are owned by the
concurrent NET-STAB-01 session; real-machine acceptance scenarios (fault
injection, restart-from-local-state, recovery apply counts) remain open until
wiring.

## NET-STAB-06 — `crates/meshlet-domain/src/health.rs` (commit 4924a9c)

Three-state verdict `PathVerdict { Up{on}, Unknown{why}, Down{why} }` with an
evidence string, mirroring the source-stating discipline of `presence.rs`.

Inputs (`PathSignals`):
- `HandshakeEvidence`: `Observed{age_secs}` / `Never` / `Unreadable`
- `ProbeEvidence`: `Window{loss_rate, samples}` / `NotProbed`
- `TrafficEvidence`: `Advancing{rx,tx}` / `Frozen{rx,tx}` / `NoCounters`
- `control_plane_online: Option<bool>`, `underlay_changed: bool` — diagnostic
  context only, appended to reasons, never flip the verdict.

Arbitration order (first match wins):
1. advancing overlay counters ⇒ `Up` (real bytes are the strongest evidence);
2. fresh handshake (`age <= DIRECT_HEALTH_WINDOW_SECS = 240`, reused from
   `p2p`) ⇒ `Up` — total probe loss never overrides it (ICMP 全丢不覆盖新鲜握手);
3. down requires prior success: stale/unreadable handshake AND window with
   `samples >= 1 && loss_rate >= 1.0` AND frozen/no counters ⇒ `Down` naming
   all converging signals (`Never` stays `Unknown`: "broken" cannot be told
   apart from "never established");
4. everything else ⇒ `Unknown` naming what is missing (缺证据不触发误切);
   zero-sample windows carry no information.

13 unit tests map the todo acceptance scenarios 1:1, including
`real_traffic_overrides_everything`, `fresh_handshake_survives_total_probe_loss`,
`underlay_only_failure_classifies_down`,
`never_handshook_with_total_loss_is_unknown_not_down`,
`control_plane_offline_does_not_flip_data_plane`.

## NET-STAB-03 — `crates/meshlet-domain/src/trust_boundary.rs` (commit c4970ce)

- `ControlPlaneObservation { Transport, Status(u16) }`:
  - 401/403/410 ⇒ `Revoked` (explicit deauthorization voids local state);
  - transport failures and 404/408/429/5xx ⇒ `KeepLocalState`
    (临时 HTTP/DNS 超时不得被当成撤权 — the last-good plan/relay set stays
    locally trusted, data plane keeps running);
  - 200/202 ⇒ `ReachableHealthy`.
- Credential expiry is decidable locally (`credential_expires_at`): expired ⇒
  `Expired` (voids authorization even with a healthy control plane); unknown
  or unparseable expiry is never treated as expired.
- `converge_revision(local, offered)` ⇒ `Same` (zero apply after recovery —
  no spurious re-apply), `Forward{from,to}`, `Rollback{local,offered}`
  (flagged, never auto-downgrade).
- `AutonomyLedger`: offline window count, transient failure count,
  authorization-voided count, `max_offline_secs`, `last_recovery_secs`
  (验收的「记录最长离线时间和恢复时间」), with revocation closing the window.

10 unit tests cover the acceptance matrix (transport keeps state, transient
statuses are not revocation, explicit denial voids, local expiry voids without
server, revision convergence, ledger windows/revocation).

## Gates (both commits)

- `cargo fmt -p meshlet-domain --check` — clean
- `cargo clippy -p meshlet-domain --all-targets -- -D warnings` — clean
- `cargo test -p meshlet-domain` — 211 passed, 0 failed
  (includes the 13 `health::tests` and 10 `trust_boundary::tests`)

Cross-check on shared working tree: only `health.rs`, `trust_boundary.rs`,
`lib.rs` (domain) were staged per commit; the concurrent sessions'
`apps/agent` / `meshlet-network` faces were not touched.

## Remaining for full item closure

- Wire `arbitrate_path_health` into the agent's path-decision loop
  (needs NET-STAB-01 surfaces) and run fault-injection acceptance on a real
  link: 禁 ICMP / 停 server 保业务 / 只断 underlay / 只断 overlay / 真实断链
  回退预算内完成并留可诊断原因.
- Wire `decide_local_trust` + `AutonomyLedger` into the agent's
  control-plane client loop and run: 停 server 后已有业务持续、仅本地状态重启
  agent 恢复或明确拒绝、server 恢复后无多余 apply、真实撤权/凭据失效不错误
  沿用、最长离线与恢复时间记录.
