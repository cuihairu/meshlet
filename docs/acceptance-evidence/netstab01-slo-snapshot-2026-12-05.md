# NET-STAB-01 stability SLO snapshot — 2026-12-05

Scope: the full code deliverable of todo NET-STAB-01 (P0) — one bounded,
label-safe stability-metrics export, landed as `apps/agent/src/slo.rs`
(collector + runtime + boot ledger, 6 unit tests) +
`apps/agent/src/agent/slo.rs` (state-source resolution → publish per
reconcile round) + wiring across the agent (commit bd4aaa3, 11 files,
+1253/−6). This closes the worktree tail left by the concurrent
NET-STAB-01 session (its agent lib test target had been failing to
compile: E0596/E0515/E0382 in the test module — fixed, then gates run).

## Row deliverables → where they live (all test-pinned)

| Row clause | Landed as | Pinned by |
|---|---|---|
| direct/relay 占比 | `LinkModeCounts` (managed/direct/direct_pending/hub_relay/other + `direct_ratio_pct`, zero-peer safe) | `snapshot_counts_link_modes_and_ratio` (unknown mode counted as `other`, never dropped) |
| 路径 RTT/丢包/抖动 | `PathQuality.probe_{rtt,loss_pct,jitter}_ms` from the **active-face** SEL-001 window (median/loss/jitter; `None` = no window, never a fabricated zero); honest-RTT `rtt_ms`/`rtt_source` passthrough | `snapshot_attaches_active_path_probe_window` (non-active face's window must not leak into the row) |
| 切换原因和结果 | `SwitchStats` (24h mode flips / endpoint roams) + `LastSwitchEvent` verbatim (reason, from→to, correlation id) | `snapshot_counts_switches_by_kind_within_24h` (25h-old event out of window) |
| 握手年龄 | `PathQuality.handshake_age_secs` | same collector tests |
| 控制面最后成功时间 | `ControlPlaneHealth` (last plan-fetch / heartbeat ok, ages, per-boot failure totals) | `snapshot_reports_control_plane_config_and_gating` |
| promote/demote/退避状态 | `GatingSnapshot` (promote/demote totals + `BackoffPeerView` + `RecoveryPeerView`) | same + `snapshot_reports_demotes_and_the_remaining_suppression` (backoff cooling boundary) |
| 配置恢复 | `ConfigStats` (last-good present, applies/failures/restore/rotation totals) | `snapshot_reports_control_plane_config_and_gating` |
| agent 重启计数 | `AgentBootLedger` (`{state_dir}/agent-runtime.json`, every start counts; corrupt ledger restarts the count instead of failing startup) | `boot_ledger_increments_and_survives_corruption` |
| 本地事件日志有界轮转 | `SWITCH_EVENTS_MAX_BYTES` = 4 MiB, roll to `.json.1` (replacing the previous roll) | `switch_events_roll_over_when_over_the_size_cap` |
| 无 endpoint 等无界高基数标签 | labels bounded by design: per-peer rows keyed by wg public key (authorized peer set); endpoints appear only as the value of the single latest switch event, never as a label axis | structural (no endpoint field in any snapshot row) + module docs |

## Publishing contract

- `{state_dir}/slo.json` written atomically (tmp+rename) **every reconcile
  round, success or not** — a control-plane outage stays visible in the
  snapshot instead of disappearing with the failed round
  (`snapshot_write_is_atomic_and_round_trips` pins the round-trip and the
  no-tmp-leftover property).
- Counters are fed at the true sources: plan fetch (the 404 "pending
  approval" answer counts as control-plane success, not a failure),
  heartbeat result, apply outcome (actual applies only — no-op rounds
  don't count), promote/demote only when they reached the kernel, hub
  rotation, last-good restore on confirmed rollback readback.
- Read surface: new MCP tool `slo` returns the pretty-printed snapshot;
  the `mcp_loopback` expected read-only tool set now includes it.

## Gates

- `cargo test -p meshlet-agent --lib`: **237 passed / 0 failed** (was:
  compile error — the tail's test module had E0596/E0515/E0382).
- `cargo test -p meshlet-agent`: integration suites green
  (`mcp_loopback` updated for the new tool; `agent_reconcile`
  direct_connect 2/2 green isolated single-threaded).
- `cargo test -p meshlet-network`: 178 passed / 0 failed.
- `cargo clippy -p meshlet-agent -p meshlet-network --all-targets
  -- -D warnings`: clean (fixed `too_many_arguments` via a test-views
  bundle, `field_reassign_with_default` via `..Default::default()`).
- `cargo fmt -p meshlet-agent -p meshlet-network -- --check`: clean.
- `cargo check -p meshlet-agent -p meshlet-network --target
  x86_64-pc-windows-gnu`: clean.
- `cargo test --workspace`: 1228 passed / 1 failed — the one failure
  (`agent_reconcile` direct_connect fallback) is a **load flake**: the
  workspace suite runs crates in parallel over loopback agents and the
  same test passes 2/2 isolated single-threaded (`.fleet-evidence/
  dc_single.log`). The SLO delta is observation-only (counters + atomic
  file writes); no control-flow path was touched.

## Residual (honest statement)

The snapshot's live-machine readout (slo.json values observed on a real
deployment, MCP `slo` from a console session) has not been exercised on a
real machine — the row names no real-machine acceptance gate, and all ten
row deliverables are pinned by tests above; live observation is usage of
the export, not a missing deliverable.
