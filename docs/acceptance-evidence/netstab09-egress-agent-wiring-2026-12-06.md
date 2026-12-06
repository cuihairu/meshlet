# NET-STAB-09 egress agent wiring — 2026-12-06

Commit `f89c3c1` (`feat(NET-STAB-09): wire egress active-backup manager
through config, agent and slo`). The manager half of the active-backup
design: the agent now consumes the round-15 route primitive — config
schema → probe/decision loop (`EgressManager`) → `SwitchDecision` →
`apply_active_backup_sync` — with the evidence riding the SLO snapshot.

## What landed

- **Config** (`crates/meshlet-config`): `dataplane.egress.active_backup`
  (list of uplink interface names, first = preferred). Duplicate and
  empty names are `ConfigError::InvalidDataPlane` rejections; absent
  section = empty list = feature off. `Raw*` house style.
- **Manager** (new `apps/agent/src/egress.rs`, platform-neutral; the
  kernel face is `cfg(target_os = "linux")`):
  - `EgressKernel` trait (`outlets` / `apply_order` / `probe`),
    `LinuxEgressKernel` binds the round-15 backend methods and
    `run_ping_rtt_on_interface`.
  - `round()` on a 30 s cadence gate (hooked into the direct cycle after
    `record_nat_evidence`): read outlets → probe each gateway → feed
    `record_probe`/`age_evidence` → `decide_switch` → apply.
  - Probe = `ping -I <iface> <gw>`, interface-pinned so a dead primary
    cannot mask a live backup.
  - **Ghost discipline**: a configured name with no kernel default route
    is never registered — a ghost-Healthy outlet could win bootstrap and
    then be rejected by the executor. It shows as an `absent` evidence
    row and is never named to the executor.
  - **Probeless discipline**: an interface-scoped default (`default dev
    up3 scope link`, no gateway) has nothing to ping. It *is* registered
    (without fabricated probe evidence), marked `probeless: true` in the
    evidence, and stays healthy — the domain's `age_evidence` never ages
    an outlet whose `last_probe_at_secs` is `None` (never probed =
    fresh = trusted), so the honest semantics need no invention.
  - **Executor-failure divergence**: apply error resets
    `table.active = None` so the next round re-bootstraps (self-heal),
    with the named error surfaced in the evidence.
  - `Hold` never re-applies (idempotence lives in the executor; the
    manager does not re-issue identical orders).
- **Non-Linux**: an empty list is silence; a non-empty
  `active_backup` logs a warning and the manager stays `None` (feature
  is Linux-only, config still parses everywhere).
- **SLO** (`apps/agent/src/slo.rs`, `agent/slo.rs`): the evidence
  (`order`, `active`, `last_decision`, `last_error`, `applied_switches`,
  per-outlet `health`/`rtt_ms`/`probeless`) rides the snapshot as
  `egress: Option<EgressEvidence>` — host-level observation, never a
  decision input, same precedent as the NAT and relay-quality lines.

## Tests

- 8 manager tests (`apps/agent/src/egress.rs`): constructor rejection;
  bootstrap applies `[up1, up2]` then holds without re-applying; 3 fail
  probes on the primary → `active_down -> up2` flip; executor failure
  resets the active slot and the next round re-applies; broken outlet
  read surfaces the error without probing; absent configured name stays
  absent and is never named to the executor; probeless outlet registers
  without fake evidence and is never aged; cadence gate skips early
  rounds.
- 1 SLO passthrough test (evidence reaches the snapshot).
- 2 config tests (parse + duplicate rejection). Config suite 45.
- Agent lib **282** (273 + 9).

## Gates

- `cargo fmt --all`: clean.
- `cargo clippy -p meshlet-netdriver -p meshlet-config -p meshlet-agent
  --all-targets -- -D warnings`: clean (after factoring the mock's
  `Box<dyn Fn>` into a `type ProbeFn` alias — `type_complexity`).
- `cargo check --workspace --all-targets --target
  x86_64-pc-windows-gnu`: clean.
- `cargo test -p meshlet-network --test netstab09_egress_matrix`:
  1 passed (route-layer regression intact).
- Full workspace `--no-fail-fast`: **1406 passed / 0 failed**
  (1395 + 8 manager + 1 slo + 2 config), failure reverse-grep empty.

## Residual (honest statement)

The manager decides and the executor applies, but the **WireGuard
two-phase verification depth** named in the todo row (post-switch
handshake-age confirmation before declaring the path good) is not built
— a route flip today is proven at the FIB + ICMP layer only. Cellular
billing/priority configurability and the live-fire rows (停主出口业务
恢复 / 回切无默认路由丢失) still need the real-machine window. The 8
manager tests run against a mock kernel face; the Linux binding is
exercised end-to-end only by the round-15 netns matrix at the executor
level, not through `EgressManager` itself.
