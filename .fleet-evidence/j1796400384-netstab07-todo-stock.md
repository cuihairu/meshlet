# todo 存量推进（NET-STAB-07 两批）— 完成报告

Seat: meshlet (local, coding-vm, Linux 7.0.0-44)
Date: 2026-12-05
Task: pick highest-priority todo items verifiable in current environment; skip
BLOCKED / waiting / real-machine-only; 1–3 items max.

## Selected / completed (2 items)

### 1. NET-STAB-07 — MTU/DNS/route fault matrix (netns kernel acceptance)

- commit `319d1d1` — `crates/meshlet-network/tests/netstab07_fault_matrix.rs`
  (new, ~580 lines) + `docs/acceptance-evidence/netstab07-fault-matrix-2026-12-05.md`.
- Topology: one netns `mlts<pid>n` behind a veth pair; host leg = kernel default
  gateway `10.199.7.1/24` held in-kernel for the whole run.
- Proofs (real sudo + wireguard-tools v1.0.20250521):
  1. overlay swallows underlay LAN/gateway → H2 reject, kernel byte-identical
     snapshot (links/addrs/routes/`iptables -S`/ip_forward) + no managed link.
  2. overlay covers host resolver from /etc/resolv.conf → H2 reject, kernel untouched.
  3. planned `0.0.0.0/0` over real kernel default → H3 reject, kernel untouched.
  4. MTU leg: underlay 1492 → path MTU read-back 1492 → derive 1412 in kernel,
     DF boundary proven (1464 pass / 1472 refused); restore 1500 → 1420 converges,
     `device_plan_matches_sync` plan-identical.
- Gates: `cargo fmt -p meshlet-network --check`, `cargo clippy -p meshlet-network
  --all-targets -D warnings`, `cargo test -p meshlet-network` all green; the netns
  test repeated 3× consecutive runs; no `mlts*` objects left behind.
- Pitfall: WireGuard silently drops a self-peer (`wg set` rc=0 but peer absent
  from dump) — harness derives the planned peer from a second keypair.

### 2. NET-STAB-07 — resolver overlay self-dependency gate

- commit `ea90c6f` — `crates/meshlet-network/src/macos_dns.rs` (plan layer only).
- New `fully_overlay_dependent()` + `resolver_file_plan_checked()`: refuses a
  domain whose every nameserver sits inside the overlay scopes (overlay-down
  deadlock) with `DnsPlanError::OverlayDependent`, riding the existing
  `ApplyRejected` mapping.
- Tests cover: accept underlay & mixed sets, refuse fully-overlay set, /16
  boundary (10.240.255.255 in / 10.241.0.1 out), multi-scope, empty set not
  "dependent". Linux host + `x86_64-apple-darwin` cargo check both clean.
- Executor wiring deliberately deferred to the future macOS DNS agent wiring.

### Bookkeeping

- commit `9b15ce6` — ledger sync (NET-STAB-07 rows verbatim into todo-active.md;
  both ledgers' NET-STAB-07 annotations now mention `319d1d1`).
- commit `ae77a99` — ledger bookkeeping for `ea90c6f` (line kept `- [ ]` because
  real-machine rows remain; both ledgers' NET-STAB-07 lines verified identical).
- `pnpm run docs:build` (VitePress, `ignoreDeadLinks:false`) green; evidence page
  rendered to `docs/.vitepress/dist/acceptance-evidence/netstab07-fault-matrix-2026-12-05.html`.

## Not attempted (why)

- NET-STAB-01: half-finished by another session in the same working tree
  (`apps/agent/src/agent/slo.rs`, `backoff.rs`, `mcp.rs`, `dial.rs`, `probe.rs`, …)
  — untouched per hard rule.
- NET-STAB-03: domain primitive landed by another seat (`c4970ce`).
- NET-STAB-04/05/06: remaining work needs editing `probe.rs` / `direct.rs` /
  `reconcile.rs` — all in-flight territory of the NET-STAB-01 batch.
- NET-STAB-02: needs a second failure-domain relay resource + explicit redundancy
  requirement (user decision).
- NET-STAB-08/09/10/11: lifecycle / multi-egress / cross-platform real-machine
  acceptance — not verifiable in this environment.
