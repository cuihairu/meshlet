# NET-STAB-06 netns fault-injection acceptance — 2026-12-06

Commit e11240a (`test(NET-STAB-06): pin arbitration under netns blackholes`).
Harness: `apps/agent/tests/agent_reconcile/netstab06_arbitration.rs` — one
topology (host `wg` link ↔ netns `wg` link over one veth pair, **no
persistent keepalive** — exactly the shape the Linux direct promote
installs), three fault rows driven against real kernel evidence through the
real `DirectManager::apply_plan` + `arbitrate_path_health` path.

## What each row proves

| Row | Injected fault (real kernel state) | Asserted result |
|---|---|---|
| 1. ICMP blackhole + live traffic | ns-side `iptables` drops ICMP **scoped to the underlay leg** (`-i`/`-o` veth) both ways | underlay ping really dies; overlay ping really succeeds; rx/tx counters really advance; handshake fresh → `apply_plan` emits **no demote** and `arbitrate_path_health` verdict is `up` |
| 2. handshake frozen + live tx | host `iptables` drops inbound UDP from the ns port (one-way blackhole) | handshake genuinely stops renewing (raw age growth asserted); wg keeps sending (tx advances while replies die); overlay ping fails; stale-age decision → demote **withheld**, decision record carries `withheld by path health arbitration`, state stays `Direct` |
| 3. frozen + silence | same drop, no traffic between the two counter samples | counters byte-identical (nothing moves without keepalive) → demote **proceeds**, record carries `path arbitration` evidence, state falls to `Relay` |

The 240s direct-health window is reached by one explicit time shift at the
decision boundary (`real_age + 300`, pinned in the module doc); the fault
itself is not shifted — the handshake freeze is asserted from the raw age
growth and the traffic evidence comes from real cumulative counter deltas.

## Why the ns ICMP rules are scoped

iptables INPUT in the netns also sees the **decapsulated** overlay ICMP
arriving on the wg link. Unscoped `-p icmp -j DROP` would kill the tunnel
traffic row 1 must keep alive (the first run failed exactly there). Two
planes share one INPUT chain; the fault has to name its plane via the
underlay device.

## Key handling

The private keys go through `wg set <if> private-key <(cat)` with piped
stdin — on this host wg's fopen of a key *path* is denied even under
`sudo` (`fopen: Permission denied`), the same trap the Linux backend
documents in `crates/meshlet-netdriver/src/linux/operations.rs`. The key
never enters argv nor lands on disk; object names go through
`common::tag` (`mlg<pid>6*`) so the shared preflight reaps crash
leftovers without touching concurrently running tests.

## Gates

- `cargo test -p meshlet-agent --test agent_reconcile netstab06` — run
  twice back-to-back: **1 passed / 0 failed** each (27.2 s and 27.3 s).
- `cargo test -p meshlet-agent --lib`: **258 passed / 0 failed**
  (unchanged — no lib code moved this round).
- Full workspace: **1344 passed / 0 failed / 84 suites** (round-6 baseline
  1343 + this suite's 1 pin); failure-only reverse grep
  (`FAILED|error\[|^error|panicked` minus `0 failed`) is empty.
- `cargo fmt --all --check`: clean. `cargo clippy -p meshlet-agent
  --all-targets -- -D warnings`: clean.
  `cargo check --workspace --all-targets --target x86_64-pc-windows-gnu`:
  clean.
- Missing prerequisites (passwordless sudo / wg / kernel module) print
  `SKIP:` and keep unprivileged CI green; `MESHLET_REQUIRE_DATAPLANE=1`
  turns the skip into a hard failure.

## Residual (honest statement)

- The real-machine window rows (production hosts, real carriers) remain
  open — this pin proves the arbitration logic and its agent wiring against
  real kernel fault states in netns, not production carrier behavior.
- The SEL-003 degraded branch stays byte-blind by design (fliploop fix
  pinned); row 1 asserts only that total probe loss with a fresh handshake
  and live traffic does not demote.
