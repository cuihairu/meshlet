# NET-STAB-11 NAT behavior evidence primitives — 2026-12-06

Commit e4e2f37 (`feat(NET-STAB-11): stun nat behavior evidence primitives`).
The STUN half of NET-STAB-11, landed as domain primitives — the row's IPv6
half is explicitly gated on the address model / API / routes / firewall being
fully IPv6-capable first, so it is not touched.

Module: `crates/meshlet-domain/src/presence/p2p/nat.rs` (pure logic, no IO —
the STUN wire client and probe scheduling stay with the network/agent
execution layer, future round).

## What landed

| Primitive | Meaning |
|---|---|
| `StunProbeOutcome` | one server's answer: `Mapped { server, mapped }` or `Failed { server, failure }` |
| `StunFailure` | real statuses only: `Timeout` (covers silently blocked UDP), `Unreachable`, `NotStun` (captive portal/middlebox answering) — none may be dressed up as a usable public endpoint |
| `NatMappingBehavior` | RFC 4787 mapping classification from ≥2 server observations: endpoint-independent / address-dependent / address-and-port-dependent (symmetric) |
| `punch_suitability(&[StunProbeOutcome]) -> PunchSuitability` | the verdict: `Suitable` (≥2 agree on ip:port → punch is a reasonable spend) / `Undetermined` (exactly one answer — a mapping exists, stability unproven: honest, not inflated) / `Costly` (servers disagree → symmetric NAT named "blind punch almost never lands — spend the probe budget elsewhere": the reduce-wasteful-punching evidence) / `NoEvidence` (`None` = no servers configured, else the real failure; existing candidates untouched) |

## Red lines pinned at the type level

- `PunchSuitability` carries **no `EndpointCandidate`** and its input is only
  the batch of STUN observations — STUN evidence structurally cannot mint,
  mutate or withdraw a public candidate (hub observation remains the only
  candidate source), and cannot reach any switching decision (same red line as
  the relay-quality measurement slice; new switch sources = 0).
- `PunchSuitability::reason()` gives every verdict a one-line diagnostic for
  the decision log, to pair with the executor's probe backoff.

## Gates

- `cargo test -p meshlet-domain`: **283 passed / 0 failed** (baseline 271 + 12);
  the 12 new tests map the acceptance line one by one (independent mapping /
  address-dependent / symmetric named / single answer not inflated / one answer
  + one failure not inflated / partial failure still classifies / unreachable /
  UDP timeout real status / NotStun / no servers / order-independence +
  deterministic failure pick).
- `cargo clippy -p meshlet-domain --all-targets -- -D warnings`: clean.
- `cargo fmt --all --check`: clean.
  `cargo check --workspace --all-targets --target x86_64-pc-windows-gnu`: clean.

## Pre-existing flake fixed on the way (3b0f5b8)

The full-workspace gate tripped over `local_ipc::tests::config_never_emits_
secret_fields_or_section_keys` (`server_url` read back as `Null`). Root cause:
the three `local_ipc` tests share one pid-keyed temp root
(`meshlet-ipc-test-{pid}`) and each call wipes it (`remove_dir_all`) — under
parallel test threads one test deletes another's `agent.toml` mid-read.
Reproduced on an isolated (filtered) run, so not a load flake: a structural
race. Fix (`test: isolate local ipc state dirs per call`): unique root per
call via an atomic counter; 5 consecutive green runs, then the full workspace
gate went **1365 passed / 0 failed** (round-10 baseline 1353 + 12) with the
failure-only reverse grep empty.

## Residual (honest statement)

Still open on this row: the executor half (STUN UDP client, RFC 5389 wire
codec, probe scheduling — meshlet-network / agent, its own round), and the
IPv6 direct-candidate half, which the row itself gates on full IPv6 support
in the address model / API / routes / firewall. This batch ships the evidence
model the executor will feed.
