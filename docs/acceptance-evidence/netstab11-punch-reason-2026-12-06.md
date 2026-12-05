# NET-STAB-11 punch-failure NAT annotation — 2026-12-06

Commit `65dde56` (`feat(NET-STAB-11): annotate punch-exhausted demote reason
with nat evidence`). The first executor consumption of the NAT verdict: when a
peer's punch rounds are exhausted and the link falls back to the hub relay,
the demote reason in the decision log and the `mode_flip` switch event now
carries the NAT evidence context — the acceptance line's "打洞失败有明确原因".

## What landed

- `DirectManager::punch_failure_note()` — derives an advisory annotation from
  the cached verdict. **Only the two `Costly` states assert anything**: a
  per-destination mapping (`address_dependent` / `address_and_port_dependent`,
  the domain's `as_str()` labels) means the hub-observed public mapping is
  unlikely to accept peer-initiated punches, so punch rounds exhausted on our
  own dials close the case with a named cause. `Suitable` / `Undetermined`
  assert nothing, and STUN failures (`NoEvidence`) map to no note — the row's
  red line ("STUN 失败不得影响 IPv4 或 relay") keeps failures silent.
- `DirectManager::annotate_punch_failure()` — appends the note to demote
  records where `action == "demote"` and `from_mode == "direct_pending"`
  (the punch-exhausted fallback). Other demotes (an established direct link
  dying, peer evictions) are not punch failures and stay untouched. Called
  from `apply_plan` after the state-machine round — **annotation only: the
  demote decision itself is unchanged, zero new switch sources**.

## Why annotation, not budget allocation (honest scoping)

The obvious "reduce wasteful punching" consumption — skipping punches when
the local NAT is symmetric — is **provably wrong locally**: our `Costly`
verdict proves only that *peer-initiated* punches toward us cannot land (the
hub-observed mapping is per-destination); *our own outbound* dials still work
whenever the peer's NAT accepts them. A blanket skip would kill viable
one-directional punches. Correct consumption therefore needs the evidence
shared through presence (a protocol-level slice: server + agent + domain), so
this round delivers only the honest local piece — naming the cause on the
failure record — and defers budget allocation to that future work.

## Tests

2 new manager tests (loopback mocks, zero external network):
two fixed-different-mapping mocks → `Costly { address_and_port_dependent }`
→ a `direct_pending` peer at max attempts with a dead handshake demotes with
`nat evidence: address_and_port_dependent mapping (per-destination): …` in
the reason; the no-verdict manager leaves the same demote reason untouched.

## Gates

- `cargo fmt --all`: clean.
- `cargo clippy -p meshlet-agent --all-targets -- -D warnings`: clean.
- `cargo check --workspace --all-targets --target x86_64-pc-windows-gnu`: clean.
- Full workspace (`--no-fail-fast`): **1392 passed / 0 failed** across 84
  suites (1390 + 2); failure reverse-grep empty. An earlier fail-fast run
  tripped `meshlet-server`
  `hub_restart::hub_reboot_rebuilds_managed_kernel_state_by_identity` — the
  known workload-flake family: isolated rerun 2/2 green, and the subsequent
  `--no-fail-fast` full run is green too (the test touches netns/kernel
  rebuild + reconnect polling under parallel load; unrelated to this slice's
  files, all in `apps/agent`).

## Residual (honest statement)

Still open on this row: the presence-shared punch evidence (protocol slice)
with real budget allocation / probe backoff keyed off `Costly`, and the IPv6
direct-candidate half, gated by the row's own prerequisite (address model /
API / routes / firewall fully IPv6-capable). No real-network probe has been
exercised — every test runs against loopback mocks by design.
