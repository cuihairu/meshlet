# NET-STAB-11 STUN binding client — 2026-12-06

Commit 6b6da74 (`feat(NET-STAB-11): stun binding client with loopback-tested
codec`). The executor half of the STUN evidence line, step 1: wire codec +
single-exchange UDP client in `crates/meshlet-network/src/stun.rs`, producing
the domain's `StunProbeOutcome` (evidence model landed earlier today in
`meshlet-domain::p2p::nat`, commit e4e2f37).

## What landed

- **Codec (RFC 5389 subset)**: binding request 0x0001 / success response 0x0101
  framing, magic cookie, transaction-id match, XOR-MAPPED-ADDRESS 0x0020 with
  the §15.2 XOR keys. MAPPED-ADDRESS is deliberately not accepted (it exists
  for middleboxes that mangle the XOR form; accepting it widens the trust
  surface for no evidence gain). Decode errors are named:
  `TooShort / NotBindingResponse / TransactionMismatch / MalformedAttribute /
  NoMappedAddress / UnsupportedAddressFamily`.
- **Client**: `probe_one` — random txid (`rand_core::OsRng`), one send (no
  retransmit; that policy belongs to the caller), deadline-bounded recv loop.
  A datagram for a foreign transaction is skipped, not fatal. Failure mapping
  is the honest taxonomy: read-timeout → `Timeout` (covers silently blocked
  UDP), ICMP surface → `Unreachable`, anything that answers but does not parse
  as our binding response → `NotStun` (captive portal / middlebox).
- **Assembly**: `probe_all` (sequential, deterministic) and `public_mapping` —
  one call that hands the outcomes to `meshlet_domain::punch_suitability`.
  The wire layer never mints candidates or decisions; the agent wiring
  (server config schema, probe scheduling, decision-log emission with
  `PunchSuitability::reason()`) is the next round.

## Tests — all loopback, zero external network

15 unit tests: codec framing / XOR decode round-trip / foreign txid rejected /
captive-portal answer rejected / short datagram / response without the
attribute / attribute-length overrun / header-length overrun / IPv6 family
named unsupported / answering mock yields the real client mapping / silent
mock = real `Timeout` / garbage answer = `NotStun` / stale-transaction
datagram skipped then ours accepted / closed loopback port = `Unreachable`
(linux-gated; ICMP port-unreachable surfaces as ECONNREFUSED) /
`public_mapping` assembles the domain verdict.

The mock returns a **list of datagrams** per request (UDP keeps message
boundaries): an empty list is a silent server, and multi-response scenarios
(e.g. a stale foreign-transaction answer followed by ours) are separate
datagrams — concatenating them into one datagram only ever exposes the first
response to a single `recv`.

## Gates

- `cargo test -p meshlet-network`: lib **184 passed / 0 failed** (169 + 15),
  all integration suites green.
- `cargo clippy -p meshlet-network --all-targets -- -D warnings`: clean.
- `cargo fmt --all --check`: clean.
  `cargo check --workspace --all-targets --target x86_64-pc-windows-gnu`: clean.
- Full workspace: **1380 passed / 0 failed** (post-round-11 baseline 1365 + 15);
  failure-only reverse grep empty. One earlier run tripped
  `direct_connect::agent_direct_connect_establishes_and_falls_back_to_hub`
  under full load — the known workload flake (isolated rerun 3/3 green, same
  attribution as the NET-STAB-01 round).

## Residual (honest statement)

Still open on this row: the agent wiring (STUN server configuration schema,
probe scheduling, feeding `PunchSuitability` + reason into the decision log
and probe backoff), and the IPv6 direct-candidate half, gated by the row's own
prerequisite (address model / API / routes / firewall fully IPv6-capable).
No real-network probe has been exercised — every test runs against loopback
mocks by design.
