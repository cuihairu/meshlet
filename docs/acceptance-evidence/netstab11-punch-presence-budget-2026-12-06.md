# NET-STAB-11 presence-shared punch evidence + the both-Costly budget gate — 2026-12-06

The slice round 14 reserved ("正确的预算分配必须两端都知道对方 NAT 行为 →
presence 通道共享 punch_suitability（协议级切片：server+agent+domain）才是
前提"): the STUN punch-suitability verdict now rides the presence channel, and
the punch budget consumes **both** ends' verdicts with the honest rule the
direction analysis dictates.

## What landed

- **Domain evidence types go on the wire** (`presence/p2p/nat.rs`):
  `PunchSuitability` / `NatMappingBehavior` / `StunFailure` gain serde
  (`snake_case` labels, same vocabulary as `as_str()`; `SocketAddrV4`
  serializes as `ip:port`). `StunProbeOutcome` deliberately stays
  non-serializable — it is a probe-round detail; the verdict is the wire fact.
- **The budget rule** (`punch_worth_attempting(local, remote) -> bool`):
  false **only** when both verdicts are `Costly`. Direction analysis (the
  round-14 decision, applied per side): a public punch dials the hub-observed
  endpoint, which is the correct door toward the dialer only when the dialed
  side's mapping is endpoint-independent — so we→peer lands iff the *remote*
  verdict is endpoint-independent, peer→us lands iff the *local* one is, and a
  WG session needs only one livable initiation direction. Both per-destination
  = both doors wrong = every retry burns the probe budget ("减少无效打洞").
  Exactly one `Costly`, any `Undetermined`, any `NoEvidence`, or a missing
  verdict on either side keeps attempting — absence of evidence never
  suppresses the punch (the row's red line: STUN failure must not affect IPv4
  or relay).
- **Presence channel** (`presence/p2p/report.rs`):
  `DirectEndpointReport.punch_suitability` (the agent's own verdict in the
  heartbeat) and `PeerEndpoints.punch_suitability` (the hub distributing each
  peer's verdict), both `#[serde(default)]` — old agents/hubs/peers stay
  wire-compatible in every direction (`None` = no evidence). The hub stores
  the report struct wholesale (`operations::record_direct_state`), so the
  server code needed **zero changes**; `peer_endpoints_for` copies the verdict
  through. The agent's candidate-cache merge (`candidates.rs`) carries it
  untouched (the verdict is the peer's heartbeat fact, not a face).
- **Agent report side** (`agent/direct_report.rs` + heartbeat): the local
  manager's cached verdict (`nat_verdict()`) rides the heartbeat report.
- **The gate** (`apps/agent/src/direct.rs` plan layer): a fourth Relay-only
  defer gate beside SEL-003 hold_relay / FLIP-002 backoff / degraded-face
  defer — when the chosen path is a `HolePunch` decision **and**
  `punch_worth_attempting(local, peer_verdict)` is false, the promote is
  deferred with a reason naming both ends' behavior labels
  (`punch deferred by nat evidence: local … and remote … mappings both
  per-destination — hub-observed endpoints miss in both directions`). Same-LAN
  / trusted-underlay faces and the verified memory face (`memory_decision`
  never yields `HolePunch`) are untouched; demote / degradation checks are
  untouched; an in-flight `DirectPending` rides its own evidence clock (the
  gate never yanks it — punch exhaustion then demote stays the existing
  fallback, and that demote keeps the round-14 NAT annotation).

## Wire compatibility

Golden fixtures v3 (`protocol_compat.rs`, 6 → 10 tests): v2 payloads decode
with the verdict as `None` (new reads old), v3 payloads round-trip with the
verdict typed (`old reads new` is serde-default on the other side too), and
the `snake_case` wire spelling is pinned (`{"costly":{"behavior":
"address_and_port_dependent"}}`, `{"suitable":{"mapping":"ip:port"}}`).

## Tests

- Domain nat: 13 → 18 (+5: only-both-Costly-is-hopeless, one-Costly-leaves-
  the-other-direction-alive, Undetermined/missing never kills, STUN failures
  never colour the budget, all-variant serde round-trip + wire labels).
- Domain report: +1 (the peer's verdict rides `peer_endpoints_for` through).
- Domain compat: 6 → 10 (+4 v3 cases above).
- Agent plan: +5 (both-Costly defers with named labels; pending-in-flight is
  not yanked — attempts bump to 2, no demote invented; single-Costly still
  promotes; missing verdicts on either side never suppress; both-Costly
  leaves LAN faces and established links alone).
- Agent manager: +1 (manager-level wiring: cached Costly from two disagreeing
  loopback STUN mocks meets the peer's shared verdict → `apply_plan` issues
  no promote, one defer record with the nat-evidence reason).
- Agent heartbeat/report: direct_report_from carries the verdict (extended
  existing test).

## Gates

- `cargo fmt --all -- --check`: clean.
- `cargo clippy -p meshlet-domain -p meshlet-network -p meshlet-config -p
  meshlet-operations -p meshlet-agent --all-targets -- -D warnings`: clean.
- `cargo check --workspace --all-targets --target x86_64-pc-windows-gnu`:
  clean.
- Full workspace `--no-fail-fast`: **1427 passed / 0 failed** (1411 + 16:
  5 domain nat + 1 domain report + 4 compat + 5 plan + 1 manager),
  failure reverse-grep empty, exit 0.

## Honest residual

- The rule is deliberately minimal: it gates the *start* of a public promote.
  It does not add coordinated simultaneous-open, per-destination mapping
  exchange, or a dedicated probe-backoff schedule — the defer removes the
  spending entirely for both-Costly pairs, which is the strictly stronger
  budget effect.
- `AddressDependent` vs `AddressAndPortDependent` are not distinguished in
  the gate (both are per-destination; the hub-observed door is wrong in both).
  The labels still name the exact behavior in reasons and SLO.
- IPv6 half: untouched (per the row's own prerequisite: address model / API /
  routes / firewall v6 first).
- Real-machine validation (both-Costly actually saving rounds on a symmetric
  pair) waits for the live-fire window like the rest of NET-STAB-11.
