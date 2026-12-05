# NET-STAB-02 multi-relay standby primitives — 2026-12-05

Scope: the domain-layer slice of todo NET-STAB-02 (P2) — the model of a
**relay set where every relay has its own independent WireGuard identity**
(not the same hub announcing several endpoints), plus the local switching
decision that moves the session from a failed relay to a handshake-verified
backup with **no control-plane involvement**. Landed as
`crates/meshlet-domain/src/networking/relay_set.rs` (commit 54f110a;
re-exported at `meshlet_domain::relay_set` / crate root items). **Not yet
wired into the
agent** — `apps/agent` faces are owned by the concurrent NET-STAB-01
session; the executor must persist the `RelaySet` verbatim (serde round-trip
pinned by test), sample per-relay handshakes, and apply `decide_relay`
verdicts. Plan-layer carry (`DevicePlan` field) would touch ~30 struct
construction sites across `apps/agent`, also deferred for the same reason.

## Model rules (the todo's three clauses)

- **领域模型支持独立身份 relay**: `RelayDescriptor { public_key, overlay_address,
  endpoints }` — the public key *is* the identity (WireGuard 44-char base64
  shape-validated; several endpoints per relay is still one relay).
  `RelaySet::new` enforces the red lines: `DuplicateIdentity` (two relays
  sharing a public key are the same relay misconfigured, not redundancy),
  `DuplicateOverlay`, `NoEndpoint`, `BadPublicKey`, `Empty`. Index 0 is the
  primary, the rest are backups in priority order.
- **主 relay 故障时经握手验证切到备用 relay**: `decide_relay` reuses
  `health::HandshakeEvidence` (NET-STAB-06) so "fresh" means the same 240s
  window everywhere. A switch requires **positive evidence on the target**
  (fresh handshake) and fires only on demonstrated failure of the active
  relay (stale observed handshake — prior success then silence; `Never` on
  the active side also yields to a *verified* backup, moving to positive
  evidence is not a blind switch) or at bootstrap/plan-change anchoring.
  `Unreadable` and absent signals are missing evidence, never failure —
  `failed_primary_with_unverified_backups_is_never_blind_switched` pins that
  an all-unverified field is **kept**, never guessed at.
- **控制面离线也可使用本地集合**: the decision function takes no
  control-plane input at all — no reachability parameter, no context seat;
  the set itself (serde-serializable, round-trip pinned) is the offline
  authority. Stability is deliberate: no freshness-driven failback (a
  recovered primary does not pull the session back —
  `recovered_primary_triggers_no_gratuitous_failback`; failback is
  plan-revision-driven or failure-driven), and
  `RELAY_SWITCH_COOLDOWN_SECS = 30` bounds flapping relays.
- **relay 不获得节点私钥**: structural — `RelayDescriptor` has no field that
  could hold any node's private key; `serialized_set_carries_no_secret_key_field`
  pins the persisted shape free of private/secret material.

## Switching rules (ordered, first match wins)

1. Bootstrap / unanchored (`active` None, or naming a relay dropped from the
   set by a plan revision) → anchor onto the first **verified** relay in
   priority order; none verified → keep unanchored (named reason).
2. Cooldown inside `RELAY_SWITCH_COOLDOWN_SECS` → hold (staleness only
   grows; the next round after the window executes).
3. Fresh active handshake → keep. `Unreadable` → keep (missing evidence is
   not failure). `Never` → yield only to a verified backup.
4. Demonstrated failure + verified alternative → switch to the first
   verified relay in priority order, reason string names the failed side and
   the verified target (decision logs replayable, same as NET-STAB-04).

## Verification

- `cargo test -p meshlet-domain --lib`: **271 passed / 0 failed** (baseline
  256 + 15 new `relay_set` tests, each mapping an acceptance scenario:
  identity/overlay/endpoint/key-shape rejections, serde round-trip + order,
  no-secret-field, fresh-keep, failed→priority backup, no blind switch,
  unreadable ≠ failure, `Never` yields only to verified, bootstrap anchor,
  plan-change re-anchor, cooldown boundary 29s held / 30s executes,
  no gratuitous failback).
- `cargo clippy -p meshlet-domain --all-targets -- -D warnings`: clean.
- `cargo fmt -p meshlet-domain -- --check`: clean.
- `cargo check -p meshlet-domain --target x86_64-pc-windows-gnu`: clean
  (module is cfg-free pure code; cross-check per house rule).

## Remaining (why the todo box stays unchecked)

- Agent wiring (persist the set, sample handshakes, execute switches) —
  `apps/agent` in-flight NET-STAB-01, not touched here.
- Plan/server layer: server-side multi-relay configuration schema and
  `DevicePlan` carry (would touch agent construction sites, same lock).
- Real-machine acceptance: relay kill-over with session continuity while the
  control plane is stopped.
