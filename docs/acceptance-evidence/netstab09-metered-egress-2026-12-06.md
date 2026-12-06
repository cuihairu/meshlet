# NET-STAB-09 metered egress outlets (cellular billing configurable) — 2026-12-06

The row remainder "蜂窝计费与优先级可配置": the operator can now declare which
`dataplane.egress.active_backup` outlets are cost-metered (cellular /
pay-per-byte), and the decision layer spends them only as the last resort.

## What landed

- **Config** (`crates/meshlet-config`): `dataplane.egress.metered` — a subset
  of `active_backup`. Validation is a hard reject (no tracing in this crate,
  and the sibling duplicate-name rule is also a hard error): a metered name
  that selects no outlet, or a duplicate, fails `InvalidDataPlane` — a typo
  must fail loudly, never silently disable the billing class. Empty (the
  default) = no cost constraint, byte-for-byte legacy behavior.
- **Domain** (`crates/meshlet-domain/src/networking/egress.rs`):
  `EgressOutlet.metered` (operator-declared, never probe-derived) and
  `EgressTable::set_metered(&[String])` (idempotent; keeps the set at table
  level so a configured name carries its billing class even before its first
  reading, and syncs flags on already-registered outlets; later
  `ensure_outlet` registrations pick the flag up).
- **The gate** (`admissible()`): a metered outlet is a selection target only
  once `unmetered_all_down()` — every *unmetered* plan outlet is hard Down
  (plan rows with no registered outlet don't count: they can never be
  selected anyway). **Vacuous truth on an all-metered table is the designed
  semantics, documented as such**: no cost-free alternative exists, so the
  constraint is inert and selection behaves exactly like the pre-metering
  rules. The gate closes both roads:
  - `first_usable` (bootstrap + rescue): the metered link is spent only when
    no unmetered outlet is usable — a *Suspect* unmetered outlet still blocks
    it, because "usable in an emergency" describes precisely the situation the
    metered link exists for.
  - `first_stable_healthy` (failback): a metered plan head can never yank the
    mesh off a working unmetered outlet via the failback path.
- **Recovery off a metered active keeps the normal hysteresis** (Healthy +
  FAILBACK_STABLE_SECS + MIN_SWITCH_INTERVAL_SECS): no extra flap is invented
  just to save money faster.
- **Observation surface**: every switch onto a metered outlet renders
  `[metered]` in `last_decision` (`active_down -> up2 [metered]`) — a spend
  event must be loud; the SLO egress rows carry the `metered` flag
  (the configured billing class, independent of kernel presence).
- **Manager** (`apps/agent/src/egress.rs`): `with_metered(Vec<String>)`
  builder; the set is synced into the table every round before probing; the
  agent wiring (`agent/mod.rs`) threads `config.dataplane.egress.metered`.

## Tests (+9)

- Domain (14 → 19): metered head skipped at bootstrap (unmetered slot 2 wins,
  and never gets yanked by a stable-Healthy metered head); metered link as the
  ActiveDown last resort; recovery off the metered link with full failback
  hysteresis; Suspect-unmetered blocks the metered link; all-metered table =
  legacy behavior.
- Config: subset parses and defaults to empty; outside-subset name, missing
  `active_backup` entirely, and duplicates all rejected.
- Manager (13 → 15): metered backup spent only when the primary dies (with
  the `[metered]` annotation and flag-bearing SLO rows); metered primary
  deferred at bootstrap while the unmetered backup is usable.

## Gates

- `cargo fmt --all -- --check`: clean.
- `cargo clippy -p meshlet-domain -p meshlet-network -p meshlet-config -p
  meshlet-operations -p meshlet-agent --all-targets -- -D warnings`: clean.
- `cargo check --workspace --all-targets --target x86_64-pc-windows-gnu`:
  clean.
- Full workspace `--no-fail-fast`: **1436 passed / 0 failed** (1427 + 9:
  5 domain + 2 config + 2 manager), failure-line grep empty, exit 0.

## Honest residual

- "优先级可配置" was already covered: `active_backup` *is* the priority order
  (the first name is the primary); this slice adds the cost dimension over it.
- No live-fire validation: metered spend/failback on real cellular hardware
  waits for the real-machine window like the rest of the row (stop-primary
  recovery / failback live-fire also still open).
- `broken`-verdict consumption remains a future slice (a new switch source —
  dedicated round per the conservative-gate discipline).
- The metered gate reads only hard Down as "unmetered exhausted": a prober
  that died ages a silent unmetered outlet to Suspect, which still blocks the
  metered link. That is deliberate (NET-STAB-05 discipline: absence of
  evidence is not evidence of failure — a dead prober must not push the mesh
  onto a paid link by itself).
