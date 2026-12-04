# NET-STAB-05 endpoint refresh primitives — 2026-12-05

Scope: the domain-layer slice of todo NET-STAB-05 (P0, priority batch A) —
the refresh ledger that lets a host's LAN/underlay address set and beacon
absorb DHCP renewals, Wi-Fi roams, NIC changes and wg listen-port changes
without a restart, with stale candidates leaving by TTL. Landed as
`crates/meshlet-domain/src/refresh.rs` (commit c9c771f). **Not yet wired into
the agent** — `apps/agent` faces are owned by the concurrent NET-STAB-01
session; the executor must feed interface scans into `EndpointLedger::refresh`
per heartbeat and serve `live()` as the beacon advertisement set. Real-machine
acceptance (actual DHCP/Wi-Fi roam observation) remains open until wiring.

## Model rules (the todo's three clauses)

- **无需重启即动态刷新**: an observation only *adds* new candidates or
  *re-stamps* seen ones (`refresh(Observation(set), now)`) — a new DHCP
  address or a new wg port is dialable immediately, in the same refresh loop.
- **旧候选按 TTL 过期**: removal is TTL's job, never absence from one scan —
  `ENDPOINT_TTL_SECS = 300`, spanning several heartbeat cycles and sitting
  beyond the 240s direct health window so a stale LAN address never outlives
  the evidence the liveness model would have used. A vanished NIC's candidate
  keeps serving until its TTL boundary; a port change swaps candidates within
  one TTL (old-port entry ages out, new-port entry live immediately).
- **发现失败不影响 relay**: `RefreshInput::DiscoveryFailed` touches nothing —
  outcome `Kept`, last-known set keeps serving; and repeated failures never
  re-stamp entries, so a truly dead scan path goes quiet exactly at TTL rather
  than pretending freshness.

## Guard rails

- Loopback/unspecified addresses in an observation are counted and dropped
  (`ignored_invalid`), never advertised.
- Duplicates within one observation dedup by (kind, ip, port).
- `live()` filters stale entries even before an explicit `expire()` sweep.
- Clock regression (`now` before the observation) reads as fresh, never
  expires an entry (saturating age).
- Deterministic (kind, ip, port) ordering — the beacon byte layout is stable.

## Unit test mapping (15 new tests, lib 244 total)

| todo acceptance clause | tests |
| --- | --- |
| 无需重启即刷新 | `dhcp_new_address_is_served_immediately`, `port_change_swaps_candidates_within_one_ttl`, `restamp_extends_freshness` |
| 旧候选按 TTL 过期 | `absent_entries_expire_by_ttl_not_by_absence`, `expire_removes_only_stale_entries`, `stale_entries_are_never_served_by_live` |
| 发现失败不影响 | `discovery_failure_keeps_the_last_known_set`, `repeated_failures_do_not_freshen_staleness`, `failure_then_successful_scan_resumes_refresh` |
| input hygiene | `loopback_and_unspecified_observations_are_ignored`, `duplicate_candidates_in_one_observation_dedup` |
| steady state / edge | `steady_state_observation_refreshes_everything_and_adds_nothing`, `live_output_is_deterministically_sorted`, `default_ledger_is_empty_and_serves_nothing`, `clock_regression_never_expires_entries` |

## Gates

- `cargo fmt --all --check` — clean
- `cargo clippy -p meshlet-domain --all-targets -- -D warnings` — clean
- `cargo check -p meshlet-domain --target x86_64-pc-windows-gnu` — clean
- `cargo test -p meshlet-domain` — 244 lib + 6 doc tests, 0 failed
  (baseline 229 + 6 after NET-STAB-04; 15 new)
- No new dependencies; the pre-existing `unused workspace dependency
  tracing-appender` manifest warning is unrelated to this batch.

## Remaining (kept unchecked in todo)

- Agent wiring: interface scan → `EndpointLedger::refresh` on heartbeat, beacon
  advertisement rebuilt from `live()`, wg port change plumbed through the same
  refresh face — blocked on the NET-STAB-01 session's file faces.
- Real-machine acceptance: observe an actual DHCP renewal / Wi-Fi roam /
  listen-port change refresh the beacon without an agent restart.
