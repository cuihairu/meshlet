# Release-index hosting face (dual-channel deferred item ②) — 2026-12-05

Scope: the hub-side hosting face of the 2026-12-05 dual-channel batch (commit
033f59d). The client contract (`meshlet_updater::ReleaseIndex`,
`decide_update`) landed earlier the same day; this face closes the loop by
serving the index document from the hub's own config.

## What landed

- **config** (`crates/meshlet-config/src/server.rs`): `[[release_index]]` rows —
  channel (`stable`|`dev`), semver version, 64-hex sha256 (upper case normalized
  to lower), non-empty url; violations rejected with `ConfigError::InvalidUpgrade`.
  Default: empty table (endpoint serves `{"releases":[]}`).
- **server** (`apps/server`): `AppState.release_index` + `with_release_index`
  builder, `main.rs` projects `config.release_index`; `GET /api/v1/release-index`
  builds the document through `ChannelRelease`/`ReleaseChannel` **serialization**
  (type-level alignment — the wire shape cannot drift from the client parser).
  An injection-only row with an unparseable channel is dropped, never mislabeled.
- **Tests** (2 unit + 2 integration + 2 config): the integration tests feed the
  endpoint response body *verbatim* back through `ReleaseIndex::parse`, then run
  `decide_update` per channel — stable 0.1.0 sees only the stable 0.2.0 row
  (channel isolation end-to-end through the real route); the empty default
  document decides `UpToDate`, not an error.

## Gates

- `cargo fmt --all --check` green
- `cargo clippy -p meshlet-config -p meshlet-server --all-targets -- -D warnings` green
- `cargo check -p meshlet-config -p meshlet-server --target x86_64-pc-windows-gnu` green
- `cargo test -p meshlet-config -p meshlet-server`: 42 config (2 new) + 286 server
  (282 baseline + 4 new), all green.

## Flake note (observed, not caused by this diff)

`backup::concurrency::concurrent_backup_contains_only_complete_business_commits`
failed twice with sqlite `database is locked` (code 5) while another session's
heavy cross-compilation was running, and passed in isolation, suite-alone, and in
a clean HEAD worktree baseline (282/0). Load-sensitive test, pre-existing.

## Open (real machine)

Pointing an agent's `[upgrade] index_url` at `https://<hub>/api/v1/release-index`
and exercising a real update end-to-end — 待远端真机窗口.
