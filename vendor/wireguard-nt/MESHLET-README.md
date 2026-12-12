# Vendored wireguard-nt 0.5.0 (meshlet delta)

Upstream: <https://github.com/nulldotblack/wireguard-nt> (MIT), crates.io
`wireguard-nt` 0.5.0, copied verbatim from the registry source.

## Why it is vendored

Upstream `Adapter::set_config` unconditionally sets the interface flag
`REPLACE_PEERS`. The driver (`driver/ioctl.c`, `SetInterface`) implements that
flag as `PeerRemoveAll(Wg)` — every peer is destroyed and re-created, which
resets rx/tx byte counters and the last-handshake time of **all** peers and
can kill an in-flight handshake. Meshlet's direct-connect reconcile writes
single-peer updates many times per minute (`set_direct_peer_sync` /
`remove_peer_sync` / `set_direct_endpoint_sync`), so a full replace on every
write would reset the handshake evidence those paths depend on, and it is a
read-modify-write hazard across the dial and reconcile threads.

Upstream has no incremental peer API, and the raw flag constants live in the
crate-private `wireguard_nt_raw` module, so callers cannot build the buffer
themselves. The user decision (2026-12-12): vendor the crate and add the
missing methods rather than keep spawning `wg.exe`.

## Delta vs upstream

All changes are in `src/adapter.rs`; everything else is byte-identical
(examples trimmed of the 5 MB prebuilt `examples/wireguard_nt/bin`, plus
registry-generated files such as `Cargo.lock` removed):

- module-level constants `WG_PEER_*` — restatements of the
  `WIREGUARD_PEER_FLAG_*` values from the private raw module (verified against
  `wireguard_nt_raw.rs`: 1 / 4 / 8 / 32 / 64);
- `Adapter::set_peer(public_key, endpoint, allowed_ips, keep_alive)` —
  interface `Flags = 0` (no `REPLACE_PEERS`), one peer with
  `HAS_PUBLIC_KEY | HAS_ENDPOINT | REPLACE_ALLOWED_IPS` and optional
  `HAS_PERSISTENT_KEEPALIVE`. Creates the peer when absent, updates it in
  place when present (the driver ignores `UPDATE_ONLY` on existing peers;
  wireguard-tools never sets it either — `wg set peer` semantics);
- `Adapter::set_peer_endpoint(public_key, endpoint)` — endpoint-only patch
  (roaming), no allowed-ips replacement;
- `Adapter::remove_peer(public_key)` — `HAS_PUBLIC_KEY | REMOVE`; the driver
  returns success for `REMOVE` on a missing peer (idempotent, same as
  `wg set peer <key> remove`);
- private `write_peer_patch` — shared serialization helper, a single-peer
  transcription of `set_config`'s writer (same layout: 80-byte interface,
  136-byte peer, 24-byte allowed-IP entries, network-byte-order port).

`set_config`, `get_config`, and every other public item are unchanged.

## Updating

When upstream releases a version with incremental peer support, drop the fork:
re-copy the new version, delete this delta, and keep the `[patch.crates-io]`
entry pointing at the fresh copy (or remove the patch once the crate itself
suffices).
