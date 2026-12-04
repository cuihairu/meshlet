# NET-STAB-07 fault matrix acceptance — 2026-12-05

Machine: `coding-vm` (Linux 7.0.0-44-generic), wireguard-tools v1.0.20250521, root via
`sudo -n`. Harness: `crates/meshlet-network/tests/netstab07_fault_matrix.rs`
(`MESHLET_REQUIRE_DATAPLANE=1` for the required run).

## What the harness proves

Topology: one netns (`mlts<pid>n`) behind one veth pair; the host-side leg carries
`10.199.7.1/24` and is the netns' kernel default gateway. A kernel
`default via 10.199.7.1` is kept inside the netns for the whole run so the two rows
below that depend on it are deterministic.

Invariant under test: **a bad plan must not write the kernel.** Every rejected plan is
followed by a byte-for-byte comparison of `ip -o link show`, `ip -4 addr show`,
`ip -4 route show`, `iptables -S` (when present) and `net.ipv4.ip_forward`, plus the
requirement that no managed interface exists yet.

| Row | Injected fault | Deterministic result |
|---|---|---|
| overlapping LAN | overlay `10.199.7.0/24` swallows the underlay subnet and its gateway | `H2: overlay … would capture host default gateway 10.199.7.1`, kernel unchanged |
| overlay-covered DNS | overlay `/24` around the host's resolver from `/etc/resolv.conf` | `H2: … DNS server <resolver>`, kernel unchanged |
| default-route hijack | planned route `0.0.0.0/0` over the kernel's real default | `H3: … foreign kernel route`, kernel unchanged |
| PPPoE-like underlay | both veth legs shrunk to MTU 1492 | path-MTU read-back `1492`, derived tunnel MTU `1412` lands in the kernel |
| Ethernet path restored | both veth legs back to MTU 1500 | read-back `1500`, derived `1420` converges, read-back judges plan-identical |

The DF large-packet leg is asserted on the same path: at a 1492 underlay a 1464-byte
DF payload (`1492-28`) passes and a 1472-byte payload is refused; after the restore
the 1472-byte payload passes again. The MTU is therefore re-derived from the live
underlay and re-applied on both directions of a network change — not held forever.

## Gate

- `cargo fmt -p meshlet-network -- --check` — clean.
- `cargo clippy -p meshlet-network --all-targets -- -D warnings` — clean.
- `cargo test -p meshlet-network --test netstab07_fault_matrix` — 1 passed, 3.3–5.7s,
  repeated 3× plus one full `cargo test -p meshlet-network` run (all binaries green).
- No `mlts*` netns or link is left behind after the run (asserted by inspection).

## Boundaries (stated plainly)

- The DNS row is host-dependent by construction: this host's resolver is the
  `127.0.0.53` systemd-resolved stub, and the row still exercises the real read of
  `/etc/resolv.conf` plus the "overlay would capture the resolver" verdict. On a host
  whose resolver sits in the underlay's own `/24` the row prints `SKIP row:` instead of
  asserting.
- The MTU leg proves the re-derivation path on a *changed* virtual underlay. Real
  PPPoE / double-tunnel hardware, a physical Wi-Fi roam and a small-MTU carrier path
  are not reproducible here and remain real-machine work.
- Windows and macOS data planes are not exercised by this Linux netns harness.

## Pitfall recorded while writing the harness

WireGuard silently drops a **self-peer**: `wg set wg0 peer <own-public-key> …` exits 0
but the peer does not appear in `wg show dump`. The harness therefore derives the
planned peer from a *second* keypair; reusing the tunnel's own key would have made the
read-back rows pass vacuously.
