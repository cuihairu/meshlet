# Evidence: NET-STAB-09 Windows finding ④ — probe-source wildcard alias (watchdog 2026-12-07)

## Result

Finding ④ fixed and pushed to main; the row stays `[ ]` (stop-primary/fail-back
live-fire still awaits a real-machine window, unchanged).

- fix: `6957084` "fix(egress): match probe source alias by equality not wildcard"
  (post-rebase final hash; pre-rebase `df55308` discarded in rebase onto
  `d0a2e26`)
- docs: `35788c9` "docs(NET-STAB-09): record the probe-source alias fix"
- `HEAD == origin/main == 35788c9caf206ea1c19c9f883ce619fcc321c7e4`
- CI: run 47843880382 in_progress at push time (rule: commit first, no CI wait)

## The finding (as recorded in todo + evidence doc)

`interface_ipv4_sync` looked the interface's IPv4 up via
`Get-NetIPAddress -InterfaceAlias '<alias>'`. PowerShell cmdlet alias
parameters treat the value as a **wildcard pattern**, so a bracketed alias
(`ZeroTier One [db64858fedb29f06]` — a real trusted underlay seen in field
fixtures) matches nothing → the pinned probe source resolves `None` → the
outlet is recorded `probeless` forever. The diagnostics collector had already
hit this same trap and moved to `InterfaceIndex` (windows/diagnostics.rs:86).

## Why the recorded gate was stale

The todo recorded the gate as "修它须给 `WindowsEgressOutlet` 穿 index 字段
（read/plan/verify 面联动），无 Windows 主机可观测前不重排结构" — i.e. deferred
because the *assumed* fix required reshaping the outlet structure. That assumed
shape was never the only shape. The fix keeps the read signature, the outlet
struct, and the plan/verify surface untouched:

```rust
Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
  Where-Object { $_.InterfaceAlias -eq '<alias>' } |
  Select-Object -First 1 |
  ForEach-Object { [PSCustomObject]@{ ip_address=$_.IPAddress } } |
  ConvertTo-Json -Compress
```

`-eq` is plain string equality — no wildcard interpretation — so bracketed
aliases match literally. Single-quote escaping kept. An alias without wildcard
metacharacters resolved identically before and after; only the bracketed case
changes behaviour, from "matches nothing → probeless" to actually probing.
The KB #34① question ("is this a pure function?") applied to the *fix shape*,
not just the *finding* — the command construction is pure and locally
testable, so the whole fix is verifiable without a Windows host.

New test: `interface_ipv4_script_matches_alias_exactly_not_as_wildcard`
(equality comparison, no `-InterfaceAlias`, `it's` → `it''s` escaping).

## Gates (final tree, post-rebase)

- `cargo clippy -p meshlet-network --all-targets --target x86_64-pc-windows-gnu -- -D warnings` — clean
- `cargo clippy -p meshlet-network --all-targets -- -D warnings` (host) — clean
- `cargo fmt -p meshlet-network -- --check` — clean
- Wine execution (KB #34), exe at
  `target/x86_64-pc-windows-gnu/debug/build/meshlet-network/21a6502bf8e2f439/out/`:
  - `egress` filter: **19 passed; 0 failed** (18 → 19)
  - crate-wide: **226 passed; 0 failed** (225 → 226)

## Doc/todo updates

- `docs/acceptance-evidence/netstab09-windows-egress-2026-12-07.md`: new
  "Probe-source alias fix (`6957084`)" section; Residual reduced to the
  live-fire acceptance; probe sentence notes exact-match.
- `todo.md` / `todo-active.md` NET-STAB-09 row: "④ 已修 6957084 …" appended
  (row remains unchecked — live-fire pending), "①②③④ 已修" replacing
  "①②③ 已修 + ④ 待修".

## Discipline notes

- Push was rejected on first attempt (another session landed
  `d0a2e26`/`78425bf`/`4583f8f`); rebased, and per KB #34③ the todo/doc hashes
  were rewritten to the post-rebase final value before the amended docs commit
  went out — no stale hash remains (grep `df55308` → 0 hits in tracked files).
- Only files this seat changed were staged; `.fleet-evidence/` untracked.
