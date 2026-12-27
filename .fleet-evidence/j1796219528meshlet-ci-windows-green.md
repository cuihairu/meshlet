# CI test/windows-latest red on d77c929 — already fixed by ff9b5e3 (no new push needed)

## Failure (dispatched run)
- Run: https://github.com/cuihairu/meshlet/actions/runs/46857485861 (`d77c929`, branch main)
- Job: `test / windows-latest` — step `cargo clippy --workspace --all-targets -- -D warnings`
- Error: `needless_range_loop`: loop variable `i` used to index `nid.szTip` (meshlet-tray-host, cfg(windows)-only code), denied by `-D warnings`

## Root cause
`d77c929` dropped the rust-toolchain.toml pin; CI floated to stable 1.100 whose new
`needless_range_loop` lint caught windows-only code that local Linux clippy never compiles.

## Fix
- `ff9b5e3` "fix: fill whole tray tooltip buffer via iterator" — iterates `nid.szTip` directly
  and zero-pads all 128 slots (also guarantees NUL termination).
- Already on origin/main at dispatch time.

## Verification
- CI on `ff9b5e3`: https://github.com/cuihairu/meshlet/actions/runs/46979222685 — all 8 jobs
  green, including `test / windows-latest`, `tray host / windows-latest`, `installer / windows-latest`.
- Local: `cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings`
  on `ff9b5e3` (stable 1.100.1) — Finished clean, no warnings.

## Conclusion
Nothing to push; head of main is green. KB lesson for this pit already recorded
(KB.md TOP-5 #1, lessons/ci-toolchain-pin-windows-lint.md) — no new entry needed.
