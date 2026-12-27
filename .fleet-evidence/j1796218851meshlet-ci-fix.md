# CI failure d77c929 run 46857485861 — already fixed by ff9b5e3

- Failing run: https://github.com/cuihairu/meshlet/actions/runs/46857485861 (`CI`, head d77c929dd97a, branch main)
- Failed job: test / windows-latest, step "Clippy (deny warnings)"
- Root cause: after d77c929 dropped rust-toolchain.toml pin, CI floating stable = rust 1.100
  (ahead of local), new lint clippy::needless_range_loop hits cfg(windows) code:
  apps/tray-host/src/icon.rs:109 `for i in 0..127 { nid.szTip[i] = ... }`
- Fix already on main: ff9b5e3 "fix: fill whole tray tooltip buffer via iterator"
  rewrites that exact loop to `for (i, slot) in nid.szTip.iter_mut().enumerate()`.
- No new commit needed; working tree untouched (agent reconcile.rs / net_event.rs
  modifications belong to another workstream).
- Green evidence (same workflow, same job) on the fix commit:
  https://github.com/cuihairu/meshlet/actions/runs/46979222685 — `CI` on ff9b5e3,
  all 7 jobs success incl. test / windows-latest.
- Checked: 2026-12-03
