# tray-macos CI fix (2026-12-08)

Tip: 54ad488 (on top of 2476e05), pushed to origin/main.

## Fix 1 (2476e05) — Tauri npm/Rust version mismatch
- Error: `Found version mismatched Tauri packages  tauri (v2.12.5) : @tauri-apps/api (v2.13.0)`
- Cause: package.json `"^2"` caret drift vs Cargo.lock `tauri 2.12.5`
- Fix: pin `@tauri-apps/api`/`@tauri-apps/cli` to 2.12.5, `pnpm install --lockfile-only` (diff only @tauri-apps/*)
- Local: frozen install / lint / typecheck / build all green; installed 2.12.5

## Fix 2 (54ad488) — beforeBuildCommand cwd
- Error: `ERR_PNPM_RECURSIVE_EXEC_FIRST_FAIL  × Command "build" not found` (295-entry docs workspace installed)
- Cause: tauri-cli v2 runs beforeBuildCommand from the project root (apps/tray-app), not src-tauri;
  `pnpm --dir ..` -> apps/ -> walks up to repo-root docs workspace -> recursive build missing
- Fix: `beforeDevCommand`/`beforeBuildCommand` drop `--dir ..` -> `pnpm dev` / `pnpm build`
- Repro: from apps/tray-app `pnpm --dir .. build` reproduces exactly; `pnpm build` passes;
  from src-tauri `pnpm --dir ..` false-green (trap), `pnpm build` also passes

## Evidence (all on 54ad488)
- tray-macos  run 48026520912 -> success (previous 48019475498 failure = fix-2 target)
- CI          run 48026521019 -> success
- CodeQL      run 48026520638 -> success
- Dataplane   run 48026521056 -> failure then `gh run rerun --failed` -> success (load flake:
  direct_connect::...falls_back_to_hub, same as historical 35788c9; zero Rust in our commits)

## Fleetd job j1796721509meshlet (source=ci, kind=ci-fail, dedup meshlet|ci|54ad488|linux-kernel)

Task brief: "CI failed on meshlet@54ad488 (run 48026521056 `Dataplane acceptance`), head failing job linux-kernel.
Check the run, fix, push; report the run URL as evidence."

Verdict: resolved as load flake, no code fix required.

- Failing test: `direct_connect::agent_direct_connect_establishes_and_falls_back_to_hub`
  panicked at apps/agent/tests/agent_reconcile/direct_connect.rs:238:5 "A -> B via hub after fallback",
  7 passed / 1 failed, single suite took 202.56s (the failing test alone ran ~104s before panicking).
- Attribution (KB #11 three-step): `54ad488` and `2476e05` touched ONLY
  apps/tray-app/package.json, apps/tray-app/pnpm-lock.yaml, apps/tray-app/src-tauri/tauri.conf.json
  -> zero Rust source, so the meshlet-agent test target could not have been changed by them.
  Same signature already failed historically at 35788c9 and passed again at d0a2e26.
  Three workflows (CI / tray-macos / Dataplane) + CodeQL ran concurrently on the same push.
- Disposition: `gh run rerun 48026521056 --failed` -> linux-kernel success.
  Evidence URL: https://github.com/cuihairu/meshlet/actions/runs/48026521056

## 5. 二次红修复（2026-12-08，5dc7046）
commit 5dc7046 fix(tray): drop single-element loops in ui asset tests
（仅改 apps/tray-app/src-tauri/src/ui_assets.rs）。
本地：cargo clippy -p meshlet-tray --all-targets -- -D warnings 0 警告、
cargo test -p meshlet-tray 45 passed、cargo fmt --check 绿。
CI on 5dc7046 全绿：
- CI: 48045712322 success
- tray-macos: 48045711562 success
- CodeQL: 48045711534 success
- Dataplane acceptance: 48045711504 success
