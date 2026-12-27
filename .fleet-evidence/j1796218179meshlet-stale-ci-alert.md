# j1796218179meshlet — CI failure alert on d77c929 is stale, no fix needed

## Dispatch
CI failed on meshlet@d77c929dd97a (branch main, run 46857485861 `CI`, head job: unknown-job).

## Verification (KB pit #2: check headSha superseded before touching anything)
- `git ls-remote origin main` → `ff9b5e37a3a34ebe9c7a5843385648b748b5fb33` (fix commit already on main)
- `git merge-base --is-ancestor d77c929 origin/main` → yes, failing commit is an ancestor
- `gh run list --branch main`: failing run 46857485861 (schedule-triggered CI on d77c929d) is superseded by green runs on ff9b5e37:
  - https://github.com/cuihairu/meshlet/actions/runs/46979222707 — success
  - https://github.com/cuihairu/meshlet/actions/runs/46979222685 — success
  - https://github.com/cuihairu/meshlet/actions/runs/46979218682 — success
- Same-commit "Push on main" run 46857484533 on d77c929d also succeeded; only the schedule-triggered run failed on the known needless_range_loop issue fixed by ff9b5e3.

## Action
- No fix commit created; nothing pushed. Working tree holds unrelated startup-log-tracing WIP — deliberately NOT pushed with this job.
- This is the 5th dispatch of the same stale alert (after j1796215523 / j1796216839 / j1796217515).

## Evidence
Green run on the fix commit: https://github.com/cuihairu/meshlet/actions/runs/46979222707
