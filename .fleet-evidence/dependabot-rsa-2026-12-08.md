# Evidence: Dependabot `rsa` security update not possible (job j1796603538meshlet)

Failing run (head fd4b41aba8b2, event=dynamic):
https://github.com/cuihairu/meshlet/actions/runs/47714871997

## Root cause (from run log, `security_update_not_possible`)
| field | value |
| --- | --- |
| latest-resolvable-version | 0.9.10 |
| lowest-non-vulnerable-version | 0.10.0 |
| conflicting-dependencies | [] |

Constraint source (local proof):
`cargo update -p rsa@0.9.10 --precise 0.10.0` →
`error: failed to select a version for the requirement 'rsa = "^0.9"' ... required by sqlx-mysql v0.8.6`

Workspace declares `sqlx = { version = "0.8", features = ["sqlite", "runtime-tokio"] }`.

## Vulnerability path not compiled (local proof at HEAD 5dc7046)
- `cargo tree --edges normal --target all` → no `rsa`, no `sqlx-mysql`
- `cargo tree -p meshlet-server --edges normal` → `sqlx-sqlite` only

## Job not fixable in repo
- `gh run rerun 47714871997` → `This workflow run cannot be retried` (dynamic event).
- No `.github/dependabot.yml`; no workflow named Dependabot (repo-level GitHub scan).
- `repos/cuihairu/meshlet/branches/main/protection` → 404 `Branch not protected` (check gates nothing).
- Pruning `Cargo.lock` is unstable: removing the rsa package block survives `cargo metadata
  --no-deps` but is re-added by any real resolve (`cargo tree -p meshlet-server`).

## Alert state
- Dependabot alert #14, state=open, severity=medium, CVE-2023-49092, package=rsa,
  manifest_path=Cargo.lock — the only open Dependabot security alert.

## Decision
Documented, not fixed in-repo (medium + unreachable). See
~/.claude/kb/meshlet/decisions/dependabot-rsa-unresolvable.md
