# Meshlet startup log tracing — diagnose "one-on and the network drops"

Date: 2026-12-01. User directive: add log tracing around the meshlet
startup path so the "start it and the network drops" incident can be
diagnosed from logs.

Status 2026-12-03: **implemented** — A (plan_adapter fallback/keepalive
debug points; receipt/apply breadcrumbs live in `reconcile.rs`), B
(`windows_wireguard_nt.rs` per-step info/warn + readback, per-peer key
prefix debug), C (`net_event.rs` debug lines on both platforms), D
(startup timeline via the reconcile breadcrumbs). `meshlet-network`
gained the workspace `tracing` dependency for B.

## The logging surface that exists today

- **Daily rolling files**: `<state_dir>/logs/meshlet-agent.log` via
  `tracing_appender::rolling::daily` (`apps/agent/src/main.rs:59-80`).
  stdout is useless when schtasks launches it; the file is the only
  durable sink. `EnvFilter::try_from_default_env().unwrap_or("info")`
  means `RUST_LOG=debug` at service level is honored.
- **Point coverage today**: 7 debug / 3 error / 29 info / 41 warn
  statements across the agent. `net_event.rs` (41 warns) records every
  monitor failure loudly. `reconcile.rs` has 11 points on the direct-port
  ledger and hub failover.

## The three logging gaps that hide the disconnect

1. **`plan_adapter.rs` has zero tracing points.** This is the module
   that takes the hub's plan (interface, address, allowed-ips,
   listen-port) and drives it into the kernel through
   `windows_wireguard_nt.rs` / `linux/operations.rs`. The disconnect
   happens inside these calls — route installation, interface up, MTU
   — and **none of it is recorded**: no "plan received", no "applying
   N peers on adapter X", no "adapter up OK", no "route set failed",
   nothing between plan arrival and kernel state.

2. **`windows_wireguard_nt.rs` (the NT driver adapter) has zero tracing
   points.** Its `apply()` does `set_config` → `up` → `set_default_route`
   (`windows_wireguard_nt.rs:862-873`). The `set_default_route` call is
   the prime suspect for a full-network drop (it installs the overlay
   route on the adapter). Success or failure of any of the three
   steps is invisible in the log.

3. **`net_event.rs` wakes the loop but records nothing about the event.**
   The Windows monitor (`NotifyAddrChange`) fires on any IPv4 address
   table change and sends `()` through the channel — but neither the
   monitor nor the receiver logs *which* event happened or that an event
   was received at all. The module doc claims "wake the main loop on
   interface up/down", but from the log you cannot tell whether the
   event stream ever fired.

## The tracing plan (what to add)

All additions are `tracing::info!`/`debug!`/`warn!` in English comments
(commit discipline), no behavior change, no new dependencies
(`tracing` + `tracing-subscriber` + `tracing-appender` already in the
tree).

### A. plan_adapter.rs — the plan → kernel path
- `info!`: plan received — interface, peer count, listen port, allowed-ips union summary
- `debug!`: per-peer key applied (public key prefix only, never the key)
- `warn!` + error context: apply rejected — which sub-step failed, the
  error, and the plan state it was applying
- `info!`: apply completed — elapsed, final listen port (from readback)

### B. windows_wireguard_nt.rs — the three apply steps
- `info!`: adapter create/open, `set_config` done, `up` done,
  `set_default_route` done (route list summary)
- `warn!` on each failure step with the OS error code
- `debug!`: readback snapshot (listen port, tunnel address) after apply

### C. net_event.rs — make the event stream visible
- `debug!`: Windows monitor received an address-table change
- `debug!`: Linux netlink message — link up/down, addr add/remove
- `info!`: main loop woke on a network event (before re-probing)

### D. main.rs — startup breadcrumbs already exist, extend one line
The existing "agent config loaded" line covers config. Add one
`info!` right before the first plan is applied so the log shows
clearly: "startup: config loaded → lock held → credential → dataplane
armed → first plan applying" as a timeline.

## Where to look when it is deployed

On the misbehaving machine (cuihaitao, then the research host):

```
<state_dir>/logs/meshlet-agent.log.<date>
```

Read the timeline around the first `plan received` after startup. The
disconnect story is one of:

- **`set_default_route` step warns with an OS error** → the route
  install is what breaks egress (e.g. a metric collision that hijacks
  the default route). Fix is in route construction, not logging.
- **No event-stream debug lines at all** → `NotifyAddrChange` never
  fired, meaning the address table did not change from the monitor's
  view; the drop came from the plan applying while monitoring was
  blind (the module doc's known "pure link flip" blind spot).
- **Event fired, plan applied, then silence** → the agent lost its own
  heartbeat path and the loop exited; look for the exit reason after
  the last event.

## Verification of the logging change itself

1. `cargo test -p meshlet-agent -p meshlet-network` stays green (the
   added points must not change any function signature).
2. `RUST_LOG=debug cargo run -p meshlet-agent` (or the service env) on
   a throwaway state dir produces the new lines in
   `<state_dir>/logs/`.
3. A fake plan (plan_adapter unit-test path with a recording backend)
   shows `plan received` → per-peer `applied` → `apply completed` in
   order.