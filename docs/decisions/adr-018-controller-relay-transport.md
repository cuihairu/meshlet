# ADR-018: Controller / Relay / Connector / Transport Domain Boundaries

Status: Accepted 2026-12-15 (source: docs/analysis/architecture-review-2026-12-15.md §6.1–6.3); domain + control-plane slice implemented 2026-12-17 (`meshlet_domain::networking::relay` — Relay/Connector/Transport/Path vocabulary, full-mesh backbone plan with transport-sensitive `meshlet-relay-backbone-v1` hash, sticky home-relay assignment + verified-backup no-preempt failover, WG-UDP→WSS/TLS-443→UDP-recovery transport state machine; migration `024_relays.sql` + `/networks/{id}/relays*` endpoints); multi-relay device-plan + agent failover slice implemented 2026-12-17 (`MeshState.relays`/`home_relays` restored from SQLite and merged via `commit_network` so `/relays*` mutations advance `network_epoch` and invalidate `DevicePlanCache`; `DevicePlan.relays` + `apply_active_relay_to_peers` keep `peers[0]` as the handshake-verified active relay owning all shared prefixes while backups hold only their `/32` + 25s keepalive; agent `relay-set.json` + `decide_relay` switch locally without the control plane, `Reason::RelayFailedOver` + SLO `config.relay_switches_total`). Networks with zero registered relays serialize identically to before (`skip_serializing_if = "Vec::is_empty"`), so no global hash-version bump / fleet-wide tunnel rebuild is needed — only networks that register active `wg_udp` relays get a new plan hash. Standalone relay-agent split implemented 2026-12-17 (`compute_relay_plan` / `RelayPlan` with `meshlet-relay-plan-v1` hash covering backbone + homed/backup device peers so backups pre-handshake on `/32`; migration `025_relay_agent.sql` `relay_tokens` digest-only `mlr_` credentials + `relay_deployments` receipts/handshake ages; `GET /agent/relay/desired`, `POST /agent/relay/applied`, `GET /networks/{id}/relays/{rid}/status`, Admin token issue/revoke; `meshlet-relay-agent` binary with `RelayAgentConfig` cleartext-HTTP guard, single-instance lock, `DataPlaneWriter` apply/`iptables -C` readback/last-good rollback, hub-egress MASQUERADE install & switch-off cleanup, and cancellable pull/receipt loop). Carrier crate `crates/meshlet-transport` implemented 2026-12-17 (length-prefixed `Auth`/`Datagram` frame codec with incremental `FrameDecoder`; domain-separated `meshlet-transport-ticket-v1` HMAC-SHA256 `PathAuth` tickets verified in constant time with expiry/max-TTL bounds; `tokio-rustls` TLS 1.3 `run_udp_over_tls_client` loopback-only pump + `run_tls_udp_ingress` with 5s auth timeout, plan-membership `PeerAuthorizer`, and per-connection loopback UDP return socket for strict peer isolation; `read_next_frame` drains buffered frames before awaiting TCP so pipelined `Auth`+`Datagram` never stalls; webpki-roots + optional pinned PEM cert, never accept-invalid; 8 unit/loopback TLS tests including untrusted-CA rejection and two-peer isolation). Controller ticket minting + transport-override plans implemented 2026-12-17 (migration `026_relay_ingress_keys.sql` `relays.ingress_hmac_key` with boot backfill for pre-026 rows; keys held in `MeshState.relay_ingress_keys`, never on `RelayNode`/console views; `RelayPlan.transport_ingress` delivered only to the owning relay and `RelayPlan.path_tickets` minted for `tls_443` peers — both excluded from `meshlet-relay-plan-v1` hash so hourly ticket rotation never rebuilds tunnels; `GET /agent/relay/desired?transport=` override + `RelayApplyReceipt.transport` so Path fallback receipts validate against their exact carrier). relay-agent TLS-443 runtime + fallback loop implemented 2026-12-17 (`RelayPlan.relay_public_key` + `udp_probe_targets`; `RelayAgentConfig [transport]`; `relay_transport` authenticated ingress + per-peer loopback UDP-to-TLS pumps rewriting kernel peer endpoints; WG type=1 handshake-initiation mirroring to native `wg_udp` + authentic type=2 response injection proves cryptographic UDP recovery without a second Noise stack; conservative all-peer `decide_transport_fallback` drives `?transport=tls_443` after 3 confirmed UDP failures and returns to `wg_udp` after 5 authentic recoveries). Windows SCM hosting for `meshlet-relay-agent` implemented 2026-12-17 (shared `service_mode::ServiceKind::{Agent,RelayAgent}`, `--service` entry on `meshlet-relay-agent` reusing `relay_agent::run` with `SERVICE_RUNNING` only after config/lock/key/backend readiness and graceful STOP via the shared shutdown flag; `scripts/install-relay-agent-service.ps1` install/upgrade/uninstall + restart-on-failure). Release packaging + kernel CI gate implemented 2026-12-17 (`meshlet-relay-agent` added to CI/nightly Windows + musl Linux builds, Linux release tarballs, dedicated `meshlet-relay-agent` deb/rpm component with `deploy/systemd/meshlet-relay-agent.service` and `relay-agent.toml.example`, Windows nightly zip, and `dataplane.yml` `relay_agent` netns test under `MESHLET_REQUIRE_DATAPLANE=1`). WSS (RFC 6455 over TLS) carrier implemented 2026-12-17 (`meshlet_transport::ws::WsStream` binary-message AsyncRead/AsyncWrite adapter with client masking, ping/pong, fragmentation, mask-direction enforcement and 8 KiB upgrade-header cap; `run_tls_udp_ingress` auto-detects raw TLS vs WSS `GET` on a single listener; `RelayPlan.peer_transports` advertises exact per-peer `wss`/`tls_443` capability outside the plan hash; `RelayAgentConfig [transport] ws_path` + `RelayTransport` WSS dialer pumps, UDP recovery probe and `decide_transport_fallback` aggregation). Device-plan TCP path delivery implemented 2026-12-18 (`DevicePlan.relay_tcp_paths` + `RelayTcpPathDescriptor`, `AgentConfig [dataplane.transport]`, post-cache per-device HMAC ticket minting in `GET /agent/device/desired` so cached plans and `desired_config_hash` never rotate with hourly tickets). Device-Agent TCP carrier runtime implemented 2026-12-18 (`agent::device_transport::DeviceTransport` wired into `Agent::reconcile`: on-demand loopback WSS/TLS-443 pumps on the shared `ControlPlane` runtime with zero tasks in native UDP, endpoint rewrite before `DataPlaneWriter`, mirrored WG handshake UDP recovery probes, per-active-relay `decide_transport_fallback` (3 confirmed failures → WSS/TLS-443, 5 confirmed recoveries → WG-UDP teardown), `Reason::TransportSwitched` + SLO `transport_switches_total`, SCM STOP cancellation). Versioned relay-plan cache implemented 2026-12-18 (`plan_cache::RelayPlanCache` keyed by `(network_id, relay_id, transport_override)` and validated by `network_epoch`, bounded at 1024 entries with dead-relay-first reclamation + hits/misses stats; `GET /agent/relay/desired` looks up the **secret-free** plan first and attaches `transport_ingress` / `path_tickets` / `udp_probe_targets` / `peer_transports` **after** the hit via `attach_relay_secrets`, so a cached plan never serves an expired ticket and `desired_config_hash` never rotates with hourly ticket minting; `POST /agent/relay/applied` validates `revision`+`plan_hash` against the same cached secret-free plan — the four secret fields are excluded from `meshlet-relay-plan-v1`, so the hash is byte-identical with or without them; relay/device/route mutations advance `network_epoch` through `commit_network` and force a miss). Remaining follow-ups: real-machine SCM / relay-kill + UDP-blocked fallback + control-plane-outage acceptance.

## Context

The word "hub" currently conflates four separable concerns: control-plane
orchestration, overlay traffic forwarding, the set of addresses a relay listens
on, and the protocol those addresses speak. This blocks multi-account operation
(ADR-016), multi-relay load/failover, and multi-protocol fallback — each needs a
distinct object with its own lifecycle. The review concluded the architecture
direction is sound but the domain vocabulary must be split before further code
lands; this ADR records the split, the transport-fallback design, and the
consequences for ADR-001/002/009.

## Decision

### Domain vocabulary

| Name | Definition | Explicitly not responsible for |
|---|---|---|
| Account | A loginable principal holding/managing Networks via Membership | representing devices |
| Network | Independent address space / members / routing / policy / revision boundary | binding to one VPS |
| Controller | Accounts, admission, IPAM, policy, revisions, receipts, audit, topology | **forwarding traffic; NET_ADMIN on the host** |
| Device / Agent | Endpoint host + local execution proxy | account management |
| Relay | An overlay forwarding node inside a network, with its own identity and run state | accounts / fleet-wide policy |
| Connector | One relay's set of ingress addresses (protocol + IP + port) | being the relay's identity |
| Transport | The protocol carrying a Connector (WG-UDP / QUIC / WSS / TLS-443) | deciding VIP or routes |
| Path | The actually-selected peer + Connector + Transport + quality state | being persistent configuration |
| Gateway / ExitNode | Subnet publication / `0.0.0.0/0` exit | being automatically a relay |

One VPS may run Controller + Relay + ExitNode together, but code and API treat
them as three objects. Evolution mapping for existing code:
`hub_endpoint → relay_connectors`, `HubPlan → RelayPlan`,
`hub_deployments → relay_deployments`. **The Controller stops operating the
local kernel; a separate relay-agent owns relay data-plane execution**
(plan pull / apply / read-back / receipt), reusing the agent's existing
desired/applied discipline.

### Multi-protocol fallback below WireGuard

```
virtual IP / routes / ACL / revisions
        ↓
WireGuard security layer          (identity, crypto — unchanged)
        ↓
Transport adapter layer
        WG-UDP (preferred) → QUIC (UDP-path enhancement) → WSS / TLS-443 (last resort)
```

- Local adapter shape: `kernel WG → local UDP adapter → WSS/TLS/QUIC → peer
  adapter → peer WG`. The WG handshake and keys never change; only the carrier
  under it changes.
- A protocol switch changes only the **Path**; device identity and VIP stay
  fixed.
- TCP-based carriers must be marked so TCP-over-TCP is not misjudged as the
  healthy path.
- First closed loop (implementation order): WG-UDP → UDP blocked/sustained
  degradation → WSS/TLS-443 → UDP recovery confirmed across consecutive probes
  → switch back.

### Multi-relay: three capabilities kept separate

1. **Load sharing** (first) — distribute devices across relays of a network.
2. **Failover** (sticky home relay) — each device gets a sticky home relay; the
   VIP does not move with the relay; a backup relay completes a handshake before
   taking over; the original does not preempt after recovery; P2P direct paths
   stay preferred (existing direct-first behavior from ADR-002 lineage).
3. **Multi-path aggregation** — explicitly out of scope.

Cross-relay reachability requires a **backbone** full-mesh plan computed by the
Controller (no OSPF / no distributed routing protocol — EasyTier comparison §4
"抄方法不抄栈"). Relay process identity is separate from each network's WG
identity.

### ADRs being revisited by this decision

- **ADR-001 (WireGuard transport)** — reaffirmed: WG remains the security
  layer; this ADR adds carriers *under* it, not alternatives to it.
- **ADR-002 (VPS hub relay)** — extended: "hub" becomes Controller+Relay
  objects; single-hub deployments keep working as the one-relay case.
- **ADR-009 (config revisions/rollback)** — extended: revisions now span
  relay/connector/transport objects; the desired-config hash must include the
  transport choice so a Path fallback is a recorded, rollback-able revision.

## Consequences

- The API surface grows three new object families (Relay, Connector, Transport);
  migration renames are mechanical but touch plan serialization — needs a
  hash-version bump like `meshlet-desired-v5` did for ADR-015.
- Controller losing kernel access removes a class of host coupling but requires
  the relay-agent to exist before any migration — single-binary deployments
  initially run both roles in one process, split later (same pattern as
  server/agent today).
- Sticky-home failover is deliberately conservative (backup pre-handshake, no
  preempt) — failover is slower than hot-swap but never flaps.
- Transport fallback adds probe traffic and a path-quality state machine; it
  must not feed the *routing* layer — only Path selection — to keep the
  "no distributed routing" line from ADR-001/002 intact.
- Prerequisite from review §7.4: MeshState write paths converge to
  network-scoped mutations before multi-network Accounts (ADR-016) and relay
  pools are meaningful.

## Revisit

If QUIC proves redundant once WSS/TLS-443 works (both TCP/UDP-covered), drop it
from the adapter list rather than carrying a half-tested transport. If backbone
meshing between relays shows hub-like trust concentration, revisit relay-to-relay
authorization (per-link keys) before adding more relays. If a deployment needs
relays that also act as Controllers, allow co-location but keep the objects
separate in API and storage — never merge the tables back.
