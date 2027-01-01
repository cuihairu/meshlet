/**
 * Mirror of `meshlet-api-types::tray` — the shapes the Tauri commands return.
 *
 * One definition per shape, kept in lockstep with the Rust side by the contract
 * test in `apps/tray-app/src-tauri/src/ui_assets.rs`, which parses this file and
 * asserts every field name and optionality matches the Rust struct. Renaming a
 * field on one side and not the other therefore fails the build rather than
 * rendering a blank cell.
 *
 * Field names are `snake_case` because they cross the IPC boundary unchanged.
 */

/** Four-tier status bucket; matches `StatusTier` (serialized lowercase). */
export type StatusTier = 'online' | 'degraded' | 'error' | 'offline';

/** Which channel produced a reading; matches `StatusSource`. */
export type StatusSource = 'socket' | 'files' | 'wireguard' | 'unknown';

/** `get_status`. */
/** One structured status row from the agent (split from the compound tooltip). */
export interface StatusDetailView {
  /** `device` | `state` | `control` | `data_plane` | `route` */
  key: string;
  /** Machine value, or raw text for `device`. */
  value: string;
  /** true = healthy, false = fault, null = neutral. */
  ok: boolean | null;
}

export interface StatusReport {
  /** Producer state sentence, e.g. `Meshlet online`. */
  state: string;
  /** Human-readable one-liner for the tray tooltip. */
  tooltip: string;
  /** Structured breakdown of `tooltip`, derived from real agent signals. */
  details: StatusDetailView[];
  /** Bucket derived from `state` by the tray. */
  tier: StatusTier;
  /** Where the reading came from. */
  source: StatusSource;
  /** Whether the agent answered local IPC; false = service down, cached state. */
  agent_running: boolean;
}

/** `get_config` — the subset of `agent.toml` the settings window edits. */
/** Live MCP listener status (`get_mcp_status`), from `mcp.json` + loopback probe. */
export interface McpStatusView {
  running: boolean;
  listen_ip: string;
  port: number | null;
  url: string | null;
  pid: number | null;
  configured_enabled: boolean;
  configured_port: number;
  reason: 'ok' | 'disabled' | 'not_restarted' | 'port_not_listening';
}

export interface ConfigView {
  server_url: string;
  device_name: string;
  hub_endpoint: string;
  /**
   * `[dataplane] tunnel_backend` as written in the file; empty = absent, in
   * which case the agent's default (`service`) is what actually runs (the
   * panel shows that effective value via `get_tunnel_backend`).
   */
  tunnel_backend: string;
  /**
   * `[ssh_config_sync] enabled`; `null` = section absent → the agent default
   * (false, SSH sync off).
   */
  ssh_config_sync_enabled: boolean | null;
  /** `[ssh_config_sync] manage_include`; `null` = section absent → false. */
  ssh_config_sync_manage_include: boolean | null;
  /**
   * `[dataplane.direct_connect] enabled`; `null` = key absent → the agent
   * default applies (true, direct connect on).
   */
  direct_connect_enabled: boolean | null;
  /** `[dataplane.direct_connect] listen_port`; `null` = absent → default 51820. */
  direct_connect_listen_port: number | null;
  /** `[dataplane.direct_connect] lan_discovery`; `null` = absent → default false. */
  direct_connect_lan_discovery: boolean | null;
  /**
   * `[dataplane.egress] active_backup` interface names; `null` = key absent,
   * `[]` = explicitly empty (feature off).
   */
  egress_active_backup: string[] | null;
  /** `[dataplane.egress] metered` names (subset of `active_backup`). */
  egress_metered: string[] | null;
  /** `[mcp] enabled`; `null` = absent → default false (no loopback listener). */
  mcp_enabled: boolean | null;
  /** `[mcp] port`; `null` = absent → default 0 (random port). */
  mcp_port: number | null;
  /** `[upgrade] enabled`; `null` = absent → default false. */
  upgrade_enabled: boolean | null;
  /** `[upgrade] check_interval_secs`; `null` = absent → default 86400. */
  upgrade_check_interval_secs: number | null;
  /** `[upgrade] proxy`; `null` = absent → env-proxy fallback (HTTP_PROXY/HTTPS_PROXY). */
  upgrade_proxy: string | null;
  /** `[tray] notifications`; `null` = absent → default false. */
  tray_notifications: boolean | null;
  /** `[tray] status_notifier_item`; `null` = absent → default false. */
  tray_status_notifier_item: boolean | null;
}

/**
 * `get_ssh_sync_status` — the agent's `{state_dir}/ssh-sync.json` projected
 * for display; `null` when no sync round has ever been recorded.
 * `include_state` is the raw agent value (`off` / `present` / `managed` /
 * `manual_required`); unknown values are shown verbatim.
 */
export interface SshSyncStatusView {
  enabled: boolean;
  manage_include: boolean;
  include_state: string;
  fragment_path: string;
  host_count: number;
  last_error: string | null;
}

/** One WireGuard peer row as the tray reports it. */
export interface PeerRow {
  /** Public key, truncated for display. */
  public_key: string;
  /** `ip:port`; empty when not configured. */
  endpoint: string;
  /** Comma-separated AllowedIPs CIDR list. */
  allowed_ips: string;
  /** Most recent handshake, Unix seconds; 0 = never. */
  last_handshake: number;
  rx_bytes: number;
  tx_bytes: number;
  /** Handshake freshness verdict. */
  connected: boolean;
}

/** `get_peers`. */
export interface PeersReport {
  peers: PeerRow[];
  source: StatusSource;
  /** Collection time, Unix seconds. */
  collected_at_secs: number;
}

/** Build version of one node, as reported by the hub. */
export interface NodeVersion {
  device_id: string;
  name: string;
  /** `null` = the node reported no version. */
  agent_version: string | null;
  outdated: boolean;
}

/** `get_versions`; `null` = no version information yet. */
export interface VersionsSnapshot {
  /** When this snapshot last changed (RFC 3339). */
  updated_at: string;
  self_name: string;
  self_version: string;
  /** Empty = the hub reported no version. */
  server_version: string;
  /** The highest version among the hub, this node and every peer. */
  latest_version: string;
  server_outdated: boolean;
  self_outdated: boolean;
  peers: NodeVersion[];
}

/** One service advertised by a peer node (mirrors `meshlet_domain::PublishedService`). */
export interface PublishedServiceView {
  name: string;
  port: number;
  protocol: string;
  launch: string;
  allow_ips: string[];
}

/** Peer OS identity and published services (mirrors `meshlet_domain::HostInfo`). */
export interface HostInfoView {
  os: string;
  os_version: string;
  services: PublishedServiceView[];
}

/** One local service registration in the "published services" view. */
export interface ServicePublishView {
  name: string;
  port: number;
  protocol: string;
  launch: string;
  enabled: boolean;
  allow_ips: string[];
  /** Whether the local loopback port is currently listening. */
  listening: boolean;
  /** Whether this service is registered with the hub right now. */
  advertised: boolean;
}

/** `get_host_info` / `refresh_host_info` / `save_published_services`. */
export interface HostInfoSnapshotView {
  os: string;
  os_version: string;
  services: ServicePublishView[];
  /** Unix ms of the last successful heartbeat carrying this info. */
  reported_at_ms: number | null;
}

/** One locally configured proxy. Empty allowlists deny access, unlike auto-discovery. */
export interface ProxyConfig {
  id: string;
  name: string;
  kind: 'http' | 'tcp';
  target: string;
  listen_port: number;
  enabled: boolean;
  advertise: boolean;
  access_mode: 'allowlist' | 'all_mesh';
  allow_ips: string[];
  /** Exact IPv4 (including /32) → selected device ID. Subnets are dynamic. */
  bindings: Record<string, string>;
}

export interface ProxyPeer {
  device_id: string;
  name: string;
  virtual_ipv4: string;
}

export interface ProxyStatus {
  address: string | null;
  scope: string | null;
  peers: ProxyPeer[];
  states: Record<string, string>;
  error: string | null;
}

/** `get_proxy_services` / `save_proxy_services`. */
export interface ProxyView {
  services: ProxyConfig[];
  status: ProxyStatus;
}

/** Direct-link mode of one peer. */
export type DirectMode = 'p2p_direct' | 'direct_pending' | 'hub_relay';

/** `get_direct_peers` — one `direct-peers.json` entry. */
export interface DirectPeerView {
  name: string;
  device_id: string;
  /** The peer's overlay address (dotted IPv4). */
  virtual_ipv4: string;
  public_key: string;
  /**
   * `DirectMode` when produced by this agent. Typed as `string` because the
   * field crosses the hub and old peers may report modes this build does not
   * know; the UI maps unknown values to a neutral label rather than crashing.
   */
  mode: string;
  /** Measured RTT in milliseconds; `null` when unmeasured. */
  rtt_ms: number | null;
  /** Where the RTT reading comes from; `null` for unmeasured or old agents. */
  rtt_source: string | null;
  /** The current direct endpoint (`ip:port`); empty when unestablished. */
  endpoint: string;
  /** Most recent handshake, Unix seconds; `null` = no handshake yet. */
  last_handshake_at: number | null;
  /** Peer OS / version / published services registered with the hub; absent on old agents. */
  host_info?: HostInfoView;
}

/** `get_commands` — one CLI command entry. */
export interface CommandEntry {
  /** Invocation without the binary prefix, e.g. `agent diag`. */
  name: string;
  /** `connection` | `diagnostics` | `config` | `service`. */
  group: string;
  summary: string;
  /** Extra argument tokens; empty = bare command. */
  args: string[];
}

/**
 * Diagnostic carriers, mirroring `meshlet-netdriver::types` and the `link`
 * sub-struct. Optional fields are the ones Rust marks `#[serde(default,
 * skip_serializing_if = "Option::is_none")]`, so they are absent (not null) when
 * unset.
 */
export interface InterfaceDiagnostic {
  name: string;
  /** IPv4 address (dotted); empty when there is none. */
  ipv4: string;
  /** Prefix length 0–32; `null` when not obtained. */
  prefix: number | null;
  /** `up` / `down` / `unknown`, or a verbatim OS value (`Up`); compare case-insensitively. */
  state: string;
  /** IP-layer MTU; `null` = not obtained. */
  mtu: number | null;
  /** Which command produced `mtu` (provenance). */
  mtu_source?: string;
  /**
   * Driver/hardware description. The only field that tells two radios apart:
   * the alias reports `WLAN` / `WLAN 7`, which says nothing about PCIe vs USB.
   */
  description?: string;
}

/** One `wg show dump` peer reading. */
export interface WgPeerDiagnostic {
  public_key: string;
  /** `ip:port`; empty = not configured. */
  endpoint: string;
  /** Comma-separated CIDR list. */
  allowed_ips: string;
  /** Most recent handshake, Unix seconds; 0 = never. */
  last_handshake: number;
  rx_bytes: number;
  tx_bytes: number;
}

/** `get_diag` — the structured diagnostics snapshot. */
export interface NetworkDiagnostics {
  /** Collection time (agent-local ISO-8601); `null` = incomplete. */
  collected_at: string | null;
  /** Full route table, verbatim; empty = not obtained. */
  route_table: string[];
  interfaces: InterfaceDiagnostic[];
  wg: WgPeerDiagnostic[];
  /** Link imaging; absent = not collected (older agents). */
  link?: LinkDiagnostics;
  /** Netcheck verdict; absent = not classified. */
  netcheck?: NetCheckVerdict;
}

/** Medium of one interface; `unknown` is the honest value when unreported. */
export type MediaType = 'wifi' | 'ethernet' | 'virtual' | 'unknown';

/** Media classification of one interface. */
export interface InterfaceMedia {
  name: string;
  media: MediaType;
}

/**
 * One IPv4 default route. More than one means the host may flip its egress
 * path — the drift mechanism.
 */
export interface DefaultRoute {
  /** Next hop. */
  via: string;
  /** Interface alias (`WLAN 7`, `ZeroTier One [...]`); empty = not obtained. */
  interface: string;
  /** Effective metric (route + interface metric); 0 = unknown. */
  metric: number;
}

/** One wireless link reading (only present for interfaces reported as Wi-Fi). */
export interface WifiLink {
  interface: string;
  ssid: string;
  /** `2.4 GHz` / `5 GHz` / `6 GHz`; empty = not reported. */
  band: string;
  channel: number | null;
  /** Received signal strength in dBm (e.g. -54); `null` = not reported. */
  rssi_dbm: number | null;
  /** Signal percentage (e.g. 86); `null` = not reported. */
  signal_percent: number | null;
  rx_mbps: number | null;
  tx_mbps: number | null;
}

/** NDIS-level error/discard counters for one interface. */
export interface InterfaceErrorCounters {
  name: string;
  recv_discards: number;
  send_discards: number;
  recv_errors: number;
  send_errors: number;
}

/** The whole link-imaging snapshot. */
export interface LinkDiagnostics {
  media: InterfaceMedia[];
  default_routes: DefaultRoute[];
  wifi: WifiLink[];
  interface_errors: InterfaceErrorCounters[];
  /** Active tunnel/overlay interface names. */
  tunnels: string[];
}

/** Severity of one netcheck finding. */
export type NetCheckSeverity = 'info' | 'warn' | 'fault';

/** Overall verdict; `unknown` = no evidence collected, distinct from healthy. */
export type NetCheckOverall = 'healthy' | 'degraded' | 'down' | 'unknown';

/** One named root-cause finding with its targeted fix. */
export interface NetCheckFinding {
  /** Stable identifier (the ledger aggregates by it). */
  id: string;
  severity: NetCheckSeverity;
  /** One-line verdict. */
  title: string;
  /** Why this leads to instability / breakage. */
  cause: string;
  /** The targeted fix for this exact situation. */
  remediation: string;
}

/** The verdict of one netcheck run. */
export interface NetCheckVerdict {
  /** Copy of the diagnostics collection time; `null` = not stamped. */
  collected_at: string | null;
  overall: NetCheckOverall;
  /** 0–100 explainable score. */
  score: number;
  findings: NetCheckFinding[];
}

/** Built-in host doctor (in-memory report; no doctor.json snapshot). */
export type DoctorSeverity = 'ok' | 'info' | 'warning' | 'critical';
export type DoctorRepairKind = 'reconcile_tunnel' | 'backoff_and_wait' | 'none';

export interface DoctorRepairHint {
  kind: DoctorRepairKind;
  auto_repairable: boolean;
  description: string;
}

export interface DoctorDiagnostic {
  code: string;
  severity: DoctorSeverity;
  title: string;
  evidence: Record<string, string>;
  repair?: DoctorRepairHint;
}

export interface DoctorCounters {
  checks_total: number;
  repairs_attempted: number;
  repairs_succeeded: number;
  circuit_breaker_trips: number;
  consecutive_apply_failures: number;
  last_apply_failure_ms: number | null;
}

export interface DoctorReport {
  generated_at_ms: number;
  healthy: boolean;
  data_plane_reachable: boolean;
  stats_handle_available: boolean;
  diagnostics: DoctorDiagnostic[];
  counters: DoctorCounters;
}

export interface DoctorRepairOutcome {
  accepted: boolean;
  code: string;
  reason: string;
  retry_after_secs: number;
}

/** Localize a structured status row key emitted by the agent. */
export function statusDetailLabel(lang: 'zh' | 'en', key: string): string {
  const labels: Record<string, [string, string]> = {
    device: ['设备', 'Device'],
    state: ['状态', 'Status'],
    control: ['控制通道', 'Control channel'],
    data_plane: ['数据面', 'Data plane'],
    route: ['流量路径', 'Traffic route'],
  };
  return labels[key]?.[lang === 'zh' ? 0 : 1] ?? key;
}

/** Localize a structured status row value; `device` is already display text. */
export function statusDetailText(lang: 'zh' | 'en', key: string, value: string): string {
  const values: Record<string, Record<string, [string, string]>> = {
    state: {
      online: ['在线', 'Online'],
      tunnel_only: ['仅隧道（控制通道失效）', 'Tunnel only (control down)'],
      tunnel_drift: ['隧道异常', 'Tunnel drift'],
      offline: ['已断开', 'Offline'],
    },
    control: {
      ok: ['正常', 'OK'],
      down: ['异常', 'Down'],
    },
    data_plane: {
      consistent: ['与服务端期望一致', 'Matches server expectation'],
      handshake_fresh: ['本机握手新鲜（上报过期）', 'Handshake fresh (report stale)'],
      drift: ['与服务端期望不一致（重放中）', 'Kernel drift (replaying)'],
      stale: ['握手过期', 'Handshake stale'],
      no_evidence: ['无新鲜隧道证据', 'No fresh tunnel evidence'],
    },
    route: {
      relay: ['经 VPS 中继', 'Via VPS relay'],
    },
  };
  return values[key]?.[value]?.[lang === 'zh' ? 0 : 1] ?? value;
}
