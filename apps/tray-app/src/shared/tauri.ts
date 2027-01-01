import { invoke as tauriInvoke } from '@tauri-apps/api/core';
import type {
  CommandEntry,
  ConfigView,
  DirectPeerView,
  DoctorRepairOutcome,
  DoctorReport,
  HostInfoSnapshotView,
  McpStatusView,
  NetworkDiagnostics,
  PeersReport,
  ProxyConfig,
  ProxyView,
  ServicePublishView,
  SshSyncStatusView,
  StatusReport,
  VersionsSnapshot,
} from './api-types';

export type { PeersReport } from './api-types';

/** Tauri command names, arguments and responses. Keep in sync with commands.rs. */
export interface Commands {
  get_data_source: { args: undefined; result: 'socket' | 'files' };
  get_status: { args: undefined; result: StatusReport };
  /** Ask Windows SCM to start the MeshletAgent service (returns a status message). */
  start_agent_service: { args: undefined; result: string };
  get_config: { args: undefined; result: ConfigView };
  save_config: {
    args: { serverUrl: string; deviceName: string; hubEndpoint: string };
    result: void;
  };
  get_peers: { args: undefined; result: PeersReport };
  get_direct_peers: { args: undefined; result: DirectPeerView[] };
  /** `null` = no version information yet (agent too old, or no heartbeat yet). */
  get_versions: { args: undefined; result: VersionsSnapshot | null };
  get_channel: { args: undefined; result: string };
  /** Channel this binary was built for; the default when `agent.toml` is silent. */
  get_default_channel: { args: undefined; result: string };
  get_release_channels: { args: undefined; result: string[] };
  /** OS of this tray binary: `windows` / `linux` / `macos`. */
  get_host_platform: { args: undefined; result: string };
  /** Build metadata baked into this binary (never stale, unlike versions.json). */
  get_build_info: {
    args: undefined;
    result: {
      version: string;
      channel: string;
      compiled_at: string;
      compiler: string;
    };
  };
  /** Persist a channel choice to `agent.toml` `[upgrade] channel`. */
  set_channel: { args: { channel: string }; result: void };
  get_tunnel_backend: { args: undefined; result: string };
  /**
   * Persist the WireGuard backend to `agent.toml`
   * `[dataplane] tunnel_backend`; takes effect on the next agent restart.
   */
  set_tunnel_backend: { args: { backend: string }; result: void };
  /**
   * Persist the SSH alias sync switches to `agent.toml`
   * `[ssh_config_sync]`; applied on the agent's next plan sync.
   * (Tauri maps the JS camelCase key onto the Rust snake_case parameter.)
   */
  set_ssh_config_sync: {
    args: { enabled: boolean; manageInclude: boolean };
    result: void;
  };
  /** Agent's ssh-sync.json status; `null` = no sync round recorded yet. */
  get_ssh_sync_status: { args: undefined; result: SshSyncStatusView | null };
  /**
   * Persist `[dataplane.direct_connect]` (enabled / listen_port /
   * lan_discovery); takes effect on the next agent restart.
   */
  set_direct_connect: {
    args: { enabled: boolean; listenPort: number; lanDiscovery: boolean };
    result: void;
  };
  /**
   * Persist `[dataplane.egress]` name lists (validated: no duplicates, metered
   * ⊆ active_backup). Only edits configuration — the feature runs only while
   * the lists are non-empty.
   */
  set_egress: {
    args: { activeBackup: string[]; metered: string[] };
    result: void;
  };
  /** Persist `[mcp]` (enabled / port); port 0 = random, applied on restart. */
  set_mcp: { args: { enabled: boolean; port: number }; result: void };
  /** Live MCP listener state from `mcp.json` + a loopback TCP probe. */
  get_mcp_status: { args: undefined; result: McpStatusView };
  /**
   * Persist `[upgrade]` schedule (enabled / check_interval_secs ≥ 1 /
   * proxy — empty string clears it, `null` keeps the file's value);
   * `channel` has its own `set_channel` path.
   */
  set_upgrade: {
    args: { enabled: boolean; checkIntervalSecs: number; proxy?: string | null };
    result: void;
  };
  /** Persist `[tray]` (notifications / status_notifier_item), applied on restart. */
  set_tray: {
    args: { notifications: boolean; statusNotifierItem: boolean };
    result: void;
  };
  get_commands: { args: undefined; result: CommandEntry[] };
  get_diag: { args: undefined; result: NetworkDiagnostics };
  /** In-memory doctor report from the agent plus the tray's own self-check. */
  get_doctor_report: { args: undefined; result: DoctorReport };
  /** Bounded, idempotent repair request (circuit breaker may defer it). */
  doctor_repair: { args: { code: string }; result: DoctorRepairOutcome };
  /** Local OS identity + published services from the agent's in-memory cache. */
  get_host_info: { args: undefined; result: HostInfoSnapshotView };
  /** Re-read `[[services.publish]]` in agent.toml and refresh the agent snapshot. */
  refresh_host_info: { args: undefined; result: HostInfoSnapshotView };
  /** Persist `[[services.publish]]` and refresh the agent snapshot. */
  save_published_services: {
    args: { services: ServicePublishView[] };
    result: HostInfoSnapshotView;
  };
  /** Fixed-upstream proxies are managed separately from discovered services. */
  get_proxy_services: { args: undefined; result: ProxyView };
  save_proxy_services: { args: { services: ProxyConfig[] }; result: ProxyView };
  /** Launch the client tool for an allowed peer service. */
  launch_service: {
    args: { overlayIp: string; name: string; launch: string; port: number };
    result: void;
  };
  get_autostart: { args: undefined; result: boolean };
  set_autostart: { args: { enabled: boolean }; result: void };
  open_log_dir: { args: undefined; result: void };
  dismiss_window: { args: undefined; result: void };
  take_pending_goto: { args: undefined; result: string | null };
  open_settings_at: { args: { zone: string }; result: void };
  /** Settings page liveness heartbeat; absence lets the tray rebuild a blank window. */
  settings_page_ready: { args: undefined; result: void };
  /** Uncaught page error: logged and invalidates the liveness heartbeat. */
  settings_page_failed: { args: { message: string }; result: void };
  set_tray_lang: { args: { lang: string }; result: void };
  exit_guard_status: { args: undefined; result: boolean };
  set_exit_guard: { args: { current: string | null; new: string }; result: void };
  clear_exit_guard: { args: { current: string | null }; result: void };
  verify_exit_guard: { args: { password: string }; result: void };
}

export type CommandName = keyof Commands;

export function invoke<K extends CommandName>(
  ...[name, args]: Commands[K]['args'] extends undefined
    ? [name: K]
    : [name: K, args: Commands[K]['args']]
): Promise<Commands[K]['result']> {
  return tauriInvoke<Commands[K]['result']>(name, args as Record<string, unknown> | undefined);
}
