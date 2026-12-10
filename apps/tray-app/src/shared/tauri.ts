import { invoke as tauriInvoke } from '@tauri-apps/api/core';

export type PeerSnapshot = {
  peers: {
    public_key: string;
    endpoint: string;
    allowed_ips: string;
    connected: boolean;
    rx_bytes: number;
    tx_bytes: number;
    last_handshake: number;
  }[];
  source: 'socket' | 'wireguard';
  collected_at_secs: number;
};

/** Tauri command names, arguments and responses. Keep in sync with commands.rs. */
export interface Commands {
  get_data_source: { args: undefined; result: 'socket' | 'files' };
  get_status: { args: undefined; result: Record<string, unknown> };
  get_config: { args: undefined; result: Record<string, string> };
  save_config: {
    args: { serverUrl: string; deviceName: string; hubEndpoint: string };
    result: void;
  };
  get_peers: { args: undefined; result: PeerSnapshot };
  get_direct_peers: { args: undefined; result: Record<string, unknown>[] };
  get_versions: { args: undefined; result: Record<string, unknown> };
  get_channel: { args: undefined; result: string };
  get_tunnel_backend: { args: undefined; result: string };
  get_commands: { args: undefined; result: { name: string; group: string; args?: string[]; summary: string }[] };
  get_diag: { args: undefined; result: Record<string, unknown> };
  get_autostart: { args: undefined; result: boolean };
  set_autostart: { args: { enabled: boolean }; result: void };
  open_log_dir: { args: undefined; result: void };
  dismiss_window: { args: undefined; result: void };
  take_pending_goto: { args: undefined; result: string | null };
  open_settings_at: { args: { zone: string }; result: void };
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
