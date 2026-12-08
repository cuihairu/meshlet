import { invoke as tauriInvoke } from '@tauri-apps/api/core';

/**
 * Every `#[tauri::command]` registered by the tray host, with its argument
 * and result types. Calling a command not listed here, or with the wrong
 * argument shape, is a compile error instead of a silent runtime failure.
 * Keep in sync with apps/tray-app/src-tauri/src/commands.rs.
 */
export interface Commands {
  get_data_source: { args: undefined; result: 'socket' | 'files' };
  get_status: { args: undefined; result: Record<string, unknown> };
  get_config: { args: undefined; result: Record<string, string> };
  save_config: {
    args: { serverUrl: string; deviceName: string; hubEndpoint: string };
    result: void;
  };
  get_peers: { args: undefined; result: Record<string, unknown>[] };
  get_direct_peers: { args: undefined; result: Record<string, unknown>[] };
  get_versions: { args: undefined; result: Record<string, unknown> };
  get_commands: { args: undefined; result: { name: string; group: string; args?: string[]; summary: string }[] };
  get_diag: { args: undefined; result: Record<string, unknown> };
  get_autostart: { args: undefined; result: boolean };
  set_autostart: { args: { enabled: boolean }; result: void };
  open_log_dir: { args: undefined; result: void };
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
