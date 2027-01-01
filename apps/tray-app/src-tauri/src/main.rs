#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod config_io;
mod exit_guard;
mod i18n;
mod state;
mod tray;
#[cfg(test)]
mod ui_assets;
mod windows;

use tauri::{tray::TrayIconBuilder, Manager};

fn main() {
    tauri::Builder::default()
        // Single-instance protection must be registered first (official requirement; deep-link
        // scenarios are order-sensitive): a second instance calls back into this process with its
        // argv and then exits — so surface the existing settings panel instead of another
        // tray+window, avoiding dueling icons and menu clicks landing on a random instance.
        .plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            // This callback runs *synchronously* inside the plugin's WM_COPYDATA window proc
            // (tauri-plugin-single-instance platform_impl/windows.rs: single_instance_window_proc
            // → userdata.run_callback) while the launching instance is blocked in
            // SendMessageTimeoutW. Building a WebView2 window inside that nested, cross-process
            // synchronous message stack fails on Windows with 0x80080005
            // (CO_E_SERVER_EXEC_FAILURE: "服务器运行失败") — observed 2026-12-09 when a
            // second launch left "build settings window failed" in tray.err.log. Defer the
            // real window work to the next main-loop turn, outside WM_COPYDATA, where WebView2
            // initialises normally. The mock-runtime contract tests still exercise
            // second_instance_focus directly, so its semantics stay unchanged here.
            let handle = app.clone();
            if let Err(error) = app.run_on_main_thread(move || {
                second_instance_focus(&handle);
            }) {
                windows::log_diag(&format!("defer second-instance focus failed: {error}"));
            }
        }))
        .invoke_handler(tauri::generate_handler![
            commands::get_status,
            commands::get_data_source,
            commands::start_agent_service,
            commands::get_config,
            commands::save_config,
            commands::get_peers,
            commands::get_direct_peers,
            commands::get_versions,
            commands::get_channel,
            commands::get_default_channel,
            commands::get_release_channels,
            commands::get_host_platform,
            commands::get_build_info,
            commands::set_channel,
            commands::set_tunnel_backend,
            commands::set_ssh_config_sync,
            commands::get_ssh_sync_status,
            commands::set_direct_connect,
            commands::set_egress,
            commands::set_mcp,
            commands::get_mcp_status,
            commands::set_upgrade,
            commands::set_tray,
            commands::get_tunnel_backend,
            commands::get_commands,
            commands::get_diag,
            commands::get_doctor_report,
            commands::doctor_repair,
            commands::get_host_info,
            commands::refresh_host_info,
            commands::save_published_services,
            commands::get_proxy_services,
            commands::save_proxy_services,
            commands::launch_service,
            commands::get_autostart,
            commands::set_autostart,
            commands::open_log_dir,
            commands::set_tray_lang,
            commands::dismiss_window,
            commands::take_pending_goto,
            commands::open_settings_at,
            commands::settings_page_ready,
            commands::settings_page_failed,
            commands::exit_guard_status,
            commands::set_exit_guard,
            commands::clear_exit_guard,
            commands::verify_exit_guard
        ])
        .setup(|app| {
            // Tray menu (regrouped): status summary (disabled) │ Status panel │
            // Diagnostics/Route table/Peers │ Settings+Logs submenu │ Quit
            let summary = tray::build_summary_item(app.handle())?;
            let menu = tray::build_tray_menu(app.handle(), &summary)?;
            app.manage(std::sync::Mutex::new(summary));

            let tray = TrayIconBuilder::with_id("meshlet-tray")
                .icon(app.default_window_icon().unwrap().clone())
                .tooltip("Meshlet")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    // Quit password guard (user order 2026-11-20): with a password set, pop the
                    // verification mini window first and quit only on a match; when unset (or the
                    // record is corrupt, which exit_guard treats as unset) quit directly — the guard never locks the resident process.
                    "quit" => {
                        if crate::exit_guard::guard_is_set() {
                            windows::open_exit_guard_window(app);
                        } else {
                            std::process::exit(0);
                        }
                    }
                    "show" => windows::open_settings_window(app),
                    "popup" => windows::toggle_popup_window(app),
                    "diag" | "routes" | "peers" => {
                        windows::open_settings_at_zone(app, event.id.as_ref());
                    }
                    "logdir" => {
                        if let Err(error) = commands::open_log_dir() {
                            eprintln!("meshlet-tray: open log dir failed: {error}");
                        }
                    }
                    _ => {}
                })
                // Left click toggles panel visibility directly (the mainstream Windows convention is
                // single-click activation; requiring a double-click to pop it is a defect). On Windows a
                // physical double-click emits Click(Left,Up) → DoubleClick(Left) → Click(Left,Up) (the
                // release after the double-click), so toggling on every event would flash twice; route
                // everything through tray_activate_debounced to coalesce into a single toggle.
                .on_tray_icon_event(|tray, event| match event {
                    tauri::tray::TrayIconEvent::Click {
                        button: tauri::tray::MouseButton::Left,
                        button_state: tauri::tray::MouseButtonState::Up,
                        ..
                    }
                    | tauri::tray::TrayIconEvent::DoubleClick {
                        button: tauri::tray::MouseButton::Left,
                        ..
                    } if tray_activate_debounced() => {
                        windows::toggle_settings_window(tray.app_handle());
                    }
                    _ => {}
                })
                .build(app)?;

            start_status_polling(app.handle().clone(), tray);

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while running meshlet-tray")
        .run(|app_handle, event| {
            // Closing the last dialog must leave the tray resident.
            if let tauri::RunEvent::ExitRequested {
                code: None, api, ..
            } = &event
            {
                api.prevent_exit();
            }
            // Intercept window close requests: hide instead of quitting the app; the popup auto-hides on focus loss.
            if let tauri::RunEvent::WindowEvent { label, event, .. } = event {
                match event {
                    tauri::WindowEvent::CloseRequested { api, .. } => {
                        if label == "settings" || label == "popup" {
                            api.prevent_close();
                            if let Some(window) = app_handle.get_webview_window(&label) {
                                // Hide, falling back to destroy when the hide is
                                // refused (elevated-tray UIPI) — a swallowed
                                // hide failure used to leave an un-closable
                                // window with no recovery path (see
                                // destroy_instead_of_hide).
                                crate::windows::destroy_instead_of_hide(&window);
                            }
                        }
                    }
                    // Popup auto-hides on focus loss (clicking outside collapses it — standard tray popup behavior),
                    // but only after the reveal guard window: a freshly created WebviewWindow emits a spurious
                    // `Focused(false)` during WebView2 init that arrives after show(), which would otherwise
                    // collapse the popup on the very first click ("flash once, second click works").
                    tauri::WindowEvent::Focused(false)
                        if label == "popup" && crate::windows::popup_focus_lost_now() =>
                    {
                        if let Some(window) = app_handle.get_webview_window("popup") {
                            let _ = window.hide();
                        }
                    }
                    _ => {}
                }
            }
        });
}

/// The surface used by the single-instance second-launch callback: bring the existing
/// instance's settings panel to the front. A standalone generic function so contract tests run
/// the same call chain as the real callback on a mock runtime (Wry tray callbacks and the MockRuntime handle both land here).
fn second_instance_focus<R: tauri::Runtime>(app: &tauri::AppHandle<R>) {
    windows::open_settings_window(app);
}

/// Status polling: updates the tooltip / icon / menu summary row and pushes status to the popup
/// (the popup has no poller of its own; it shares the main loop's clock).
fn start_status_polling(app_handle: tauri::AppHandle, tray: tauri::tray::TrayIcon<tauri::Wry>) {
    std::thread::spawn(move || loop {
        let status = commands::get_status_blocking();
        let tooltip = if status.tooltip.is_empty() {
            "Meshlet".to_string()
        } else {
            status.tooltip.clone()
        };
        let _ = tray.set_tooltip(Some(&tooltip));

        // Swap the icon per state (loaded from the Resources dir next to the exe; prefer the
        // hand-tuned 16px variant, falling back to the 32px original when missing).
        let (icon_preferred, icon_fallback) = state::icon_for_state(&status.state);
        if let Ok(executable) = std::env::current_exe() {
            if let Some(directory) = executable.parent().and_then(|parent| parent.parent()) {
                let resources = directory.join("Resources");
                let icon_bytes = std::fs::read(resources.join(icon_preferred))
                    .or_else(|_| std::fs::read(resources.join(icon_fallback)));
                if let Ok(bytes) = icon_bytes {
                    if let Ok(icon) = tauri::image::Image::from_bytes(&bytes) {
                        let _ = tray.set_icon(Some(icon));
                    }
                }
            }
        }

        // Refresh the menu's first-row status summary (disabled) every round: state tier + peer count.
        let summary_text = tray::tray_summary_text(&status);
        if let Some(slot) =
            app_handle.try_state::<std::sync::Mutex<tauri::menu::MenuItem<tauri::Wry>>>()
        {
            let summary = slot.lock().unwrap().clone();
            let _ = summary.set_text(&summary_text);
        }

        // Push status while the popup is visible (shared poller); leave it alone while hidden.
        if let Some(popup) = app_handle.get_webview_window("popup") {
            if popup.is_visible().unwrap_or(false) {
                if let Ok(json) = serde_json::to_string(&status) {
                    let _ = popup.eval(format!(
                        "window.__meshletRefresh && window.__meshletRefresh({json})"
                    ));
                }
            }
        }

        std::thread::sleep(std::time::Duration::from_secs(3));
    });
}

/// Coalescing window for tray left-click activation: on Windows one physical double-click emits
/// Click → DoubleClick → Click (the post-double-click release), so toggling once per event would fire repeatedly.
/// This window swallows the follow-up events of a single activation gesture, toggling only once;
/// 250ms covers common double-click speeds while keeping a single click responsive (no delayed confirm).
const TRAY_ACTIVATE_DEDUP: std::time::Duration = std::time::Duration::from_millis(250);

/// Timestamp of the last tray left-click activation (panel toggle), used to coalesce Click/DoubleClick event pairs.
static LAST_TRAY_ACTIVATE: std::sync::Mutex<Option<std::time::Instant>> =
    std::sync::Mutex::new(None);

/// Pure decision (testable): this activation is due if `TRAY_ACTIVATE_DEDUP` has elapsed since the last one
/// (or there was never one); still inside the window means swallow it (a follow-up event of the same double-click).
fn tray_activate_due(last: Option<std::time::Instant>, now: std::time::Instant) -> bool {
    match last {
        Some(previous) => now.duration_since(previous) >= TRAY_ACTIVATE_DEDUP,
        None => true,
    }
}

/// Record this activation and report whether the panel should toggle. Single/double-click merging: only events
/// outside the window (>= 250ms) really fire; Click/DoubleClick events inside it are swallowed.
fn tray_activate_debounced() -> bool {
    let now = std::time::Instant::now();
    let mut last = LAST_TRAY_ACTIVATE.lock().unwrap();
    let due = tray_activate_due(*last, now);
    if due {
        *last = Some(now);
    }
    due
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_activate_due_allows_first_activation() {
        assert!(tray_activate_due(None, std::time::Instant::now()));
    }

    #[test]
    fn tray_activate_due_swallows_events_within_window() {
        let first = std::time::Instant::now();
        assert!(!tray_activate_due(
            Some(first),
            first + std::time::Duration::from_millis(50)
        ));
        assert!(tray_activate_due(Some(first), first + TRAY_ACTIVATE_DEDUP));
    }

    #[test]
    fn tray_activate_due_allows_events_after_window() {
        let first = std::time::Instant::now();
        assert!(tray_activate_due(
            Some(first),
            first + std::time::Duration::from_millis(300)
        ));
    }

    #[test]
    fn tray_activate_sequence_first_true_then_false() {
        let first = std::time::Instant::now();
        assert!(tray_activate_due(None, first));
        assert!(!tray_activate_due(
            Some(first),
            first + std::time::Duration::from_millis(120)
        ));
        assert!(!tray_activate_due(
            Some(first),
            first + std::time::Duration::from_millis(160)
        ));
    }

    /// Contract: the single-instance second-launch callback acts on the existing instance's own settings
    /// window — the reveal (reuse) branch rather than building another window, and never another label.
    /// MockRuntime's is_visible is always true (hardcoded in mock_runtime.rs), so the show/focus legs are
    /// unobservable on the mock; the window-reuse relation is pinned by the uniqueness assertion, while the
    /// real on-device display effect is backstopped by reveal_window, shared by every open path.
    #[test]
    fn second_instance_focus_reuses_existing_settings_window() {
        let app = tauri::test::mock_app();
        tauri::WebviewWindowBuilder::new(
            app.handle(),
            "settings",
            tauri::WebviewUrl::App("index.html".into()),
        )
        .build()
        .unwrap();
        second_instance_focus(app.handle());
        let windows = app.webview_windows();
        assert_eq!(windows.len(), 1);
        assert!(windows.contains_key("settings"));
    }

    /// Contract (window-creation branch): when no settings window exists the callback builds one (same label),
    /// so a second instance always surfaces that one label's window and never leaves an orphan window behind.
    #[test]
    fn second_instance_focus_builds_settings_window_when_missing() {
        let app = tauri::test::mock_app();
        assert!(app.get_webview_window("settings").is_none());
        second_instance_focus(app.handle());
        assert!(app.get_webview_window("settings").is_some());
    }
}
