//! Tray popup and settings window orchestration.

use crate::state::{clear_pending_goto, goto_zone_js, set_pending_goto};
use crate::tray::popup_origin;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::utils::config::Color;
use tauri::{Manager, PhysicalPosition, Position};

/// WebView2 paints an opaque canvas *behind* the DOM. When no background color
/// is supplied, wry leaves `ICoreWebView2Controller2::DefaultBackgroundColor`
/// at the WebView2 default (white) — see wry-0.57 `webview2/mod.rs`
/// `create_controller` / `set_background_color`. Any gap between the rounded
/// DOM root and the rectangular window therefore shows a white rim, no matter
/// how dark the CSS `html` background is. Setting the same dark color on BOTH
/// the native window layer and the webview layer removes the white source.
/// Must stay in sync with the DOM root color in `popup.html` / `index.html`.
const DARK_BACKGROUND: Color = Color(0x10, 0x18, 0x21, 0xff); // #101821
const EXIT_GUARD_BACKGROUND: Color = Color(0x1a, 0x1a, 0x2e, 0xff); // #1a1a2e

/// Focus-loss events arriving within this window after a deliberate `reveal` are
/// creation/show artefacts and must be ignored. On Windows a freshly built
/// `WebviewWindow` emits a spurious `Focused(false)` while WebView2 initialises;
/// the event is queued on the main loop and arrives *after* `show()`, so the
/// auto-hide handler collapses the just-opened popup. That is the reported
/// "flashes once, first click never opens, second click works". 500ms is far
/// below the latency of a human opening the panel and clicking elsewhere.
const POPUP_FOCUS_GUARD: Duration = Duration::from_millis(500);

/// Timestamp of the most recent deliberate popup reveal. `None` means never
/// revealed, in which case focus-loss events are ignored (conservative).
static POPUP_REVEALED_AT: Mutex<Option<Instant>> = Mutex::new(None);

/// Pure decision: should a popup `Focused(false)` hide the window?
/// `revealed_at = None` means no deliberate reveal happened — stay conservative
/// and do not hide (a stray event from a hidden/never-shown window is not a
/// user clicking away). Within the guard window the loss is a build/show
/// artefact; only a loss after the guard is a real "clicked outside".
pub(crate) fn popup_focus_lost_should_hide(
    revealed_at: Option<Instant>,
    now: Instant,
    guard: Duration,
) -> bool {
    match revealed_at {
        Some(at) => now >= at && now.duration_since(at) >= guard,
        None => false,
    }
}

/// Record a deliberate popup reveal (called right after `reveal_window`).
pub(crate) fn mark_popup_revealed() {
    *POPUP_REVEALED_AT.lock().unwrap() = Some(Instant::now());
}

/// Settings page liveness. The React entry point reports `settings_page_ready`
/// immediately after `mount()` and repeats it on its 5s poll. If a `settings`
/// WebviewWindow exists but has never reported ready, or stops reporting for
/// longer than `SETTINGS_READY_TTL`, its WebView2 renderer is wedged/blank —
/// revealing the same window again can never recover it. Destroy and rebuild.
const SETTINGS_READY_TTL: Duration = Duration::from_secs(30);
/// Grace period after building a window before its first ready report arrives.
const SETTINGS_BUILD_GRACE: Duration = Duration::from_secs(4);
static SETTINGS_PAGE_READY_AT: Mutex<Option<Instant>> = Mutex::new(None);
static SETTINGS_WINDOW_BUILT_AT: Mutex<Option<Instant>> = Mutex::new(None);

/// Pure decision: must an existing settings window be destroyed and rebuilt?
/// Freshly built windows get a grace window so a slow first JS load does not
/// trigger a rebuild loop; after that, no ready heartbeat means a dead renderer.
pub(crate) fn settings_window_should_rebuild(
    last_ready: Option<Instant>,
    built_at: Instant,
    now: Instant,
    ttl: Duration,
    grace: Duration,
) -> bool {
    if now.saturating_duration_since(built_at) < grace {
        return false;
    }
    match last_ready {
        None => true,
        Some(at) => now.saturating_duration_since(at) >= ttl,
    }
}

pub(crate) fn mark_settings_page_ready() {
    *SETTINGS_PAGE_READY_AT.lock().unwrap() = Some(Instant::now());
}

pub(crate) fn mark_settings_page_failed(message: &str) {
    log_diag(&format!("settings page error: {message}"));
    // Force the next open to rebuild instead of showing a blank page.
    *SETTINGS_PAGE_READY_AT.lock().unwrap() = None;
}

pub(crate) fn settings_window_unhealthy_now() -> bool {
    let now = Instant::now();
    let built_at = SETTINGS_WINDOW_BUILT_AT.lock().unwrap().unwrap_or(now);
    let last_ready = *SETTINGS_PAGE_READY_AT.lock().unwrap();
    settings_window_should_rebuild(
        last_ready,
        built_at,
        now,
        SETTINGS_READY_TTL,
        SETTINGS_BUILD_GRACE,
    )
}

/// Ask the window to hide, as `Result` so callers can react to failure.
///
/// The hide normally succeeds on the window's own thread; it can fail when the
/// request comes from a caller the window's integrity level rejects (an
/// elevated tray receiving a close from a non-elevated caller) or when the
/// HWND is already tearing down. `#[cfg(test)]` lets the contract tests inject
/// the failure — MockRuntime otherwise reports success for every window call.
fn request_hide<R: tauri::Runtime>(window: &tauri::WebviewWindow<R>) -> Result<(), String> {
    #[cfg(test)]
    {
        if mock_window::hide_should_fail() {
            return Err("injected hide failure (test)".into());
        }
    }
    window.hide().map_err(|error| error.to_string())
}

/// Test-only switch: make the next [`request_hide`] fail, so the
/// destroy-instead-of-hide fallback is exercised on MockRuntime (whose hide
/// never fails). Thread-local: each harness test runs on its own thread, so
/// concurrently running tests cannot flip each other's injection.
#[cfg(test)]
pub(crate) mod mock_window {
    use std::cell::Cell;
    thread_local! {
        static FAIL_HIDE: Cell<bool> = const { Cell::new(false) };
    }
    pub(super) fn hide_should_fail() -> bool {
        FAIL_HIDE.with(|flag| flag.get())
    }
    pub(crate) fn set_hide_failure(fail: bool) {
        FAIL_HIDE.with(|flag| flag.set(fail));
    }
}

/// What a close/dismiss attempt actually did — observable by tests, ignored by
/// production callers (which only care that the window is gone or hidden).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HideOutcome {
    Hidden,
    Destroyed,
    Failed,
}

/// A close/dismiss request must always leave a window the user can get rid of.
///
/// `hide` failing silently (see [`request_hide`]) used to be swallowed with
/// `let _ =`, which produced the unrecoverable trap behind the "cannot close
/// the settings window" report: a window that stays visible, cannot be hidden
/// by any later attempt (same failure), and blocks the rebuild path with
/// `already exists` — invisible from the taskbar, unreachable from the menu's
/// open action (which reveals the same stuck window). Destroying the window
/// instead keeps it rebuildable: reopening the panel constructs a fresh one.
///
/// The popup shares the policy (its close/toggle paths route here too).
pub(crate) fn destroy_instead_of_hide<R: tauri::Runtime>(
    window: &tauri::WebviewWindow<R>,
) -> HideOutcome {
    match request_hide(window) {
        Ok(()) => HideOutcome::Hidden,
        Err(error) => {
            log_diag(&format!(
                "hide window {} failed ({error}); destroying it instead so it stays closable",
                window.label()
            ));
            match window.destroy() {
                Ok(()) => HideOutcome::Destroyed,
                Err(error) => {
                    log_diag(&format!(
                        "destroy window {} failed ({error}); it stays in place until a rebuild can clear it",
                        window.label()
                    ));
                    HideOutcome::Failed
                }
            }
        }
    }
}

/// Runtime wrapper: evaluate the current focus-loss decision against the live
/// reveal timestamp and the fixed guard window.
pub(crate) fn popup_focus_lost_now() -> bool {
    let now = Instant::now();
    let revealed = *POPUP_REVEALED_AT.lock().unwrap();
    popup_focus_lost_should_hide(revealed, now, POPUP_FOCUS_GUARD)
}

/// When window-creation failures only reach stderr, the GUI-subsystem tray process has no console
/// and no place for logs, so "clicking Settings does nothing" cannot self-diagnose (a disk sink added
/// after the 2026-11-25 user report). Write failures stay silent: the diagnostics channel must not become a new failure source.
#[cfg(target_os = "windows")]
pub(crate) fn log_diag(message: &str) {
    let Some(local) = std::env::var_os("LOCALAPPDATA") else {
        return;
    };
    let dir = std::path::Path::new(&local).join("meshlet").join("logs");
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("tray.err.log"))
        .and_then(|mut f| {
            std::io::Write::write_all(&mut f, format!("{stamp} {message}\n").as_bytes())
        });
}

/// Non-Windows has no "GUI process without console" diagnostics gap; keep an identically named
/// stub so callers need not carry their own cfg.
#[cfg(not(target_os = "windows"))]
pub(crate) fn log_diag(_message: &str) {}

/// Place the popup near the tray: bottom-right on Windows (above the taskbar holding the tray),
/// and below the menu bar on the right on macOS.
pub(crate) fn position_popup(app: &tauri::AppHandle, window: &tauri::WebviewWindow) {
    let Some(monitor) = app.primary_monitor().ok().flatten() else {
        return;
    };
    let size = window
        .outer_size()
        .unwrap_or(tauri::PhysicalSize::new(320, 480));
    let (x, y) = popup_origin(
        monitor.size().width as i32,
        monitor.size().height as i32,
        size.width as i32,
        size.height as i32,
        monitor.scale_factor(),
        cfg!(target_os = "macos"),
    );
    let _ = window.set_position(Position::Physical(PhysicalPosition::new(x, y)));
}

#[cfg(target_os = "windows")]
fn make_borderless<R: tauri::Runtime>(window: &tauri::WebviewWindow<R>) {
    if let Ok(handle) = window.hwnd() {
        borderless::install(handle.0 as _);
    }
}

#[cfg(not(target_os = "windows"))]
fn make_borderless<R: tauri::Runtime>(_window: &tauri::WebviewWindow<R>) {}

/// Programmatically create the popup window (hidden), then show and focus it. Auto-hide on focus
/// loss is handled in the `run` event's `WindowEvent::Focused(false)`.
pub(crate) fn toggle_popup_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("popup") {
        if window.is_visible().unwrap_or(false) {
            destroy_instead_of_hide(&window);
            return;
        }
        // See the note in `borderless`: decorations(false) is a no-op here, so
        // the non-client calculation is overridden instead. Re-installed on
        // every reveal, because a hidden→shown cycle can recompute the frame.
        make_borderless(&window);
        position_popup(app, &window);
        reveal_window(&window);
        mark_popup_revealed();
        return;
    }
    if let Err(error) =
        tauri::WebviewWindowBuilder::new(app, "popup", tauri::WebviewUrl::App("popup.html".into()))
            .title("Meshlet")
            .inner_size(320.0, 480.0)
            .resizable(false)
            .decorations(false)
            // Dark even though the popup has no caption bar: WebView2 paints its
            // default background from the *window* theme until the document's
            // first paint commits. On a light-theme system that interim canvas is
            // white, which showed through as the rim around the dark panel (and
            // as a white flash on every open). The settings and exit-guard
            // windows were pinned for the same reason; the popup was the one
            // window that missed it.
            .theme(Some(tauri::Theme::Dark))
            .background_color(DARK_BACKGROUND)
            .visible(false)
            .skip_taskbar(true)
            .always_on_top(true)
            .build()
    {
        eprintln!("meshlet-tray: build popup window failed: {error}");
        log_diag(&format!("build popup window failed: {error}"));
        return;
    }
    if let Some(window) = app.get_webview_window("popup") {
        // Before the first reveal: the non-client area is what shows as a light
        // strip around the dark panel. See `borderless`.
        make_borderless(&window);
        position_popup(app, &window);
        reveal_window(&window);
        mark_popup_revealed();
    }
}

/// Open (or focus) the settings window and navigate to `zone`. The menu's "Diagnostics/Route table/Peers"
/// and the popup's shortcuts share this entry point.
pub(crate) fn open_settings_at_zone(app: &tauri::AppHandle, zone: &str) {
    set_pending_goto(zone);
    open_settings_window(app);
    if let Some(window) = app.get_webview_window("settings") {
        if let Some(js) = goto_zone_js(zone) {
            if window.eval(&js).is_ok() {
                // The eval reached a live window and the pending item was consumed — clear it now. Otherwise,
                // on window reload the script fetches it again via take_pending_goto and would replay a stale
                // navigation onto the freshly loaded page (jumping to a section the user never clicked).
                clear_pending_goto();
            }
        }
    }
}

/// Bring the window to the front: restore (if minimized) → show → focus. Shared by the settings
/// window and the status popup. unminimize must come first: tao's `show()` bottoms out at
/// `ShowWindow(SW_SHOW)` (tao-0.37.2 window_state.rs:458-468) and does not restore minimized windows,
/// while tao's `set_focus()` is guarded by `is_visible && !is_minimized && !is_foreground`
/// (tao-0.37.2 window.rs:139-150) and is a no-op while minimized — with show+focus alone a minimized
/// window stays in the taskbar untouched, which the user reads as "clicking Open Settings does nothing".
pub(crate) fn reveal_window<R: tauri::Runtime>(window: &tauri::WebviewWindow<R>) {
    if window.is_minimized().unwrap_or(false) {
        let _ = window.unminimize();
    }
    let _ = window.show();
    let _ = window.set_focus();
    // Windows foreground lock: a tray-originated set_focus() is often ignored
    // while another maximized window (e.g. the IDE) holds the foreground, so
    // "Open Settings" looks like it did nothing. Briefly toggling TOPMOST →
    // NOTOPMOST raises the window above the current one without leaving it
    // permanently on top.
    #[cfg(target_os = "windows")]
    if let Ok(hwnd) = window.hwnd() {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            SetWindowPos, HWND_NOTOPMOST, HWND_TOPMOST, SWP_NOMOVE, SWP_NOSIZE, SWP_SHOWWINDOW,
        };
        unsafe {
            SetWindowPos(
                hwnd.0 as _,
                HWND_TOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
            );
            SetWindowPos(
                hwnd.0 as _,
                HWND_NOTOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE,
            );
        }
    }
}

/// Show (or rebuild + focus) the settings panel — used by the context menu's
/// "Open Settings" item. A window whose WebView2 renderer stopped reporting
/// ready is destroyed and rebuilt here: revealing it again only ever shows the
/// same blank canvas (the recurring "Settings won't display" failure).
pub(crate) fn open_settings_window<R: tauri::Runtime>(app: &tauri::AppHandle<R>) {
    if let Some(window) = app.get_webview_window("settings") {
        if settings_window_unhealthy_now() {
            rebuild_settings_window(app, window);
            return;
        }
        reveal_window(&window);
        return;
    }
    build_settings_window(app);
}

fn rebuild_settings_window<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    window: tauri::WebviewWindow<R>,
) {
    log_diag("settings window unhealthy: destroying and rebuilding");
    *SETTINGS_PAGE_READY_AT.lock().unwrap() = None;
    if let Err(error) = window.destroy() {
        // Building anyway would fail with `already exists` and loop on every
        // open; keeping the window at least preserves whatever it still shows.
        log_diag(&format!(
            "destroy settings window failed ({error}); keeping it — a rebuild cannot reuse its label"
        ));
        return;
    }
    build_settings_window(app);
}

/// Should a tray left click hide the panel (pure decision, testable): only a visible and **not**
/// minimized window counts as "in use" → hide. A minimized window's `is_visible()` is still true
/// (WS_VISIBLE is not cleared), and hiding on it would shove the minimized window further into the
/// taskbar from one tray click, never restoring it; the Windows tray convention is that a single click restores a minimized window.
pub(crate) fn settings_toggle_should_hide(is_visible: bool, is_minimized: bool) -> bool {
    is_visible && !is_minimized
}

/// Toggle the settings panel's visibility — the tray icon's left-click path: hide when visible,
/// otherwise show and focus. Unlike `open_settings_window` (always shows), a single click is a
/// "toggle" rather than a "pop-up", which is the mainstream Windows tray interaction convention.
pub(crate) fn toggle_settings_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("settings") {
        if settings_window_unhealthy_now() {
            rebuild_settings_window(app, window);
            return;
        }
        let visible = window.is_visible().unwrap_or(false);
        let minimized = window.is_minimized().unwrap_or(false);
        if settings_toggle_should_hide(visible, minimized) {
            let _ = window.hide();
        } else {
            reveal_window(&window);
        }
        return;
    }
    build_settings_window(app);
}

fn build_settings_window<R: tauri::Runtime>(app: &tauri::AppHandle<R>) {
    if build_settings_window_once(app) {
        return;
    }
    // WebView2 creation can fail transiently (COM server startup race, a
    // briefly injected DLL, or a nested WM_COPYDATA message stack). Retry once
    // on the next main-loop turn instead of leaving Settings permanently dead.
    let handle = app.clone();
    let retry_handle = handle.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(1200));
        let _ = handle.run_on_main_thread(move || {
            build_settings_window_once(&retry_handle);
        });
    });
}

fn build_settings_window_once<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> bool {
    // Creation failures are no longer swallowed silently: window-creation races or WebView faults
    // leave at least one diagnostic line (the previous `let _ =` made "clicking Open Settings does nothing" untraceable).
    match tauri::WebviewWindowBuilder::new(
        app,
        "settings",
        tauri::WebviewUrl::App("index.html".into()),
    )
    .title("Meshlet 设置")
    .inner_size(760.0, 600.0)
    .min_inner_size(600.0, 480.0)
    .resizable(true)
    // The settings window keeps its native decorations (unlike the popup), so
    // the title bar is painted by DWM: on a light-theme system it is a white
    // strip above an otherwise dark panel. Pin the window theme to Dark so the
    // caption, border and the WebView2 scrollbars follow the app instead of
    // the OS setting.
    .theme(Some(tauri::Theme::Dark))
    .background_color(DARK_BACKGROUND)
    .build()
    {
        Ok(_) => {
            *SETTINGS_WINDOW_BUILT_AT.lock().unwrap() = Some(Instant::now());
            *SETTINGS_PAGE_READY_AT.lock().unwrap() = None;
            true
        }
        Err(error) => {
            eprintln!("meshlet-tray: build settings window failed: {error}");
            log_diag(&format!("build settings window failed: {error}"));
            false
        }
    }
}

/// The exit-verification mini window (quit password protection path): it asks for the password, and a
/// `verify_exit_guard` match exits the whole app; cancel/close only closes the window without quitting.
/// Topmost and centered so the settings window can't cover it. The title reuses the menu's "Quit" text (it follows the tray language).
pub(crate) fn open_exit_guard_window<R: tauri::Runtime>(app: &tauri::AppHandle<R>) {
    if let Some(window) = app.get_webview_window("exit-guard") {
        reveal_window(&window);
        return;
    }
    let title = crate::i18n::menu_texts(&crate::i18n::read_tray_lang()).quit;
    if let Err(error) = tauri::WebviewWindowBuilder::new(
        app,
        "exit-guard",
        tauri::WebviewUrl::App("exit-guard.html".into()),
    )
    .title(title)
    .inner_size(380.0, 200.0)
    .resizable(false)
    .center()
    .always_on_top(true)
    .skip_taskbar(true)
    // Same reason as the settings window: a decorated window on a light-theme
    // system gets a white caption bar.
    .theme(Some(tauri::Theme::Dark))
    .background_color(EXIT_GUARD_BACKGROUND)
    .build()
    {
        eprintln!("meshlet-tray: build exit guard window failed: {error}");
        log_diag(&format!("build exit guard window failed: {error}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The hide-succeeds path must keep the window (hide, not destroy): the
    /// normal close-to-tray behaviour must not start destroying windows.
    #[test]
    fn dismiss_keeps_the_window_when_hide_succeeds() {
        mock_window::set_hide_failure(false);
        let app = tauri::test::mock_app();
        tauri::WebviewWindowBuilder::new(
            app.handle(),
            "settings",
            tauri::WebviewUrl::App("index.html".into()),
        )
        .build()
        .unwrap();
        let window = app.get_webview_window("settings").unwrap();
        assert_eq!(destroy_instead_of_hide(&window), HideOutcome::Hidden);
        assert!(app.get_webview_window("settings").is_some());
    }

    /// Recovery contract: when the hide is refused (elevated-tray UIPI, torn
    /// down HWND), the window must be destroyed so it stays closable —
    /// swallowing the failure left an un-closable window that also blocked
    /// every rebuild with `already exists`.
    #[test]
    fn hide_failure_destroys_the_window_instead() {
        mock_window::set_hide_failure(true);
        let app = tauri::test::mock_app();
        tauri::WebviewWindowBuilder::new(
            app.handle(),
            "settings",
            tauri::WebviewUrl::App("index.html".into()),
        )
        .build()
        .unwrap();
        let window = app.get_webview_window("settings").unwrap();
        assert_eq!(
            destroy_instead_of_hide(&window),
            HideOutcome::Destroyed,
            "a refused hide must fall back to destroying the window"
        );
        mock_window::set_hide_failure(false);
    }

    /// The window + webview background must be an opaque #101821 that matches the
    /// popup DOM root. A drift in RGB, or a translucent alpha (which WebView2
    /// replaces with an opaque canvas), reintroduces the white rim that CSS
    /// alone cannot hide — the exact defect this constant was added for.
    #[test]
    fn dark_background_is_opaque_and_matches_dom_root() {
        assert_eq!(DARK_BACKGROUND.0, 0x10);
        assert_eq!(DARK_BACKGROUND.1, 0x18);
        assert_eq!(DARK_BACKGROUND.2, 0x21);
        assert_eq!(DARK_BACKGROUND.3, 0xff);
        assert_eq!(EXIT_GUARD_BACKGROUND.3, 0xff);
    }

    #[test]
    fn toggle_hides_only_visible_unminimized_window() {
        assert!(settings_toggle_should_hide(true, false));
    }

    #[test]
    fn settings_window_rebuilds_only_when_renderer_is_wedged() {
        let built = Instant::now();
        let grace = Duration::from_secs(4);
        let ttl = Duration::from_secs(30);
        // Still inside the first-load grace: never rebuild mid-mount.
        assert!(!settings_window_should_rebuild(
            None,
            built,
            built + Duration::from_secs(2),
            ttl,
            grace
        ));
        // Never reported ready (blank WebView2 canvas): rebuild after grace.
        assert!(settings_window_should_rebuild(
            None,
            built,
            built + Duration::from_secs(10),
            ttl,
            grace
        ));
        // Fresh heartbeat: keep the live window.
        assert!(!settings_window_should_rebuild(
            Some(built + Duration::from_secs(9)),
            built,
            built + Duration::from_secs(10),
            ttl,
            grace
        ));
        // Heartbeat stopped (renderer died): rebuild.
        assert!(settings_window_should_rebuild(
            Some(built + Duration::from_secs(5)),
            built,
            built + Duration::from_secs(40),
            ttl,
            grace
        ));
    }

    #[test]
    fn toggle_does_not_hide_minimized_window() {
        assert!(!settings_toggle_should_hide(true, true));
    }

    #[test]
    fn toggle_reveals_hidden_window() {
        assert!(!settings_toggle_should_hide(false, false));
        assert!(!settings_toggle_should_hide(false, true));
    }

    /// A focus loss inside the guard window is a build/show artefact: never hide the just-opened popup.
    #[test]
    fn focus_loss_inside_guard_does_not_hide() {
        let revealed = Instant::now();
        for elapsed_ms in [0, 50, 250, 499] {
            let now = revealed + Duration::from_millis(elapsed_ms);
            assert!(!popup_focus_lost_should_hide(
                Some(revealed),
                now,
                POPUP_FOCUS_GUARD
            ));
        }
    }

    /// Once the guard has elapsed, a focus loss is a real "clicked outside" and should hide.
    #[test]
    fn focus_loss_after_guard_hides() {
        let revealed = Instant::now();
        for elapsed_ms in [500, 750, 5000] {
            let now = revealed + Duration::from_millis(elapsed_ms);
            assert!(popup_focus_lost_should_hide(
                Some(revealed),
                now,
                POPUP_FOCUS_GUARD
            ));
        }
    }

    /// No deliberate reveal on record (stray event from a never-shown window): stay conservative.
    #[test]
    fn focus_loss_without_reveal_does_not_hide() {
        assert!(!popup_focus_lost_should_hide(
            None,
            Instant::now(),
            POPUP_FOCUS_GUARD
        ));
    }

    /// A clock that moved backwards (test/mock or clock adjustment) must not panic or hide.
    #[test]
    fn focus_loss_before_reveal_does_not_hide() {
        let revealed = Instant::now();
        assert!(!popup_focus_lost_should_hide(
            Some(revealed),
            revealed - Duration::from_millis(1),
            POPUP_FOCUS_GUARD
        ));
    }

    /// Contract: re-opening the exit-verification mini window reuses it (same label) rather than opening
    /// a second one. MockRuntime's show/focus legs are unobservable, so the window-reuse relation is
    /// pinned by a uniqueness assertion (same idea as the second_instance_focus contract test in main.rs).
    #[test]
    fn exit_guard_window_is_reused_when_present() {
        let app = tauri::test::mock_app();
        tauri::WebviewWindowBuilder::new(
            app.handle(),
            "exit-guard",
            tauri::WebviewUrl::App("exit-guard.html".into()),
        )
        .build()
        .unwrap();
        open_exit_guard_window(app.handle());
        let windows = app.webview_windows();
        assert_eq!(windows.len(), 1);
        assert!(windows.contains_key("exit-guard"));
    }

    /// Contract (window-creation branch): when no exit-guard window exists, build one (same label).
    #[test]
    fn exit_guard_window_is_built_when_missing() {
        let app = tauri::test::mock_app();
        assert!(app.get_webview_window("exit-guard").is_none());
        open_exit_guard_window(app.handle());
        assert!(app.get_webview_window("exit-guard").is_some());
    }
}
#[cfg(target_os = "windows")]
mod borderless {
    //! Make a borderless window truly client-area-only.
    //!
    //! `decorations(false)` does not achieve this on this toolchain. Measured on
    //! the live popup, the flag is a no-op there — `WS_CAPTION`, `WS_BORDER`,
    //! `WS_DLGFRAME` and `WS_EX_WINDOWEDGE` all remain, and the window keeps a
    //! 16x9 non-client area (`outer 336x489` vs `client 320x480`). Clearing
    //! those style bits changes nothing either, because the non-client area is
    //! computed by `WM_NCCALCSIZE`, not read from the style.
    //!
    //! So the calculation itself is overridden: answering `WM_NCCALCSIZE` with 0
    //! (without touching the proposed rect) tells Windows the whole window is
    //! client area. The 3px side/bottom frame and the caption strip disappear,
    //! which is what removes the light strip DWM painted around the dark panel
    //! on a light-theme system.
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::UI::Shell::{DefSubclassProc, SetWindowSubclass};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SetWindowPos, SWP_FRAMECHANGED, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER,
    };

    const WM_NCCALCSIZE: u32 = 0x0083;
    const SUBCLASS_ID: usize = 0x4D53_484C; // "MSHL"

    unsafe extern "system" fn subclass_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
        _id: usize,
        _data: usize,
    ) -> LRESULT {
        if msg == WM_NCCALCSIZE && wparam == 1 {
            // wparam == TRUE: `lparam` is an NCCALCSIZE_PARAMS whose first rect
            // Windows proposes as the new client rect. Leaving it untouched and
            // returning 0 keeps the whole window as client area.
            return 0;
        }
        DefSubclassProc(hwnd, msg, wparam, lparam)
    }

    /// Install the override and force a frame recalculation. Safe to call more
    /// than once: `SetWindowSubclass` with the same id replaces the callback.
    pub(super) fn install(hwnd: HWND) {
        // SAFETY: `hwnd` is a live top-level window supplied by the caller;
        // the subclass proc has the signature Windows expects for
        // SUBCLASSPROC and only ever forwards to DefSubclassProc.
        unsafe {
            SetWindowSubclass(hwnd, Some(subclass_proc), SUBCLASS_ID, 0);
            SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                0,
                0,
                0,
                0,
                SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER,
            );
        }
    }
}
