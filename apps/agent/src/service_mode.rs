//! Windows Service Control Manager (SCM) hosting for `meshlet-agent` and
//! `meshlet-relay-agent` (ADR-018).
//!
//! Opt-in via the `--service` command-line flag: the default launch path
//! (install.ps1 HKCU Run, or the S4U boot task) is completely unchanged. This
//! module only replaces *how the process is hosted* — the startup sequence,
//! reconcile loop and dataplane semantics are shared with the normal path via
//! [`crate::runner`] (ADR-008: hosting changes must not alter data-plane rules).
//!
//! SCM requires the executable to call `StartServiceCtrlDispatcherW` from its
//! main thread. The dispatcher blocks until the service stops; the control
//! handler flips an `Arc<AtomicBool>` that the reconcile loop observes, then
//! reports SERVICE_STOPPED. Because the loop releases the instance lock and
//! the IPC listener on exit, a service STOP no longer leaves a stale lock or
//! socket behind.
//!
//! Tray is deliberately NOT hosted here: the tray icon requires an interactive
//! session, so it stays on its own HKCU Run entry and reaches the agent over
//! the local IPC socket (session 0 → interactive session is fine for the pipe).

#![cfg(windows)]

use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, NO_ERROR,
};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
    SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};

/// Service name registered by `scripts/install-agent-service.ps1`.
pub const SERVICE_NAME: &str = "MeshletAgent";
/// Service name registered by `scripts/install-relay-agent-service.ps1`.
pub const RELAY_SERVICE_NAME: &str = "MeshletRelayAgent";

/// Which daemon this process hosts (one SCM service per process).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceKind {
    Agent,
    RelayAgent,
}

impl ServiceKind {
    fn service_name(self) -> &'static str {
        match self {
            ServiceKind::Agent => SERVICE_NAME,
            ServiceKind::RelayAgent => RELAY_SERVICE_NAME,
        }
    }
}

static SERVICE_KIND: OnceLock<ServiceKind> = OnceLock::new();
/// One shared flag: the control handler sets it and the reconcile loop observes
/// the SAME Arc. Using a static `AtomicBool` copied into an Arc would break the
/// signal (handler writes the static, loop reads the copy).
static SHUTDOWN_FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();
/// SCM status handle; written before the handler can be invoked.
static STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);

fn current_kind() -> ServiceKind {
    SERVICE_KIND.get().copied().unwrap_or(ServiceKind::Agent)
}

fn shutdown_flag() -> Arc<AtomicBool> {
    SHUTDOWN_FLAG
        .get_or_init(|| Arc::new(AtomicBool::new(false)))
        .clone()
}

fn to_wide(s: &str) -> Vec<u16> {
    OsString::from(s)
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn set_status(state: u32, checkpoint: u32, wait_hint_ms: u32, exit_code: u32) {
    let handle = STATUS_HANDLE.load(Ordering::SeqCst) as SERVICE_STATUS_HANDLE;
    if handle.is_null() {
        return;
    }
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: checkpoint,
        dwWaitHint: wait_hint_ms,
    };
    // SAFETY: `handle` was returned by RegisterServiceCtrlHandlerW and remains
    // valid for the lifetime of this service; `status` is a plain C struct.
    unsafe {
        SetServiceStatus(handle, &status);
    }
}

/// SCM control callback. Must be a plain extern "system" fn with no context.
/// We intentionally accept only STOP/SHUTDOWN: `ERROR_FAILED_SERVICE_CONTROLLER_CONNECT`
/// is returned by the dispatcher to `run()`, not delivered here, and is turned
/// into the actionable "--service must be launched by SCM" error.
unsafe extern "system" fn control_handler(control: u32) {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if let Some(flag) = SHUTDOWN_FLAG.get() {
                flag.store(true, Ordering::SeqCst);
            }
            set_status(SERVICE_STOP_PENDING, 1, 5000, NO_ERROR);
        }
        _ => {}
    }
}

/// Scan a decoded argument vector for the config path: the entry after
/// `--service`, or a bare `*.toml` argument. The service-name entry SCM puts
/// in `argv[0]` is skipped.
fn config_path_from_strs(args: &[String]) -> Option<String> {
    config_path_from_strs_for(args, current_kind())
}

fn config_path_from_strs_for(args: &[String], kind: ServiceKind) -> Option<String> {
    let mut after_marker = false;
    for value in args {
        if value == "--service" {
            after_marker = true;
            continue;
        }
        if value.eq_ignore_ascii_case(kind.service_name()) {
            continue; // SCM argv[0] is this service's name
        }
        if after_marker || value.to_ascii_lowercase().ends_with(".toml") {
            return Some(value.clone());
        }
    }
    None
}

/// Parse the config path out of the ServiceMain argument vector.
///
/// SCM passes `argv[0] = service name` and the remaining entries come from the
/// `StartService` call (normally none). The `binPath=` tail —
/// `meshlet-agent.exe --service "<config>"`, written by
/// `install-agent-service.ps1` — is NOT forwarded here; use
/// [`config_path_from_command_line`] for that.
fn config_path_from_args(argc: u32, argv: *mut *mut u16) -> Option<String> {
    if argv.is_null() || argc == 0 {
        return None;
    }
    // SAFETY: SCM guarantees `argc` wide, NUL-terminated string pointers.
    let args = unsafe { std::slice::from_raw_parts(argv, argc as usize) };
    let mut owned = Vec::with_capacity(args.len());
    for &raw in args {
        if raw.is_null() {
            continue;
        }
        // SAFETY: SCM-owned NUL-terminated wide string, valid during ServiceMain.
        let os = unsafe { OsString::from_wide(std::slice::from_raw_parts(raw, wide_len(raw))) };
        owned.push(os.to_string_lossy().into_owned());
    }
    config_path_from_strs(&owned)
}

/// Parse the config path out of the *process* command line — the one place the
/// `binPath=` tail survives. SCM never forwards those arguments to
/// `service_main`; without this fallback a `--service` host silently starts on
/// `AgentConfig::default()` (dataplane off, `state_dir = /var/lib/meshlet`)
/// and, because the status-only path documents "no instance lock", coexists
/// with the real agent as a second `meshlet-agent.exe` for the whole boot
/// (field defect 2026-12-14, both processes alive at boot with only one lock).
fn config_path_from_command_line() -> Option<String> {
    let owned: Vec<String> = std::env::args_os()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    config_path_from_strs(&owned)
}

unsafe fn wide_len(ptr: *const u16) -> usize {
    let mut len = 0;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    len
}

/// ServiceMain entry: register handler, report progress, run the shared agent
/// startup sequence, then report the final state.
unsafe extern "system" fn service_main(argc: u32, argv: *mut *mut u16) {
    let kind = current_kind();
    let name = to_wide(kind.service_name());
    let handle = RegisterServiceCtrlHandlerW(name.as_ptr(), Some(control_handler));
    if handle.is_null() {
        // Nothing to report to; bail out. SCM will treat it as a start failure.
        return;
    }
    STATUS_HANDLE.store(handle as usize, Ordering::SeqCst);
    set_status(SERVICE_START_PENDING, 1, 3000, NO_ERROR);

    // SCM never forwards the `binPath=` tail to ServiceMain, so the argv scan
    // is only a courtesy for a StartService-supplied override; the supported
    // and documented path is the process command line.
    let config_path = config_path_from_args(argc, argv).or_else(config_path_from_command_line);
    let flag = shutdown_flag();
    let on_ready = || set_status(SERVICE_RUNNING, 0, 0, NO_ERROR);
    let result = match kind {
        ServiceKind::Agent => crate::runner::run(config_path, Some(flag), on_ready),
        ServiceKind::RelayAgent => crate::relay_agent::run(config_path, Some(flag), on_ready),
    };

    let exit_code = match &result {
        Ok(()) => NO_ERROR,
        Err(error) => {
            eprintln!("{} service: {error}", kind.service_name());
            1
        }
    };
    set_status(SERVICE_STOPPED, 0, 0, exit_code);
}

/// Enter the SCM dispatcher for `meshlet-agent` (`MeshletAgent`).
pub fn run() -> Result<(), String> {
    run_kind(ServiceKind::Agent)
}

/// Enter the SCM dispatcher for `meshlet-relay-agent` (`MeshletRelayAgent`, ADR-018).
pub fn run_relay() -> Result<(), String> {
    run_kind(ServiceKind::RelayAgent)
}

fn run_kind(kind: ServiceKind) -> Result<(), String> {
    if let Some(existing) = SERVICE_KIND.get() {
        if *existing != kind {
            return Err("SCM service kind already initialized in this process".into());
        }
    } else {
        let _ = SERVICE_KIND.set(kind);
    }
    shutdown_flag().store(false, Ordering::SeqCst);
    let service_name = kind.service_name();
    let name = to_wide(service_name);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_ptr() as *mut u16,
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: std::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: the table is a two-entry, NUL-terminated array with a valid
    // ServiceMain and a null sentinel, kept alive for the blocking call.
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        // SAFETY: StartServiceCtrlDispatcherW failed, GetLastError is defined.
        let code = unsafe { GetLastError() };
        if code == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
            return Err(format!(
                "--service must be launched by the Service Control Manager (sc start {service_name}); it was started directly"
            ));
        }
        return Err(format!(
            "StartServiceCtrlDispatcherW failed (Windows error {code})"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(s: &str) -> Vec<u16> {
        to_wide(s)
    }

    #[test]
    fn service_name_is_stable() {
        assert_eq!(SERVICE_NAME, "MeshletAgent");
        assert_eq!(RELAY_SERVICE_NAME, "MeshletRelayAgent");
    }

    #[test]
    fn relay_service_parses_bin_path_tail_and_skips_its_own_argv0() {
        let args = vec![
            r"C:\Program Files\Meshlet\meshlet-relay-agent.exe".to_string(),
            "--service".to_string(),
            r"C:\ProgramData\meshlet-relay\relay-agent.toml".to_string(),
        ];
        assert_eq!(
            config_path_from_strs_for(&args, ServiceKind::RelayAgent).as_deref(),
            Some(r"C:\ProgramData\meshlet-relay\relay-agent.toml")
        );
        let scm_args = vec![
            "MeshletRelayAgent".to_string(),
            r"C:\ProgramData\meshlet-relay\relay-agent.toml".to_string(),
        ];
        assert_eq!(
            config_path_from_strs_for(&scm_args, ServiceKind::RelayAgent).as_deref(),
            Some(r"C:\ProgramData\meshlet-relay\relay-agent.toml")
        );
        let no_cfg = vec![
            r"C:\Program Files\Meshlet\meshlet-relay-agent.exe".to_string(),
            "MeshletRelayAgent".to_string(),
            "--service".to_string(),
        ];
        assert_eq!(
            config_path_from_strs_for(&no_cfg, ServiceKind::RelayAgent),
            None
        );
    }

    #[test]
    fn parses_config_after_service_marker() {
        let svc = wide(SERVICE_NAME);
        let marker = wide("--service");
        let cfg = wide(r"C:\Users\test\AppData\Local\meshlet\agent.toml");
        let mut args = [
            svc.as_ptr() as *mut u16,
            marker.as_ptr() as *mut u16,
            cfg.as_ptr() as *mut u16,
        ];
        let parsed = config_path_from_args(args.len() as u32, args.as_mut_ptr());
        assert_eq!(
            parsed.as_deref(),
            Some(r"C:\Users\test\AppData\Local\meshlet\agent.toml")
        );
    }

    #[test]
    fn parses_bare_toml_argument() {
        let svc = wide(SERVICE_NAME);
        let cfg = wide(r"C:\meshlet\agent.toml");
        let mut args = [svc.as_ptr() as *mut u16, cfg.as_ptr() as *mut u16];
        let parsed = config_path_from_args(args.len() as u32, args.as_mut_ptr());
        assert_eq!(parsed.as_deref(), Some(r"C:\meshlet\agent.toml"));
    }

    #[test]
    fn no_arguments_yields_none() {
        assert_eq!(config_path_from_args(0, std::ptr::null_mut()), None);
    }

    #[test]
    fn parses_bin_path_command_line_tail() {
        // The real `meshlet-agent.exe --service <cfg>` process command line as
        // seen via GetCommandLineW: argv[0] is the exe path, not the service
        // name — the exe path must not be mistaken for a bare toml argument.
        let args = vec![
            r"C:\Users\admin\AppData\Local\meshlet\meshlet-agent.exe".to_string(),
            "--service".to_string(),
            r"C:\Users\admin\AppData\Local\meshlet\agent.toml".to_string(),
        ];
        assert_eq!(
            config_path_from_strs(&args).as_deref(),
            Some(r"C:\Users\admin\AppData\Local\meshlet\agent.toml")
        );
    }

    #[test]
    fn exe_path_is_never_taken_for_a_config() {
        // Regression: no marker and no *.toml entry must yield None so the
        // service host does not "parse" its own exe path as a config file.
        let args = vec![r"C:\Users\admin\AppData\Local\meshlet\meshlet-agent.exe".to_string()];
        assert_eq!(config_path_from_strs(&args), None);
        let args = vec![
            r"C:\Program Files\Meshlet\meshlet-agent.exe".to_string(),
            "MeshletAgent".to_string(),
            "--service".to_string(),
        ];
        assert_eq!(config_path_from_strs(&args), None);
    }

    #[test]
    fn service_name_entry_is_skipped_in_str_scan() {
        let args = vec![
            "MeshletAgent".to_string(),
            "--service".to_string(),
            r"C:\cfg\agent.toml".to_string(),
        ];
        assert_eq!(
            config_path_from_strs(&args).as_deref(),
            Some(r"C:\cfg\agent.toml")
        );
    }
}
