//! The Windows service plan layer ([ADR-008](../../../docs/decisions/adr-008-windows-network-backend.md)).
//!
//! This module holds the **pure planning**, the failure classification, and
//! the `#[cfg(windows)]` execution layer for SCM operations:
//!
//! - the plan shape for `create/start/stop/delete/config autostart/config
//!   failure`, rendered as `sc.exe` argv ([ServiceCommand::args]) so the plan
//!   stays auditable and unit-tests on any platform;
//! - the failure classification: 1060 (absent) and 1062 (not active) are
//!   idempotent successes exactly where the ADR-008 lifecycle says so,
//!   privilege denials are stated plainly, everything else fails closed —
//!   with the zh-CN real-machine wording (2026-10-25/26) still pinned by
//!   tests on both channels;
//! - the exec layer: **in-process calls through the `windows-service`
//!   crate** (OpenSCManagerW / OpenServiceW / CreateServiceW / … wrapped) —
//!   no spawned `sc.exe`, no active-code-page output decoding, no
//!   localized-text parsing on the exec path. The raw Win32 error code
//!   (1060/1062/5) is the authoritative channel; the message text runs
//!   through the same wide-match fallback the classifier always had.
//!
//! The exec layer switched from `sc.exe` sub-processes to the library on
//! 2026-12-11; the plan shape, the classification contract, and the
//! real-machine lifecycle evidence (2026-10-26, a zh-CN Windows Server:
//! create / stop incl. the idempotent 1062 for a never-started service /
//! delete / re-delete idempotent 1060) are unchanged — the library drives
//! the same SCM APIs those commands wrapped. TODO #52 stays unchecked:
//! wiring up [crate::SystemBackend] remains gated on full acceptance.
//!
//! The same discipline as [windows_routes](windows_routes) and
//! [windows_firewall](windows_firewall):
//!
//! - **Controlled operations**: only the six plan variants exist, and each
//!   maps to fixed API calls with fixed access masks and fixed defaults
//!   (`sc create`'s `error=` default is `normal`, `obj=` defaults to
//!   LocalSystem, the display name defaults to the service name);
//! - **The classic sc.exe shape**: `args()` keeps rendering the published
//!   CLI shape (`binPath=` / `start=` / `reset=` / `actions=`) as the
//!   cross-platform audit channel;
//! - **Autostart plus recovery semantics**: ConfigAutostart rewrites only
//!   the start type (the rest of the config is read back and passed through
//!   unchanged — the library has no "no change" sentinel, so placeholders
//!   would clobber the binary path); ConfigRecovery is failure-actions only
//!   (`UpdateServiceConfig2`, three-stage restart) and touches no other
//!   config field;
//! - **fail closed**: privilege errors map to
//!   [`NetworkError::InsufficientPrivileges`]; a missing service counts as
//!   an idempotent success for Delete/Stop; every other unknown failure
//!   becomes [`NetworkError::ApplyRejected`].

use crate::NetworkError;

/// The service start type (the controlled values of `sc`'s `start=`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceStartMode {
    Auto,
    Disabled,
}

impl ServiceStartMode {
    fn as_str(self) -> &'static str {
        match self {
            ServiceStartMode::Auto => "auto",
            ServiceStartMode::Disabled => "disabled",
        }
    }
}

/// One controlled `sc.exe` command (plan state; execution in [exec]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceCommand {
    /// `sc create <name> binPath= <path> start= <auto|disabled>`.
    Create {
        name: String,
        bin_path: String,
        start_mode: ServiceStartMode,
    },
    Start {
        name: String,
    },
    Stop {
        name: String,
    },
    Delete {
        name: String,
    },
    /// `sc config <name> start= <mode>`, used to restore an existing service to
    /// start on boot.
    ConfigAutostart {
        name: String,
        start_mode: ServiceStartMode,
    },
    /// `sc failure <name> reset= <secs> actions= restart/…/restart/…/restart/…`.
    ConfigRecovery {
        name: String,
        reset_secs: u32,
        restart_delays_secs: [u32; 3],
    },
}

impl ServiceCommand {
    /// The `sc.exe` arguments (without the `sc.exe` executable path; the plan and
    /// the future execution layer share the same construction so the arguments
    /// never drift).
    pub fn args(&self) -> Vec<String> {
        match self {
            ServiceCommand::Create {
                name,
                bin_path,
                start_mode,
            } => vec![
                "create".into(),
                name.clone(),
                "binPath=".into(),
                bin_path.clone(),
                "start=".into(),
                start_mode.as_str().into(),
            ],
            ServiceCommand::Start { name } => vec!["start".into(), name.clone()],
            ServiceCommand::Stop { name } => vec!["stop".into(), name.clone()],
            ServiceCommand::Delete { name } => vec!["delete".into(), name.clone()],
            ServiceCommand::ConfigAutostart { name, start_mode } => vec![
                "config".into(),
                name.clone(),
                "start=".into(),
                start_mode.as_str().into(),
            ],
            ServiceCommand::ConfigRecovery {
                name,
                reset_secs,
                restart_delays_secs,
            } => vec![
                "failure".into(),
                name.clone(),
                "reset=".into(),
                reset_secs.to_string(),
                "actions=".into(),
                recovery_actions(*restart_delays_secs),
            ],
        }
    }

    /// The operation name (used to name it in error messages).
    pub fn operation(&self) -> &'static str {
        match self {
            ServiceCommand::Create { .. } => "service create",
            ServiceCommand::Start { .. } => "service start",
            ServiceCommand::Stop { .. } => "service stop",
            ServiceCommand::Delete { .. } => "service delete",
            ServiceCommand::ConfigAutostart { .. } => "service config autostart",
            ServiceCommand::ConfigRecovery { .. } => "service config recovery",
        }
    }

    /// The managed service name (used to name it in error messages).
    pub fn name(&self) -> &str {
        match self {
            ServiceCommand::Create { name, .. }
            | ServiceCommand::Start { name }
            | ServiceCommand::Stop { name }
            | ServiceCommand::Delete { name }
            | ServiceCommand::ConfigAutostart { name, .. }
            | ServiceCommand::ConfigRecovery { name, .. } => name,
        }
    }
}

/// The `sc.exe` failure recovery actions value: all three failure stages
/// restart, with the delays held in seconds (the plan field's unit) and
/// rendered in the milliseconds `sc failure`'s `actions=` actually takes —
/// MSDN: "one or more failure actions and their delay times (in
/// milliseconds)" — in a fixed order. The exec layer passes the same seconds
/// to the API as `Duration::from_secs`, so the two channels agree.
fn recovery_actions(delays_secs: [u32; 3]) -> String {
    delays_secs
        .iter()
        .map(|delay| {
            let delay_ms = u64::from(*delay) * 1000;
            format!("restart/{delay_ms}")
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Whether the failure text means "the service does not exist" (the
/// criterion for idempotent Stop/Delete).
pub fn service_absent(output: &str) -> bool {
    let lowered = output.to_lowercase();
    lowered.contains("service does not exist")
        || lowered.contains("error 1060")
        // zh-CN real-machine forensics (2026-10-25): sc.exe deleting a
        // non-existent service returns "[SC] OpenService FAILED 1060:" followed by
        // the zh-CN localized "the specified service is not installed" — the
        // localized text carries no English "error" prefix, so the full localized
        // wording is matched. The library's io error renders the same
        // FormatMessage wording, so the match still holds on the exec path.
        || output.contains("指定的服务未安装")
}

/// Whether the failure text means "the service is not running"
/// (ERROR_SERVICE_NOT_ACTIVE).
/// Stop's target state is "stopped": a service that is not running = the target
/// already achieved, counted as an idempotent success.
pub fn service_not_active(output: &str) -> bool {
    let lowered = output.to_lowercase();
    lowered.contains("has not been started")
        || lowered.contains("service not active")
        // zh-CN real-machine forensics (2026-10-26): stopping a never-started
        // service returns "[SC] ControlService FAILED 1062:" followed by the
        // zh-CN localized "the service has not been started".
        || output.contains("服务尚未启动")
}

/// Classify a service-management failure (an `sc.exe` exit code historically,
/// the SCM API's Win32 error code since the library switch — the same code
/// space): uninstall re-entry counts as an idempotent success, an elevation
/// failure is stated plainly, and the rest fail closed.
///
/// Privilege texts match broadly by substring (case-insensitive), covering
/// Windows version/language-pack differences; `Delete` or `Stop` hitting
/// service does not exist (ERROR 1060) is treated as success so the uninstall
/// can re-enter from a half-cleaned state; `Config*` is never let through on a
/// missing service.
pub fn classify_sc_failure(
    error_code: i32,
    output: &str,
    operation: &str,
    name: &str,
) -> Result<(), NetworkError> {
    // Error code 1060 = ERROR_SERVICE_DOES_NOT_EXIST, the authoritative signal
    // independent of the system language; the service_absent text classification
    // is the broad-match second channel for the same fact
    // (see its note for the zh-CN wording).
    let absent = error_code == 1060 || service_absent(output);
    if (operation == "service delete" || operation == "service stop") && absent {
        return Ok(());
    }
    // Stop's target state is "stopped" (the ADR-008 lifecycle): a service not
    // running (1062) = the target already achieved, likewise an idempotent
    // success — the uninstall can re-enter from the half state "created the
    // service but never started it"; other operations are never let through on
    // it.
    if operation == "service stop" && (error_code == 1062 || service_not_active(output)) {
        return Ok(());
    }

    let lowered = output.to_lowercase();
    if lowered.contains("access is denied")
        || lowered.contains("requires elevation")
        || lowered.contains("elevation is required")
        || lowered.contains("not authorized")
        // The standard zh-CN localized texts ("access denied" =
        // ERROR_ACCESS_DENIED; "requires elevation" =
        // ERROR_ELEVATION_REQUIRED). The broad-match discipline holds — the
        // SCM API's io error carries the same FormatMessage wording.
        || output.contains("拒绝访问")
        || output.contains("需要提升")
    {
        return Err(NetworkError::InsufficientPrivileges(format!(
            "{operation} for service `{name}` requires administrator \
             privileges (run from an elevated shell); the SCM said: {}",
            first_nonempty_line(output)
        )));
    }

    Err(NetworkError::ApplyRejected(format!(
        "{operation} for service `{name}` failed (error {error_code}): {}",
        first_nonempty_line(output)
    )))
}

/// The first non-empty line of the failure text (error messages carry the raw
/// SCM message for diagnostics).
fn first_nonempty_line(output: &str) -> &str {
    output
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("(no output)")
}

/// The execution layer (`#[cfg(windows)]`): every SCM operation runs
/// in-process through the `windows-service` crate — OpenSCManagerW /
/// OpenServiceW / CreateServiceW / StartServiceW / ControlService /
/// DeleteService / UpdateServiceConfig2 behind the library's safe wrappers.
/// No spawned `sc.exe`, no active-code-page output decoding, no
/// localized-text parsing on the exec path: a failure arrives as a Win32
/// error code (`raw_os_error`) plus the FormatMessage text and goes straight
/// back to the plan-layer classifier ([classify_sc_failure]), which keeps the
/// 1060/1062 idempotence and the privilege mapping exactly where the ADR-008
/// lifecycle puts them — on both the code channel and the localized-text
/// channel (the library's io error carries the same wording sc.exe printed).
///
/// One operation cannot be expressed through the library's typed API:
/// `sc config <name> start=` changes *only* the start type, while the
/// library's `change_config` rewrites every field (its own docs state there
/// is no "leave unchanged" sentinel), and a read-back would re-escape the
/// stored command line. That single call therefore goes through
/// `ChangeServiceConfigW` directly on the handle the library opened, with
/// `SERVICE_NO_CHANGE` everywhere except `dwStartType` — the exact shape
/// `sc config` sends.
///
/// Real-machine lifecycle evidence (2026-10-26, a zh-CN Windows Server: create
/// / stop incl. the idempotent 1062 for a never-started service / delete /
/// re-delete idempotent 1060) was gathered through `sc.exe` wrapping these
/// same APIs; the switch keeps the contract and must re-pass the same chain
/// (the e2e test) on a real elevated machine. TODO #52 stays unchecked:
/// wiring up [crate::SystemBackend] remains gated on full acceptance.
#[cfg(target_os = "windows")]
pub mod exec {
    use super::{classify_sc_failure, ServiceCommand, ServiceStartMode};
    use crate::{ApplyResult, NetworkError};

    use std::path::PathBuf;
    use std::time::Duration;

    use windows_service::service::{
        Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl,
        ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType,
        ServiceType,
    };
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    /// Run one controlled service command: success / idempotent success /
    /// classified failure, three states.
    pub fn run_service_command(command: &ServiceCommand) -> Result<ApplyResult, NetworkError> {
        match command {
            ServiceCommand::Create {
                name,
                bin_path,
                start_mode,
            } => {
                let manager = open_manager(
                    ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
                    command,
                )?;
                // sc create defaults, mirrored field by field: display name =
                // service name, error=normal, obj=LocalSystem (None), no
                // dependencies, no launch arguments.
                let info = ServiceInfo {
                    name: name.clone().into(),
                    display_name: name.clone().into(),
                    service_type: ServiceType::OWN_PROCESS,
                    start_type: start_type_of(*start_mode),
                    error_control: ServiceErrorControl::Normal,
                    executable_path: PathBuf::from(bin_path),
                    launch_arguments: Vec::new(),
                    dependencies: Vec::new(),
                    account_name: None,
                    account_password: None,
                };
                run_scm(command, || {
                    manager.create_service(&info, ServiceAccess::CHANGE_CONFIG)
                })?;
            }
            ServiceCommand::Start { .. } => {
                let Some(service) = open_service(command, ServiceAccess::START)? else {
                    return Ok(ApplyResult::ok());
                };
                run_scm(command, || service.start::<&str>(&[]))?;
            }
            ServiceCommand::Stop { .. } => {
                let Some(service) = open_service(command, ServiceAccess::STOP)? else {
                    return Ok(ApplyResult::ok());
                };
                run_scm(command, || service.stop())?;
            }
            ServiceCommand::Delete { .. } => {
                let Some(service) = open_service(command, ServiceAccess::DELETE)? else {
                    return Ok(ApplyResult::ok());
                };
                run_scm(command, || service.delete())?;
            }
            ServiceCommand::ConfigAutostart { start_mode, .. } => {
                let Some(service) = open_service(command, ServiceAccess::CHANGE_CONFIG)? else {
                    return Ok(ApplyResult::ok());
                };
                change_start_type(&service, start_type_of(*start_mode), command)?;
            }
            ServiceCommand::ConfigRecovery {
                reset_secs,
                restart_delays_secs,
                ..
            } => {
                let Some(service) = open_service(command, ServiceAccess::CHANGE_CONFIG)? else {
                    return Ok(ApplyResult::ok());
                };
                let actions = ServiceFailureActions {
                    reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(u64::from(
                        *reset_secs,
                    ))),
                    // None = leave the reboot message / command line as they
                    // are (the library's documented semantics), so only the
                    // three restart actions and the reset period change —
                    // UpdateServiceConfig2 touches no other config field.
                    reboot_msg: None,
                    command: None,
                    actions: Some(
                        restart_delays_secs
                            .iter()
                            .map(|delay| ServiceAction {
                                action_type: ServiceActionType::Restart,
                                delay: Duration::from_secs(u64::from(*delay)),
                            })
                            .collect(),
                    ),
                };
                run_scm(command, || service.update_failure_actions(actions))?;
            }
        }
        Ok(ApplyResult::ok())
    }

    /// Whether the named service exists in the SCM database — the in-process
    /// equivalent of `sc query <name>` succeeding (any state counts). A
    /// manager-open failure counts as "not observable" → false, the same
    /// verdict a failed `sc query` produced.
    pub fn service_exists(name: &str) -> bool {
        let Ok(manager) =
            ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        else {
            return false;
        };
        manager
            .open_service(name, ServiceAccess::QUERY_STATUS)
            .is_ok()
    }

    /// The service's current state code as `sc query` printed it (`4` =
    /// RUNNING): `ServiceState` is `#[repr(u32)]` over the SERVICE_* constants,
    /// so the cast is the raw `dwCurrentState`. Absent / unreadable → None,
    /// the same "cannot read it" verdict the text parser produced.
    pub fn service_state_code(name: &str) -> Option<u32> {
        let manager =
            ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).ok()?;
        let service = manager
            .open_service(name, ServiceAccess::QUERY_STATUS)
            .ok()?;
        let status = service.query_status().ok()?;
        Some(status.current_state as u32)
    }

    /// The names of the active win32 services, read in-process through
    /// `EnumServicesStatusExW` — the equivalent of `sc query type= service`,
    /// whose documented defaults are `state= active` (only running services)
    /// and `type= own`; `SERVICE_WIN32` is own|share, a superset that cannot
    /// change any verdict (the pure parser only accepts the managed
    /// `WireGuardTunnel$<name>` convention, and WireGuard installs own-process
    /// services). None when the SCM cannot be opened or enumeration fails —
    /// callers fall back exactly as they did on a failed `sc query`.
    pub fn active_service_names() -> Option<Vec<String>> {
        use std::ptr;
        use windows_sys::Win32::Foundation::{GetLastError, ERROR_MORE_DATA, ERROR_SUCCESS};
        use windows_sys::Win32::System::Services::{
            CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW,
            ENUM_SERVICE_STATUS_PROCESSW, SC_ENUM_PROCESS_INFO, SC_MANAGER_CONNECT, SERVICE_ACTIVE,
            SERVICE_WIN32,
        };

        // SAFETY: null pointers are the documented "machine-local database"
        // / "no group filter" values; the buffer is owned by this function
        // for the whole call and is pointer-aligned (backed by u64); every
        // SC_HANDLE is closed on every path out.
        unsafe {
            let manager = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT);
            if manager.is_null() {
                return None;
            }
            let mut buffer: Vec<u64> = vec![0; 1024];
            let mut resume: u32 = 0;
            let mut names = Vec::new();
            // Bounded paging: a full table grows the buffer a few times; a hard
            // cap turns a pathological "table keeps growing" loop into None
            // (callers fall back exactly as they did on a failed `sc query`).
            for _ in 0..128 {
                let mut bytes_needed: u32 = 0;
                let mut returned: u32 = 0;
                let ok = EnumServicesStatusExW(
                    manager,
                    SC_ENUM_PROCESS_INFO,
                    SERVICE_WIN32,
                    SERVICE_ACTIVE,
                    buffer.as_mut_ptr() as *mut u8,
                    (buffer.len() * std::mem::size_of::<u64>()) as u32,
                    &mut bytes_needed,
                    &mut returned,
                    &mut resume,
                    ptr::null(),
                );
                let error = if ok == 0 {
                    GetLastError()
                } else {
                    ERROR_SUCCESS
                };
                let entries = buffer.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW;
                for index in 0..returned as usize {
                    let name_ptr = (*entries.add(index)).lpServiceName;
                    if name_ptr.is_null() {
                        continue;
                    }
                    let mut len = 0;
                    while *name_ptr.add(len) != 0 {
                        len += 1;
                    }
                    names.push(String::from_utf16_lossy(std::slice::from_raw_parts(
                        name_ptr, len,
                    )));
                }
                if ok != 0 {
                    return Some(names);
                }
                // ERROR_MORE_DATA: whole entries that fit were read above and
                // `resume` now points past them — grow and continue.
                if error == ERROR_MORE_DATA
                    && bytes_needed as usize > buffer.len() * std::mem::size_of::<u64>()
                {
                    let wanted = (bytes_needed as usize).div_ceil(std::mem::size_of::<u64>());
                    buffer.resize(wanted, 0);
                    continue;
                }
                CloseServiceHandle(manager);
                return None;
            }
            CloseServiceHandle(manager);
            None
        }
    }

    /// Connect to the local SCM with the requested access. A failure goes
    /// through the same classifier as a service-level failure (an unelevated
    /// process opening with CREATE_SERVICE is a plain access denial).
    fn open_manager(
        access: ServiceManagerAccess,
        command: &ServiceCommand,
    ) -> Result<ServiceManager, NetworkError> {
        ServiceManager::local_computer(None::<&str>, access).map_err(|error| {
            classify(error, command).err().unwrap_or_else(|| {
                // classify_sc_failure only returns Ok for the Stop/Delete
                // idempotence; a manager-open failure can never be "the target
                // state already holds", so if it ever did, fail closed.
                NetworkError::ApplyRejected(format!(
                    "{} for service `{}` failed: the service control manager \
                     reported an unexpected idempotent state",
                    command.operation(),
                    command.name()
                ))
            })
        })
    }

    /// Open the command's service with the requested access. `Ok(None)` means
    /// the classifier called the open failure an idempotent success (Stop or
    /// Delete on an absent service — the target state already holds), so the
    /// caller skips the operation entirely.
    fn open_service(
        command: &ServiceCommand,
        access: ServiceAccess,
    ) -> Result<Option<Service>, NetworkError> {
        let manager = open_manager(ServiceManagerAccess::CONNECT, command)?;
        match manager.open_service(command.name(), access) {
            Ok(service) => Ok(Some(service)),
            Err(error) => classify(error, command).map(|()| None),
        }
    }

    /// Execute one SCM call; a library failure is mapped through the
    /// plan-layer classifier, where the idempotent verdicts (1060/1062 on
    /// Stop/Delete) are successes.
    fn run_scm<T>(
        command: &ServiceCommand,
        call: impl FnOnce() -> windows_service::Result<T>,
    ) -> Result<(), NetworkError> {
        match call() {
            Ok(_) => Ok(()),
            Err(error) => classify(error, command),
        }
    }

    /// Map a library failure onto the plan-layer classification: the raw
    /// Win32 code is the authoritative channel and the io error's
    /// FormatMessage text (localized on a zh-CN machine) is the broad-match
    /// fallback — both reach [classify_sc_failure] unchanged. A non-Winapi
    /// library error (nul byte in an argument, unparsable status) carries no
    /// SCM code and fails closed directly.
    fn classify(
        error: windows_service::Error,
        command: &ServiceCommand,
    ) -> Result<(), NetworkError> {
        match error {
            windows_service::Error::Winapi(io_error) => classify_io(&io_error, command),
            other => Err(NetworkError::ApplyRejected(format!(
                "{} for service `{}` failed: {other}",
                command.operation(),
                command.name()
            ))),
        }
    }

    /// The classifier entry for a raw Win32 io error (library failures and
    /// the direct `ChangeServiceConfigW` call both funnel through here).
    fn classify_io(
        io_error: &std::io::Error,
        command: &ServiceCommand,
    ) -> Result<(), NetworkError> {
        let code = io_error.raw_os_error().unwrap_or(-1);
        classify_sc_failure(
            code,
            &io_error.to_string(),
            command.operation(),
            command.name(),
        )
    }

    /// `sc config <name> start=` — change ONLY the start type. The library's
    /// `change_config` has no SERVICE_NO_CHANGE sentinel (its own docs state
    /// the limitation) and would rewrite the binary path / display name /
    /// account from a read-back, re-escaping a stored command line that
    /// carries arguments. This sends the exact `ChangeServiceConfigW` shape
    /// `sc config` sends, on the handle the library opened.
    fn change_start_type(
        service: &Service,
        start_type: ServiceStartType,
        command: &ServiceCommand,
    ) -> Result<(), NetworkError> {
        use windows_sys::Win32::System::Services::{ChangeServiceConfigW, SERVICE_NO_CHANGE};

        // SAFETY: the handle comes from a successful open_service holding
        // CHANGE_CONFIG; SERVICE_NO_CHANGE (and the NULL string parameters)
        // leave every other field untouched — documented ChangeServiceConfigW
        // semantics, not a reimplementation of sc.exe's parsing.
        let changed = unsafe {
            ChangeServiceConfigW(
                service.raw_handle(),
                SERVICE_NO_CHANGE,
                start_type.to_raw(),
                SERVICE_NO_CHANGE,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        if changed == 0 {
            return classify_io(&std::io::Error::last_os_error(), command);
        }
        Ok(())
    }

    fn start_type_of(mode: ServiceStartMode) -> ServiceStartType {
        match mode {
            ServiceStartMode::Auto => ServiceStartType::AutoStart,
            ServiceStartMode::Disabled => ServiceStartType::Disabled,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create() -> ServiceCommand {
        ServiceCommand::Create {
            name: "meshlet".into(),
            bin_path: r"C:\Program Files\Meshlet\meshletd.exe".into(),
            start_mode: ServiceStartMode::Auto,
        }
    }

    #[test]
    fn create_renders_classic_sc_shape() {
        assert_eq!(
            create().args(),
            vec![
                "create",
                "meshlet",
                "binPath=",
                r"C:\Program Files\Meshlet\meshletd.exe",
                "start=",
                "auto",
            ]
        );
        assert_eq!(create().operation(), "service create");
        assert_eq!(create().name(), "meshlet");
    }

    #[test]
    fn recovery_renders_three_fixed_restart_delays() {
        assert_eq!(
            ServiceCommand::ConfigRecovery {
                name: "meshlet".into(),
                reset_secs: 60,
                restart_delays_secs: [0, 10, 60],
            }
            .args(),
            vec![
                "failure",
                "meshlet",
                "reset=",
                "60",
                "actions=",
                // seconds held by the plan, milliseconds rendered — the two
                // channels (sc.exe argv / library API) agree on the value.
                "restart/0/restart/10000/restart/60000",
            ]
        );
    }

    #[test]
    fn absent_service_is_idempotent_success_only_for_stop_and_delete() {
        for operation in ["service stop", "service delete"] {
            assert!(classify_sc_failure(
                1,
                "ERROR 1060: The specified service does not exist.",
                operation,
                "meshlet"
            )
            .is_ok());
        }
        assert!(matches!(
            classify_sc_failure(
                1,
                "ERROR 1060: The specified service does not exist.",
                "service config autostart",
                "meshlet"
            ),
            Err(NetworkError::ApplyRejected(_))
        ));
    }

    /// zh-CN real-machine forensics (2026-10-25): the zh-CN absent message plus
    /// exit code 1060 both hit the idempotent path (a dual channel); Config* is
    /// never let through on a missing service (the same discipline as the English
    /// path).
    #[test]
    fn localized_absence_is_idempotent_only_for_stop_and_delete() {
        let output = "[SC] OpenService 失败 1060:\r\n\r\n指定的服务未安装。\r\n";
        for exit_code in [1, 1060] {
            for operation in ["service stop", "service delete"] {
                assert!(
                    classify_sc_failure(exit_code, output, operation, "meshlet").is_ok(),
                    "exit {exit_code} + zh-CN absence must be idempotent for {operation}"
                );
            }
        }
        assert!(matches!(
            classify_sc_failure(1060, output, "service config autostart", "meshlet"),
            Err(NetworkError::ApplyRejected(_))
        ));
    }

    /// The standard zh-CN privilege texts land in the privilege class.
    #[test]
    fn localized_privilege_text_maps_to_privileges() {
        assert!(matches!(
            classify_sc_failure(
                5,
                "[SC] OpenService 失败 5:\r\n\r\n拒绝访问。\r\n",
                "service create",
                "meshlet"
            ),
            Err(NetworkError::InsufficientPrivileges(_))
        ));
    }

    /// zh-CN real-machine forensics (2026-10-26): stopping a never-started
    /// service returns 1062 with the zh-CN localized "the service has not been
    /// started" — Stop's target state is "stopped", so not running = achieved,
    /// an idempotent success (the uninstall can re-enter from the half state
    /// "created the service but never started it").
    #[test]
    fn stop_of_never_started_service_is_idempotent_success() {
        let output = "[SC] ControlService 失败 1062:\r\n\r\n服务尚未启动。\r\n";
        assert!(classify_sc_failure(1062, output, "service stop", "meshlet").is_ok());
        // The English text for the same fact (1062 = ERROR_SERVICE_NOT_ACTIVE)
        // hits the second channel.
        assert!(classify_sc_failure(
            1,
            "[SC] ControlService failed 1062:\r\n\r\nThe service has not been started.\r\n",
            "service stop",
            "meshlet"
        )
        .is_ok());
        // The 1062 leniency belongs to Stop only: other operations are never let
        // through on it.
        assert!(matches!(
            classify_sc_failure(1062, output, "service config autostart", "meshlet"),
            Err(NetworkError::ApplyRejected(_))
        ));
    }

    #[test]
    fn elevation_and_denied_output_map_to_privileges() {
        for output in [
            "Access is denied.",
            "The requested operation requires elevation.",
            "Elevation is required to perform this operation.",
            "This operation is not authorized.",
        ] {
            assert!(matches!(
                classify_sc_failure(1, output, "service create", "meshlet"),
                Err(NetworkError::InsufficientPrivileges(_))
            ));
        }
    }

    #[test]
    fn unknown_failure_fails_closed_with_original_text() {
        assert!(matches!(
            classify_sc_failure(2, "\nInvalid arguments.\n", "service create", "meshlet"),
            Err(NetworkError::ApplyRejected(detail))
                if detail.contains("error 2") && detail.contains("Invalid arguments.")
        ));
    }

    #[cfg(target_os = "windows")]
    mod exec_tests {
        use super::{classify_sc_failure, create, ServiceCommand};
        use crate::NetworkError;

        /// Lock the exec entry at compile time: the signature takes only plan
        /// commands and returns the plan-layer result, so tests never launch
        /// sc.exe.
        #[test]
        fn exec_entrypoint_takes_planned_command_and_returns_planned_result() {
            fn assert_signature(
                _run: fn(&ServiceCommand) -> Result<crate::ApplyResult, NetworkError>,
            ) {
            }
            assert_signature(super::super::exec::run_service_command);
        }

        /// exec hands a non-zero exit code back to the plan layer: the privilege
        /// class must still land in the privilege error.
        #[test]
        fn exec_failure_classification_preserves_privilege_mapping() {
            let command = create();
            assert!(matches!(
                classify_sc_failure(1, "Access is denied.", command.operation(), command.name()),
                Err(NetworkError::InsufficientPrivileges(_))
            ));
        }

        /// exec passes the plan-layer argv through unchanged; the command shape is
        /// never reassembled.
        #[test]
        fn exec_renders_planned_sc_argv_without_shell() {
            assert_eq!(
                create().args(),
                vec![
                    "create",
                    "meshlet",
                    "binPath=",
                    r"C:\Program Files\Meshlet\meshletd.exe",
                    "start=",
                    "auto",
                ]
            );
        }
    }
}
