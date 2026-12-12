//! `meshlet __apply-update <state_dir>` — the short-lived helper that performs
//! the actual binary swap after the agent has exited.
//!
//! The agent stages a verified payload + handoff marker and exits (releasing
//! the single-instance lock and IPC socket). This process then:
//!   1. waits for the agent PID to disappear,
//!   2. stops the supervisor service if the agent was service-hosted,
//!   3. atomically swaps the binary (backup + rollback in the shared crate),
//!   4. starts the service or spawns the plain binary,
//!   5. clears the marker.
//!
//! Internal command (no catalog entry): it is invoked by the agent, not users.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use meshlet_updater::{self, ServiceControl};

/// Max time to wait for the retiring agent to release its binary.
const EXIT_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const EXIT_POLL: Duration = Duration::from_millis(200);

/// Real service manager control. Uses the `windows-service` library (through
/// meshlet-network's exec layer) on Windows and `systemctl` on Linux; a plain
/// user agent is (re)spawned detached.
struct SystemController;

impl ServiceControl for SystemController {
    fn stop(&self, name: &str) -> Result<(), String> {
        // The agent already exited gracefully before we got here, so a service
        // STOP is a belt-and-braces step: an already-stopped service returns
        // ERROR_SERVICE_NOT_ACTIVE (1062) or an absent service 1060 — both
        // classified as idempotent success by the exec layer — exactly the
        // state we want. Treat stop failures as non-fatal; the PID-exit gate
        // above is the real guarantee that the executable is unlocked.
        #[cfg(windows)]
        {
            if let Err(error) =
                run_service(&meshlet_network::windows_service::ServiceCommand::Stop {
                    name: name.to_string(),
                })
            {
                eprintln!(
                    "meshlet updater: stop service {name} skipped ({error}); agent already exited"
                );
            }
        }
        #[cfg(target_os = "linux")]
        {
            if let Err(error) = run_systemctl(&["stop", name]) {
                eprintln!("meshlet updater: systemctl stop {name} skipped ({error}); agent already exited");
            }
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        let _ = name;
        Ok(())
    }

    fn start(&self, name: &str) -> Result<(), String> {
        #[cfg(windows)]
        return run_service(&meshlet_network::windows_service::ServiceCommand::Start {
            name: name.to_string(),
        });
        #[cfg(not(windows))]
        {
            let _ = name;
            #[cfg(target_os = "linux")]
            return run_systemctl(&["start", name]);
            #[cfg(not(target_os = "linux"))]
            return Ok(());
        }
    }

    fn spawn_user(&self, binary: &Path) -> Result<(), String> {
        let mut command = Command::new(binary);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const DETACHED_PROCESS: u32 = 0x0000_0008;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            command.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
        }
        command
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("spawn {}: {e}", binary.display()))
    }
}

/// One SCM stop/start through the shared exec layer (no `sc.exe` subprocess);
/// the classifier already folds "not active"/"absent" into success for Stop.
#[cfg(windows)]
fn run_service(command: &meshlet_network::windows_service::ServiceCommand) -> Result<(), String> {
    meshlet_network::windows_service::exec::run_service_command(command)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

#[cfg(target_os = "linux")]
fn run_systemctl(args: &[&str]) -> Result<(), String> {
    let output = Command::new("systemctl")
        .args(args)
        .output()
        .map_err(|e| format!("run systemctl {args:?}: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(format!("systemctl {args:?} failed: {stderr}"))
    }
}

/// Cross-platform "is this PID alive?" check.
fn process_alive(pid: u32) -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        // SAFETY: OpenProcess returns a handle we own; we close it below. A
        // null handle means the process is gone or inaccessible.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return false;
            }
            let mut code: u32 = 0;
            let ok = GetExitCodeProcess(handle, &mut code);
            CloseHandle(handle);
            ok != 0 && code as i32 == STILL_ACTIVE
        }
    }
    #[cfg(unix)]
    {
        // SAFETY: kill(pid, 0) only probes existence; no signal is delivered.
        unsafe { libc::kill(pid as i32, 0) == 0 }
    }
}

/// Wait for the agent to exit, bounded by [`EXIT_WAIT_TIMEOUT`]. Returns `None`
/// to mean "gone" (safe to proceed) or `Some(())` to mean "gave up".
fn wait_for_agent_exit(pid: u32) -> Option<()> {
    let deadline = Instant::now() + EXIT_WAIT_TIMEOUT;
    while process_alive(pid) {
        if Instant::now() >= deadline {
            return Some(());
        }
        std::thread::sleep(EXIT_POLL);
    }
    None
}

pub(crate) fn cmd_apply_update(state_dir_arg: Option<&str>) {
    let state_dir = match state_dir_arg {
        Some(dir) => PathBuf::from(dir),
        None => crate::cli::local_state::state_dir(),
    };
    let Some(marker) = meshlet_updater::read_marker(&state_dir) else {
        // No marker (or malformed/newer schema) — nothing to do. This is the
        // normal case every time the CLI is invoked for an unrelated reason.
        return;
    };
    if let Err(error) = run_handoff(&state_dir, &marker) {
        eprintln!("meshlet updater: {error}");
        // Marker is intentionally left in place so a later agent start / next
        // updater invocation can retry the swap.
        std::process::exit(1);
    }
}

fn run_handoff(state_dir: &Path, marker: &meshlet_updater::UpdateMarker) -> Result<(), String> {
    // `orchestrate` expects a closure returning true while the agent is alive.
    // `wait_for_agent_exit` blocks until it is gone (or times out); after a
    // timeout we keep polling so the closure still reflects reality and the
    // orchestrator refuses the swap while the binary is locked.
    let timed_out = wait_for_agent_exit(marker.agent_pid).is_some();
    let steps = meshlet_updater::orchestrate(state_dir, marker, &SystemController, || {
        if timed_out {
            process_alive(marker.agent_pid)
        } else {
            false
        }
    })?;
    for step in &steps {
        eprintln!("meshlet updater: {step:?}");
    }
    Ok(())
}
