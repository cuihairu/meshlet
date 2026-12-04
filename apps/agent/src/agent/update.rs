//! Periodic agent self-update checks.
//!
//! The agent never replaces its own executable. It stages a verified payload,
//! writes a handoff marker, launches the short-lived updater (meshlet-cli) and
//! asks the reconcile loop to exit. The updater then stops the host, swaps the
//! binary and starts the new version.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::self_update;

/// Derive the updater CLI path from the running agent executable: the CLI ships
/// in the same install directory (`install.ps1` / `install.sh` place all binaries
/// together). Pure function so the naming convention is pin-able by tests.
pub(crate) fn updater_exe_for(current_exe: &Path) -> PathBuf {
    let name = if cfg!(windows) {
        "meshlet-cli.exe"
    } else {
        "meshlet-cli"
    };
    current_exe.parent().unwrap_or(Path::new(".")).join(name)
}

impl super::Agent {
    pub(super) fn maybe_self_update(&mut self) {
        if !self.upgrade.enabled {
            return;
        }
        let due = self
            .last_update_check
            .map(|last| last.elapsed() >= Duration::from_secs(self.upgrade.check_interval_secs))
            .unwrap_or_default();
        if !due {
            return;
        }
        self.last_update_check = Some(Instant::now());
        let Ok(manifest) = self_update::fetch_manifest(&self.server_url) else {
            return;
        };
        let Ok(self_update::UpdateCheck::Available(plan)) =
            self_update::plan_update(env!("CARGO_PKG_VERSION"), manifest)
        else {
            return;
        };
        let staged = self_update::stage_and_handoff(&plan, &self.state_dir, self.hosting);
        let result = match staged {
            Ok(result) => result,
            Err(error) => {
                tracing::warn!(error = %error, "update staging failed; agent keeps running");
                return;
            }
        };

        // Launch the independent updater. It must survive this process exiting,
        // so use platform flags that detach it from the parent console/group.
        let cli = match std::env::current_exe() {
            Ok(exe) => updater_exe_for(&exe),
            Err(error) => {
                tracing::warn!(error = %error, "cannot resolve updater path; clearing marker");
                let _ = meshlet_updater::clear_marker(Path::new(&self.state_dir));
                return;
            }
        };
        if let Err(error) = launch_updater(&cli, &self.state_dir) {
            tracing::warn!(error = %error, "cannot launch updater; clearing marker so it can retry next round");
            let _ = meshlet_updater::clear_marker(Path::new(&self.state_dir));
            return;
        }

        tracing::info!(
            from_version = %result.from_version,
            to_version = %result.to_version,
            "update staged and updater launched; exiting for replacement"
        );
        self.update_exit
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Spawn the updater detached from the current process so it keeps running after
/// the agent exits. On Windows the DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
/// flags prevent a console-hosted agent from taking the updater down with it.
fn launch_updater(cli: &Path, state_dir: &str) -> Result<(), String> {
    let mut command = std::process::Command::new(cli);
    command.arg("__apply-update").arg(state_dir);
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
        .map_err(|e| format!("spawn updater {}: {e}", cli.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn updater_path_uses_sibling_cli_name() {
        let agent = Path::new("C:/meshlet/meshlet-agent.exe");
        let cli = updater_exe_for(agent);
        let expected = if cfg!(windows) {
            Path::new("C:/meshlet/meshlet-cli.exe")
        } else {
            Path::new("C:/meshlet/meshlet-cli")
        };
        assert_eq!(cli, expected);
    }
}
