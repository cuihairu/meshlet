//! Periodic agent self-update checks.
//!
//! The agent never replaces its own executable. It stages a verified payload,
//! writes a handoff marker, launches the short-lived updater (meshlet-cli) and
//! asks the reconcile loop to exit. The updater then stops the host, swaps the
//! binary and starts the new version.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::self_update;
use meshlet_updater::{
    decide_update, read_check_state, write_check_state, UpdateCheckState, UpdateDecision,
};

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
        let current = meshlet_domain::build_version();
        // A configured release index is the channel-aware face: the channel is
        // recorded in agent.toml and only releases of that channel are compared.
        // Without one, keep the legacy single-manifest behaviour so existing
        // installs are unaffected.
        let plan = if let Some(index_url) = self.upgrade.index_url.clone() {
            match self.check_release_index(&index_url, current) {
                Some(plan) => plan,
                None => return,
            }
        } else {
            let Ok(manifest) = self_update::fetch_manifest(&self.server_url) else {
                return;
            };
            match self_update::plan_update(current, self.upgrade.channel, manifest) {
                Ok(self_update::UpdateCheck::Available(plan)) => plan,
                _ => return,
            }
        };
        // P0: resolve the trusted release key (config validated at startup;
        // a bad embedded key fails closed rather than skipping verification).
        let trusted_key = match self.upgrade.trusted_public_key() {
            Ok(key) => key,
            Err(error) => {
                tracing::warn!(error = %error, "invalid release public key; update refused");
                return;
            }
        };
        let staged = self_update::stage_and_handoff(
            &plan,
            &self.state_dir,
            self.hosting,
            trusted_key.as_ref(),
            self.upgrade.require_signature,
        );
        let result = match staged {
            Ok(result) => result,
            Err(error) => {
                tracing::warn!(error = %error, "update staging failed; agent keeps running");
                if self.upgrade.index_url.is_some() {
                    let mut state = read_check_state(Path::new(&self.state_dir))
                        .unwrap_or_else(|| UpdateCheckState::new(self.upgrade.channel));
                    state.record_failure(&error, unix_secs());
                    let _ = write_check_state(Path::new(&self.state_dir), &state);
                }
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
        // The status face (`meshlet update`) reads this document. Only a
        // successfully launched updater gets to mark the pending update handed
        // off; a failed launch leaves it at Detected so the next round retries.
        if self.upgrade.index_url.is_some() {
            if let Some(mut state) = read_check_state(Path::new(&self.state_dir)) {
                let staged = meshlet_updater::staging_path_for(&result.binary_path);
                if state
                    .mark_downloaded(&staged.display().to_string())
                    .and_then(|_| state.mark_handed_off())
                    .is_ok()
                {
                    let _ = write_check_state(Path::new(&self.state_dir), &state);
                }
            }
        }

        tracing::info!(
            from_version = %result.from_version,
            to_version = %result.to_version,
            "update staged and updater launched; exiting for replacement"
        );
        self.update_exit
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Check the channel-tagged release index and persist the outcome for the
    /// `meshlet update` status face. Any fetch/parse failure is recorded but
    /// never turns into an update: the running binary keeps serving traffic.
    fn check_release_index(
        &self,
        index_url: &str,
        current_version: &str,
    ) -> Option<self_update::UpdatePlan> {
        let state_dir = Path::new(&self.state_dir);
        let mut state = read_check_state(state_dir)
            .unwrap_or_else(|| UpdateCheckState::new(self.upgrade.channel));
        state.channel = self.upgrade.channel;
        let decision = match self_update::fetch_release_index(index_url) {
            Ok(index) => decide_update(current_version, self.upgrade.channel, &index),
            Err(error) => {
                state.record_failure(&error, unix_secs());
                let _ = write_check_state(state_dir, &state);
                return None;
            }
        };
        state.record_decision(&decision, unix_secs());
        let _ = write_check_state(state_dir, &state);
        match decision {
            UpdateDecision::Available {
                version,
                url,
                sha256,
                signature,
            } => {
                let current = meshlet_domain::parse_build_version(current_version)?.version;
                Some(self_update::UpdatePlan {
                    current_version: current,
                    target_version: version,
                    url,
                    sha256,
                    channel: self.upgrade.channel,
                    signature,
                })
            }
            _ => None,
        }
    }
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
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
