//! Periodic agent self-update checks.
//!
//! The agent never replaces its own executable. It stages a verified payload,
//! writes a handoff marker, launches the short-lived updater (meshlet-cli) and
//! asks the reconcile loop to exit. The updater then stops the host, swaps the
//! binary and starts the new version.
//!
//! Architecture review 2026-12-15 §7.2: the manifest/index fetch and the
//! (potentially 300s) binary download + verification + staging run on the
//! cancellable control-plane worker ([`run_background_update`]); the reconcile
//! loop only launches the detached updater once [`CpEvent::UpdateStaged`]
//! arrives ([`Agent::finish_staged_update`]).

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio_util::sync::CancellationToken;

use crate::control_plane::UpdateJob;
use crate::self_update;
use meshlet_updater::{
    decide_update, read_check_state, write_check_state, ReleaseChannel, UpdateCheckState,
    UpdateDecision,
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
    /// Cadence gate on the reconcile thread; the actual check/download/stage
    /// runs on the cancellable control plane and never blocks `tick()`.
    pub(super) fn maybe_self_update(&mut self) {
        if !self.upgrade.enabled || self.update_exit.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        // Due on startup (never checked) or when the interval has elapsed since
        // the last attempt — the same rule `UpdateCheckState::is_due` documents
        // ("Startup performs the first check"). `unwrap_or_default()` here once
        // made `None` (never checked) *not* due, so a freshly started agent
        // never performed its first check and `last_update_check` was only ever
        // set after a check that could not happen: auto-update stayed silent
        // forever until an unrelated code path happened to set it.
        let due = self
            .last_update_check
            .map(|last| last.elapsed() >= Duration::from_secs(self.upgrade.check_interval_secs))
            .unwrap_or(true);
        if !due {
            return;
        }
        self.last_update_check = Some(Instant::now());
        self.cp.submit_update_check(UpdateJob {
            server_url: self.server_url.clone(),
            state_dir: self.state_dir.clone(),
            upgrade: self.upgrade.clone(),
            hosting: self.hosting,
        });
    }

    /// Handle a staged + verified update delivered by the control plane:
    /// launch the detached updater and ask the reconcile loop to exit.
    pub(super) fn finish_staged_update(&mut self, result: &self_update::InstallResult) {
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
}

/// Background control-plane job: check the configured release source, enforce
/// the Ed25519 signature policy, download with cooperative cancellation and
/// stage the verified payload + handoff marker. Never touches the running exe
/// and never launches the updater (that stays on the agent thread).
pub(crate) fn run_background_update(
    job: &UpdateJob,
    cancel: &CancellationToken,
) -> Result<Option<self_update::InstallResult>, String> {
    if cancel.is_cancelled() {
        return Ok(None);
    }
    let current = meshlet_domain::build_version();
    // A configured release index is the channel-aware face: the channel is
    // recorded in agent.toml and only releases of that channel are compared.
    // Without one, keep the legacy single-manifest behaviour so existing
    // installs are unaffected.
    let plan = if let Some(index_url) = job.upgrade.index_url.clone() {
        match check_release_index(
            &job.state_dir,
            job.upgrade.channel,
            &index_url,
            job.upgrade.proxy.as_deref(),
            current,
        ) {
            Some(plan) => plan,
            None => return Ok(None),
        }
    } else {
        let Ok(manifest) = self_update::fetch_manifest(&job.server_url) else {
            return Ok(None);
        };
        match self_update::plan_update(current, job.upgrade.channel, manifest) {
            Ok(self_update::UpdateCheck::Available(plan)) => plan,
            _ => return Ok(None),
        }
    };
    if cancel.is_cancelled() {
        return Ok(None);
    }
    // P0: resolve the trusted release key (config validated at startup;
    // a bad embedded key fails closed rather than skipping verification).
    let trusted_key = job.upgrade.trusted_public_key().map_err(|error| {
        tracing::warn!(error = %error, "invalid release public key; update refused");
        error.to_string()
    })?;
    let staged = self_update::stage_and_handoff_cancellable(
        &plan,
        &job.state_dir,
        job.hosting,
        trusted_key.as_ref(),
        job.upgrade.require_signature,
        job.upgrade.proxy.as_deref(),
        Some(cancel),
    );
    match staged {
        Ok(result) => Ok(Some(result)),
        Err(error) => {
            tracing::warn!(error = %error, "update staging failed; agent keeps running");
            if job.upgrade.index_url.is_some() {
                let mut state = read_check_state(Path::new(&job.state_dir))
                    .unwrap_or_else(|| UpdateCheckState::new(job.upgrade.channel));
                state.record_failure(&error, unix_secs());
                let _ = write_check_state(Path::new(&job.state_dir), &state);
            }
            Err(error)
        }
    }
}

/// Check the channel-tagged release index and persist the outcome for the
/// `meshlet update` status face. Any fetch/parse failure is recorded but
/// never turns into an update: the running binary keeps serving traffic.
fn check_release_index(
    state_dir_str: &str,
    channel: ReleaseChannel,
    index_url: &str,
    proxy: Option<&str>,
    current_version: &str,
) -> Option<self_update::UpdatePlan> {
    let state_dir = Path::new(state_dir_str);
    let mut state = read_check_state(state_dir).unwrap_or_else(|| UpdateCheckState::new(channel));
    state.channel = channel;
    let decision = match self_update::fetch_release_index(index_url, proxy) {
        Ok(index) => decide_update(current_version, channel, &index),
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
                channel,
                signature,
            })
        }
        _ => None,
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
