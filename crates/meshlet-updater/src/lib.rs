//! Self-update handoff between the running agent and a short-lived updater process.
//!
//! The agent must never overwrite its own executable in place: on Windows a running
//! `.exe` is locked, and on POSIX an in-place write of a mapped binary is unsafe.
//! Instead the agent stages the verified payload next to the target (same directory ⇒
//! atomic `rename` cannot cross a filesystem boundary), writes a small handoff marker,
//! and exits gracefully. A separate updater process then consumes the marker:
//!
//! 1. wait until the agent PID is gone (or stop its supervisor service),
//! 2. atomically swap `staging → target` with a `.previous` backup,
//! 3. let the supervisor start the new binary,
//! 4. clear the marker.
//!
//! Everything in this crate is filesystem- and trait-driven so the whole decision
//! chain is unit-testable without spawning processes or touching a service manager.
//! OS-specific `ServiceControl` implementations live in the CLI, the only binary
//! that actually performs the swap.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub mod channel;
pub mod check;
pub mod sign;

pub use channel::{decide_update, ChannelRelease, ReleaseChannel, ReleaseIndex, UpdateDecision};
pub use check::{
    check_state_path, read_check_state, verify_sha256, write_check_state, CheckStatus,
    PendingStage, PendingUpdate, UpdateCheckState, CHECK_STATE_FILENAME, CHECK_STATE_SCHEMA,
};
pub use sign::{
    enforce_release_signature, release_signing_message, validate_signature_encoding,
    verify_detached, verify_release_signature, ReleasePublicKey, ReleaseSigningKey, SignError,
    SignatureAssurance, EMBEDDED_RELEASE_PUBLIC_KEY_HEX, RELEASE_SIGNATURE_DOMAIN,
};

/// Marker schema version. Bump when fields change incompatibly; readers must
/// refuse markers with a newer schema so a rolled-back agent never applies an
/// update it cannot interpret.
pub const MARKER_SCHEMA: u32 = 1;

/// Filename of the handoff marker inside the agent state directory.
pub const MARKER_FILENAME: &str = "restart-requested.json";

/// How the agent was hosted; decides how the updater stops/starts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Hosting {
    /// Plain process (HKCU Run / manual). Updater spawns the new binary detached.
    User,
    /// Windows Service Control Manager service (`sc stop/start`).
    WindowsService,
    /// Linux systemd unit (`systemctl stop/start`).
    Systemd,
}

impl Hosting {
    /// Service name used by the platform service manager, if any.
    pub fn service_name(self) -> Option<&'static str> {
        match self {
            Hosting::User => None,
            Hosting::WindowsService => Some("MeshletAgent"),
            Hosting::Systemd => Some("meshlet-agent"),
        }
    }
}

/// The handoff record written by the agent before it exits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateMarker {
    pub schema: u32,
    pub from_version: String,
    pub to_version: String,
    /// Absolute path of the executable to replace.
    pub target_path: PathBuf,
    /// Absolute path of the staged, SHA-256-verified payload (same dir as target).
    pub staging_path: PathBuf,
    /// PID of the agent that requested the update; updater waits for it to exit.
    pub agent_pid: u32,
    /// How the agent was hosted (drives service stop/start).
    pub hosting: Hosting,
    /// Unix seconds when the marker was written (diagnostics only).
    pub created_at: u64,
}

/// Pure path derivation: marker file under the state directory.
pub fn marker_path(state_dir: &Path) -> PathBuf {
    state_dir.join(MARKER_FILENAME)
}

/// Pure path derivation: staged payload lives next to the target so the final
/// `rename` stays on one filesystem. The leading dot hides it from directory
/// listings and matches the existing `install_binary` convention.
pub fn staging_path_for(target: &Path) -> PathBuf {
    let name = target
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("meshlet-agent");
    target.with_file_name(format!(".{name}.update"))
}

/// Pure path derivation: backup of the currently installed binary.
pub fn backup_path_for(target: &Path) -> PathBuf {
    let name = target
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("meshlet-agent");
    target.with_file_name(format!("{name}.previous"))
}

/// Read a marker, failing closed. `None` means "no pending update" — a missing
/// file is normal. Malformed / too-new markers are treated as no update rather
/// than acted upon, so a half-written or downgraded marker can never trigger a
/// replacement.
pub fn read_marker(state_dir: &Path) -> Option<UpdateMarker> {
    let bytes = std::fs::read(marker_path(state_dir)).ok()?;
    let marker: UpdateMarker = serde_json::from_slice(&bytes).ok()?;
    if marker.schema != MARKER_SCHEMA {
        return None;
    }
    if marker.staging_path.as_os_str().is_empty() || marker.target_path.as_os_str().is_empty() {
        return None;
    }
    Some(marker)
}

/// Write a marker atomically (temp file + rename) so a crash mid-write never
/// leaves a parseable half-marker.
pub fn write_marker(state_dir: &Path, marker: &UpdateMarker) -> Result<PathBuf, String> {
    std::fs::create_dir_all(state_dir)
        .map_err(|e| format!("create state dir {}: {e}", state_dir.display()))?;
    let final_path = marker_path(state_dir);
    let temp = final_path.with_extension("json.tmp");
    let bytes = serde_json::to_vec(marker).map_err(|e| format!("serialize marker: {e}"))?;
    std::fs::write(&temp, &bytes)
        .map_err(|e| format!("write marker temp {}: {e}", temp.display()))?;
    std::fs::rename(&temp, &final_path).map_err(|e| {
        let _ = std::fs::remove_file(&temp);
        format!("install marker {}: {e}", final_path.display())
    })?;
    Ok(final_path)
}

/// Remove the marker after a successful update. A missing marker is success.
pub fn clear_marker(state_dir: &Path) -> Result<(), String> {
    match std::fs::remove_file(marker_path(state_dir)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("clear marker: {e}")),
    }
}

/// Validated replacement plan derived from a marker. Pure: no filesystem writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplacementPlan {
    pub target: PathBuf,
    pub staging: PathBuf,
    pub backup: PathBuf,
    pub from_version: String,
    pub to_version: String,
}

/// Validate a marker into a replacement plan. Rejects a staging path that is not
/// alongside the target (rename could silently cross filesystems or clobber the
/// wrong file) and a marker whose staging file is missing.
pub fn plan_replacement(marker: &UpdateMarker) -> Result<ReplacementPlan, String> {
    if marker.to_version == marker.from_version {
        return Err("update versions are identical".to_string());
    }
    let staging = marker.staging_path.clone();
    let target = marker.target_path.clone();
    let expected = staging_path_for(&target);
    if staging != expected {
        return Err(format!(
            "staging {} is not the expected {} (refusing cross-directory swap)",
            staging.display(),
            expected.display()
        ));
    }
    if !staging.is_file() {
        return Err(format!("staged payload missing: {}", staging.display()));
    }
    Ok(ReplacementPlan {
        backup: backup_path_for(&target),
        target,
        staging,
        from_version: marker.from_version.clone(),
        to_version: marker.to_version.clone(),
    })
}

/// Apply a validated plan atomically: back up the current binary, rename the
/// staged payload into place, and roll back from the backup if the rename fails.
/// Returns the backup path so callers can diagnose / retain it.
pub fn apply_replacement(plan: &ReplacementPlan) -> Result<PathBuf, String> {
    // Remove a stale backup from an earlier update so its presence always means
    // "this is the binary that was running before the current swap".
    if plan.backup.exists() {
        std::fs::remove_file(&plan.backup)
            .map_err(|e| format!("remove stale backup {}: {e}", plan.backup.display()))?;
    }
    if plan.target.exists() {
        std::fs::copy(&plan.target, &plan.backup).map_err(|e| {
            format!(
                "back up {} to {}: {e}",
                plan.target.display(),
                plan.backup.display()
            )
        })?;
    }
    match std::fs::rename(&plan.staging, &plan.target) {
        Ok(()) => Ok(plan.backup.clone()),
        Err(e) => {
            // Best-effort rollback: restore the pre-update binary if we copied
            // a backup but the swap failed halfway.
            if plan.backup.exists() && !plan.target.exists() {
                let _ = std::fs::copy(&plan.backup, &plan.target);
            }
            Err(format!(
                "replace {} from {}: {e}",
                plan.target.display(),
                plan.staging.display()
            ))
        }
    }
}

/// One orchestration step, recorded so tests can assert the exact call order
/// without a real service manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateStep {
    WaitedForExit,
    ServiceStopped(String),
    Replaced { from: String, to: String },
    ServiceStarted(String),
    UserSpawned(String),
    MarkerCleared,
}

/// Abstraction over the platform service manager. The CLI provides the real
/// implementation (`sc.exe` / `systemctl` / detached spawn); tests use a fake.
pub trait ServiceControl {
    /// Stop the hosting service/process so its executable is unlocked.
    fn stop(&self, name: &str) -> Result<(), String>;
    /// Start the hosting service/process so the new binary runs.
    fn start(&self, name: &str) -> Result<(), String>;
    /// Launch a plain (non-service) binary after replacement, e.g. a user-agent
    /// that was started from HKCU Run / a shell and has no supervisor to respawn it.
    fn spawn_user(&self, binary: &Path) -> Result<(), String>;
}

/// Drive the full handoff. `agent_alive` is polled first; when it reports the
/// agent is gone the service is stopped (if hosted), the binary swapped, the
/// service started again, and the marker cleared. Any failure stops the chain
/// and leaves the marker in place for a later retry.
///
/// The polling/timeout policy is the caller's responsibility: pass a closure
/// that already enforces the deadline and returns `true` if it gave up. This
/// keeps the function free of clocks and sleeps, hence trivially testable.
pub fn orchestrate<F>(
    state_dir: &Path,
    marker: &UpdateMarker,
    controller: &dyn ServiceControl,
    mut agent_alive: F,
) -> Result<Vec<UpdateStep>, String>
where
    F: FnMut() -> bool,
{
    let mut steps = Vec::new();
    if agent_alive() {
        return Err("agent still running; refusing to replace its binary".to_string());
    }
    steps.push(UpdateStep::WaitedForExit);

    if let Some(name) = marker.hosting.service_name() {
        controller
            .stop(name)
            .map_err(|e| format!("stop {name}: {e}"))?;
        steps.push(UpdateStep::ServiceStopped(name.to_string()));
    }

    let plan = plan_replacement(marker)?;
    apply_replacement(&plan)?;
    steps.push(UpdateStep::Replaced {
        from: plan.from_version.clone(),
        to: plan.to_version.clone(),
    });

    if let Some(name) = marker.hosting.service_name() {
        controller
            .start(name)
            .map_err(|e| format!("start {name}: {e}"))?;
        steps.push(UpdateStep::ServiceStarted(name.to_string()));
    } else {
        // Plain process: no supervisor will respawn it, so the updater starts
        // the new binary itself (detached) to keep the node online.
        controller
            .spawn_user(&plan.target)
            .map_err(|e| format!("spawn user binary: {e}"))?;
        steps.push(UpdateStep::UserSpawned(plan.target.display().to_string()));
    }

    clear_marker(state_dir).map_err(|e| format!("clear marker after success: {e}"))?;
    steps.push(UpdateStep::MarkerCleared);
    Ok(steps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn marker_with(root: &Path, hosting: Hosting) -> (UpdateMarker, PathBuf) {
        let target = root.join("meshlet-agent");
        let staging = staging_path_for(&target);
        std::fs::write(&target, b"old").unwrap();
        std::fs::write(&staging, b"new").unwrap();
        (
            UpdateMarker {
                schema: MARKER_SCHEMA,
                from_version: "0.1.0".into(),
                to_version: "0.2.0".into(),
                target_path: target,
                staging_path: staging,
                agent_pid: 4242,
                hosting,
                created_at: 1_700_000_000,
            },
            root.to_path_buf(),
        )
    }

    struct FakeController {
        calls: Arc<Mutex<Vec<String>>>,
        fail_start: bool,
    }
    impl ServiceControl for FakeController {
        fn stop(&self, name: &str) -> Result<(), String> {
            self.calls.lock().unwrap().push(format!("stop:{name}"));
            Ok(())
        }
        fn start(&self, name: &str) -> Result<(), String> {
            self.calls.lock().unwrap().push(format!("start:{name}"));
            if self.fail_start {
                return Err("start failed".into());
            }
            Ok(())
        }
        fn spawn_user(&self, binary: &Path) -> Result<(), String> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("spawn:{}", binary.display()));
            Ok(())
        }
    }

    fn temp_root(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "meshlet-updater-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn marker_round_trips_and_rejects_newer_schema() {
        let root = temp_root("marker");
        let (marker, _) = marker_with(&root, Hosting::WindowsService);
        write_marker(&root, &marker).unwrap();
        assert_eq!(read_marker(&root), Some(marker.clone()));
        let mut newer = marker.clone();
        newer.schema = MARKER_SCHEMA + 1;
        write_marker(&root, &newer).unwrap();
        assert_eq!(read_marker(&root), None);
        clear_marker(&root).unwrap();
        assert_eq!(read_marker(&root), None);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn clear_marker_is_idempotent() {
        let root = temp_root("clear");
        assert!(clear_marker(&root).is_ok());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn plan_rejects_wrong_staging_directory() {
        let root = temp_root("plan");
        let (mut marker, _) = marker_with(&root, Hosting::User);
        marker.staging_path = root.join("elsewhere");
        std::fs::write(&marker.staging_path, b"new").unwrap();
        assert!(plan_replacement(&marker).is_err());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn apply_replacement_swaps_with_backup() {
        let root = temp_root("swap");
        let (marker, _) = marker_with(&root, Hosting::User);
        let plan = plan_replacement(&marker).unwrap();
        let backup = apply_replacement(&plan).unwrap();
        assert_eq!(std::fs::read(&plan.target).unwrap(), b"new");
        assert_eq!(std::fs::read(backup).unwrap(), b"old");
        assert!(!plan.staging.exists());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn orchestrate_service_order_is_stop_replace_start_clear() {
        let root = temp_root("orch-svc");
        let (marker, _) = marker_with(&root, Hosting::WindowsService);
        let state_dir = root.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        write_marker(&state_dir, &marker).unwrap();

        let calls = Arc::new(Mutex::new(Vec::new()));
        let controller = FakeController {
            calls: calls.clone(),
            fail_start: false,
        };
        let steps = orchestrate(&state_dir, &marker, &controller, || false).unwrap();
        assert!(!marker_path(&state_dir).exists());
        assert_eq!(
            calls.lock().unwrap().as_slice(),
            ["stop:MeshletAgent", "start:MeshletAgent"]
        );
        assert_eq!(std::fs::read(&marker.target_path).unwrap(), b"new");
        assert_eq!(
            steps,
            vec![
                UpdateStep::WaitedForExit,
                UpdateStep::ServiceStopped("MeshletAgent".into()),
                UpdateStep::Replaced {
                    from: "0.1.0".into(),
                    to: "0.2.0".into()
                },
                UpdateStep::ServiceStarted("MeshletAgent".into()),
                UpdateStep::MarkerCleared,
            ]
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn orchestrate_user_hosting_does_not_touch_service() {
        let root = temp_root("orch-user");
        let (marker, _) = marker_with(&root, Hosting::User);
        let state_dir = root.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        write_marker(&state_dir, &marker).unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let controller = FakeController {
            calls: calls.clone(),
            fail_start: false,
        };
        let steps = orchestrate(&state_dir, &marker, &controller, || false).unwrap();
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1, "user hosting spawns the new binary");
        assert!(calls[0].starts_with("spawn:"));
        assert!(steps
            .iter()
            .any(|s| matches!(s, UpdateStep::UserSpawned(_))));
        assert!(!steps
            .iter()
            .any(|s| matches!(s, UpdateStep::ServiceStarted(_))));
        drop(calls);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn orchestrate_refuses_while_agent_alive() {
        let root = temp_root("orch-alive");
        let (marker, _) = marker_with(&root, Hosting::User);
        let state_dir = root.join("state");
        let controller = FakeController {
            calls: Arc::new(Mutex::new(Vec::new())),
            fail_start: false,
        };
        let err = orchestrate(&state_dir, &marker, &controller, || true).unwrap_err();
        assert!(err.contains("still running"));
        assert_eq!(std::fs::read(&marker.target_path).unwrap(), b"old");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn orchestrate_failed_start_leaves_marker() {
        let root = temp_root("orch-fail");
        let (marker, _) = marker_with(&root, Hosting::WindowsService);
        let state_dir = root.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        write_marker(&state_dir, &marker).unwrap();
        let controller = FakeController {
            calls: Arc::new(Mutex::new(Vec::new())),
            fail_start: true,
        };
        assert!(orchestrate(&state_dir, &marker, &controller, || false).is_err());
        assert!(marker_path(&state_dir).exists());
        // Binary was already replaced; marker remains so a retry can be attempted.
        assert_eq!(std::fs::read(&marker.target_path).unwrap(), b"new");
        let _ = std::fs::remove_dir_all(root);
    }
}
