//! Update check state: when the node last checked its channel for updates, what
//! it found, and what is staged as the pending update.
//!
//! This is the "当前渠道 / 可用更新 / 上次检测时间" status face plus the trigger
//! rule (startup or interval due), kept as a small persisted document in the
//! agent state directory. Failure semantics are deliberately one-sided: a failed
//! check, download or handoff **never clears** the last known pending update and
//! never touches the running binary — the running version only ever changes
//! through the swap machinery in the crate root (backup + rollback there), so
//! "检测/下载失败回滚保留旧版" holds by construction.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use crate::channel::{ReleaseChannel, UpdateDecision};

/// Schema of the check-state document; readers refuse newer schemas so a
/// downgraded binary ignores state it cannot interpret (same rule as the marker).
pub const CHECK_STATE_SCHEMA: u32 = 1;

/// Filename of the check-state document inside the agent state directory.
pub const CHECK_STATE_FILENAME: &str = "update-check-state.json";

/// The update this node has detected and is holding until it can be applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingUpdate {
    pub channel: ReleaseChannel,
    pub version: String,
    pub url: String,
    pub sha256: String,
    /// P0 detached Ed25519 release signature (`None` = unsigned release).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Unix seconds when the check that found it ran.
    pub detected_at_secs: u64,
    /// How far the pending update has progressed.
    pub stage: PendingStage,
}

/// Lifecycle of a pending update. `HandedOff` means the swap marker was written
/// and the agent is about to exit; from there the crate-root machinery owns the
/// outcome, and the state document is cleared only after a successful apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "stage")]
pub enum PendingStage {
    Detected,
    Downloaded {
        /// Where the verified payload was staged (same dir as the target).
        staged_path: String,
    },
    HandedOff,
}

/// What the last completed check concluded (status face; no artifact fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "result")]
pub enum CheckStatus {
    UpToDate,
    UpdateAvailable { version: String },
    Failed { reason: String },
}

/// The persisted check state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckState {
    pub schema: u32,
    /// The channel this node subscribes to (status face).
    pub channel: ReleaseChannel,
    /// Unix seconds of the last completed check attempt (success or failure).
    pub last_checked_at_secs: Option<u64>,
    pub last_status: Option<CheckStatus>,
    pub pending: Option<PendingUpdate>,
}

impl UpdateCheckState {
    /// Fresh state for a node that has never checked. Startup performs the
    /// first check because [`UpdateCheckState::is_due`] is true when unchecked.
    pub fn new(channel: ReleaseChannel) -> Self {
        Self {
            schema: CHECK_STATE_SCHEMA,
            channel,
            last_checked_at_secs: None,
            last_status: None,
            pending: None,
        }
    }

    /// Trigger rule: due on startup (never checked), or when `interval_secs`
    /// have elapsed since the last attempt. `interval_secs == 0` is always due.
    pub fn is_due(&self, now_secs: u64, interval_secs: u64) -> bool {
        match self.last_checked_at_secs {
            None => true,
            Some(last) => now_secs.saturating_sub(last) >= interval_secs,
        }
    }

    /// Record the outcome of a check that ran at `now_secs`.
    ///
    /// - `UpToDate`: pending is cleared — the node already has (or passed) the
    ///   version it was waiting for, so holding it would be stale.
    /// - `Available`: pending is replaced with the new finding.
    /// - `Indeterminate`: recorded as a failed check; a pending update mid-flight
    ///   is deliberately kept (a parse problem in a later index must not erase
    ///   an update that was already verified).
    pub fn record_decision(&mut self, decision: &UpdateDecision, now_secs: u64) {
        self.last_checked_at_secs = Some(now_secs);
        match decision {
            UpdateDecision::UpToDate => {
                self.last_status = Some(CheckStatus::UpToDate);
                self.pending = None;
            }
            UpdateDecision::Available {
                version,
                url,
                sha256,
                signature,
            } => {
                self.last_status = Some(CheckStatus::UpdateAvailable {
                    version: version.to_string(),
                });
                self.pending = Some(PendingUpdate {
                    channel: self.channel,
                    version: version.to_string(),
                    url: url.clone(),
                    sha256: sha256.clone(),
                    signature: signature.clone(),
                    detected_at_secs: now_secs,
                    stage: PendingStage::Detected,
                });
            }
            UpdateDecision::Indeterminate => {
                self.last_status = Some(CheckStatus::Failed {
                    reason: "current or index version not valid semver; refusing to compare".into(),
                });
            }
        }
    }

    /// Record a failed check attempt (fetch error, index malformed, ...):
    /// status flips to `Failed`, but the pending update and the running binary
    /// are untouched — the node keeps serving the old version and retrying.
    pub fn record_failure(&mut self, reason: &str, now_secs: u64) {
        self.last_checked_at_secs = Some(now_secs);
        self.last_status = Some(CheckStatus::Failed {
            reason: reason.to_string(),
        });
    }

    /// Advance the pending update to "payload staged and verified".
    /// Errors when there is no pending update to advance.
    pub fn mark_downloaded(&mut self, staged_path: &str) -> Result<(), String> {
        let pending = self
            .pending
            .as_mut()
            .ok_or_else(|| "no pending update to mark downloaded".to_string())?;
        pending.stage = PendingStage::Downloaded {
            staged_path: staged_path.to_string(),
        };
        Ok(())
    }

    /// Advance the pending update to "swap marker written, agent about to exit".
    /// Only valid after [`UpdateCheckState::mark_downloaded`] — the handoff
    /// marker must reference a verified payload or the swap would replace the
    /// binary with garbage.
    pub fn mark_handed_off(&mut self) -> Result<(), String> {
        let pending = self
            .pending
            .as_mut()
            .ok_or_else(|| "no pending update to hand off".to_string())?;
        if !matches!(pending.stage, PendingStage::Downloaded { .. }) {
            return Err("pending update was never staged; refusing to hand off".into());
        }
        pending.stage = PendingStage::HandedOff;
        Ok(())
    }

    /// Clear the pending update after a successful apply (or an explicit cancel).
    pub fn clear_pending(&mut self) {
        self.pending = None;
    }
}

/// Pure path derivation: check-state document under the state directory.
pub fn check_state_path(state_dir: &Path) -> PathBuf {
    state_dir.join(CHECK_STATE_FILENAME)
}

/// Read the check state, failing closed: `None` = never checked, malformed, or
/// written by a newer schema — all mean "act as if nothing is known".
pub fn read_check_state(state_dir: &Path) -> Option<UpdateCheckState> {
    let bytes = std::fs::read(check_state_path(state_dir)).ok()?;
    let state: UpdateCheckState = serde_json::from_slice(&bytes).ok()?;
    if state.schema != CHECK_STATE_SCHEMA {
        return None;
    }
    Some(state)
}

/// Write the check state atomically (temp file + rename) so a crash mid-write
/// never leaves a parseable half-state.
pub fn write_check_state(state_dir: &Path, state: &UpdateCheckState) -> Result<PathBuf, String> {
    std::fs::create_dir_all(state_dir)
        .map_err(|e| format!("create state dir {}: {e}", state_dir.display()))?;
    let final_path = check_state_path(state_dir);
    let temp = final_path.with_extension("json.tmp");
    let bytes = serde_json::to_vec(state).map_err(|e| format!("serialize check state: {e}"))?;
    std::fs::write(&temp, &bytes)
        .map_err(|e| format!("write check state temp {}: {e}", temp.display()))?;
    std::fs::rename(&temp, &final_path).map_err(|e| {
        let _ = std::fs::remove_file(&temp);
        format!("install check state {}: {e}", final_path.display())
    })?;
    Ok(final_path)
}

/// Verify a downloaded payload against the index's SHA-256 hex digest.
/// A malformed expected digest (not 64 hex chars) fails the check — fail closed.
pub fn verify_sha256(payload: &[u8], expected_hex: &str) -> bool {
    use sha2::{Digest, Sha256};
    let expected = match hex_decode_64(expected_hex) {
        Some(bytes) => bytes,
        None => return false,
    };
    let digest = Sha256::digest(payload);
    digest.as_slice() == expected.as_slice()
}

/// Strict 64-char lowercase/uppercase hex → 32 bytes.
fn hex_decode_64(input: &str) -> Option<Vec<u8>> {
    if input.len() != 64 || !input.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..32)
        .map(|i| u8::from_str_radix(&input[i * 2..i * 2 + 2], 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel::{decide_update, ChannelRelease, ReleaseIndex};

    fn index_with(version: &str) -> ReleaseIndex {
        ReleaseIndex {
            releases: vec![ChannelRelease {
                channel: ReleaseChannel::Stable,
                platform: None,
                arch: None,
                version: version.into(),
                url: "https://example.invalid/agent.zip".into(),
                sha256: "aa".repeat(32),
                signature: None,
            }],
        }
    }

    fn state_with_pending(now: u64) -> UpdateCheckState {
        let mut state = UpdateCheckState::new(ReleaseChannel::Stable);
        state.record_decision(
            &decide_update("1.0.0", ReleaseChannel::Stable, &index_with("1.1.0")),
            now,
        );
        state
    }

    fn temp_root(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "meshlet-check-{tag}-{}-{}",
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
    fn never_checked_is_due_immediately() {
        let state = UpdateCheckState::new(ReleaseChannel::Dev);
        assert!(state.is_due(1_000, 3_600));
    }

    #[test]
    fn not_due_inside_interval() {
        let mut state = UpdateCheckState::new(ReleaseChannel::Stable);
        state.record_failure("fetch error", 1_000);
        assert!(!state.is_due(1_000 + 3_599, 3_600));
    }

    #[test]
    fn due_again_after_interval_elapses() {
        let mut state = UpdateCheckState::new(ReleaseChannel::Stable);
        state.record_failure("fetch error", 1_000);
        assert!(state.is_due(1_000 + 3_600, 3_600));
    }

    #[test]
    fn zero_interval_checks_every_time() {
        let mut state = UpdateCheckState::new(ReleaseChannel::Stable);
        state.record_failure("fetch error", 1_000);
        assert!(state.is_due(1_000, 0));
    }

    #[test]
    fn available_decision_sets_pending_and_status() {
        let state = state_with_pending(5_000);
        let pending = state.pending.as_ref().unwrap();
        assert_eq!(pending.version, "1.1.0");
        assert_eq!(pending.channel, ReleaseChannel::Stable);
        assert_eq!(pending.detected_at_secs, 5_000);
        assert_eq!(pending.stage, PendingStage::Detected);
        assert_eq!(
            state.last_status,
            Some(CheckStatus::UpdateAvailable {
                version: "1.1.0".into()
            })
        );
        assert_eq!(state.last_checked_at_secs, Some(5_000));
    }

    #[test]
    fn uptodate_decision_clears_stale_pending() {
        let mut state = state_with_pending(1_000);
        state.record_decision(
            &decide_update("1.1.0", ReleaseChannel::Stable, &index_with("1.1.0")),
            2_000,
        );
        assert_eq!(state.pending, None);
        assert_eq!(state.last_status, Some(CheckStatus::UpToDate));
    }

    #[test]
    fn failed_check_keeps_pending() {
        let mut state = state_with_pending(1_000);
        state.record_failure("index unreachable", 2_000);
        assert_eq!(state.pending.as_ref().unwrap().version, "1.1.0");
        assert!(matches!(
            state.last_status,
            Some(CheckStatus::Failed { .. })
        ));
    }

    #[test]
    fn indeterminate_check_keeps_pending_too() {
        let mut state = state_with_pending(1_000);
        state.record_decision(&UpdateDecision::Indeterminate, 2_000);
        assert_eq!(state.pending.as_ref().unwrap().version, "1.1.0");
        assert!(matches!(
            state.last_status,
            Some(CheckStatus::Failed { .. })
        ));
    }

    #[test]
    fn stage_progression_detected_to_downloaded_to_handed_off() {
        let mut state = state_with_pending(1_000);
        state
            .mark_downloaded("/opt/meshlet/.meshlet-agent.update")
            .unwrap();
        assert_eq!(
            state.pending.as_ref().unwrap().stage,
            PendingStage::Downloaded {
                staged_path: "/opt/meshlet/.meshlet-agent.update".into()
            }
        );
        state.mark_handed_off().unwrap();
        assert_eq!(
            state.pending.as_ref().unwrap().stage,
            PendingStage::HandedOff
        );
        state.clear_pending();
        assert_eq!(state.pending, None);
    }

    #[test]
    fn mark_downloaded_without_pending_is_an_error() {
        let mut state = UpdateCheckState::new(ReleaseChannel::Stable);
        assert!(state.mark_downloaded("/tmp/x").is_err());
    }

    #[test]
    fn handoff_before_download_is_refused() {
        let mut state = state_with_pending(1_000);
        assert!(state.mark_handed_off().is_err());
        // And the refused handoff must not have advanced the stage.
        assert_eq!(
            state.pending.as_ref().unwrap().stage,
            PendingStage::Detected
        );
    }

    #[test]
    fn check_state_round_trips_through_json() {
        let mut state = state_with_pending(1_000);
        state
            .mark_downloaded("/opt/meshlet/.meshlet-agent.update")
            .unwrap();
        let root = temp_root("roundtrip");
        write_check_state(&root, &state).unwrap();
        assert_eq!(read_check_state(&root), Some(state));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn missing_or_newer_schema_reads_as_none() {
        let root = temp_root("schema");
        assert_eq!(read_check_state(&root), None);
        let mut state = state_with_pending(1_000);
        state.schema = CHECK_STATE_SCHEMA + 1;
        write_check_state(&root, &state).unwrap();
        assert_eq!(read_check_state(&root), None);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn verify_sha256_accepts_exact_digest_and_rejects_the_rest() {
        let payload = b"meshlet agent binary bytes";
        // Computed here so the test also proves hex decode of uppercase/lowercase.
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(payload);
        let hex_lower: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let hex_upper = hex_lower.to_uppercase();
        assert!(verify_sha256(payload, &hex_lower));
        assert!(verify_sha256(payload, &hex_upper));
        assert!(!verify_sha256(payload, &"0".repeat(64)));
        assert!(!verify_sha256(payload, "tooshort"));
        assert!(!verify_sha256(payload, &"zz".repeat(32)));
    }
}
