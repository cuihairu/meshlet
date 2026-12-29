//! `meshlet update` — manual update check and the update status face.
//!
//! Loads the channel + release-index selection from `agent.toml` `[upgrade]`
//! (flag overrides: `--channel`, `--index`), fetches the channel-tagged release
//! index, decides against this binary's version (semver, same-channel only via
//! `meshlet_updater::decide_update`), persists the check state into the agent
//! state directory (the same document the agent's periodic check maintains), and
//! prints the status face: current version, channel, last check time, available
//! update and pending update. A failed fetch never clears a known pending update.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use meshlet_config::AgentConfig;
use meshlet_updater::{
    decide_update, read_check_state, write_check_state, CheckStatus, PendingStage, ReleaseChannel,
    ReleaseIndex, UpdateCheckState, UpdateDecision,
};

use super::local_state::{config_path, state_dir};
use super::task_client::parse_flags;

pub(crate) fn cmd_update(args: &[String]) {
    let (flags, _positional) = parse_flags(args);
    let cfg = load_agent_config();
    let (channel, index_url) = match resolve_upgrade_faces(
        flags.get("channel").map(String::as_str),
        flags.get("index").map(String::as_str),
        &cfg,
    ) {
        Ok(resolved) => resolved,
        Err(error) => {
            eprintln!("error: {error}");
            std::process::exit(2);
        }
    };

    // Daily builds of one package version are distinguished by the embedded
    // commit date, so the manual check must use the full build version too.
    let current_version = meshlet_domain::build_version();
    let mut state = match read_check_state(&state_dir()) {
        Some(existing) => existing,
        None => UpdateCheckState::new(channel),
    };
    // The config may have changed since the last persisted check.
    state.channel = channel;

    let now = unix_secs();
    match fetch_index(&index_url, cfg.upgrade.proxy.as_deref()) {
        Ok(index) => {
            let decision = decide_update(current_version, channel, &index);
            state.record_decision(&decision, now);
            if let UpdateDecision::Available {
                url,
                sha256,
                signature,
                ..
            } = &decision
            {
                println!("artifact:  {url}");
                println!("sha256:    {sha256}");
                println!(
                    "signature: {}",
                    if signature.is_some() {
                        "present (Ed25519)"
                    } else {
                        "absent"
                    }
                );
            }
        }
        Err(error) => {
            state.record_failure(&error, now);
            eprintln!("meshlet update: check failed: {error}");
        }
    }
    match write_check_state(&state_dir(), &state) {
        Ok(path) => println!("state:     {}", path.display()),
        Err(error) => eprintln!("meshlet update: cannot persist check state: {error}"),
    }

    print!("{}", format_check_status(&state, current_version));
}

/// Load `agent.toml`; a missing or invalid file degrades to defaults so the
/// flags remain usable on a fresh machine (the same tolerant reading as
/// `cmd_info`).
fn load_agent_config() -> AgentConfig {
    let path = config_path();
    std::fs::read_to_string(&path)
        .ok()
        .and_then(|text| AgentConfig::from_toml(&text).ok())
        .unwrap_or_default()
}

/// Channel = `--channel` flag, else `upgrade.channel` (validated at config load);
/// index URL = `--index` flag, else `upgrade.index_url`. A missing index URL is
/// an error with the two ways to provide it.
fn resolve_upgrade_faces(
    flag_channel: Option<&str>,
    flag_index: Option<&str>,
    cfg: &AgentConfig,
) -> Result<(ReleaseChannel, String), String> {
    let channel = match flag_channel {
        Some(value) => ReleaseChannel::parse(value)
            .ok_or_else(|| format!("--channel must be \"stable\" or \"dev\", got {value:?}"))?,
        None => cfg.upgrade.channel,
    };
    let index_url = match flag_index {
        Some(value) => value.trim().to_string(),
        None => cfg.upgrade.index_url.clone().unwrap_or_default(),
    };
    if index_url.is_empty() {
        return Err(
            "no release index: pass --index <url> or set [upgrade] index_url in agent.toml"
                .to_string(),
        );
    }
    Ok((channel, index_url))
}

/// Fetch and parse the release index document. Same proxy rule as the agent's
/// own check: `[upgrade] proxy` from agent.toml first, `HTTP_PROXY`/`HTTPS_PROXY`
/// env as the fallback.
fn fetch_index(url: &str, proxy: Option<&str>) -> Result<ReleaseIndex, String> {
    let mut builder = ureq::AgentBuilder::new()
        .try_proxy_from_env(proxy.is_none())
        .timeout_connect(Duration::from_secs(10))
        .timeout(Duration::from_secs(30));
    if let Some(proxy_url) = proxy {
        let parsed = ureq::Proxy::new(proxy_url)
            .map_err(|e| format!("invalid update proxy {proxy_url:?}: {e}"))?;
        builder = builder.proxy(parsed);
    }
    let body = builder
        .build()
        .get(url)
        .call()
        .map_err(|e| format!("fetch release index: {e}"))?
        .into_string()
        .map_err(|e| format!("read release index: {e}"))?;
    ReleaseIndex::parse(&body)
        .ok_or_else(|| "release index body is not a valid index document".to_string())
}

/// The status face: channel, version, last check, outcome, pending update.
fn format_check_status(state: &UpdateCheckState, current_version: &str) -> String {
    let mut out = String::new();
    out.push_str(&format!("channel:    {}\n", state.channel.as_str()));
    out.push_str(&format!("version:    {current_version}\n"));
    match state.last_checked_at_secs {
        Some(secs) => out.push_str(&format!(
            "last check: {} ({secs}s unix)\n",
            format_utc(secs)
        )),
        None => out.push_str("last check: never\n"),
    }
    match &state.last_status {
        Some(CheckStatus::UpToDate) => out.push_str("update:     up to date\n"),
        Some(CheckStatus::UpdateAvailable { version }) => {
            out.push_str(&format!("update:     available {version}\n"))
        }
        Some(CheckStatus::Failed { reason }) => {
            out.push_str(&format!("update:     last check failed ({reason})\n"))
        }
        None => out.push_str("update:     unknown\n"),
    }
    match &state.pending {
        Some(pending) => {
            let stage = match &pending.stage {
                PendingStage::Detected => "detected",
                PendingStage::Downloaded { .. } => "downloaded",
                PendingStage::HandedOff => "handed off",
            };
            out.push_str(&format!(
                "pending:    {} {} ({stage})\n",
                pending.channel.as_str(),
                pending.version
            ));
        }
        None => out.push_str("pending:    none\n"),
    }
    out
}

/// Format unix seconds as `YYYY-MM-DD HH:MM:SS UTC` (civil-from-days algorithm;
/// the CLI carries no chrono dependency).
fn format_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (hour, minute, second) = (rem / 3_600, (rem % 3_600) / 60, rem % 60);
    // Howard Hinnant's civil_from_days: valid for the whole u64 unix range we see.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {hour:02}:{minute:02}:{second:02} UTC")
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshlet_updater::PendingUpdate;

    fn config_with(upgrade_toml: &str) -> AgentConfig {
        AgentConfig::from_toml(upgrade_toml).unwrap()
    }

    #[test]
    fn flags_override_config_faces() {
        let cfg = config_with(
            "[upgrade]\nchannel = \"stable\"\nindex_url = \"https://cfg.invalid/index.json\"",
        );
        let (channel, url) =
            resolve_upgrade_faces(Some("dev"), Some("https://flag.invalid/index.json"), &cfg)
                .unwrap();
        assert_eq!(channel, ReleaseChannel::Dev);
        assert_eq!(url, "https://flag.invalid/index.json");
    }

    #[test]
    fn config_faces_are_used_when_flags_absent() {
        let cfg = config_with(
            "[upgrade]\nchannel = \"dev\"\nindex_url = \"https://cfg.invalid/index.json\"",
        );
        let (channel, url) = resolve_upgrade_faces(None, None, &cfg).unwrap();
        assert_eq!(channel, ReleaseChannel::Dev);
        assert_eq!(url, "https://cfg.invalid/index.json");
    }

    #[test]
    fn missing_index_url_names_both_remediations() {
        let cfg = AgentConfig::default();
        let err = resolve_upgrade_faces(None, None, &cfg).unwrap_err();
        assert!(err.contains("--index"));
        assert!(err.contains("index_url"));
    }

    #[test]
    fn bad_flag_channel_is_rejected() {
        let cfg = AgentConfig::default();
        let err = resolve_upgrade_faces(Some("beta"), Some("https://x.invalid/i.json"), &cfg)
            .unwrap_err();
        assert!(err.contains("--channel"));
    }

    #[test]
    fn status_face_never_checked_shows_unknown_update() {
        let state = UpdateCheckState::new(ReleaseChannel::Stable);
        let text = format_check_status(&state, "0.1.0");
        assert!(text.contains("channel:    stable"));
        assert!(text.contains("version:    0.1.0"));
        assert!(text.contains("last check: never"));
        assert!(text.contains("update:     unknown"));
        assert!(text.contains("pending:    none"));
    }

    #[test]
    fn status_face_after_available_check_shows_pending() {
        let mut state = UpdateCheckState::new(ReleaseChannel::Dev);
        state.record_decision(
            &UpdateDecision::Available {
                version: semver::Version::parse("0.9.0").unwrap(),
                url: "https://x.invalid/a.zip".into(),
                sha256: "ab".repeat(32),
                signature: None,
            },
            1_764_000_000,
        );
        let text = format_check_status(&state, "0.8.0");
        assert!(text.contains("update:     available 0.9.0"));
        assert!(text.contains("pending:    dev 0.9.0 (detected)"));
        assert!(text.contains("last check: "));
        assert!(!text.contains("never"));
    }

    #[test]
    fn status_face_failed_check_keeps_pending_visible() {
        // The operator-visible consequence of "failure keeps old version": the
        // pending update survives a failed check and is still shown.
        let mut state = UpdateCheckState::new(ReleaseChannel::Stable);
        state.record_decision(
            &UpdateDecision::Available {
                version: semver::Version::parse("0.9.0").unwrap(),
                url: "https://x.invalid/a.zip".into(),
                sha256: "ab".repeat(32),
                signature: None,
            },
            1_764_000_000,
        );
        state
            .mark_downloaded("/opt/meshlet/.meshlet-agent.update")
            .unwrap();
        state.record_failure("index unreachable", 1_764_000_600);
        let text = format_check_status(&state, "0.8.0");
        assert!(text.contains("update:     last check failed"));
        assert!(text.contains("pending:    stable 0.9.0 (downloaded)"));
    }

    #[test]
    fn utc_formatter_matches_known_timestamps() {
        assert_eq!(format_utc(0), "1970-01-01 00:00:00 UTC");
        // 2026-12-05T00:00:00Z
        assert_eq!(format_utc(1_796_428_800), "2026-12-05 00:00:00 UTC");
        // Leap-year day: 2024-02-29T12:34:56Z
        assert_eq!(format_utc(1_709_210_096), "2024-02-29 12:34:56 UTC");
    }

    #[test]
    fn pending_update_status_survives_json_round_trip_with_stage() {
        let mut state = UpdateCheckState::new(ReleaseChannel::Stable);
        state.record_decision(
            &UpdateDecision::Available {
                version: semver::Version::parse("1.1.0").unwrap(),
                url: "https://x.invalid/a.zip".into(),
                sha256: "ab".repeat(32),
                signature: None,
            },
            1_000,
        );
        state.mark_downloaded("/tmp/.meshlet-agent.update").unwrap();
        let json = serde_json::to_string(&state).unwrap();
        let back: UpdateCheckState = serde_json::from_str(&json).unwrap();
        assert_eq!(
            back.pending,
            Some(PendingUpdate {
                channel: ReleaseChannel::Stable,
                version: "1.1.0".into(),
                url: "https://x.invalid/a.zip".into(),
                sha256: "ab".repeat(32),
                signature: None,
                detected_at_secs: 1_000,
                stage: PendingStage::Downloaded {
                    staged_path: "/tmp/.meshlet-agent.update".into()
                },
            })
        );
    }
}
