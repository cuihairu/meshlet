//! Release channels (stable / dev) and the channel-scoped update decision.
//!
//! A node subscribes to exactly one channel (agent `upgrade.channel`); the remote
//! publishes one index where every release is tagged with its channel. The decision
//! rule is strict isolation: **only releases of the same channel are ever compared**
//! against the running version. Within a channel the comparison is the build
//! version: SemVer precedence with the embedded commit date as the tie-breaker,
//! so two daily builds carrying the same package version are still ordered. The
//! commit id itself is only an identifier and never affects the ordering. An
//! unparseable current version refuses to decide (fail closed): without a
//! comparable version there is no safe ordering, so no update is offered.

use meshlet_domain::BuildOrder;
use semver::Version;
use serde::{Deserialize, Serialize};

/// The channel a node subscribes to. `Stable` is the default: mesh nodes are
/// infrastructure and must not roll dev builds without an explicit opt-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseChannel {
    Stable,
    Dev,
}

impl ReleaseChannel {
    /// Every channel this build recognises. UI selectors must render this list
    /// instead of hard-coding a two-option toggle, so adding a channel to the
    /// core automatically propagates to the tray dropdown.
    pub const ALL: &'static [ReleaseChannel] = &[ReleaseChannel::Stable, ReleaseChannel::Dev];

    /// Parse a config/TOML string ("stable" / "dev"); unknown values are `None`
    /// so the caller can reject them with a validation error.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "stable" => Some(ReleaseChannel::Stable),
            "dev" => Some(ReleaseChannel::Dev),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ReleaseChannel::Stable => "stable",
            ReleaseChannel::Dev => "dev",
        }
    }
}

/// One entry of the remote release index, tagged with its channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ChannelRelease {
    pub channel: ReleaseChannel,
    /// Target OS of the payload (`"windows"` / `"linux"`). `None` = an entry
    /// that predates the field; callers treat it as "no platform preference",
    /// exactly like the pre-platform index.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// CPU architecture of the payload (`"x86_64"` / `"aarch64"`). Same
    /// `None` semantics as [`Self::platform`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// semver string ("1.2.3", prereleases allowed); unparseable entries are
    /// skipped by the decision rather than aborting the whole check.
    pub version: String,
    pub url: String,
    pub sha256: String,
    /// P0 independent release signature: base64 Ed25519 detached signature over
    /// [`crate::sign::release_signing_message`]. `#[serde(default)]` = older
    /// indexes omit it (`None`); verification policy lives in
    /// [`crate::sign::enforce_release_signature`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// The platform / architecture identifiers an index row may carry; matched
/// case-insensitively against [`target_platform`] / [`target_arch`].
/// `None` on either side never filters (an entry without platform metadata
/// stays compatible with pre-platform indexes).
fn matches_target(entry: &Option<String>, target: &str) -> bool {
    match entry.as_deref() {
        Some(value) => value.trim().eq_ignore_ascii_case(target),
        None => true,
    }
}

/// The platform key this build runs on, matching the index `platform` field.
pub fn target_platform() -> &'static str {
    if cfg!(windows) {
        "windows"
    } else {
        "linux"
    }
}

/// The architecture key this build runs on, matching the index `arch` field.
pub fn target_arch() -> &'static str {
    if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        // Unknown target: prefer nothing (an entry must opt in by matching).
        "unknown"
    }
}

/// The remote release index document (`{"releases": [...]}`). One document
/// carries both channels; isolation happens at decision time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default, utoipa::ToSchema)]
pub struct ReleaseIndex {
    #[serde(default)]
    pub releases: Vec<ChannelRelease>,
}

impl ReleaseIndex {
    /// Parse the index body; `None` = malformed JSON or wrong shape.
    pub fn parse(body: &str) -> Option<Self> {
        serde_json::from_str(body).ok()
    }

    /// Releases of one channel, parsed as build versions, highest first. The
    /// commit date embedded in the build metadata breaks ties between two
    /// daily builds of the same SemVer version; the commit id never does.
    /// Unparseable versions are dropped: one bad entry must not shadow the good
    /// ones. Rows whose `platform`/`arch` name another target (Windows row on
    /// Linux, x86_64 row on aarch64) are skipped; rows without platform
    /// metadata always qualify.
    pub fn candidates(&self, channel: ReleaseChannel) -> Vec<(BuildOrder, &ChannelRelease)> {
        let mut out: Vec<(BuildOrder, &ChannelRelease)> = self
            .releases
            .iter()
            .filter(|r| r.channel == channel)
            .filter(|r| matches_target(&r.platform, target_platform()))
            .filter(|r| matches_target(&r.arch, target_arch()))
            .filter_map(|r| meshlet_domain::parse_build_version(&r.version).map(|order| (order, r)))
            .collect();
        out.sort_by(|a, b| b.0.cmp(&a.0));
        out
    }
}

/// What the running node should do after comparing itself against the index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateDecision {
    /// Current version parses and no same-channel release is strictly higher.
    UpToDate,
    /// The highest same-channel release strictly above the current version.
    Available {
        version: Version,
        url: String,
        sha256: String,
        /// Detached Ed25519 signature carried by the release (`None` = unsigned).
        signature: Option<String>,
    },
    /// The current version (or every same-channel candidate) is not valid
    /// semver — refuse to order, refuse to update (fail closed).
    Indeterminate,
}

/// Compare the running version against the index, scoped to `current_channel`.
///
/// Equality is up-to-date even if the artifact was republished: only a newer
/// SemVer release or a newer commit date moves the decision, so a re-uploaded
/// same-version payload is a release-discipline problem, not something the
/// client silently re-pulls.
pub fn decide_update(
    current_version: &str,
    current_channel: ReleaseChannel,
    index: &ReleaseIndex,
) -> UpdateDecision {
    let current = match meshlet_domain::parse_build_version(current_version) {
        Some(order) => order,
        None => return UpdateDecision::Indeterminate,
    };
    // Candidates come highest-first, so the first strictly-greater one is the best offer.
    let best = index
        .candidates(current_channel)
        .into_iter()
        .find(|(order, _)| *order > current);
    match best {
        Some((order, release)) => UpdateDecision::Available {
            version: order.version,
            url: release.url.clone(),
            sha256: release.sha256.clone(),
            signature: release.signature.clone(),
        },
        None => UpdateDecision::UpToDate,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(channel: ReleaseChannel, version: &str) -> ChannelRelease {
        ChannelRelease {
            channel,
            platform: None,
            arch: None,
            version: version.into(),
            url: format!("https://example.invalid/{channel:?}/{version}.zip"),
            sha256: format!("sha256-{version}"),
            signature: None,
        }
    }

    fn release_for(
        channel: ReleaseChannel,
        platform: &str,
        arch: &str,
        version: &str,
    ) -> ChannelRelease {
        ChannelRelease {
            channel,
            platform: Some(platform.into()),
            arch: Some(arch.into()),
            version: version.into(),
            url: format!("https://example.invalid/{platform}-{arch}/{version}.zip"),
            sha256: format!("sha256-{platform}-{arch}-{version}"),
            signature: None,
        }
    }

    fn index(releases: Vec<ChannelRelease>) -> ReleaseIndex {
        ReleaseIndex { releases }
    }

    #[test]
    fn stable_channel_ignores_dev_releases() {
        let idx = index(vec![release(ReleaseChannel::Dev, "99.0.0")]);
        assert_eq!(
            decide_update("0.1.0", ReleaseChannel::Stable, &idx),
            UpdateDecision::UpToDate
        );
    }

    #[test]
    fn dev_channel_ignores_stable_releases() {
        let idx = index(vec![release(ReleaseChannel::Stable, "99.0.0")]);
        assert_eq!(
            decide_update("0.1.0", ReleaseChannel::Dev, &idx),
            UpdateDecision::UpToDate
        );
    }

    #[test]
    fn same_channel_newer_version_is_available_with_url_and_digest() {
        let idx = index(vec![release(ReleaseChannel::Stable, "0.2.0")]);
        match decide_update("0.1.0", ReleaseChannel::Stable, &idx) {
            UpdateDecision::Available {
                version,
                url,
                sha256,
                signature,
            } => {
                assert_eq!(version, Version::parse("0.2.0").unwrap());
                assert!(url.ends_with("0.2.0.zip"));
                assert_eq!(sha256, "sha256-0.2.0");
                assert_eq!(signature, None);
            }
            other => panic!("expected Available, got {other:?}"),
        }
    }

    #[test]
    fn highest_same_channel_wins() {
        let idx = index(vec![
            release(ReleaseChannel::Dev, "0.2.0"),
            release(ReleaseChannel::Dev, "0.3.0"),
            release(ReleaseChannel::Dev, "0.2.5"),
        ]);
        match decide_update("0.1.0", ReleaseChannel::Dev, &idx) {
            UpdateDecision::Available { version, .. } => {
                assert_eq!(version, Version::parse("0.3.0").unwrap())
            }
            other => panic!("expected Available, got {other:?}"),
        }
    }

    #[test]
    fn semver_prerelease_precedence_is_obeyed() {
        // 1.0.0-alpha.1 < 1.0.0: a prerelease node is offered the final release,
        // while a release node is not pulled back down to the prerelease.
        let idx = index(vec![release(ReleaseChannel::Stable, "1.0.0")]);
        match decide_update("1.0.0-alpha.1", ReleaseChannel::Stable, &idx) {
            UpdateDecision::Available { version, .. } => {
                assert_eq!(version, Version::parse("1.0.0").unwrap())
            }
            other => panic!("expected Available, got {other:?}"),
        }
        let pre = index(vec![release(ReleaseChannel::Dev, "1.0.0-alpha.1")]);
        assert_eq!(
            decide_update("1.0.0", ReleaseChannel::Stable, &pre),
            UpdateDecision::UpToDate
        );
    }

    #[test]
    fn equal_and_lower_versions_are_not_offered() {
        let idx = index(vec![
            release(ReleaseChannel::Stable, "0.1.0"),
            release(ReleaseChannel::Stable, "0.0.9"),
        ]);
        assert_eq!(
            decide_update("0.1.0", ReleaseChannel::Stable, &idx),
            UpdateDecision::UpToDate
        );
    }

    #[test]
    fn unparseable_current_version_is_indeterminate() {
        let idx = index(vec![release(ReleaseChannel::Stable, "0.2.0")]);
        assert_eq!(
            decide_update("not-a-version", ReleaseChannel::Stable, &idx),
            UpdateDecision::Indeterminate
        );
    }

    #[test]
    fn garbage_candidates_are_skipped_good_ones_still_win() {
        let idx = index(vec![
            release(ReleaseChannel::Dev, "banana"),
            release(ReleaseChannel::Dev, "0.2.0"),
        ]);
        match decide_update("0.1.0", ReleaseChannel::Dev, &idx) {
            UpdateDecision::Available { version, .. } => {
                assert_eq!(version, Version::parse("0.2.0").unwrap())
            }
            other => panic!("expected Available, got {other:?}"),
        }
    }

    #[test]
    fn all_candidates_unparseable_offers_nothing() {
        let idx = index(vec![release(ReleaseChannel::Stable, "banana")]);
        assert_eq!(
            decide_update("0.1.0", ReleaseChannel::Stable, &idx),
            UpdateDecision::UpToDate
        );
    }

    #[test]
    fn empty_index_is_up_to_date() {
        let idx = ReleaseIndex::default();
        assert_eq!(
            decide_update("0.1.0", ReleaseChannel::Dev, &idx),
            UpdateDecision::UpToDate
        );
    }

    #[test]
    fn channel_parse_and_serde_round_trip() {
        assert_eq!(
            ReleaseChannel::parse("stable"),
            Some(ReleaseChannel::Stable)
        );
        assert_eq!(ReleaseChannel::parse(" dev "), Some(ReleaseChannel::Dev));
        assert_eq!(ReleaseChannel::parse("beta"), None);
        assert_eq!(ReleaseChannel::parse(""), None);
        for channel in [ReleaseChannel::Stable, ReleaseChannel::Dev] {
            let json = serde_json::to_string(&channel).unwrap();
            assert_eq!(
                serde_json::from_str::<ReleaseChannel>(&json).unwrap(),
                channel
            );
        }
        assert_eq!(
            serde_json::from_str::<ReleaseChannel>("\"stable\"").unwrap(),
            ReleaseChannel::Stable
        );
    }

    #[test]
    fn index_json_round_trip_keeps_channel_tags() {
        let body = r#"{"releases":[
            {"channel":"stable","version":"1.0.0","url":"https://x/s.zip","sha256":"aa"},
            {"channel":"dev","version":"1.1.0-dev.2","url":"https://x/d.zip","sha256":"bb"}
        ]}"#;
        let idx = ReleaseIndex::parse(body).unwrap();
        assert_eq!(idx.releases.len(), 2);
        assert_eq!(idx.releases[0].channel, ReleaseChannel::Stable);
        assert_eq!(idx.releases[1].channel, ReleaseChannel::Dev);
        assert_eq!(idx.candidates(ReleaseChannel::Dev).len(), 1);
    }

    #[test]
    fn malformed_index_body_parses_to_none() {
        assert!(ReleaseIndex::parse("not json").is_none());
        assert!(ReleaseIndex::parse(r#"{"releases": "nope"}"#).is_none());
    }

    #[test]
    fn daily_builds_of_the_same_semver_are_ordered_by_commit_date() {
        let idx = index(vec![
            release(ReleaseChannel::Dev, "0.1.0+aaaaaaa.20261204"),
            release(ReleaseChannel::Dev, "0.1.0+bbbbbbb.20261205"),
        ]);
        match decide_update("0.1.0+9999999.20261204", ReleaseChannel::Dev, &idx) {
            UpdateDecision::Available { version, .. } => {
                assert_eq!(version, Version::parse("0.1.0+bbbbbbb.20261205").unwrap())
            }
            other => panic!("expected Available, got {other:?}"),
        }
        // A newer commit id alone never counts as newer: the id identifies a
        // build, it does not order one.
        let only_sha = index(vec![release(ReleaseChannel::Dev, "0.1.0+zzzzzzz")]);
        assert_eq!(
            decide_update("0.1.0+aaaaaaa", ReleaseChannel::Dev, &only_sha),
            UpdateDecision::UpToDate
        );
    }

    #[test]
    fn older_commit_date_is_not_offered_as_an_update() {
        let idx = index(vec![release(
            ReleaseChannel::Stable,
            "0.1.0+aaaaaaa.20261204",
        )]);
        assert_eq!(
            decide_update("0.1.0+bbbbbbb.20261205", ReleaseChannel::Stable, &idx),
            UpdateDecision::UpToDate
        );
    }

    #[test]
    fn rows_for_other_targets_are_invisible() {
        // A Windows payload must never be offered to this build (and vice
        // versa): staging would swap in an executable the OS cannot run.
        let other_platform = if target_platform() == "windows" {
            "linux"
        } else {
            "windows"
        };
        let idx = index(vec![release_for(
            ReleaseChannel::Dev,
            other_platform,
            target_arch(),
            "9.9.9",
        )]);
        assert_eq!(
            decide_update("0.1.0", ReleaseChannel::Dev, &idx),
            UpdateDecision::UpToDate
        );

        // Same platform, different architecture is equally invisible.
        let other_arch = if target_arch() == "x86_64" {
            "aarch64"
        } else {
            "x86_64"
        };
        let idx = index(vec![release_for(
            ReleaseChannel::Dev,
            target_platform(),
            other_arch,
            "9.9.9",
        )]);
        assert_eq!(
            decide_update("0.1.0", ReleaseChannel::Dev, &idx),
            UpdateDecision::UpToDate
        );

        // The matching target is offered.
        let idx = index(vec![release_for(
            ReleaseChannel::Dev,
            target_platform(),
            target_arch(),
            "9.9.9",
        )]);
        match decide_update("0.1.0", ReleaseChannel::Dev, &idx) {
            UpdateDecision::Available { version, .. } => {
                assert_eq!(version, Version::parse("9.9.9").unwrap())
            }
            other => panic!("expected Available, got {other:?}"),
        }
    }

    #[test]
    fn rows_without_platform_metadata_stay_compatible() {
        // Pre-platform indexes carry no platform/arch; they must keep deciding
        // exactly as before on every target.
        let idx = index(vec![release(ReleaseChannel::Dev, "9.9.9")]);
        match decide_update("0.1.0", ReleaseChannel::Dev, &idx) {
            UpdateDecision::Available { version, .. } => {
                assert_eq!(version, Version::parse("9.9.9").unwrap())
            }
            other => panic!("expected Available, got {other:?}"),
        }
    }

    #[test]
    fn platform_fields_survive_a_json_round_trip() {
        let body = r#"{"releases":[{
            "channel":"dev","platform":"windows","arch":"x86_64",
            "version":"1.0.0+aaaaaaa.20261204","url":"https://x/a.exe",
            "sha256":"aa"
        }]}"#;
        let idx = ReleaseIndex::parse(body).expect("parseable");
        assert_eq!(idx.releases[0].platform.as_deref(), Some("windows"));
        assert_eq!(idx.releases[0].arch.as_deref(), Some("x86_64"));
        let reserialized = serde_json::to_string(&idx).unwrap();
        assert!(reserialized.contains("\"platform\":\"windows\""));
        assert!(ReleaseIndex::parse(&reserialized).is_some());
        // Legacy row (no platform keys) parses and round-trips too.
        let legacy = r#"{"releases":[{
            "channel":"dev","version":"1.0.0","url":"https://x/a","sha256":"bb"
        }]}"#;
        let idx = ReleaseIndex::parse(legacy).expect("legacy parseable");
        assert_eq!(idx.releases[0].platform, None);
        assert_eq!(idx.releases[0].arch, None);
    }
}
