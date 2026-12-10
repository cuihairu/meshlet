//! Build version identity.
//!
//! Every binary carries the same package version (`CARGO_PKG_VERSION`), so on
//! its own it cannot tell two builds apart. The build script embeds the git
//! commit and its time; [`build_version`] renders them as SemVer build metadata:
//!
//! ```text
//! 0.1.0+0692a71.20261204
//!      ^^^^^^^^ ^^^^^^^^
//!      commit   commit date (UTC)
//! ```
//!
//! Ordering (the rule the tray uses to mark a node as outdated) compares the
//! SemVer core first and the commit date second. The commit date - not the
//! build time - is used on purpose: the same commit built on two machines on
//! two different days must still compare as the same version.

use std::cmp::Ordering;
use std::sync::OnceLock;

/// Short commit id embedded by the build script (empty = no git metadata).
const BUILD_SHA: &str = env!("MESHLET_BUILD_SHA");
/// Commit time as Unix seconds, embedded by the build script (empty = none).
const BUILD_TIME: &str = env!("MESHLET_BUILD_TIME");
/// Release channel this binary was built for, embedded by the build script.
const BUILD_CHANNEL: &str = env!("MESHLET_BUILD_CHANNEL");
/// Unix seconds at which this binary was compiled (empty = not recorded).
const BUILD_EPOCH: &str = env!("MESHLET_BUILD_EPOCH");
/// The `rustc --version` line of the compiler that produced this binary.
const BUILD_RUSTC: &str = env!("MESHLET_BUILD_RUSTC");

/// When this binary was compiled, as `YYYY-MM-DD HH:MM:SS UTC`.
///
/// Distinct from the commit date in [`build_version`]: two builds of the same
/// commit are indistinguishable by commit date but not by compile time. Empty
/// when the build script could not record it.
pub fn build_time() -> Option<String> {
    let seconds: i64 = BUILD_EPOCH.trim().parse().ok()?;
    if seconds <= 0 {
        return None;
    }
    Some(format_utc(seconds))
}

/// The compiler that produced this binary (`rustc 1.100.1 (…)`), empty if unknown.
///
/// Recorded because a version string that cannot name its toolchain leaves one
/// common failure unexplained: the same source behaving differently because
/// `rustup` resolved a different channel.
pub fn build_compiler() -> &'static str {
    BUILD_RUSTC
}

/// The release channel this binary belongs to: `"stable"` or `"dev"`.
///
/// This is a build property, so it is the honest default for a host that has not
/// chosen a channel itself. A settings page that prints a hard-coded `stable`
/// while the machine runs a nightly build is not reporting a default — it is
/// reporting something false, and it hides the difference between "configured
/// stable" and "never configured at all".
///
/// The value is whatever `MESHLET_BUILD_CHANNEL` said at compile time; the build
/// script defaults it to `dev`, since an un-tagged build is not a published
/// stable artifact.
pub fn build_channel() -> &'static str {
    BUILD_CHANNEL
}

/// The version of this binary: `{package}+{commit}.{commit date}`, or the bare
/// package version when the source had no git metadata.
pub fn build_version() -> &'static str {
    static VERSION: OnceLock<String> = OnceLock::new();
    VERSION.get_or_init(|| match (BUILD_SHA, commit_date(BUILD_TIME)) {
        ("", _) => env!("CARGO_PKG_VERSION").to_string(),
        (sha, Some(date)) => format!("{}+{}.{}", env!("CARGO_PKG_VERSION"), sha, date),
        (sha, None) => format!("{}+{}", env!("CARGO_PKG_VERSION"), sha),
    })
}

/// A parsed build version: the SemVer core plus the commit date used as the
/// tie-breaker. Derives the ordering the "outdated" rule needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildOrder {
    pub version: semver::Version,
    /// Commit date as `YYYYMMDD`; `0` when the version carries no date.
    pub date: u32,
}

impl PartialOrd for BuildOrder {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for BuildOrder {
    fn cmp(&self, other: &Self) -> Ordering {
        // `semver::Version`'s own ordering includes the build metadata, and the
        // commit id sorts as text inside it (a numeric id even compares
        // differently from a hexadecimal one). The commit id only identifies a
        // build; it never says which is newer. So compare the SemVer core
        // (release + pre-release) and then the commit date, nothing else.
        core(&self.version)
            .cmp(&core(&other.version))
            .then(self.date.cmp(&other.date))
    }
}

/// The part of a SemVer version that carries an order: release + pre-release.
fn core(version: &semver::Version) -> (u64, u64, u64, &semver::Prerelease) {
    (version.major, version.minor, version.patch, &version.pre)
}

/// Parse a build version. Returns `None` for anything that is not SemVer
/// (including an empty string) so callers can show "unknown" instead of
/// guessing an order.
pub fn parse_build_version(text: &str) -> Option<BuildOrder> {
    let version = semver::Version::parse(text.trim()).ok()?;
    let date = version
        .build
        .as_str()
        .split('.')
        .rev()
        .find_map(|part| part.parse::<u32>().ok().filter(|d| *d >= 10_000_000))
        .unwrap_or(0);
    Some(BuildOrder { version, date })
}

/// `true` only when both versions parse and `version` sorts below `highest`.
/// An unparseable version is never reported as outdated - "unknown" and
/// "behind" are different facts.
pub fn is_outdated(version: &str, highest: &str) -> bool {
    match (parse_build_version(version), parse_build_version(highest)) {
        (Some(version), Some(highest)) => version < highest,
        _ => false,
    }
}

/// The highest of the given versions (by [`BuildOrder`]); unparseable entries
/// are ignored. `None` when nothing parses.
pub fn highest_version<'a>(versions: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    versions
        .into_iter()
        .filter_map(|text| parse_build_version(text).map(|order| (text, order)))
        .max_by_key(|(_, order)| order.clone())
        .map(|(text, _)| text)
}

/// Split a build version for display: `(package version, commit, commit date)`.
/// A bare version yields `None` for the last two.
pub fn split_build_version(text: &str) -> (&str, Option<&str>, Option<String>) {
    let text = text.trim();
    let Some((package, metadata)) = text.split_once('+') else {
        return (text, None, None);
    };
    let mut parts = metadata.split('.');
    let commit = parts.next().filter(|s| !s.is_empty());
    let date = parts
        .next()
        .and_then(|raw| raw.parse::<u32>().ok())
        .and_then(format_date);
    (package, commit, date)
}

/// Commit date as `YYYYMMDD`, or `None` when absent or malformed.
fn commit_date(raw: &str) -> Option<String> {
    let seconds: i64 = raw.trim().parse().ok()?;
    format_seconds(seconds)
}

/// Unix seconds (UTC) -> `YYYYMMDD`.
fn format_seconds(seconds: i64) -> Option<String> {
    if seconds < 0 {
        return None;
    }
    let days = seconds.div_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    Some(format!("{year:04}{month:02}{day:02}"))
}

/// Unix seconds (UTC) -> `YYYY-MM-DD HH:MM:SS UTC`.
///
/// The time of day is included because a compile timestamp exists precisely to
/// separate builds that share a date.
fn format_utc(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let secs_of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC")
}

/// A `YYYYMMDD` number -> `YYYY-MM-DD`.
fn format_date(value: u32) -> Option<String> {
    let text = value.to_string();
    if text.len() != 8 {
        return None;
    }
    Some(format!("{}-{}-{}", &text[0..4], &text[4..6], &text[6..8]))
}

/// Days since 1970-01-01 -> (year, month, day) in the proleptic Gregorian
/// calendar. Howard Hinnant's `civil_from_days` algorithm.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0.1.0+1111111.20261203";
    const B: &str = "0.1.0+2222222.20261204";
    const NEWER_PKG: &str = "0.1.1+3333333.20260101";

    #[test]
    fn the_package_version_outranks_the_commit_date() {
        // A "newer" commit on an older release is still the older build.
        assert!(is_outdated(B, NEWER_PKG));
        assert!(!is_outdated(NEWER_PKG, B));
    }

    #[test]
    fn a_later_commit_date_on_the_same_release_is_newer() {
        assert!(is_outdated(A, B));
        assert!(!is_outdated(B, A));
    }

    #[test]
    fn equal_versions_are_not_outdated() {
        assert!(!is_outdated(B, B));
    }

    #[test]
    fn the_same_release_without_build_metadata_sorts_below_every_identified_build() {
        assert!(is_outdated("0.1.0", A));
        assert!(!is_outdated(A, "0.1.0"));
    }

    #[test]
    fn an_unparseable_version_is_never_called_outdated() {
        assert!(!is_outdated("", B));
        assert!(!is_outdated("unknown", B));
        assert!(!is_outdated(B, "unknown"));
    }

    #[test]
    fn highest_ignores_entries_that_do_not_parse() {
        let versions = ["", A, "unknown", B, "0.1.0"];
        assert_eq!(highest_version(versions), Some(B));
        assert_eq!(highest_version(["", "unknown"]), None);
    }

    #[test]
    fn highest_takes_the_greatest_release_not_the_latest_text() {
        assert_eq!(highest_version([B, NEWER_PKG]), Some(NEWER_PKG));
    }

    #[test]
    fn the_commit_id_never_decides_the_order() {
        // `0692a71` sorts after `1111111` as text, and a purely numeric id
        // sorts below a hexadecimal one inside SemVer build metadata. Neither
        // may matter: only the commit date does.
        let later = "0.1.0+0692a71.20991231";
        let earlier = "0.1.0+1111111.20200101";
        assert_eq!(highest_version([earlier, later]), Some(later));
        assert!(is_outdated(earlier, later));
        assert!(!is_outdated(later, earlier));
        // Same release and date, different commits: the same version.
        assert!(!is_outdated(
            "0.1.0+aaaaaaa.20261204",
            "0.1.0+zzzzzzz.20261204"
        ));
    }

    #[test]
    fn a_pre_release_sorts_below_its_release() {
        assert!(is_outdated(
            "0.1.0-rc.1+1111111.20261205",
            "0.1.0+0000000.20260101"
        ));
    }

    #[test]
    fn the_commit_date_is_the_last_numeric_metadata_segment() {
        let order = parse_build_version(A).expect("parses");
        assert_eq!(order.date, 20_261_203);
        assert_eq!(parse_build_version("0.1.0+abc").map(|o| o.date), Some(0));
    }

    #[test]
    fn split_separates_release_commit_and_date() {
        assert_eq!(
            split_build_version(B),
            ("0.1.0", Some("2222222"), Some("2026-12-04".to_string()))
        );
        assert_eq!(split_build_version(" 0.1.0 "), ("0.1.0", None, None));
        assert_eq!(
            split_build_version("0.1.0+abc"),
            ("0.1.0", Some("abc"), None)
        );
    }

    #[test]
    fn unix_seconds_become_a_utc_calendar_date() {
        assert_eq!(format_seconds(0).as_deref(), Some("19700101"));
        // 2026-12-04 22:00 UTC and 2026-12-05 01:00 UTC straddle midnight UTC.
        assert_eq!(format_seconds(1_796_421_600).as_deref(), Some("20261204"));
        assert_eq!(format_seconds(1_796_432_400).as_deref(), Some("20261205"));
        // End of a leap day: 2024-02-29 23:59:59 UTC.
        assert_eq!(format_seconds(1_709_251_199).as_deref(), Some("20240229"));
        assert_eq!(format_seconds(-1), None);
    }

    #[test]
    fn the_embedded_version_always_starts_with_the_package_version() {
        let version = build_version();
        assert!(version.starts_with(env!("CARGO_PKG_VERSION")));
        // A git checkout (CI, a developer tree) must be identified.
        if BUILD_SHA.is_empty() {
            assert_eq!(version, env!("CARGO_PKG_VERSION"));
        } else {
            assert!(version.contains('+'), "unidentified build: {version}");
            assert!(parse_build_version(version).is_some());
        }
    }
}
