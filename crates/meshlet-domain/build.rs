//! Build identity: embeds the git commit the binary is built from.
//!
//! `CARGO_PKG_VERSION` alone cannot tell two builds of the same release apart
//! (every binary reports `0.1.0`), which makes "which build is running on that
//! node?" unanswerable. This script records the short commit id and the commit
//! time; the library turns them into the displayed version string.
//!
//! A source tree without git metadata (an exported tarball) yields no values
//! and the version falls back to the bare package version - which then sorts
//! below every identified build, because it is the one build we cannot place.

use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // Which release channel this binary was built for.
    //
    // The channel is a property of the *build*, not something a machine can infer
    // about itself: a binary produced by the nightly pipeline is a `dev` build
    // even on a host whose config never mentions a channel, and a binary cut from
    // a tagged release is `stable` even if the same host ran nightly yesterday.
    // CI sets `MESHLET_BUILD_CHANNEL`; local builds default to `dev`, because an
    // un-tagged local build is never a published stable artifact.
    //
    // `rerun-if-env-changed` makes the value actually re-embed when it changes,
    // instead of reusing whatever the last build cached.
    println!("cargo:rerun-if-env-changed=MESHLET_BUILD_CHANNEL");
    let channel = std::env::var("MESHLET_BUILD_CHANNEL")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| value == "stable" || value == "dev")
        .unwrap_or_else(|| "dev".to_string());
    println!("cargo:rustc-env=MESHLET_BUILD_CHANNEL={channel}");
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    watch_head(&manifest);
    let sha = git(&manifest, &["rev-parse", "--short=7", "HEAD"]);
    let time = git(&manifest, &["log", "-1", "--format=%ct", "HEAD"]);
    println!(
        "cargo:rustc-env=MESHLET_BUILD_SHA={}",
        sha.unwrap_or_default()
    );
    println!(
        "cargo:rustc-env=MESHLET_BUILD_TIME={}",
        time.unwrap_or_default()
    );
}

/// Re-run when `HEAD` moves: watch `.git/HEAD` and the branch ref it names.
/// Best effort - a path that cannot be resolved is simply not watched.
fn watch_head(manifest: &Path) {
    if let Some(head) = git_path(manifest, "HEAD") {
        println!("cargo:rerun-if-changed={}", head.display());
    }
    if let Some(branch) = git(manifest, &["symbolic-ref", "-q", "HEAD"]) {
        if let Some(reference) = git_path(manifest, branch.trim()) {
            println!("cargo:rerun-if-changed={}", reference.display());
        }
    }
}

/// A git path relative to the working directory, made absolute when needed.
fn git_path(manifest: &Path, spec: &str) -> Option<PathBuf> {
    let raw = git(manifest, &["rev-parse", "--git-path", spec])?;
    let path = PathBuf::from(raw.trim());
    let path = if path.is_absolute() {
        path
    } else {
        manifest.join(path)
    };
    path.exists().then_some(path)
}

/// Run git inside `dir` and return trimmed stdout; any failure is `None`.
fn git(dir: &Path, args: &[&str]) -> Option<String> {
    // `safe.directory=*` keeps the probe working when the checkout is owned by
    // another user (a bind mount, a sudo build); it only affects this read.
    let output = Command::new("git")
        .arg("-c")
        .arg("safe.directory=*")
        .current_dir(dir)
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}
