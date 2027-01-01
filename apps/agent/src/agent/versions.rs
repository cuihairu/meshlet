//! Build versions of the hub and of every node, published for the local tray.
//!
//! The hub hands the versions back with every heartbeat receipt
//! ([`crate::server::HeartbeatReceipt`]). This module turns one receipt into a
//! small snapshot (`{state_dir}/versions.json`) that the tray reads over local
//! IPC - the same file-backed shape as `direct-peers.json`.
//!
//! The "outdated" rule is shared with the hub side
//! ([`meshlet_domain::is_outdated`]): the highest version among the hub, this
//! node and every peer is the baseline, and anything that sorts below it is
//! marked. A node that reported no version is never marked - "not reported" is
//! shown as such and is not the same claim as "behind".

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use meshlet_domain::{build_version, highest_version, is_outdated};
use serde::Serialize;

use crate::server::HeartbeatReceipt;

/// One node of the network and its reported build version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct NodeVersion {
    pub device_id: String,
    pub name: String,
    /// `None` = the node reported no version (an older agent, or one that has
    /// not heartbeated since the hub restarted).
    pub agent_version: Option<String>,
    /// `true` only when a reported version sorts below the highest version.
    pub outdated: bool,
}

/// The whole picture the tray shows: the hub, this node and every other node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct VersionsSnapshot {
    /// When this snapshot last changed (RFC 3339). The file is rewritten only
    /// when something in it changes, so this is not "last checked".
    pub updated_at: String,
    pub self_name: String,
    pub self_version: String,
    /// Empty = the hub reported no version (a hub older than this agent).
    pub server_version: String,
    /// The highest version among the hub, this node and every peer.
    pub latest_version: String,
    pub server_outdated: bool,
    pub self_outdated: bool,
    /// The other nodes of this network, in the hub's order (sorted by name).
    pub peers: Vec<NodeVersion>,
}

/// `{state_dir}/versions.json`.
pub fn versions_path(state_dir: &Path) -> PathBuf {
    state_dir.join("versions.json")
}

/// Build the snapshot from one heartbeat receipt.
pub fn build_snapshot(
    self_name: &str,
    updated_at: String,
    receipt: &HeartbeatReceipt,
) -> VersionsSnapshot {
    let self_version = build_version();
    let known = std::iter::once(self_version)
        .chain(std::iter::once(receipt.server_version.as_str()))
        .chain(
            receipt
                .peers
                .iter()
                .filter_map(|peer| peer.agent_version.as_deref()),
        );
    let latest_version = highest_version(known).unwrap_or(self_version).to_string();
    let peers = receipt
        .peers
        .iter()
        .map(|peer| NodeVersion {
            device_id: peer.device_id.0.clone(),
            name: peer.name.clone(),
            agent_version: peer.agent_version.clone(),
            outdated: peer
                .agent_version
                .as_deref()
                .is_some_and(|version| is_outdated(version, &latest_version)),
        })
        .collect();
    let server_outdated = is_outdated(&receipt.server_version, &latest_version);
    // This node's own version is part of the baseline, so it can only be
    // outdated when something else is strictly newer.
    let self_outdated = is_outdated(self_version, &latest_version);
    VersionsSnapshot {
        updated_at,
        self_name: self_name.to_string(),
        self_version: self_version.to_string(),
        server_version: receipt.server_version.clone(),
        server_outdated,
        latest_version,
        self_outdated,
        peers,
    }
}

/// Write the snapshot atomically (`.tmp` + rename). Returns whether the file
/// changed: an identical snapshot is not rewritten, so a steady network does
/// not touch the disk on every heartbeat. `updated_at` is excluded from the
/// comparison and refreshed only when something else changed.
pub fn write_snapshot(state_dir: &Path, snapshot: &VersionsSnapshot) -> std::io::Result<bool> {
    let path = versions_path(state_dir);
    let previous = std::fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<VersionsSnapshot>(&bytes).ok());
    if let Some(previous) = previous {
        let mut before = previous;
        let mut after = snapshot.clone();
        before.updated_at.clear();
        after.updated_at.clear();
        if before == after {
            return Ok(false);
        }
    }
    let body = serde_json::to_vec_pretty(snapshot)?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, &body)?;
    std::fs::rename(&tmp, &path)?;
    Ok(true)
}

/// Live, in-memory build-version snapshot owned by the Agent.
///
/// `Request::Versions` returns this directly instead of re-reading
/// `{state_dir}/versions.json`; the file is kept only as a cross-session
/// fallback for clients too old to speak IPC. The self version is a fact about
/// the running executable, so it is reconciled on read rather than waiting for
/// the next heartbeat receipt (which never arrives while the control plane is
/// down, i.e. precisely after an offline self-update).
#[derive(Clone, Default)]
pub struct VersionsCache(Arc<RwLock<Option<VersionsSnapshot>>>);

impl VersionsCache {
    pub fn snapshot(&self) -> Option<VersionsSnapshot> {
        self.0
            .read()
            .ok()
            .and_then(|guard| guard.clone())
            .map(reconcile_self_version)
    }

    pub(crate) fn set(&self, snapshot: VersionsSnapshot) {
        if let Ok(mut guard) = self.0.write() {
            *guard = Some(snapshot);
        }
    }
}

/// Derive the self-related fields from the version of the running binary.
///
/// `updated_at`, `server_version`, `server_outdated` and `peers` are hub data
/// and stay untouched; a stale snapshot is corrected without fabricating a
/// heartbeat time.
pub fn reconcile_self_version(mut snapshot: VersionsSnapshot) -> VersionsSnapshot {
    let self_version = build_version().to_string();
    if snapshot.self_version == self_version {
        return snapshot;
    }
    let known = std::iter::once(self_version.as_str())
        .chain(std::iter::once(snapshot.server_version.as_str()))
        .chain(
            snapshot
                .peers
                .iter()
                .filter_map(|peer| peer.agent_version.as_deref()),
        );
    snapshot.latest_version = highest_version(known)
        .unwrap_or(self_version.as_str())
        .to_string();
    snapshot.self_version = self_version;
    snapshot.self_outdated = is_outdated(&snapshot.self_version, &snapshot.latest_version);
    snapshot
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Commit dates far from any real build, so the relation to this
    /// binary's own version is never in doubt.
    const NEWER: &str = "0.1.0+2222222.20991231";
    const OLDER: &str = "0.1.0+1111111.20200101";

    fn receipt(server_version: &str, peers: &[(&str, Option<&str>)]) -> HeartbeatReceipt {
        HeartbeatReceipt {
            service_directory: None,
            netcheck_ack: None,
            server_version: server_version.to_string(),
            peers: peers
                .iter()
                .map(|(name, version)| meshlet_domain::PeerVersion {
                    device_id: meshlet_domain::DeviceId(format!("dev-{name}")),
                    name: name.to_string(),
                    agent_version: version.map(str::to_string),
                })
                .collect(),
        }
    }

    fn dir() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "meshlet-versions-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn the_highest_version_is_the_baseline_and_anything_below_it_is_marked() {
        let snapshot = build_snapshot(
            "alpha",
            "t1".into(),
            &receipt(NEWER, &[("beta", Some(OLDER)), ("gamma", Some(NEWER))]),
        );
        assert_eq!(snapshot.latest_version, NEWER);
        assert!(!snapshot.server_outdated, "the newest one is the baseline");
        assert!(
            snapshot.self_outdated,
            "this binary is older than the baseline"
        );
        assert!(
            snapshot.peers[0].outdated,
            "an older reported version is marked"
        );
        assert!(
            !snapshot.peers[1].outdated,
            "the baseline itself is not marked"
        );
    }

    #[test]
    fn a_node_that_reported_no_version_is_kept_as_none_and_never_marked() {
        let snapshot = build_snapshot(
            "alpha",
            "t1".into(),
            &receipt(NEWER, &[("beta", None), ("gamma", Some("not-a-version"))]),
        );
        assert_eq!(snapshot.peers[0].agent_version, None);
        assert!(!snapshot.peers[0].outdated);
        assert_eq!(
            snapshot.peers[1].agent_version.as_deref(),
            Some("not-a-version")
        );
        assert!(!snapshot.peers[1].outdated, "unknown is not behind");
    }

    #[test]
    fn this_node_is_marked_only_when_something_else_is_strictly_newer() {
        // Only this node's own version is known: it is the baseline.
        let alone = build_snapshot("alpha", "t1".into(), &receipt("", &[]));
        assert_eq!(alone.latest_version, build_version());
        assert!(!alone.self_outdated);
        assert_eq!(alone.server_version, "", "an older hub reports no version");
        assert!(
            !alone.server_outdated,
            "an unknown hub version is not behind"
        );

        // A hub built from the same commit is not "newer".
        let same = build_snapshot("alpha", "t1".into(), &receipt(build_version(), &[]));
        assert!(!same.self_outdated);

        // A strictly newer hub is.
        let newer = build_snapshot(
            "alpha",
            "t1".into(),
            &receipt("9.0.0+abcdef0.20991231", &[]),
        );
        assert!(newer.self_outdated);
        assert!(!newer.server_outdated);
        assert_eq!(newer.latest_version, "9.0.0+abcdef0.20991231");
    }

    #[test]
    fn the_snapshot_keeps_the_hub_order_and_this_nodes_name() {
        let snapshot = build_snapshot(
            "laptop",
            "t1".into(),
            &receipt(NEWER, &[("zeta", Some(NEWER)), ("alpha", Some(NEWER))]),
        );
        assert_eq!(snapshot.self_name, "laptop");
        assert_eq!(snapshot.self_version, build_version());
        assert_eq!(
            snapshot
                .peers
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>(),
            ["zeta", "alpha"]
        );
    }

    #[test]
    fn an_unchanged_snapshot_is_not_rewritten_and_a_changed_one_is() {
        let dir = dir();
        let peers = [("beta", Some(NEWER))];
        let first = build_snapshot("alpha", "t1".into(), &receipt(NEWER, &peers));
        assert!(
            write_snapshot(&dir, &first).unwrap(),
            "the first write creates the file"
        );

        // A later heartbeat with nothing changed: not rewritten.
        let same = build_snapshot("alpha", "t2".into(), &receipt(NEWER, &peers));
        assert!(!write_snapshot(&dir, &same).unwrap());
        let on_disk = std::fs::read_to_string(versions_path(&dir)).unwrap();
        assert!(
            on_disk.contains("t1"),
            "updated_at stays at the last real change"
        );
        assert!(
            !dir.join("versions.json.tmp").exists(),
            "no temp file is left behind"
        );

        // A peer that starts reporting a version: rewritten.
        let changed = build_snapshot(
            "alpha",
            "t3".into(),
            &receipt(NEWER, &[("beta", Some(NEWER)), ("gamma", None)]),
        );
        assert!(write_snapshot(&dir, &changed).unwrap());
        let on_disk = std::fs::read_to_string(versions_path(&dir)).unwrap();
        assert!(on_disk.contains("t3"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_snapshot_is_readable_by_its_field_names() {
        let snapshot = build_snapshot(
            "alpha",
            "t1".into(),
            &receipt(NEWER, &[("beta", Some(OLDER))]),
        );
        let json = serde_json::to_value(&snapshot).unwrap();
        for key in [
            "updated_at",
            "self_name",
            "self_version",
            "server_version",
            "latest_version",
            "server_outdated",
            "self_outdated",
            "peers",
        ] {
            assert!(json.get(key).is_some(), "missing {key}");
        }
        assert_eq!(json["peers"][0]["name"], "beta");
        assert_eq!(json["peers"][0]["outdated"], true);
    }

    #[test]
    fn cache_reconciles_self_version_without_faking_a_heartbeat() {
        // Simulate an agent that self-updated while the control plane was
        // unreachable: the last heartbeat snapshot still names the old build
        // and marks this node as outdated.
        let mut stale = build_snapshot(
            "alpha",
            "t1".into(),
            &receipt(build_version(), &[("beta", Some(OLDER))]),
        );
        stale.self_version = OLDER.into();
        stale.self_outdated = true;

        let cache = VersionsCache::default();
        assert!(cache.snapshot().is_none(), "no heartbeat yet");
        cache.set(stale.clone());
        let updated = cache.snapshot().unwrap();
        assert_eq!(updated.self_version, build_version());
        assert_eq!(updated.latest_version, build_version());
        assert!(!updated.self_outdated);
        assert_eq!(
            updated.updated_at, "t1",
            "do not fabricate a heartbeat time"
        );
        assert_eq!(updated.server_version, build_version());
        assert_eq!(updated.peers, stale.peers);
    }
}
