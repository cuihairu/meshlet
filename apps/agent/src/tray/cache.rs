//! In-memory snapshot of the latest tray status published by the agent.
//!
//! Local IPC (`Request::Status`) and MCP previously re-read
//! `{state_dir}/tray/status.json`, which is a cross-session handoff for tray
//! icons (and idempotently skips rewriting when the four semantic fields are
//! unchanged). That made an RPC answer depend on a disk file whose `updated_at`
//! could stay days old even while the agent was healthy. This cache is the
//! authoritative live source: `Agent::publish_tray` updates it
//! on every tick **before** `TraySink` writes anything, so a skipped or failed
//! file publish never makes the RPC answer stale. The file remains the
//! cross-session icon handoff and the fallback before the first publish
//! (dataplane-off mode, or an agent that has not completed a tick yet).

use std::sync::{Arc, RwLock};

use serde_json::{json, Value};

use super::sink::TrayStatus;

#[derive(Debug, Clone)]
struct CachedStatus {
    status: TrayStatus,
    updated_at: String,
}

/// Shared live status snapshot, cloned cheaply into IPC and MCP handlers.
#[derive(Debug, Clone, Default)]
pub struct StatusCache(Arc<RwLock<Option<CachedStatus>>>);

impl StatusCache {
    /// Record the status derived by this reconcile tick.
    pub fn publish(&self, status: &TrayStatus) {
        let entry = CachedStatus {
            status: status.clone(),
            updated_at: chrono::Utc::now().to_rfc3339(),
        };
        let mut guard = self.0.write().unwrap_or_else(|e| e.into_inner());
        *guard = Some(entry);
    }

    /// The status document served to local clients, or `None` before the first
    /// publish (callers then fall back to `tray/status.json`).
    ///
    /// `updated_at` is refreshed on every publish, independent of the file's
    /// idempotency check, so a consumer can tell that the agent is still live
    /// even when the state sentence has not changed.
    pub fn document(&self) -> Option<Value> {
        let guard = self.0.read().unwrap_or_else(|e| e.into_inner());
        guard.as_ref().map(|c| {
            json!({
                "state": c.status.state.accessible_name(),
                "tooltip": c.status.tooltip,
                "details": c.status.details,
                "updated_at": c.updated_at,
                "version": env!("CARGO_PKG_VERSION"),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tray::{TrayState, TrayStatus};

    #[test]
    fn empty_cache_has_no_document() {
        assert!(StatusCache::default().document().is_none());
    }

    #[test]
    fn publish_serves_live_document_without_touching_disk() {
        let cache = StatusCache::default();
        let status = TrayStatus::new(
            TrayState::Online,
            Some("cuihaitao"),
            Some(std::net::Ipv4Addr::new(10, 240, 0, 8)),
            "wg-meshlet",
        );
        cache.publish(&status);
        let doc = cache.document().expect("published status must be readable");
        assert_eq!(doc["state"], status.state.accessible_name());
        assert_eq!(doc["tooltip"], status.tooltip);
        assert_eq!(doc["version"], env!("CARGO_PKG_VERSION"));
        assert!(doc["updated_at"].as_str().is_some_and(|s| !s.is_empty()));
    }

    #[test]
    fn republish_replaces_state_and_tooltip() {
        let cache = StatusCache::default();
        let online = TrayStatus::new(TrayState::Online, Some("node"), None, "wg-meshlet");
        let offline = TrayStatus::new(TrayState::Offline, Some("node"), None, "wg-meshlet");
        cache.publish(&online);
        cache.publish(&offline);
        let doc = cache.document().unwrap();
        assert_eq!(doc["state"], offline.state.accessible_name());
        assert_eq!(doc["tooltip"], offline.tooltip);
    }
}
