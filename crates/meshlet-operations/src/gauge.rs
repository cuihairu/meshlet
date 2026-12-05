//! Data-plane gauge types (moved here from the server's metrics module in the
//! module-split step ① — the snapshot is computed from [`crate::MeshState`] by
//! [`crate::operations::gauge_snapshot`], so the type lives with the business
//! layer; the server's metrics registry renders it at scrape time).

/// Data-plane evidence gauges, computed live from control-plane state at scrape time.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GaugeSnapshot {
    /// Online device count (judged `online` by presence).
    pub devices_online: u64,
    /// Active peer count (device state `Active`).
    pub devices_active: u64,
    /// Devices with a recent handshake (the handshake fell inside the window — data-plane tunnel evidence).
    pub devices_with_recent_handshake: u64,
    /// Time of the most recent handshake (Unix seconds; 0 = never observed).
    pub last_handshake_timestamp_seconds: i64,
    /// Interface state (1 = at least one device shows recent handshake evidence; 0 = no data-plane evidence).
    pub interface_up: u8,
    /// Alias apply status (Phase 4 not landed: always 0 = no alias mappings to apply).
    pub alias_apply_status: u64,
}
