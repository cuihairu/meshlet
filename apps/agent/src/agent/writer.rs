//! Single data-plane writer (architecture review 2026-12-15 §3/§7.2:
//! "唯一数据面 writer").
//!
//! Historically `Agent`, the direct-link executor and `EgressManager` each
//! held their own `SystemBackend` clone and mutated the kernel independently.
//! On Windows (`WindowsNetworkBackend::apply_device_plan_sync` takes `&mut
//! self` because it caches the tunnel/adapter runtime) and under slow
//! netlink/SCM calls, an egress re-weight or a direct peer promote could
//! interleave with a multi-step plan apply / last-good rollback.
//!
//! Every kernel **mutation** now goes through [`DataPlaneWriter`]:
//! - [`DataPlaneWriter::lock`] / [`DataPlaneWriter::transaction`] require
//!   `&mut self` and hold one shared write gate for a whole logical batch
//!   (plan apply + readback + last-good rollback, or a direct promote/demote);
//! - [`DataPlaneWriter::gate`] hands the *same* gate to the egress kernel's
//!   `apply_order`, so default-route re-weighting serializes with plan/direct
//!   writes while ICMP outlet probes stay outside the lock;
//! - read-only inspection (`inspect_sync`, `handshake_ages_sync`,
//!   `diagnostics_sync`, probes) uses [`DataPlaneWriter::reader`] and never
//!   takes the write gate.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use meshlet_network::SystemBackend;

pub struct DataPlaneWriter {
    backend: SystemBackend,
    gate: Arc<Mutex<()>>,
    batches: Arc<AtomicU64>,
}

impl DataPlaneWriter {
    pub fn new(backend: SystemBackend) -> Self {
        Self {
            backend,
            gate: Arc::new(Mutex::new(())),
            batches: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Read-only backend handle for inspection / probes / diagnostics.
    /// Callers must never mutate the kernel through this handle — all writes
    /// go through [`Self::lock`] / [`Self::transaction`].
    pub fn reader(&self) -> &SystemBackend {
        &self.backend
    }

    /// Shared write gate (used by the egress kernel's `apply_order`).
    pub fn gate(&self) -> Arc<Mutex<()>> {
        Arc::clone(&self.gate)
    }

    /// Number of serialized write batches executed so far (test/diagnostics).
    #[cfg(test)]
    pub fn write_batches(&self) -> u64 {
        self.batches.load(Ordering::Relaxed)
    }

    /// Run one atomic data-plane write batch under the single writer gate.
    pub fn transaction<R>(&mut self, f: impl FnOnce(&mut SystemBackend) -> R) -> R {
        let mut guard = self.lock();
        f(&mut guard)
    }

    /// Acquire the single-writer guard for one logical batch. Requires `&mut
    /// self`: the type system itself enforces exclusive ownership of the
    /// backend, while `gate` also serializes against `GatedEgressKernel`.
    pub fn lock(&mut self) -> DataPlaneWriteGuard<'_> {
        let guard = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        self.batches.fetch_add(1, Ordering::Relaxed);
        DataPlaneWriteGuard {
            _guard: guard,
            backend: &mut self.backend,
        }
    }

    pub fn apply_direct_peer(
        &mut self,
        public_key: &str,
        allowed_ips: &[meshlet_domain::Ipv4Cidr],
        endpoint: std::net::SocketAddrV4,
        keepalive_secs: u32,
    ) -> Result<(), String> {
        self.transaction(|b| {
            b.set_direct_peer_sync(public_key, allowed_ips, endpoint, keepalive_secs)
                .map_err(|e| e.to_string())
        })
    }

    pub fn remove_direct_peer(&mut self, public_key: &str) -> Result<(), String> {
        self.transaction(|b| b.remove_peer_sync(public_key).map_err(|e| e.to_string()))
    }
}

/// RAII guard for one data-plane write batch.
pub struct DataPlaneWriteGuard<'a> {
    _guard: MutexGuard<'a, ()>,
    backend: &'a mut SystemBackend,
}

impl std::ops::Deref for DataPlaneWriteGuard<'_> {
    type Target = SystemBackend;

    fn deref(&self) -> &Self::Target {
        self.backend
    }
}

impl std::ops::DerefMut for DataPlaneWriteGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.backend
    }
}

/// Decorator that routes an [`crate::egress::EgressKernel`]'s route
/// re-weighting through the same single-writer gate as plan/direct writes.
/// Outlet readings and ICMP probes stay lock-free.
pub struct GatedEgressKernel<K: crate::egress::EgressKernel> {
    inner: K,
    gate: Arc<Mutex<()>>,
}

impl<K: crate::egress::EgressKernel> GatedEgressKernel<K> {
    pub fn new(inner: K, gate: Arc<Mutex<()>>) -> Self {
        Self { inner, gate }
    }
}

impl<K: crate::egress::EgressKernel> crate::egress::EgressKernel for GatedEgressKernel<K> {
    fn outlets(&self) -> Result<Vec<crate::egress::OutletReading>, meshlet_network::NetworkError> {
        self.inner.outlets()
    }

    fn apply_order(&self, order: &[String]) -> Result<(), meshlet_network::NetworkError> {
        let _guard = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        self.inner.apply_order(order)
    }

    fn probe(&self, interface: &str, gateway: std::net::Ipv4Addr) -> Option<u128> {
        self.inner.probe(interface, gateway)
    }

    fn freshest_handshake_age(&self) -> Result<Option<u64>, meshlet_network::NetworkError> {
        self.inner.freshest_handshake_age()
    }

    fn update_coexistence(&mut self, policy: meshlet_domain::CoexistencePolicy) {
        self.inner.update_coexistence(policy);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    #[test]
    fn transactions_are_mutually_exclusive() {
        let writer = Arc::new(Mutex::new(DataPlaneWriter::new(SystemBackend::new())));
        let active = Arc::new(AtomicU64::new(0));
        let overlapped = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let w = Arc::clone(&writer);
            let active = Arc::clone(&active);
            let overlapped = Arc::clone(&overlapped);
            handles.push(std::thread::spawn(move || {
                for _ in 0..10 {
                    w.lock().unwrap().transaction(|_| {
                        if active.fetch_add(1, Ordering::SeqCst) != 0 {
                            overlapped.store(true, Ordering::SeqCst);
                        }
                        std::thread::sleep(Duration::from_millis(1));
                        active.fetch_sub(1, Ordering::SeqCst);
                    });
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert!(!overlapped.load(Ordering::SeqCst));
        assert_eq!(writer.lock().unwrap().write_batches(), 40);
    }

    #[test]
    fn shared_gate_serializes_external_writers() {
        let writer = DataPlaneWriter::new(SystemBackend::new());
        let gate = writer.gate();
        let held = gate.lock().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let mut w = writer;
            w.transaction(|_| tx.send(()).unwrap());
            w
        });
        assert!(
            rx.recv_timeout(Duration::from_millis(30)).is_err(),
            "a writer holding the shared gate must block plan/direct writes"
        );
        drop(held);
        rx.recv_timeout(Duration::from_secs(1)).unwrap();
        let w = handle.join().unwrap();
        assert_eq!(w.write_batches(), 1);
    }
}
