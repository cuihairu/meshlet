//! Apply-receipt queue (non-blocking handoff to the cancellable control plane).

use meshlet_network::DevicePlan;

#[derive(Debug, Clone)]
pub(crate) struct PendingReceipt {
    pub(crate) plan: meshlet_network::DevicePlan,
    pub(crate) error: Option<String>,
}

const MAX_PENDING_RECEIPTS: usize = 16;

impl super::Agent {
    /// Hand queued receipts to the control plane without blocking `tick()`.
    /// While a batch is still in flight (e.g. the hub is stalled), receipts
    /// stay in the bounded local queue and ride a later round.
    pub(super) fn flush_pending_receipts(&mut self) {
        if self.pending_receipts.is_empty() || self.cp.receipts_busy() {
            return;
        }
        let batch: Vec<PendingReceipt> = self.pending_receipts.drain(..).collect();
        self.cp
            .submit_receipts_to(&self.server_url, &self.token, batch);
    }

    /// Requeue receipts whose background delivery failed (preserving order,
    /// newest kept when the 16-entry bound is exceeded).
    pub(super) fn requeue_receipts(&mut self, failed: Vec<PendingReceipt>) {
        for receipt in failed.into_iter().rev() {
            self.pending_receipts.push_front(receipt);
        }
        while self.pending_receipts.len() > MAX_PENDING_RECEIPTS {
            self.pending_receipts.pop_front();
        }
    }

    pub(super) fn enqueue_receipt(&mut self, plan: DevicePlan, error: Option<String>) {
        if self.pending_receipts.len() == MAX_PENDING_RECEIPTS {
            self.pending_receipts.pop_front();
        }
        self.pending_receipts
            .push_back(PendingReceipt { plan, error });
    }
}
