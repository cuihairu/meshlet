use super::backend::WindowsNetworkBackend;
use crate::{ApplyResult, NetworkError};
use std::net::Ipv4Addr;

use crate::nat::NatRule;

impl WindowsNetworkBackend {
    pub fn meshlet_nat_owners_sync(&self) -> Result<Vec<String>, NetworkError> {
        Ok(Vec::new())
    }

    /// NAT rule application (sync entry; the Linux/unsupported backends share
    /// this signature, so the server-side hub/agent wiring compiles uniformly).
    /// Fails closed — Windows hub NAT is not wired up yet, never pretending to
    /// succeed.
    pub fn apply_nat_sync(
        &self,
        _rules: &[NatRule],
        _gateway_lan_addr: Ipv4Addr,
    ) -> Result<ApplyResult, NetworkError> {
        Err(NetworkError::Unsupported(
            "NAT rule application on Windows is not yet implemented".to_string(),
        ))
    }

    pub fn remove_nat_sync(&self, _owner: &str) -> Result<ApplyResult, NetworkError> {
        Err(NetworkError::Unsupported(
            "NAT rule removal on Windows is not yet implemented".to_string(),
        ))
    }

    /// Planned-vs-kernel NAT fingerprints (same shape as the Linux backend).
    /// Windows renders no iptables state, so the set is empty — a plan that
    /// carries NAT rules therefore fails the server-side read-back visibly
    /// instead of passing silently.
    pub fn meshlet_nat_signatures_sync(&self) -> Result<Vec<String>, NetworkError> {
        Ok(Vec::new())
    }
}
