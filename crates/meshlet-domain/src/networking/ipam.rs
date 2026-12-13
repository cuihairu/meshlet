//! Overlay IPAM ([ADR-004](../../docs/decisions/adr-004-overlay-ipam.md)):
//! the hub keeps the first usable address; clients are assigned in order, globally unique, with no reuse on exhaustion.

use crate::cidr::Ipv4Cidr;
use std::collections::HashSet;
use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IpamError {
    #[error("hub address {0} is not a usable address of {1}")]
    HubNotUsable(Ipv4Addr, Ipv4Cidr),
    #[error("address {0} is outside pool {1}")]
    OutsidePool(Ipv4Addr, Ipv4Cidr),
    #[error("address {0} already allocated or reserved")]
    AlreadyTaken(Ipv4Addr),
    #[error("pool {0} exhausted ({1} usable)")]
    Exhausted(Ipv4Cidr, u64),
}

#[derive(Debug, Clone)]
pub struct Ipam {
    pool: Ipv4Cidr,
    used: HashSet<u32>,
    /// Next candidate address (inclusive); advances in order without reusing released addresses, keeping it predictable.
    cursor: u32,
    hub: Ipv4Addr,
}

impl Ipam {
    /// Create an allocator with `hub` as the relay address (reserved, never allocated to clients).
    pub fn new(pool: Ipv4Cidr, hub: Ipv4Addr) -> Result<Self, IpamError> {
        if !pool.contains(hub) || !pool.iter_usable().any(|a| a == hub) {
            return Err(IpamError::HubNotUsable(hub, pool));
        }
        Ok(Self {
            used: HashSet::from([u32::from(hub)]),
            cursor: u32::from(pool.first_usable()),
            pool,
            hub,
        })
    }

    pub fn pool(&self) -> Ipv4Cidr {
        self.pool
    }

    pub fn hub_address(&self) -> Ipv4Addr {
        self.hub
    }

    /// Sequentially allocate the next usable address.
    pub fn allocate(&mut self) -> Result<Ipv4Addr, IpamError> {
        let last = u32::from(self.pool.last_usable());
        while self.cursor <= last {
            let candidate = self.cursor;
            self.cursor += 1;
            if self.used.insert(candidate) {
                return Ok(Ipv4Addr::from(candidate));
            }
        }
        Err(IpamError::Exhausted(
            self.pool,
            self.pool.usable_addresses(),
        ))
    }

    /// Allocate the specified address (fixed-IP scenario).
    pub fn allocate_specific(&mut self, ip: Ipv4Addr) -> Result<(), IpamError> {
        if !self.pool.contains(ip) || !self.pool.iter_usable().any(|a| a == ip) {
            return Err(IpamError::OutsidePool(ip, self.pool));
        }
        if !self.used.insert(u32::from(ip)) {
            return Err(IpamError::AlreadyTaken(ip));
        }
        Ok(())
    }

    pub fn reserve(&mut self, ip: Ipv4Addr) -> Result<(), IpamError> {
        self.allocate_specific(ip)
    }

    pub fn release(&mut self, ip: Ipv4Addr) {
        self.used.remove(&u32::from(ip));
    }

    /// Release a device's previous address when it moves to a new one
    /// (reassignment): the new address is already allocated by the caller, and
    /// only the old one becomes free again.
    ///
    /// `previous == current` (or `None`) is a no-op — releasing the address a
    /// device still holds would let it be handed to somebody else while the
    /// device keeps using it.
    pub fn release_previous(&mut self, previous: Option<Ipv4Addr>, current: Ipv4Addr) {
        if let Some(previous) = previous {
            if previous != current {
                self.release(previous);
            }
        }
    }

    pub fn is_taken(&self, ip: Ipv4Addr) -> bool {
        self.used.contains(&u32::from(ip))
    }

    pub fn allocated_count(&self) -> usize {
        self.used.len()
    }

    /// Sort by requester identity before allocating, so API, scan or recovery ordering cannot change the identity-to-address binding.
    pub fn allocate_by_identity<K>(
        &mut self,
        identities: &[K],
    ) -> Result<Vec<(K, Ipv4Addr)>, IpamError>
    where
        K: Ord + Clone,
    {
        let mut identities = identities.to_vec();
        identities.sort_unstable();
        identities
            .into_iter()
            .map(|identity| Ok((identity, self.allocate()?)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_client_gets_second_usable_address() {
        // ADR-004: hub=10.240.0.1, the first client=10.240.0.2.
        let mut ipam = Ipam::new(
            "10.240.0.0/16".parse().unwrap(),
            "10.240.0.1".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(
            ipam.allocate().unwrap(),
            "10.240.0.2".parse::<Ipv4Addr>().unwrap()
        );
        assert_eq!(
            ipam.allocate().unwrap(),
            "10.240.0.3".parse::<Ipv4Addr>().unwrap()
        );
    }

    #[test]
    fn hub_never_allocated() {
        let hub: Ipv4Addr = "10.240.0.1".parse().unwrap();
        let mut ipam = Ipam::new("10.240.0.0/24".parse().unwrap(), hub).unwrap();
        assert!(ipam.is_taken(hub));
        assert!(matches!(
            ipam.allocate_specific(hub),
            Err(IpamError::AlreadyTaken(_))
        ));
    }

    #[test]
    fn pool_snapshot_reserve_and_count_are_consistent() {
        let pool: Ipv4Cidr = "10.240.0.0/24".parse().unwrap();
        let mut ipam = Ipam::new(pool, "10.240.0.1".parse().unwrap()).unwrap();
        assert_eq!(ipam.pool(), pool);
        assert_eq!(ipam.allocated_count(), 1);
        let reserved: Ipv4Addr = "10.240.0.9".parse().unwrap();
        ipam.reserve(reserved).unwrap();
        assert_eq!(ipam.allocated_count(), 2);
        assert!(ipam.is_taken(reserved));
        ipam.release(reserved);
        assert_eq!(ipam.allocated_count(), 1);
        assert!(!ipam.is_taken(reserved));
    }

    #[test]
    fn allocation_never_duplicates() {
        let mut ipam = Ipam::new(
            "10.240.0.0/24".parse().unwrap(),
            "10.240.0.1".parse().unwrap(),
        )
        .unwrap();
        let mut seen = HashSet::new();
        for _ in 0..253 {
            let ip = ipam.allocate().unwrap();
            assert!(seen.insert(ip), "duplicate allocation: {ip}");
        }
        assert!(matches!(ipam.allocate(), Err(IpamError::Exhausted(_, 254))));
    }

    #[test]
    fn allocation_by_identity_is_independent_of_request_order() {
        let identities = ["z".to_string(), "a".to_string(), "m".to_string()];
        let reversed = identities.iter().rev().cloned().collect::<Vec<_>>();
        let forward = {
            let mut ipam = Ipam::new(
                "10.240.0.0/16".parse().unwrap(),
                "10.240.0.1".parse().unwrap(),
            )
            .unwrap();
            ipam.allocate_by_identity(&identities).unwrap()
        };
        let reverse = {
            let mut ipam = Ipam::new(
                "10.240.0.0/16".parse().unwrap(),
                "10.240.0.1".parse().unwrap(),
            )
            .unwrap();
            ipam.allocate_by_identity(&reversed).unwrap()
        };

        assert_eq!(forward, reverse);
        assert_eq!(forward.len(), identities.len());
    }

    #[test]
    fn exhaustion_reports_pool() {
        // /30: 2 usable, the hub takes 1, leaving only 1 allocatable.
        let mut ipam =
            Ipam::new("10.0.0.0/30".parse().unwrap(), "10.0.0.1".parse().unwrap()).unwrap();
        assert_eq!(
            ipam.allocate().unwrap(),
            "10.0.0.2".parse::<Ipv4Addr>().unwrap()
        );
        assert!(matches!(ipam.allocate(), Err(IpamError::Exhausted(_, 2))));
    }

    #[test]
    fn hub_must_be_usable_member_of_pool() {
        // The network address cannot be a hub.
        assert!(matches!(
            Ipam::new("10.0.0.0/24".parse().unwrap(), "10.0.0.0".parse().unwrap()),
            Err(IpamError::HubNotUsable(_, _))
        ));
        // An address outside the pool cannot be a hub.
        assert!(matches!(
            Ipam::new("10.0.0.0/24".parse().unwrap(), "10.1.0.1".parse().unwrap()),
            Err(IpamError::HubNotUsable(_, _))
        ));
    }

    #[test]
    fn specific_allocation_bounds() {
        let mut ipam =
            Ipam::new("10.0.0.0/24".parse().unwrap(), "10.0.0.1".parse().unwrap()).unwrap();
        ipam.allocate_specific("10.0.0.50".parse().unwrap())
            .unwrap();
        assert!(matches!(
            ipam.allocate_specific("10.0.0.50".parse().unwrap()),
            Err(IpamError::AlreadyTaken(_))
        ));
        assert!(matches!(
            ipam.allocate_specific("10.0.1.50".parse().unwrap()),
            Err(IpamError::OutsidePool(_, _))
        ));
        assert!(matches!(
            ipam.allocate_specific("10.0.0.0".parse().unwrap()), // network address
            Err(IpamError::OutsidePool(_, _))
        ));
        assert!(matches!(
            ipam.allocate_specific("10.0.0.255".parse().unwrap()), // broadcast address
            Err(IpamError::OutsidePool(_, _))
        ));
    }

    #[test]
    fn release_allows_specific_reuse() {
        let mut ipam = Ipam::new(
            "10.240.0.0/24".parse().unwrap(),
            "10.240.0.1".parse().unwrap(),
        )
        .unwrap();
        let a = ipam.allocate().unwrap(); // .2
        ipam.release(a);
        assert!(!ipam.is_taken(a));
        ipam.allocate_specific(a).unwrap(); // explicit reuse allowed
    }
}
