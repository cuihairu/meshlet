//! Networking primitives group (module-split step ③): overlay IPAM, CIDR
//! conflict detection, egress path selection and peer route derivation. The
//! modules keep their original paths at the crate root through re-exports in
//! [`crate::lib`] — `meshlet_domain::ipam` etc. resolve unchanged.

pub mod cidr;
pub mod egress;
pub mod ipam;
pub mod peer_routes;
pub mod relay;
pub mod relay_set;
