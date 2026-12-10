//! HTTP routing handlers, grouped by resource family (a private module; the public API is gathered at the crate root).
//! Each handler carries its own `State`/`WriteUser`/`CsrfHeader` extractors and the `crate::persist` mutual-exclusion discipline (mutate + persist
//! inside one critical section: no persist, no proceed).

pub(crate) mod bootstrap_tokens;
pub(crate) mod devices;
pub(crate) mod enroll;
pub(crate) mod host_forwards;
pub(crate) mod invites;
pub(crate) mod networks;
pub(crate) mod registrations;
pub(crate) mod routes;
pub(crate) mod status;

pub(crate) use bootstrap_tokens::*;
pub(crate) use devices::*;
pub(crate) use enroll::*;
pub(crate) use host_forwards::*;
pub(crate) use invites::*;
pub(crate) use networks::*;
pub(crate) use registrations::*;
pub(crate) use routes::*;
pub(crate) use status::*;
