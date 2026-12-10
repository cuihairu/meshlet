//! Service publishing control plane (R-06): CRUD for the four publishing object kinds (PortForward / HTTP route / probe /
//! DNS record) plus agent health reporting.

mod crud;
mod device_plan;
pub(crate) mod handlers;
pub(crate) mod health;

// persistence sunk into meshlet-operations (module-split step ①)
pub(crate) use meshlet_operations::persist::publish as persist;

mod routes;
pub(crate) mod views;

// Publish object records and shared validation moved to meshlet-operations
// (module-split step ①); the module names stay importable for `super::models` /
// `super::auth` paths inside this module tree.
use meshlet_operations::{publish_auth as auth, publish_models as models};

pub use device_plan::device_publish_plan;
pub use health::{PublishHealthRequest, PublishHealthResponse};
pub use models::{
    PublishCatalog, PublishDnsRecord, PublishForward, PublishHttpRoute, PublishProbe,
};
pub use views::{
    CreatePublishDnsRecordRequest, CreatePublishForwardRequest, CreatePublishHttpRouteRequest,
    CreatePublishProbeRequest, PublishDnsRecordView, PublishForwardView, PublishHttpRouteView,
    PublishProbeView,
};

pub(crate) use routes::routes;
