//! meshlet-api-types: shared DTOs and the error contract of the management API.
//!
//! Contract sources: [api-contract](../../docs/architecture/api-contract.md),
//! [openapi.yaml](../../docs/public/api/openapi.yaml). The error structure stays in lockstep with the OpenAPI `Error` schema.

use serde::{Deserialize, Serialize};

pub mod tray;

pub use tray::{
    CommandEntry, ConfigView, DirectPeerView, HostInfoSnapshotView, HostInfoView, NodeVersion,
    PeerRow, PeersReport, PublishedServiceView, ServicePublishView, SshSyncStatusView,
    StatusDetailView, StatusReport, StatusSource, StatusTier, VersionsSnapshot,
};

/// Unified error codes (§13.7, openapi.yaml `Error.error.code`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum ErrorCode {
    Unauthorized,
    Forbidden,
    NotFound,
    Conflict,
    ValidationFailed,
    TooManyRequests,
    ApplyFailed,
    BackupNotConfigured,
    DataplaneNotConfigured,
    Internal,
}

/// Unified error response: `{"error": {"code": "...", "message": "...", "details": {}}}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ErrorResponse {
    pub error: ErrorBody,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ErrorBody {
    pub code: ErrorCode,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    // A free-form object: the field carries endpoint-specific detail whose shape
    // varies, so claiming anything narrower would be untrue.
    #[cfg_attr(feature = "openapi", schema(value_type = Object))]
    pub details: Option<serde_json::Value>,
}

impl ErrorResponse {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            error: ErrorBody {
                code,
                message: message.into(),
                details: None,
            },
        }
    }

    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.error.details = Some(details);
        self
    }
}

/// Pagination envelope (§13.7: pagination for list endpoints).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub total: u64,
}

/// Config-mutating responses must carry the revision and its apply status (§13.7, ADR-009).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionRef {
    pub revision_id: String,
    pub apply_status: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn too_many_requests_code_serializes_snake_case() {
        let e = ErrorResponse::new(ErrorCode::TooManyRequests, "login rate limit exceeded");
        let json = serde_json::to_value(&e).unwrap();
        assert_eq!(json["error"]["code"], "too_many_requests");
        let parsed: ErrorResponse = serde_json::from_value(json).unwrap();
        assert_eq!(parsed, e);
    }

    #[test]
    fn error_response_matches_openapi_shape() {
        let e = ErrorResponse::new(ErrorCode::Conflict, "alias prefix overlaps overlay cidr");
        let json = serde_json::to_value(&e).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "error": {
                    "code": "conflict",
                    "message": "alias prefix overlaps overlay cidr"
                }
            })
        );
        let parsed: ErrorResponse = serde_json::from_value(json).unwrap();
        assert_eq!(parsed, e);
    }

    #[test]
    fn error_codes_snake_case_serialization() {
        assert_eq!(
            serde_json::to_value(ErrorCode::ValidationFailed).unwrap(),
            serde_json::json!("validation_failed")
        );
        assert_eq!(
            serde_json::to_value(ErrorCode::ApplyFailed).unwrap(),
            serde_json::json!("apply_failed")
        );
    }

    #[test]
    fn error_response_with_details_roundtrip() {
        let e = ErrorResponse::new(ErrorCode::ApplyFailed, "nft rejected")
            .with_details(serde_json::json!({ "revision": 7 }));
        let json = serde_json::to_value(&e).unwrap();
        assert_eq!(json["error"]["details"]["revision"], 7);
        let parsed: ErrorResponse = serde_json::from_value(json).unwrap();
        assert_eq!(parsed, e);
    }

    #[test]
    fn page_envelope_roundtrip() {
        let p = Page {
            items: vec![1, 2, 3],
            total: 42,
        };
        let json = serde_json::to_value(&p).unwrap();
        assert_eq!(json["total"], 42);
        assert_eq!(json["items"].as_array().unwrap().len(), 3);
        let parsed: Page<u32> = serde_json::from_value(json).unwrap();
        assert_eq!(parsed, p);
    }
}
