use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use meshlet_api_types::{ErrorCode, ErrorResponse};

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum AuthApiError {
    #[error("invalid credentials or authentication required")]
    Unauthorized,
    #[error("mutating console requests must set X-Requested-With")]
    ForbiddenCsrf,
    #[error("api token lacks write scope")]
    ForbiddenScopes,
    /// ADR-016: authenticated, but the account lacks the required role.
    #[error("{0}")]
    ForbiddenRole(String),
    /// ADR-016: an admin-issued temporary password must be changed first.
    #[error("temporary password must be changed before using the console")]
    PasswordChangeRequired,
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    InvalidInput(String),
    #[error("admin user already exists; bootstrap is closed")]
    AlreadyBootstrapped,
    #[error("login rate limit exceeded; retry later")]
    RateLimited,
    /// ADR-017: an upstream identity provider (OIDC/LDAP) is unreachable or failing.
    #[error("{0}")]
    BadGateway(String),
    #[error("{0}")]
    Internal(String),
}

impl IntoResponse for AuthApiError {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            AuthApiError::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                ErrorCode::Unauthorized,
                "invalid credentials or authentication required".into(),
            ),
            AuthApiError::ForbiddenCsrf => (
                StatusCode::FORBIDDEN,
                ErrorCode::Forbidden,
                "mutating console requests must set X-Requested-With".into(),
            ),
            AuthApiError::ForbiddenScopes => (
                StatusCode::FORBIDDEN,
                ErrorCode::Forbidden,
                "api token lacks write scope".into(),
            ),
            AuthApiError::ForbiddenRole(m) => (StatusCode::FORBIDDEN, ErrorCode::Forbidden, m),
            AuthApiError::PasswordChangeRequired => (
                StatusCode::FORBIDDEN,
                ErrorCode::Forbidden,
                "temporary password must be changed before using the console".into(),
            ),
            AuthApiError::NotFound(m) => (StatusCode::NOT_FOUND, ErrorCode::NotFound, m),
            AuthApiError::InvalidInput(m) => {
                (StatusCode::BAD_REQUEST, ErrorCode::ValidationFailed, m)
            }
            AuthApiError::AlreadyBootstrapped => (
                StatusCode::CONFLICT,
                ErrorCode::Conflict,
                "admin user already exists; bootstrap is closed".into(),
            ),
            AuthApiError::RateLimited => (
                StatusCode::TOO_MANY_REQUESTS,
                ErrorCode::TooManyRequests,
                "login rate limit exceeded; retry later".into(),
            ),
            AuthApiError::BadGateway(m) => (StatusCode::BAD_GATEWAY, ErrorCode::Internal, m),
            AuthApiError::Internal(m) => {
                (StatusCode::INTERNAL_SERVER_ERROR, ErrorCode::Internal, m)
            }
        };
        (status, Json(ErrorResponse::new(code, message))).into_response()
    }
}
