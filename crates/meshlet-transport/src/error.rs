//! Error vocabulary for the WireGuard-underlay transport adapters.

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("tls error: {0}")]
    Tls(String),
    #[error("frame protocol error: {0}")]
    Frame(String),
    #[error("authentication failed: {0}")]
    Auth(String),
    #[error("path ticket expired")]
    TicketExpired,
    #[error("path ticket invalid")]
    TicketInvalid,
    #[error("cancelled")]
    Cancelled,
}

impl TransportError {
    pub fn tls(err: impl std::fmt::Display) -> Self {
        Self::Tls(err.to_string())
    }
}
