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

impl From<TransportError> for std::io::Error {
    fn from(err: TransportError) -> Self {
        match err {
            TransportError::Io(e) => e,
            TransportError::Cancelled => std::io::Error::new(std::io::ErrorKind::Interrupted, err),
            other => std::io::Error::new(std::io::ErrorKind::InvalidData, other),
        }
    }
}
