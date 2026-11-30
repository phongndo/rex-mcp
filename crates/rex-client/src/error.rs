use thiserror::Error;

/// Typed errors mirroring Rex server codes, transport failures, and wait/mark outcomes.
#[derive(Debug, Error)]
pub enum RexError {
    #[error("RexConfigurationError: {0}")]
    Configuration(String),
    #[error("RexConnectionError: {0}")]
    Connection(String),
    #[error("RexHandshakeError: {0}")]
    Handshake(String),
    #[error(
        "RexUnsupportedApiRevision: server revision {server} outside client range {min}..={max}"
    )]
    UnsupportedApiRevision { server: u32, min: u32, max: u32 },
    #[error("RexConnectionLost: {0}")]
    ConnectionLost(String),
    #[error("RexRequestTimeout: {method} timed out after {timeout_ms}ms")]
    RequestTimeout { method: String, timeout_ms: u64 },
    #[error("RexInvalidInput: {0}")]
    InvalidInput(String),
    #[error("RexInvalidResponse: {0}")]
    InvalidResponse(String),
    #[error("RexBadRequest: {0}")]
    BadRequest(String),
    #[error("RexNotFound: {0}")]
    NotFound(String),
    #[error("RexSessionNotFound: {0}")]
    SessionNotFound(String),
    #[error("RexMethodNotFound: {0}")]
    MethodNotFound(String),
    #[error("RexConflict: {0}")]
    Conflict(String),
    #[error("RexNotSupported: {0}")]
    NotSupported(String),
    #[error("RexRefused: {0}")]
    Refused(String),
    #[error("RexClientUnavailable: {0}")]
    ClientUnavailable(String),
    #[error("RexTooLarge: {0}")]
    TooLarge(String),
    #[error("RexRevisionTooLow: {0}")]
    RevisionTooLow(String),
    #[error("RexServerTimeout: {0}")]
    ServerTimeout(String),
    #[error("RexServerError ({code}): {message}")]
    Server {
        code: String,
        status: u16,
        message: String,
    },
    #[error("RexDataRejected (0x{reason:02x}): {message}")]
    DataRejected { reason: u8, message: String },
    #[error("RexDataStreamFailed: {0}")]
    DataStreamFailed(String),
    #[error("RexTransferIncomplete: {0}")]
    TransferIncomplete(String),
    #[error("RexTransferTooLarge: transfer exceeded {max_bytes} bytes")]
    TransferTooLarge { max_bytes: usize },
    #[error("RexTransferStalled: no data received for {stall_ms}ms")]
    TransferStalled { stall_ms: u64 },
    #[error("RexBlockClosed: block `{0}` closed")]
    BlockClosed(String),
    #[error("RexTerminalExited: block `{block_id}` exited{}", exit_suffix(*.exit_code))]
    TerminalExited {
        block_id: String,
        exit_code: Option<i64>,
    },
    #[error("RexUnknownMark: mark `{mark_id}` {reason}")]
    UnknownMark { mark_id: String, reason: String },
    #[error("RexHostNotFound: host `{0}` not found in Rex hosts list")]
    HostNotFound(String),
}

fn exit_suffix(code: Option<i64>) -> String {
    code.map(|c| format!(" with code {c}")).unwrap_or_default()
}

impl RexError {
    pub fn from_server_error(code: &str, status: u16, message: String) -> Self {
        match code {
            "bad_request" => Self::BadRequest(message),
            "not_found" => Self::NotFound(message),
            "session_not_found" => Self::SessionNotFound(message),
            "method_not_found" => Self::MethodNotFound(message),
            "conflict" => Self::Conflict(message),
            "not_supported" => Self::NotSupported(message),
            "refused" => Self::Refused(message),
            "client_unavailable" => Self::ClientUnavailable(message),
            "too_large" => Self::TooLarge(message),
            "revision_too_low" => Self::RevisionTooLow(message),
            "timeout" => Self::ServerTimeout(message),
            other => Self::Server {
                code: other.to_owned(),
                status,
                message,
            },
        }
    }

    /// Stable machine-readable error tag.
    pub fn tag(&self) -> &'static str {
        match self {
            Self::Configuration(_) => "RexConfigurationError",
            Self::Connection(_) => "RexConnectionError",
            Self::Handshake(_) => "RexHandshakeError",
            Self::UnsupportedApiRevision { .. } => "RexUnsupportedApiRevision",
            Self::ConnectionLost(_) => "RexConnectionLost",
            Self::RequestTimeout { .. } => "RexRequestTimeout",
            Self::InvalidInput(_) => "RexInvalidInput",
            Self::InvalidResponse(_) => "RexInvalidResponse",
            Self::BadRequest(_) => "RexBadRequest",
            Self::NotFound(_) => "RexNotFound",
            Self::SessionNotFound(_) => "RexSessionNotFound",
            Self::MethodNotFound(_) => "RexMethodNotFound",
            Self::Conflict(_) => "RexConflict",
            Self::NotSupported(_) => "RexNotSupported",
            Self::Refused(_) => "RexRefused",
            Self::ClientUnavailable(_) => "RexClientUnavailable",
            Self::TooLarge(_) => "RexTooLarge",
            Self::RevisionTooLow(_) => "RexRevisionTooLow",
            Self::ServerTimeout(_) => "RexServerTimeout",
            Self::Server { .. } => "RexServerError",
            Self::DataRejected { .. } => "RexDataRejected",
            Self::DataStreamFailed(_) => "RexDataStreamFailed",
            Self::TransferIncomplete(_) => "RexTransferIncomplete",
            Self::TransferTooLarge { .. } => "RexTransferTooLarge",
            Self::TransferStalled { .. } => "RexTransferStalled",
            Self::BlockClosed(_) => "RexBlockClosed",
            Self::TerminalExited { .. } => "RexTerminalExited",
            Self::UnknownMark { .. } => "RexUnknownMark",
            Self::HostNotFound(_) => "RexHostNotFound",
        }
    }
}
