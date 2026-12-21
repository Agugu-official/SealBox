use thiserror::Error;

pub type Result<T> = std::result::Result<T, SealBoxError>;

#[derive(Debug, Error)]
pub enum SealBoxError {
    #[error("archive not found: {0}")]
    NotFound(String),

    #[error("unsupported or corrupted archive format: {0}")]
    UnsupportedFormat(String),

    #[error("password required for archive")]
    PasswordRequired,

    #[error("invalid password")]
    InvalidPassword,

    #[error("unsafe archive entry path rejected: {0}")]
    UnsafePath(String),

    #[error("operation cancelled by user")]
    Cancelled,

    #[error("size limit exceeded: {0}")]
    LimitExceeded(String),

    #[error("corrupt archive: {0}")]
    CorruptArchive(String),

    #[error("missing archive volume: {0}")]
    MissingVolume(String),

    #[error("vault error: {0}")]
    Vault(String),

    #[error("engine error (code {code}): {message}")]
    Engine { code: i32, message: String },

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}
