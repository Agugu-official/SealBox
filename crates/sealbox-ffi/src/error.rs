use std::fmt;

use sealbox_core::SealBoxError;

/// UniFFI-exported error type mirroring [`sealbox_core::SealBoxError`].
///
/// By security invariant, error variants never contain plaintext archive or vault passwords.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Error)]
pub enum FfiError {
    NotFound { message: String },
    UnsupportedFormat { message: String },
    PasswordRequired,
    InvalidPassword,
    UnsafePath { message: String },
    Cancelled,
    LimitExceeded { message: String },
    CorruptArchive { message: String },
    MissingVolume { message: String },
    Vault { message: String },
    Engine { code: i32, message: String },
    Io { message: String },
    Internal { message: String },
}

impl fmt::Display for FfiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound { message } => write!(f, "archive not found: {message}"),
            Self::UnsupportedFormat { message } => {
                write!(f, "unsupported or corrupted archive format: {message}")
            }
            Self::PasswordRequired => f.write_str("password required for archive"),
            Self::InvalidPassword => f.write_str("invalid password"),
            Self::UnsafePath { message } => {
                write!(f, "unsafe archive entry path rejected: {message}")
            }
            Self::Cancelled => f.write_str("operation cancelled by user"),
            Self::LimitExceeded { message } => write!(f, "size limit exceeded: {message}"),
            Self::CorruptArchive { message } => write!(f, "corrupt archive: {message}"),
            Self::MissingVolume { message } => write!(f, "missing archive volume: {message}"),
            Self::Vault { message } => write!(f, "vault error: {message}"),
            Self::Engine { code, message } => write!(f, "engine error (code {code}): {message}"),
            Self::Io { message } => write!(f, "io error: {message}"),
            Self::Internal { message } => write!(f, "internal error: {message}"),
        }
    }
}

impl std::error::Error for FfiError {}

impl From<SealBoxError> for FfiError {
    fn from(err: SealBoxError) -> Self {
        match err {
            SealBoxError::NotFound(message) => Self::NotFound { message },
            SealBoxError::UnsupportedFormat(message) => Self::UnsupportedFormat { message },
            SealBoxError::PasswordRequired => Self::PasswordRequired,
            SealBoxError::InvalidPassword => Self::InvalidPassword,
            SealBoxError::UnsafePath(message) => Self::UnsafePath { message },
            SealBoxError::Cancelled => Self::Cancelled,
            SealBoxError::LimitExceeded(message) => Self::LimitExceeded { message },
            SealBoxError::CorruptArchive(message) => Self::CorruptArchive { message },
            SealBoxError::MissingVolume(message) => Self::MissingVolume { message },
            SealBoxError::Vault(message) => Self::Vault { message },
            SealBoxError::Engine { code, message } => Self::Engine { code, message },
            SealBoxError::Io(io_err) => Self::Io {
                message: io_err.to_string(),
            },
        }
    }
}

impl From<uniffi::UnexpectedUniFFICallbackError> for FfiError {
    fn from(err: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Internal {
            message: err.reason,
        }
    }
}

/// Converts a foreign callback [`FfiError`] back into [`SealBoxError`] for core traits.
pub(crate) fn ffi_err_to_core(err: FfiError) -> SealBoxError {
    match err {
        FfiError::NotFound { message } => SealBoxError::NotFound(message),
        FfiError::UnsupportedFormat { message } => SealBoxError::UnsupportedFormat(message),
        FfiError::PasswordRequired => SealBoxError::PasswordRequired,
        FfiError::InvalidPassword => SealBoxError::InvalidPassword,
        FfiError::UnsafePath { message } => SealBoxError::UnsafePath(message),
        FfiError::Cancelled => SealBoxError::Cancelled,
        FfiError::LimitExceeded { message } => SealBoxError::LimitExceeded(message),
        FfiError::CorruptArchive { message } => SealBoxError::CorruptArchive(message),
        FfiError::MissingVolume { message } => SealBoxError::MissingVolume(message),
        FfiError::Vault { message } => SealBoxError::Vault(message),
        FfiError::Engine { code, message } => SealBoxError::Engine { code, message },
        FfiError::Io { message } => SealBoxError::Io(std::io::Error::other(message)),
        FfiError::Internal { message } => SealBoxError::Engine { code: -1, message },
    }
}
