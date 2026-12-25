use sealbox_core::SealBoxError;

/// Recognize messages from the SDK and its implementation without requiring
/// clients to hard-code internal crate names in their logging configuration.
pub fn is_library_log_target(target: &str) -> bool {
    let name = target.split("::").next();
    matches!(name, Some("sealbox_sdk" | "sealbox_core"))
}

/// Produces a privacy-safe diagnostic summary of a [`SealBoxError`] containing only error
/// category, engine status code, or OS error kind — never raw user archive paths or secrets.
pub fn summarize_error_for_log(err: &SealBoxError) -> String {
    match err {
        SealBoxError::NotFound(_) => "NotFound".to_string(),
        SealBoxError::UnsupportedFormat(_) => "UnsupportedFormat".to_string(),
        SealBoxError::PasswordRequired => "PasswordRequired".to_string(),
        SealBoxError::InvalidPassword => "InvalidPassword".to_string(),
        SealBoxError::UnsafePath(_) => "UnsafePath".to_string(),
        SealBoxError::Cancelled => "Cancelled".to_string(),
        SealBoxError::LimitExceeded(_) => "LimitExceeded".to_string(),
        SealBoxError::CorruptArchive(_) => "CorruptArchive".to_string(),
        SealBoxError::MissingVolume(_) => "MissingVolume".to_string(),
        SealBoxError::Vault(_) => "VaultError".to_string(),
        SealBoxError::Engine { code, .. } => format!("EngineError(code={code})"),
        SealBoxError::Io(io_err) => match io_err.raw_os_error() {
            Some(os_code) => format!("IoError(kind={:?}, os={os_code})", io_err.kind()),
            None => format!("IoError(kind={:?})", io_err.kind()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn library_log_filter_matches_only_our_crate_prefixes() {
        assert!(is_library_log_target("sealbox_sdk::worker::archive"));
        assert!(is_library_log_target("sealbox_core"));
        assert!(!is_library_log_target("sealbox_sdk_extra"));
        assert!(!is_library_log_target("vendor::sealbox_core"));
    }

    #[test]
    fn summarize_error_for_log_never_leaks_archive_paths_or_vault_messages() {
        let secret_path = r"E:\Private\SensitiveArchive_2026.7z";
        assert_eq!(
            summarize_error_for_log(&SealBoxError::NotFound(secret_path.into())),
            "NotFound"
        );
        assert_eq!(
            summarize_error_for_log(&SealBoxError::Engine {
                code: -7,
                message: format!("failed opening {secret_path}"),
            }),
            "EngineError(code=-7)"
        );
        assert_eq!(
            summarize_error_for_log(&SealBoxError::Vault("secret db detail".into())),
            "VaultError"
        );
        let io_summary = summarize_error_for_log(&SealBoxError::Io(io::Error::new(
            io::ErrorKind::PermissionDenied,
            secret_path,
        )));
        assert!(!io_summary.contains("SensitiveArchive"));
        assert!(io_summary.contains("PermissionDenied"));
    }
}
