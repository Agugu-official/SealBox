use crate::{Result, SealBoxError};
use std::path::{Component, Path, PathBuf};

/// Sanitizes an archive entry path to prevent Zip-Slip / path traversal and illegal path attacks.
///
/// Always returns a clean relative path using forward-slash normalized components.
pub fn sanitize_archive_path(raw: &str) -> Result<PathBuf> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(SealBoxError::UnsafePath(raw.to_string()));
    }

    let normalized = raw.replace('\\', "/");
    let path = Path::new(&normalized);
    let mut clean = PathBuf::new();

    for comp in path.components() {
        match comp {
            Component::Normal(part) => {
                let s = part.to_string_lossy();
                if s.ends_with(':') {
                    return Err(SealBoxError::UnsafePath(raw.to_string()));
                }
                clean.push(part);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SealBoxError::UnsafePath(raw.to_string()));
            }
        }
    }

    if clean.as_os_str().is_empty() {
        return Err(SealBoxError::UnsafePath(raw.to_string()));
    }

    Ok(clean)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_normal_relative_paths() {
        let p = sanitize_archive_path("folder/sub\\file.txt").unwrap();
        assert_eq!(p, PathBuf::from("folder").join("sub").join("file.txt"));
    }

    #[test]
    fn rejects_traversal_and_absolute_paths() {
        assert!(sanitize_archive_path("../evil.exe").is_err());
        assert!(sanitize_archive_path("a/../../evil.exe").is_err());
        assert!(sanitize_archive_path("/etc/passwd").is_err());
        assert!(sanitize_archive_path("C:\\Windows\\system32\\cmd.exe").is_err());
        assert!(sanitize_archive_path("bad\0name").is_err());
    }
}
