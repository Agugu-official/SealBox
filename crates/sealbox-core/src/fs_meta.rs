//! Leaf filesystem-metadata primitives shared by `archive` and `security`.
//!
//! Deliberately depends on nothing inside the crate so low-level modules (e.g. `archive`) can
//! reuse these checks without importing `security` and creating a module cycle. The public path
//! remains `sealbox_core::security::is_symlink_or_reparse` via re-export.

use std::fs;

/// Returns `true` for symlinks and (on Windows) any reparse point such as NTFS junctions.
#[cfg(windows)]
pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

/// Returns `true` for symlinks and (on Windows) any reparse point such as NTFS junctions.
#[cfg(not(windows))]
pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}
