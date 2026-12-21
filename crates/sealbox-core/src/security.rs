//! Security primitives for SealBox: Zip-Slip & collision guards, Zip-Bomb limits,
//! symlink/reparse defenses, no-follow file I/O, OS CSPRNG access, and RAII secure temp files.

mod fs;
mod path;
mod temp;
mod zip_bomb;

#[cfg(test)]
mod tests;

pub use crate::fs_meta::is_symlink_or_reparse;

pub use fs::{
    fill_os_random, open_regular_file_read_no_follow, read_regular_file_to_string_bounded,
    reject_if_symlink_or_reparse,
};
#[cfg(unix)]
pub(crate) use fs::{enforce_regular_file_mode_0600_if_present, unix_o_nonblock};
pub(crate) use fs::{
    create_exclusive_temp_sibling, open_exclusive_new_file_no_follow,
    open_regular_file_read_nonblock,
};

pub use path::{
    LinkKind, PathCollision, PathCollisionKind, detect_path_collisions, is_safe_path_component,
    is_windows_reserved_device_name, sanitize_archive_path, sanitize_for_terminal,
    validate_hardlink_target, validate_link_target, validate_link_target_with_kind,
    validate_symlink_target,
};
pub(crate) use path::{is_bidi_control, is_trailing_unicode_whitespace};

pub use temp::{
    DEFAULT_SHRED_CAP_BYTES, SecureTempDir, SecureTempFile, TEMP_DIR_PREFIX,
    sweep_stale_temp_dirs,
};

pub use zip_bomb::{
    DEFAULT_MAX_COMPRESSION_RATIO, DEFAULT_MAX_ENTRY_COUNT,
    DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES, DEFAULT_MIN_BYTES_FOR_RATIO_CHECK, ZipBombAssessment,
    ZipBombPolicy, ZipBombTracker, assess_archive_bomb_risk,
};
