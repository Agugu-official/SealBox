//! Raw C ABI declarations matching `engine/sealbox-engine-7z/include/sealbox_7z.h`.
//!
//! Keep this crate strictly minimal: no business logic, no allocations, pure ABI definitions.

#![allow(non_camel_case_types)]

use core::ffi::{c_char, c_int, c_void};

pub const SEALBOX_7Z_ABI_VERSION: u32 = 3;

/// The adapter flavor selected by this crate's build script.
pub const FOSS: bool = cfg!(feature = "foss");

#[repr(C)]
pub struct SbEngine {
    _private: [u8; 0],
}

#[repr(C)]
pub struct SbArchive {
    _private: [u8; 0],
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SbStatus {
    Ok = 0,
    InvalidArg = 1,
    NotFound = 2,
    UnsupportedFormat = 3,
    PasswordRequired = 4,
    InvalidPassword = 5,
    Cancelled = 6,
    IoError = 7,
    EngineNotLoaded = 8,
    LimitExceeded = 9,
    CorruptArchive = 10,
    UnsafePath = 11,
    MissingVolume = 12,
    InternalError = 99,
}

impl SbStatus {
    pub fn from_code(code: c_int) -> Self {
        match code {
            0 => Self::Ok,
            1 => Self::InvalidArg,
            2 => Self::NotFound,
            3 => Self::UnsupportedFormat,
            4 => Self::PasswordRequired,
            5 => Self::InvalidPassword,
            6 => Self::Cancelled,
            7 => Self::IoError,
            8 => Self::EngineNotLoaded,
            9 => Self::LimitExceeded,
            10 => Self::CorruptArchive,
            11 => Self::UnsafePath,
            12 => Self::MissingVolume,
            _ => Self::InternalError,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SbOpenOptions {
    pub password_utf8: *const c_char,
    pub code_page: u32,
    pub missing_volume_buf: *mut c_char,
    pub missing_volume_buf_len: usize,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SbArchiveSummary {
    pub format_name: [c_char; 32],
    pub entry_count: u32,
    pub total_uncompressed_size: u64,
    pub total_packed_size: u64,
    pub has_encrypted_headers: u8,
    pub has_encrypted_entries: u8,
    pub is_solid: u8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SbEntryInfo {
    pub index: u32,
    pub path_utf8: *const c_char,
    pub path_len: usize,
    pub size: u64,
    pub packed_size: u64,
    pub modified_unix_secs: i64,
    pub crc32: u32,
    pub is_dir: u8,
    pub is_encrypted: u8,
    pub is_symlink: u8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SbCompressItem {
    pub source_path_utf8: *const c_char,
    pub archive_path_utf8: *const c_char,
    pub size: u64,
    pub modified_unix_secs: i64,
    pub attrib: u32,
    pub is_dir: u8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SbCompressOptions {
    pub format_name_utf8: *const c_char,
    pub method_utf8: *const c_char,
    pub password_utf8: *const c_char,
    pub level: u32,
    pub threads: u32,
    pub encrypt_headers: u8,
    pub solid: u8,
    pub dict_size_bytes: u64,
    pub word_size: u32,
    pub volume_size_bytes: u64,
    pub zip_encryption_utf8: *const c_char,
    pub comment_utf8: *const c_char,
    pub sfx_stub_path_utf8: *const c_char,
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SbUpdateOpKind {
    Keep = 0,
    Rename = 1,
    Add = 2,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SbUpdateItem {
    pub op_kind: u32,
    pub old_index: u32,
    pub source_path_utf8: *const c_char,
    pub archive_path_utf8: *const c_char,
    pub size: u64,
    pub modified_unix_secs: i64,
    pub attrib: u32,
    pub is_dir: u8,
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SbConflictPolicy {
    Overwrite = 0,
    Skip = 1,
    AutoRename = 2,
    OverwriteOlder = 3,
}

pub const SB_EXTRACT_PRESERVE_PATHS: u32 = 1;
pub const SB_EXTRACT_FILTER_JUNK: u32 = 2;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SbExtractOptions {
    pub selected_indices: *const u32,
    pub selected_count: u32,
    pub threads: u32,
    pub max_output_bytes: u64,
    pub conflict_policy: u32,
    pub extract_flags: u32,
}

pub type SbProgressFn = Option<
    unsafe extern "C" fn(
        user_data: *mut c_void,
        completed_bytes: u64,
        total_bytes: u64,
        current_entry_utf8: *const c_char,
    ) -> c_int,
>;

pub type SbEntryVisitorFn =
    Option<unsafe extern "C" fn(user_data: *mut c_void, entry: *const SbEntryInfo) -> c_int>;

pub type SbMemWriteFn =
    Option<unsafe extern "C" fn(user_data: *mut c_void, data: *const u8, len: usize) -> c_int>;

#[cfg(feature = "native-engine")]
unsafe extern "C" {
    pub fn sb_engine_abi_version() -> u32;

    pub fn sb_engine_create(
        sevenzip_lib_path_utf8: *const c_char,
        out_engine: *mut *mut SbEngine,
    ) -> c_int;

    pub fn sb_engine_destroy(engine: *mut SbEngine);

    pub fn sb_engine_format_count(engine: *const SbEngine) -> u32;

    pub fn sb_archive_open_path_ex(
        engine: *mut SbEngine,
        archive_path_utf8: *const c_char,
        options: *const SbOpenOptions,
        out_archive: *mut *mut SbArchive,
    ) -> c_int;

    pub fn sb_archive_open_path(
        engine: *mut SbEngine,
        archive_path_utf8: *const c_char,
        password_utf8: *const c_char,
        out_archive: *mut *mut SbArchive,
    ) -> c_int;

    pub fn sb_archive_open_fd_ex(
        engine: *mut SbEngine,
        fd: c_int,
        display_name_utf8: *const c_char,
        options: *const SbOpenOptions,
        out_archive: *mut *mut SbArchive,
    ) -> c_int;

    pub fn sb_archive_open_fd(
        engine: *mut SbEngine,
        fd: c_int,
        display_name_utf8: *const c_char,
        password_utf8: *const c_char,
        out_archive: *mut *mut SbArchive,
    ) -> c_int;

    pub fn sb_archive_close(archive: *mut SbArchive);

    pub fn sb_archive_get_summary(
        archive: *mut SbArchive,
        out_summary: *mut SbArchiveSummary,
    ) -> c_int;

    pub fn sb_archive_list_entries(
        archive: *mut SbArchive,
        visitor: SbEntryVisitorFn,
        user_data: *mut c_void,
    ) -> c_int;

    pub fn sb_archive_get_comment(
        archive: *mut SbArchive,
        buf_utf8: *mut c_char,
        buf_cap: usize,
        out_len: *mut usize,
    ) -> c_int;

    pub fn sb_archive_extract_entry_to_mem(
        archive: *mut SbArchive,
        entry_index: u32,
        max_bytes: u64,
        write_cb: SbMemWriteFn,
        user_data: *mut c_void,
    ) -> c_int;

    pub fn sb_archive_test_archive(
        archive: *mut SbArchive,
        threads: u32,
        progress_cb: SbProgressFn,
        user_data: *mut c_void,
    ) -> c_int;

    pub fn sb_archive_test_password_mem(
        engine: *mut SbEngine,
        archive_path_utf8: *const c_char,
        password_utf8: *const c_char,
        target_entry_index: i64,
    ) -> c_int;

    pub fn sb_archive_extract_ex(
        archive: *mut SbArchive,
        output_dir_utf8: *const c_char,
        options: *const SbExtractOptions,
        progress_cb: SbProgressFn,
        user_data: *mut c_void,
    ) -> c_int;

    pub fn sb_archive_extract(
        archive: *mut SbArchive,
        output_dir_utf8: *const c_char,
        selected_indices: *const u32,
        selected_count: u32,
        threads: u32,
        max_output_bytes: u64,
        conflict_policy: u32,
        extract_flags: u32,
        progress_cb: SbProgressFn,
        user_data: *mut c_void,
    ) -> c_int;

    pub fn sb_archive_compress(
        engine: *mut SbEngine,
        output_archive_path_utf8: *const c_char,
        items: *const SbCompressItem,
        item_count: u32,
        options: *const SbCompressOptions,
        progress_cb: SbProgressFn,
        user_data: *mut c_void,
    ) -> c_int;

    pub fn sb_archive_update(
        engine: *mut SbEngine,
        existing_archive_path_utf8: *const c_char,
        output_archive_path_utf8: *const c_char,
        existing_password_utf8: *const c_char,
        items: *const SbUpdateItem,
        item_count: u32,
        options: *const SbCompressOptions,
        progress_cb: SbProgressFn,
        user_data: *mut c_void,
    ) -> c_int;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_v3_constants_match_header() {
        assert_eq!(SEALBOX_7Z_ABI_VERSION, 3);
        assert_eq!(SbStatus::from_code(12), SbStatus::MissingVolume);
        assert_eq!(SbConflictPolicy::Overwrite as u32, 0);
        assert_eq!(SbConflictPolicy::Skip as u32, 1);
        assert_eq!(SbConflictPolicy::AutoRename as u32, 2);
        assert_eq!(SbConflictPolicy::OverwriteOlder as u32, 3);
        assert_eq!(SB_EXTRACT_PRESERVE_PATHS, 1);
        assert_eq!(SB_EXTRACT_FILTER_JUNK, 2);
    }

    #[cfg(feature = "native-engine")]
    #[test]
    fn native_engine_reports_abi_v3() {
        let abi = unsafe { sb_engine_abi_version() };
        assert_eq!(abi, SEALBOX_7Z_ABI_VERSION);
    }
}
