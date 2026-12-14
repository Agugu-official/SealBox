//! Raw C ABI declarations matching `engine/sealbox-engine-7z/include/sealbox_7z.h`.
//!
//! Keep this crate strictly minimal: no business logic, no allocations, pure ABI definitions.

#![allow(non_camel_case_types)]

use core::ffi::{c_char, c_int, c_void};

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
            _ => Self::InternalError,
        }
    }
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

#[cfg(feature = "native-engine")]
unsafe extern "C" {
    pub fn sb_engine_abi_version() -> u32;

    pub fn sb_engine_create(
        sevenzip_lib_path_utf8: *const c_char,
        out_engine: *mut *mut SbEngine,
    ) -> c_int;

    pub fn sb_engine_destroy(engine: *mut SbEngine);

    pub fn sb_engine_format_count(engine: *const SbEngine) -> u32;

    pub fn sb_archive_open_path(
        engine: *mut SbEngine,
        archive_path_utf8: *const c_char,
        password_utf8: *const c_char,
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

    pub fn sb_archive_test_password_mem(
        engine: *mut SbEngine,
        archive_path_utf8: *const c_char,
        password_utf8: *const c_char,
        target_entry_index: i64,
    ) -> c_int;

    pub fn sb_archive_extract(
        archive: *mut SbArchive,
        output_dir_utf8: *const c_char,
        selected_indices: *const u32,
        selected_count: u32,
        threads: u32,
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
}
