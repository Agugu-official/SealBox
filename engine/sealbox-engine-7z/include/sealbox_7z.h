#ifndef SEALBOX_7Z_H
#define SEALBOX_7Z_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SEALBOX_7Z_ABI_VERSION 3u

typedef struct SbEngine SbEngine;
typedef struct SbArchive SbArchive;

typedef enum SbStatus {
    SB_OK = 0,
    SB_INVALID_ARG = 1,
    SB_NOT_FOUND = 2,
    SB_UNSUPPORTED_FORMAT = 3,
    SB_PASSWORD_REQUIRED = 4,
    SB_INVALID_PASSWORD = 5,
    SB_CANCELLED = 6,
    SB_IO_ERROR = 7,
    SB_ENGINE_NOT_LOADED = 8,
    SB_LIMIT_EXCEEDED = 9,
    SB_CORRUPT_ARCHIVE = 10,
    SB_UNSAFE_PATH = 11,
    SB_MISSING_VOLUME = 12,
    SB_INTERNAL_ERROR = 99
} SbStatus;

typedef struct SbArchiveSummary {
    char format_name[32];
    uint32_t entry_count;
    uint64_t total_uncompressed_size;
    uint64_t total_packed_size;
    uint8_t has_encrypted_headers;
    uint8_t has_encrypted_entries;
    uint8_t is_solid;
} SbArchiveSummary;

typedef struct SbEntryInfo {
    uint32_t index;
    const char* path_utf8;
    size_t path_len;
    uint64_t size;
    uint64_t packed_size;
    int64_t modified_unix_secs;
    uint32_t crc32;
    uint8_t is_dir;
    uint8_t is_encrypted;
    uint8_t is_symlink;
} SbEntryInfo;

/**
 * Progress callback invoked by native engine during extraction/compression.
 * Return 0 to continue, non-zero to cancel immediately.
 */
typedef int (*SbProgressFn)(
    void* user_data,
    uint64_t completed_bytes,
    uint64_t total_bytes,
    const char* current_entry_utf8
);

/**
 * Visitor callback invoked once per archive entry during listing.
 * Return 0 to continue, non-zero to stop early.
 */
typedef int (*SbEntryVisitorFn)(
    void* user_data,
    const SbEntryInfo* entry
);

/**
 * Memory write sink callback invoked during single-entry in-memory extraction.
 * Return 0 to continue, non-zero to cancel immediately.
 */
typedef int (*SbMemWriteFn)(
    void* user_data,
    const uint8_t* data,
    size_t len
);

uint32_t sb_engine_abi_version(void);

/**
 * Loads the platform native 7-Zip / 7-Zip-zstd shared library (`7z.dll` / `7z.so` / `7z.dylib`)
 * and dynamically discovers all supported archive formats and magic signatures.
 */
int sb_engine_create(const char* sevenzip_lib_path_utf8, SbEngine** out_engine);
void sb_engine_destroy(SbEngine* engine);

/**
 * Returns the number of archive formats dynamically discovered from the loaded 7-Zip library.
 */
uint32_t sb_engine_format_count(const SbEngine* engine);

typedef struct SbOpenOptions {
    const char* password_utf8;
    uint32_t code_page; /* 0 = default, 936 = GBK, 932 = Shift-JIS, 950 = Big5, 65001 = UTF-8 */
    char* missing_volume_buf;
    size_t missing_volume_buf_len;
} SbOpenOptions;

/**
 * Opens an archive by UTF-8 filesystem path with extended options (legacy ZIP code page and
 * exact missing-volume filename reporting on `SB_MISSING_VOLUME`).
 * Pass `options = NULL` for default behavior (no password, default code page).
 */
int sb_archive_open_path_ex(
    SbEngine* engine,
    const char* archive_path_utf8,
    const SbOpenOptions* options,
    SbArchive** out_archive
);

/**
 * Opens an archive by UTF-8 filesystem path (desktop & direct POSIX paths).
 * Pass `password_utf8 = NULL` if no password is supplied.
 */
int sb_archive_open_path(
    SbEngine* engine,
    const char* archive_path_utf8,
    const char* password_utf8,
    SbArchive** out_archive
);

/**
 * Opens an archive directly from a POSIX file descriptor with extended options.
 */
int sb_archive_open_fd_ex(
    SbEngine* engine,
    int fd,
    const char* display_name_utf8,
    const SbOpenOptions* options,
    SbArchive** out_archive
);

/**
 * Opens an archive directly from a POSIX file descriptor (Android SAF ParcelFileDescriptor zero-copy path).
 */
int sb_archive_open_fd(
    SbEngine* engine,
    int fd,
    const char* display_name_utf8,
    const char* password_utf8,
    SbArchive** out_archive
);

void sb_archive_close(SbArchive* archive);

int sb_archive_get_summary(
    SbArchive* archive,
    SbArchiveSummary* out_summary
);

int sb_archive_list_entries(
    SbArchive* archive,
    SbEntryVisitorFn visitor,
    void* user_data
);

/**
 * Retrieves the archive-level UTF-8 comment (if any).
 * Sets `*out_len` to the full UTF-8 byte length (0 if no comment).
 * If `buf_utf8` is non-NULL and `buf_cap > 0`, writes up to `buf_cap - 1` bytes plus NUL terminator.
 */
int sb_archive_get_comment(
    SbArchive* archive,
    char* buf_utf8,
    size_t buf_cap,
    size_t* out_len
);

/**
 * Streams a single archive entry directly into `write_cb` with zero disk writes.
 * If `max_bytes > 0` and the entry exceeds `max_bytes`, aborts immediately and returns `SB_LIMIT_EXCEEDED`.
 * If `write_cb` returns non-zero, returns `SB_CANCELLED`.
 */
int sb_archive_extract_entry_to_mem(
    SbArchive* archive,
    uint32_t entry_index,
    uint64_t max_bytes,
    SbMemWriteFn write_cb,
    void* user_data
);

/**
 * Verifies full archive integrity (CRC / MAC / stream decompression) with zero disk writes.
 * Returns `SB_OK`, `SB_INVALID_PASSWORD`, `SB_PASSWORD_REQUIRED`, `SB_CORRUPT_ARCHIVE`, or `SB_CANCELLED`.
 */
int sb_archive_test_archive(
    SbArchive* archive,
    uint32_t threads,
    SbProgressFn progress_cb,
    void* user_data
);

/**
 * In-memory password verification (zero disk writes).
 * - target_entry_index < 0: verify encrypted archive header (or first encrypted entry if headers are plain).
 * - target_entry_index >= 0: decompress target entry into memory sink to verify password & CRC/MAC.
 * Returns SB_OK if password is valid, SB_INVALID_PASSWORD if wrong, or another SbStatus on I/O/format error.
 */
int sb_archive_test_password_mem(
    SbEngine* engine,
    const char* archive_path_utf8,
    const char* password_utf8,
    int64_t target_entry_index
);

typedef struct SbCompressItem {
    const char* source_path_utf8;
    const char* archive_path_utf8;
    uint64_t size;
    int64_t modified_unix_secs;
    uint32_t attrib;
    uint8_t is_dir;
} SbCompressItem;

typedef struct SbCompressOptions {
    const char* format_name_utf8;
    const char* method_utf8;
    const char* password_utf8;
    uint32_t level;
    uint32_t threads;
    uint8_t encrypt_headers;
    uint8_t solid;
    uint64_t dict_size_bytes;
    uint32_t word_size;
    uint64_t volume_size_bytes;
    const char* zip_encryption_utf8;
    const char* comment_utf8;
    const char* sfx_stub_path_utf8;
} SbCompressOptions;

typedef enum SbUpdateOpKind {
    SB_UPDATE_KEEP = 0,     /* copy existing entry unchanged (old_index) */
    SB_UPDATE_RENAME = 1,   /* copy existing entry data with new archive_path_utf8 (old_index) */
    SB_UPDATE_ADD = 2       /* add new file/dir from source_path_utf8 at archive_path_utf8 */
} SbUpdateOpKind;

typedef struct SbUpdateItem {
    uint32_t op_kind;              /* SbUpdateOpKind */
    uint32_t old_index;            /* valid for KEEP / RENAME */
    const char* source_path_utf8;  /* valid for ADD */
    const char* archive_path_utf8; /* valid for RENAME / ADD */
    uint64_t size;                 /* valid for ADD */
    int64_t modified_unix_secs;    /* valid for ADD */
    uint32_t attrib;               /* valid for ADD */
    uint8_t is_dir;                /* valid for ADD */
} SbUpdateItem;

typedef enum SbConflictPolicy {
    SB_CONFLICT_OVERWRITE = 0,
    SB_CONFLICT_SKIP = 1,
    SB_CONFLICT_AUTO_RENAME = 2,
    SB_CONFLICT_OVERWRITE_OLDER = 3
} SbConflictPolicy;

#define SB_EXTRACT_PRESERVE_PATHS 1u
#define SB_EXTRACT_FILTER_JUNK 2u

typedef struct SbExtractOptions {
    const uint32_t* selected_indices;
    uint32_t selected_count;
    uint32_t threads;
    uint64_t max_output_bytes;
    uint32_t conflict_policy;
    uint32_t extract_flags;
} SbExtractOptions;

/**
 * Extracts entries using structured `SbExtractOptions` (supports `SB_CONFLICT_OVERWRITE_OLDER`,
 * `SB_EXTRACT_FILTER_JUNK`, `SB_EXTRACT_PRESERVE_PATHS`, and `max_output_bytes` cap).
 * Pass `options = NULL` for defaults (all entries, overwrite, preserve paths, no byte cap).
 */
int sb_archive_extract_ex(
    SbArchive* archive,
    const char* output_dir_utf8,
    const SbExtractOptions* options,
    SbProgressFn progress_cb,
    void* user_data
);

/**
 * Extracts all entries (or `selected_indices` if `selected_count > 0`) into `output_dir_utf8`.
 * If `max_output_bytes > 0`, enforces a hard cumulative uncompressed byte cap across all
 * extracted files before bytes are written to disk, aborting immediately with
 * `SB_LIMIT_EXCEEDED` if exceeded.
 * `conflict_policy` selects `SbConflictPolicy` (`SB_CONFLICT_OVERWRITE`, `SB_CONFLICT_SKIP`,
 * `SB_CONFLICT_AUTO_RENAME`, or `SB_CONFLICT_OVERWRITE_OLDER`).
 * `extract_flags` is a bitmask of `SB_EXTRACT_*` flags (`SB_EXTRACT_PRESERVE_PATHS`,
 * `SB_EXTRACT_FILTER_JUNK`).
 */
int sb_archive_extract(
    SbArchive* archive,
    const char* output_dir_utf8,
    const uint32_t* selected_indices,
    uint32_t selected_count,
    uint32_t threads,
    uint64_t max_output_bytes,
    uint32_t conflict_policy,
    uint32_t extract_flags,
    SbProgressFn progress_cb,
    void* user_data
);

/**
 * Creates a new archive at `output_archive_path_utf8` using native 7-Zip / 7-Zip-zstd `IOutArchive`.
 * Supports standard formats ("7z", "zip", "tar", "gzip", "xz", "bzip2") and 7-Zip-zstd codecs
 * ("LZMA2", "FLZMA2", "zstd", "brotli", "lz4", "lz5", "lizard", "Deflate", "Store").
 */
int sb_archive_compress(
    SbEngine* engine,
    const char* output_archive_path_utf8,
    const SbCompressItem* items,
    uint32_t item_count,
    const SbCompressOptions* options,
    SbProgressFn progress_cb,
    void* user_data
);

/**
 * Performs an incremental archive update (keep, rename, add, and delete by omission)
 * via native 7-Zip `IOutArchive::UpdateItems` queried from the opened `IInArchive`.
 * If `output_archive_path_utf8` refers to the same file as `existing_archive_path_utf8`,
 * writes safely to a sibling temporary file and atomically replaces the target on success.
 */
int sb_archive_update(
    SbEngine* engine,
    const char* existing_archive_path_utf8,
    const char* output_archive_path_utf8,
    const char* existing_password_utf8,
    const SbUpdateItem* items,
    uint32_t item_count,
    const SbCompressOptions* options,
    SbProgressFn progress_cb,
    void* user_data
);

#ifdef __cplusplus
}
#endif

#endif /* SEALBOX_7Z_H */
