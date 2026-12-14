#ifndef SEALBOX_7Z_H
#define SEALBOX_7Z_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SEALBOX_7Z_ABI_VERSION 1u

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
} SbCompressOptions;

/**
 * Extracts all entries (or `selected_indices` if `selected_count > 0`) into `output_dir_utf8`.
 */
int sb_archive_extract(
    SbArchive* archive,
    const char* output_dir_utf8,
    const uint32_t* selected_indices,
    uint32_t selected_count,
    uint32_t threads,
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

#ifdef __cplusplus
}
#endif

#endif /* SEALBOX_7Z_H */
